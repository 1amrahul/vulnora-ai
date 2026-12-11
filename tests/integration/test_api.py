"""End-to-end API workflow against a temporary database."""

from __future__ import annotations

import json
import uuid

HAR = {
    "log": {
        "version": "1.2",
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://example.com/api/v1/invoices/42?expand=items",
                    "headers": [
                        {"name": "Accept", "value": "application/json"},
                        {"name": "Cookie", "value": "session=SECRETVALUE"},
                    ],
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {"text": '{"id":42,"owner":"bob"}'},
                },
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://example.com/api/v1/login",
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "postData": {"text": '{"username":"a","password":"b"}'},
                },
                "response": {"status": 200, "headers": [], "content": {"text": ""}},
            },
        ],
    }
}


def unique(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def create_project(client, name: str | None = None, acknowledged: bool = True):
    return client.post(
        "/api/projects",
        json={
            "name": name or unique("assessment"),
            "root_urls": ["https://example.com"],
            "description": "integration test",
            "authorization_acknowledged": acknowledged,
            "authorized_by": "Test Owner",
            "allow_private_networks": False,
        },
    )


def test_project_creation_requires_authorization(api_client) -> None:
    response = create_project(api_client, acknowledged=False)
    assert response.status_code == 400
    assert "authorization" in response.json()["detail"].lower()


def test_project_creation_creates_scope_rules(api_client) -> None:
    response = create_project(api_client)
    assert response.status_code == 201
    project = response.json()
    assert project["authorization_acknowledged"] is True

    rules = api_client.get(f"/api/projects/{project['id']}/scope").json()
    patterns = {(rule["rule_type"], rule["pattern"]) for rule in rules}
    assert ("host", "example.com") in patterns
    assert ("url_prefix", "https://example.com/") in patterns


def test_duplicate_project_name_is_rejected(api_client) -> None:
    name = unique("dupe")
    assert create_project(api_client, name=name).status_code == 201
    assert create_project(api_client, name=name).status_code == 400


def test_scope_rule_can_be_added_and_validated(api_client) -> None:
    project = create_project(api_client).json()
    base = f"/api/projects/{project['id']}/scope"

    ok = api_client.post(
        base, json={"rule_type": "host", "pattern": "*.example.com", "allow": True}
    )
    assert ok.status_code == 201

    bad = api_client.post(base, json={"rule_type": "regex", "pattern": ".*"})
    assert bad.status_code == 422


def test_traffic_import_builds_inventory_and_findings(api_client) -> None:
    project = create_project(api_client).json()
    project_id = project["id"]

    response = api_client.post(
        f"/api/projects/{project_id}/traffic/import",
        files={"file": ("capture.har", json.dumps(HAR), "application/json")},
    )
    assert response.status_code == 200, response.text
    summary = response.json()
    assert summary["source"] == "har"
    assert summary["imported"] == 2
    assert summary["endpoints"] == 2

    endpoints = api_client.get(f"/api/projects/{project_id}/endpoints").json()
    paths = {endpoint["path"] for endpoint in endpoints}
    assert "/api/v1/invoices/42" in paths
    assert "/api/v1/login" in paths

    transactions = api_client.get(f"/api/projects/{project_id}/traffic").json()
    stored = json.dumps(transactions)
    assert "SECRETVALUE" not in stored, "cookie values must be redacted before storage"

    findings = api_client.get(f"/api/projects/{project_id}/findings").json()
    assert findings, "missing security headers should create findings"
    assert all(finding["status"] in ("suspected", "needs_validation") for finding in findings)


def test_import_rejects_wrong_file_type(api_client) -> None:
    project = create_project(api_client).json()
    response = api_client.post(
        f"/api/projects/{project['id']}/traffic/import",
        files={"file": ("payload.exe", b"MZ")},
    )
    assert response.status_code == 400


def test_finding_status_can_be_updated(api_client) -> None:
    project = create_project(api_client).json()
    project_id = project["id"]
    api_client.post(
        f"/api/projects/{project_id}/traffic/import",
        files={"file": ("capture.har", json.dumps(HAR), "application/json")},
    )
    finding = api_client.get(f"/api/projects/{project_id}/findings").json()[0]

    updated = api_client.patch(
        f"/api/findings/{finding['id']}", json={"status": "false_positive"}
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "false_positive"

    invalid = api_client.patch(f"/api/findings/{finding['id']}", json={"status": "nonsense"})
    assert invalid.status_code == 422


def test_reports_render_project_data(api_client) -> None:
    project = create_project(api_client).json()
    project_id = project["id"]
    api_client.post(
        f"/api/projects/{project_id}/traffic/import",
        files={"file": ("capture.har", json.dumps(HAR), "application/json")},
    )

    html = api_client.get(f"/api/projects/{project_id}/report.html")
    assert html.status_code == 200
    assert project["name"] in html.text
    assert "Findings" in html.text

    report = api_client.get(f"/api/projects/{project_id}/report.json").json()
    assert report["project"]["name"] == project["name"]
    assert report["summary"]["counts"]["endpoints"] >= 2

    written = api_client.post(f"/api/projects/{project_id}/report")
    assert written.status_code == 200
    assert written.json()["html"].endswith(".html")


def test_ai_status_without_provider_is_reported(api_client) -> None:
    status = api_client.get("/api/ai/providers")
    assert status.status_code == 200
    assert status.json()["mode"] == "local"

    explain = api_client.post("/api/ai/explain", json={"observation": "test observation"})
    assert explain.status_code == 503


def test_kill_switch_blocks_and_releases(api_client) -> None:
    assert api_client.post("/api/system/stop-all").json()["kill_switch"] is True
    assert api_client.post("/api/system/release-kill-switch").json()["kill_switch"] is False


def test_audit_trail_records_project_creation(api_client) -> None:
    project = create_project(api_client).json()
    events = api_client.get(f"/api/projects/{project['id']}/audit").json()
    assert any(event["action"] == "project.created" for event in events)


def test_health_endpoint(api_client) -> None:
    assert api_client.get("/health").json()["status"] == "ok"
