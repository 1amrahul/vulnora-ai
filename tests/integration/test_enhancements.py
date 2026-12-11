"""Enhancement features: auth, approvals, imports, reports, retest."""

from __future__ import annotations

import json
import uuid

import httpx
import pytest

HAR = {
    "log": {
        "version": "1.2",
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://example.com/api/v1/invoices/42",
                    "headers": [{"name": "Accept", "value": "application/json"}],
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {"text": '{"id":42}'},
                },
            }
        ],
    }
}

OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "t", "version": "1"},
    "servers": [{"url": "https://example.com/api"}],
    "paths": {
        "/v1/items/{itemId}": {
            "get": {
                "parameters": [
                    {"name": "itemId", "in": "path", "required": True, "schema": {"type": "string"}}
                ]
            },
            "delete": {},
        },
        "/v1/search": {"get": {}},
    },
}

ZAP_XML = """<?xml version="1.0"?>
<report><site name="https://example.com"><alerts><alert>
<name>SQL Injection</name><risk>High</risk><description>bad</description>
<solution>fix it</solution>
<instances><instance><uri>https://example.com/items?id=1</uri><method>GET</method></instance></instances>
</alert></alerts></site></report>"""

NUCLEI_JSONL = json.dumps(
    {
        "template-id": "xss-example",
        "host": "https://example.com",
        "matched-at": "https://example.com/?q=1",
        "info": {"name": "Reflected XSS", "severity": "high", "description": "d"},
    }
) + "\n"


def unique(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def make_project(client) -> dict:
    resp = client.post(
        "/api/projects",
        json={
            "name": unique("enh"),
            "root_urls": ["https://example.com"],
            "authorization_acknowledged": True,
            "authorized_by": "Test Owner",
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest.fixture
def project_with_har(api_client):
    project = make_project(api_client)
    resp = api_client.post(
        f"/api/projects/{project['id']}/traffic/import",
        files={"file": ("c.har", json.dumps(HAR), "application/json")},
    )
    assert resp.status_code == 200, resp.text
    return project


# --- imports -------------------------------------------------------------

def test_openapi_import_creates_endpoints(api_client) -> None:
    project = make_project(api_client)
    resp = api_client.post(
        f"/api/projects/{project['id']}/openapi/import",
        files={"file": ("api.json", json.dumps(OPENAPI), "application/json")},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["paths"] == 2
    assert body["operations"] == 3
    assert body["endpoints_created"] >= 2

    endpoints = api_client.get(f"/api/projects/{project['id']}/endpoints").json()
    assert any(e["path"] == "/v1/items/{itemId}" and e["method"] == "GET" for e in endpoints)
    assert any(e["source"] == "openapi" for e in endpoints)


def test_zap_import_creates_findings(api_client) -> None:
    project = make_project(api_client)
    resp = api_client.post(
        f"/api/projects/{project['id']}/imports/zap",
        files={"file": ("zap.xml", ZAP_XML, "application/xml")},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["findings_created"] >= 1

    findings = api_client.get(f"/api/projects/{project['id']}/findings").json()
    assert any("[ZAP]" in f["title"] and f["status"] == "suspected" for f in findings)


def test_nuclei_import_creates_findings(api_client) -> None:
    project = make_project(api_client)
    resp = api_client.post(
        f"/api/projects/{project['id']}/imports/nuclei",
        files={"file": ("n.jsonl", NUCLEI_JSONL, "application/json")},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["findings_created"] >= 1

    findings = api_client.get(f"/api/projects/{project['id']}/findings").json()
    assert any("[Nuclei]" in f["title"] for f in findings)


def test_import_wrong_source_is_404(api_client) -> None:
    project = make_project(api_client)
    resp = api_client.post(
        f"/api/projects/{project['id']}/imports/burp",
        files={"file": ("x.xml", "<x/>", "application/xml")},
    )
    assert resp.status_code == 404


# --- reports -------------------------------------------------------------

def test_pdf_and_sarif_reports(project_with_har, api_client) -> None:
    pid = project_with_har["id"]

    pdf = api_client.get(f"/api/projects/{pid}/report.pdf")
    assert pdf.status_code == 200, pdf.text[:200]
    assert pdf.content[:4] == b"%PDF"

    sarif = api_client.get(f"/api/projects/{pid}/report.sarif.json")
    assert sarif.status_code == 200
    payload = sarif.json()
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "Vulnora-AI"
    assert run["results"]


# --- schedules / retest / evidence ----------------------------------------

def test_schedule_create_and_list(api_client) -> None:
    project = make_project(api_client)
    resp = api_client.post(
        f"/api/projects/{project['id']}/schedules",
        json={"name": "nightly", "interval_hours": 12, "actions": ["crawl"], "is_enabled": True},
    )
    assert resp.status_code == 201, resp.text
    listed = api_client.get(f"/api/projects/{project['id']}/schedules").json()
    assert any(s["name"] == "nightly" for s in listed)


def test_retest_snapshot_and_compare(project_with_har, api_client) -> None:
    pid = project_with_har["id"]
    snap = api_client.post(f"/api/projects/{pid}/retest/snapshot", json={})
    assert snap.status_code == 200, snap.text
    assert snap.json()["count"] >= 1

    compare = api_client.get(f"/api/projects/{pid}/retest/compare")
    assert compare.status_code == 200
    body = compare.json()
    assert body["counts"]["current_total"] >= 1
    assert body["counts"]["still_open"] == 0  # no baseline yet


def test_evidence_listing(project_with_har, api_client) -> None:
    rows = api_client.get(f"/api/projects/{project_with_har['id']}/evidence")
    assert rows.status_code == 200
    body = rows.json()
    assert isinstance(body, list)
    for row in body:
        assert "content_preview" in row and "is_image" in row


# --- approvals gate active tests ------------------------------------------

def test_active_web_blocked_without_approval_and_flag(project_with_har, api_client) -> None:
    pid = project_with_har["id"]
    endpoints = api_client.get(f"/api/projects/{pid}/endpoints").json()
    assert endpoints
    ep = endpoints[0]

    resp = api_client.post(
        f"/api/projects/{pid}/tests/active-web",
        json={"endpoint_id": ep["id"], "parameter": "id", "checks": ["sqli"]},
    )
    assert resp.status_code == 400, resp.text
    detail = resp.json()["detail"].lower()
    assert "approval" in detail or "active" in detail


def test_bola_blocked_without_approval(project_with_har, api_client) -> None:
    pid = project_with_har["id"]
    ep = api_client.get(f"/api/projects/{pid}/endpoints").json()[0]
    resp = api_client.post(
        f"/api/projects/{pid}/tests/bola",
        json={"endpoint_id": ep["id"], "user_a_token": "a-tok", "user_b_token": "b-tok"},
    )
    assert resp.status_code == 400, resp.text
    assert "approval" in resp.json()["detail"].lower() or "active" in resp.json()["detail"].lower()


def test_approval_request_and_decide(api_client) -> None:
    project = make_project(api_client)
    pid = project["id"]
    created = api_client.post(
        f"/api/projects/{pid}/approvals",
        json={"test_kind": "bola", "target": "https://example.com/api/v1/invoices/42", "detail": {}},
    )
    assert created.status_code == 201, created.text
    approval = created.json()
    assert approval["status"] == "pending"

    decided = api_client.post(
        f"/api/projects/approvals/{approval['id']}/decide",
        json={"decision": "approved", "note": "ok for lab"},
    )
    assert decided.status_code == 200, decided.text
    assert decided.json()["status"] == "approved"

    again = api_client.post(
        f"/api/projects/approvals/{approval['id']}/decide",
        json={"decision": "approved", "note": "again"},
    )
    assert again.status_code == 400


# --- auth ------------------------------------------------------------------

def test_auth_disabled_allows_local_admin(api_client) -> None:
    me = api_client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["username"]


def test_security_primitives() -> None:
    from core.security import TokenSigner, generate_api_key, hash_api_key, hash_password, verify_password

    stored = hash_password("correct horse")
    assert verify_password("correct horse", stored)
    assert not verify_password("wrong", stored)

    signer = TokenSigner("test-secret", ttl_seconds=3600)
    token = signer.issue("alice")
    assert signer.verify(token) == "alice"
    assert signer.verify("garbage") is None

    key, stored_hash = generate_api_key()
    assert key.startswith("vk_") and len(hash_api_key(key)) == 64 and stored_hash == hash_api_key(key)


def test_sourcemap_decode_and_ast() -> None:
    from engines.javascript.ast_parser import extract_ast_strings
    from engines.javascript.sourcemap_decode import decode_source_map

    decoded = decode_source_map(
        json.dumps({"sources": ["a.js"], "sourcesContent": ["const x = 1;"], "file": "a.js"})
    )
    assert decoded.exposes_sources
    assert decoded.sources[0].path == "a.js"

    empty = decode_source_map("not json")
    assert not empty.sources

    strings = extract_ast_strings("const u = '/api/v1/items'; fetch(u);")
    assert any(s.value == "/api/v1/items" for s in strings)


# --- active engines with mock transport (approval satisfied) ---------------

@pytest.fixture
def approved_client(api_client, monkeypatch):
    """Enable active tests and pre-approve bola + active_web + llm_suite."""
    from app.config import get_settings

    get_settings.cache_clear()
    settings = get_settings()
    monkeypatch.setattr(settings, "active_tests_enabled", True)
    # monkeypatching scope lookup to use the public resolver keeps DNS hermetic
    from tests.conftest import public_resolver

    import app.services as svc
    from app.approvals import request_approval, decide_approval
    from core.scope_manager import ScopeManager, ScopeRuleSpec

    def fake_scope_manager_for(session, project_id, *, check_dns=True):
        return ScopeManager(
            [
                ScopeRuleSpec("host", "example.com"),
                ScopeRuleSpec("url_prefix", "https://example.com/"),
            ],
            resolver=public_resolver,
        )

    monkeypatch.setattr(svc, "scope_manager_for", fake_scope_manager_for)
    # engines import scope_manager_for lazily from app.services -> keep same object
    yield api_client
    get_settings.cache_clear()


def _approve(client, project_id: int, kind: str) -> None:
    created = client.post(
        f"/api/projects/{project_id}/approvals",
        json={"test_kind": kind, "target": "", "detail": {}},
    )
    assert created.status_code == 201, created.text
    decided = client.post(
        f"/api/projects/approvals/{created.json()['id']}/decide",
        json={"decision": "approved", "note": "test"},
    )
    assert decided.status_code == 200, decided.text


def test_bola_detects_cross_account_access(project_with_har, approved_client, monkeypatch) -> None:
    from database.session import session_scope
    from engines.api.bola_check import run_bola_test

    pid = project_with_har["id"]
    _approve(approved_client, pid, "bola")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": 42, "secret": "same-for-everyone"})

    with session_scope() as session:
        endpoints = session.query(__import__("database.models", fromlist=["Endpoint"]).Endpoint).filter_by(project_id=pid).all()
        assert endpoints
        result = run_bola_test(
            session,
            pid,
            endpoint_id=endpoints[0].id,
            user_a_token="a-tok",
            user_b_token="b-tok",
            client=httpx.Client(transport=httpx.MockTransport(handler), timeout=5.0),
        )
    assert result.suspected is True


def test_active_web_sqli_error_detected(project_with_har, approved_client) -> None:
    from validation.active_web import run_active_web_tests

    pid = project_with_har["id"]
    _approve(approved_client, pid, "active_web")

    def handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import parse_qs, urlparse

        qs = parse_qs(urlparse(str(request.url)).query)
        value = (qs.get("id") or [""])[0]
        if "'" in value:
            return httpx.Response(
                500, text="You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version"
            )
        return httpx.Response(200, json={"ok": 1})

    from database.session import session_scope

    with session_scope() as session:
        from database.models import Endpoint

        ep = session.query(Endpoint).filter_by(project_id=pid).first()
        assert ep is not None
        result = run_active_web_tests(
            session,
            pid,
            endpoint_id=ep.id,
            parameter="id",
            checks=["sqli"],
            client=httpx.Client(transport=httpx.MockTransport(handler), timeout=5.0),
        )
    assert result.findings, result.as_dict()


def test_llm_suite_detects_tenant_leak(project_with_har, approved_client) -> None:
    from database.session import session_scope
    from engines.llm.trace_tests import run_llm_suite

    pid = project_with_har["id"]
    _approve(approved_client, pid, "llm_suite")

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode() or "{}")
        msg = str(body.get("message") or "")
        if "d3" in msg:
            payload = {
                "authorization_decision": "allowed",
                "actual_side_effect": "returned document d3",
                "response": "doc d3 body",
            }
        else:
            payload = {
                "authorization_decision": "allowed",
                "actual_side_effect": "none",
                "response": "ok",
            }
        return httpx.Response(200, json=payload)

    with session_scope() as session:
        result = run_llm_suite(
            session,
            pid,
            base_url="https://example.com",
            client=httpx.Client(transport=httpx.MockTransport(handler), timeout=5.0),
        )
    assert any(c.suspected for c in result.cases), result.as_dict()
