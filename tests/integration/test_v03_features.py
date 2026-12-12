"""v0.3 tests: security headers, login limiter, pagination, migration."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from sqlalchemy import create_engine, inspect

from app.config import get_settings
from core.login_limiter import LoginLimiter, login_limiter

ROOT = Path(__file__).resolve().parents[2]
MIGRATION = ROOT / "database" / "migrations" / "versions" / "0001_baseline.py"


def _make_project(client, name="v03 project"):
    resp = client.post(
        "/api/projects",
        json={
            "name": name,
            "root_urls": ["https://example.com/"],
            "authorization_acknowledged": True,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def test_security_headers_present(api_client):
    resp = api_client.get("/health")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    assert "frame-ancestors 'none'" in resp.headers.get("Content-Security-Policy", "")
    assert resp.headers.get("Cache-Control") == "no-store"
    assert resp.headers.get("X-Request-ID")


def test_request_id_echoed(api_client):
    resp = api_client.get("/health", headers={"X-Request-ID": "req-test-123"})
    assert resp.headers.get("X-Request-ID") == "req-test-123"


def test_health_shape(api_client):
    payload = api_client.get("/health").json()
    assert payload["version"] == "0.3.0"
    assert payload["service"] == "vulnora-ai"
    assert "kill_switch" in payload


def test_findings_pagination_and_count(api_client):
    from database.session import SessionLocal
    from database.models import Finding

    project_id = _make_project(api_client, "pagination project")
    session = SessionLocal()
    for i in range(5):
        session.add(
            Finding(
                project_id=project_id,
                title=f"finding {i}",
                category="test",
                endpoint="https://example.com/x",
                severity="Low",
                status="suspected",
            )
        )
    session.commit()
    session.close()

    all_rows = api_client.get(f"/api/projects/{project_id}/findings").json()
    assert len(all_rows) == 5

    page = api_client.get(f"/api/projects/{project_id}/findings?limit=2&offset=0").json()
    assert len(page) == 2
    page2 = api_client.get(f"/api/projects/{project_id}/findings?limit=2&offset=2").json()
    assert len(page2) == 2
    assert page[0]["id"] != page2[0]["id"]

    count = api_client.get(f"/api/projects/{project_id}/findings/count").json()
    assert count == {"project_id": project_id, "count": 5}


def test_findings_limit_bounds(api_client):
    project_id = _make_project(api_client, "bounds project")
    resp = api_client.get(f"/api/projects/{project_id}/findings?limit=5000")
    assert resp.status_code == 422
    resp = api_client.get(f"/api/projects/{project_id}/findings?offset=-1")
    assert resp.status_code == 422


def test_login_limiter_blocks_after_max_attempts():
    limiter = LoginLimiter(max_attempts=3, window_seconds=900)
    for _ in range(3):
        assert not limiter.is_blocked("10.0.0.9", "alice")
        limiter.record_failure("10.0.0.9", "alice")
    assert limiter.is_blocked("10.0.0.9", "alice")
    assert not limiter.is_blocked("10.0.0.10", "alice")
    assert not limiter.is_blocked("10.0.0.9", "bob")
    limiter.record_success("10.0.0.9", "alice")
    assert not limiter.is_blocked("10.0.0.9", "alice")


def test_login_route_rate_limits_when_auth_on(api_client, monkeypatch):
    get_settings.cache_clear()
    monkeypatch.setenv("VULNORA_AUTH_ENABLED", "true")
    login_limiter.clear()
    monkeypatch.setattr(login_limiter, "max_attempts", 2)
    monkeypatch.setattr(login_limiter, "window_seconds", 900)
    try:
        for _ in range(2):
            resp = api_client.post(
                "/api/auth/login", json={"username": "nope", "password": "bad"}
            )
            assert resp.status_code == 401, resp.text
        resp = api_client.post(
            "/api/auth/login", json={"username": "nope", "password": "bad"}
        )
        assert resp.status_code == 429, resp.text
    finally:
        login_limiter.clear()
        get_settings.cache_clear()


def test_baseline_migration_creates_all_tables(tmp_path):
    spec = importlib.util.spec_from_file_location("baseline_0001", MIGRATION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    db_path = tmp_path / "migrated.db"
    url = f"sqlite:///{db_path.as_posix()}"
    engine = create_engine(url)

    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    with engine.begin() as conn:
        ctx = MigrationContext.configure(conn)
        ops = Operations(ctx)
        module.op = ops
        module.upgrade()

    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    expected = {
        "projects", "scope_rules", "crawl_jobs", "pages", "assets", "endpoints",
        "http_transactions", "findings", "evidence", "audit_events", "reports",
        "users", "api_keys", "approvals", "schedules", "scan_snapshots",
    }
    assert expected.issubset(tables)

    from database.models import Base

    for table_name, table in Base.metadata.tables.items():
        migrated_cols = {c["name"] for c in inspector.get_columns(table_name)}
        model_cols = set(table.columns.keys())
        assert migrated_cols == model_cols, f"column mismatch on {table_name}"
