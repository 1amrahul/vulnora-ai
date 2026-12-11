"""Approved active web tests: SQLi error-based, reflected XSS, SSRF canary.

Hard rules:
- Requires `active_tests_enabled` + an approved `active_web` Approval row.
- Target must pass scope evaluation (including DNS policy).
- Payloads are benign markers. No data is extracted, nothing is dropped.
- State-changing targets need explicit `allow_state_change=True`.
- Tokens/bodies are never stored; only hashes and short excerpts.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.config import get_settings
from app.services import ServiceError, _project, upsert_finding
from core.audit_logger import log_event
from database.models import Endpoint

SQLI_PAYLOADS = ["'", "'\"", "')", "1' AND '1'='2"]
SQLI_ERROR = re.compile(
    r"(SQL syntax|mysql_fetch|ORA-\d+|PostgreSQL.*ERROR|SQLite/JDBCDriver|"
    r"sqlite3\.OperationalError|syntax error at or near|unclosed quotation)",
    re.IGNORECASE,
)
XSS_MARKER = "vulnora" + uuid.uuid4().hex[:8]
XSS_PAYLOAD = f"<svg onload=alert(1)><!--{XSS_MARKER}-->"


@dataclass
class ActiveWebResult:
    checks_run: list[str] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"checks_run": self.checks_run, "findings": self.findings, "detail": self.detail}


def _split_target(endpoint: Endpoint | None, url: str, project) -> tuple[str, str]:
    if endpoint is not None and endpoint.full_url:
        return endpoint.full_url, (endpoint.method or "GET").upper()
    if url:
        return url, (endpoint.method if endpoint else "GET") or "GET"
    if endpoint is not None:
        roots = project.root_urls or []
        base = roots[0] if roots else ""
        joined = (base.rstrip("/") + "/" + endpoint.path.lstrip("/")) if base else endpoint.path
        return joined, (endpoint.method or "GET").upper()
    return "", "GET"


def _inject(url: str, parameter: str, value: str, field: str | None) -> tuple[str, dict[str, str]]:
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    if field == "header":
        return url, {parameter: value}
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if field == "form":
        query[parameter] = value
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", parts.fragment)), query
    query[parameter] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment)), {}


def run_active_web_tests(
    session,
    project_id: int,
    *,
    endpoint_id: int | None = None,
    url: str = "",
    parameter: str = "",
    field: str | None = None,
    checks: list[str] | None = None,
    allow_state_change: bool = False,
    client: httpx.Client | None = None,
    actor: str = "analyst",
) -> ActiveWebResult:
    project = _project(session, project_id)
    endpoint = session.get(Endpoint, endpoint_id) if endpoint_id else None
    if endpoint is not None and endpoint.project_id != project_id:
        raise ServiceError("endpoint not found for this project")
    target, method = _split_target(endpoint, url, project)
    if not target:
        raise ServiceError("no target URL; pass url or an endpoint with a full URL")
    if method not in ("GET", "HEAD") and not allow_state_change:
        raise ServiceError(
            f"method {method} can change state; pass allow_state_change=true only with written approval"
        )
    if not parameter:
        params = (endpoint.parameters if endpoint else []) or []
        for p in params:
            if isinstance(p, dict) and p.get("name"):
                parameter = str(p["name"])
                break
    if not parameter:
        raise ServiceError("no parameter to test; pass parameter=")

    checks = [c.lower() for c in (checks or ["sqli", "xss", "ssrf"])]
    unknown = [c for c in checks if c not in ("sqli", "xss", "ssrf")]
    if unknown:
        raise ServiceError(f"unknown checks: {', '.join(unknown)}")

    from app.approvals import mark_approval_used, require_active_test_allowed
    from app.services import scope_manager_for

    approval = require_active_test_allowed(session, project_id, "active_web")
    scope = scope_manager_for(session, project_id, check_dns=True)
    probe_url = target if field == "header" else _inject(target, parameter, "'1", field)[0]
    decision = scope.evaluate(probe_url, "GET")
    if not decision.allowed:
        raise ServiceError(f"target out of scope: {decision.reason}")

    settings = get_settings()
    owns = client is None
    client = client or httpx.Client(timeout=settings.active_test_timeout_seconds, follow_redirects=False)
    result = ActiveWebResult()

    def _request(test_url: str, extra_headers: dict[str, str] | None = None, form: dict[str, str] | None = None):
        headers = dict(extra_headers or {})
        if form:
            return client.request("POST", test_url, data=form, headers=headers)
        return client.request("GET", test_url, headers=headers)

    try:
        # --- SQLi: error-based only -------------------------------------
        if "sqli" in checks:
            result.checks_run.append("sqli")
            baseline_url, form0 = _inject(target, parameter, "1", field)
            base = _request(baseline_url, form=form0 or None)
            matched: list[str] = []
            for payload in SQLI_PAYLOADS:
                inj_url, form = _inject(target, parameter, payload, field)
                resp = _request(inj_url, form=form or None)
                body = (resp.text or "")[:8000]
                if SQLI_ERROR.search(body) and not SQLI_ERROR.search((base.text or "")[:8000]):
                    matched.append(payload)
                    break
            if matched:
                title = f"Possible SQL injection (error-based): {parameter} on {target[:120]}"
                upsert_finding(
                    session, project_id,
                    title=title, category="SQL injection", endpoint=target[:1000], method="GET",
                    severity="High", confidence=0.75,
                    description="An error-based SQL payload produced a database error that the baseline request did not. No data was extracted.",
                    remediation="Use parameterized queries everywhere; never concatenate input into SQL.",
                    reproduction_steps=[f"GET {target} with {parameter}={matched[0]!r}", "Compare with the baseline value 1."],
                    evidence_payload={"check": "sqli_error_based", "payload": matched[0], "baseline_status": base.status_code},
                    source="active", status="needs_validation",
                )
                result.findings.append({"check": "sqli", "severity": "High", "endpoint": target})

        # --- Reflected XSS ----------------------------------------------
        if "xss" in checks:
            result.checks_run.append("xss")
            inj_url, form = _inject(target, parameter, XSS_PAYLOAD, field)
            resp = _request(inj_url, form=form or None)
            body = resp.text or ""
            reflected_raw = XSS_PAYLOAD in body
            if reflected_raw:
                upsert_finding(
                    session, project_id,
                    title=f"Possible reflected XSS: {parameter} on {target[:120]}",
                    category="Cross-site scripting", endpoint=target[:1000], method="GET",
                    severity="High", confidence=0.7,
                    description="The test payload was reflected unencoded in the response. Confirm in a browser that it executes.",
                    remediation="Encode output by context and set a strict Content-Security-Policy.",
                    reproduction_steps=[f"GET {target} with {parameter}={XSS_PAYLOAD!r}"],
                    evidence_payload={"check": "xss_reflected", "marker": XSS_MARKER, "status": resp.status_code},
                    source="active", status="needs_validation",
                )
                result.findings.append({"check": "xss", "severity": "High", "endpoint": target})

        # --- SSRF canary -------------------------------------------------
        if "ssrf" in checks:
            result.checks_run.append("ssrf")
            canary = f"https://example.com/vulnora-canary-{uuid.uuid4().hex[:12]}"
            inj_url, form = _inject(target, parameter, canary, field)
            resp = _request(inj_url, form=form or None)
            body = (resp.text or "")[:8000]
            # A server that fetches the canary often echoes timing/status anomalies.
            # We only flag when the response itself references the canary host fetch.
            if "vulnora-canary" in body.lower():
                upsert_finding(
                    session, project_id,
                    title=f"Possible SSRF: {parameter} on {target[:120]}",
                    category="Server-side request forgery", endpoint=target[:1000], method="GET",
                    severity="High", confidence=0.5,
                    description="The response referenced the internal canary URL. Confirm with a controlled callback server you own.",
                    remediation="Allowlist egress destinations; block private/link-local/metadata addresses.",
                    evidence_payload={"check": "ssrf_canary", "canary_host": "example.com", "status": resp.status_code},
                    source="active", status="needs_validation",
                )
                result.findings.append({"check": "ssrf", "severity": "High", "endpoint": target})
    finally:
        if owns:
            client.close()

    log_event(
        session, "active_web.tested", project_id=project_id, target=target[:2000], actor=actor,
        detail={"checks": result.checks_run, "findings": len(result.findings), "parameter": parameter},
    )
    session.commit()
    mark_approval_used(session, approval, actor=actor)
    result.detail = f"Ran {', '.join(result.checks_run)} on {parameter}; {len(result.findings)} candidate finding(s)."
    return result
