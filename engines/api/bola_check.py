"""Multi-account BOLA/BFLA check.

Sends the same request with user A's credentials and user B's credentials.
If B's response looks identical to A's (same status and same body), the
object may be accessible to a user who should not see it. Evidence is
redacted; tokens are never written to disk.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

import httpx

from app.config import get_settings
from app.services import ServiceError, _project, record_endpoint, upsert_finding
from core.audit_logger import log_event
from database.models import Endpoint


@dataclass
class BolaResult:
    endpoint_id: int
    path: str = ""
    method: str = ""
    a_status: int = 0
    b_status: int = 0
    suspected: bool = False
    detail: str = ""
    body_hash: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "path": self.path,
            "method": self.method,
            "a_status": self.a_status,
            "b_status": self.b_status,
            "suspected": self.suspected,
            "detail": self.detail,
            "body_hash": self.body_hash,
        }


def _headers(token: str, extra: dict[str, str] | None) -> dict[str, str]:
    headers = dict(extra or {})
    if token:
        headers.setdefault("Authorization", f"Bearer {token}")
    return headers


def run_bola_test(
    session,
    project_id: int,
    *,
    endpoint_id: int,
    user_a_token: str = "",
    user_b_token: str = "",
    a_headers: dict[str, str] | None = None,
    b_headers: dict[str, str] | None = None,
    client: httpx.Client | None = None,
    actor: str = "analyst",
) -> BolaResult:
    project = _project(session, project_id)
    endpoint = session.get(Endpoint, endpoint_id)
    if endpoint is None or endpoint.project_id != project_id:
        raise ServiceError("endpoint not found for this project")

    target = endpoint.full_url or ""
    if not target:
        roots = project.root_urls or []
        base = roots[0] if roots else ""
        target = (base.rstrip("/") + "/" + endpoint.path.lstrip("/")) if base else endpoint.path

    from app.approvals import mark_approval_used, require_active_test_allowed
    from app.services import scope_manager_for

    approval = require_active_test_allowed(session, project_id, "bola")
    scope = scope_manager_for(session, project_id, check_dns=True)
    decision = scope.evaluate(target, "GET")
    if not decision.allowed:
        raise ServiceError(f"target out of scope: {decision.reason}")

    settings = get_settings()
    method = (endpoint.method or "GET").upper()
    if method not in ("GET", "HEAD"):
        method = "GET"

    owns = client is None
    client = client or httpx.Client(timeout=settings.active_test_timeout_seconds, follow_redirects=False)
    try:
        resp_a = client.request(method, target, headers=_headers(user_a_token, a_headers))
        resp_b = client.request(method, target, headers=_headers(user_b_token, b_headers))
    finally:
        if owns:
            client.close()

    body_a = resp_a.content or b""
    body_b = resp_b.content or b""
    same_status = resp_a.status_code == resp_b.status_code
    same_body = hashlib.sha256(body_a).hexdigest() == hashlib.sha256(body_b).hexdigest()
    both_ok = 200 <= resp_a.status_code < 300 and 200 <= resp_b.status_code < 300
    suspected = bool(both_ok and same_status and same_body and len(body_a) > 0)

    result = BolaResult(
        endpoint_id=endpoint_id,
        path=endpoint.path,
        method=method,
        a_status=resp_a.status_code,
        b_status=resp_b.status_code,
        suspected=suspected,
        body_hash=hashlib.sha256(body_a).hexdigest()[:16] if body_a else "",
        detail=(
            "User B received the same successful response as user A. "
            "Possible broken object-level authorization (BOLA)."
            if suspected
            else "No identical successful response for user B. "
            "This does not prove the endpoint is safe."
        ),
    )

    # Redacted evidence only: status codes and body lengths, never tokens/bodies.
    evidence = {
        "test": "bola",
        "endpoint": target,
        "method": method,
        "a_status": resp_a.status_code,
        "b_status": resp_b.status_code,
        "a_body_bytes": len(body_a),
        "b_body_bytes": len(body_b),
        "same_body": same_body,
        "body_sha256_prefix": result.body_hash,
    }
    if suspected:
        upsert_finding(
            session,
            project_id,
            title=f"Possible BOLA: {method} {endpoint.path} accessible to second account",
            category="Broken object-level authorization",
            endpoint=target[:1000],
            method=method,
            severity="High",
            confidence=0.7,
            description=(
                "The same successful response was returned to two different accounts. "
                "Confirm with object IDs that belong to user A only before reporting."
            ),
            remediation="Enforce per-object ownership checks on the server for every request.",
            reproduction_steps=[
                "Create accounts A and B with known object IDs.",
                "Request the endpoint with A's credentials; note the response.",
                "Repeat with B's credentials and compare.",
            ],
            evidence_payload=evidence,
            source="active",
            status="needs_validation",
        )
    record_endpoint(
        session,
        project_id,
        method=method,
        path=endpoint.path,
        full_url=target,
        source="bola",
        confidence=1.0,
    )
    log_event(
        session,
        "bola.tested",
        project_id=project_id,
        target=target,
        actor=actor,
        detail={"suspected": suspected, "a_status": resp_a.status_code, "b_status": resp_b.status_code},
    )
    session.commit()
    mark_approval_used(session, approval, actor=actor)
    return result
