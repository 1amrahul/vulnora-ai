"""Approval workflow for active tests.

An active test may run only when all of these are true:

1. ``active_tests_enabled`` is true in settings.
2. An ``Approval`` row exists for the exact test kind.
3. The row is ``approved``, not expired, and not used yet.

Approving is a separate human action (``POST /api/approvals/{id}/decide``).
The model can never approve. Once used, an approval is spent.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.config import get_settings
from app.services import ServiceError, _project
from core.audit_logger import log_event
from database.models import Approval

APPROVABLE_KINDS = ("active_web", "bola", "llm_suite")


def request_approval(
    session: Session,
    project_id: int,
    *,
    test_kind: str,
    target: str = "",
    requested_by: str = "analyst",
    detail: dict | None = None,
) -> Approval:
    _project(session, project_id)
    if test_kind not in APPROVABLE_KINDS:
        raise ServiceError(f"unknown test kind: {test_kind}")
    approval = Approval(
        project_id=project_id,
        test_kind=test_kind,
        target=(target or "")[:2000],
        status="pending",
        requested_by=requested_by,
        detail=detail or {},
    )
    session.add(approval)
    session.flush()
    log_event(
        session,
        "approval.requested",
        project_id=project_id,
        target=str(approval.id),
        actor=requested_by,
        detail={"test_kind": test_kind, "target": approval.target},
    )
    session.commit()
    return approval


def decide_approval(
    session: Session,
    approval_id: int,
    *,
    decision: str,
    decided_by: str,
    note: str = "",
) -> Approval:
    approval = session.get(Approval, approval_id)
    if approval is None:
        raise ServiceError("approval not found")
    if approval.status != "pending":
        raise ServiceError(f"approval is {approval.status}, not pending")
    if decision not in ("approved", "rejected"):
        raise ServiceError("decision must be approved or rejected")
    now = datetime.now(timezone.utc)
    approval.status = decision
    approval.decided_by = decided_by
    approval.decided_at = now
    if decision == "approved":
        approval.expires_at = now + timedelta(hours=get_settings().approval_ttl_hours)
    detail = dict(approval.detail or {})
    if note:
        detail["decision_note"] = note
    approval.detail = detail
    log_event(
        session,
        "approval.decided",
        project_id=approval.project_id,
        target=str(approval.id),
        actor=decided_by,
        detail={"status": decision, "test_kind": approval.test_kind},
    )
    session.commit()
    return approval


def get_approval(session: Session, approval_id: int) -> Approval:
    approval = session.get(Approval, approval_id)
    if approval is None:
        raise ServiceError("approval not found")
    return approval


def list_approvals(session: Session, project_id: int) -> list[Approval]:
    return (
        session.query(Approval)
        .filter(Approval.project_id == project_id)
        .order_by(Approval.id.desc())
        .all()
    )


def require_active_test_allowed(session: Session, project_id: int, test_kind: str) -> Approval:
    """Return the approved row, or raise. This is the only gate for active tests."""
    settings = get_settings()
    if not settings.active_tests_enabled:
        raise ServiceError(
            "active tests are disabled (VULNORA_ACTIVE_TESTS_ENABLED=false)"
        )
    now = datetime.now(timezone.utc)
    rows = (
        session.query(Approval)
        .filter(
            Approval.project_id == project_id,
            Approval.test_kind == test_kind,
            Approval.status == "approved",
        )
        .order_by(Approval.id.desc())
        .all()
    )
    for row in rows:
        if row.expires_at is not None:
            expires = row.expires_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires < now:
                row.status = "expired"
                continue
        return row
    session.commit()
    raise ServiceError(
        f"no approved, unexpired '{test_kind}' approval for this project"
    )


def mark_approval_used(session: Session, approval: Approval, actor: str = "system") -> None:
    approval.status = "used"
    approval.used_at = datetime.now(timezone.utc)
    log_event(
        session,
        "approval.used",
        project_id=approval.project_id,
        target=str(approval.id),
        actor=actor,
        detail={"test_kind": approval.test_kind},
    )
    session.commit()
