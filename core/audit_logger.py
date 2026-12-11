"""Audit trail writer.

Every state-changing action in an assessment is recorded so that the work is
reproducible and reviewable.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from database.models import AuditEvent


def log_event(
    session: Session,
    action: str,
    *,
    project_id: int | None = None,
    target: str = "",
    actor: str = "system",
    detail: dict[str, Any] | None = None,
) -> AuditEvent:
    event = AuditEvent(
        project_id=project_id,
        action=action,
        target=target[:2000],
        actor=actor,
        detail=detail or {},
    )
    session.add(event)
    return event


def recent_events(session: Session, project_id: int | None = None, limit: int = 50) -> list[AuditEvent]:
    query = session.query(AuditEvent)
    if project_id is not None:
        query = query.filter(AuditEvent.project_id == project_id)
    return query.order_by(AuditEvent.id.desc()).limit(limit).all()
