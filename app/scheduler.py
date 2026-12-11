"""In-process scheduler: run due schedules every minute in a daemon thread.

Each run queues the configured actions (crawl / passive checks / javascript),
then compares findings against the previous snapshot and builds one alert line
when a new High or Critical finding appears.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.config import get_settings
from app.services import finding_key, run_passive_checks, start_crawl
from core.audit_logger import log_event
from database.models import ScanSnapshot, Schedule
from database.session import session_scope

logger = logging.getLogger(__name__)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def queue_due_schedules(session: Session) -> list[Schedule]:
    """Queue every enabled schedule whose next run is due. Returns queued rows."""
    now = _utcnow()
    queued: list[Schedule] = []
    rows = (
        session.query(Schedule)
        .filter(Schedule.is_enabled.is_(True))
        .order_by(Schedule.id)
        .all()
    )
    for row in rows:
        nxt = _as_aware(row.next_run_at)
        if nxt is not None and nxt > now:
            continue
        last_job_id: int | None = None
        for action in row.actions or []:
            if action == "crawl":
                job = start_crawl(session, row.project_id)
                last_job_id = job.id
            elif action == "passive_checks":
                run_passive_checks(session, row.project_id)
            elif action == "javascript":
                from app.services import analyze_project_javascript

                analyze_project_javascript(session, row.project_id)
            else:
                logger.warning("unknown schedule action %s", action)
        alert = _snapshot_and_alert(session, row.project_id)
        row.last_alert = alert
        row.last_job_id = last_job_id
        row.last_run_at = now
        row.next_run_at = now + timedelta(hours=row.interval_hours)
        log_event(
            session,
            "schedule.ran",
            project_id=row.project_id,
            target=row.name or str(row.id),
            actor="scheduler",
            detail={"actions": row.actions, "alert": alert},
        )
        session.commit()
        queued.append(row)
    return queued


def _snapshot_and_alert(session: Session, project_id: int) -> str:
    from database.models import Finding

    findings = session.query(Finding).filter(Finding.project_id == project_id).all()
    current_keys = {finding_key(f) for f in findings}
    previous = (
        session.query(ScanSnapshot)
        .filter(ScanSnapshot.project_id == project_id)
        .order_by(ScanSnapshot.id.desc())
        .first()
    )
    previous_keys = set(previous.finding_keys or []) if previous else set()
    new_keys = current_keys - previous_keys

    session.add(
        ScanSnapshot(
            project_id=project_id,
            label="scheduled",
            finding_keys=sorted(current_keys),
        )
    )
    session.flush()

    new_high = [
        f for f in findings if finding_key(f) in new_keys and f.severity in ("High", "Critical")
    ]
    if new_high:
        return ", ".join(
            f"NEW {f.severity}: {f.title} ({f.endpoint})" for f in new_high[:10]
        )
    if new_keys and previous is not None:
        return f"{len(new_keys)} new finding(s), none High/Critical"
    return ""


def _loop() -> None:
    while True:
        try:
            if get_settings().scheduler_enabled:
                with session_scope() as session:
                    queue_due_schedules(session)
        except Exception:  # noqa: BLE001 - scheduler must not die on one bad row
            logger.exception("scheduler tick failed")
        time.sleep(60)


_started = False
_lock = threading.Lock()


def start_scheduler() -> None:
    global _started
    with _lock:
        if _started:
            return
        _started = True
    thread = threading.Thread(target=_loop, name="vulnora-scheduler", daemon=True)
    thread.start()
