"""Enhancement services: source-map decode, OpenAPI/ZAP/Nuclei import,
browser crawl, BOLA/active/LLM checks, schedules, retest, evidence listing.

Kept separate from `services.py` so the original workflow stays intact.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.config import get_settings
from app.services import (
    ServiceError,
    _project,
    analyze_stored_assets,
    finding_key,
    record_endpoint,
    run_passive_checks,
    upsert_finding,
)
from core.audit_logger import log_event
from core.evidence_manager import save_json_artifact
from core.job_manager import job_manager
from core.scope_manager import ScopeManager
from core.url_policy import path_of
from crawler.crawler import CrawlLimits
from database.models import Asset, CrawlJob, Finding, Project

logger = logging.getLogger(__name__)


def decode_asset_source_maps(session: Session, project_id: int, *, limit: int = 25) -> dict[str, Any]:
    from urllib.parse import urljoin

    from crawler.fetcher import SafeFetcher
    from engines.javascript.sourcemaps import find_source_maps
    from engines.javascript.sourcemap_decode import decode_source_map

    project = _project(session, project_id)
    scope = ScopeManager.from_project(project)
    settings = get_settings()
    assets = (
        session.query(Asset)
        .filter(Asset.project_id == project_id, Asset.kind.in_(["script", "inline"]))
        .order_by(Asset.id.desc())
        .limit(limit)
        .all()
    )
    decoded_count = 0
    findings = 0
    skipped: list[dict[str, str]] = []
    with SafeFetcher(scope, timeout=settings.request_timeout_seconds) as fetcher:
        for asset in assets:
            if "#inline-" in asset.url:
                continue
            fetched = fetcher.fetch(asset.url, "GET")
            if fetched.error:
                skipped.append({"url": asset.url, "reason": fetched.error})
                continue
            refs = find_source_maps(fetched.text or "")
            for ref in refs:
                map_text = ""
                map_url = ref.reference
                if ref.inline:
                    comma = ref.reference.find(",")
                    if comma >= 0:
                        import base64 as _b64

                        try:
                            map_text = _b64.b64decode(ref.reference[comma + 1 :]).decode(
                                "utf-8", errors="replace"
                            )
                        except Exception:
                            skipped.append({"url": asset.url, "reason": "inline source map decode failed"})
                            continue
                else:
                    candidate = urljoin(asset.url, ref.reference)
                    if not scope.evaluate(candidate, "GET").allowed:
                        skipped.append({"url": candidate, "reason": "source map out of scope"})
                        continue
                    map_fetch = fetcher.fetch(candidate, "GET")
                    if map_fetch.error:
                        skipped.append({"url": candidate, "reason": map_fetch.error})
                        continue
                    map_text = map_fetch.text or ""
                    map_url = candidate
                decoded = decode_source_map(map_text)
                if not decoded.sources:
                    continue
                decoded_count += 1
                save_json_artifact(project_id, f"sourcemap_{asset.id}", decoded.as_dict())
                if decoded.exposes_sources:
                    findings += 1
                    upsert_finding(
                        session,
                        project_id,
                        title="Source map exposes original source code",
                        category="JavaScript information disclosure",
                        endpoint=asset.url[:1000],
                        method="GET",
                        severity="Medium",
                        confidence=0.9,
                        description=(
                            f"The source map at {map_url} contains sourcesContent for "
                            f"{len(decoded.sources)} file(s). Original source is readable."
                        ),
                        remediation="Do not ship source maps to production, or restrict access to them.",
                        evidence_payload={"source_map": map_url, "decoded": decoded.as_dict()},
                        source="javascript",
                    )
    session.commit()
    return {"decoded": decoded_count, "findings_created": findings, "skipped": skipped}


def import_openapi_spec(session: Session, project_id: int, text: str) -> dict[str, Any]:
    from engines.api.openapi_import import import_openapi

    _project(session, project_id)
    result = import_openapi(session, project_id, text)
    log_event(session, "openapi.imported", project_id=project_id, detail=result.as_dict())
    session.commit()
    return result.as_dict()


def import_external_report(session: Session, project_id: int, source: str, text: str) -> dict[str, Any]:
    _project(session, project_id)
    source = (source or "").lower().strip()
    if source == "zap":
        from integrations.zap.importer import import_zap_report

        result = import_zap_report(session, project_id, text)
    elif source == "nuclei":
        from integrations.nuclei.importer import import_nuclei_report

        result = import_nuclei_report(session, project_id, text)
    else:
        raise ServiceError("source must be 'zap' or 'nuclei'")
    log_event(session, f"{source}.imported", project_id=project_id, detail=result.as_dict())
    session.commit()
    return result.as_dict()


def start_browser_crawl(
    session: Session,
    project_id: int,
    *,
    max_pages: int | None = None,
    wait_ms: int | None = None,
    actor: str = "analyst",
) -> dict[str, Any]:
    settings = get_settings()
    if not settings.browser_crawl_enabled:
        raise ServiceError("browser crawl is disabled (VULNORA_BROWSER_CRAWL_ENABLED=false)")
    project = _project(session, project_id)
    job = CrawlJob(
        project_id=project.id,
        status="queued",
        config={"roots": project.root_urls, "browser": True, "max_pages": max_pages, "wait_ms": wait_ms},
        stats={},
    )
    session.add(job)
    session.flush()
    job_id = job.id
    session.commit()
    job_manager.start(job_id, run_browser_crawl_job, job_id, max_pages or 20, wait_ms or 800)
    log_event(session, "browser_crawl.queued", project_id=project_id, target=str(job_id), actor=actor)
    session.commit()
    return {"job_id": job_id, "status": "queued"}


def run_browser_crawl_job(job_id: int, max_pages: int = 20, wait_ms: int = 800, *, stop_event=None) -> None:
    from crawler.browser_crawler import crawl_with_browser
    from database.session import session_scope

    with session_scope() as session:
        job = session.get(CrawlJob, job_id)
        if job is None:
            return
        project = session.get(Project, job.project_id)
        if project is None:
            job.status = "failed"
            job.error = "project missing"
            session.commit()
            return
        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        session.commit()
        from app.services import DbCrawlStore

        store = DbCrawlStore(session, project.id, job.id)
        settings = get_settings()
        try:
            scope = ScopeManager.from_project(project)
            limits = CrawlLimits(max_pages=max_pages, max_depth=2, max_assets=settings.max_assets_per_job)
            result = crawl_with_browser(
                scope,
                list(project.root_urls or []),
                store,
                project.id,
                limits=limits,
                wait_ms=wait_ms,
                timeout_seconds=settings.browser_timeout_seconds,
                stop_event=stop_event,
            )
            endpoints_from_assets = analyze_stored_assets(session, project.id, store.asset_contents)
            findings = run_passive_checks(session, project.id)
            for url in result.network_urls:
                path = path_of(url)
                if path and path != "/":
                    record_endpoint(
                        session,
                        project.id,
                        method="GET",
                        path=path[:1000],
                        full_url=url[:2000],
                        source="browser",
                        confidence=0.7,
                    )
            session.commit()
            job.stats = {
                **result.as_dict(),
                "javascript_endpoint_candidates": endpoints_from_assets,
                "findings_created": findings,
            }
            job.status = "stopped" if result.stopped else "completed"
            job.finished_at = datetime.now(timezone.utc)
            log_event(
                session,
                "browser_crawl.finished",
                project_id=project.id,
                target=f"job {job_id}",
                detail=job.stats,
            )
            session.commit()
        except Exception as exc:  # noqa: BLE001
            logger.exception("browser crawl job %s failed", job_id)
            job.status = "failed"
            job.error = f"{exc.__class__.__name__}: {exc}"
            job.finished_at = datetime.now(timezone.utc)
            session.commit()


def run_bola_check(session: Session, project_id: int, payload: dict[str, Any], *, actor: str = "analyst") -> dict[str, Any]:
    from engines.api.bola_check import run_bola_test

    result = run_bola_test(
        session,
        project_id,
        endpoint_id=int(payload.get("endpoint_id") or 0),
        user_a_token=str(payload.get("user_a_token") or ""),
        user_b_token=str(payload.get("user_b_token") or ""),
        a_headers=payload.get("a_headers") or {},
        b_headers=payload.get("b_headers") or {},
        actor=actor,
    )
    return result.as_dict()


def run_active_web_check(session: Session, project_id: int, payload: dict[str, Any], *, actor: str = "analyst") -> dict[str, Any]:
    from validation.active_web import run_active_web_tests

    result = run_active_web_tests(
        session,
        project_id,
        endpoint_id=payload.get("endpoint_id"),
        url=str(payload.get("url") or ""),
        parameter=str(payload.get("parameter") or ""),
        field=payload.get("field"),
        checks=payload.get("checks") or ["sqli", "xss", "ssrf"],
        allow_state_change=bool(payload.get("allow_state_change")),
        actor=actor,
    )
    return result.as_dict()


def run_llm_suite_check(session: Session, project_id: int, payload: dict[str, Any], *, actor: str = "analyst") -> dict[str, Any]:
    from engines.llm.trace_tests import run_llm_suite

    result = run_llm_suite(
        session,
        project_id,
        base_url=str(payload.get("base_url") or ""),
        cases=payload.get("cases") or None,
        actor=actor,
    )
    return result.as_dict()


def create_schedule(session: Session, project_id: int, payload: dict[str, Any]) -> Any:
    from database.models import Schedule

    _project(session, project_id)
    actions = payload.get("actions") or ["crawl", "passive_checks", "javascript"]
    allowed = {"crawl", "passive_checks", "javascript"}
    actions = [a for a in actions if a in allowed] or ["crawl"]
    hours = int(payload.get("interval_hours") or 24)
    row = Schedule(
        project_id=project_id,
        name=str(payload.get("name") or ""),
        interval_hours=hours,
        actions=actions,
        is_enabled=bool(payload.get("is_enabled", True)),
        next_run_at=datetime.now(timezone.utc) + timedelta(hours=hours),
    )
    session.add(row)
    session.flush()
    log_event(session, "schedule.created", project_id=project_id, target=row.name or str(row.id))
    session.commit()
    return row


def list_schedules(session: Session, project_id: int) -> list[Any]:
    from database.models import Schedule

    return (
        session.query(Schedule)
        .filter(Schedule.project_id == project_id)
        .order_by(Schedule.id.desc())
        .all()
    )


def create_snapshot(session: Session, project_id: int, label: str = "manual") -> dict[str, Any]:
    from database.models import ScanSnapshot

    _project(session, project_id)
    findings = session.query(Finding).filter(Finding.project_id == project_id).all()
    keys = sorted(finding_key(f) for f in findings)
    snap = ScanSnapshot(project_id=project_id, label=label, finding_keys=keys)
    session.add(snap)
    session.flush()
    session.commit()
    session.refresh(snap)
    return {"id": snap.id, "label": snap.label, "count": len(keys), "created_at": snap.created_at}


def compare_retest(session: Session, project_id: int) -> dict[str, Any]:
    from database.models import ScanSnapshot

    _project(session, project_id)
    snaps = (
        session.query(ScanSnapshot)
        .filter(ScanSnapshot.project_id == project_id)
        .order_by(ScanSnapshot.id.desc())
        .limit(2)
        .all()
    )
    findings = session.query(Finding).filter(Finding.project_id == project_id).all()
    by_key = {finding_key(f): f for f in findings}
    current_id = snaps[0].id if snaps else None
    baseline_id = snaps[1].id if len(snaps) > 1 else None
    current_keys = list(snaps[0].finding_keys or []) if snaps else sorted(by_key.keys())
    baseline_keys = set(snaps[1].finding_keys or []) if len(snaps) > 1 else set()
    new_keys = [k for k in current_keys if k not in baseline_keys]
    fixed_keys = [k for k in baseline_keys if k not in set(current_keys)]
    still = [k for k in current_keys if k in baseline_keys]
    return {
        "baseline_snapshot_id": baseline_id,
        "current_snapshot_id": current_id,
        "new_findings": [
            {"key": k, "title": by_key[k].title, "severity": by_key[k].severity, "endpoint": by_key[k].endpoint}
            for k in new_keys
            if k in by_key
        ],
        "fixed_findings": fixed_keys,
        "still_open": still,
        "counts": {
            "new": len(new_keys),
            "fixed": len(fixed_keys),
            "still_open": len(still),
            "current_total": len(current_keys),
        },
    }


def list_evidence(session: Session, project_id: int) -> list[dict[str, Any]]:
    from core.evidence_manager import EvidenceError, read_artifact

    findings = session.query(Finding).filter(Finding.project_id == project_id).all()
    out: list[dict[str, Any]] = []
    for finding in findings:
        for ev in finding.evidence:
            preview = ""
            is_image = False
            path = ev.artifact_path or ""
            if path.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp")):
                is_image = True
            elif path:
                try:
                    preview = read_artifact(path)[:2000]
                except (EvidenceError, OSError):
                    preview = ""
            out.append(
                {
                    "id": ev.id,
                    "kind": ev.kind,
                    "summary": ev.summary,
                    "artifact_path": path,
                    "sanitized": ev.sanitized,
                    "content_preview": preview,
                    "is_image": is_image,
                    "finding_id": finding.id,
                    "finding_title": finding.title,
                }
            )
    return out
