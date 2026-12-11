"""Crawl job endpoints and the emergency stop controls."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app import services
from app.auth import Principal, current_principal, require_writer
from app.dependencies import service_call
from app.schemas import CrawlJobOut, CrawlStart
from core.job_manager import job_manager
from database.models import CrawlJob
from database.session import get_session

router = APIRouter(prefix="/api", tags=["crawl"])


@router.post("/projects/{project_id}/crawl", response_model=CrawlJobOut, status_code=201)
def start_crawl(
    project_id: int, payload: CrawlStart, session: Session = Depends(get_session), principal: Principal = Depends(require_writer())
) -> CrawlJobOut:
    job = service_call(
        services.start_crawl,
        session,
        project_id,
        max_depth=payload.max_depth,
        max_pages=payload.max_pages,
        requests_per_second=payload.requests_per_second,
    )
    return CrawlJobOut.model_validate(job)


@router.get("/projects/{project_id}/crawl", response_model=list[CrawlJobOut])
def list_crawl_jobs(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> list[CrawlJobOut]:
    jobs = (
        session.query(CrawlJob)
        .filter(CrawlJob.project_id == project_id)
        .order_by(CrawlJob.id.desc())
        .all()
    )
    return [CrawlJobOut.model_validate(job) for job in jobs]


@router.get("/crawl/{job_id}", response_model=CrawlJobOut)
def get_crawl_job(job_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> CrawlJobOut:
    job = session.get(CrawlJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="job not found")
    return CrawlJobOut.model_validate(job)


@router.post("/crawl/{job_id}/stop")
def stop_crawl_job(job_id: int, session: Session = Depends(get_session), principal: Principal = Depends(require_writer())) -> dict:
    job = session.get(CrawlJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="job not found")
    was_running = services.stop_crawl(job_id)
    return {"job_id": job_id, "was_running": was_running, "stop_requested": True}


@router.post("/system/stop-all")
def stop_all_jobs(principal: Principal = Depends(require_writer())) -> dict:
    """Emergency kill switch: stop every running job and block new jobs."""
    job_manager.stop_all()
    return {"kill_switch": True, "message": "all jobs stopped; new jobs are blocked"}


@router.post("/system/release-kill-switch")
def release_kill_switch(principal: Principal = Depends(require_writer())) -> dict:
    job_manager.release_kill_switch()
    return {"kill_switch": False}
