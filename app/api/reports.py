"""Report endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session

from app import services
from app.dependencies import service_call
from database.models import Report
from database.session import get_session
from reporting.html_report import build_html_report, write_html_report
from reporting.json_report import build_json_report, write_json_report

router = APIRouter(prefix="/api/projects", tags=["reports"])


@router.get("/{project_id}/report.html", response_class=HTMLResponse)
def html_report(project_id: int, session: Session = Depends(get_session)) -> HTMLResponse:
    html = service_call(build_html_report, session, project_id)
    return HTMLResponse(content=html)


@router.get("/{project_id}/report.json")
def json_report(project_id: int, session: Session = Depends(get_session)) -> JSONResponse:
    payload = service_call(build_json_report, session, project_id)
    return JSONResponse(content=payload)


@router.post("/{project_id}/report")
def write_reports(project_id: int, session: Session = Depends(get_session)) -> dict:
    """Write report files to disk and record them for the audit trail."""
    html_path = service_call(write_html_report, session, project_id)
    json_path = service_call(write_json_report, session, project_id)
    for kind, path in (("html", html_path), ("json", json_path)):
        session.add(Report(project_id=project_id, kind=kind, artifact_path=str(path)))
    session.commit()
    return {"html": str(html_path), "json": str(json_path)}
