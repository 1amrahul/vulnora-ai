"""Report endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy.orm import Session

from app import services
from app.auth import Principal, current_principal, require_writer
from app.dependencies import service_call
from database.models import Report
from database.session import get_session
from reporting.html_report import build_html_report, write_html_report
from reporting.json_report import build_json_report, write_json_report
from reporting.pdf_report import build_pdf_report, write_pdf_report
from reporting.sarif_report import build_sarif_report, write_sarif_report

router = APIRouter(prefix="/api/projects", tags=["reports"])


@router.get("/{project_id}/report.html", response_class=HTMLResponse)
def html_report(project_id: int, session: Session = Depends(get_session)) -> HTMLResponse:
    html = service_call(build_html_report, session, project_id)
    return HTMLResponse(content=html)


@router.get("/{project_id}/report.json")
def json_report(project_id: int, session: Session = Depends(get_session)) -> JSONResponse:
    payload = service_call(build_json_report, session, project_id)
    return JSONResponse(content=payload)


@router.get("/{project_id}/report.pdf")
def pdf_report(project_id: int, session: Session = Depends(get_session)) -> Response:
    try:
        data = service_call(build_pdf_report, session, project_id)
    except RuntimeError as exc:
        return JSONResponse(status_code=500, content={"detail": str(exc)})
    return Response(
        content=data,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="project_{project_id}_report.pdf"'},
    )


@router.get("/{project_id}/report.sarif.json")
def sarif_report(project_id: int, session: Session = Depends(get_session)) -> JSONResponse:
    payload = service_call(build_sarif_report, session, project_id)
    return JSONResponse(content=payload)


@router.post("/{project_id}/report")
def write_reports(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(require_writer())) -> dict:
    """Write report files to disk and record them for the audit trail."""
    html_path = service_call(write_html_report, session, project_id)
    json_path = service_call(write_json_report, session, project_id)
    paths = [("html", html_path), ("json", json_path)]
    try:
        pdf_path = write_pdf_report(session, project_id)
        paths.append(("pdf", pdf_path))
    except Exception:  # noqa: BLE001 - PDF is optional when reportlab is missing
        pdf_path = None
    try:
        sarif_path = write_sarif_report(session, project_id)
        paths.append(("sarif", sarif_path))
    except Exception:  # noqa: BLE001
        sarif_path = None
    for kind, path in paths:
        session.add(Report(project_id=project_id, kind=kind, artifact_path=str(path)))
    session.commit()
    result = {"html": str(html_path), "json": str(json_path)}
    if pdf_path is not None:
        result["pdf"] = str(pdf_path)
    if sarif_path is not None:
        result["sarif"] = str(sarif_path)
    return result
