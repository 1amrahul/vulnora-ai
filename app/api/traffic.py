"""Traffic import and inventory endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app import services
from app.auth import Principal, current_principal, require_writer
from app.dependencies import service_call
from app.schemas import AssetOut, EndpointOut, ImportResult, PageOut
from database.models import Asset, Endpoint, HttpTransaction, Page
from database.session import get_session

router = APIRouter(prefix="/api/projects", tags=["traffic"])

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
ALLOWED_SUFFIXES = (".xml", ".har", ".json")


@router.post("/{project_id}/traffic/import", response_model=ImportResult)
async def import_traffic(
    project_id: int,
    file: UploadFile = File(...),
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> ImportResult:
    filename = (file.filename or "upload").lower()
    if not filename.endswith(ALLOWED_SUFFIXES):
        raise HTTPException(
            status_code=400,
            detail="unsupported file type; upload a Burp XML export or a HAR file",
        )
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="file is larger than the 25 MB limit")

    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        content = raw.decode("latin-1", errors="replace")

    summary = service_call(services.import_traffic, session, project_id, file.filename or "", content)
    return ImportResult(**summary.as_dict())


@router.get("/{project_id}/traffic")
def list_traffic(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> list[dict]:
    rows = (
        session.query(HttpTransaction)
        .filter(HttpTransaction.project_id == project_id)
        .order_by(HttpTransaction.id.desc())
        .limit(500)
        .all()
    )
    return [
        {
            "id": row.id,
            "source": row.source,
            "method": row.method,
            "url": row.url,
            "response_status": row.response_status,
            "request_headers": row.request_headers,
            "response_headers": row.response_headers,
        }
        for row in rows
    ]


@router.get("/{project_id}/pages", response_model=list[PageOut])
def list_pages(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> list[PageOut]:
    rows = (
        session.query(Page)
        .filter(Page.project_id == project_id)
        .order_by(Page.id.desc())
        .limit(1000)
        .all()
    )
    return [PageOut.model_validate(row) for row in rows]


@router.get("/{project_id}/assets", response_model=list[AssetOut])
def list_assets(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> list[AssetOut]:
    rows = (
        session.query(Asset)
        .filter(Asset.project_id == project_id)
        .order_by(Asset.id.desc())
        .limit(1000)
        .all()
    )
    return [AssetOut.model_validate(row) for row in rows]


@router.get("/{project_id}/endpoints", response_model=list[EndpointOut])
def list_endpoints(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> list[EndpointOut]:
    rows = (
        session.query(Endpoint)
        .filter(Endpoint.project_id == project_id)
        .order_by(Endpoint.id.desc())
        .limit(2000)
        .all()
    )
    return [EndpointOut.model_validate(row) for row in rows]


@router.post("/{project_id}/javascript/analyze")
def analyze_javascript(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(require_writer())) -> dict:
    return service_call(services.analyze_project_javascript, session, project_id)
