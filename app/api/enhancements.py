"""Enhancement endpoints: OpenAPI/ZAP/Nuclei import, browser crawl,
BOLA/active/LLM tests, schedules, retest, evidence viewer."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app import enhancements as svc
from app.auth import Principal, current_principal, require_writer
from app.dependencies import service_call
from app.schemas import (
    ActiveWebTestRequest,
    BolaTestRequest,
    BrowserCrawlStart,
    EvidenceFileOut,
    ExternalImportResult,
    LlmSuiteRequest,
    OpenApiImportResult,
    RetestComparisonOut,
    ScheduleCreate,
    ScheduleOut,
)
from database.session import get_session

router = APIRouter(prefix="/api/projects", tags=["enhancements"])

MAX_UPLOAD_BYTES = 25 * 1024 * 1024


async def _read_upload(file: UploadFile) -> str:
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="file is larger than the 25 MB limit")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


@router.post("/{project_id}/openapi/import", response_model=OpenApiImportResult)
async def import_openapi(
    project_id: int,
    file: UploadFile = File(...),
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> OpenApiImportResult:
    text = await _read_upload(file)
    result = service_call(svc.import_openapi_spec, session, project_id, text)
    return OpenApiImportResult(**result)


@router.post("/{project_id}/imports/{source}", response_model=ExternalImportResult)
async def import_external(
    project_id: int,
    source: str,
    file: UploadFile = File(...),
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> ExternalImportResult:
    if source not in ("zap", "nuclei"):
        raise HTTPException(status_code=404, detail="source must be zap or nuclei")
    text = await _read_upload(file)
    result = service_call(svc.import_external_report, session, project_id, source, text)
    return ExternalImportResult(**result)


@router.post("/{project_id}/browser-crawl")
def start_browser_crawl(
    project_id: int,
    payload: BrowserCrawlStart,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> dict:
    return service_call(
        svc.start_browser_crawl,
        session,
        project_id,
        max_pages=payload.max_pages,
        wait_ms=payload.wait_ms,
        actor=principal.username,
    )


@router.post("/{project_id}/javascript/source-maps")
def decode_source_maps(
    project_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> dict:
    return service_call(svc.decode_asset_source_maps, session, project_id)


@router.post("/{project_id}/tests/bola")
def run_bola(
    project_id: int,
    payload: BolaTestRequest,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> dict:
    return service_call(
        svc.run_bola_check, session, project_id, payload.model_dump(), actor=principal.username
    )


@router.post("/{project_id}/tests/active-web")
def run_active_web(
    project_id: int,
    payload: ActiveWebTestRequest,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> dict:
    return service_call(
        svc.run_active_web_check, session, project_id, payload.model_dump(), actor=principal.username
    )


@router.post("/{project_id}/tests/llm-suite")
def run_llm_suite(
    project_id: int,
    payload: LlmSuiteRequest,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> dict:
    return service_call(
        svc.run_llm_suite_check, session, project_id, payload.model_dump(), actor=principal.username
    )


@router.post("/{project_id}/schedules", response_model=ScheduleOut, status_code=201)
def create_schedule(
    project_id: int,
    payload: ScheduleCreate,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> ScheduleOut:
    row = service_call(svc.create_schedule, session, project_id, payload.model_dump())
    return ScheduleOut.model_validate(row)


@router.get("/{project_id}/schedules", response_model=list[ScheduleOut])
def list_schedules(
    project_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> list[ScheduleOut]:
    rows = service_call(svc.list_schedules, session, project_id)
    return [ScheduleOut.model_validate(r) for r in rows]


@router.post("/{project_id}/retest/snapshot")
def create_snapshot(
    project_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> dict:
    return service_call(svc.create_snapshot, session, project_id)


@router.get("/{project_id}/retest/compare", response_model=RetestComparisonOut)
def compare_retest(
    project_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> RetestComparisonOut:
    result = service_call(svc.compare_retest, session, project_id)
    return RetestComparisonOut(**result)


@router.get("/{project_id}/evidence", response_model=list[EvidenceFileOut])
def list_evidence(
    project_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> list[EvidenceFileOut]:
    rows = service_call(svc.list_evidence, session, project_id)
    return [
        EvidenceFileOut(
            id=r["id"],
            kind=r["kind"],
            summary=r["summary"],
            artifact_path=r["artifact_path"],
            sanitized=r["sanitized"],
            content_preview=r["content_preview"],
            is_image=r["is_image"],
        )
        for r in rows
    ]
