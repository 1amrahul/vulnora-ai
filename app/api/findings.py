"""Finding endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app import services
from app.auth import Principal, current_principal, require_writer
from app.dependencies import service_call
from app.schemas import FindingOut, FindingUpdate
from database.session import get_session

router = APIRouter(prefix="/api", tags=["findings"])


@router.get("/projects/{project_id}/findings", response_model=list[FindingOut])
def list_findings(
    project_id: int,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> list[FindingOut]:
    findings = service_call(
        services.list_findings,
        session,
        project_id,
        severity=severity,
        status=status,
        limit=limit,
        offset=offset,
    )
    return [FindingOut.model_validate(finding) for finding in findings]


@router.get("/projects/{project_id}/findings/count")
def count_findings(
    project_id: int,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> dict:
    total = service_call(
        services.count_findings, session, project_id, severity=severity, status=status
    )
    return {"project_id": project_id, "count": total}


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: int, payload: FindingUpdate, session: Session = Depends(get_session), principal: Principal = Depends(require_writer())
) -> FindingOut:
    finding = service_call(
        services.update_finding,
        session,
        finding_id,
        status=payload.status,
        severity=payload.severity,
        impact=payload.impact,
        remediation=payload.remediation,
    )
    return FindingOut.model_validate(finding)
