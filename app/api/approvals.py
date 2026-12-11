"""Approval endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app import approvals as approval_service
from app.auth import Principal
from app.auth import current_principal, require_writer
from app.dependencies import service_call
from app.schemas import ApprovalCreate, ApprovalDecide, ApprovalOut
from database.session import get_session

router = APIRouter(prefix="/api/projects", tags=["approvals"])


@router.post("/{project_id}/approvals", response_model=ApprovalOut, status_code=201)
def request_approval(
    project_id: int,
    payload: ApprovalCreate,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_writer()),
) -> ApprovalOut:
    row = service_call(
        approval_service.request_approval,
        session,
        project_id,
        test_kind=payload.test_kind,
        target=payload.target,
        requested_by=principal.username,
        detail=payload.detail,
    )
    return ApprovalOut.model_validate(row)


@router.get("/{project_id}/approvals", response_model=list[ApprovalOut])
def list_approvals(
    project_id: int,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> list[ApprovalOut]:
    rows = service_call(approval_service.list_approvals, session, project_id)
    return [ApprovalOut.model_validate(row) for row in rows]


@router.post("/approvals/{approval_id}/decide", response_model=ApprovalOut)
def decide_approval(
    approval_id: int,
    payload: ApprovalDecide,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> ApprovalOut:
    # Approval records who asked for an active test. Any signed-in user can
    # decide in this release; tighten with a separate approver role later.
    row = service_call(
        approval_service.decide_approval,
        session,
        approval_id,
        decision=payload.decision,
        decided_by=principal.username,
        note=payload.note,
    )
    return ApprovalOut.model_validate(row)
