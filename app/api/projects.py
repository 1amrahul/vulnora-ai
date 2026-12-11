"""Project and scope endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app import services
from app.auth import Principal, current_principal, require_writer
from app.dependencies import service_call
from app.schemas import ProjectCreate, ProjectOut, ScopeRuleCreate, ScopeRuleOut
from core.audit_logger import recent_events
from database.session import get_session

router = APIRouter(prefix="/api/projects", tags=["projects"])


@router.post("", response_model=ProjectOut, status_code=201)
def create_project(payload: ProjectCreate, session: Session = Depends(get_session), principal: Principal = Depends(require_writer())) -> ProjectOut:
    project = service_call(
        services.create_project,
        session,
        name=payload.name,
        root_urls=payload.root_urls,
        description=payload.description,
        authorization_acknowledged=payload.authorization_acknowledged,
        authorized_by=payload.authorized_by,
        allow_private_networks=payload.allow_private_networks,
    )
    return ProjectOut.model_validate(project)


@router.get("", response_model=list[ProjectOut])
def list_projects(session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> list[ProjectOut]:
    from database.models import Project

    projects = session.query(Project).order_by(Project.id.desc()).all()
    return [ProjectOut.model_validate(p) for p in projects]


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> ProjectOut:
    from database.models import Project

    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="project not found")
    return ProjectOut.model_validate(project)


@router.get("/{project_id}/summary")
def project_summary(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> dict:
    return service_call(services.assessment_summary, session, project_id)


@router.post("/{project_id}/scope", response_model=ScopeRuleOut, status_code=201)
def add_scope_rule(
    project_id: int, payload: ScopeRuleCreate, session: Session = Depends(get_session), principal: Principal = Depends(require_writer())
) -> ScopeRuleOut:
    rule = service_call(
        services.add_scope_rule,
        session,
        project_id,
        rule_type=payload.rule_type,
        pattern=payload.pattern,
        allow=payload.allow,
        note=payload.note,
    )
    return ScopeRuleOut.model_validate(rule)


@router.get("/{project_id}/scope", response_model=list[ScopeRuleOut])
def list_scope(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> list[ScopeRuleOut]:
    rules = service_call(services.list_scope_rules, session, project_id)
    return [ScopeRuleOut.model_validate(r) for r in rules]


@router.get("/{project_id}/audit")
def audit_trail(project_id: int, session: Session = Depends(get_session), principal: Principal = Depends(current_principal)) -> list[dict]:
    events = recent_events(session, project_id, limit=100)
    return [
        {
            "id": event.id,
            "action": event.action,
            "target": event.target,
            "actor": event.actor,
            "detail": event.detail,
            "created_at": event.created_at,
        }
        for event in events
    ]
