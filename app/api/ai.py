"""AI provider and explanation endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.auth import Principal, current_principal

from ai.orchestrator import get_orchestrator
from app.schemas import ExplainRequest

router = APIRouter(prefix="/api/ai", tags=["ai"])


@router.get("/providers")
def list_providers(principal: Principal = Depends(current_principal)) -> dict:
    orchestrator = get_orchestrator()
    return {
        "mode": orchestrator.settings.ai_mode,
        "providers": orchestrator.health(),
        "active": getattr(orchestrator.active_provider(), "name", None),
    }


@router.post("/explain")
def explain(payload: ExplainRequest, principal: Principal = Depends(current_principal)) -> dict:
    orchestrator = get_orchestrator()
    result = orchestrator.explain(payload.kind, payload.observation, context=payload.context)
    if not result.get("ok"):
        raise HTTPException(status_code=503, detail=result.get("error", "AI unavailable"))
    return result
