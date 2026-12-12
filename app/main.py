"""FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api import ai, approvals, auth, crawl, enhancements, findings, projects, reports, traffic
from app.http_middleware import SecurityHeadersMiddleware

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    from database.session import init_db

    init_db()
    yield


app = FastAPI(
    title="Vulnora-AI",
    version="0.3.0",
    description=(
        "AI-assisted security testing platform for authorized web, API, JavaScript "
        "and LLM targets. Passive discovery is the default; active tests need approval."
    ),
    lifespan=lifespan,
)

app.add_middleware(SecurityHeadersMiddleware)

app.include_router(projects.router)
app.include_router(crawl.router)
app.include_router(traffic.router)
app.include_router(findings.router)
app.include_router(reports.router)
app.include_router(ai.router)
app.include_router(auth.router)
app.include_router(approvals.router)
app.include_router(enhancements.router)

from app.scheduler import start_scheduler  # noqa: E402

start_scheduler()


@app.get("/health", tags=["system"])
def health() -> dict[str, object]:
    try:
        from core.job_manager import job_manager

        worker = "running" if (job_manager.is_running(0) or job_manager.kill_switch_active) else "idle"
        kill_switch = bool(job_manager.kill_switch_active)
    except Exception:  # noqa: BLE001 - health must not fail on a status read
        worker = "unknown"
        kill_switch = False
    return {
        "status": "ok",
        "service": "vulnora-ai",
        "version": "0.3.0",
        "worker": worker,
        "kill_switch": kill_switch,
    }



@app.get("/", tags=["system"])
def root() -> dict[str, str]:
    return {
        "service": "Vulnora-AI",
        "docs": "/docs",
        "health": "/health",
        "notice": "Use only on systems you are authorized to test.",
    }
