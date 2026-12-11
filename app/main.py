"""FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api import ai, crawl, findings, projects, reports, traffic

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
    version="0.1.0",
    description=(
        "AI-assisted security testing platform for authorized web, API, JavaScript "
        "and LLM targets. Passive discovery is the default; active tests need approval."
    ),
    lifespan=lifespan,
)

app.include_router(projects.router)
app.include_router(crawl.router)
app.include_router(traffic.router)
app.include_router(findings.router)
app.include_router(reports.router)
app.include_router(ai.router)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {"status": "ok", "service": "vulnora-ai"}


@app.get("/", tags=["system"])
def root() -> dict[str, str]:
    return {
        "service": "Vulnora-AI",
        "docs": "/docs",
        "health": "/health",
        "notice": "Use only on systems you are authorized to test.",
    }
