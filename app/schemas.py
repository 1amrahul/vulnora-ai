"""Pydantic schemas for the HTTP API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    root_urls: list[str] = Field(min_length=1, max_length=20)
    description: str = ""
    authorization_acknowledged: bool
    authorized_by: str = ""
    allow_private_networks: bool = False


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str
    root_urls: list[str]
    authorization_acknowledged: bool
    authorized_by: str
    allow_private_networks: bool
    created_at: datetime


class ScopeRuleCreate(BaseModel):
    rule_type: str = Field(pattern="^(host|url_prefix|path_regex)$")
    pattern: str = Field(min_length=1, max_length=500)
    allow: bool = True
    note: str = ""


class ScopeRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_type: str
    pattern: str
    allow: bool
    note: str


class CrawlStart(BaseModel):
    max_depth: int | None = Field(default=None, ge=0, le=10)
    max_pages: int | None = Field(default=None, ge=1, le=5000)
    requests_per_second: float | None = Field(default=None, gt=0, le=20)


class CrawlJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    status: str
    config: dict[str, Any]
    stats: dict[str, Any]
    error: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class PageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    url: str
    status_code: int
    content_type: str
    title: str
    depth: int
    discovered_from: str


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    url: str
    page_url: str
    kind: str
    status_code: int
    mime_type: str
    size_bytes: int
    sha256: str


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    method: str
    path: str
    full_url: str
    source: str
    parameters: list[dict[str, Any]]
    auth_hint: str
    confidence: float
    times_seen: int


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: str
    summary: str
    artifact_path: str
    sanitized: bool


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    title: str
    category: str
    endpoint: str
    method: str
    severity: str
    confidence: float
    status: str
    description: str
    impact: str
    remediation: str
    reproduction_steps: list[str]
    source: str
    ai_generated: bool
    evidence: list[EvidenceOut] = []


class FindingUpdate(BaseModel):
    status: str | None = Field(
        default=None,
        pattern="^(suspected|needs_validation|confirmed|false_positive|inconclusive|fixed|reopened)$",
    )
    severity: str | None = Field(default=None, pattern="^(Critical|High|Medium|Low|Info)$")
    impact: str | None = None
    remediation: str | None = None


class TrafficOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source: str
    method: str
    url: str
    response_status: int
    auth_hint: str | None = None


class ImportResult(BaseModel):
    source: str
    imported: int
    endpoints: int
    errors: list[str] = []


class ExplainRequest(BaseModel):
    kind: str = Field(default="observation", max_length=80)
    observation: str = Field(min_length=1, max_length=20000)
    context: str = Field(default="", max_length=4000)
