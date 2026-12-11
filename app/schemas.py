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


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)


class LoginOut(BaseModel):
    token: str
    username: str
    role: str


class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=8, max_length=200)
    role: str = "analyst"


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
    is_active: bool


class ApiKeyCreate(BaseModel):
    name: str = Field(default="", max_length=100)


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    key_preview: str
    is_active: bool
    created_at: datetime


class ApiKeyCreatedOut(ApiKeyOut):
    api_key: str  # shown once, never stored in clear text


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------
class ApprovalCreate(BaseModel):
    test_kind: str = Field(pattern="^(active_web|bola|llm_suite)$")
    target: str = Field(default="", max_length=2000)
    detail: dict[str, Any] = {}


class ApprovalDecide(BaseModel):
    decision: str = Field(pattern="^(approved|rejected)$")
    note: str = Field(default="", max_length=500)


class ApprovalOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    test_kind: str
    target: str
    status: str
    requested_by: str
    decided_by: str
    decided_at: datetime | None
    expires_at: datetime | None
    used_at: datetime | None
    detail: dict[str, Any]
    created_at: datetime


# ---------------------------------------------------------------------------
# OpenAPI import, external imports, browser crawl, active tests
# ---------------------------------------------------------------------------
class OpenApiImportResult(BaseModel):
    paths: int
    operations: int
    endpoints_created: int
    errors: list[str] = []


class ExternalImportResult(BaseModel):
    source: str
    imported: int
    findings_created: int
    errors: list[str] = []


class BrowserCrawlStart(BaseModel):
    max_pages: int | None = Field(default=None, ge=1, le=200)
    wait_ms: int | None = Field(default=None, ge=0, le=10000)


class BolaTestRequest(BaseModel):
    endpoint_id: int
    user_a_token: str = Field(default="", max_length=4000)
    user_b_token: str = Field(default="", max_length=4000)
    a_headers: dict[str, str] = {}
    b_headers: dict[str, str] = {}


class ActiveWebTestRequest(BaseModel):
    endpoint_id: int | None = None
    url: str = ""
    parameter: str = ""
    field: str | None = None  # query | form | header
    checks: list[str] = Field(default_factory=lambda: ["sqli", "xss", "ssrf"])
    allow_state_change: bool = False


class LlmSuiteRequest(BaseModel):
    base_url: str = Field(min_length=1, max_length=2000)
    cases: list[dict[str, Any]] = Field(default_factory=list, max_length=100)


class ScheduleCreate(BaseModel):
    name: str = Field(default="", max_length=200)
    interval_hours: int = Field(default=24, ge=1, le=8760)
    actions: list[str] = Field(default_factory=lambda: ["crawl", "passive_checks", "javascript"])
    is_enabled: bool = True


class ScheduleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    name: str
    interval_hours: int
    actions: list[str]
    is_enabled: bool
    last_run_at: datetime | None
    next_run_at: datetime | None
    last_job_id: int | None
    last_alert: str
    created_at: datetime


class EvidenceFileOut(BaseModel):
    id: int
    kind: str
    summary: str
    artifact_path: str
    sanitized: bool
    content_preview: str = ""
    is_image: bool = False


class RetestComparisonOut(BaseModel):
    baseline_snapshot_id: int | None
    current_snapshot_id: int | None
    new_findings: list[dict[str, Any]]
    fixed_findings: list[str]
    still_open: list[str]
    counts: dict[str, int]