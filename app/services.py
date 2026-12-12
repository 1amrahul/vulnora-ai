"""Assessment services used by the API, the dashboard and the tests.

The services own the workflow: create a project, define scope, run a passive
crawl, import traffic, run passive checks and store findings.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.config import get_settings
from core.audit_logger import log_event
from core.evidence_manager import save_json_artifact
from core.job_manager import job_manager
from core.scope_manager import ScopeManager, ScopeRuleSpec
from crawler.crawler import (
    AssetRecord,
    CrawlLimits,
    Crawler,
    CrawlResult,
    FormRecord,
    PageRecord,
)
from crawler.deduplicator import canonical_key
from database.models import (
    Asset,
    CrawlJob,
    Endpoint,
    Evidence,
    Finding,
    HttpTransaction,
    Page,
    Project,
    ScopeRule,
)
from engines.javascript.asset_collector import analyze_asset
from engines.traffic.burp_parser import BurpParseError, parse_burp_xml
from engines.traffic.har_parser import HarParseError, parse_har
from engines.traffic.request_analyzer import (
    analyze_request,
    classify_parameters,
    redact_headers,
)
from engines.web.cookies import check_cookies
from engines.web.cors import check_cors
from engines.web.headers import CheckResult, check_security_headers
from core.url_policy import InvalidURL, normalize_url, path_of

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


class ServiceError(ValueError):
    """A request that cannot be completed as asked."""


# ---------------------------------------------------------------------------
# Projects and scope
# ---------------------------------------------------------------------------
def create_project(
    session: Session,
    *,
    name: str,
    root_urls: list[str],
    description: str = "",
    authorization_acknowledged: bool = False,
    authorized_by: str = "",
    allow_private_networks: bool = False,
) -> Project:
    if not authorization_acknowledged:
        raise ServiceError(
            "Explicit authorization acknowledgement is required before an assessment is created."
        )
    name = (name or "").strip()
    if not name:
        raise ServiceError("project name is required")
    if not root_urls:
        raise ServiceError("at least one authorized root URL is required")
    if session.query(Project).filter(Project.name == name).first():
        raise ServiceError(f"a project named '{name}' already exists")

    normalized_roots: list[str] = []
    for raw in root_urls:
        try:
            normalized_roots.append(normalize_url(raw))
        except InvalidURL as exc:
            raise ServiceError(f"invalid root url '{raw}': {exc}") from exc

    project = Project(
        name=name,
        description=description or "",
        root_urls=normalized_roots,
        authorization_acknowledged=True,
        authorized_by=authorized_by or "",
        allow_private_networks=allow_private_networks,
    )
    session.add(project)
    session.flush()

    for root in normalized_roots:
        _add_rule(session, project.id, "host", _host_of(root), allow=True, note="root host")
        _add_rule(
            session,
            project.id,
            "url_prefix",
            root,
            allow=True,
            note="root path",
        )

    log_event(
        session,
        "project.created",
        project_id=project.id,
        target=name,
        detail={"roots": normalized_roots, "authorized_by": authorized_by},
    )
    session.commit()
    return project


def add_scope_rule(
    session: Session,
    project_id: int,
    *,
    rule_type: str,
    pattern: str,
    allow: bool = True,
    note: str = "",
) -> ScopeRule:
    project = _project(session, project_id)
    if rule_type == "url_prefix":
        try:
            pattern = normalize_url(pattern)
        except InvalidURL as exc:
            raise ServiceError(f"invalid url prefix: {exc}") from exc
    try:
        ScopeRuleSpec(rule_type=rule_type, pattern=pattern, allow=allow, note=note)
    except ValueError as exc:
        raise ServiceError(str(exc)) from exc

    rule = _add_rule(session, project.id, rule_type, pattern, allow=allow, note=note)
    log_event(
        session,
        "scope.rule_added",
        project_id=project.id,
        target=pattern,
        detail={"rule_type": rule_type, "allow": allow},
    )
    session.commit()
    return rule


def list_scope_rules(session: Session, project_id: int) -> list[ScopeRule]:
    return (
        session.query(ScopeRule)
        .filter(ScopeRule.project_id == project_id)
        .order_by(ScopeRule.id)
        .all()
    )


def scope_manager_for(session: Session, project_id: int, *, check_dns: bool = True) -> ScopeManager:
    project = _project(session, project_id)
    try:
        return ScopeManager.from_project(project, check_dns=check_dns)
    except ValueError as exc:
        raise ServiceError(f"scope is not usable: {exc}") from exc


# ---------------------------------------------------------------------------
# Passive crawl
# ---------------------------------------------------------------------------
class DbCrawlStore:
    """Writes crawl output to the database and keeps asset bodies for analysis."""

    def __init__(self, session: Session, project_id: int, job_id: int) -> None:
        self.session = session
        self.project_id = project_id
        self.job_id = job_id
        self.asset_contents: dict[str, str] = {}

    def add_page(self, page: PageRecord) -> None:
        existing = (
            self.session.query(Page)
            .filter(Page.project_id == self.project_id, Page.url == page.url)
            .one_or_none()
        )
        if existing is None:
            existing = Page(project_id=self.project_id, url=page.url)
            self.session.add(existing)
        existing.job_id = self.job_id
        existing.status_code = page.status_code
        existing.content_type = page.content_type
        existing.title = page.title
        existing.depth = page.depth
        existing.discovered_from = page.discovered_from[:2000]
        existing.discovery_source = page.discovery_source
        existing.in_scope = page.in_scope
        existing.content_hash = page.content_hash
        existing.headers = dict(page.headers or {})
        self.session.flush()

    def add_asset(self, asset: AssetRecord) -> None:
        existing = (
            self.session.query(Asset)
            .filter(Asset.project_id == self.project_id, Asset.url == asset.url)
            .one_or_none()
        )
        if existing is None:
            existing = Asset(project_id=self.project_id, url=asset.url[:2000])
            self.session.add(existing)
        existing.job_id = self.job_id
        existing.page_url = asset.page_url[:2000]
        existing.kind = asset.kind
        existing.status_code = asset.status_code
        existing.mime_type = asset.mime_type[:200]
        existing.size_bytes = asset.size_bytes
        existing.sha256 = asset.sha256
        existing.sourcemap_url = asset.sourcemap_url[:2000]
        self.session.flush()
        if asset.content:
            self.asset_contents[asset.url] = asset.content

    def add_form(self, form: FormRecord) -> None:
        if not form.action:
            return
        record_endpoint(
            self.session,
            self.project_id,
            method=(form.method or "GET").upper(),
            path=path_of(form.action),
            full_url=form.action,
            source="form",
            parameters=[{"name": name, "category": "form"} for name in form.parameter_names],
            confidence=0.8,
        )


def start_crawl(
    session: Session,
    project_id: int,
    *,
    max_depth: int | None = None,
    max_pages: int | None = None,
    requests_per_second: float | None = None,
) -> CrawlJob:
    project = _project(session, project_id)
    settings = get_settings()
    limits = CrawlLimits(
        max_depth=max_depth if max_depth is not None else settings.max_crawl_depth,
        max_pages=max_pages if max_pages is not None else settings.max_pages_per_job,
        max_assets=settings.max_assets_per_job,
        requests_per_second=requests_per_second or settings.requests_per_second,
        request_timeout=settings.request_timeout_seconds,
        max_asset_bytes=settings.max_asset_bytes,
    )
    if limits.max_depth < 0 or limits.max_pages < 1:
        raise ServiceError("crawl limits must be positive")

    job = CrawlJob(
        project_id=project.id,
        status="queued",
        config={"roots": project.root_urls, **limits.as_dict()},
        stats={},
    )
    session.add(job)
    session.flush()
    log_event(
        session,
        "crawl.queued",
        project_id=project.id,
        target=", ".join(project.root_urls)[:2000],
        detail=limits.as_dict(),
    )
    session.commit()

    job_manager.start(job.id, run_crawl_job, job.id, limits)
    return job


def run_crawl_job(job_id: int, limits: CrawlLimits, *, stop_event=None) -> None:
    """Worker entry point. Runs in a background thread."""
    from database.session import session_scope

    with session_scope() as session:
        job = session.get(CrawlJob, job_id)
        if job is None:
            return
        project = session.get(Project, job.project_id)
        if project is None:
            job.status = "failed"
            job.error = "project missing"
            return
        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        session.commit()

        store = DbCrawlStore(session, project.id, job.id)
        result: CrawlResult | None = None
        try:
            scope = ScopeManager.from_project(project)
            crawler = Crawler(
                scope,
                limits=limits,
                store=store,
                stop_event=stop_event,
                on_progress=lambda stats: _progress(session, job, stats),
            )
            try:
                result = crawler.run(list(project.root_urls or []))
            finally:
                crawler.close()

            endpoints_from_assets = analyze_stored_assets(session, project.id, store.asset_contents)
            findings = run_passive_checks(session, project.id)

            job.stats = {
                **result.as_stats(),
                "javascript_endpoint_candidates": endpoints_from_assets,
                "findings_created": findings,
            }
            job.status = "stopped" if result.stopped else "completed"
            job.finished_at = datetime.now(timezone.utc)
            log_event(
                session,
                "crawl.finished",
                project_id=project.id,
                target=f"job {job.id}",
                detail=job.stats,
            )
            session.commit()
        except Exception as exc:  # noqa: BLE001 - recorded for the analyst
            logger.exception("crawl job %s failed", job_id)
            job.status = "failed"
            job.error = f"{exc.__class__.__name__}: {exc}"
            job.finished_at = datetime.now(timezone.utc)
            log_event(
                session,
                "crawl.failed",
                project_id=project.id,
                target=f"job {job.id}",
                detail={"error": job.error},
            )
            session.commit()


def _progress(session: Session, job: CrawlJob, stats: dict[str, Any]) -> None:
    job.stats = dict(stats)
    session.commit()


def stop_crawl(job_id: int) -> bool:
    return job_manager.request_stop(job_id)


def get_job(session: Session, job_id: int) -> CrawlJob | None:
    return session.get(CrawlJob, job_id)


# ---------------------------------------------------------------------------
# Passive checks
# ---------------------------------------------------------------------------
def run_passive_checks(session: Session, project_id: int) -> int:
    """Header, cookie and CORS checks on stored pages plus stored JS assets."""
    created = 0
    pages = (
        session.query(Page)
        .filter(Page.project_id == project_id)
        .order_by(Page.id.desc())
        .limit(500)
        .all()
    )
    for page in pages:
        headers = dict(page.headers or {})
        if not headers:
            continue
        checks = check_security_headers(
            headers, url=page.url, is_https=page.url.lower().startswith("https://")
        )
        set_cookies = _set_cookie_values(headers)
        checks.extend(check_cookies(set_cookies, is_https=page.url.lower().startswith("https://")))
        checks.extend(check_cors(headers))
        for check in checks:
            if check.status == "pass" or check.severity == "Info":
                continue
            created += _finding_from_check(session, project_id, page.url, check)
    return created


def _set_cookie_values(headers: dict[str, str]) -> list[str]:
    values: list[str] = []
    for name, value in headers.items():
        if name.lower() == "set-cookie" and value:
            values.extend(part.strip() for part in str(value).split("\n") if part.strip())
    return values


def _finding_from_check(session: Session, project_id: int, url: str, check: CheckResult) -> int:
    finding = upsert_finding(
        session,
        project_id,
        title=check.detail.split(".")[0][:280] or check.check,
        category=check.category,
        endpoint=url[:1000],
        method="GET",
        severity=check.severity,
        confidence=0.9,
        description=check.detail,
        remediation=check.remediation,
        evidence_payload=check.as_dict(),
        source="deterministic",
    )
    return 1 if finding else 0


def analyze_stored_assets(
    session: Session, project_id: int, contents: dict[str, str] | None = None
) -> int:
    """Analyse JavaScript bodies collected during a crawl job.

    Asset bodies are not stored in the database, so this runs on the in-memory
    content the crawl job collected. Use ``analyze_project_javascript`` to
    re-fetch stored assets later.
    """
    if not contents:
        return 0
    created = 0
    for url, source in contents.items():
        created += _record_js_analysis(session, project_id, url, analyze_asset(url, source))
    return created


def _record_js_analysis(session: Session, project_id: int, url: str, analysis) -> int:
    """Store JavaScript analysis results as endpoints, findings and evidence."""
    created = 0
    for candidate in analysis.source_maps:
        upsert_finding(
            session,
            project_id,
            title="Source map reference exposed in JavaScript",
            category="JavaScript information disclosure",
            endpoint=url[:1000],
            method="GET",
            severity="Info",
            confidence=0.7,
            description=(
                "A sourceMappingURL comment was found. If the map is served, "
                "original source paths and code may become readable."
            ),
            remediation="Do not ship source maps to production, or restrict access to them.",
            evidence_payload={"source_map": candidate.as_dict(), "asset": url},
            source="javascript",
        )
        created += 1
    for secret in analysis.secrets:
        upsert_finding(
            session,
            project_id,
            title=f"Possible secret in JavaScript: {secret.kind}",
            category="JavaScript secret candidate",
            endpoint=url[:1000],
            method="GET",
            severity="Low",
            confidence=secret.confidence,
            description=(
                "A string matches a credential pattern. This is a candidate, "
                "not a confirmed live credential. The value is redacted."
            ),
            remediation="Remove secrets from client code and rotate any real credential.",
            evidence_payload={"secret": secret.as_dict(), "asset": url},
            source="javascript",
        )
        created += 1
    for sink in analysis.source_sinks:
        upsert_finding(
            session,
            project_id,
            title=f"Potential DOM XSS pattern: {sink.sink} with {sink.source}",
            category="JavaScript source/sink candidate",
            endpoint=url[:1000],
            method="GET",
            severity="Low",
            confidence=sink.confidence,
            description=(
                "A source and a DOM sink appear near each other. Confirm in a "
                "browser with a controlled payload before reporting."
            ),
            remediation="Use safe DOM APIs, sanitise input at the sink, and set a strict CSP.",
            evidence_payload={"source_sink": sink.as_dict(), "asset": url},
            source="javascript",
        )
        created += 1
    for endpoint in analysis.endpoints:
        record_endpoint(
            session,
            project_id,
            method=endpoint.method_hint or "GET",
            path=endpoint.value[:1000],
            full_url=_absolutize(endpoint.value, url),
            source="javascript",
            parameters=[],
            confidence=endpoint.confidence,
        )
    if analysis.endpoints or analysis.secrets or analysis.source_sinks:
        save_json_artifact(
            project_id,
            f"js_analysis_{path_of(url).rsplit('/', 1)[-1][:40]}",
            analysis.as_dict(),
        )
    return created


def analyze_project_javascript(
    session: Session, project_id: int, *, limit: int = 25
) -> dict[str, Any]:
    """Fetch stored in-scope assets, analyse them and record the results."""
    from crawler.fetcher import SafeFetcher

    project = _project(session, project_id)
    scope = ScopeManager.from_project(project)
    settings = get_settings()
    assets = (
        session.query(Asset)
        .filter(Asset.project_id == project_id, Asset.kind.in_(["script", "inline"]))
        .order_by(Asset.id.desc())
        .limit(limit)
        .all()
    )
    analysed = 0
    skipped: list[dict[str, str]] = []
    findings = 0
    with SafeFetcher(scope, timeout=settings.request_timeout_seconds) as fetcher:
        for asset in assets:
            if "#inline-" in asset.url:
                skipped.append({"url": asset.url, "reason": "inline body not stored"})
                continue
            fetched = fetcher.fetch(asset.url, "GET")
            if fetched.error:
                skipped.append({"url": asset.url, "reason": fetched.error})
                continue
            analysis = analyze_asset(asset.url, fetched.text)
            findings += _record_js_analysis(session, project_id, asset.url, analysis)
            analysed += 1
    session.commit()
    return {"analysed": analysed, "findings_created": findings, "skipped": skipped}


def _absolutize(value: str, asset_url: str) -> str:
    if value.startswith(("http://", "https://")):
        return value[:2000]
    from urllib.parse import urljoin

    try:
        return urljoin(asset_url, value)[:2000]
    except ValueError:
        return ""


# ---------------------------------------------------------------------------
# Traffic import
# ---------------------------------------------------------------------------
@dataclass
class ImportSummary:
    source: str
    imported: int
    endpoints: int
    errors: list[str]

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "imported": self.imported,
            "endpoints": self.endpoints,
            "errors": self.errors,
        }


def detect_traffic_format(filename: str, content: str) -> str:
    lowered_name = (filename or "").lower()
    stripped = (content or "").lstrip()
    if stripped.startswith("<"):
        return "burp"
    if stripped.startswith("{") or stripped.startswith("["):
        return "har"
    if "<items" in stripped[:500]:
        return "burp"
    if lowered_name.endswith(".xml"):
        return "burp"
    if lowered_name.endswith(".har") or lowered_name.endswith(".json"):
        return "har"
    raise ServiceError("cannot detect traffic format; expected Burp XML or HAR JSON")


def import_traffic(session: Session, project_id: int, filename: str, content: str) -> ImportSummary:
    _project(session, project_id)
    source = detect_traffic_format(filename, content)
    errors: list[str] = []
    try:
        if source == "burp":
            items = parse_burp_xml(content)
        else:
            items = parse_har(content)
    except (BurpParseError, HarParseError) as exc:
        raise ServiceError(str(exc)) from exc

    imported = 0
    endpoint_count = 0
    for item in items:
        try:
            info = analyze_request(
                item.method, item.url, item.request_headers, item.request_body
            )
        except ValueError as exc:  # noqa: PERF203 - per item tolerance
            errors.append(f"{item.url}: {exc}")
            continue

        transaction = HttpTransaction(
            project_id=project_id,
            source=source,
            method=info.method,
            url=item.url[:2000],
            request_headers=redact_headers(info.headers),
            request_body=(info.body or "")[:8000],
            response_status=item.response_status,
            response_headers=redact_headers(item.response_headers),
            response_body_preview=(item.response_body or "")[:4000],
        )
        session.add(transaction)
        imported += 1

        record_endpoint(
            session,
            project_id,
            method=info.method,
            path=info.path[:1000],
            full_url=item.url[:2000],
            source=source,
            parameters=[
                {"name": name, "category": category}
                for name, category in classify_parameters(info.parameter_names())
            ],
            confidence=1.0,
            auth_hint=info.auth_hint,
        )
        endpoint_count += 1

        checks = check_security_headers(
            item.response_headers,
            url=item.url,
            is_https=item.url.lower().startswith("https://"),
        )
        for check in checks:
            if check.status == "pass" or check.severity == "Info":
                continue
            _finding_from_check(session, project_id, item.url, check)

    log_event(
        session,
        "traffic.imported",
        project_id=project_id,
        target=filename,
        detail={"source": source, "items": imported, "endpoints": endpoint_count},
    )
    session.commit()
    return ImportSummary(source=source, imported=imported, endpoints=endpoint_count, errors=errors)


# ---------------------------------------------------------------------------
# Inventory and findings
# ---------------------------------------------------------------------------
def record_endpoint(
    session: Session,
    project_id: int,
    *,
    method: str,
    path: str,
    full_url: str = "",
    source: str = "traffic",
    parameters: list[dict[str, Any]] | None = None,
    confidence: float = 0.5,
    auth_hint: str = "",
) -> Endpoint:
    method = (method or "GET").upper()
    existing = (
        session.query(Endpoint)
        .filter(
            Endpoint.project_id == project_id,
            Endpoint.method == method,
            Endpoint.path == path,
        )
        .one_or_none()
    )
    now = datetime.now(timezone.utc)
    if existing is None:
        existing = Endpoint(
            project_id=project_id,
            method=method,
            path=path,
            full_url=full_url,
            source=source,
            parameters=parameters or [],
            confidence=confidence,
            auth_hint=auth_hint,
            times_seen=1,
            first_seen=now,
            last_seen=now,
        )
        session.add(existing)
        session.flush()
        return existing
    existing.times_seen += 1
    existing.last_seen = now
    existing.confidence = max(existing.confidence, confidence)
    if auth_hint and not existing.auth_hint:
        existing.auth_hint = auth_hint
    if full_url and not existing.full_url:
        existing.full_url = full_url
    if parameters:
        known = {p.get("name") for p in existing.parameters or []}
        merged = list(existing.parameters or [])
        merged.extend(p for p in parameters if p.get("name") not in known)
        existing.parameters = merged
    session.flush()
    return existing


def upsert_finding(
    session: Session,
    project_id: int,
    *,
    title: str,
    category: str,
    endpoint: str,
    method: str,
    severity: str,
    confidence: float,
    description: str,
    remediation: str = "",
    impact: str = "",
    evidence_payload: dict[str, Any] | None = None,
    source: str = "deterministic",
    status: str = "suspected",
    reproduction_steps: list[str] | None = None,
    ai_generated: bool = False,
) -> Finding | None:
    existing = (
        session.query(Finding)
        .filter(
            Finding.project_id == project_id,
            Finding.title == title[:300],
            Finding.endpoint == endpoint[:1000],
            Finding.method == (method or "").upper(),
        )
        .one_or_none()
    )
    if existing is not None:
        existing.updated_at = datetime.now(timezone.utc)
        return existing

    finding = Finding(
        project_id=project_id,
        title=title[:300],
        category=category,
        endpoint=endpoint[:1000],
        method=(method or "").upper()[:10],
        severity=severity if severity in SEVERITY_ORDER else "Info",
        confidence=max(0.0, min(1.0, float(confidence))),
        status=status,
        description=description,
        impact=impact,
        remediation=remediation,
        reproduction_steps=reproduction_steps or [],
        source=source,
        ai_generated=ai_generated,
    )
    session.add(finding)
    session.flush()

    if evidence_payload is not None:
        path = save_json_artifact(project_id, f"finding_{finding.id}", evidence_payload)
        session.add(
            Evidence(
                finding_id=finding.id,
                kind="check_output",
                summary="Deterministic check output and captured values (secrets redacted).",
                artifact_path=str(path),
                sanitized=True,
            )
        )
    session.commit()
    return finding


def list_findings(
    session: Session,
    project_id: int,
    *,
    severity: str | None = None,
    status: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> list[Finding]:
    query = session.query(Finding).filter(Finding.project_id == project_id)
    if severity:
        query = query.filter(Finding.severity == severity)
    if status:
        query = query.filter(Finding.status == status)
    query = query.order_by(Finding.id.desc())
    if limit is not None:
        query = query.limit(limit).offset(offset)
    return query.all()


def count_findings(
    session: Session,
    project_id: int,
    *,
    severity: str | None = None,
    status: str | None = None,
) -> int:
    query = session.query(Finding).filter(Finding.project_id == project_id)
    if severity:
        query = query.filter(Finding.severity == severity)
    if status:
        query = query.filter(Finding.status == status)
    return query.count()


def update_finding(
    session: Session,
    finding_id: int,
    *,
    status: str | None = None,
    severity: str | None = None,
    impact: str | None = None,
    remediation: str | None = None,
    actor: str = "analyst",
) -> Finding:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise ServiceError("finding not found")
    if status:
        finding.status = status
    if severity:
        finding.severity = severity
    if impact is not None:
        finding.impact = impact
    if remediation is not None:
        finding.remediation = remediation
    log_event(
        session,
        "finding.updated",
        project_id=finding.project_id,
        target=str(finding.id),
        actor=actor,
        detail={"status": finding.status, "severity": finding.severity},
    )
    session.commit()
    return finding


def finding_key(finding) -> str:
    return "|".join([
        (finding.title or "").strip().lower(),
        (finding.endpoint or "").strip(),
        (finding.method or "").upper(),
    ])


def assessment_summary(session: Session, project_id: int) -> dict[str, Any]:
    project = _project(session, project_id)
    findings = session.query(Finding).filter(Finding.project_id == project_id).all()
    by_severity: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_status[finding.status] = by_status.get(finding.status, 0) + 1
    return {
        "project": {
            "id": project.id,
            "name": project.name,
            "roots": project.root_urls,
            "created_at": project.created_at,
            "allow_private_networks": project.allow_private_networks,
        },
        "counts": {
            "pages": session.query(Page).filter(Page.project_id == project_id).count(),
            "assets": session.query(Asset).filter(Asset.project_id == project_id).count(),
            "endpoints": session.query(Endpoint).filter(Endpoint.project_id == project_id).count(),
            "transactions": session.query(HttpTransaction)
            .filter(HttpTransaction.project_id == project_id)
            .count(),
            "findings": len(findings),
        },
        "findings_by_severity": by_severity,
        "findings_by_status": by_status,
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _project(session: Session, project_id: int) -> Project:
    project = session.get(Project, project_id)
    if project is None:
        raise ServiceError(f"project {project_id} not found")
    return project


def _add_rule(
    session: Session, project_id: int, rule_type: str, pattern: str, *, allow: bool, note: str
) -> ScopeRule:
    rule = ScopeRule(
        project_id=project_id,
        rule_type=rule_type,
        pattern=pattern,
        allow=allow,
        note=note,
    )
    session.add(rule)
    session.flush()
    return rule


def _host_of(url: str) -> str:
    from core.url_policy import host_of

    return host_of(url)


__all__ = [
    "DbCrawlStore",
    "ImportSummary",
    "ServiceError",
    "add_scope_rule",
    "analyze_stored_assets",
    "assessment_summary",
    "create_project",
    "detect_traffic_format",
    "import_traffic",
    "list_findings",
    "list_scope_rules",
    "record_endpoint",
    "run_crawl_job",
    "run_passive_checks",
    "scope_manager_for",
    "start_crawl",
    "stop_crawl",
    "update_finding",
    "upsert_finding",
    "canonical_key",
]
