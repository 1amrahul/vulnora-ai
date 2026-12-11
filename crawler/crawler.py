"""Passive, scope-enforced crawler.

Default behaviour is discovery only: GET requests, no form submission, no
state-changing method, strict depth/page/asset/rate limits and a stop signal.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Protocol

from crawler.deduplicator import canonical_key
from crawler.fetcher import FetchResult, SafeFetcher, is_text_content
from crawler.html_parser import ParsedHTML, parse_html
from core.scope_manager import ScopeManager, ScopeViolation
from core.url_policy import InvalidURL, normalize_url


@dataclass
class CrawlLimits:
    max_depth: int = 3
    max_pages: int = 200
    max_assets: int = 300
    requests_per_second: float = 2.0
    request_timeout: float = 10.0
    max_asset_bytes: int = 5_000_000

    def as_dict(self) -> dict[str, float | int]:
        return {
            "max_depth": self.max_depth,
            "max_pages": self.max_pages,
            "max_assets": self.max_assets,
            "requests_per_second": self.requests_per_second,
            "request_timeout": self.request_timeout,
            "max_asset_bytes": self.max_asset_bytes,
        }


@dataclass
class PageRecord:
    url: str
    final_url: str = ""
    status_code: int = 0
    content_type: str = ""
    title: str = ""
    depth: int = 0
    discovered_from: str = ""
    discovery_source: str = "html"
    headers: dict[str, str] = field(default_factory=dict)
    content_hash: str = ""
    in_scope: bool = True


@dataclass
class AssetRecord:
    url: str
    page_url: str = ""
    kind: str = "script"
    status_code: int = 0
    mime_type: str = ""
    size_bytes: int = 0
    sha256: str = ""
    content: str = ""
    sourcemap_url: str = ""


@dataclass
class FormRecord:
    page_url: str
    action: str
    method: str
    parameter_names: tuple[str, ...] = ()
    has_csrf_token: bool = False


@dataclass
class CrawlResult:
    pages: list[PageRecord] = field(default_factory=list)
    assets: list[AssetRecord] = field(default_factory=list)
    forms: list[FormRecord] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    skipped_out_of_scope: list[dict[str, str]] = field(default_factory=list)
    stopped: bool = False
    pages_fetched: int = 0

    def as_stats(self) -> dict[str, int | bool]:
        return {
            "pages": len(self.pages),
            "assets": len(self.assets),
            "forms": len(self.forms),
            "errors": len(self.errors),
            "skipped_out_of_scope": len(self.skipped_out_of_scope),
            "stopped": self.stopped,
            "pages_fetched": self.pages_fetched,
        }


class CrawlStore(Protocol):
    def add_page(self, page: PageRecord) -> None: ...
    def add_asset(self, asset: AssetRecord) -> None: ...
    def add_form(self, form: FormRecord) -> None: ...


class InMemoryCrawlStore:
    """Collector used by tests and by dry runs."""

    def __init__(self) -> None:
        self.pages: list[PageRecord] = []
        self.assets: list[AssetRecord] = []
        self.forms: list[FormRecord] = []

    def add_page(self, page: PageRecord) -> None:
        self.pages.append(page)

    def add_asset(self, asset: AssetRecord) -> None:
        self.assets.append(asset)

    def add_form(self, form: FormRecord) -> None:
        self.forms.append(form)


class Crawler:
    def __init__(
        self,
        scope: ScopeManager,
        *,
        fetcher: SafeFetcher | None = None,
        limits: CrawlLimits | None = None,
        store: CrawlStore | None = None,
        stop_event: threading.Event | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        on_progress: Callable[[dict[str, object]], None] | None = None,
    ) -> None:
        self.scope = scope
        self.limits = limits or CrawlLimits()
        self._owns_fetcher = fetcher is None
        self.fetcher = fetcher or SafeFetcher(
            scope,
            timeout=self.limits.request_timeout,
            max_bytes=2_000_000,
        )
        self.store = store or InMemoryCrawlStore()
        self.stop_event = stop_event or threading.Event()
        self._sleep = sleep
        self._clock = clock
        self._next_allowed = 0.0
        self._on_progress = on_progress
        self.result = CrawlResult()

    def close(self) -> None:
        if self._owns_fetcher:
            self.fetcher.close()

    # -- helpers -------------------------------------------------------------
    def _throttle(self) -> None:
        rps = max(self.limits.requests_per_second, 0.01)
        interval = 1.0 / rps
        now = self._clock()
        if now < self._next_allowed:
            self._sleep(self._next_allowed - now)
            now = self._clock()
        self._next_allowed = now + interval

    def _hash(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    # -- main entry ----------------------------------------------------------
    def run(self, roots: list[str], extra_urls: list[str] | None = None) -> CrawlResult:
        queue: deque[tuple[str, int, str]] = deque()
        seen: set[str] = set()

        for index, root in enumerate(roots):
            try:
                normalized = normalize_url(root)
            except InvalidURL as exc:
                self.result.errors.append({"url": root, "error": f"invalid root url: {exc}"})
                continue
            decision = self.scope.evaluate(normalized, "GET")
            if not decision.allowed:
                self.result.errors.append(
                    {"url": normalized, "error": f"root url rejected: {decision.reason}"}
                )
                continue
            key = canonical_key(normalized)
            if key not in seen:
                seen.add(key)
                queue.append((normalized, 0, f"root#{index + 1}"))

        for url in extra_urls or []:
            try:
                normalized = normalize_url(url)
            except InvalidURL:
                continue
            if not self.scope.is_in_scope(normalized):
                continue
            key = canonical_key(normalized)
            if key not in seen:
                seen.add(key)
                queue.append((normalized, 1, "sitemap"))

        while queue:
            if self.stop_event.is_set():
                self.result.stopped = True
                break
            if self.result.pages_fetched >= self.limits.max_pages:
                break

            url, depth, referrer = queue.popleft()
            self._throttle()
            fetched = self.fetcher.fetch(url, "GET")
            self.result.pages_fetched += 1

            if fetched.error:
                self.result.errors.append({"url": url, "error": fetched.error})
                continue

            content_type = fetched.content_type

            if not is_text_content(content_type):
                self.result.errors.append(
                    {"url": url, "error": f"skipped content type: {content_type}"}
                )
                continue

            is_html = "html" in content_type.lower() or fetched.text.lstrip().lower().startswith(
                "<!doctype html"
            )
            if not is_html:
                if _looks_like_javascript(url, content_type):
                    self._record_asset(
                        fetched,
                        page_url=referrer,
                        kind="script",
                        content=fetched.text,
                    )
                continue

            parsed = parse_html(fetched.text, fetched.final_url or url)
            page = PageRecord(
                url=url,
                final_url=fetched.final_url,
                status_code=fetched.status_code,
                content_type=content_type,
                title=parsed.title,
                depth=depth,
                discovered_from=referrer,
                discovery_source="html",
                headers=fetched.headers,
                content_hash=self._hash(fetched.content),
            )
            self.store.add_page(page)
            self.result.pages.append(page)

            for form in parsed.forms:
                record = FormRecord(
                    page_url=page.url,
                    action=form.action,
                    method=form.method,
                    parameter_names=tuple(form.parameter_names()),
                    has_csrf_token=form.has_csrf_token,
                )
                self.store.add_form(record)
                self.result.forms.append(record)

            # Follow page links, and only GET forms. A POST form action is an
            # endpoint to record, not a page to request.
            crawlable = list(parsed.links)
            crawlable.extend(form.action for form in parsed.forms if form.method == "GET")

            for link in crawlable:
                if depth + 1 > self.limits.max_depth:
                    break
                key = canonical_key(link)
                if key in seen:
                    continue
                decision = self.scope.evaluate(link, "GET")
                if not decision.allowed:
                    self.result.skipped_out_of_scope.append(
                        {"url": link, "reason": decision.reason, "from": page.url}
                    )
                    continue
                seen.add(key)
                queue.append((decision.url, depth + 1, page.url))

            for script_url in parsed.scripts:
                if len(self.result.assets) >= self.limits.max_assets:
                    break
                key = "asset:" + canonical_key(script_url)
                if key in seen:
                    continue
                decision = self.scope.evaluate(script_url, "GET")
                if not decision.allowed:
                    self.result.skipped_out_of_scope.append(
                        {"url": script_url, "reason": decision.reason, "from": page.url}
                    )
                    continue
                seen.add(key)
                self._throttle()
                asset_fetch = self.fetcher.fetch(decision.url, "GET")
                self.result.pages_fetched += 1
                if asset_fetch.error:
                    self.result.errors.append({"url": script_url, "error": asset_fetch.error})
                    continue
                if len(asset_fetch.content) > self.limits.max_asset_bytes:
                    self.result.errors.append(
                        {"url": script_url, "error": "asset larger than configured limit"}
                    )
                    continue
                self._record_asset(
                    asset_fetch, page_url=page.url, kind="script", content=asset_fetch.text
                )

            for inline in parsed.inline_scripts:
                if len(self.result.assets) >= self.limits.max_assets:
                    break
                encoded = inline.encode("utf-8", errors="replace")
                if len(encoded) > self.limits.max_asset_bytes:
                    continue
                asset = AssetRecord(
                    url=f"{page.url}#inline-{len(self.result.assets)}",
                    page_url=page.url,
                    kind="inline",
                    status_code=fetched.status_code,
                    mime_type="application/javascript",
                    size_bytes=len(encoded),
                    sha256=self._hash(encoded),
                    content=inline,
                )
                self.store.add_asset(asset)
                self.result.assets.append(asset)

            if self._on_progress is not None:
                self._on_progress(self.result.as_stats())

        self.result.stopped = self.stop_event.is_set()
        return self.result

    def _record_asset(self, fetched: FetchResult, *, page_url: str, kind: str, content: str) -> None:
        asset = AssetRecord(
            url=fetched.final_url or fetched.url,
            page_url=page_url,
            kind=kind,
            status_code=fetched.status_code,
            mime_type=fetched.content_type,
            size_bytes=len(fetched.content),
            sha256=self._hash(fetched.content),
            content=content,
        )
        self.store.add_asset(asset)
        self.result.assets.append(asset)


def _looks_like_javascript(url: str, content_type: str) -> bool:
    lowered_url = url.lower()
    lowered_type = (content_type or "").lower()
    return (
        lowered_url.endswith(".js")
        or "javascript" in lowered_type
        or "ecmascript" in lowered_type
    )


def crawl_urls(
    roots: list[str],
    scope: ScopeManager,
    *,
    limits: CrawlLimits | None = None,
    store: CrawlStore | None = None,
    stop_event: threading.Event | None = None,
    fetcher: SafeFetcher | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> CrawlResult:
    """Convenience wrapper used by tests and scripts."""
    crawler = Crawler(
        scope,
        fetcher=fetcher,
        limits=limits,
        store=store,
        stop_event=stop_event,
        sleep=sleep,
        clock=clock,
    )
    try:
        return crawler.run(roots)
    finally:
        crawler.close()


__all__ = [
    "CrawlLimits",
    "CrawlResult",
    "Crawler",
    "CrawlStore",
    "InMemoryCrawlStore",
    "PageRecord",
    "AssetRecord",
    "FormRecord",
    "crawl_urls",
    "ScopeViolation",
]
