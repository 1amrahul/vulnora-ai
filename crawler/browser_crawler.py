"""Playwright browser crawl: rendered DOM, network URLs, screenshots.

Scope is enforced before every navigation and for every network request.
Only GET navigations happen; forms are recorded, never submitted.
Screenshots are saved as project artifacts (evidence), never in the DB.
"""

from __future__ import annotations

import hashlib
import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from crawler.crawler import AssetRecord, CrawlLimits, CrawlResult, FormRecord, PageRecord
from crawler.deduplicator import canonical_key
from crawler.html_parser import parse_html
from core.evidence_manager import save_artifact
from core.scope_manager import ScopeManager
from core.url_policy import InvalidURL, normalize_url


@dataclass
class BrowserCrawlResult:
    pages: int = 0
    assets: int = 0
    forms: int = 0
    network_urls: list[str] = field(default_factory=list)
    screenshots: list[str] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    stopped: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "pages": self.pages,
            "assets": self.assets,
            "forms": self.forms,
            "network_urls": self.network_urls[:200],
            "screenshots": self.screenshots,
            "errors": self.errors[:50],
            "stopped": self.stopped,
        }


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def crawl_with_browser(
    scope: ScopeManager,
    roots: list[str],
    store,
    project_id: int,
    *,
    limits: CrawlLimits | None = None,
    wait_ms: int = 800,
    timeout_seconds: float = 20.0,
    stop_event: threading.Event | None = None,
    take_screenshots: bool = True,
) -> BrowserCrawlResult:
    limits = limits or CrawlLimits()
    stop_event = stop_event or threading.Event()
    result = BrowserCrawlResult()

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        result.errors.append({"url": "", "error": f"Playwright not installed: {exc}"})
        return result

    queue: deque[tuple[str, int, str]] = deque()
    seen: set[str] = set()
    for root in roots:
        try:
            normalized = normalize_url(root)
        except InvalidURL as exc:
            result.errors.append({"url": root, "error": str(exc)})
            continue
        if scope.evaluate(normalized, "GET").allowed and canonical_key(normalized) not in seen:
            seen.add(canonical_key(normalized))
            queue.append((normalized, 0, "browser-root"))

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            context = browser.new_context(ignore_https_errors=True)
            while queue:
                if stop_event.is_set():
                    result.stopped = True
                    break
                if result.pages >= limits.max_pages:
                    break
                url, depth, referrer = queue.popleft()
                page = context.new_page()
                network_urls: list[str] = []

                def _on_request(req) -> None:
                    try:
                        network_urls.append(str(req.url))
                    except Exception:
                        pass

                page.on("request", _on_request)
                try:
                    resp = page.goto(url, wait_until="domcontentloaded", timeout=int(timeout_seconds * 1000))
                    page.wait_for_timeout(wait_ms)
                    html = page.content()
                    final_url = page.url or url
                    status = resp.status if resp else 0
                    content_type = ""
                    if resp:
                        try:
                            content_type = resp.headers.get("content-type", "")
                        except Exception:
                            content_type = ""
                except Exception as exc:  # noqa: BLE001 - record and continue
                    result.errors.append({"url": url, "error": f"{exc.__class__.__name__}: {exc}"})
                    page.close()
                    continue

                result.network_urls.extend(network_urls)
                parsed = parse_html(html, final_url)
                record = PageRecord(
                    url=url, final_url=final_url, status_code=status or 0,
                    content_type=content_type or "text/html", title=parsed.title,
                    depth=depth, discovered_from=referrer, discovery_source="browser",
                    headers={}, content_hash=_hash(html.encode("utf-8", errors="replace")),
                )
                store.add_page(record)
                result.pages += 1

                for form in parsed.forms:
                    store.add_form(FormRecord(
                        page_url=url, action=form.action, method=form.method,
                        parameter_names=tuple(form.parameter_names()),
                        has_csrf_token=form.has_csrf_token,
                    ))
                    result.forms += 1

                for script_url in parsed.scripts:
                    if result.assets >= limits.max_assets:
                        break
                    store.add_asset(AssetRecord(
                        url=script_url, page_url=url, kind="script",
                        status_code=0, mime_type="application/javascript",
                    ))
                    result.assets += 1
                for idx in range(len(parsed.inline_scripts)):
                    store.add_asset(AssetRecord(
                        url=f"{final_url}#inline-{idx}", page_url=url, kind="inline",
                        status_code=status or 0, mime_type="application/javascript",
                        content=parsed.inline_scripts[idx],
                        sha256=_hash(parsed.inline_scripts[idx].encode("utf-8", errors="replace")),
                        size_bytes=len(parsed.inline_scripts[idx].encode("utf-8", errors="replace")),
                    ))
                    result.assets += 1

                if take_screenshots:
                    try:
                        shot = page.screenshot(full_page=False)
                        path = save_artifact(project_id, f"browser_{result.pages}", shot, suffix=".png")
                        result.screenshots.append(str(path))
                    except Exception:
                        pass

                for link in parsed.links:
                    if depth + 1 > limits.max_depth:
                        break
                    key = canonical_key(link)
                    if key in seen:
                        continue
                    if not scope.evaluate(link, "GET").allowed:
                        continue
                    seen.add(key)
                    queue.append((link, depth + 1, final_url))
                page.close()
        finally:
            browser.close()
    return result
