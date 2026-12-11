"""Crawler behaviour with a mocked transport. No real network is used."""

from __future__ import annotations

import threading

import httpx
import pytest

from crawler.crawler import CrawlLimits, InMemoryCrawlStore, Crawler
from crawler.fetcher import SafeFetcher
from core.scope_manager import ScopeManager, ScopeRuleSpec

HOME = """
<html><head><title>Home</title><script src="/static/app.js"></script></head>
<body>
  <a href="/page2">Page two</a>
  <a href="https://evil.example.net/steal">Out of scope</a>
  <form action="/login" method="post"><input name="user"><input name="pass"></form>
  <script>fetch("/api/v2/reports");</script>
</body></html>
"""

PAGE2 = "<html><head><title>Page two</title></head><body>ok</body></html>"
APP_JS = 'const url = "/api/v1/users"; axios.get("/api/v1/users");'


def build_scope() -> ScopeManager:
    return ScopeManager(
        [
            ScopeRuleSpec("host", "example.com"),
            ScopeRuleSpec("url_prefix", "https://example.com/"),
        ],
        resolver=lambda _h: ["93.184.216.34"],
    )


def make_crawler(handler, scope=None, limits=None, store=None, stop_event=None) -> Crawler:
    scope = scope or build_scope()
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    fetcher = SafeFetcher(scope, client=client, timeout=5.0)
    return Crawler(
        scope,
        fetcher=fetcher,
        limits=limits or CrawlLimits(max_depth=2, max_pages=10, requests_per_second=1000),
        store=store or InMemoryCrawlStore(),
        stop_event=stop_event,
        sleep=lambda _seconds: None,
        clock=lambda: 0.0,
    )


def standard_handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if url in ("https://example.com/", "https://example.com"):
        return httpx.Response(
            200, headers={"content-type": "text/html; charset=utf-8"}, text=HOME
        )
    if url == "https://example.com/page2":
        return httpx.Response(200, headers={"content-type": "text/html"}, text=PAGE2)
    if url == "https://example.com/static/app.js":
        return httpx.Response(
            200, headers={"content-type": "application/javascript"}, text=APP_JS
        )
    return httpx.Response(404, headers={"content-type": "text/html"}, text="<html></html>")


def test_crawl_discovers_pages_forms_and_assets() -> None:
    store = InMemoryCrawlStore()
    crawler = make_crawler(standard_handler, store=store)
    result = crawler.run(["https://example.com/"])

    assert {page.url for page in result.pages} == {
        "https://example.com/",
        "https://example.com/page2",
    }
    assert any(asset.url.endswith("/static/app.js") for asset in result.assets)
    assert any(asset.kind == "inline" for asset in result.assets)
    assert len(result.forms) == 1
    assert result.forms[0].method == "POST"
    assert result.forms[0].action == "https://example.com/login"
    assert not result.errors


def test_crawl_records_out_of_scope_links_without_fetching_them() -> None:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return standard_handler(request)

    result = make_crawler(handler).run(["https://example.com/"])
    assert any("evil.example.net" in item["url"] for item in result.skipped_out_of_scope)
    assert not any("evil.example.net" in url for url in requested)


def test_crawl_rejects_out_of_scope_root_without_any_request() -> None:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        requested.append(str(request.url))
        return httpx.Response(200)

    result = make_crawler(handler).run(["https://not-in-scope.example/"])
    assert result.pages == []
    assert requested == []
    assert "root url rejected" in result.errors[0]["error"]


def test_crawl_respects_depth_limit() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.rstrip("/") == "https://example.com":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<a href="/level1">1</a>',
            )
        if url.endswith("/level1"):
            return httpx.Response(
                200, headers={"content-type": "text/html"}, text='<a href="/level2">2</a>'
            )
        return httpx.Response(200, headers={"content-type": "text/html"}, text="deep")

    result = make_crawler(handler, limits=CrawlLimits(max_depth=1, requests_per_second=1000)).run(
        ["https://example.com/"]
    )
    urls = {page.url for page in result.pages}
    assert "https://example.com/level1" in urls
    assert "https://example.com/level2" not in urls


def test_crawl_stops_when_stop_event_is_set() -> None:
    stop_event = threading.Event()
    stop_event.set()
    result = make_crawler(standard_handler, stop_event=stop_event).run(["https://example.com/"])
    assert result.stopped is True
    assert result.pages == []


def test_crawl_respects_max_pages() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text='<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>',
        )

    result = make_crawler(handler, limits=CrawlLimits(max_depth=3, max_pages=2)).run(
        ["https://example.com/"]
    )
    assert len(result.pages) <= 2


def test_crawl_records_fetch_errors_and_continues() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/broken"):
            raise httpx.ConnectError("boom", request=request)
        return standard_handler(request)

    crawler = make_crawler(handler)
    result = crawler.run(["https://example.com/broken"])
    assert result.errors and "request failed" in result.errors[0]["error"]


@pytest.mark.parametrize("url", ["https://evil.example.net/", "ftp://example.com/"])
def test_fetcher_refuses_unscoped_urls(url: str) -> None:
    scope = build_scope()
    client = httpx.Client(transport=httpx.MockTransport(standard_handler))
    fetcher = SafeFetcher(scope, client=client)
    result = fetcher.fetch(url)
    assert result.error
    assert result.status_code == 0
