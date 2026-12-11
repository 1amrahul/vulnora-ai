"""Security tests for Vulnora-AI itself: scope, SSRF and artefact handling."""

from __future__ import annotations

import httpx
import pytest

from core.evidence_manager import EvidenceError, read_artifact, save_artifact
from core.scope_manager import ScopeManager, ScopeRuleSpec
from crawler.crawler import CrawlLimits, InMemoryCrawlStore, Crawler
from crawler.fetcher import SafeFetcher


def scoped_manager(resolver=None) -> ScopeManager:
    return ScopeManager(
        [
            ScopeRuleSpec("host", "example.com"),
            ScopeRuleSpec("url_prefix", "https://example.com/"),
        ],
        resolver=resolver or (lambda _h: ["93.184.216.34"]),
    )


def test_redirect_to_out_of_scope_host_is_blocked_and_not_requested() -> None:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if str(request.url).endswith("/go"):
            return httpx.Response(302, headers={"location": "https://evil.example.net/steal"})
        return httpx.Response(200, text="<html></html>", headers={"content-type": "text/html"})

    scope = scoped_manager()
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    fetcher = SafeFetcher(scope, client=client)

    result = fetcher.fetch("https://example.com/go")

    assert result.ok is False
    assert "redirect blocked" in result.error
    assert result.final_url == "https://example.com/go"
    assert not any("evil.example.net" in url for url in requested)


def test_relative_redirect_inside_scope_is_followed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/start"):
            return httpx.Response(302, headers={"location": "/final"})
        return httpx.Response(200, text="done", headers={"content-type": "text/plain"})

    scope = scoped_manager()
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    fetcher = SafeFetcher(scope, client=client)
    result = fetcher.fetch("https://example.com/start")

    assert result.status_code == 200
    assert result.final_url == "https://example.com/final"
    assert result.redirects == ("https://example.com/final",)


def test_dns_rebinding_is_denied_when_address_changes_to_private() -> None:
    addresses = ["93.184.216.34"]

    def resolver(_host: str) -> list[str]:
        return addresses[:]

    scope = scoped_manager(resolver=resolver)
    assert scope.evaluate("https://example.com/").allowed

    addresses[:] = ["10.0.0.5"]
    decision = scope.evaluate("https://example.com/")
    assert not decision.allowed
    assert "destination rejected" in decision.reason


def test_private_network_target_is_denied_by_default() -> None:
    scope = ScopeManager(
        [ScopeRuleSpec("host", "127.0.0.1")],
        resolver=lambda _h: ["127.0.0.1"],
    )
    decision = scope.evaluate("http://127.0.0.1:8080/admin")
    assert not decision.allowed
    assert "forbidden" in decision.reason or "private" in decision.reason


def test_metadata_service_address_is_denied() -> None:
    scope = ScopeManager([ScopeRuleSpec("host", "169.254.169.254")], resolver=lambda _h: [])
    decision = scope.evaluate("http://169.254.169.254/latest/meta-data/")
    assert not decision.allowed


def test_state_changing_method_is_refused_for_passive_scope() -> None:
    scope = scoped_manager()
    client = httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200)))
    fetcher = SafeFetcher(scope, client=client)
    result = fetcher.fetch("https://example.com/api/users", "POST")
    assert result.status_code == 0
    assert "not permitted" in result.error


def test_crawl_never_requests_out_of_scope_assets() -> None:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if str(request.url).rstrip("/") == "https://example.com":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<script src="https://cdn.evil.example.net/tracker.js"></script>',
            )
        return httpx.Response(200)

    store = InMemoryCrawlStore()
    crawler = Crawler(
        scoped_manager(),
        fetcher=SafeFetcher(
            scoped_manager(),
            client=httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False),
        ),
        limits=CrawlLimits(max_depth=2, max_pages=5, requests_per_second=1000),
        store=store,
        sleep=lambda _s: None,
        clock=lambda: 0.0,
    )
    result = crawler.run(["https://example.com/"])

    assert result.assets == []
    assert any("cdn.evil.example.net" in item["url"] for item in result.skipped_out_of_scope)
    assert not any("evil.example.net" in url for url in requested)


def test_evidence_file_name_cannot_escape_project_directory() -> None:
    path = save_artifact(1, "../../../evil", b"data")
    resolved = path.resolve()
    assert resolved.parent.name == "project_1"
    assert resolved.name.startswith("evil")


def test_evidence_reader_refuses_paths_outside_artifact_directory(tmp_path) -> None:
    outside = tmp_path / "secret.txt"
    outside.write_text("do not read")
    with pytest.raises(EvidenceError):
        read_artifact(outside)


def test_non_text_content_type_is_not_downloaded() -> None:
    scope = scoped_manager()
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200, headers={"content-type": "application/octet-stream"}, content=b"PK\x03\x04"
            )
        )
    )
    fetcher = SafeFetcher(scope, client=client)
    result = fetcher.fetch("https://example.com/download")
    assert "blocked non-text content type" in result.error
    assert result.content == b""


def test_response_size_limit_is_applied() -> None:
    scope = scoped_manager()
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200, headers={"content-type": "text/plain"}, text="x" * 5000
            )
        )
    )
    fetcher = SafeFetcher(scope, client=client, max_bytes=1000)
    result = fetcher.fetch("https://example.com/big")
    assert result.truncated is True
    assert len(result.content) == 1000


def test_redirect_loop_is_stopped() -> None:
    scope = scoped_manager()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/loop"})

    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    fetcher = SafeFetcher(scope, client=client, max_redirects=3)
    result = fetcher.fetch("https://example.com/loop")
    assert "too many redirects" in result.error
