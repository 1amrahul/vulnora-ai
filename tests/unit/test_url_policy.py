"""URL normalisation and destination policy."""

from __future__ import annotations

import pytest

from core.url_policy import (
    InvalidURL,
    check_destination,
    host_matches,
    is_forbidden_ip,
    normalize_url,
    url_starts_with,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTPS://Example.COM:443/A/B?x=1#frag", "https://example.com/A/B?x=1"),
        ("http://example.com:80", "http://example.com/"),
        ("http://example.com:8080/a/./b/../c", "http://example.com:8080/a/c"),
        ("https://example.com/path/", "https://example.com/path/"),
        ("https://example.com?q=2", "https://example.com/?q=2"),
    ],
)
def test_normalize_url(raw: str, expected: str) -> None:
    assert normalize_url(raw) == expected


def test_normalize_url_joins_relative_reference() -> None:
    assert normalize_url("/api/v1", "https://example.com/app/") == "https://example.com/api/v1"


@pytest.mark.parametrize("raw", ["ftp://example.com/x", "javascript:alert(1)", "", "/relative"])
def test_normalize_url_rejects_non_http(raw: str) -> None:
    with pytest.raises(InvalidURL):
        normalize_url(raw)


def test_host_matches_exact_and_wildcard() -> None:
    assert host_matches("api.example.com", "api.example.com")
    assert host_matches("a.b.example.com", "*.example.com")
    assert host_matches("example.com", "*.example.com")
    assert not host_matches("example.com.evil.net", "example.com")
    assert not host_matches("evil-example.com", "*.example.com")


def test_url_starts_with_respects_segments() -> None:
    assert url_starts_with("https://example.com/api/v1/x", "https://example.com/api")
    assert not url_starts_with("https://example.com/apix", "https://example.com/api")


@pytest.mark.parametrize(
    ("address", "forbidden"),
    [
        ("127.0.0.1", True),
        ("10.1.2.3", True),
        ("192.168.1.10", True),
        ("169.254.169.254", True),
        ("::1", True),
        ("fd00::1", True),
        ("93.184.216.34", False),
    ],
)
def test_is_forbidden_ip(address: str, forbidden: bool) -> None:
    assert is_forbidden_ip(address) is forbidden


def test_check_destination_blocks_private_address() -> None:
    result = check_destination("http://internal.example", resolver=lambda _h: ["10.0.0.5"])
    assert not result.allowed
    assert "forbidden" in result.reason


def test_check_destination_allows_lab_when_opted_in() -> None:
    result = check_destination(
        "http://127.0.0.1:8000/",
        allow_private=True,
        resolver=lambda _h: ["127.0.0.1"],
    )
    assert result.allowed


def test_check_destination_denies_unresolved_host() -> None:
    result = check_destination("https://does-not-exist.example", resolver=lambda _h: [])
    assert not result.allowed
    assert "resolve" in result.reason


def test_check_destination_denies_when_any_address_is_private() -> None:
    result = check_destination(
        "https://rebind.example", resolver=lambda _h: ["93.184.216.34", "127.0.0.1"]
    )
    assert not result.allowed
