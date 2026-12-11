"""Deterministic web checks."""

from __future__ import annotations

from engines.web.cookies import check_cookies, parse_set_cookie
from engines.web.cors import check_cors
from engines.web.headers import check_security_headers

GOOD_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=()",
}


def checks_by_name(headers: dict[str, str], url: str = "https://example.com/"):
    return {result.check: result for result in check_security_headers(headers, url=url)}


def test_good_headers_pass() -> None:
    results = checks_by_name(GOOD_HEADERS)
    assert results["content_security_policy"].status == "pass"
    assert results["strict_transport_security"].status == "pass"
    assert results["x_content_type_options"].status == "pass"
    assert results["clickjacking_protection"].status == "pass"


def test_missing_csp_is_reported() -> None:
    results = checks_by_name({})
    assert results["content_security_policy"].status == "missing"
    assert results["content_security_policy"].severity == "Medium"


def test_report_only_csp_is_weak_and_unenforced() -> None:
    results = checks_by_name({"Content-Security-Policy-Report-Only": "default-src 'self'"})
    assert results["content_security_policy"].status == "weak"


def test_unsafe_inline_csp_is_flagged() -> None:
    results = checks_by_name({"Content-Security-Policy": "script-src 'unsafe-inline'"})
    assert "content_security_policy_weak_directive" in results


def test_hsts_not_expected_on_plain_http() -> None:
    results = checks_by_name(GOOD_HEADERS, url="http://example.com/")
    assert "strict_transport_security" not in results


def test_server_banner_disclosure() -> None:
    results = checks_by_name({"Server": "nginx/1.18.0"})
    assert results["server_banner_disclosure"].status == "weak"


def test_cookie_flags() -> None:
    parse = parse_set_cookie("session=abc; Path=/; HttpOnly")
    assert parse is not None
    assert parse.httponly is True
    assert parse.secure is False

    results = check_cookies(["session=abc; Path=/"])
    checks = {result.check for result in results}
    assert {"cookie_missing_secure", "cookie_missing_httponly", "cookie_missing_samesite"} <= checks


def test_secure_cookie_passes() -> None:
    results = check_cookies(["session=abc; Secure; HttpOnly; SameSite=Lax"])
    assert results == []


def test_cors_wildcard_with_credentials_is_high() -> None:
    results = check_cors(
        {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        }
    )
    assert results[0].severity == "High"


def test_cors_reflected_origin_needs_review() -> None:
    results = check_cors(
        {
            "Access-Control-Allow-Origin": "https://app.example.com",
            "Access-Control-Allow-Credentials": "true",
        },
        request_origin="https://app.example.com",
    )
    assert any(result.check == "cors_reflected_origin_with_credentials" for result in results)


def test_cors_absent_returns_nothing() -> None:
    assert check_cors({}) == []
