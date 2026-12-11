"""Cookie flag analysis."""

from __future__ import annotations

from dataclasses import dataclass

from engines.web.headers import CheckResult


@dataclass(frozen=True)
class ParsedCookie:
    name: str
    value: str
    secure: bool = False
    httponly: bool = False
    samesite: str = ""
    domain: str = ""
    path: str = ""
    max_age: int | None = None


def parse_set_cookie(header_value: str) -> ParsedCookie | None:
    if not header_value or "=" not in header_value:
        return None
    parts = [p.strip() for p in header_value.split(";")]
    name, _, value = parts[0].partition("=")
    if not name.strip():
        return None
    cookie = ParsedCookie(name=name.strip(), value=value.strip())
    attrs: dict[str, str | bool] = {}
    for attribute in parts[1:]:
        key, sep, attr_value = attribute.partition("=")
        key = key.strip().lower()
        attrs[key] = attr_value.strip() if sep else True
    return ParsedCookie(
        name=cookie.name,
        value=cookie.value,
        secure=bool(attrs.get("secure")),
        httponly=bool(attrs.get("httponly")),
        samesite=str(attrs.get("samesite", "")).lower() if attrs.get("samesite") else "",
        domain=str(attrs.get("domain", "")) if attrs.get("domain") else "",
        path=str(attrs.get("path", "")) if attrs.get("path") else "",
        max_age=int(attrs["max-age"]) if str(attrs.get("max-age", "")).isdigit() else None,
    )


def check_cookies(set_cookie_values: list[str], *, is_https: bool = True) -> list[CheckResult]:
    results: list[CheckResult] = []
    for raw in set_cookie_values or []:
        cookie = parse_set_cookie(raw)
        if cookie is None:
            continue
        evidence = {"cookie": cookie.name}
        if is_https and not cookie.secure:
            results.append(
                CheckResult(
                    check="cookie_missing_secure",
                    category="cookies",
                    severity="Low",
                    status="weak",
                    detail=f"Cookie '{cookie.name}' has no Secure attribute.",
                    remediation="Set the Secure attribute on all cookies.",
                    evidence=evidence,
                )
            )
        if not cookie.httponly:
            results.append(
                CheckResult(
                    check="cookie_missing_httponly",
                    category="cookies",
                    severity="Low",
                    status="weak",
                    detail=f"Cookie '{cookie.name}' has no HttpOnly attribute.",
                    remediation="Set HttpOnly on cookies that scripts do not need.",
                    evidence=evidence,
                )
            )
        if not cookie.samesite:
            results.append(
                CheckResult(
                    check="cookie_missing_samesite",
                    category="cookies",
                    severity="Low",
                    status="weak",
                    detail=f"Cookie '{cookie.name}' has no SameSite attribute.",
                    remediation="Set SameSite=Lax or Strict unless cross-site use is required.",
                    evidence=evidence,
                )
            )
        elif cookie.samesite == "none" and not cookie.secure:
            results.append(
                CheckResult(
                    check="cookie_samesite_none_without_secure",
                    category="cookies",
                    severity="Medium",
                    status="weak",
                    detail=f"Cookie '{cookie.name}' uses SameSite=None without Secure; browsers reject this.",
                    remediation="Add Secure when SameSite=None is required.",
                    evidence=evidence,
                )
            )
        if cookie.domain.startswith(".") and cookie.domain.count(".") == 1:
            results.append(
                CheckResult(
                    check="cookie_broad_domain",
                    category="cookies",
                    severity="Info",
                    status="weak",
                    detail=f"Cookie '{cookie.name}' is set for a parent domain and reaches all subdomains.",
                    remediation="Scope cookies to the narrowest host that needs them.",
                    evidence=evidence,
                )
            )
    return results
