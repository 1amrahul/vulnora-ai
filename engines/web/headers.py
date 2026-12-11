"""Deterministic HTTP security-header checks."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class CheckResult:
    check: str
    category: str
    severity: str
    status: str  # pass | fail | info
    detail: str
    remediation: str = ""
    evidence: dict[str, str] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "check": self.check,
            "category": self.category,
            "severity": self.severity,
            "status": self.status,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


MISSING = "missing"
WEAK = "weak"


def _header(headers: dict[str, str], name: str) -> str:
    for key, value in (headers or {}).items():
        if key.lower() == name.lower():
            return value.strip()
    return ""


def check_security_headers(
    headers: dict[str, str], *, url: str = "", is_https: bool | None = None
) -> list[CheckResult]:
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    results: list[CheckResult] = []
    if is_https is None:
        is_https = url.lower().startswith("https://") if url else True

    csp = headers.get("content-security-policy", "")
    csp_ro = headers.get("content-security-policy-report-only", "")
    if not csp and csp_ro:
        results.append(
            CheckResult(
                check="content_security_policy",
                category="security headers",
                severity="Info",
                status=WEAK,
                detail="Only a report-only Content-Security-Policy is set; it does not block content.",
                remediation="Enforce a Content-Security-Policy after validating the report-only policy.",
                evidence={"content-security-policy-report-only": csp_ro[:300]},
            )
        )
    elif not csp:
        results.append(
            CheckResult(
                check="content_security_policy",
                category="security headers",
                severity="Medium",
                status=MISSING,
                detail="No Content-Security-Policy header. This weakens defence against script injection.",
                remediation="Define a restrictive CSP with explicit script-src and object-src directives.",
            )
        )
    else:
        results.append(
            CheckResult(
                check="content_security_policy",
                category="security headers",
                severity="Info",
                status="pass",
                detail="A Content-Security-Policy header is present.",
                evidence={"content-security-policy": csp[:300]},
            )
        )
        if "unsafe-inline" in csp or "unsafe-eval" in csp:
            results.append(
                CheckResult(
                    check="content_security_policy_weak_directive",
                    category="security headers",
                    severity="Low",
                    status=WEAK,
                    detail="CSP allows 'unsafe-inline' or 'unsafe-eval'.",
                    remediation="Remove unsafe-inline and unsafe-eval; use hashes or nonces.",
                    evidence={"content-security-policy": csp[:300]},
                )
            )

    if is_https:
        hsts = headers.get("strict-transport-security", "")
        if not hsts:
            results.append(
                CheckResult(
                    check="strict_transport_security",
                    category="security headers",
                    severity="Low",
                    status=MISSING,
                    detail="No Strict-Transport-Security header on an HTTPS response.",
                    remediation="Send Strict-Transport-Security with a suitable max-age on HTTPS.",
                )
            )
        elif "max-age=0" in hsts.replace(" ", ""):
            results.append(
                CheckResult(
                    check="strict_transport_security",
                    category="security headers",
                    severity="Low",
                    status=WEAK,
                    detail="HSTS max-age is zero, which disables the policy.",
                    remediation="Set a positive max-age and consider includeSubDomains.",
                    evidence={"strict-transport-security": hsts},
                )
            )
        else:
            results.append(
                CheckResult(
                    check="strict_transport_security",
                    category="security headers",
                    severity="Info",
                    status="pass",
                    detail="HSTS is enabled.",
                    evidence={"strict-transport-security": hsts},
                )
            )

    if not headers.get("x-content-type-options", "").lower().startswith("nosniff"):
        results.append(
            CheckResult(
                check="x_content_type_options",
                category="security headers",
                severity="Low",
                status=MISSING if not headers.get("x-content-type-options") else WEAK,
                detail="X-Content-Type-Options is missing or not 'nosniff'.",
                remediation="Send X-Content-Type-Options: nosniff.",
            )
        )
    else:
        results.append(
            CheckResult(
                check="x_content_type_options",
                category="security headers",
                severity="Info",
                status="pass",
                detail="MIME sniffing protection is enabled.",
            )
        )

    xfo = headers.get("x-frame-options", "").lower()
    frame_ancestors = "frame-ancestors" in csp.lower()
    if not xfo and not frame_ancestors:
        results.append(
            CheckResult(
                check="clickjacking_protection",
                category="security headers",
                severity="Low",
                status=MISSING,
                detail="No X-Frame-Options header and no CSP frame-ancestors directive.",
                remediation="Send X-Frame-Options: DENY or use CSP frame-ancestors.",
            )
        )
    else:
        results.append(
            CheckResult(
                check="clickjacking_protection",
                category="security headers",
                severity="Info",
                status="pass",
                detail="Framing protection is present.",
                evidence={"x-frame-options": xfo or "frame-ancestors set in CSP"},
            )
        )

    if not headers.get("referrer-policy"):
        results.append(
            CheckResult(
                check="referrer_policy",
                category="security headers",
                severity="Info",
                status=MISSING,
                detail="No Referrer-Policy header.",
                remediation="Send Referrer-Policy: no-referrer or strict-origin-when-cross-origin.",
            )
        )

    if not headers.get("permissions-policy") and not headers.get("feature-policy"):
        results.append(
            CheckResult(
                check="permissions_policy",
                category="security headers",
                severity="Info",
                status=MISSING,
                detail="No Permissions-Policy header.",
                remediation="Disable unused browser features with Permissions-Policy.",
            )
        )

    server = headers.get("server", "")
    if server and any(ch.isdigit() for ch in server):
        results.append(
            CheckResult(
                check="server_banner_disclosure",
                category="information disclosure",
                severity="Info",
                status=WEAK,
                detail="Server header discloses a product version.",
                remediation="Remove version details from the Server header.",
                evidence={"server": server[:200]},
            )
        )

    powered_by = headers.get("x-powered-by", "")
    if powered_by:
        results.append(
            CheckResult(
                check="technology_disclosure",
                category="information disclosure",
                severity="Info",
                status=WEAK,
                detail="X-Powered-By discloses the backend technology.",
                remediation="Remove the X-Powered-By header.",
                evidence={"x-powered-by": powered_by[:200]},
            )
        )

    return results


def failing(results: list[CheckResult]) -> list[CheckResult]:
    return [r for r in results if r.status in (MISSING, WEAK)]
