"""CORS configuration checks."""

from __future__ import annotations

from engines.web.headers import CheckResult


def check_cors(headers: dict[str, str], *, request_origin: str = "") -> list[CheckResult]:
    lowered = {k.lower(): v.strip() for k, v in (headers or {}).items()}
    allow_origin = lowered.get("access-control-allow-origin", "")
    allow_credentials = lowered.get("access-control-allow-credentials", "").lower() == "true"
    allow_methods = lowered.get("access-control-allow-methods", "")
    results: list[CheckResult] = []

    if not allow_origin:
        return results

    evidence = {
        "access-control-allow-origin": allow_origin[:200],
        "access-control-allow-credentials": str(allow_credentials).lower(),
    }

    if allow_origin == "*" and allow_credentials:
        results.append(
            CheckResult(
                check="cors_wildcard_with_credentials",
                category="cors",
                severity="High",
                status="weak",
                detail="Wildcard origin is combined with credentials. Browsers block this, but some proxies do not.",
                remediation="Return an explicit, allowlisted origin when credentials are allowed.",
                evidence=evidence,
            )
        )
    elif allow_origin == "*":
        results.append(
            CheckResult(
                check="cors_wildcard_origin",
                category="cors",
                severity="Info",
                status="info",
                detail="Any origin may read unauthenticated responses.",
                remediation="Restrict the origin to trusted applications.",
                evidence=evidence,
            )
        )

    if request_origin and allow_origin == request_origin and allow_credentials:
        results.append(
            CheckResult(
                check="cors_reflected_origin_with_credentials",
                category="cors",
                severity="Medium",
                status="needs_review",
                detail="The request Origin is reflected with credentials allowed. Confirm that only allowlisted origins are reflected.",
                remediation="Validate the Origin against a fixed allowlist before reflecting it.",
                evidence={**evidence, "reflected_origin": request_origin[:200]},
            )
        )

    if allow_origin == "null":
        results.append(
            CheckResult(
                check="cors_null_origin",
                category="cors",
                severity="Medium",
                status="weak",
                detail="The 'null' origin is allowed, which sandboxed documents can send.",
                remediation="Do not allow the null origin.",
                evidence=evidence,
            )
        )

    if allow_methods and any(m in allow_methods.upper() for m in ("PUT", "DELETE", "PATCH")):
        results.append(
            CheckResult(
                check="cors_state_changing_methods",
                category="cors",
                severity="Info",
                status="info",
                detail=f"State-changing methods are exposed cross-origin: {allow_methods[:120]}",
                remediation="Limit allowed methods to what the cross-origin client needs.",
                evidence=evidence,
            )
        )
    return results
