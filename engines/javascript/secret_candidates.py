"""Secret and sensitive-data candidate detection.

Results are candidates, never confirmed credentials. Values are stored redacted
and are never used. Confidence reflects the pattern quality, not whether the
credential is live.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

PATTERNS: tuple[tuple[str, re.Pattern[str], float], ...] = (
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0.9),
    ("aws_secret_access_key", re.compile(r"\baws_secret_access_key\b\s*[:=]\s*['\"]([A-Za-z0-9/+=]{40})['\"]", re.I), 0.85),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), 0.85),
    ("stripe_secret_key", re.compile(r"\bsk_(live|test)_[0-9A-Za-z]{16,}\b"), 0.9),
    ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b"), 0.85),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), 0.8),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), 0.7),
    ("private_key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), 0.9),
    ("basic_auth_url", re.compile(r"https?://[^/\s:@]+:[^/\s:@]+@[^/\s]+"), 0.75),
    ("bearer_literal", re.compile(r"['\"]Bearer\s+[A-Za-z0-9\-._~+/]{16,}['\"]"), 0.7),
    (
        "generic_credential_assignment",
        re.compile(
            r"\b(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password)\b"
            r"\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]",
            re.I,
        ),
        0.55,
    ),
    ("internal_hostname", re.compile(r"https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)[^\s'\"<>]*"), 0.6),
)

FALSE_POSITIVE_VALUES = frozenset(
    {"undefined", "null", "true", "false", "changeme", "your_api_key", "xxx", "example"}
)


@dataclass(frozen=True)
class SecretCandidate:
    kind: str
    redacted_value: str
    line: int
    confidence: float
    context: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "redacted_value": self.redacted_value,
            "line": self.line,
            "confidence": round(self.confidence, 2),
            "context": self.context,
            "status": "candidate",
        }


def redact_value(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-2:]}"


def _line_of(source: str, offset: int) -> int:
    return source.count("\n", 0, max(offset, 0)) + 1


def find_candidates(source: str, *, max_results: int = 200) -> list[SecretCandidate]:
    results: list[SecretCandidate] = []
    seen: set[tuple[str, int]] = set()
    for kind, pattern, confidence in PATTERNS:
        for match in pattern.finditer(source or ""):
            value = match.group(0)
            if kind == "generic_credential_assignment" and len(match.groups()) >= 2:
                value = match.group(2)
            if value.strip().lower() in FALSE_POSITIVE_VALUES:
                continue
            line = _line_of(source, match.start())
            key = (kind, line)
            if key in seen:
                continue
            seen.add(key)
            context = source[max(match.start() - 40, 0) : match.end() + 40].replace("\n", " ")
            results.append(
                SecretCandidate(
                    kind=kind,
                    redacted_value=redact_value(value),
                    line=line,
                    confidence=confidence,
                    context=_redact_context(context, value),
                )
            )
            if len(results) >= max_results:
                return results
    return results


def _redact_context(context: str, value: str) -> str:
    if not value:
        return context
    return context.replace(value, redact_value(value))
