"""Redaction of secrets before storage or a cloud model call."""

from __future__ import annotations

import re
from typing import Any

from engines.javascript.secret_candidates import PATTERNS

SENSITIVE_HEADERS = (
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
    "x-auth-token",
)

HEADER_PATTERN = re.compile(
    r"(?im)^(" + "|".join(re.escape(name) for name in SENSITIVE_HEADERS) + r")\s*:\s*(.+)$"
)
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def redact_text(text: str) -> tuple[str, int]:
    """Return (redacted text, number of replacements)."""
    if not text:
        return "", 0
    count = 0
    redacted = text

    for kind, pattern, _confidence in PATTERNS:
        def _replace(match: re.Match[str], _kind: str = kind) -> str:
            nonlocal count
            count += 1
            return f"[REDACTED:{_kind}]"

        redacted = pattern.sub(_replace, redacted)

    def _header_replace(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}: [REDACTED]"

    redacted = HEADER_PATTERN.sub(_header_replace, redacted)

    def _email_replace(_match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "[REDACTED:email]"

    redacted = EMAIL_PATTERN.sub(_email_replace, redacted)
    return redacted, count


def redact_payload(value: Any) -> tuple[Any, int]:
    """Redact strings inside nested dict and list structures."""
    total = 0
    if isinstance(value, str):
        text, count = redact_text(value)
        return text, count
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_HEADERS:
                result[key] = "[REDACTED]"
                total += 1
                continue
            result[key], count = redact_payload(item)
            total += count
        return result, total
    if isinstance(value, list):
        items: list[Any] = []
        for item in value:
            cleaned, count = redact_payload(item)
            items.append(cleaned)
            total += count
        return items, total
    return value, 0
