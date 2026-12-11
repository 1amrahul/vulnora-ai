"""HTTP response analysis."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from engines.traffic.request_analyzer import parse_raw_message

PREVIEW_LIMIT = 4000


@dataclass
class ResponseInfo:
    status_code: int = 0
    reason: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = ""
    body_preview: str = ""
    body_length: int = 0
    json_top_level_keys: list[str] = field(default_factory=list)
    set_cookies: list[str] = field(default_factory=list)
    is_error_page: bool = False

    @property
    def success(self) -> bool:
        return 200 <= self.status_code < 300


def analyze_response(
    status_code: int,
    headers: dict[str, str] | None = None,
    body: str = "",
    reason: str = "",
) -> ResponseInfo:
    lowered = {k.lower(): v for k, v in (headers or {}).items()}
    content_type = lowered.get("content-type", "")
    info = ResponseInfo(
        status_code=int(status_code or 0),
        reason=reason,
        headers=lowered,
        content_type=content_type,
        body_preview=(body or "")[:PREVIEW_LIMIT],
        body_length=len(body or ""),
    )
    if isinstance(headers, dict):
        for name, value in headers.items():
            if name.lower() == "set-cookie" and value:
                info.set_cookies.append(value)

    if "json" in content_type.lower() or (body or "").strip()[:1] in "{[":
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                info.json_top_level_keys = sorted(parsed.keys())
            elif isinstance(parsed, list):
                info.json_top_level_keys = ["<root array>"]
                if parsed and isinstance(parsed[0], dict):
                    info.json_top_level_keys.extend(sorted(parsed[0].keys()))
        except (json.JSONDecodeError, TypeError):
            pass

    text = (body or "").lower()
    info.is_error_page = bool(
        "stack trace" in text
        or "traceback (most recent call last)" in text
        or ("exception" in text and "at " in text and ".java" in text)
    )
    return info


def analyze_raw_response(text: str) -> ResponseInfo:
    message = parse_raw_message(text)
    return analyze_response(
        message.status_code, message.headers, message.body, reason=message.reason
    )
