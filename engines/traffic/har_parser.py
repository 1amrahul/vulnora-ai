"""HAR (HTTP Archive) parser."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit, urlunsplit

from engines.traffic.request_analyzer import auth_hint, body_parameters
from engines.traffic.response_analyzer import PREVIEW_LIMIT


@dataclass
class TrafficItem:
    method: str = "GET"
    url: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    response_status: int = 0
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    source: str = "har"
    notes: str = ""
    auth_hint: str = ""


class HarParseError(ValueError):
    pass


def _headers(raw: list[dict] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for entry in raw or []:
        name = str(entry.get("name", "")).strip().lower()
        if not name:
            continue
        value = str(entry.get("value", ""))
        headers[name] = f"{headers[name]}, {value}" if name in headers else value
    return headers


def _rebuild_url(url: str, query_items: list[dict] | None) -> str:
    if not query_items:
        return url
    parts = urlsplit(url)
    pairs = [
        (str(item.get("name", "")), str(item.get("value", "")))
        for item in query_items
        if str(item.get("name", ""))
    ]
    if not pairs:
        return url
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))


def parse_har(har_text: str | bytes | dict) -> list[TrafficItem]:
    if isinstance(har_text, (str, bytes)):
        try:
            document = json.loads(har_text)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise HarParseError(f"invalid HAR JSON: {exc}") from exc
    else:
        document = har_text

    if not isinstance(document, dict):
        raise HarParseError("HAR root must be an object")
    log = document.get("log")
    if not isinstance(log, dict):
        raise HarParseError("HAR document has no 'log' object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise HarParseError("HAR document has no 'entries' list")

    items: list[TrafficItem] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        url = _rebuild_url(str(request.get("url", "")), request.get("queryString"))
        if not url:
            continue
        request_headers = _headers(request.get("headers"))
        post_data = request.get("postData") or {}
        request_body = str(post_data.get("text", "")) if isinstance(post_data, dict) else ""
        if not request_body and isinstance(post_data, dict):
            params = post_data.get("params")
            if isinstance(params, list) and params:
                request_body = urlencode(
                    [
                        (str(p.get("name", "")), str(p.get("value", "")))
                        for p in params
                        if isinstance(p, dict)
                    ]
                )
        response_content = response.get("content") or {}
        body = ""
        if isinstance(response_content, dict):
            body = str(response_content.get("text", ""))[:PREVIEW_LIMIT]
        status = response.get("status", 0)
        try:
            status_code = int(status)
        except (TypeError, ValueError):
            status_code = 0
        response_headers = _headers(response.get("headers"))

        items.append(
            TrafficItem(
                method=str(request.get("method", "GET")).upper(),
                url=url,
                request_headers=request_headers,
                request_body=request_body,
                response_status=status_code,
                response_headers=response_headers,
                response_body=body,
                source="har",
                notes=str(entry.get("comment", ""))[:500],
                auth_hint=auth_hint(request_headers),
            )
        )
    return items


def har_parameters(item: TrafficItem) -> list[tuple[str, str]]:
    return body_parameters(item.request_body, item.request_headers.get("content-type", ""))


__all__ = ["HarParseError", "TrafficItem", "har_parameters", "parse_har"]
