"""HTTP request parsing and parameter classification.

Input may come from Burp, HAR or a raw HTTP message. Everything here is pure
string processing: no request is sent.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

SENSITIVE_HEADER_NAMES = frozenset(
    {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}
)

PARAM_CATEGORIES: dict[str, re.Pattern[str]] = {
    "object_identifier": re.compile(
        r"(^id$|_id$|Id$|_ids$|uuid|guid|invoice|order|account|user_?id|object)", re.I
    ),
    "role_or_permission": re.compile(r"(role|admin|permission|scope|privilege|is_?admin|group)", re.I),
    "tenant_identifier": re.compile(r"(tenant|org|company|workspace|team|project)", re.I),
    "file_path": re.compile(r"(file|path|filename|document|upload|download|template)", re.I),
    "redirect_target": re.compile(r"(redirect|next|return|url|continue|callback|target|dest)", re.I),
    "search_or_filter": re.compile(r"(q|query|search|filter|sort|order|page|limit|offset)", re.I),
    "auth_material": re.compile(r"(token|jwt|session|password|secret|api_?key|auth)", re.I),
    "personal_data": re.compile(r"(email|phone|address|name|dob|ssn|iban|card)", re.I),
}


@dataclass
class RawHttpMessage:
    start_line: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""

    @property
    def status_code(self) -> int:
        parts = self.start_line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            return int(parts[1])
        return 0

    @property
    def reason(self) -> str:
        parts = self.start_line.split(" ", 2)
        return parts[2] if len(parts) == 3 else ""


@dataclass
class RequestInfo:
    method: str = "GET"
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    query_params: list[tuple[str, str]] = field(default_factory=list)
    body_params: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    content_type: str = ""
    path: str = ""
    host: str = ""
    auth_hint: str = ""

    def parameter_names(self) -> list[str]:
        names = [k for k, _ in self.query_params] + [k for k, _ in self.body_params]
        return list(dict.fromkeys(names))


def split_message(text: str) -> tuple[str, list[str], str]:
    """Split a raw HTTP message into start line, header lines and body."""
    normalized = (text or "").replace("\r\n", "\n")
    head, _, body = normalized.partition("\n\n")
    lines = head.split("\n") if head else []
    if not lines:
        return "", [], body
    return lines[0], lines[1:], body


def parse_headers(lines: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in lines:
        if not line or line.startswith((" ", "\t")):
            continue
        name, sep, value = line.partition(":")
        if not sep:
            continue
        key = name.strip().lower()
        headers[key] = (headers[key] + ", " + value.strip()) if key in headers else value.strip()
    return headers


def parse_raw_message(text: str) -> RawHttpMessage:
    start_line, header_lines, body = split_message(text)
    return RawHttpMessage(start_line=start_line, headers=parse_headers(header_lines), body=body)


def parse_cookies(cookie_header: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in (cookie_header or "").split(";"):
        name, sep, value = part.partition("=")
        if sep and name.strip():
            cookies[name.strip()] = value.strip()
    return cookies


def body_parameters(body: str, content_type: str = "") -> list[tuple[str, str]]:
    body = (body or "").strip()
    if not body:
        return []
    lowered = (content_type or "").lower()
    if "json" in lowered or body[:1] in "{[":
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            return []
        pairs: list[tuple[str, str]] = []

        def walk(value, prefix: str = "") -> None:
            if isinstance(value, dict):
                for key, item in value.items():
                    walk(item, f"{prefix}.{key}" if prefix else str(key))
            elif isinstance(value, list):
                if prefix:
                    pairs.append((prefix, f"[{len(value)} items]"))
                for index, item in enumerate(value[:5]):
                    walk(item, f"{prefix}[{index}]")
            else:
                pairs.append((prefix, "" if value is None else str(value)[:200]))

        walk(parsed)
        return pairs
    if "x-www-form-urlencoded" in lowered or ("=" in body and "&" in body):
        return parse_qsl(body, keep_blank_values=True)
    return []


def analyze_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str = "",
) -> RequestInfo:
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    parts = urlsplit(url)
    content_type = headers.get("content-type", "")
    info = RequestInfo(
        method=(method or "GET").upper(),
        url=url,
        headers=headers,
        cookies=parse_cookies(headers.get("cookie", "")),
        query_params=parse_qsl(parts.query, keep_blank_values=True),
        body=body or "",
        content_type=content_type,
        path=parts.path or "/",
        host=parts.hostname or "",
    )
    info.body_params = body_parameters(info.body, content_type)
    info.auth_hint = auth_hint(headers, info)
    return info


def auth_hint(headers: dict[str, str], info: RequestInfo | None = None) -> str:
    lowered = {k.lower(): v for k, v in (headers or {}).items()}
    authorization = lowered.get("authorization", "")
    if authorization.lower().startswith("bearer"):
        return "bearer token"
    if authorization.lower().startswith("basic"):
        return "basic auth"
    if lowered.get("x-api-key") or lowered.get("apikey"):
        return "api key header"
    if (info and info.cookies) or lowered.get("cookie"):
        return "cookie session"
    if info and any(cat == "auth_material" for _, cat in classify_parameters(info.parameter_names())):
        return "token parameter"
    return ""


def classify_parameter(name: str) -> str:
    for category, pattern in PARAM_CATEGORIES.items():
        if pattern.search(name or ""):
            return category
    return "unknown"


def classify_parameters(names: list[str]) -> list[tuple[str, str]]:
    return [(name, classify_parameter(name)) for name in names]


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Replace sensitive header values for storage and AI input."""
    redacted: dict[str, str] = {}
    for name, value in headers.items():
        if name.lower() in SENSITIVE_HEADER_NAMES and value:
            redacted[name] = f"REDACTED(len={len(value)})"
        else:
            redacted[name] = value
    return redacted
