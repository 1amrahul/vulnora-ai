"""Burp Suite XML export parser.

Burp exports ``<items>`` where request and response may be base64 encoded. The
parser is tolerant: missing or malformed fields are skipped, not fatal.
"""

from __future__ import annotations

import base64
import binascii
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from engines.traffic.request_analyzer import (
    auth_hint,
    parse_headers,
    parse_raw_message,
    split_message,
)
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
    source: str = "burp"
    notes: str = ""
    auth_hint: str = ""


class BurpParseError(ValueError):
    pass


def _decode(element: ET.Element | None) -> str:
    if element is None or element.text is None:
        return ""
    raw = element.text
    if (element.get("base64") or "").lower() == "true":
        try:
            return base64.b64decode(raw).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError):
            return ""
    return raw


def _element_text(item: ET.Element, name: str) -> str:
    return (item.findtext(name) or "").strip()


def parse_burp_xml(xml_text: str | bytes) -> list[TrafficItem]:
    if isinstance(xml_text, bytes):
        xml_text = xml_text.decode("utf-8", errors="replace")
    if not (xml_text or "").strip():
        raise BurpParseError("empty Burp export")
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError as exc:
        raise BurpParseError(f"invalid Burp XML: {exc}") from exc

    items: list[TrafficItem] = []
    for element in root.iter("item"):
        method = _element_text(element, "method").upper()
        protocol = _element_text(element, "protocol") or "https"
        host = _element_text(element, "host")
        port = _element_text(element, "port")
        path = _element_text(element, "path") or "/"
        url = _element_text(element, "url")

        request_text = _decode(element.find("request"))
        response_text = _decode(element.find("response"))
        request_message = parse_raw_message(request_text) if request_text else None
        response_message = parse_raw_message(response_text) if response_text else None

        if not method and request_message:
            method = request_message.start_line.split()[0].upper() if request_message.start_line else "GET"
        if not method:
            method = "GET"

        if not url and host:
            netloc = host
            default_port = "443" if protocol == "https" else "80"
            if port and port != default_port:
                netloc = f"{host}:{port}"
            url = urlunsplit((protocol, netloc, path, "", ""))
        if not url:
            continue

        request_headers = request_message.headers if request_message else {}
        if not request_headers and request_text:
            _start, header_lines, _body = split_message(request_text)
            request_headers = parse_headers(header_lines)
        request_body = request_message.body if request_message else ""

        response_status = 0
        status_text = _element_text(element, "status")
        if status_text.isdigit():
            response_status = int(status_text)
        elif response_message:
            response_status = response_message.status_code

        items.append(
            TrafficItem(
                method=method,
                url=url,
                request_headers=request_headers,
                request_body=request_body,
                response_status=response_status,
                response_headers=response_message.headers if response_message else {},
                response_body=(response_message.body if response_message else "")[:PREVIEW_LIMIT],
                source="burp",
                notes=_element_text(element, "comment"),
                auth_hint=auth_hint(request_headers),
            )
        )
    return items


__all__ = ["BurpParseError", "TrafficItem", "parse_burp_xml", "urlsplit"]
