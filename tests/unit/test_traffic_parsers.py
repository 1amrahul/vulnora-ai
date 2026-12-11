"""Burp, HAR and raw HTTP parsing."""

from __future__ import annotations

import base64
import json

import pytest

from engines.traffic.burp_parser import BurpParseError, parse_burp_xml
from engines.traffic.har_parser import HarParseError, parse_har
from engines.traffic.request_analyzer import (
    analyze_request,
    classify_parameter,
    parse_raw_message,
)
from engines.traffic.response_analyzer import analyze_response

REQUEST = "GET /api/v1/invoices/42?expand=items HTTP/1.1\r\nHost: example.com\r\nCookie: session=abc123\r\n\r\n"
RESPONSE = "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc123; Path=/\r\nContent-Type: application/json\r\n\r\n{\"id\":42,\"total\":10}"


def burp_document() -> str:
    request_b64 = base64.b64encode(REQUEST.encode()).decode()
    response_b64 = base64.b64encode(RESPONSE.encode()).decode()
    return f"""<?xml version="1.0"?>
<items>
  <item>
    <url>https://example.com/api/v1/invoices/42?expand=items</url>
    <host>example.com</host>
    <port>443</port>
    <protocol>https</protocol>
    <method>GET</method>
    <path>/api/v1/invoices/42</path>
    <request base64="true">{request_b64}</request>
    <status>200</status>
    <response base64="true">{response_b64}</response>
    <comment>test</comment>
  </item>
</items>"""


def test_parse_burp_xml_decodes_base64_messages() -> None:
    items = parse_burp_xml(burp_document())
    assert len(items) == 1
    item = items[0]
    assert item.method == "GET"
    assert item.url == "https://example.com/api/v1/invoices/42?expand=items"
    assert item.response_status == 200
    assert item.request_headers["cookie"] == "session=abc123"
    assert item.auth_hint == "cookie session"
    assert '"id":42' in item.response_body


def test_parse_burp_xml_rejects_invalid_document() -> None:
    with pytest.raises(BurpParseError):
        parse_burp_xml("not xml")
    with pytest.raises(BurpParseError):
        parse_burp_xml("")


def test_parse_har_reads_entries() -> None:
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://example.com/api/v1/login",
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"},
                            {"name": "Authorization", "value": "Bearer abc"},
                        ],
                        "postData": {"text": '{"username":"a","password":"b"}'},
                    },
                    "response": {
                        "status": 401,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": '{"error":"invalid"}'},
                    },
                }
            ]
        }
    }
    items = parse_har(json.dumps(har))
    assert len(items) == 1
    item = items[0]
    assert item.method == "POST"
    assert item.response_status == 401
    assert item.auth_hint == "bearer token"
    assert item.source == "har"


def test_parse_har_rejects_invalid_documents() -> None:
    with pytest.raises(HarParseError):
        parse_har("not json")
    with pytest.raises(HarParseError):
        parse_har(json.dumps({"log": {}}))


def test_parse_raw_message_and_analyze() -> None:
    message = parse_raw_message(REQUEST)
    assert message.start_line.startswith("GET /api/v1/invoices/42")
    assert message.headers["host"] == "example.com"

    info = analyze_request(
        "POST",
        "https://example.com/api/v1/login?next=/home",
        {"Content-Type": "application/json", "Authorization": "Bearer xyz"},
        '{"username":"a","password":"b","role":"admin"}',
    )
    assert info.path == "/api/v1/login"
    assert ("next", "/home") in info.query_params
    names = [name for name, _ in info.body_params]
    assert "role" in names
    assert info.auth_hint == "bearer token"


def test_parameter_classification() -> None:
    assert classify_parameter("invoice_id") == "object_identifier"
    assert classify_parameter("role") == "role_or_permission"
    assert classify_parameter("redirect_url") == "redirect_target"
    assert classify_parameter("access_token") == "auth_material"
    assert classify_parameter("something") == "unknown"


def test_analyze_response_extracts_json_keys() -> None:
    info = analyze_response(200, {"Content-Type": "application/json"}, '{"id":1,"total":2}')
    assert info.json_top_level_keys == ["id", "total"]
    assert info.success
