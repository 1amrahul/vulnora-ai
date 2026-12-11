"""Endpoint and route candidate extraction from JavaScript.

Every result is a *candidate*. A string that looks like a path is a lead that
needs analyst review and a real, authorized request to confirm.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from engines.javascript.parser import iter_strings

API_HINT = re.compile(r"^/api(/|$|\?)", re.IGNORECASE)
GRAPHQL_HINT = re.compile(r"graphql", re.IGNORECASE)
VERSION_SEGMENT = re.compile(r"/v\d+(\.\d+)?/")
STATIC_SUFFIXES = (
    ".js",
    ".mjs",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".map",
    ".json",
    ".webp",
    ".mp4",
    ".pdf",
)
CLIENT_CALL = re.compile(r"\.(get|post|put|patch|delete|head|options)\s*\(\s*$", re.IGNORECASE)
FETCH_CALL = re.compile(r"fetch\s*\(\s*$", re.IGNORECASE)
METHOD_OPTION = re.compile(r"method\s*:\s*['\"]([A-Za-z]+)['\"]", re.IGNORECASE)


@dataclass(frozen=True)
class EndpointCandidate:
    value: str
    kind: str
    method_hint: str
    line: int
    column: int
    confidence: float
    context: str = ""
    dynamic: bool = False

    def as_dict(self) -> dict[str, object]:
        return {
            "value": self.value,
            "kind": self.kind,
            "method_hint": self.method_hint,
            "line": self.line,
            "column": self.column,
            "confidence": round(self.confidence, 2),
            "context": self.context,
            "dynamic": self.dynamic,
        }


def _method_hint(source: str, offset: int) -> str:
    """Look for an HTTP method near the string literal."""
    before = source[max(offset - 220, 0) : offset]
    after = source[offset : offset + 240]

    client_call = CLIENT_CALL.search(before)
    if client_call:
        return client_call.group(1).upper()
    if FETCH_CALL.search(before):
        option = METHOD_OPTION.search(after)
        return option.group(1).upper() if option else "GET"
    option = METHOD_OPTION.search(before) or METHOD_OPTION.search(after)
    return option.group(1).upper() if option else ""


def _classify(value: str) -> tuple[str, float] | None:
    lowered = value.lower()
    if not value or len(value) > 500:
        return None
    if any(ch in value for ch in (" ", "\n", "\t")):
        return None

    if lowered.startswith(("ws://", "wss://")):
        return "websocket", 0.6
    if lowered.startswith(("http://", "https://")):
        if value.count("/") < 3:
            return None
        return "url", 0.8
    if GRAPHQL_HINT.search(lowered):
        return "graphql", 0.75
    if lowered.startswith("/"):
        if len(value) < 2 or lowered.endswith(STATIC_SUFFIXES):
            return None
        if API_HINT.search(lowered):
            return "api", 0.9
        if VERSION_SEGMENT.search(lowered):
            return "api", 0.85
        return "route", 0.55
    return None


def extract_endpoints(source: str, *, max_results: int = 500) -> list[EndpointCandidate]:
    found: dict[str, EndpointCandidate] = {}
    for token in iter_strings(source):
        value = token.value.strip()
        classified = _classify(value)
        if classified is None:
            continue
        kind, base_confidence = classified
        method = _method_hint(source, token.offset)
        dynamic = "${" in value or "{{" in value
        confidence = base_confidence - (0.25 if dynamic else 0.0)
        context = source[max(token.offset - 60, 0) : token.offset + 80].replace("\n", " ").strip()

        existing = found.get(value)
        if existing is not None:
            if not existing.method_hint and method:
                found[value] = EndpointCandidate(
                    value=existing.value,
                    kind=existing.kind,
                    method_hint=method,
                    line=existing.line,
                    column=existing.column,
                    confidence=max(existing.confidence, confidence),
                    context=existing.context,
                    dynamic=existing.dynamic,
                )
            continue

        found[value] = EndpointCandidate(
            value=value,
            kind=kind,
            method_hint=method,
            line=token.line,
            column=token.column,
            confidence=max(confidence, 0.1),
            context=context,
            dynamic=dynamic,
        )
        if len(found) >= max_results:
            break
    return sorted(found.values(), key=lambda c: (-c.confidence, c.value))


def extract_endpoints_from_ast(ast_strings, source: str, *, max_results: int = 500) -> list[EndpointCandidate]:
    """Endpoint candidates from AST strings (esprima). Falls back gracefully:
    returns [] when no AST strings match, so callers can use the lexer."""
    found: dict[str, EndpointCandidate] = {}
    lines = (source or "").splitlines()
    for token in ast_strings:
        value = (token.value or "").strip()
        classified = _classify(value)
        if classified is None:
            continue
        kind, base_confidence = classified
        dynamic = bool(getattr(token, "dynamic", False)) or "${" in value or "{{" in value
        confidence = base_confidence - (0.25 if dynamic else 0.0)
        method = ""
        ctx = (getattr(token, "context", "") or "").lower()
        for verb in ("get", "post", "put", "patch", "delete", "head", "options"):
            if ctx.endswith("." + verb) or ctx == verb:
                method = verb.upper()
                break
        if ctx == "fetch" or ctx.endswith("fetch"):
            method = method or "GET"
        if not method:
            option = METHOD_OPTION.search(source or "")
            method = option.group(1).upper() if option else ""
        line_text = lines[token.line - 1] if 1 <= token.line <= len(lines) else ""
        context = line_text.strip()[:160]
        existing = found.get(value)
        if existing is not None:
            if not existing.method_hint and method:
                found[value] = EndpointCandidate(
                    value=existing.value,
                    kind=existing.kind,
                    method_hint=method,
                    line=existing.line,
                    column=existing.column,
                    confidence=max(existing.confidence, confidence),
                    context=existing.context,
                    dynamic=existing.dynamic,
                )
            continue
        found[value] = EndpointCandidate(
            value=value,
            kind=kind,
            method_hint=method,
            line=token.line,
            column=token.column,
            confidence=max(confidence, 0.1),
            context=context,
            dynamic=dynamic,
        )
        if len(found) >= max_results:
            break
    return sorted(found.values(), key=lambda c: (-c.confidence, c.value))

