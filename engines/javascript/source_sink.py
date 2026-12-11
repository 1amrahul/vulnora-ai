"""Client-side source and sink candidates.

Proximity in source code is a lead only. DOM XSS must be confirmed in a browser
with a controlled payload, and server-side evidence is needed for any finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SINKS: dict[str, re.Pattern[str]] = {
    "innerHTML": re.compile(r"\.innerHTML\s*="),
    "outerHTML": re.compile(r"\.outerHTML\s*="),
    "document.write": re.compile(r"document\.write(ln)?\s*\("),
    "insertAdjacentHTML": re.compile(r"insertAdjacentHTML\s*\("),
    "eval": re.compile(r"\beval\s*\("),
    "new Function": re.compile(r"new\s+Function\s*\("),
    "setTimeout_string": re.compile(r"setTimeout\s*\(\s*['\"]"),
    "location_assign": re.compile(r"location\.(assign|replace)\s*\(|location\s*=\s*[^=]"),
    "jquery_html": re.compile(r"\$\([^)]*\)\.html\s*\("),
}

SOURCES: dict[str, re.Pattern[str]] = {
    "location.search": re.compile(r"location\.search"),
    "location.hash": re.compile(r"location\.hash"),
    "location.href": re.compile(r"location\.href"),
    "URLSearchParams": re.compile(r"URLSearchParams\s*\("),
    "document.referrer": re.compile(r"document\.referrer"),
    "postMessage": re.compile(r"(addEventListener\s*\(\s*['\"]message['\"]|\.onmessage\s*=)"),
    "window.name": re.compile(r"window\.name"),
    "localStorage": re.compile(r"localStorage\.(getItem|setItem)"),
    "sessionStorage": re.compile(r"sessionStorage\.(getItem|setItem)"),
}

POSTMESSAGE_SENDER = re.compile(
    r"postMessage\s*\(|addEventListener\s*\(\s*['\"]message['\"]|\.onmessage\s*="
)
ORIGIN_CHECK = re.compile(r"(event|e|evt)\.(origin|source)\s*[!=]==?|allowedOrigins|originWhitelist")

WINDOW_LINES = 3


@dataclass(frozen=True)
class SourceSinkCandidate:
    sink: str
    source: str
    line: int
    snippet: str
    confidence: float

    def as_dict(self) -> dict[str, object]:
        return {
            "sink": self.sink,
            "source": self.source,
            "line": self.line,
            "snippet": self.snippet,
            "confidence": round(self.confidence, 2),
            "status": "needs_review",
        }


@dataclass(frozen=True)
class PostMessageUsage:
    line: int
    has_origin_check: bool
    snippet: str

    def as_dict(self) -> dict[str, object]:
        return {
            "line": self.line,
            "has_origin_check": self.has_origin_check,
            "snippet": self.snippet,
        }


def find_source_sink_candidates(source: str, *, max_results: int = 100) -> list[SourceSinkCandidate]:
    lines = (source or "").splitlines()
    results: list[SourceSinkCandidate] = []
    for index, line in enumerate(lines):
        source_name = _matching_name(SOURCES, line)
        if source_name is None:
            continue
        window_end = min(index + WINDOW_LINES, len(lines))
        for window_index in range(index, window_end):
            sink_name = _matching_name(SINKS, lines[window_index])
            if sink_name is None:
                continue
            snippet = lines[window_index].strip()[:200]
            results.append(
                SourceSinkCandidate(
                    sink=sink_name,
                    source=source_name,
                    line=window_index + 1,
                    snippet=snippet,
                    confidence=0.6 if window_index == index else 0.45,
                )
            )
            if len(results) >= max_results:
                return results
    return results


def find_postmessage_usage(source: str, *, window: int = 25) -> list[PostMessageUsage]:
    lines = (source or "").splitlines()
    results: list[PostMessageUsage] = []
    for index, line in enumerate(lines):
        if not POSTMESSAGE_SENDER.search(line):
            continue
        nearby = "\n".join(lines[max(index - window, 0) : index + window + 1])
        results.append(
            PostMessageUsage(
                line=index + 1,
                has_origin_check=bool(ORIGIN_CHECK.search(nearby)),
                snippet=line.strip()[:200],
            )
        )
    return results


def _matching_name(patterns: dict[str, re.Pattern[str]], line: str) -> str | None:
    for name, pattern in patterns.items():
        if pattern.search(line):
            return name
    return None
