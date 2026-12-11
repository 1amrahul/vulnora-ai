"""Source-map reference detection.

Exposing a source map is an information-disclosure lead, not a vulnerability by
itself. The report explains the actual impact: original source paths, comments
and full code may become readable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from engines.javascript.parser import line_at

SOURCE_MAP_COMMENT = re.compile(
    r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)",
)
BLOCK_SOURCE_MAP_COMMENT = re.compile(
    r"/\*[#@]\s*sourceMappingURL\s*=\s*(\S+?)\s*\*/",
)
INLINE_MAP_PREFIX = "data:application/json"
SOURCES_CONTENT_HINT = re.compile(r'"sourcesContent"\s*:\s*\[[^\]]*"', re.DOTALL)


@dataclass(frozen=True)
class SourceMapReference:
    reference: str
    line: int
    inline: bool

    def as_dict(self) -> dict[str, object]:
        return {"reference": self.reference, "line": self.line, "inline": self.inline}


def find_source_maps(source: str) -> list[SourceMapReference]:
    refs: list[SourceMapReference] = []
    for pattern in (SOURCE_MAP_COMMENT, BLOCK_SOURCE_MAP_COMMENT):
        for match in pattern.finditer(source or ""):
            reference = match.group(1).strip()
            refs.append(
                SourceMapReference(
                    reference=reference,
                    line=line_at(source, match.start()),
                    inline=reference.lower().startswith(INLINE_MAP_PREFIX),
                )
            )
    unique: dict[tuple[str, int], SourceMapReference] = {(r.reference, r.line): r for r in refs}
    return sorted(unique.values(), key=lambda r: r.line)


def source_map_exposes_sources(map_text: str) -> bool:
    return bool(SOURCES_CONTENT_HINT.search(map_text or ""))
