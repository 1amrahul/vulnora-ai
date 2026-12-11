"""Source-map decoding: read ``sources`` and ``sourcesContent`` from a map.

Only the JSON structure is read. Nothing is executed. When a map has no
``sourcesContent`` the original paths are still listed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass(frozen=True)
class DecodedSource:
    path: str
    content: str = ""
    has_content: bool = False

    def as_dict(self) -> dict[str, object]:
        preview = self.content[:4000]
        return {
            "path": self.path,
            "has_content": self.has_content,
            "content_preview": preview,
            "content_truncated": len(self.content) > 4000,
        }


@dataclass
class DecodedSourceMap:
    sources: list[DecodedSource] = field(default_factory=list)
    exposes_sources: bool = False
    file: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "exposes_sources": self.exposes_sources,
            "source_count": len(self.sources),
            "sources": [s.as_dict() for s in self.sources],
        }


def decode_source_map(map_text: str) -> DecodedSourceMap:
    try:
        payload = json.loads(map_text or "{}")
    except (TypeError, ValueError):
        return DecodedSourceMap()
    if not isinstance(payload, dict):
        return DecodedSourceMap()

    raw_sources = payload.get("sources") or []
    raw_contents = payload.get("sourcesContent") or []
    sources: list[DecodedSource] = []
    for index, path in enumerate(raw_sources):
        content = ""
        if isinstance(raw_contents, list) and index < len(raw_contents):
            value = raw_contents[index]
            content = value if isinstance(value, str) else ""
        sources.append(
            DecodedSource(
                path=str(path),
                content=content,
                has_content=bool(content),
            )
        )
    return DecodedSourceMap(
        sources=sources,
        exposes_sources=any(s.has_content for s in sources),
        file=str(payload.get("file") or ""),
    )
