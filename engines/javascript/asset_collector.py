"""JavaScript asset analysis entry point.

Combines the individual extractors into one result per asset. Static analysis
only: nothing is executed and no discovered endpoint is requested here.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from engines.javascript.dependency_fingerprint import fingerprint
from engines.javascript.endpoint_extractor import EndpointCandidate, extract_endpoints
from engines.javascript.secret_candidates import SecretCandidate, find_candidates
from engines.javascript.source_sink import (
    PostMessageUsage,
    SourceSinkCandidate,
    find_postmessage_usage,
    find_source_sink_candidates,
)
from engines.javascript.sourcemaps import SourceMapReference, find_source_maps


@dataclass
class JsAnalysis:
    asset_url: str
    size_bytes: int = 0
    endpoints: list[EndpointCandidate] = field(default_factory=list)
    secrets: list[SecretCandidate] = field(default_factory=list)
    source_maps: list[SourceMapReference] = field(default_factory=list)
    source_sinks: list[SourceSinkCandidate] = field(default_factory=list)
    postmessage: list[PostMessageUsage] = field(default_factory=list)
    dependencies: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "asset_url": self.asset_url,
            "size_bytes": self.size_bytes,
            "endpoint_candidates": [e.as_dict() for e in self.endpoints],
            "secret_candidates": [s.as_dict() for s in self.secrets],
            "source_maps": [m.as_dict() for m in self.source_maps],
            "source_sink_candidates": [s.as_dict() for s in self.source_sinks],
            "postmessage_usage": [p.as_dict() for p in self.postmessage],
            "dependencies": self.dependencies,
            "limitations": [
                "Static analysis only. Candidates need analyst review.",
                "String literals can hold framework routes, not live API endpoints.",
            ],
        }


def collect_assets(scripts: list[str], inline_scripts: list[str], page_url: str) -> list[dict[str, str]]:
    """Inventory of script assets referenced by a page."""
    inventory: list[dict[str, str]] = []
    for url in scripts:
        inventory.append({"url": url, "page_url": page_url, "kind": "script"})
    for index, _body in enumerate(inline_scripts):
        inventory.append({"url": f"{page_url}#inline-{index}", "page_url": page_url, "kind": "inline"})
    return inventory


def analyze_asset(asset_url: str, source: str) -> JsAnalysis:
    source = source or ""
    return JsAnalysis(
        asset_url=asset_url,
        size_bytes=len(source.encode("utf-8", errors="replace")),
        endpoints=extract_endpoints(source),
        secrets=find_candidates(source),
        source_maps=find_source_maps(source),
        source_sinks=find_source_sink_candidates(source),
        postmessage=find_postmessage_usage(source),
        dependencies=fingerprint(source),
    )
