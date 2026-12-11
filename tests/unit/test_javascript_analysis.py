"""JavaScript static analysis."""

from __future__ import annotations

from engines.javascript.asset_collector import analyze_asset, collect_assets
from engines.javascript.endpoint_extractor import extract_endpoints
from engines.javascript.parser import iter_strings
from engines.javascript.secret_candidates import find_candidates, redact_value
from engines.javascript.source_sink import find_postmessage_usage, find_source_sink_candidates
from engines.javascript.sourcemaps import find_source_maps

SOURCE = """
// A comment with a fake endpoint /api/v1/ignored
const a = "/api/v1/users";
axios.get("/api/v1/users");
axios.post("/api/v1/invoices/42");
const route = "/dashboard/settings";
const gql = "/graphql";
const ws = "wss://example.com/socket";
const image = "/static/logo.png";
fetch("/api/v2/reports");
const key = "AKIAIOSFODNN7EXAMPLE";
const stripe = "sk_live_1234567890abcdef";
apiKey = "abcdef1234567890";
//# sourceMappingURL=app.1234.js.map
document.getElementById("out").innerHTML = location.hash;
window.addEventListener("message", (event) => { document.body.innerHTML = event.data; });
/*! jQuery v3.4.1 | (c) jQuery Foundation */
"""


def test_lexer_skips_comments() -> None:
    values = [token.value for token in iter_strings(SOURCE)]
    assert "/api/v1/users" in values
    assert not any("ignored" in value for value in values)


def test_extract_endpoints_classifies_candidates() -> None:
    candidates = extract_endpoints(SOURCE)
    values = {candidate.value: candidate for candidate in candidates}

    assert values["/api/v1/users"].kind == "api"
    assert values["/api/v1/users"].confidence >= 0.85
    assert values["/api/v1/users"].method_hint == "GET"
    assert values["/api/v1/invoices/42"].method_hint == "POST"
    assert values["/graphql"].kind == "graphql"
    assert values["wss://example.com/socket"].kind == "websocket"
    assert "/static/logo.png" not in values
    assert "/api/v1/ignored" not in values


def test_secret_candidates_are_redacted() -> None:
    candidates = find_candidates(SOURCE)
    kinds = {candidate.kind for candidate in candidates}
    assert "aws_access_key_id" in kinds
    assert "stripe_secret_key" in kinds
    assert all("AKIAIOSFODNN7EXAMPLE" not in c.redacted_value for c in candidates)
    assert all(c.confidence <= 1.0 for c in candidates)


def test_redact_value_hides_most_characters() -> None:
    assert redact_value("AKIAIOSFODNN7EXAMPLE") == "AKIA...LE"
    assert redact_value("short") == "*****"


def test_source_map_reference_detected() -> None:
    refs = find_source_maps(SOURCE)
    assert refs and refs[0].reference == "app.1234.js.map"
    assert refs[0].inline is False


def test_source_sink_pairs_detected() -> None:
    candidates = find_source_sink_candidates(SOURCE)
    sinks = {candidate.sink for candidate in candidates}
    sources = {candidate.source for candidate in candidates}
    assert "innerHTML" in sinks
    assert "location.hash" in sources


def test_postmessage_usage_without_origin_check() -> None:
    usage = find_postmessage_usage(SOURCE)
    assert usage
    assert all(item.has_origin_check is False for item in usage)


def test_analyze_asset_combines_results() -> None:
    analysis = analyze_asset("https://example.com/static/app.js", SOURCE)
    payload = analysis.as_dict()
    assert payload["asset_url"].endswith("app.js")
    assert payload["endpoint_candidates"]
    assert payload["secret_candidates"]
    assert any(dep["library"] == "jQuery" for dep in analysis.dependencies)
    assert payload["limitations"]


def test_collect_assets_inventory() -> None:
    inventory = collect_assets(
        ["https://example.com/a.js"], ["inline one"], "https://example.com/"
    )
    assert inventory[0]["kind"] == "script"
    assert inventory[1]["kind"] == "inline"
