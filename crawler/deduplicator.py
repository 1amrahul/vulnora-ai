"""URL de-duplication and canonical keys."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from core.url_policy import InvalidURL, normalize_url

TRACKING_PARAMS = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "gclid",
        "fbclid",
        "msclkid",
        "ref",
    }
)


def canonical_key(url: str, *, drop_tracking: bool = True, sort_query: bool = True) -> str:
    """Build a stable key so one resource is crawled once."""
    try:
        normalized = normalize_url(url)
    except InvalidURL:
        return (url or "").strip().lower()

    parts = urlsplit(normalized)
    path = parts.path
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query_items = parse_qsl(parts.query, keep_blank_values=True)
    if drop_tracking:
        query_items = [(k, v) for k, v in query_items if k.lower() not in TRACKING_PARAMS]
    if sort_query:
        query_items.sort()
    query = urlencode(query_items)
    return urlunsplit((parts.scheme, parts.netloc, path, query, ""))


def dedupe(urls: Iterable[str]) -> list[str]:
    """Return unique URLs, keeping the first occurrence order."""
    seen: set[str] = set()
    result: list[str] = []
    for url in urls:
        key = canonical_key(url)
        if key in seen:
            continue
        seen.add(key)
        result.append(url)
    return result


def is_same_resource(left: str, right: str) -> bool:
    return canonical_key(left) == canonical_key(right)
