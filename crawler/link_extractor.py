"""Link, script and stylesheet extraction from parsed HTML."""

from __future__ import annotations

from urllib.parse import urljoin

from bs4 import BeautifulSoup

from core.url_policy import InvalidURL, normalize_url

SKIPPED_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "sms:", "blob:", "#")


def resolve_url(base: str, candidate: str | None) -> str | None:
    """Resolve a reference against a page URL, or None if it is not HTTP(S)."""
    candidate = (candidate or "").strip()
    if not candidate:
        return None
    if candidate.lower().startswith(SKIPPED_SCHEMES):
        return None
    try:
        return normalize_url(urljoin(base, candidate))
    except InvalidURL:
        return None


def extract_links(soup: BeautifulSoup, page_url: str) -> list[str]:
    links: list[str] = []
    for tag in soup.find_all("a", href=True):
        resolved = resolve_url(page_url, tag["href"])
        if resolved and resolved not in links:
            links.append(resolved)
    return links


def extract_scripts(soup: BeautifulSoup, page_url: str) -> tuple[list[str], list[str]]:
    """Return (external script URLs, inline script bodies)."""
    external: list[str] = []
    inline: list[str] = []
    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            resolved = resolve_url(page_url, src)
            if resolved and resolved not in external:
                external.append(resolved)
        else:
            body = tag.string or tag.get_text() or ""
            if body.strip():
                inline.append(body)
    return external, inline


def extract_stylesheets(soup: BeautifulSoup, page_url: str) -> list[str]:
    sheets: list[str] = []
    for tag in soup.find_all("link", href=True):
        rel = " ".join(tag.get("rel") or []).lower()
        if "stylesheet" not in rel:
            continue
        resolved = resolve_url(page_url, tag["href"])
        if resolved and resolved not in sheets:
            sheets.append(resolved)
    return sheets
