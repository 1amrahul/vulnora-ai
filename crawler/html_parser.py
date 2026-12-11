"""HTML parsing for crawl discovery.

Composes the focused extractors so that each piece can be tested alone.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from bs4 import BeautifulSoup, FeatureNotFound

from crawler.form_extractor import FormInfo, extract_forms
from crawler.link_extractor import extract_links, extract_scripts, extract_stylesheets


@dataclass
class ParsedHTML:
    url: str
    title: str = ""
    links: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    stylesheets: list[str] = field(default_factory=list)
    meta: dict[str, str] = field(default_factory=dict)

    def all_links(self) -> list[str]:
        """Links plus form actions, de-duplicated in order."""
        merged = list(self.links)
        merged.extend(f.action for f in self.forms if f.action)
        return list(dict.fromkeys(merged))


def soup_of(html: str) -> BeautifulSoup:
    try:
        return BeautifulSoup(html or "", "lxml")
    except FeatureNotFound:  # pragma: no cover - lxml is a declared dependency
        return BeautifulSoup(html or "", "html.parser")


def parse_html(html: str, url: str) -> ParsedHTML:
    soup = soup_of(html)
    parsed = ParsedHTML(url=url)

    if soup.title and soup.title.string:
        parsed.title = soup.title.string.strip()[:400]

    parsed.links = extract_links(soup, url)
    parsed.scripts, parsed.inline_scripts = extract_scripts(soup, url)
    parsed.stylesheets = extract_stylesheets(soup, url)
    parsed.forms = extract_forms(soup, url)

    for name in ("description", "generator", "csrf-token", "csrf-param"):
        tag = soup.find("meta", attrs={"name": name})
        if tag and tag.get("content"):
            parsed.meta[name] = tag["content"]

    return parsed
