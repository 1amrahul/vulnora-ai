"""Sitemap and robots.txt inventory.

robots.txt is used as an inventory source only. It does not grant or remove
authorization: scope rules decide what may be requested.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from core.url_policy import InvalidURL, normalize_url


@dataclass
class RobotsInfo:
    sitemaps: list[str] = field(default_factory=list)
    disallow: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    crawl_delay: float | None = None


def parse_robots(text: str) -> RobotsInfo:
    info = RobotsInfo()
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "sitemap" and value:
            info.sitemaps.append(value)
        elif key == "disallow" and value:
            info.disallow.append(value)
        elif key == "allow" and value:
            info.allow.append(value)
        elif key == "crawl-delay":
            try:
                info.crawl_delay = float(value)
            except ValueError:
                continue
    return info


def parse_sitemap(xml_text: str) -> list[str]:
    """Return page URLs from a urlset, or child sitemap URLs from an index."""
    try:
        root = ET.fromstring((xml_text or "").strip())
    except ET.ParseError:
        # Some servers serve broken XML; fall back to a loc scan.
        return _fallback_locs(xml_text)
    urls: list[str] = []
    for loc in root.iter():
        if _local_name(loc.tag) != "loc" or not (loc.text or "").strip():
            continue
        try:
            urls.append(normalize_url(loc.text.strip()))
        except InvalidURL:
            continue
    return list(dict.fromkeys(urls))


def is_sitemap_index(xml_text: str) -> bool:
    return "<sitemapindex" in (xml_text or "").lower()


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _fallback_locs(xml_text: str) -> list[str]:
    urls: list[str] = []
    for match in re.finditer(r"<loc>\s*([^<\s]+)\s*</loc>", xml_text or "", re.IGNORECASE):
        try:
            urls.append(normalize_url(match.group(1)))
        except InvalidURL:
            continue
    return list(dict.fromkeys(urls))
