"""URL normalisation and destination safety policy.

These helpers are the only place where Vulnora-AI decides whether a URL may be
requested. They are deliberately independent of the database so they can be
unit tested without any I/O.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
import socket
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

DEFAULT_PORTS = {"http": 80, "https": 443}
ALLOWED_SCHEMES = frozenset({"http", "https"})

Resolver = Callable[[str], list[str]]


class InvalidURL(ValueError):
    """Raised when a string cannot be handled as an absolute HTTP(S) URL."""


@dataclass(frozen=True)
class DestinationCheck:
    allowed: bool
    reason: str
    addresses: tuple[str, ...] = ()


def normalize_url(url: str, base: str | None = None) -> str:
    """Return a canonical absolute URL.

    - lowercases scheme and host, drops trailing dots in the host
    - removes the default port
    - removes the fragment
    - resolves ``..`` and ``.`` path segments
    - keeps the query string, but drops an empty one

    Raises ``InvalidURL`` for anything that is not absolute HTTP(S).
    """
    raw = (url or "").strip()
    if not raw:
        raise InvalidURL("empty URL")

    if base:
        if not raw.lower().startswith(("http://", "https://")):
            raw = _join(base, raw)

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidURL(f"unsupported scheme: {parts.scheme or '<none>'}")

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise InvalidURL("missing host")

    try:
        port = parts.port
    except ValueError as exc:  # malformed port
        raise InvalidURL(f"invalid port: {exc}") from exc

    netloc = host
    if port is not None and port != DEFAULT_PORTS[scheme]:
        netloc = f"{host}:{port}"

    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if path != "/":
        trailing = path.endswith("/")
        path = posixpath.normpath(path)
        if trailing and path != "/":
            path += "/"
    if path.startswith("//"):
        path = "/" + path.lstrip("/")

    query = parts.query
    return urlunsplit((scheme, netloc, path, query, ""))


def _join(base: str, relative: str) -> str:
    """Join a relative reference onto a base URL without letting it escape.

    ``urljoin`` treats ``//evil.example`` as a network-path reference, which is
    still a string we want to see and reject in scope, so the result is
    returned unchanged for scope evaluation.
    """
    from urllib.parse import urljoin

    return urljoin(base, relative)


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def port_of(url: str) -> int | None:
    try:
        port = urlsplit(url).port
    except ValueError:
        return None
    if port is not None:
        return port
    return DEFAULT_PORTS.get(urlsplit(url).scheme.lower())


def path_of(url: str) -> str:
    return urlsplit(url).path or "/"


def host_matches(host: str, pattern: str) -> bool:
    """Match a host against an exact host, ``*.domain`` wildcard or IP."""
    host = host.lower().rstrip(".")
    pat = pattern.strip().lower().rstrip(".")

    if not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[2:]
        if not suffix:
            return False
        return host == suffix or host.endswith("." + suffix)

    # Optional explicit port in the pattern: "example.com:8443"
    if ":" in pat and not _is_ipv6_literal(pat):
        pat_host, _, pat_port = pat.partition(":")
        if pat_host != host:
            return False
        return pat_port.isdigit()

    return host == pat


def _is_ipv6_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def url_starts_with(url: str, prefix: str) -> bool:
    """Path-prefix match that respects segment boundaries."""
    prefix_path = path_of(prefix)
    if prefix_path in ("", "/"):
        return True
    if not prefix_path.endswith("/"):
        prefix_path += "/"
    return (path_of(url) + "/").startswith(prefix_path)


_FORBIDDEN_FLAGS = (
    "is_private",
    "is_loopback",
    "is_link_local",
    "is_reserved",
    "is_multicast",
    "is_unspecified",
)


def is_forbidden_ip(address: str) -> bool:
    """True for addresses that must not be reached without explicit opt-in."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return any(getattr(ip, flag) for flag in _FORBIDDEN_FLAGS)


def default_resolver(host: str) -> list[str]:
    """Resolve a host to all addresses. Empty list means resolution failed."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return []
    addresses: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in addresses:
            addresses.append(addr)
    return addresses


def check_destination(
    url: str,
    *,
    allow_private: bool = False,
    resolver: Resolver | None = None,
) -> DestinationCheck:
    """Check that a URL points at an address policy permits.

    With ``allow_private`` the address space check is skipped, which is only
    for controlled lab targets. DNS failures are treated as denied so that a
    rebinding or a typo cannot slip through.
    """
    try:
        normalized = normalize_url(url)
    except InvalidURL as exc:
        return DestinationCheck(False, f"invalid url: {exc}")

    host = host_of(normalized)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if allow_private:
            return DestinationCheck(True, "ip literal allowed by lab setting", (str(ip),))
        if is_forbidden_ip(str(ip)):
            return DestinationCheck(False, "destination address is private or reserved", (str(ip),))
        return DestinationCheck(True, "public ip literal", (str(ip),))

    resolve = resolver or default_resolver
    addresses = tuple(resolve(host))
    if not addresses:
        return DestinationCheck(False, "host did not resolve")

    if allow_private:
        return DestinationCheck(True, "private networks allowed for this assessment", addresses)

    blocked = [addr for addr in addresses if is_forbidden_ip(addr)]
    if blocked:
        return DestinationCheck(
            False,
            f"host resolves to forbidden address(es): {', '.join(sorted(set(blocked)))}",
            addresses,
        )
    return DestinationCheck(True, "public destination", addresses)


def redact_url(url: str) -> str:
    """Remove query strings that may hold tokens, for logs and reports."""
    parts = urlsplit(url)
    query = re.sub(r"[^&]+", "REDACTED", parts.query) if parts.query else ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
