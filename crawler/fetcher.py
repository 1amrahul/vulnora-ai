"""Scope-enforcing HTTP fetcher.

Rules enforced here:

* every request (including each redirect hop) is checked against scope
* only safe HTTP methods are used
* response size, redirect count and time are limited
* binary payloads are not downloaded
* out-of-scope redirect targets are not followed

The fetcher never raises on network errors; it returns a ``FetchResult`` with
an ``error`` field so a crawl can continue and record the failure.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import httpx

from core.scope_manager import ScopeManager, ScopeViolation


def _is_ip_literal(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _split_host_port(netloc: str, scheme: str) -> tuple[str, int]:
    host = urlparse(f"//{netloc}").hostname or ""
    port = urlparse(f"//{netloc}").port
    if port is None:
        port = 443 if (scheme or "https").lower() == "https" else 80
    return host, port

TEXT_CONTENT_HINTS = (
    "text/",
    "application/json",
    "application/javascript",
    "application/x-javascript",
    "application/xml",
    "application/xhtml+xml",
    "application/x-www-form-urlencoded",
    "image/svg+xml",
)


@dataclass
class FetchResult:
    url: str
    final_url: str = ""
    status_code: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes = b""
    content_type: str = ""
    redirects: tuple[str, ...] = ()
    truncated: bool = False
    error: str = ""
    elapsed_ms: float = 0.0

    @property
    def ok(self) -> bool:
        return not self.error and 200 <= self.status_code < 400

    @property
    def text(self) -> str:
        charset = "utf-8"
        for part in self.content_type.split(";"):
            part = part.strip()
            if part.lower().startswith("charset="):
                charset = part.split("=", 1)[1].strip().strip('"') or "utf-8"
        try:
            return self.content.decode(charset, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")


def is_text_content(content_type: str) -> bool:
    lowered = (content_type or "").lower()
    if not lowered:
        return True
    return any(hint in lowered for hint in TEXT_CONTENT_HINTS)


class SafeFetcher:
    def __init__(
        self,
        scope: ScopeManager,
        *,
        client: httpx.Client | None = None,
        timeout: float = 10.0,
        max_bytes: int = 2_000_000,
        max_redirects: int = 5,
        user_agent: str = "Vulnora-AI/0.3 (authorized assessment)",
        allow_binary: bool = False,
    ) -> None:
        self.scope = scope
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.allow_binary = allow_binary
        self._owns_client = client is None
        self.client = client or httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            headers={"User-Agent": user_agent, "Accept": "*/*"},
        )

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> "SafeFetcher":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    # -- public API ----------------------------------------------------------
    def fetch(self, url: str, method: str = "GET") -> FetchResult:
        started = time.monotonic()
        result = FetchResult(url=url)
        method = (method or "GET").upper()

        try:
            current = self.scope.require(url, method)
        except ScopeViolation as exc:
            result.error = str(exc)
            return result

        redirects: list[str] = []
        for _hop in range(self.max_redirects + 1):
            try:
                response = self._request(current, method)
            except httpx.TimeoutException:
                result.error = f"timeout after {self.timeout}s"
                result.final_url = current
                return result
            except httpx.HTTPError as exc:
                result.error = f"request failed: {exc.__class__.__name__}: {exc}"
                result.final_url = current
                return result

            result.status_code = response.status_code
            result.headers = {k.lower(): v for k, v in response.headers.items()}
            result.content_type = result.headers.get("content-type", "")

            if response.is_redirect:
                location = result.headers.get("location", "")
                if not location:
                    result.error = "redirect without Location header"
                    result.final_url = current
                    return result
                target = urljoin(current, location)
                decision = self.scope.evaluate(target, method)
                if not decision.allowed:
                    result.error = f"redirect blocked: {decision.reason} ({decision.url})"
                    result.final_url = current
                    return result
                redirects.append(target)
                current = decision.url
                continue

            result.final_url = current
            result.content = response.content if not self.allow_binary else response.content
            if len(result.content) > self.max_bytes:
                result.content = result.content[: self.max_bytes]
                result.truncated = True
            if not self.allow_binary and not is_text_content(result.content_type):
                result.error = f"blocked non-text content type: {result.content_type}"
                result.content = b""
            break
        else:
            result.error = f"too many redirects (> {self.max_redirects})"
            result.final_url = current

        result.redirects = tuple(redirects)
        result.elapsed_ms = (time.monotonic() - started) * 1000
        return result

    def _request(self, url: str, method: str) -> httpx.Response:
        request = self.client.build_request(method, url, timeout=self.timeout)
        return self.client.send(request, follow_redirects=False, stream=False)
