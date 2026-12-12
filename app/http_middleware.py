"""HTTP middleware: security headers, request id, optional CORS.

Every API response gets a request id (echoed from the client's
``X-Request-ID`` when sent, otherwise generated) and a small set of
defensive headers. CORS is off unless ``VULNORA_CORS_ALLOW_ORIGINS`` names
exact origins; the dashboard calls the API server-side, so it needs no CORS.
"""

from __future__ import annotations

import uuid

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.config import get_settings


def _parse_origins(raw: str) -> list[str]:
    return [origin.strip() for origin in (raw or "").split(",") if origin.strip()]


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        settings = get_settings()
        header_name = settings.api_request_id_header or "X-Request-ID"
        request_id = request.headers.get(header_name) or uuid.uuid4().hex
        request.state.request_id = request_id

        origin = request.headers.get("origin", "")
        allowed_origins = _parse_origins(settings.cors_allow_origins)

        response: Response = await call_next(request)

        response.headers[header_name] = request_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
        )
        response.headers.setdefault("Cache-Control", "no-store")

        if origin and origin in allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            if request.method.upper() == "OPTIONS":
                response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"
                response.headers["Access-Control-Allow-Headers"] = (
                    "Authorization, Content-Type, X-Request-ID"
                )
                response.headers["Access-Control-Max-Age"] = "600"
        return response
