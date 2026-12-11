"""Shared API dependencies."""

from __future__ import annotations

from typing import Any, Callable, TypeVar

from fastapi import HTTPException

from app.services import ServiceError
from database.session import get_session  # noqa: F401 - re-exported for routers

T = TypeVar("T")


def service_call(function: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Run a service function and turn a domain error into HTTP 400."""
    try:
        return function(*args, **kwargs)
    except ServiceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
