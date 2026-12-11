"""Authentication dependency.

When ``auth_enabled`` is false (local lab default) a synthetic admin user is
returned and every request works as before. When it is true, the caller must
send a valid bearer token (from login) or an API key (``vk_...``).
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.config import get_settings
from core.security import TokenSigner, hash_api_key
from database.models import ApiKey, User
from database.session import get_session


@dataclass(frozen=True)
class Principal:
    username: str
    role: str = "admin"
    user_id: int | None = None


def _signer() -> TokenSigner:
    settings = get_settings()
    return TokenSigner(settings.auth_secret, ttl_seconds=settings.token_ttl_seconds)


def get_signer() -> TokenSigner:
    return _signer()


def _local_principal() -> Principal:
    return Principal(username="local-admin", role="admin")


def current_principal(
    request: Request, session: Session = Depends(get_session)
) -> Principal:
    settings = get_settings()
    if not settings.auth_enabled:
        return _local_principal()

    header = request.headers.get("authorization", "")
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    if not token:
        raise HTTPException(status_code=401, detail="authentication required")

    # API key path
    if token.startswith("vk_"):
        key_row = (
            session.query(ApiKey)
            .filter(ApiKey.key_hash == hash_api_key(token), ApiKey.is_active.is_(True))
            .first()
        )
        if key_row is None:
            raise HTTPException(status_code=401, detail="invalid API key")
        user = session.get(User, key_row.user_id)
        if user is None or not user.is_active:
            raise HTTPException(status_code=401, detail="user is disabled")
        return Principal(username=user.username, role=user.role, user_id=user.id)

    username = _signer().verify(token)
    if username is None:
        raise HTTPException(status_code=401, detail="invalid or expired token")
    user = session.query(User).filter(User.username == username).first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="user is disabled")
    return Principal(username=user.username, role=user.role, user_id=user.id)


def require_roles(*roles: str):
    def dependency(principal: Principal = Depends(current_principal)) -> Principal:
        if principal.role == "admin":
            return principal
        if principal.role not in roles:
            raise HTTPException(
                status_code=403,
                detail=f"role '{principal.role}' cannot perform this action",
            )
        return principal

    return dependency


def require_writer() -> Principal:
    """Dependency factory: analyst or admin may write; viewer is read-only."""
    return require_roles("analyst")  # admin passes by the rule above


require_admin = require_roles()
