"""User, login and API-key endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.auth import Principal, current_principal, get_signer, require_admin
from app.config import get_settings
from app.schemas import (
    ApiKeyCreate,
    ApiKeyCreatedOut,
    ApiKeyOut,
    LoginRequest,
    LoginOut,
    UserCreate,
    UserOut,
)
from core.audit_logger import log_event
from core.login_limiter import login_limiter
from core.security import generate_api_key, hash_password, verify_password
from database.models import ApiKey, User
from database.session import get_session

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", response_model=LoginOut)
def login(
    payload: LoginRequest,
    request: Request,
    session: Session = Depends(get_session),
) -> LoginOut:
    settings = get_settings()
    client_ip = request.client.host if request.client else "unknown"
    if settings.auth_enabled and login_limiter.is_blocked(client_ip, payload.username):
        raise HTTPException(
            status_code=429,
            detail="too many failed login attempts; try again later",
        )
    user = session.query(User).filter(User.username == payload.username).first()
    if user is None:
        # First-run bootstrap: the configured admin can sign in once and the
        # row is created with a proper hash.
        if (
            settings.auth_enabled
            and payload.username == settings.admin_username
            and payload.password == settings.admin_password
        ):
            user = User(
                username=settings.admin_username,
                password_hash=hash_password(payload.password),
                role="admin",
                is_active=True,
            )
            session.add(user)
            session.flush()
        else:
            login_limiter.record_failure(client_ip, payload.username)
            raise HTTPException(status_code=401, detail="invalid username or password")
    elif not user.is_active or not verify_password(payload.password, user.password_hash):
        login_limiter.record_failure(client_ip, payload.username)
        raise HTTPException(status_code=401, detail="invalid username or password")

    login_limiter.record_success(client_ip, payload.username)
    user.last_login_at = datetime.now(timezone.utc)
    log_event(session, "auth.login", target=user.username, actor=user.username)
    session.commit()
    return LoginOut(
        token=get_signer().issue(user.username),
        username=user.username,
        role=user.role,
    )


@router.get("/me")
def me(principal: Principal = Depends(current_principal)) -> dict:
    return {"username": principal.username, "role": principal.role}


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(
    payload: UserCreate,
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_admin),
) -> User:
    if payload.role not in ("admin", "analyst", "viewer"):
        raise HTTPException(status_code=422, detail="role must be admin, analyst or viewer")
    if session.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=400, detail="username already exists")
    user = User(
        username=payload.username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    session.add(user)
    session.flush()
    log_event(session, "auth.user_created", target=user.username, actor=principal.username)
    session.commit()
    return user


@router.get("/users", response_model=list[UserOut])
def list_users(
    session: Session = Depends(get_session),
    principal: Principal = Depends(require_admin),
) -> list[User]:
    return session.query(User).order_by(User.id).all()


@router.post("/api-keys", response_model=ApiKeyCreatedOut, status_code=201)
def create_api_key(
    payload: ApiKeyCreate,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> ApiKeyCreatedOut:
    if principal.user_id is None:
        # Local lab mode has no user row; API keys need a real account.
        raise HTTPException(
            status_code=400,
            detail="API keys need auth_enabled=true and a signed-in user",
        )
    raw, hashed = generate_api_key()
    row = ApiKey(
        user_id=principal.user_id,
        name=payload.name,
        key_preview=raw[:12] + "…",
        key_hash=hashed,
        is_active=True,
    )
    session.add(row)
    session.flush()
    log_event(
        session, "auth.api_key_created", target=row.name or str(row.id), actor=principal.username
    )
    session.commit()
    return ApiKeyCreatedOut(
        id=row.id, name=row.name, key_preview=row.key_preview, api_key=raw, created_at=row.created_at
    )


@router.get("/api-keys", response_model=list[ApiKeyOut])
def list_api_keys(
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> list[ApiKey]:
    if principal.user_id is None:
        return []
    return (
        session.query(ApiKey)
        .filter(ApiKey.user_id == principal.user_id)
        .order_by(ApiKey.id.desc())
        .all()
    )
