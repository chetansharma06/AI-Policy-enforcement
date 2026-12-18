"""Authentication, authorization dependencies, and separation-of-duties checks."""

import hashlib
import secrets
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Annotated

import bcrypt
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.db import get_db
from backend.app.models import APIKey, User
from backend.app.schemas import (
    APIKeyCreate,
    APIKeyCreated,
    LoginRequest,
    TokenResponse,
    UserResponse,
)

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])
bearer_scheme = HTTPBearer(auto_error=False)
settings = get_settings()


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Return whether a plaintext password matches a bcrypt hash."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def create_access_token(user: User) -> str:
    expires = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_expiry_minutes)
    payload = {"sub": user.id, "email": user.email, "role": user.role, "exp": expires}
    return jwt.encode(payload, settings.jwt_secret.get_secret_value(), algorithm="HS256")


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    session: Annotated[Session, Depends(get_db)],
) -> User:
    """Resolve the bearer token to an active user or reject the request."""
    if credentials is None:
        raise _unauthorized()
    return _user_from_token(session, credentials.credentials)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _user_from_token(session: Session, token: str) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=["HS256"],
        )
        user_id = payload.get("sub")
        if not isinstance(user_id, str):
            raise unauthorized
    except jwt.InvalidTokenError:
        raise unauthorized from None

    user = session.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise unauthorized
    return user


def get_gateway_user(request: Request, session: Annotated[Session, Depends(get_db)]) -> User:
    """Authenticate gateway requests with a platform JWT or a user-bound API key."""
    raw_api_key = request.headers.get("x-api-key")
    if raw_api_key:
        key_hash = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()
        api_key = session.scalar(
            select(APIKey).where(APIKey.key_hash == key_hash, APIKey.is_active.is_(True))
        )
        now = datetime.now(timezone.utc)
        if api_key is None:
            raise _unauthorized()
        expires_at = api_key.expires_at
        if expires_at is not None:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                raise _unauthorized()
        user = session.get(User, api_key.user_id)
        if user is None or not user.is_active:
            raise _unauthorized()
        api_key.last_used_at = now
        session.commit()
        return user

    authorization = request.headers.get("authorization", "")
    scheme, separator, credentials = authorization.partition(" ")
    if separator and scheme.lower() == "bearer" and credentials:
        return _user_from_token(session, credentials)
    raise _unauthorized()


def create_api_key(
    session: Session,
    user: User,
    name: str,
    expires_in_days: int | None = None,
) -> tuple[APIKey, str]:
    """Create a one-time API key and store only its SHA-256 digest."""
    raw_key = f"nvr_{secrets.token_urlsafe(32)}"
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=expires_in_days)
        if expires_in_days is not None
        else None
    )
    api_key = APIKey(
        user_id=user.id,
        name=name,
        key_prefix=raw_key[:12],
        key_hash=hashlib.sha256(raw_key.encode("utf-8")).hexdigest(),
        expires_at=expires_at,
    )
    session.add(api_key)
    session.commit()
    session.refresh(api_key)
    return api_key, raw_key


def require_role(*roles: str) -> Callable:
    """Build a dependency that requires the authenticated user to have an allowed role."""
    allowed_roles = frozenset(roles)

    def dependency(
        user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role",
            )
        return user

    return dependency


def assert_not_author(author_id: str, approver_id: str) -> None:
    """Reject an approval when the approver also authored the policy or exception."""
    if author_id == approver_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authors cannot approve their own policy versions or exceptions",
        )


@router.post("/login", response_model=TokenResponse)
def login(
    credentials: LoginRequest,
    session: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    user = session.scalar(select(User).where(User.email == credentials.email.lower()))
    if (
        user is None
        or not user.is_active
        or not verify_password(credentials.password, user.password_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return TokenResponse(
        access_token=create_access_token(user),
        expires_in=settings.jwt_expiry_minutes * 60,
    )


@router.get("/me", response_model=UserResponse)
def me(user: Annotated[User, Depends(get_current_user)]) -> User:
    return user


@router.post("/api-keys", response_model=APIKeyCreated, status_code=201)
def create_user_api_key(
    payload: APIKeyCreate,
    session: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_current_user)],
) -> APIKeyCreated:
    api_key, raw_key = create_api_key(
        session,
        user,
        payload.name,
        payload.expires_in_days,
    )
    return APIKeyCreated(
        id=api_key.id,
        name=api_key.name,
        key_prefix=api_key.key_prefix,
        api_key=raw_key,
        expires_at=api_key.expires_at,
    )


@router.delete("/api-keys/{api_key_id}", status_code=204)
def revoke_user_api_key(
    api_key_id: str,
    session: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_current_user)],
) -> None:
    api_key = session.get(APIKey, api_key_id)
    if api_key is None or api_key.user_id != user.id:
        raise HTTPException(status_code=404, detail="API key not found")
    api_key.is_active = False
    session.commit()
