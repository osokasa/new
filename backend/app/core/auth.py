from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import JWT_ALGORITHM, Settings
from app.core.errors import AppError
from app.db.models import User
from app.db.session import get_session

_hasher = PasswordHasher()
_bearer = HTTPBearer(auto_error=False)
# Verified when the username is unknown so both failure paths cost the same time.
_DUMMY_HASH = _hasher.hash("timing-equalizer")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def authenticate(session: Session, username: str, password: str) -> User:
    user = session.scalar(select(User).where(User.username == username))
    if not verify_password(user.password_hash if user else _DUMMY_HASH, password) or user is None:
        raise AppError(401, "unauthorized", "Invalid username or password")
    return user


def create_access_token(user: User, settings: Settings) -> tuple[str, int]:
    expires_in = settings.jwt_expire_minutes * 60
    now = datetime.now(UTC)
    claims = {"sub": str(user.id), "iat": now, "exp": now + timedelta(seconds=expires_in)}
    return jwt.encode(claims, settings.jwt_secret.get_secret_value(), algorithm=JWT_ALGORITHM), expires_in


def ensure_demo_user(session: Session, settings: Settings) -> None:
    """Creates or re-hashes the demo user from env. The password itself is never stored or logged."""
    if not settings.demo_username or not settings.demo_password:
        return
    password = settings.demo_password.get_secret_value()
    user = session.scalar(select(User).where(User.username == settings.demo_username))
    if user is None:
        session.add(User(username=settings.demo_username, password_hash=hash_password(password),
                         created_at=datetime.now(UTC)))
    elif not verify_password(user.password_hash, password):
        user.password_hash = hash_password(password)
    session.commit()


def current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: Session = Depends(get_session),
) -> User:
    unauthorized = AppError(401, "unauthorized", "Missing or invalid access token")
    if credentials is None:
        raise unauthorized
    settings: Settings = request.app.state.settings
    try:
        claims = jwt.decode(credentials.credentials, settings.jwt_secret.get_secret_value(),
                            algorithms=[JWT_ALGORITHM], options={"require": ["exp", "sub", "iat"]})
        user_id = int(claims["sub"])
    except (jwt.PyJWTError, ValueError):
        raise unauthorized from None
    user = session.get(User, user_id)
    if user is None:
        raise unauthorized
    return user
