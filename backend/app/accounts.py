"""Players and their sessions.

A player is whoever Google or GitHub says they are: no passwords, and nothing else about them
is stored than an ID, the name to show, and whether they may see the answers.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import uuid4

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db.models import LoginRow, UserRow

SESSION_LIFE = timedelta(days=30)
MAX_NAME = 40


@dataclass(frozen=True)
class Player:
    id: str
    name: str
    provider: str
    is_admin: bool


def sign_in(
    session: Session,
    *,
    provider: str,
    subject: str,
    name: str,
    is_admin: bool,
    now: datetime,
) -> str:
    """Find or create the player, and return the token of a new session."""
    user = session.scalar(
        select(UserRow).where(UserRow.provider == provider, UserRow.subject == subject)
    )
    if user is None:
        user = UserRow(id=uuid4().hex, provider=provider, subject=subject, created_at=now)
        session.add(user)
    user.name = " ".join(name.split())[:MAX_NAME] or "Analyst"
    user.is_admin = is_admin
    session.flush()
    session.execute(delete(LoginRow).where(LoginRow.expires_at <= now))
    token = secrets.token_urlsafe(32)
    session.add(LoginRow(token_hash=_hash(token), user_id=user.id, expires_at=now + SESSION_LIFE))
    return token


def who_is(session: Session, token: str | None, now: datetime) -> Player | None:
    if not token:
        return None
    user = session.scalar(
        select(UserRow)
        .join(LoginRow, LoginRow.user_id == UserRow.id)
        .where(LoginRow.token_hash == _hash(token), LoginRow.expires_at > now)
    )
    if user is None:
        return None
    return Player(id=user.id, name=user.name, provider=user.provider, is_admin=user.is_admin)


def sign_out(session: Session, token: str) -> None:
    session.execute(delete(LoginRow).where(LoginRow.token_hash == _hash(token)))


def _hash(token: str) -> str:
    """What is stored, so that a copy of the database doesn't let anyone in."""
    return hashlib.sha256(token.encode()).hexdigest()
