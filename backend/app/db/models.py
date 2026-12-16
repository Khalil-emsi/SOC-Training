"""Database tables.

Redis holds the running incidents, hidden ground truth included. These tables hold players and
their results, and the analyst's side of each game: what the console lists, plus what only the
analyst writes (ticket summary and notes). :mod:`app.db.projection` keeps the first part in
step with the engine.

Incident IDs start at INC-0001 in every game, so everything about an incident is keyed by the
game as well. A query that forgets ``game_id`` shows one player the game of another.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum, StrEnum

from sqlalchemy import (
    DateTime,
    Dialect,
    ForeignKey,
    ForeignKeyConstraint,
    MetaData,
    Text,
    TypeDecorator,
)
from sqlalchemy import Enum as SqlEnum
from sqlalchemy import UniqueConstraint as Unique
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from app.engine.actions import ActionName
from app.engine.incident import AnalystStatus
from app.engine.schema import Classification, Severity
from app.engine.scoring import Grade


class UtcDateTime(TypeDecorator[datetime]):
    """Timezone-aware UTC datetimes. SQLite drops the timezone, so restore it on read."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime")
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class AlertStatus(StrEnum):
    NEW = "new"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {  # noqa: RUF012 (SQLAlchemy's declared API)
        datetime: UtcDateTime,
        # Stored as plain strings: adding a value must not need a migration.
        Enum: SqlEnum(
            Enum,
            native_enum=False,
            length=40,
            values_callable=lambda enum: [member.value for member in enum],
        ),
    }


# ====================================================================== players


class UserRow(Base):
    __tablename__ = "users"
    __table_args__ = (Unique("provider", "subject"),)

    id: Mapped[str] = mapped_column(primary_key=True)
    provider: Mapped[str]
    """Who vouches for them: ``github``, ``google``, or ``local`` (nobody)."""
    subject: Mapped[str]
    """Their ID there."""
    name: Mapped[str]
    is_admin: Mapped[bool]
    created_at: Mapped[datetime]


class LoginRow(Base):
    """A browser that is signed in."""

    __tablename__ = "logins"

    token_hash: Mapped[str] = mapped_column(primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime]


class ResultRow(Base):
    """How a player did on an incident, the first time they closed it."""

    __tablename__ = "results"
    __table_args__ = (Unique("user_id", "simulation_id", "incident_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    simulation_id: Mapped[str]
    incident_id: Mapped[str]
    scenario_id: Mapped[str]
    title: Mapped[str]
    score: Mapped[int]
    grade: Mapped[Grade]
    hints_used: Mapped[int]
    counted: Mapped[bool]
    """False if the player could know the answer before closing it."""
    closed_at: Mapped[datetime]
    """Real time."""


# ====================================================================== games


class GameRow(Base):
    __tablename__ = "games"

    id: Mapped[str] = mapped_column(primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True)
    simulation_id: Mapped[str | None]
    """The simulation its incidents belong to. Starting over begins a new one."""
    last_played_at: Mapped[datetime]


class IncidentRow(Base):
    __tablename__ = "incidents"

    game_id: Mapped[str] = mapped_column(
        ForeignKey("games.id", ondelete="CASCADE"), primary_key=True
    )
    id: Mapped[str] = mapped_column(primary_key=True)
    scenario_id: Mapped[str]
    """Gives the answer away: never returned by analyst-facing routes."""
    title: Mapped[str]
    severity: Mapped[Severity]
    """Highest severity among its alerts so far."""
    status: Mapped[AnalystStatus]
    assignee: Mapped[str | None]
    business_impact: Mapped[int]
    detected_at: Mapped[datetime]
    """First alert. The real start time is ground truth."""
    opened_at: Mapped[datetime | None]
    synced_entries: Mapped[int] = mapped_column(default=0)
    """Visible timeline entries at the last sync: tells whether anything changed since."""

    alerts: Mapped[list[AlertRow]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", order_by="AlertRow.seq"
    )
    actions: Mapped[list[ActionRow]] = relationship(
        cascade="all, delete-orphan", order_by="ActionRow.seq"
    )
    ticket: Mapped[TicketRow] = relationship(cascade="all, delete-orphan")


def _of_incident(*unique: str) -> tuple[Unique | ForeignKeyConstraint, ...]:
    return (
        Unique("game_id", "incident_id", *unique),
        ForeignKeyConstraint(
            ["game_id", "incident_id"], ["incidents.game_id", "incidents.id"], ondelete="CASCADE"
        ),
    )


class AlertRow(Base):
    __tablename__ = "alerts"
    __table_args__ = _of_incident("seq")

    id: Mapped[int] = mapped_column(primary_key=True)
    game_id: Mapped[str]
    incident_id: Mapped[str]
    seq: Mapped[int]
    rule: Mapped[str]
    source: Mapped[str | None]
    target: Mapped[str | None]
    user: Mapped[str | None]
    severity: Mapped[Severity]
    status: Mapped[AlertStatus] = mapped_column(index=True)
    raised_at: Mapped[datetime]
    sla_due_at: Mapped[datetime]
    acknowledged_at: Mapped[datetime | None]
    sla_warned: Mapped[bool] = mapped_column(default=False)
    sla_breached: Mapped[bool] = mapped_column(default=False)

    incident: Mapped[IncidentRow] = relationship(back_populates="alerts")


class ActionRow(Base):
    __tablename__ = "actions"
    __table_args__ = _of_incident("seq")

    id: Mapped[int] = mapped_column(primary_key=True)
    game_id: Mapped[str]
    incident_id: Mapped[str]
    seq: Mapped[int]
    action: Mapped[ActionName]
    target: Mapped[str | None]
    note: Mapped[str] = mapped_column(Text)
    requested_at: Mapped[datetime]
    completed_at: Mapped[datetime | None]


class TicketRow(Base):
    __tablename__ = "tickets"
    __table_args__ = _of_incident()

    id: Mapped[int] = mapped_column(primary_key=True)
    game_id: Mapped[str]
    incident_id: Mapped[str]
    summary: Mapped[str] = mapped_column(Text, default="")
    classification: Mapped[Classification | None]
    escalated: Mapped[bool] = mapped_column(default=False)
    closed_at: Mapped[datetime | None]

    notes: Mapped[list[NoteRow]] = relationship(cascade="all, delete-orphan", order_by="NoteRow.id")


class NoteRow(Base):
    __tablename__ = "notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    ticket_id: Mapped[int] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime]
    author: Mapped[str]
    text: Mapped[str] = mapped_column(Text)
