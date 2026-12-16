"""Request and response bodies.

Responses list their fields explicitly. The engine's own models hold hidden ground truth
(attacker state, effect and score of each action, which scenario is running), so returning
one from an analyst-facing route would give the answer away. The exception is the review of
an incident that has been closed.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.assets.inventory import Company, ExternalService, Host, Network, User
from app.db.models import AlertStatus
from app.engine.actions import ActionName, TargetType
from app.engine.incident import Actor, AnalystStatus, TimelineKind
from app.engine.review import Review
from app.engine.schema import Category, Classification, Severity
from app.engine.scoring import Grade
from app.engine.units import Duration
from app.logs.ecs import Doc


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ====================================================================== analyst


class EntityType(StrEnum):
    """What can be pivoted on."""

    HOST = "host"
    USER = "user"
    IP = "ip"


class EntityOut(_Out):
    type: EntityType
    value: str


class AlertOut(_Out):
    id: int
    incident_id: str
    rule: str
    source: EntityOut | None
    """Where the activity comes from, if the rule knows."""
    target: EntityOut | None
    user: EntityOut | None
    severity: Severity
    status: AlertStatus
    assignee: str | None
    raised_at: datetime
    sla_due_at: datetime
    acknowledged_at: datetime | None
    sla_breached: bool


class IncidentSummary(_Out):
    id: str
    title: str
    severity: Severity
    status: AnalystStatus
    assignee: str | None
    business_impact: int
    detected_at: datetime
    opened_at: datetime | None


class ActionOut(_Out):
    action: ActionName
    target: str | None
    note: str
    requested_at: datetime
    completed_at: datetime | None
    """``None`` while the action is still running."""


class NoteOut(_Out):
    id: int
    at: datetime
    author: str
    text: str


class TicketOut(_Out):
    summary: str
    classification: Classification | None
    escalated: bool
    closed_at: datetime | None
    notes: list[NoteOut]


class TimelineOut(_Out):
    at: datetime
    actor: Actor
    kind: TimelineKind
    message: str
    sender: str | None
    """Who wrote it, for a message."""


class HintsOut(_Out):
    shown: list[str]
    """The hints asked for so far."""
    total: int


class IncidentDetail(IncidentSummary):
    alerts: list[AlertOut]
    actions: list[ActionOut]
    ticket: TicketOut
    findings: list[str]
    """What forensics has uncovered."""
    hints: HintsOut
    timeline: list[TimelineOut]
    review: Review | None
    """What was right, what wasn't, and why. Only once the incident is closed."""


class MessageOut(BaseModel):
    incident_id: str
    at: datetime
    sender: str
    text: str


class CompanyOut(BaseModel):
    health: int
    """0-100: how little the company's work was disrupted in the last 24 hours."""
    messages: list[MessageOut]
    """From colleagues whose work was disrupted, newest first."""


class ActionIn(_In):
    action: ActionName
    target: str | None = None
    note: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=3, max_length=1000)
    ] = Field(description="Justification: why you are taking this action.")


class NoteIn(_In):
    text: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]


class TicketIn(_In):
    summary: Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)]


class ActionSpecOut(_Out):
    name: ActionName
    target_type: TargetType
    duration_seconds: float
    """Simulated time the action takes."""


class SearchOut(_Out):
    total: int
    start: datetime
    end: datetime
    hits: list[Doc]


class BucketOut(_Out):
    key: str
    count: int


class PivotOut(_Out):
    type: str
    value: str
    host: Host | None
    user: User | None
    external: ExternalService | None
    """Known-good external endpoint with this IP, if any."""
    total: int
    start: datetime
    end: datetime
    first_seen: datetime | None
    last_seen: datetime | None
    interval_seconds: int
    """Length of a timeline bucket. Empty ones are left out."""
    timeline: list[BucketOut]
    actions: list[BucketOut]
    hosts: list[BucketOut]
    users: list[BucketOut]
    ips: list[BucketOut]
    latest: list[Doc]


class AssetsOut(_Out):
    company: Company
    networks: list[Network]
    hosts: list[Host]
    users: list[User]
    known_external: list[ExternalService]


class ClockOut(_Out):
    now: datetime
    time_scale: float
    running: bool
    """False when paused, when nobody has touched the game for a while, and when no worker is
    there to make time pass."""
    worker_alive: bool
    ready: bool
    """False at the start of a game, while its history of logs is being written."""


# ====================================================================== players


class SignInOptions(BaseModel):
    providers: list[str]
    local: bool
    """Whether any name will do, without a password."""


class LocalSignIn(_In):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=40)]


class PlayerOut(BaseModel):
    name: str
    is_admin: bool
    level: str


class ResultOut(_Out):
    id: int
    incident_id: str | None
    """``None`` once the game it was played in is gone."""
    title: str
    score: int
    grade: Grade
    hints_used: int
    counted: bool
    """False if the player could know the answer before closing it."""
    closed_at: datetime
    """Real time."""


class ProgressOut(BaseModel):
    closed: int
    """Incidents that count. Only the first time one is closed does."""
    handled_well: int
    average: int | None
    next_level: str | None
    still_needed: int
    """Incidents to handle well until the next level."""
    good_enough: int
    """The score from which an incident counts as handled well."""
    results: list[ResultOut]


# ====================================================================== game and admin


class ScenarioOut(_Out):
    id: str
    name: str
    category: Category
    severity: Severity
    mitre: list[str]
    start_window: str
    weight: float


class TriggerIn(_In):
    scenario_id: str


class TriggerOut(_Out):
    incident_id: str


class ClockIn(_In):
    running: bool | None = None
    time_scale: float | None = Field(default=None, gt=0, le=60)
    advance: Duration | None = Field(default=None, le=timedelta(days=1), examples=["5m"])
    """Limited, as logs are written for all of it."""


class ResetIn(_In):
    confirm: bool


class TruthOut(_Out):
    scenario_id: str
    scenario_name: str
    category: Category
    incident: dict[str, Any]
