"""Runtime state of a running incident.

An :class:`Incident` holds the hidden ground truth (current attacker state, hidden
variables, scheduled escalations) together with what the analyst did. It is serialised to
JSON and kept in Redis between engine calls.

Timeline entries flagged ``hidden`` are attacker-side ground truth: the console never shows
them, only the debrief does.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from app.engine.actions import ActionName
from app.engine.schema import Assets, Classification, Effect, HiddenValue, Outcome, Severity


class IncidentStatus(StrEnum):
    ACTIVE = "active"
    """Attacker is progressing."""
    HALTED = "halted"
    """Progression stopped (partial containment, host wiped); hidden leftovers may remain."""
    ENDED = "ended"
    """Reached a terminal state."""


class AnalystStatus(StrEnum):
    NEW = "new"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"


CLOSES_AS: dict[ActionName, Classification] = {
    ActionName.CLOSE_TRUE_POSITIVE: Classification.TRUE_POSITIVE,
    ActionName.CLOSE_BENIGN_TRUE_POSITIVE: Classification.BENIGN_TRUE_POSITIVE,
    ActionName.CLOSE_FALSE_POSITIVE: Classification.FALSE_POSITIVE,
}
"""The actions that close an incident, and the classification each one records."""


class Actor(StrEnum):
    ATTACKER = "attacker"
    ANALYST = "analyst"
    SYSTEM = "system"
    COMPANY = "company"
    """Colleagues, who notice when their work is disrupted."""


class TimelineKind(StrEnum):
    STATE_ENTERED = "state_entered"
    EVENTS = "events"
    ALERT = "alert"
    ACTION_REQUESTED = "action_requested"
    ACTION_COMPLETED = "action_completed"
    EFFECT = "effect"
    BUSINESS_IMPACT = "business_impact"
    REVEALED = "revealed"
    CONSEQUENCE_SCHEDULED = "consequence_scheduled"
    CONSEQUENCE_TRIGGERED = "consequence_triggered"
    CONSEQUENCE_CANCELLED = "consequence_cancelled"
    INCIDENT_ENDED = "incident_ended"
    ANALYST_STATUS = "analyst_status"
    HINT = "hint"
    MESSAGE = "message"


class TimelineEntry(BaseModel):
    at: datetime
    actor: Actor
    kind: TimelineKind
    message: str
    hidden: bool = False
    data: dict[str, Any] = {}

    @property
    def sender(self) -> str | None:
        """Who wrote it, for a message."""
        return self.data.get("sender")


class RaisedAlert(BaseModel):
    at: datetime
    rule: str
    severity: Severity
    state: str
    source: str | None = None
    target: str | None = None
    user: str | None = None

    def __str__(self) -> str:
        where = [
            f"{word} {value}"
            for word, value in (("from", self.source), ("to", self.target), ("user", self.user))
            if value
        ]
        return " ".join([f"[{self.severity}] {self.rule}", *where])


class ActionRecord(BaseModel):
    action: ActionName
    target: str | None
    note: str
    requested_at: datetime
    completed_at: datetime | None = None
    state: str | None = None
    """Attacker state when the action took effect (ground truth)."""
    rule: str | None = None
    """Scenario rule key that matched, or ``None`` for the default fallback."""
    effect: Effect | None = None
    score: int = 0
    business_impact: int = 0
    feedback: str | None = None

    @property
    def pending(self) -> bool:
        return self.completed_at is None


class ActivitySegment(BaseModel):
    """A stretch of simulated time during which the attacker is active in one state.

    The log generator turns segments into events: rate-based emits fill the whole segment,
    one-shot emits fire at the start of an ``entry`` segment. A new segment starts when the
    state changes, and also mid-state when the attacker rotates IP or goes quiet.
    """

    state: str
    start: datetime
    end: datetime | None = None
    attacker_ip_index: int = 0
    quiet: bool = False
    entry: bool = True
    """True when the segment starts because the state was entered (one-shot emits fire)."""


class ScheduledKind(StrEnum):
    ESCALATION = "escalation"
    ACTION_COMPLETION = "action_completion"
    DELAYED_CONSEQUENCE = "delayed_consequence"
    RESURFACE = "resurface"
    """The attack goes on although the incident was closed: somebody notices."""


class ScheduledItem(BaseModel):
    due_at: datetime
    seq: int
    """Tie-breaker: items due at the same instant run in the order they were scheduled."""
    kind: ScheduledKind
    state: str | None = None
    """Escalation / delayed consequence: the state to move to."""
    action_index: int | None = None
    """Action completion: index into ``Incident.actions``."""
    unless: dict[str, HiddenValue] = {}


class Closing(BaseModel):
    """Where the attack stood when the analyst closed the incident.

    The attack can go on, or come back. That doesn't change how good closing it was.
    """

    at: datetime
    status: IncidentStatus
    outcome: Outcome | None
    damage: int
    stopped_at: datetime | None
    leftovers: bool
    """Whether the attacker had a way back in."""


class Incident(BaseModel):
    id: str
    scenario_id: str
    variant: int = 0
    """Which of the scenario's casts it uses."""
    assets: Assets = {}
    """The machines, accounts and addresses it is about. Empty = the scenario's own."""
    started_at: datetime

    # ---- hidden ground truth ---------------------------------------------------------
    status: IncidentStatus = IncidentStatus.ACTIVE
    outcome: Outcome | None = None
    current_state: str
    state_entered_at: datetime
    damage: int = 0
    hidden: dict[str, HiddenValue] = {}
    attacker_ip_index: int = 0
    done_in_state: list[tuple[ActionName, str | None]] = []
    """Actions completed in the current state (for compound action rules)."""
    scheduled: list[ScheduledItem] = []
    activity: list[ActivitySegment] = []
    stopped_at: datetime | None = None
    """When the attack was contained, or halted for the time being."""
    ended_at: datetime | None = None

    # ---- analyst-visible -------------------------------------------------------------
    alerts: list[RaisedAlert] = []
    revealed: list[str] = []
    analyst_status: AnalystStatus = AnalystStatus.NEW
    classification: Classification | None = None
    closing: Closing | None = None
    """Set while the incident is closed."""
    spoiled: bool = False
    """Whether the player could know the answer beforehand: they chose it, or looked it up."""
    escalated: bool = False
    opened_at: datetime | None = None
    actions: list[ActionRecord] = []

    # ---- running totals (the score of the report is worked out in scoring.py) ---------
    score: int = 0
    """Sum of the ``score`` of the rules that applied."""
    business_impact: int = Field(default=0, ge=0, le=100)

    timeline: list[TimelineEntry] = []
    seq: int = 0

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq

    @property
    def hints(self) -> list[str]:
        """The hints the analyst asked for so far."""
        return [e.message for e in self.timeline if e.kind is TimelineKind.HINT]

    def visible_timeline(self) -> list[TimelineEntry]:
        return [e for e in self.timeline if not e.hidden]
