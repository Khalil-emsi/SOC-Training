"""Copies the analyst-visible part of engine incidents into the database.

The engine (Redis) is the source of truth. A sync compares the length of the visible timeline,
which every change the analyst may know about increases. Unchanged incidents cost nothing, a
change made by any process (API, worker, CLI) is picked up by the worker's next loop, and a
hidden attacker move sends no event that would give it away.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    ActionRow,
    AlertRow,
    AlertStatus,
    GameRow,
    IncidentRow,
    ResultRow,
    TicketRow,
)
from app.engine import sla
from app.engine.incident import CLOSES_AS, AnalystStatus, Incident, TimelineKind
from app.engine.scoring import Score
from app.events import EventType, LiveEvent

HEALTH_WINDOW = timedelta(hours=24)
"""How long the company takes to get over a disruption, counted from the first alert."""


class GameDeletedError(RuntimeError):
    """The player's account, or their idle game, was deleted."""


def clear(session: Session, game_id: str) -> None:
    for row in session.scalars(select(IncidentRow).where(IncidentRow.game_id == game_id)):
        session.delete(row)
    session.flush()


def sync(
    session: Session,
    game_id: str,
    incidents: Iterable[Incident],
    simulation_id: str,
    now: datetime,
    analyst: str,
) -> list[LiveEvent]:
    """Bring the tables up to date. Returns the events to publish once committed."""
    game = session.get(GameRow, game_id)
    if game is None:
        raise GameDeletedError(game_id)
    if game.simulation_id != simulation_id:  # reset since the last sync
        clear(session, game_id)
        game.simulation_id = simulation_id

    events: list[LiveEvent] = []
    for incident in incidents:
        if not incident.alerts:
            continue  # nothing has been detected yet, so the analyst can't know about it
        row = session.get(IncidentRow, (game_id, incident.id))
        if row is not None and row.synced_entries == len(incident.visible_timeline()):
            continue
        events += _sync_one(session, game_id, row, incident, now, analyst)
    session.flush()
    return events


def _sync_one(
    session: Session,
    game_id: str,
    row: IncidentRow | None,
    incident: Incident,
    now: datetime,
    analyst: str,
) -> list[LiveEvent]:
    if row is None:
        row = IncidentRow(
            game_id=game_id,
            id=incident.id,
            scenario_id=incident.scenario_id,
            title=incident.alerts[0].rule,
            detected_at=incident.alerts[0].at,
            ticket=TicketRow(summary="", classification=None, escalated=False, closed_at=None),
        )
        session.add(row)
    visible = incident.visible_timeline()
    new_messages = [e for e in visible[row.synced_entries or 0 :] if e.kind is TimelineKind.MESSAGE]
    row.severity = min(a.severity for a in incident.alerts)  # "P1" sorts first
    row.status = incident.analyst_status
    row.assignee = analyst if incident.opened_at else None
    row.business_impact = incident.business_impact
    row.opened_at = incident.opened_at
    row.synced_entries = len(visible)

    closed_at = _closed_at(incident)
    row.ticket.classification = incident.classification
    row.ticket.escalated = incident.escalated
    row.ticket.closed_at = closed_at

    new_alerts = [
        AlertRow(
            seq=seq,
            rule=alert.rule,
            source=alert.source,
            target=alert.target,
            user=alert.user,
            severity=alert.severity,
            status=AlertStatus.NEW,
            raised_at=alert.at,
            sla_due_at=sla.due_at(alert.severity, alert.at),
            acknowledged_at=None,
            sla_warned=False,
            sla_breached=False,
        )
        for seq, alert in enumerate(incident.alerts)
        if seq >= len(row.alerts)
    ]
    row.alerts.extend(new_alerts)
    for existing in row.alerts:
        if closed_at is None:
            if existing.status is AlertStatus.CLOSED:  # incident reopened
                existing.status = AlertStatus.IN_PROGRESS
        elif existing.raised_at <= closed_at:  # later ones still need attention
            existing.status = AlertStatus.CLOSED
            existing.acknowledged_at = existing.acknowledged_at or closed_at

    for seq, record in enumerate(incident.actions):
        if seq < len(row.actions):
            row.actions[seq].completed_at = record.completed_at
        else:
            row.actions.append(
                ActionRow(
                    seq=seq,
                    action=record.action,
                    target=record.target,
                    note=record.note,
                    requested_at=record.requested_at,
                    completed_at=record.completed_at,
                )
            )

    session.flush()  # assigns alert ids
    return [
        *(_alert_event(EventType.ALERT_NEW, alert, alert.raised_at) for alert in new_alerts),
        *(
            LiveEvent(
                type=EventType.MESSAGE_NEW,
                at=message.at,
                data={
                    "incident_id": incident.id,
                    "sender": message.sender,
                    "text": message.message,
                },
            )
            for message in new_messages
        ),
        LiveEvent(type=EventType.INCIDENT_UPDATED, at=now, data={"incident_id": incident.id}),
    ]


def acknowledge(session: Session, game_id: str, incident_id: str, now: datetime) -> None:
    """The analyst is looking at the incident: its current alerts are being handled."""
    for alert in session.scalars(
        select(AlertRow).where(
            AlertRow.game_id == game_id,
            AlertRow.incident_id == incident_id,
            AlertRow.status == AlertStatus.NEW,
        )
    ):
        alert.status = AlertStatus.IN_PROGRESS
        alert.acknowledged_at = now


def record_result(
    session: Session,
    user_id: str,
    simulation_id: str,
    incident: Incident,
    score: Score,
    now: datetime,
) -> None:
    """Keep how the player did, unless they have closed this incident before."""
    known = session.scalar(
        select(ResultRow.id).where(
            ResultRow.user_id == user_id,
            ResultRow.simulation_id == simulation_id,
            ResultRow.incident_id == incident.id,
        )
    )
    if known is None:
        session.add(
            ResultRow(
                user_id=user_id,
                simulation_id=simulation_id,
                incident_id=incident.id,
                scenario_id=incident.scenario_id,
                title=incident.alerts[0].rule,
                score=score.total,
                grade=score.grade,
                hints_used=score.hints_used,
                counted=not incident.spoiled,
                closed_at=now,
            )
        )


def business_health(session: Session, game_id: str, now: datetime) -> int:
    """100 = nobody at the company was disturbed lately, 0 = nobody can work."""
    impact = session.scalar(
        select(func.sum(IncidentRow.business_impact)).where(
            IncidentRow.game_id == game_id, IncidentRow.detected_at > now - HEALTH_WINDOW
        )
    )
    return max(0, 100 - int(impact or 0))


def check_slas(session: Session, game_id: str, now: datetime) -> list[LiveEvent]:
    """Flag unopened alerts whose SLA is running out or missed, once each."""
    events: list[LiveEvent] = []
    for alert in session.scalars(
        select(AlertRow).where(
            AlertRow.game_id == game_id,
            AlertRow.status == AlertStatus.NEW,
            AlertRow.sla_breached.is_(False),
        )
    ):
        if now >= alert.sla_due_at:
            alert.sla_warned = alert.sla_breached = True
            events.append(_alert_event(EventType.SLA_BREACHED, alert, now))
        elif not alert.sla_warned and now >= sla.warn_at(alert.severity, alert.raised_at):
            alert.sla_warned = True
            events.append(_alert_event(EventType.SLA_WARNING, alert, now))
    return events


def _closed_at(incident: Incident) -> datetime | None:
    if incident.analyst_status is not AnalystStatus.CLOSED:
        return None
    closings = [a.completed_at for a in incident.actions if a.action in CLOSES_AS]
    return max(c for c in closings if c is not None)


def _alert_event(event_type: EventType, alert: AlertRow, at: datetime) -> LiveEvent:
    return LiveEvent(
        type=event_type,
        at=at,
        data={
            "alert_id": alert.id,
            "incident_id": alert.incident_id,
            "rule": alert.rule,
            "source": alert.source,
            "target": alert.target,
            "user": alert.user,
            "severity": alert.severity,
            "sla_due_at": alert.sla_due_at.isoformat(),
        },
    )
