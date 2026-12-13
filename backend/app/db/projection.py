"""Copies the analyst-visible part of engine incidents into the database.

The engine (Redis) is the source of truth. A sync compares the length of the visible timeline,
which every change the analyst may know about increases. Unchanged incidents cost nothing, a
change made by any process (API, worker, CLI) is picked up by the worker's next loop, and a
hidden attacker move sends no event that would give it away.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db.models import (
    ActionRow,
    AlertRow,
    AlertStatus,
    IncidentRow,
    SimulationRow,
    TicketRow,
)
from app.engine import sla
from app.engine.incident import CLOSES_AS, AnalystStatus, Incident
from app.events import EventType, LiveEvent


def clear(session: Session) -> None:
    for row in session.scalars(select(IncidentRow)):
        session.delete(row)
    session.execute(delete(SimulationRow))
    session.flush()


def sync(
    session: Session, incidents: Iterable[Incident], simulation_id: str, now: datetime, analyst: str
) -> list[LiveEvent]:
    """Bring the tables up to date. Returns the events to publish once committed."""
    if session.get(SimulationRow, simulation_id) is None:  # reset since the last sync
        clear(session)
        session.add(SimulationRow(id=simulation_id))

    events: list[LiveEvent] = []
    for incident in incidents:
        if not incident.alerts:
            continue  # nothing has been detected yet, so the analyst can't know about it
        row = session.get(IncidentRow, incident.id)
        if row is not None and row.synced_entries == len(incident.visible_timeline()):
            continue
        events += _sync_one(session, row, incident, now, analyst)
    session.flush()
    return events


def _sync_one(
    session: Session, row: IncidentRow | None, incident: Incident, now: datetime, analyst: str
) -> list[LiveEvent]:
    if row is None:
        row = IncidentRow(
            id=incident.id,
            scenario_id=incident.scenario_id,
            title=incident.alerts[0].rule,
            detected_at=incident.alerts[0].at,
            ticket=TicketRow(summary="", classification=None, escalated=False, closed_at=None),
        )
        session.add(row)
    row.severity = min(a.severity for a in incident.alerts)  # "P1" sorts first
    row.status = incident.analyst_status
    row.assignee = analyst if incident.opened_at else None
    row.business_impact = incident.business_impact
    row.opened_at = incident.opened_at
    row.synced_entries = len(incident.visible_timeline())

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
        LiveEvent(type=EventType.INCIDENT_UPDATED, at=now, data={"incident_id": incident.id}),
    ]


def acknowledge(session: Session, incident_id: str, now: datetime) -> None:
    """The analyst is looking at the incident: its current alerts are being handled."""
    for alert in session.scalars(
        select(AlertRow).where(
            AlertRow.incident_id == incident_id, AlertRow.status == AlertStatus.NEW
        )
    ):
        alert.status = AlertStatus.IN_PROGRESS
        alert.acknowledged_at = now


def check_slas(session: Session, now: datetime) -> list[LiveEvent]:
    """Flag unopened alerts whose SLA is running out or missed, once each."""
    events: list[LiveEvent] = []
    for alert in session.scalars(
        select(AlertRow).where(AlertRow.status == AlertStatus.NEW, AlertRow.sla_breached.is_(False))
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
