"""What the analyst works with: alerts, incidents, response actions, tickets, assets."""

from __future__ import annotations

import re
from ipaddress import ip_address
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Response
from sqlalchemy import select

from app.api.deps import AllGames, CurrentGame, Db, Sim, get_incident
from app.api.schemas import (
    ActionIn,
    ActionOut,
    ActionSpecOut,
    AlertOut,
    AssetsOut,
    ClockOut,
    CompanyOut,
    EntityOut,
    EntityType,
    HintsOut,
    IncidentDetail,
    IncidentSummary,
    MessageOut,
    NoteIn,
    NoteOut,
    TicketIn,
    TicketOut,
    TimelineOut,
)
from app.assets.inventory import Inventory, is_ip
from app.db import projection
from app.db.models import AlertRow, AlertStatus, IncidentRow, NoteRow
from app.engine.actions import ACTIONS, ActionName, TargetType
from app.engine.incident import AnalystStatus, Incident, TimelineKind
from app.engine.report import render_report
from app.engine.review import review
from app.engine.schema import Severity
from app.presence import Presence
from app.simulation import Simulation

router = APIRouter(tags=["analyst"])

MAX_MESSAGES = 20
DOMAIN = re.compile(r"([a-z0-9_-]+\.)+[a-z0-9-]+")


@router.get("/alerts")
def list_alerts(
    session: Db,
    game: CurrentGame,
    status: Annotated[list[AlertStatus] | None, Query()] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
) -> list[AlertOut]:
    """The alert queue: most severe first, then the one whose SLA runs out first."""
    query = (
        select(AlertRow)
        .where(AlertRow.game_id == game.id)
        .order_by(AlertRow.severity, AlertRow.sla_due_at, AlertRow.id)
    )
    if status:
        query = query.where(AlertRow.status.in_(status))
    if severity:
        query = query.where(AlertRow.severity.in_(severity))
    return [_alert(row) for row in session.scalars(query)]


@router.get("/incidents")
def list_incidents(
    session: Db,
    game: CurrentGame,
    status: Annotated[list[AnalystStatus] | None, Query()] = None,
) -> list[IncidentSummary]:
    """Incidents, newest first."""
    query = (
        select(IncidentRow)
        .where(IncidentRow.game_id == game.id)
        .order_by(IncidentRow.detected_at.desc(), IncidentRow.id.desc())
    )
    if status:
        query = query.where(IncidentRow.status.in_(status))
    return [IncidentSummary.model_validate(row) for row in session.scalars(query)]


@router.get("/incidents/{incident_id}")
def read_incident(incident_id: str, session: Db, sim: Sim) -> IncidentDetail:
    """One incident with its alerts, actions, ticket and timeline. Doesn't open it.

    Once it is closed, ``review`` says what was right, what wasn't, and why.
    """
    return _detail(sim, get_incident(incident_id, sim.game, session))


@router.get("/incidents/{incident_id}/report", response_class=Response)
def download_report(incident_id: str, session: Db, sim: Sim) -> Response:
    """The after-action report of a closed incident, as a Markdown file."""
    row = get_incident(incident_id, sim.game, session)
    incident = sim.engine.get(incident_id)
    result = review(incident, sim.engine.scenario_of(incident))
    if result is None:
        raise HTTPException(409, "the report is ready once the incident is closed")
    notes = [(note.at, note.text) for note in row.ticket.notes]
    return Response(
        render_report(incident, result, row.ticket.summary, notes),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{incident_id}-report.md"'},
    )


@router.get("/company")
def read_company(session: Db, sim: Sim) -> CompanyOut:
    """How the company is doing under the analyst's decisions."""
    messages = [
        MessageOut(incident_id=row.id, at=e.at, sender=e.sender or "", text=e.message)
        for row in session.scalars(select(IncidentRow).where(IncidentRow.game_id == sim.game.id))
        for e in sim.engine.get(row.id).visible_timeline()
        if e.kind is TimelineKind.MESSAGE
    ]
    return CompanyOut(
        health=projection.business_health(session, sim.game.id, sim.clock.now()),
        messages=sorted(messages, key=lambda m: m.at, reverse=True)[:MAX_MESSAGES],
    )


@router.post("/incidents/{incident_id}/open")
def open_incident(incident_id: str, sim: Sim) -> IncidentDetail:
    """Start working on an incident: assigns it and stops the SLA timers of its alerts.

    Reopens it if it was closed.
    """
    with sim.sessions() as session:
        get_incident(incident_id, sim.game, session)
    sim.open_incident(incident_id)
    with sim.sessions() as session:
        return _detail(sim, get_incident(incident_id, sim.game, session))


@router.post("/incidents/{incident_id}/actions", status_code=201)
def take_action(incident_id: str, body: ActionIn, sim: Sim) -> ActionOut:
    """Take a response action. The justification note is required.

    The response says whether the action is done, never whether it helped: check the logs.
    """
    with sim.sessions() as session:
        if get_incident(incident_id, sim.game, session).status is AnalystStatus.CLOSED:
            raise HTTPException(409, "the incident is closed: reopen it to take action")
    target = check_target(sim.engine.inventory, body.action, body.target)
    record = sim.act(incident_id, body.action, target, body.note)
    return ActionOut.model_validate(record)


@router.post("/incidents/{incident_id}/hints", status_code=201)
def show_hint(incident_id: str, sim: Sim) -> HintsOut:
    """Show the next hint. Costs no points."""
    with sim.sessions() as session:
        if get_incident(incident_id, sim.game, session).status is AnalystStatus.CLOSED:
            raise HTTPException(409, "the incident is closed: reopen it to get hints")
    sim.hint(incident_id)
    return _hints(sim, sim.engine.get(incident_id))


@router.post("/incidents/{incident_id}/notes", status_code=201)
def add_note(incident_id: str, body: NoteIn, session: Db, sim: Sim) -> NoteOut:
    """Add an investigation note to the incident's ticket."""
    row = get_incident(incident_id, sim.game, session)
    note = NoteRow(at=sim.clock.now(), author=sim.game.analyst, text=body.text)
    row.ticket.notes.append(note)
    session.flush()
    return NoteOut.model_validate(note)


@router.patch("/incidents/{incident_id}/ticket")
def update_ticket(incident_id: str, body: TicketIn, session: Db, sim: Sim) -> TicketOut:
    """Edit the ticket summary. Classification is set by the closing action."""
    row = get_incident(incident_id, sim.game, session)
    row.ticket.summary = body.summary
    return TicketOut.model_validate(row.ticket)


@router.get("/actions")
def list_actions() -> list[ActionSpecOut]:
    """Available response actions, what they are aimed at and how long they take."""
    return [
        ActionSpecOut(
            name=name,
            target_type=spec.target_type,
            duration_seconds=spec.duration.total_seconds(),
        )
        for name, spec in ACTIONS.items()
    ]


@router.get("/assets")
def read_assets(sim: Sim) -> AssetsOut:
    """The company's hosts, users, networks and known external services."""
    return AssetsOut.model_validate(sim.engine.inventory)


@router.get("/clock")
def read_clock(sim: Sim, games: AllGames) -> ClockOut:
    """Simulated time. SLA countdowns run on it, ``time_scale`` times faster than real time."""
    return clock_out(sim, games.presence)


# ====================================================================== helpers


def clock_out(sim: Simulation, presence: Presence) -> ClockOut:
    state = sim.clock.state()
    alive = presence.worker_alive()
    return ClockOut(
        now=sim.clock.now(),
        time_scale=state.time_scale if state else sim.settings.time_scale,
        running=bool(state and state.running and alive and presence.is_playing(sim.game.id)),
        worker_alive=alive,
        ready=sim.is_ready(),
    )


def check_target(inventory: Inventory, action: ActionName, target: str | None) -> str | None:
    """Catch typos the way a real console would: unknown host or user, malformed IP."""
    target_type = ACTIONS[action].target_type
    target = (target or "").strip()
    if target_type is TargetType.INCIDENT:
        if target:
            raise HTTPException(422, f"{action} applies to the incident and takes no target")
        return None
    if not target:
        raise HTTPException(422, f"{action} needs a target ({target_type})")
    if target_type is TargetType.HOST and target not in inventory.hosts_by_name:
        raise HTTPException(422, f"unknown host {target!r}")
    if target_type is TargetType.USER and target not in inventory.users_by_name:
        raise HTTPException(422, f"unknown user {target!r}")
    if target_type is TargetType.IP:
        try:
            return str(ip_address(target))
        except ValueError:
            raise HTTPException(422, f"{target!r} is not an IP address") from None
    if target_type is TargetType.DOMAIN:
        target = target.lower().rstrip(".")
        if not DOMAIN.fullmatch(target):
            raise HTTPException(422, f"{target!r} is not a domain: it looks like example.com")
    return target


def _machine(value: str | None) -> EntityOut | None:
    if value is None:
        return None
    return EntityOut(type=EntityType.IP if is_ip(value) else EntityType.HOST, value=value)


def _alert(row: AlertRow) -> AlertOut:
    return AlertOut(
        id=row.id,
        incident_id=row.incident_id,
        rule=row.rule,
        source=_machine(row.source),
        target=_machine(row.target),
        user=EntityOut(type=EntityType.USER, value=row.user) if row.user else None,
        severity=row.severity,
        status=row.status,
        assignee=row.incident.assignee if row.status is not AlertStatus.NEW else None,
        raised_at=row.raised_at,
        sla_due_at=row.sla_due_at,
        acknowledged_at=row.acknowledged_at,
        sla_breached=row.sla_breached,
    )


def _hints(sim: Simulation, incident: Incident) -> HintsOut:
    total = len(sim.engine.scenario_of(incident).hints)
    return HintsOut(shown=incident.hints, total=total)


def _detail(sim: Simulation, row: IncidentRow) -> IncidentDetail:
    incident = sim.engine.get(row.id)
    return IncidentDetail(
        **IncidentSummary.model_validate(row).model_dump(),
        alerts=[_alert(a) for a in row.alerts],
        actions=[ActionOut.model_validate(a) for a in row.actions],
        ticket=TicketOut.model_validate(row.ticket),
        findings=incident.revealed,
        hints=_hints(sim, incident),
        timeline=[TimelineOut.model_validate(e) for e in incident.visible_timeline()],
        review=review(incident, sim.engine.scenario_of(incident)),
    )
