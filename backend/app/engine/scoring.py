"""The score of a closed incident: a few simple metrics (spec §6), each with its reason.

Like the review, this is hidden ground truth until the incident is closed. Everything is judged
as of the moment it was closed.
"""

from __future__ import annotations

from datetime import timedelta
from enum import StrEnum

from pydantic import BaseModel

from app.engine import sla
from app.engine.actions import ActionName
from app.engine.incident import Closing, Incident, IncidentStatus, TimelineKind
from app.engine.schema import Category, Outcome, Scenario
from app.engine.units import format_duration


class AttackResult(StrEnum):
    """Where the attack stood when the incident was closed."""

    STOPPED = "stopped"
    PAUSED = "paused"
    """Stopped for now, with something left behind."""
    ACTIVE = "active"
    BREACH = "breach"


class MetricName(StrEnum):
    CLASSIFICATION = "classification"
    CONTAINMENT = "containment"
    SPEED = "speed"
    BUSINESS = "business"
    EVIDENCE = "evidence"
    DOCUMENTATION = "documentation"


ATTACK_POINTS = {
    MetricName.CLASSIFICATION: 25,
    MetricName.CONTAINMENT: 40,
    MetricName.SPEED: 10,
    MetricName.BUSINESS: 10,
    MetricName.EVIDENCE: 5,
    MetricName.DOCUMENTATION: 10,
}
HARMLESS_POINTS = {
    MetricName.CLASSIFICATION: 50,
    MetricName.SPEED: 10,
    MetricName.BUSINESS: 30,
    MetricName.DOCUMENTATION: 10,
}

LESS_EXACT = 0.9
"""Share of the points for a classification that is accepted, but not the best one."""
ACCEPTABLE_IMPACT = 10
"""Stopping an attack always disturbs somebody a little. This much costs no points."""
IMPACT_RANGE = 20
"""Points for the business run out over this much impact beyond what is acceptable."""
NOTE_WORDS = 3
"""A shorter note ("ok", "block it") doesn't explain anything."""


class Grade(StrEnum):
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


GRADES = [(90, Grade.A), (75, Grade.B), (60, Grade.C), (40, Grade.D), (0, Grade.F)]


class Metric(BaseModel):
    name: MetricName
    points: int
    max: int
    why: str


class Score(BaseModel):
    total: int
    """0-100, over the metrics that apply to this incident."""
    grade: Grade
    metrics: list[Metric]
    detect_seconds: int | None
    """From the start of the activity until the analyst opened the incident (MTTD)."""
    stop_seconds: int | None
    """From the start of the attack until it was stopped (MTTR). ``None`` if it wasn't."""
    damage: int
    business_impact: int
    hints_used: int
    """For information: hints cost nothing."""


def closing_of(incident: Incident) -> Closing:
    """The situation at closing. Incidents closed by an older version didn't record it."""
    return incident.closing or Closing(
        at=max(
            (a.completed_at for a in incident.actions if a.completed_at),
            default=incident.started_at,
        ),
        status=incident.status,
        outcome=incident.outcome,
        damage=incident.damage,
        stopped_at=incident.stopped_at,
        leftovers=False,
    )


def attack_result(incident: Incident, scenario: Scenario) -> AttackResult | None:
    """``None`` if there was no attack."""
    if scenario.category is not Category.TRUE_POSITIVE:
        return None
    closing = closing_of(incident)
    if closing.status is IncidentStatus.ACTIVE:
        return AttackResult.ACTIVE
    if closing.outcome is Outcome.BREACH:
        return AttackResult.BREACH
    if closing.status is IncidentStatus.HALTED or closing.leftovers:
        return AttackResult.PAUSED
    return AttackResult.STOPPED


def score(incident: Incident, scenario: Scenario) -> Score:
    """Score a closed incident."""
    closing = closing_of(incident)
    attack = attack_result(incident, scenario)
    metrics = [_classification(incident, scenario, attack)]
    if attack is not None:
        metrics.append(_containment(attack, closing))
    metrics += [_speed(incident, attack), _business(incident, attack)]
    if (evidence := _evidence(incident, scenario)) is not None:
        metrics.append(evidence)
    metrics.append(_documentation(incident, attack))

    total = round(100 * sum(m.points for m in metrics) / sum(m.max for m in metrics))
    stopped = closing.stopped_at if attack else None
    return Score(
        total=total,
        grade=next(grade for least, grade in GRADES if total >= least),
        metrics=metrics,
        detect_seconds=_seconds(incident.opened_at - incident.started_at)
        if incident.opened_at
        else None,
        stop_seconds=_seconds(stopped - incident.started_at) if stopped else None,
        damage=closing.damage,
        business_impact=incident.business_impact,
        hints_used=len(incident.hints),
    )


# ====================================================================== metrics


def _metric(name: MetricName, attack: AttackResult | None, share: float, why: str) -> Metric:
    most = (HARMLESS_POINTS if attack is None else ATTACK_POINTS)[name]
    return Metric(name=name, points=round(most * min(1.0, max(0.0, share))), max=most, why=why)


def _classification(incident: Incident, scenario: Scenario, attack: AttackResult | None) -> Metric:
    answer = scenario.answer
    if incident.classification is answer.classification:
        share, why = 1.0, "You chose the right classification."
    elif incident.classification in answer.also_accept:
        share, why = LESS_EXACT, "Your classification counts, but there is a more exact one."
    else:
        share, why = 0.0, "You chose the wrong classification."
    return _metric(MetricName.CLASSIFICATION, attack, share, why)


def _containment(attack: AttackResult, closing: Closing) -> Metric:
    kept = 1 - closing.damage / 100
    progress = f"the attacker had done part of their work by then (damage {closing.damage} of 100)"
    match attack:
        case AttackResult.STOPPED if closing.damage == 0:
            share, why = 1.0, "You stopped the attack before it did any damage."
        case AttackResult.STOPPED:
            share, why = kept, f"You stopped the attack, but {progress}."
        case AttackResult.PAUSED:
            share, why = kept / 2, "The attack was stopped, but not for good."
        case AttackResult.ACTIVE:
            share, why = 0.0, "The attacker was still active when you closed the incident."
        case AttackResult.BREACH:
            share, why = 0.0, "The attacker reached their goal."
    return _metric(MetricName.CONTAINMENT, attack, share, why)


def _speed(incident: Incident, attack: AttackResult | None) -> Metric:
    alert = incident.alerts[0]
    limit = sla.TRIAGE_SLA[alert.severity]
    waited = (incident.opened_at or closing_of(incident).at) - alert.at
    if waited <= limit:
        share = 1.0
        why = f"You opened the alert in time: a {alert.severity} may wait {format_duration(limit)}."
    else:
        share = 0.5 if waited <= 2 * limit else 0.0
        why = (
            f"The alert waited {_minutes(waited)}. "
            f"A {alert.severity} should be opened within {format_duration(limit)}."
        )
    return _metric(MetricName.SPEED, attack, share, why)


def _business(incident: Incident, attack: AttackResult | None) -> Metric:
    impact = incident.business_impact
    excess = impact - (ACCEPTABLE_IMPACT if attack else 0)
    if impact == 0:
        why = "Nobody at the company was disturbed."
    elif excess <= 0:
        why = "The company hardly noticed: no more disruption than the job needed."
    else:
        why = f"Your actions disrupted the company's work (impact {impact} of 100)."
    return _metric(MetricName.BUSINESS, attack, 1 - max(0, excess) / IMPACT_RANGE, why)


def _evidence(incident: Incident, scenario: Scenario) -> Metric | None:
    """Only if there was evidence to save: the attacker got to a stage that leaves some."""
    closing = closing_of(incident)
    reached = {
        e.data["state"]
        for e in incident.timeline
        if e.kind is TimelineKind.STATE_ENTERED and e.at <= closing.at
    }
    wanted = [
        step
        for step in scenario.playbook
        if step.action == ActionName.COLLECT_FORENSICS
        and (step.if_reached is None or step.if_reached in reached)
    ]
    attack = attack_result(incident, scenario)
    if not wanted or attack is None:
        return None
    hosts = {
        scenario.resolve(step.target)
        if step.target
        else scenario.default_target(ActionName.COLLECT_FORENSICS)
        for step in wanted
    }
    wiped: set[str | None] = set()
    saved: set[str | None] = set()
    done = [a for a in incident.actions if a.completed_at]
    for action in sorted(done, key=lambda a: a.completed_at or closing.at):
        if action.action is ActionName.REIMAGE_HOST:
            wiped.add(action.target)
        elif action.action is ActionName.COLLECT_FORENSICS and action.target not in wiped:
            saved.add(action.target)
    if hosts <= saved:
        share, why = 1.0, "You collected the evidence while it was still there."
    elif hosts & wiped:
        share, why = 0.0, "The machine was wiped before its evidence was collected."
    else:
        share, why = 0.0, "Nobody collected evidence of what the attacker left behind."
    return _metric(MetricName.EVIDENCE, attack, share, why)


def _documentation(incident: Incident, attack: AttackResult | None) -> Metric:
    explained = [len(a.note.split()) >= NOTE_WORDS for a in incident.actions]
    count, total = sum(explained), len(explained)
    if count == total:
        why = "You gave a reason for everything you did."
    else:
        why = f"{count} of your {total} actions have a reason of a few words or more."
    return _metric(MetricName.DOCUMENTATION, attack, count / total if total else 1.0, why)


# ====================================================================== helpers


def _seconds(span: timedelta) -> int:
    return round(span.total_seconds())


def _minutes(span: timedelta) -> str:
    return format_duration(timedelta(minutes=round(span.total_seconds() / 60)))
