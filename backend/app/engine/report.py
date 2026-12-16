"""The after-action report as Markdown, to keep or to put in a portfolio."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from app.engine.incident import Incident
from app.engine.review import ActionVerdict, Review, Side, Verdict, action_title
from app.engine.schema import Classification
from app.engine.scoring import AttackResult, MetricName
from app.engine.units import format_duration

METRICS = {
    MetricName.CLASSIFICATION: "Right classification",
    MetricName.CONTAINMENT: "Attack stopped",
    MetricName.SPEED: "Opened in time",
    MetricName.BUSINESS: "Business undisturbed",
    MetricName.EVIDENCE: "Evidence saved",
    MetricName.DOCUMENTATION: "Actions explained",
}
VERDICTS = {
    Verdict.RIGHT: "The right choice.",
    Verdict.PARTLY: "The right choice, but some things could be better.",
    Verdict.WRONG: "Not the right choice.",
}
ATTACKS = {
    AttackResult.STOPPED: "The attack was stopped.",
    AttackResult.PAUSED: "The attack was stopped for now, but the job wasn't finished.",
    AttackResult.ACTIVE: "The attacker was still active when the incident was closed.",
    AttackResult.BREACH: "The attacker reached their goal.",
}
ACTIONS = {
    ActionVerdict.GOOD: "good",
    ActionVerdict.NO_HELP: "didn't help",
    ActionVerdict.BAD: "not a good choice",
}


def render_report(
    incident: Incident,
    review: Review,
    summary: str = "",
    notes: Sequence[tuple[datetime, str]] = (),
) -> str:
    score = review.score
    lines = [
        f"# After-action report: {incident.id}",
        "",
        f"**{review.title}**",
        "",
        f"- Alert: {_text(incident.alerts[0].rule)}",
        f"- Started: {incident.started_at.astimezone(UTC):%Y-%m-%d %H:%M} UTC",
        f"- Grade: **{score.grade}** ({score.total} of 100)",
        f"- Closed as {_name(review.chosen)}; the best answer is {_name(review.best)}. "
        f"{VERDICTS[review.verdict]}",
    ]
    if review.attack:
        lines.append(f"- {ATTACKS[review.attack]}")
    if score.detect_seconds is not None:
        lines.append(f"- Time until it was opened: {_span(score.detect_seconds)}")
    if score.stop_seconds is not None:
        lines.append(f"- Time until it was stopped: {_span(score.stop_seconds)}")
    lines.append(f"- Hints used: {score.hints_used}")
    lines += ["", review.why]
    if summary:
        lines += ["", "## Summary", "", _text(summary)]

    lines += ["", "## Score", "", "| | Points | Why |", "|---|---|---|"]
    lines += [f"| {METRICS[m.name]} | {m.points} / {m.max} | {m.why} |" for m in score.metrics]

    lines += ["", "## Timeline", "", "| Time (UTC) | What really happened | What you saw and did |"]
    lines += ["|---|---|---|"]
    for moment in review.timeline:
        when = f"{moment.at:%H:%M:%S}" + (" (after closing)" if moment.after_closing else "")
        text = _cell(moment.message)
        sides = (text, "") if moment.side is Side.ATTACKER else ("", text)
        lines.append(f"| {when} | {sides[0]} | {sides[1]} |")

    if review.missed:
        lines += ["", "## What you missed", "", *(f"- {m}" for m in review.missed)]
    if review.actions:
        lines += ["", "## Your actions", ""]
        for action in review.actions:
            title = " and ".join(_text(action_title(a.action, a.target)) for a in action.actions)
            lines.append(f"- **{title}** ({ACTIONS[action.verdict]}): {action.why}")
    if notes:
        lines += ["", "## Notes", "", *(f"- {at:%H:%M}: {_text(note)}" for at, note in notes)]
    if review.steps:
        lines += ["", "## What a good response looks like", ""]
        for number, step in enumerate(review.steps, 1):
            done = {True: " (done)", False: " (not done)", None: ""}[step.done]
            lines.append(f"{number}. **{step.do}**{done} {step.why}")
    if review.techniques:
        lines += ["", "## MITRE ATT&CK", ""]
        lines += [f"- [{t.id}]({t.url}) {t.name or ''}".rstrip() for t in review.techniques]
    return "\n".join(lines) + "\n"


def _name(classification: Classification) -> str:
    return classification.replace("_", " ")


def _span(seconds: int) -> str:
    return format_duration(timedelta(seconds=seconds))


def _text(text: str) -> str:
    """What a player typed, on one line, and without any HTML."""
    return " ".join(text.split()).replace("<", "&lt;")


def _cell(text: str) -> str:
    return _text(text).replace("|", "\\|")
