"""What an analyst is told after closing an incident: what was right, what wasn't, and why.

This is hidden ground truth. It may only be shown once the incident is closed.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel

from app.engine.actions import ActionName, parse_action_key
from app.engine.incident import (
    CLOSES_AS,
    ActionRecord,
    Actor,
    Incident,
    TimelineEntry,
    TimelineKind,
)
from app.engine.mitre import Technique, technique
from app.engine.schema import (
    Category,
    Classification,
    Effect,
    Outcome,
    PlaybookStep,
    Scenario,
)
from app.engine.scoring import (
    AttackResult,
    MetricName,
    Score,
    attack_result,
    closing_of,
)
from app.engine.scoring import score as work_out_score


class Verdict(StrEnum):
    RIGHT = "right"
    PARTLY = "partly"
    """The right classification, but the attack wasn't dealt with or something went wrong."""
    WRONG = "wrong"
    """The wrong classification."""


class ActionVerdict(StrEnum):
    GOOD = "good"
    NO_HELP = "no_help"
    BAD = "bad"


class TargetedAction(BaseModel):
    action: ActionName
    target: str | None


class ReviewedAction(BaseModel):
    actions: list[TargetedAction]
    """More than one when they only worked together."""
    verdict: ActionVerdict
    why: str


class ReviewedStep(BaseModel):
    do: str
    why: str
    done: bool | None
    """``None`` for investigation steps: nobody can tell whether they were done."""


class Side(StrEnum):
    ATTACKER = "attacker"
    """What really went on. Harmless activity is on this side as well."""
    ANALYST = "analyst"


class Moment(BaseModel):
    """A line of the timeline that puts both sides next to each other."""

    at: datetime
    side: Side
    message: str
    after_closing: bool


class Review(BaseModel):
    verdict: Verdict
    title: str
    """What it really was."""
    chosen: Classification
    best: Classification
    accepted: bool
    """Whether ``chosen`` is right, or close enough to ``best``."""
    why: str
    """Why ``best`` is the right classification."""
    attack: AttackResult | None
    """``None`` if there was no attack."""
    score: Score
    timeline: list[Moment]
    missed: list[str]
    """What went on without the analyst noticing, or was noticed late."""
    techniques: list[Technique]
    """What the scenario is an example of. For harmless activity: what it looks like."""
    actions: list[ReviewedAction]
    steps: list[ReviewedStep]


def review(incident: Incident, scenario: Scenario) -> Review | None:
    """``None`` while the incident isn't closed."""
    if incident.classification is None:
        return None
    return _Reviewer(incident, scenario).review(incident.classification)


SPELLING = {"ip": "IP", "l2": "L2"}


def action_title(action: ActionName, target: str | None) -> str:
    """``block_ip`` -> "Block IP 192.0.2.1"."""
    words = [SPELLING.get(word, word) for word in action.split("_")]
    title = " ".join(words)
    return " ".join(filter(None, [title[0].upper() + title[1:], target]))


def _tell(entry: TimelineEntry) -> tuple[Side, str] | None:
    """What an engine entry means, in plain words. ``None`` = not worth telling."""
    match entry.kind:
        case TimelineKind.STATE_ENTERED:
            return Side.ATTACKER, entry.message
        case TimelineKind.CONSEQUENCE_TRIGGERED:
            return Side.ATTACKER, "The attacker came back"
        case TimelineKind.EFFECT if entry.actor is Actor.ATTACKER:
            return Side.ATTACKER, entry.message
        case TimelineKind.EFFECT if entry.data.get("halted"):
            return Side.ATTACKER, "The attack was stopped for now"
        case TimelineKind.INCIDENT_ENDED if entry.data.get("outcome") == Outcome.SUCCESS:
            return Side.ATTACKER, "The attack was stopped"
        case TimelineKind.ACTION_REQUESTED:
            action = ActionName(entry.data["action"])
            if action in CLOSES_AS:
                return None  # told by the change of status
            return Side.ANALYST, action_title(action, entry.data.get("target"))
        case TimelineKind.ANALYST_STATUS:
            return Side.ANALYST, entry.message.replace("_", " ")
        case TimelineKind.REVEALED:
            found = ", ".join(entry.data["items"]).replace("_", " ")
            return Side.ANALYST, f"Forensics found: {found}"
        case TimelineKind.HINT:
            return Side.ANALYST, "You asked for a hint"
    return None


class _Reviewer:
    def __init__(self, incident: Incident, scenario: Scenario) -> None:
        self.inc = incident
        self.sc = scenario
        self.is_attack = scenario.category is Category.TRUE_POSITIVE
        self.closed_at = closing_of(incident).at
        self.entered = [e for e in incident.timeline if e.kind is TimelineKind.STATE_ENTERED]
        reached = {e.data["state"] for e in self.entered} | {incident.current_state}
        self.steps = [
            s for s in scenario.playbook if s.if_reached is None or s.if_reached in reached
        ]
        self.responses = [
            a for a in incident.actions if a.completed_at and a.action not in CLOSES_AS
        ]

    def review(self, chosen: Classification) -> Review:
        answer = self.sc.answer
        accepted = chosen in (answer.classification, *answer.also_accept)
        attack = attack_result(self.inc, self.sc)
        result = work_out_score(self.inc, self.sc)
        actions = self.actions()
        if not accepted:
            verdict = Verdict.WRONG
        elif attack in (None, AttackResult.STOPPED) and not any(
            a.verdict is ActionVerdict.BAD for a in actions
        ):
            verdict = Verdict.RIGHT
        else:
            verdict = Verdict.PARTLY
        return Review(
            verdict=verdict,
            title=self.sc.name,
            chosen=chosen,
            best=answer.classification,
            accepted=accepted,
            why=self.resolve(answer.why),
            attack=attack,
            score=result,
            timeline=self.timeline(),
            missed=self.missed(result),
            techniques=[technique(m) for m in self.sc.mitre],
            actions=actions,
            steps=[
                ReviewedStep(do=self.resolve(s.do), why=self.resolve(s.why), done=self.step_done(s))
                for s in self.steps
            ],
        )

    def resolve(self, text: str) -> str:
        return self.sc.resolve(text, self.inc.attacker_ip_index)

    # ------------------------------------------------------------------ the story

    def timeline(self) -> list[Moment]:
        moments = []
        alerts = iter(self.inc.alerts)
        for entry in self.inc.timeline:
            if entry.kind is TimelineKind.ALERT:
                alert = next(alerts)
                told = Side.ANALYST, f"Alert ({alert.severity}): {alert.rule}"
            else:
                side_and_text = _tell(entry)
                if side_and_text is None:
                    continue
                told = side_and_text
            side, message = told
            moments.append(
                Moment(
                    at=entry.at,
                    side=side,
                    message=message,
                    after_closing=entry.at > self.closed_at,
                )
            )
        return sorted(moments, key=lambda m: m.at)

    def missed(self, result: Score) -> list[str]:
        """Stages the attacker finished unseen, and alerts that were left waiting."""
        missed = [m.why for m in result.metrics if m.name is MetricName.SPEED and m.points < m.max]
        if not self.is_attack:
            return missed
        for entry, following in zip(self.entered, self.entered[1:], strict=False):
            state = self.sc.states[entry.data["state"]]
            if state.alert is None and following.at <= self.closed_at:
                missed.append(
                    f"{entry.at:%H:%M}: {entry.message}. "
                    "No alert told you: this was only in the logs."
                )
        if closing_of(self.inc).leftovers:
            missed.append("The attacker left a way back in, and it was still there at the end.")
        return missed

    # ------------------------------------------------------------------ playbook

    def aimed_right(self, action: ActionName, target: str | None, expected: str | None) -> bool:
        if expected is None:
            if action is ActionName.BLOCK_IP:  # any address the attacker used
                return target in self.sc.attacker_ips()
            expected = self.default_target(action)
        else:
            expected = self.resolve(expected)
        return expected is None or target == expected

    def default_target(self, action: ActionName) -> str | None:
        return self.sc.default_target(action, self.inc.attacker_ip_index)

    def step_done(self, step: PlaybookStep) -> bool | None:
        if not step.ways:
            return None
        return any(self.way_taken(way, step.target) for way in step.ways)

    def way_taken(self, way: str, target: str | None) -> bool:
        parts = set(parse_action_key(way))
        done: dict[str | None, set[ActionName]] = {}  # parts only count at the same stage
        for a in self.responses:
            if a.action in parts and self.aimed_right(a.action, a.target, target):
                done.setdefault(a.state, set()).add(a.action)
        return any(actions == parts for actions in done.values())

    # ------------------------------------------------------------------ actions

    def actions(self) -> list[ReviewedAction]:
        # An action that completed a compound rule speaks for the other parts as well.
        together: dict[int, list[ActionRecord]] = {}
        spoken_for: set[int] = set()
        for i, record in enumerate(self.responses):
            if record.rule is None or "+" not in record.rule:
                continue
            parts = parse_action_key(record.rule)
            others = {
                j: other
                for j, other in enumerate(self.responses)
                if j != i
                and other.state == record.state
                and other.action in parts
                and other.rule is None
                and other.target == self.default_target(other.action)
            }
            together[i] = [*others.values(), record]
            spoken_for |= set(others)

        reviewed = []
        for i, record in enumerate(self.responses):
            if i in spoken_for:
                continue
            verdict, why = self.judge(record)
            names = [TargetedAction(action=r.action, target=r.target) for r in together.get(i, [])]
            reviewed.append(
                ReviewedAction(
                    actions=names or [TargetedAction(action=record.action, target=record.target)],
                    verdict=verdict,
                    why=why,
                )
            )
        return reviewed

    def judge(self, record: ActionRecord) -> tuple[ActionVerdict, str]:
        helped = record.score > 0 or record.effect in (
            Effect.CONTAINED,
            Effect.PARTIALLY_CONTAINED,
            Effect.REVEALS,
        )
        if record.score < 0 or record.effect is Effect.BUSINESS_OUTAGE:
            return ActionVerdict.BAD, record.feedback or (
                f"The company depends on {record.target}, so this disrupted its work."
            )
        if helped:
            return ActionVerdict.GOOD, record.feedback or "This helped to stop the attack."
        if record.feedback:
            return ActionVerdict.NO_HELP, record.feedback
        return self.judge_unforeseen(record)

    def judge_unforeseen(self, record: ActionRecord) -> tuple[ActionVerdict, str]:
        """The scenario says nothing about this action at this stage: work out why."""
        if not self.is_attack:
            return ActionVerdict.NO_HELP, "There was no attack to stop, so this wasn't needed."
        if record.action is ActionName.ESCALATE_L2:
            return (
                ActionVerdict.NO_HELP,
                "Asking for help is fine, but it doesn't stop the attack by itself.",
            )

        state = self.sc.states.get(record.state or "")
        for key, rules in state.actions.items() if state else ():
            parts = parse_action_key(key)
            if record.action not in parts:
                continue
            targets = {
                self.resolve(r.target) if r.target else self.default_target(record.action)
                for r in rules
            }
            if record.target not in targets and record.action is not ActionName.BLOCK_IP:
                wanted = " or ".join(sorted(t for t in targets if t))
                return ActionVerdict.NO_HELP, f"Wrong target: at that point it was about {wanted}."
            others = [p.replace("_", " ") for p in parts if p is not record.action]
            if others:
                return (
                    ActionVerdict.NO_HELP,
                    f"Not enough on its own: it only works together with {' and '.join(others)}, "
                    "right after each other.",
                )

        terminal = self.sc.terminal_states.get(record.state or "")
        too_late = terminal is not None and terminal.outcome is Outcome.BREACH
        for step in self.steps:
            if any(
                record.action in parse_action_key(way) for way in step.ways
            ) and self.aimed_right(record.action, record.target, step.target):
                late = "Too late to stop the attacker, but it still had to be done. "
                return ActionVerdict.GOOD, (late if too_late else "") + self.resolve(step.why)

        if terminal is None:
            return ActionVerdict.NO_HELP, "It changed nothing for the attacker at that point."
        if too_late:
            return ActionVerdict.NO_HELP, "Too late: the attacker had already reached their goal."
        return ActionVerdict.NO_HELP, "The attack had already been stopped."
