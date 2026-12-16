"""Pydantic models for scenario YAML files (spec §3).

A scenario is a state machine of attacker stages. This module validates structure and
internal references (states, transitions, variables). Checks against the asset inventory
live in :mod:`app.engine.scenario_loader`.
"""

from __future__ import annotations

import re
from datetime import time
from enum import StrEnum
from typing import Annotated, Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.engine.actions import ACTIONS, DEFAULT_TARGET_VARS, ActionName, parse_action_key
from app.engine.units import Duration, EventsPerSecond

VAR_PATTERN = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
"""``{variable}`` placeholders in templates and targets."""

RUNTIME_VARS = frozenset({"attacker_ip"})
"""Variables the engine computes at runtime rather than reading from ``assets``."""

ENGINE_HIDDEN_VARS = frozenset({"evidence_lost", "attacker_quiet", "partially_contained"})
"""Hidden flags the engine maintains itself; scenarios may use them in conditions."""

HiddenValue = bool | int | float | str
Assets = dict[str, str | list[str]]
MitreId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]


class Category(StrEnum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"


class Classification(StrEnum):
    TRUE_POSITIVE = "true_positive"
    """A real attack."""
    BENIGN_TRUE_POSITIVE = "benign_true_positive"
    """The alert was right about what happened, but it was legitimate."""
    FALSE_POSITIVE = "false_positive"
    """The alert was wrong."""


class Severity(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class Effect(StrEnum):
    CONTAINED = "contained"
    """Attack stopped: the incident ends in the ``contained`` terminal state."""
    PARTIALLY_CONTAINED = "partially_contained"
    """Attacker progression halts, but hidden leftovers (persistence…) may remain."""
    NO_EFFECT = "no_effect"
    ATTACKER_ROTATES_IP = "attacker_rotates_ip"
    """Attacker switches to the next IP in ``attacker_ips``; contained once all are blocked."""
    ATTACKER_GOES_QUIET = "attacker_goes_quiet"
    """Attacker lowers log volume: harder to detect, progression continues."""
    EVIDENCE_LOST = "evidence_lost"
    """Host wiped: progression on it halts, but evidence is gone."""
    REVEALS = "reveals"
    """Uncovers hidden artifacts (listed in ``reveals``) to the analyst."""
    ESCALATES_IMMEDIATELY = "escalates_immediately"
    """Attacker notices and jumps to the ``next`` state now."""
    BUSINESS_OUTAGE = "business_outage"
    """Legitimate operations disrupted; attacker unaffected."""


class Outcome(StrEnum):
    SUCCESS = "success"
    BREACH = "breach"
    BENIGN = "benign"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Emit(_Model):
    template: str
    rate: EventsPerSecond | None = None
    """Events per second while in the state. ``None`` = emitted once on entry."""
    before: Duration | None = None
    """For a single event: it happened this long before the state was entered."""
    after: Duration | None = None
    """For a single event: it happens this long after that, if the state lasts until then."""
    vars: dict[str, str] = {}

    @model_validator(mode="after")
    def _only_single_events_are_timed(self) -> Self:
        if (self.before or self.after) and self.rate is not None:
            raise ValueError("'before' and 'after' are for single events, not for a 'rate'")
        if self.before and self.after:
            raise ValueError("an event is either 'before' or 'after' the state is entered")
        return self


class AlertSpec(_Model):
    rule: str
    severity: Severity
    source: str | None = None
    """Host or IP the activity comes from. Like the other two, may use ``{vars}``."""
    target: str | None = None
    """Host or IP it goes to."""
    user: str | None = None

    @property
    def entities(self) -> dict[str, str]:
        """Who and what the alert is about: where the investigation starts."""
        named = {"source": self.source, "target": self.target, "user": self.user}
        return {role: value for role, value in named.items() if value is not None}

    @model_validator(mode="after")
    def _names_something(self) -> Self:
        if not self.entities:
            raise ValueError("an alert needs a 'source', a 'target' or a 'user'")
        return self


class Delayed(_Model):
    after: Duration
    trigger_scenario_state: str
    unless: dict[str, HiddenValue] = {}
    """Cancelled if every hidden variable here has this value when the delay expires."""


class Message(_Model):
    """Something a colleague writes to the analyst. Visible at once, so no spoilers."""

    sender: str
    text: str


class ActionRule(_Model):
    when: dict[str, HiddenValue] = {}
    """Rule only applies if every hidden variable here currently has this value."""
    target: str | None = None
    """Expected target (may use ``{vars}``). Omitted = inferred from conventional assets."""
    effect: Effect = Effect.NO_EFFECT
    score: int = 0
    business_impact: int = Field(default=0, ge=0, le=100)
    feedback: str | None = None
    message: Message | None = None
    """Sent when the rule applies. Omitted = a standard complaint if ``business_impact``."""
    sets: dict[str, HiddenValue] = {}
    reveals: list[str] = []
    delayed: Delayed | None = None

    @model_validator(mode="after")
    def _reveals_needs_items(self) -> Self:
        if self.effect is Effect.REVEALS and not self.reveals:
            raise ValueError("effect 'reveals' needs a non-empty 'reveals' list")
        return self


class _Reacting(_Model):
    """A stage that reacts to analyst actions."""

    actions: dict[str, list[ActionRule]] = {}

    @field_validator("actions", mode="before")
    @classmethod
    def _wrap_single_rules(cls, value: Any) -> Any:
        # `action: {...}` is shorthand for `action: [{...}]`.
        if isinstance(value, dict):
            return {k: v if isinstance(v, list) else [v] for k, v in value.items()}
        return value

    @field_validator("actions")
    @classmethod
    def _check_action_keys(cls, value: dict[str, list[ActionRule]]) -> dict[str, list[ActionRule]]:
        for key, rules in value.items():
            parse_action_key(key)
            if not rules:
                raise ValueError(f"action {key!r} has no rules")
            if any(r.target for r in rules) and "+" in key:
                raise ValueError(f"compound action {key!r} cannot set a single 'target'")
        return value


class State(_Reacting):
    description: str
    emits: list[Emit] = []
    alert: AlertSpec | None = None
    sets: dict[str, HiddenValue] = {}
    damage: int = Field(default=0, ge=0, le=100)
    """How far the attacker has got once this state is reached (0-100)."""
    escalate_after: Duration | None = None
    next: str | None = None

    @model_validator(mode="after")
    def _escalation_pairs(self) -> Self:
        if (self.escalate_after is None) != (self.next is None):
            raise ValueError("'escalate_after' and 'next' must be set together")
        return self


AFTER_THE_END = frozenset(
    {Effect.NO_EFFECT, Effect.REVEALS, Effect.EVIDENCE_LOST, Effect.BUSINESS_OUTAGE}
)
"""Effects that make sense once the attack is over: none of them moves the attacker."""


class TerminalState(_Reacting):
    """``actions`` are for cleaning up afterwards, such as removing what the attacker left."""

    outcome: Outcome
    damage: int = Field(default=0, ge=0, le=100)

    @model_validator(mode="after")
    def _only_cleans_up(self) -> Self:
        for key, rules in self.actions.items():
            for rule in rules:
                if rule.effect not in AFTER_THE_END or rule.delayed:
                    raise ValueError(f"action {key!r}: the attack is over, nothing moves it")
        return self


class Answer(_Model):
    """How the incident should be closed. Shown once the analyst has closed it."""

    classification: Classification
    also_accept: list[Classification] = []
    """Less precise, but not a mistake."""
    why: str


class PlaybookStep(_Model):
    """One step of a good response."""

    do: str
    why: str
    action: str | None = None
    """The response action that does it, or several joined with ``+``. Investigation steps
    have none: the engine can't tell whether they were done."""
    or_action: str | None = None
    """Another way to do it, as good as ``action``."""
    target: str | None = None
    """What ``action`` must be aimed at. Omitted = inferred from conventional assets."""
    if_reached: str | None = None
    """Only needed if the attack got to this state."""

    @property
    def ways(self) -> list[str]:
        return [way for way in (self.action, self.or_action) if way is not None]


class Scenario(_Model):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str
    category: Category
    mitre: list[MitreId] = []
    severity: Severity
    start_window: str = "00:00-23:59"
    weight: float = Field(default=1.0, gt=0)
    assets: Assets = {}
    variants: list[Assets] = []
    """Other values for some of the ``assets``. Each incident uses one set, so that the same
    scenario is about another machine or account the next time."""
    initial_state: str
    states: dict[str, State]
    terminal_states: dict[str, TerminalState]
    hints: list[str] = []
    """Where to look next, for an analyst who is stuck. Shown one at a time, on request."""
    answer: Answer
    playbook: list[PlaybookStep] = []
    """What a good response looks like, shown once the incident is closed."""

    @field_validator("start_window")
    @classmethod
    def _check_window(cls, value: str) -> str:
        parse_start_window(value)
        return value

    @property
    def window(self) -> tuple[time, time]:
        return parse_start_window(self.start_window)

    @model_validator(mode="after")
    def _check_references(self) -> Self:
        errors: list[str] = []
        names = set(self.states) | set(self.terminal_states)

        if self.initial_state not in self.states:
            errors.append(f"initial_state {self.initial_state!r} is not a state")

        for number, variant in enumerate(self.variants, 1):
            for key, value in variant.items():
                if type(value) is not type(self.assets.get(key)):
                    errors.append(f"variant {number}: {key!r} isn't in 'assets', or not as a list")

        known_vars = set(self.assets) | RUNTIME_VARS
        uses_contained = False

        for number, hint in enumerate(self.hints, 1):
            errors += _unknown_vars("hints", {str(number): hint}, known_vars)

        for classification in (self.answer.classification, *self.answer.also_accept):
            says_attack = classification is Classification.TRUE_POSITIVE
            if says_attack != (self.category is Category.TRUE_POSITIVE):
                errors.append(f"answer: {classification} doesn't fit category {self.category}")
        errors += _unknown_vars("answer", {"why": self.answer.why}, known_vars)

        for number, step in enumerate(self.playbook, 1):
            where = f"playbook step {number}"
            texts = {"do": step.do, "why": step.why, "target": step.target or ""}
            errors += _unknown_vars(where, texts, known_vars)
            if step.if_reached is not None and step.if_reached not in names:
                errors.append(f"{where}: if_reached {step.if_reached!r} is not a state")
            if step.action is None:
                if step.target is not None or step.or_action is not None:
                    errors.append(f"{where}: 'target' and 'or_action' need an 'action'")
                continue
            for way in step.ways:
                try:
                    actions = parse_action_key(way)
                except ValueError as exc:
                    errors.append(f"{where}: {exc}")
                    continue
                if step.target is None:
                    for action in actions:
                        errors += _missing_default_target(where, action, set(self.assets))

        for sname, state in self.states.items():
            where = f"state {sname!r}"
            if state.next is not None and state.next not in names:
                errors.append(f"{where}: next {state.next!r} is not a state or terminal state")
            errors += _unknown_vars(where, {"description": state.description}, known_vars)
            if state.alert:
                errors += _unknown_vars(f"{where} alert", state.alert.entities, known_vars)
            for emit in state.emits:
                errors += _unknown_vars(f"{where} emit {emit.template!r}", emit.vars, known_vars)
            for key, rules in state.actions.items():
                for rule in rules:
                    rwhere = f"{where} action {key!r}"
                    if rule.effect in (Effect.CONTAINED, Effect.ATTACKER_ROTATES_IP):
                        uses_contained = True
                    if rule.effect is Effect.ESCALATES_IMMEDIATELY and state.next is None:
                        errors.append(f"{rwhere}: 'escalates_immediately' needs state 'next'")
                    if rule.effect is Effect.ATTACKER_ROTATES_IP and not self.assets.get(
                        "attacker_ips"
                    ):
                        errors.append(f"{rwhere}: 'attacker_rotates_ip' needs assets.attacker_ips")
                    if rule.delayed and rule.delayed.trigger_scenario_state not in self.states:
                        errors.append(
                            f"{rwhere}: delayed state "
                            f"{rule.delayed.trigger_scenario_state!r} is not a state"
                        )

        rules_at = [
            (f"{kind} {name!r} action {key!r}", key, rule)
            for kind, stages in (("state", self.states), ("terminal state", self.terminal_states))
            for name, stage in stages.items()
            for key, rules in stage.actions.items()
            for rule in rules
        ]
        set_keys = set(ENGINE_HIDDEN_VARS)
        for state in self.states.values():
            set_keys |= set(state.sets)
        for _, _, rule in rules_at:
            set_keys |= set(rule.sets)
        for where, key, rule in rules_at:
            texts = {
                "target": rule.target or "",
                "feedback": rule.feedback or "",
                "message": rule.message.text if rule.message else "",
                "sender": rule.message.sender if rule.message else "",
            }
            errors += _unknown_vars(where, texts, known_vars)
            if rule.target is None and "+" not in key:
                errors += _missing_default_target(where, key, set(self.assets))
            conditions = set(rule.when) | set(rule.delayed.unless if rule.delayed else {})
            errors += [
                f"{where}: condition on hidden variable {var!r}, which nothing sets"
                for var in sorted(conditions - set_keys)
            ]

        if uses_contained and "contained" not in self.terminal_states:
            errors.append(
                "an action can contain the incident ('contained' or 'attacker_rotates_ip') "
                "but there is no 'contained' terminal state"
            )

        if "attacker_ips" in self.assets and not isinstance(self.assets["attacker_ips"], list):
            errors.append("assets.attacker_ips must be a list")

        if errors:
            raise ValueError("; ".join(errors))
        return self

    def casts(self) -> list[Assets]:
        """Every set of assets an incident can be about: the scenario's own, then the variants."""
        return [self.assets, *({**self.assets, **variant} for variant in self.variants)]

    def with_assets(self, assets: Assets) -> Scenario:
        """The same scenario about other machines, accounts and addresses."""
        return self.model_copy(update={"assets": {**self.assets, **assets}})

    def attacker_ips(self) -> list[str]:
        ips = self.assets.get("attacker_ips", [])
        return list(ips) if isinstance(ips, list) else [ips]

    def variables(self, attacker_ip_index: int = 0) -> dict[str, str]:
        """Values for ``{var}`` placeholders: assets plus the current ``attacker_ip``."""
        values = {k: v if isinstance(v, str) else ",".join(v) for k, v in self.assets.items()}
        ips = self.attacker_ips()
        if ips:
            values["attacker_ip"] = ips[min(attacker_ip_index, len(ips) - 1)]
        return values

    def default_target(self, action: ActionName, attacker_ip_index: int = 0) -> str | None:
        """What an action should be aimed at unless a rule says otherwise. ``None`` = anything."""
        var = DEFAULT_TARGET_VARS.get(ACTIONS[action].target_type)
        return None if var is None else self.variables(attacker_ip_index).get(var)

    def resolve(self, text: str, attacker_ip_index: int = 0) -> str:
        values = self.variables(attacker_ip_index)
        return VAR_PATTERN.sub(lambda m: values[m.group(1)], text)


def parse_start_window(value: str) -> tuple[time, time]:
    m = re.fullmatch(r"(\d{2}):(\d{2})-(\d{2}):(\d{2})", value)
    if not m:
        raise ValueError(f"start_window {value!r} must look like 'HH:MM-HH:MM'")
    h1, m1, h2, m2 = map(int, m.groups())
    try:
        return time(h1, m1), time(h2, m2)
    except ValueError as exc:
        raise ValueError(f"start_window {value!r}: {exc}") from None


def _unknown_vars(where: str, values: dict[str, str], known: set[str]) -> list[str]:
    return [
        f"{where}: unknown variable {{{var}}} in {field!r}"
        for field, text in values.items()
        for var in VAR_PATTERN.findall(text)
        if var not in known
    ]


def _missing_default_target(where: str, key: str, asset_keys: set[str]) -> list[str]:
    """A rule without `target` needs a conventional asset to infer it from."""
    (action,) = parse_action_key(key)
    target_type = ACTIONS[action].target_type
    var = DEFAULT_TARGET_VARS.get(target_type)
    if var is None:  # incident-level action, no target needed
        return []
    source = "attacker_ips" if var == "attacker_ip" else var
    if source in asset_keys:
        return []
    return [f"{where}: no 'target' and no assets.{source} to infer it from"]
