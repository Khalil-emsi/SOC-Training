"""The scenario engine: runs incidents as state machines.

Time-driven: every incident keeps a queue of :class:`ScheduledItem` (escalations, action
completions, delayed consequences). :meth:`Engine.tick` runs everything that is due
according to the simulated clock, in due-time order, stamping each timeline entry with the
simulated time it *should* have happened at, however late the tick runs.

Action-driven: :meth:`Engine.act` records an analyst action. It takes effect after the
action's simulated duration (the attack keeps progressing meanwhile), and is then matched
against the rules of the state the attacker is in *at that moment*.

Rule matching for an action, in order:

1. compound rules (``disable_account+kill_sessions``): fire when this action completes the
   set, every part aimed at its expected target, all within the current state;
2. single rules: the first rule whose ``when`` holds and whose target matches;
3. default: ``no_effect``, plus a business outage if the action is disruptive and aimed at
   a critical host or a VIP user.
"""

from __future__ import annotations

import random
from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timedelta

from app.assets.addresses import random_public_ips
from app.assets.inventory import Criticality, Inventory
from app.engine.actions import (
    ACTIONS,
    DEFAULT_CRITICAL_IMPACT,
    RULE_FALLBACKS,
    ActionName,
    TargetType,
    parse_action_key,
)
from app.engine.clock import Clock
from app.engine.incident import (
    CLOSES_AS,
    ActionRecord,
    ActivitySegment,
    Actor,
    AnalystStatus,
    Closing,
    Incident,
    IncidentStatus,
    RaisedAlert,
    ScheduledItem,
    ScheduledKind,
    TimelineEntry,
    TimelineKind,
)
from app.engine.schema import (
    ActionRule,
    Assets,
    Category,
    Effect,
    Message,
    Outcome,
    Scenario,
    Severity,
    State,
    TerminalState,
)
from app.engine.store import IncidentStore
from app.engine.units import format_duration

CONTAINED = "contained"

TERMINAL_ACTIVITY = timedelta(minutes=15)
"""How long a terminal stage with its own events (e.g. exfiltration) keeps emitting."""

RESURFACE_AFTER = timedelta(minutes=45)
"""How long an attack can go on behind a closed incident before somebody notices. Long enough
for the scenario's own alerts to come first, as they say more."""

RESURFACE_RULE = "Suspicious activity continues after the incident was closed"


class EngineError(ValueError):
    """Invalid request to the engine (unknown scenario, unknown action...)."""


class UnknownIncidentError(EngineError):
    pass


class Engine:
    def __init__(
        self,
        scenarios: Mapping[str, Scenario],
        inventory: Inventory,
        store: IncidentStore,
        clock: Clock,
        rng: random.Random | None = None,
    ) -> None:
        """``rng`` varies what incidents are about. Without it, they are as the file says."""
        self.scenarios = scenarios
        self.inventory = inventory
        self.store = store
        self.clock = clock
        self.rng = rng

    # ================================================================== public API

    def start(self, scenario_id: str) -> Incident:
        scenario = self._scenario(scenario_id)
        variant, assets = self._cast(scenario)
        scenario = scenario.with_assets(assets)
        now = self.clock.now()
        incident = Incident(
            id=self.store.next_id(),
            scenario_id=scenario.id,
            variant=variant,
            assets=assets,
            started_at=now,
            current_state=scenario.initial_state,
            state_entered_at=now,
        )
        _Run(self, incident, scenario).enter_state(scenario.initial_state, now)
        self.store.save(incident)
        return incident

    def get(self, incident_id: str) -> Incident:
        return self.store.get(incident_id)

    def scenario_of(self, incident: Incident) -> Scenario:
        """Its scenario, about the machines, accounts and addresses of this incident."""
        return self._scenario(incident.scenario_id).with_assets(incident.assets)

    def open(self, incident_id: str) -> Incident:
        """The analyst opens the incident (stops the MTTD clock), or reopens a closed one."""
        incident = self._load_and_catch_up(incident_id)
        run = _Run(self, incident, self.scenario_of(incident))
        if incident.analyst_status is AnalystStatus.CLOSED:
            run.reopen(self.clock.now())
        else:
            run.mark_opened(self.clock.now())
        self.store.save(incident)
        return incident

    def act(
        self, incident_id: str, action: ActionName | str, target: str | None = None, note: str = ""
    ) -> ActionRecord:
        """Request an analyst action. Returns its record (still pending if it takes time)."""
        try:
            name = ActionName(action)
        except ValueError:
            raise EngineError(f"unknown action {action!r}") from None
        incident = self._load_and_catch_up(incident_id)
        run = _Run(self, incident, self.scenario_of(incident))
        record = run.request_action(name, _normalize(target), note.strip(), self.clock.now())
        run.process_due(self.clock.now())
        self.store.save(incident)
        return record

    def hint(self, incident_id: str) -> str:
        """Show the analyst the next hint. Doesn't change the score, but is on record."""
        incident = self._load_and_catch_up(incident_id)
        scenario = self.scenario_of(incident)
        used = len(incident.hints)
        if used >= len(scenario.hints):
            raise EngineError("there are no more hints for this incident")
        run = _Run(self, incident, scenario)
        now = self.clock.now()
        run.mark_opened(now)
        text = run.resolve(scenario.hints[used])
        run.log(now, Actor.ANALYST, TimelineKind.HINT, text, hidden=False)
        self.store.save(incident)
        return text

    def tick(self) -> list[Incident]:
        """Run everything due in every incident. Returns the incidents that changed."""
        changed = []
        now = self.clock.now()
        for incident_id in self.store.ids():
            incident = self.store.get(incident_id)
            run = _Run(self, incident, self.scenario_of(incident))
            if run.process_due(now):
                self.store.save(incident)
                changed.append(incident)
        return changed

    # ================================================================== helpers

    def _scenario(self, scenario_id: str) -> Scenario:
        try:
            return self.scenarios[scenario_id]
        except KeyError:
            raise EngineError(f"unknown scenario {scenario_id!r}") from None

    def _cast(self, scenario: Scenario) -> tuple[int, Assets]:
        """What the next incident is about: whatever came up least so far, with new addresses."""
        casts = scenario.casts()
        if self.rng is None:
            return 0, casts[0]
        earlier = (self.store.get(i) for i in self.store.ids())
        used = Counter(i.variant for i in earlier if i.scenario_id == scenario.id)
        fewest = min(used[n] for n in range(len(casts)))
        variant = self.rng.choice([n for n in range(len(casts)) if used[n] == fewest])
        assets = dict(casts[variant])
        if addresses := scenario.attacker_ips():
            assets["attacker_ips"] = list(random_public_ips(self.rng, len(addresses)))
        return variant, assets

    def _load_and_catch_up(self, incident_id: str) -> Incident:
        try:
            incident = self.store.get(incident_id)
        except KeyError as exc:
            raise UnknownIncidentError(exc.args[0]) from None
        _Run(self, incident, self.scenario_of(incident)).process_due(self.clock.now())
        return incident


class _Run:
    """Operations on one incident; mutates it in place."""

    def __init__(self, engine: Engine, incident: Incident, scenario: Scenario) -> None:
        self.engine = engine
        self.inc = incident
        self.sc = scenario

    # ------------------------------------------------------------------ timeline

    def log(
        self,
        at: datetime,
        actor: Actor,
        kind: TimelineKind,
        message: str,
        *,
        hidden: bool,
        **data: object,
    ) -> None:
        self.inc.timeline.append(
            TimelineEntry(at=at, actor=actor, kind=kind, message=message, hidden=hidden, data=data)
        )

    def schedule(self, item_kind: ScheduledKind, due_at: datetime, **fields: object) -> None:
        item = ScheduledItem.model_validate(
            {"due_at": due_at, "seq": self.inc.next_seq(), "kind": item_kind, **fields}
        )
        self.inc.scheduled.append(item)

    def drop_escalations(self) -> None:
        self.inc.scheduled = [s for s in self.inc.scheduled if s.kind != ScheduledKind.ESCALATION]

    # ------------------------------------------------------------------ variables

    def variables(self) -> dict[str, str]:
        return self.sc.variables(self.inc.attacker_ip_index)

    def resolve(self, text: str) -> str:
        return self.sc.resolve(text, self.inc.attacker_ip_index)

    def expected_target(self, action: ActionName, rule: ActionRule | None = None) -> str | None:
        """What the rule expects the action to be aimed at. ``None`` = anything."""
        if rule is not None and rule.target is not None:
            return _normalize(self.resolve(rule.target))
        return _normalize(self.sc.default_target(action, self.inc.attacker_ip_index))

    def conditions_hold(self, conditions: Mapping[str, object]) -> bool:
        return all(self.inc.hidden.get(k) == v for k, v in conditions.items())

    # ------------------------------------------------------------------ state machine

    def enter_state(self, name: str, at: datetime) -> None:
        inc = self.inc
        inc.current_state = name
        inc.state_entered_at = at
        inc.done_in_state = []
        self.drop_escalations()
        self.close_activity(at)

        state = self.sc.states.get(name)
        if state is not None:
            self.open_activity(at, entry=True)
            self.log(
                at,
                Actor.ATTACKER,
                TimelineKind.STATE_ENTERED,
                self.resolve(state.description),
                hidden=True,
                state=name,
            )
            inc.hidden.update(state.sets)
            inc.damage = max(inc.damage, state.damage)
            self.log_emissions(state, at)
            if state.alert is not None:
                self.raise_alert(
                    RaisedAlert(
                        at=at,
                        rule=state.alert.rule,
                        severity=state.alert.severity,
                        state=name,
                        **{role: self.resolve(v) for role, v in state.alert.entities.items()},
                    )
                )
            if state.escalate_after is not None and state.next is not None:
                self.schedule(ScheduledKind.ESCALATION, at + state.escalate_after, state=state.next)

        terminal = self.sc.terminal_states.get(name)
        if terminal is not None:
            inc.status = IncidentStatus.ENDED
            inc.outcome = terminal.outcome
            inc.damage = max(inc.damage, terminal.damage)
            inc.ended_at = at
            if terminal.outcome is Outcome.SUCCESS:
                inc.stopped_at = inc.stopped_at or at
            # A terminal stage with its own activity (e.g. exfiltration) keeps producing
            # events for a while after the incident is decided.
            self.close_activity(at + TERMINAL_ACTIVITY)
            self.log(
                at,
                Actor.SYSTEM,
                TimelineKind.INCIDENT_ENDED,
                f"Incident reached terminal state {name!r} ({terminal.outcome})",
                hidden=True,
                outcome=terminal.outcome.value,
            )

    def log_emissions(self, state: State, at: datetime) -> None:
        for emit in state.emits:
            resolved = {k: self.resolve(v) for k, v in emit.vars.items()}
            rate = f"{emit.rate * 60:g}/min" if emit.rate else "once"
            self.log(
                at,
                Actor.ATTACKER,
                TimelineKind.EVENTS,
                f"Emits {emit.template} ({rate})",
                hidden=True,
                template=emit.template,
                vars=resolved,
            )

    def open_activity(self, at: datetime, *, entry: bool) -> None:
        self.inc.activity.append(
            ActivitySegment(
                state=self.inc.current_state,
                start=at,
                attacker_ip_index=self.inc.attacker_ip_index,
                quiet=self.inc.hidden.get("attacker_quiet") is True,
                entry=entry,
            )
        )

    def close_activity(self, at: datetime) -> None:
        for segment in self.inc.activity:
            if segment.end is None:
                segment.end = max(at, segment.start)

    def restart_activity(self, at: datetime) -> None:
        """Attacker changed behaviour mid-state (new IP, quieter): start a new segment."""
        if any(s.end is None for s in self.inc.activity):
            self.close_activity(at)
            self.open_activity(at, entry=False)

    def halt(self, at: datetime, reason: str) -> None:
        if self.inc.status is IncidentStatus.ACTIVE:
            self.inc.status = IncidentStatus.HALTED
            self.inc.stopped_at = at
            self.drop_escalations()
            self.close_activity(at)
            self.log(
                at,
                Actor.SYSTEM,
                TimelineKind.EFFECT,
                f"Attacker progression halted: {reason}",
                hidden=True,
                halted=True,
            )

    # ------------------------------------------------------------------ scheduling

    def process_due(self, now: datetime) -> bool:
        """Run every scheduled item due at or before ``now``. Returns True if any ran."""
        ran = False
        while True:
            due = [s for s in self.inc.scheduled if s.due_at <= now]
            if not due:
                return ran
            item = min(due, key=lambda s: (s.due_at, s.seq))
            self.inc.scheduled.remove(item)
            self.run_item(item)
            ran = True

    def run_item(self, item: ScheduledItem) -> None:
        at = item.due_at
        if item.kind is ScheduledKind.ESCALATION:
            assert item.state is not None
            self.enter_state(item.state, at)
        elif item.kind is ScheduledKind.ACTION_COMPLETION:
            assert item.action_index is not None
            self.complete_action(self.inc.actions[item.action_index], at)
        elif item.kind is ScheduledKind.RESURFACE:
            self.resurface(at)
        else:
            self.trigger_delayed(item)

    def resurface(self, at: datetime) -> None:
        """Alert about an attack that goes on behind a closed incident, one severity higher."""
        inc = self.inc
        stopped = inc.status is IncidentStatus.HALTED or inc.outcome is Outcome.SUCCESS
        if inc.closing is None or stopped or inc.alerts[-1].at > inc.closing.at:
            return
        levels = list(Severity)
        worst = levels.index(min(a.severity for a in inc.alerts))
        self.raise_alert(
            inc.alerts[-1].model_copy(
                update={
                    "at": at,
                    "rule": RESURFACE_RULE,
                    "severity": levels[max(0, worst - 1)],
                    "state": inc.current_state,
                }
            )
        )

    def raise_alert(self, alert: RaisedAlert) -> None:
        self.inc.alerts.append(alert)
        self.log(alert.at, Actor.SYSTEM, TimelineKind.ALERT, str(alert), hidden=False)

    def trigger_delayed(self, item: ScheduledItem) -> None:
        assert item.state is not None
        at = item.due_at
        inc = self.inc
        if item.unless and self.conditions_hold(item.unless):
            self.log(
                at,
                Actor.SYSTEM,
                TimelineKind.CONSEQUENCE_CANCELLED,
                f"Delayed consequence cancelled (conditions met: {item.unless})",
                hidden=True,
            )
            return
        stopped = inc.status is IncidentStatus.HALTED or inc.outcome is Outcome.SUCCESS
        if not stopped:
            self.log(
                at,
                Actor.SYSTEM,
                TimelineKind.CONSEQUENCE_CANCELLED,
                "Delayed consequence skipped: the attack was never stopped",
                hidden=True,
            )
            return
        inc.status = IncidentStatus.ACTIVE
        inc.outcome = None
        inc.ended_at = None
        inc.stopped_at = None
        inc.hidden["partially_contained"] = False
        self.log(
            at,
            Actor.ATTACKER,
            TimelineKind.CONSEQUENCE_TRIGGERED,
            f"Attacker is back: delayed consequence returns to state {item.state!r}",
            hidden=True,
        )
        self.enter_state(item.state, at)

    # ------------------------------------------------------------------ analyst actions

    def mark_opened(self, at: datetime) -> None:
        if self.inc.opened_at is None:
            self.inc.opened_at = at
        if self.inc.analyst_status is AnalystStatus.NEW:
            self.inc.analyst_status = AnalystStatus.IN_PROGRESS
            self.log(
                at, Actor.ANALYST, TimelineKind.ANALYST_STATUS, "Incident opened", hidden=False
            )

    def reopen(self, at: datetime) -> None:
        self.inc.analyst_status = AnalystStatus.IN_PROGRESS
        self.inc.classification = None
        self.inc.closing = None
        self.inc.scheduled = [s for s in self.inc.scheduled if s.kind != ScheduledKind.RESURFACE]
        self.log(at, Actor.ANALYST, TimelineKind.ANALYST_STATUS, "Incident reopened", hidden=False)

    def request_action(
        self, action: ActionName, target: str | None, note: str, at: datetime
    ) -> ActionRecord:
        self.mark_opened(at)
        record = ActionRecord(action=action, target=target, note=note, requested_at=at)
        self.inc.actions.append(record)
        duration = ACTIONS[action].duration
        suffix = f" (takes {format_duration(duration)})" if duration else ""
        self.log(
            at,
            Actor.ANALYST,
            TimelineKind.ACTION_REQUESTED,
            f"{action}{f' {target}' if target else ''}{suffix}",
            hidden=False,
            action=action.value,
            target=target,
            note=note,
        )
        self.schedule(
            ScheduledKind.ACTION_COMPLETION, at + duration, action_index=len(self.inc.actions) - 1
        )
        return record

    def complete_action(self, record: ActionRecord, at: datetime) -> None:
        inc = self.inc
        record.completed_at = at
        record.state = inc.current_state
        self.apply_builtin(record, at)

        stages: Mapping[str, State | TerminalState] = (
            self.sc.terminal_states if inc.status is IncidentStatus.ENDED else self.sc.states
        )
        stage = stages.get(inc.current_state)
        match = None
        if stage is not None:
            match = self.match_rule(stage, record.action, record.target)
            inc.done_in_state.append((record.action, record.target))

        if match is None:
            self.apply_default(record, at)
        else:
            key, rule = match
            record.rule = key
            self.apply_rule(record, rule, at)

        self.log(
            at,
            Actor.ANALYST,
            TimelineKind.ACTION_COMPLETED,
            f"{record.action} completed",
            hidden=False,
            action=record.action.value,
        )

    def apply_builtin(self, record: ActionRecord, at: datetime) -> None:
        """Incident-level actions change the ticket, whatever the scenario says."""
        inc = self.inc
        if record.action is ActionName.ESCALATE_L2:
            inc.escalated = True
        elif record.action in CLOSES_AS:
            inc.analyst_status = AnalystStatus.CLOSED
            inc.classification = CLOSES_AS[record.action]
            inc.closing = Closing(
                at=at,
                status=inc.status,
                outcome=inc.outcome,
                damage=inc.damage,
                stopped_at=inc.stopped_at,
                leftovers=self.has_leftovers(),
            )
            self.log(
                at,
                Actor.ANALYST,
                TimelineKind.ANALYST_STATUS,
                f"Incident closed as {inc.classification}",
                hidden=False,
            )
            if inc.status is not IncidentStatus.ENDED:
                self.log(
                    at,
                    Actor.SYSTEM,
                    TimelineKind.EFFECT,
                    "Closed while the attack is still running: it continues silently",
                    hidden=True,
                )
            attack = self.sc.category is Category.TRUE_POSITIVE
            if attack and inc.status is IncidentStatus.ACTIVE:
                self.schedule(ScheduledKind.RESURFACE, at + RESURFACE_AFTER)

    def has_leftovers(self) -> bool:
        """Whether the attacker, now stopped, is due to come back."""
        return any(
            item.kind is ScheduledKind.DELAYED_CONSEQUENCE
            and not (item.unless and self.conditions_hold(item.unless))
            for item in self.inc.scheduled
        )

    def match_rule(
        self, state: State | TerminalState, action: ActionName, target: str | None
    ) -> tuple[str, ActionRule] | None:
        compound = [k for k in state.actions if "+" in k and action in parse_action_key(k)]
        single = [k for k in (action, RULE_FALLBACKS.get(action)) if k in state.actions]

        for key in compound:
            parts = parse_action_key(key)
            if target != self.expected_target(action):
                continue
            others = [p for p in parts if p is not action]
            if all((p, self.expected_target(p)) in self.inc.done_in_state for p in others):
                rule = self.first_rule(state.actions[key], action, target, check_target=False)
                if rule is not None:
                    return key, rule

        for key in single:
            rule = self.first_rule(state.actions[key], action, target, check_target=True)
            if rule is not None:
                return key, rule
        return None

    def first_rule(
        self, rules: list[ActionRule], action: ActionName, target: str | None, *, check_target: bool
    ) -> ActionRule | None:
        for rule in rules:
            if not self.conditions_hold(rule.when):
                continue
            expected = self.expected_target(action, rule)
            if check_target and expected is not None and target != expected:
                continue
            return rule
        return None

    def apply_rule(self, record: ActionRecord, rule: ActionRule, at: datetime) -> None:
        inc = self.inc
        record.effect = rule.effect
        record.score = rule.score
        record.feedback = self.resolve(rule.feedback) if rule.feedback else None
        inc.score += rule.score
        self.add_business_impact(record, rule.business_impact, at, rule.message)
        inc.hidden.update(rule.sets)

        if rule.reveals:
            new = [r for r in rule.reveals if r not in inc.revealed]
            inc.revealed.extend(new)
            if new:
                self.log(
                    at,
                    Actor.SYSTEM,
                    TimelineKind.REVEALED,
                    f"Revealed: {', '.join(new)}",
                    hidden=False,
                    items=new,
                )

        if rule.delayed is not None:
            self.schedule(
                ScheduledKind.DELAYED_CONSEQUENCE,
                at + rule.delayed.after,
                state=rule.delayed.trigger_scenario_state,
                unless=rule.delayed.unless,
            )
            self.log(
                at,
                Actor.SYSTEM,
                TimelineKind.CONSEQUENCE_SCHEDULED,
                f"Delayed consequence in {format_duration(rule.delayed.after)}: "
                f"back to {rule.delayed.trigger_scenario_state!r}",
                hidden=True,
            )

        self.log(
            at,
            Actor.SYSTEM,
            TimelineKind.EFFECT,
            f"{record.action} -> {rule.effect}"
            + (f": {record.feedback}" if record.feedback else ""),
            hidden=True,
            effect=rule.effect.value,
            score=rule.score,
        )
        self.apply_effect(rule.effect, at)

    def apply_effect(self, effect: Effect, at: datetime) -> None:
        inc = self.inc
        match effect:
            case Effect.CONTAINED:
                self.enter_state(CONTAINED, at)
            case Effect.PARTIALLY_CONTAINED:
                inc.hidden["partially_contained"] = True
                self.halt(at, "partially contained")
            case Effect.EVIDENCE_LOST:
                inc.hidden["evidence_lost"] = True
                self.halt(at, "host wiped, evidence lost")
            case Effect.ATTACKER_ROTATES_IP:
                inc.attacker_ip_index += 1
                if inc.attacker_ip_index >= len(self.sc.attacker_ips()):
                    self.log(
                        at,
                        Actor.ATTACKER,
                        TimelineKind.EFFECT,
                        "Attacker has no infrastructure left",
                        hidden=True,
                    )
                    self.enter_state(CONTAINED, at)
                else:
                    self.log(
                        at,
                        Actor.ATTACKER,
                        TimelineKind.EFFECT,
                        f"Attacker rotates to {self.variables()['attacker_ip']}",
                        hidden=True,
                    )
                    self.restart_activity(at)
            case Effect.ATTACKER_GOES_QUIET:
                inc.hidden["attacker_quiet"] = True
                self.restart_activity(at)
            case Effect.ESCALATES_IMMEDIATELY:
                state = self.sc.states[inc.current_state]
                assert state.next is not None
                self.enter_state(state.next, at)
            case Effect.NO_EFFECT | Effect.REVEALS | Effect.BUSINESS_OUTAGE:
                pass

    def apply_default(self, record: ActionRecord, at: datetime) -> None:
        record.effect = Effect.NO_EFFECT
        if ACTIONS[record.action].disruptive and self.is_critical_target(record.target):
            record.effect = Effect.BUSINESS_OUTAGE
            self.add_business_impact(record, DEFAULT_CRITICAL_IMPACT, at)
        self.log(
            at,
            Actor.SYSTEM,
            TimelineKind.EFFECT,
            f"{record.action} -> {record.effect}",
            hidden=True,
            effect=record.effect.value,
            score=0,
        )

    def is_critical_target(self, target: str | None) -> bool:
        if target is None:
            return False
        host = self.engine.inventory.hosts_by_name.get(target)
        if host is not None:
            return host.criticality is Criticality.CRITICAL
        user = self.engine.inventory.users_by_name.get(target)
        return user is not None and user.vip

    def add_business_impact(
        self, record: ActionRecord, impact: int, at: datetime, message: Message | None = None
    ) -> None:
        if impact <= 0:
            if message is not None:
                self.send(message, at)
            return
        record.business_impact = impact
        self.inc.business_impact = min(100, self.inc.business_impact + impact)
        self.log(
            at,
            Actor.SYSTEM,
            TimelineKind.BUSINESS_IMPACT,
            f"Business impact +{impact} from {record.action}",
            hidden=False,
            impact=impact,
        )
        self.send(message or self.complaint(record), at)

    def complaint(self, record: ActionRecord) -> Message:
        """What the company says about a disruption that the scenario has no message for."""
        target = record.target
        user = self.engine.inventory.users_by_name.get(target or "")
        if user is not None:
            text = f"{user.display_name} ({user.username}) suddenly can't log in. Was that you?"
        elif ACTIONS[record.action].target_type is TargetType.HOST:
            text = f"{target} has gone offline and people can't do their work. Was that you?"
        else:
            text = f"We can't reach {target} any more, and we need it. Was that you?"
        return Message(sender="IT manager", text=text)

    def send(self, message: Message, at: datetime) -> None:
        self.log(
            at,
            Actor.COMPANY,
            TimelineKind.MESSAGE,
            self.resolve(message.text),
            hidden=False,
            sender=self.resolve(message.sender),
        )


def _normalize(target: str | None) -> str | None:
    if target is None:
        return None
    target = target.strip()
    return target or None
