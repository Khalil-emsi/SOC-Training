"""Engine behaviour on small inline scenarios, one rule at a time."""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.engine.clock import ManualClock
from app.engine.incident import (
    AnalystStatus,
    IncidentStatus,
    TimelineKind,
)
from app.engine.schema import Classification, Effect, Outcome, Scenario
from app.engine.state_machine import RESURFACE_RULE, Engine, EngineError
from tests.conftest import T0, EngineFactory, minimal_scenario, with_actions


def _engine(make_engine: EngineFactory, scenario: Scenario) -> Engine:
    return make_engine({scenario.id: scenario})


def _advance(engine: Engine, clock: ManualClock, minutes: float) -> None:
    clock.advance(timedelta(minutes=minutes))
    engine.tick()


# ====================================================================== time


def test_start_enters_initial_state_and_raises_alert(make_engine: EngineFactory) -> None:
    engine = _engine(make_engine, Scenario.model_validate(minimal_scenario()))
    inc = engine.start("test-scenario")
    assert inc.id == "INC-0001"
    assert inc.current_state == "a"
    assert [a.rule for a in inc.alerts] == ["Stage A alert"]
    assert inc.analyst_status is AnalystStatus.NEW


def test_escalation_follows_timers(make_engine: EngineFactory, clock: ManualClock) -> None:
    engine = _engine(make_engine, Scenario.model_validate(minimal_scenario()))
    inc = engine.start("test-scenario")
    _advance(engine, clock, 9)
    assert engine.get(inc.id).current_state == "a"
    _advance(engine, clock, 1)
    inc = engine.get(inc.id)
    assert inc.current_state == "b"
    assert inc.damage == 30


def test_late_tick_replays_with_correct_timestamps(
    make_engine: EngineFactory, clock: ManualClock
) -> None:
    """One tick an hour late still runs every step, each at its own simulated time."""
    engine = _engine(make_engine, Scenario.model_validate(minimal_scenario()))
    inc = engine.start("test-scenario")
    _advance(engine, clock, 60)
    inc = engine.get(inc.id)
    assert inc.status is IncidentStatus.ENDED
    assert inc.outcome is Outcome.BREACH
    assert inc.damage == 90
    entered = {e.data["state"]: e.at for e in inc.timeline if e.kind is TimelineKind.STATE_ENTERED}
    assert entered == {
        "a": T0,
        "b": T0 + timedelta(minutes=10),
        "breach": T0 + timedelta(minutes=20),
    }


def test_unknown_scenario_and_action(make_engine: EngineFactory) -> None:
    engine = _engine(make_engine, Scenario.model_validate(minimal_scenario()))
    with pytest.raises(EngineError, match="unknown scenario"):
        engine.start("nope")
    inc = engine.start("test-scenario")
    with pytest.raises(EngineError, match="unknown action"):
        engine.act(inc.id, "nuke_from_orbit")
    with pytest.raises(EngineError, match="unknown incident"):
        engine.act("INC-9999", "block_ip")


# ====================================================================== effects


def test_contained_ends_incident(make_engine: EngineFactory, clock: ManualClock) -> None:
    sc = with_actions("a", {"disable_account": {"effect": "contained", "score": 3}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    clock.advance(timedelta(minutes=2))
    record = engine.act(inc.id, "disable_account", "deploy", "compromised")
    inc = engine.get(inc.id)
    assert record.effect is Effect.CONTAINED
    assert inc.status is IncidentStatus.ENDED
    assert inc.outcome is Outcome.SUCCESS
    assert inc.stopped_at == T0 + timedelta(minutes=2)
    assert inc.score == 3
    _advance(engine, clock, 60)  # no more escalation after containment
    assert engine.get(inc.id).current_state == "contained"


def test_wrong_target_falls_back_to_default(make_engine: EngineFactory) -> None:
    sc = with_actions("a", {"disable_account": {"effect": "contained"}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    record = engine.act(inc.id, "disable_account", "l.kim", "wrong person")
    assert record.rule is None
    assert record.effect is Effect.NO_EFFECT
    assert engine.get(inc.id).status is IncidentStatus.ACTIVE


def test_default_on_vip_or_critical_asset_hurts_business(make_engine: EngineFactory) -> None:
    engine = _engine(make_engine, Scenario.model_validate(minimal_scenario()))
    inc = engine.start("test-scenario")
    ceo = engine.act(inc.id, "disable_account", "a.okafor", "suspicious")
    assert ceo.effect is Effect.BUSINESS_OUTAGE
    assert ceo.business_impact > 0
    harmless = engine.act(inc.id, "kill_sessions", "a.okafor", "not disruptive")
    assert harmless.business_impact == 0
    low_value = engine.act(inc.id, "disable_account", "l.kim", "non-VIP")
    assert low_value.business_impact == 0
    assert engine.get(inc.id).business_impact == ceo.business_impact


def test_attacker_rotates_ip_then_runs_out(make_engine: EngineFactory) -> None:
    sc = with_actions("a", {"block_ip": {"effect": "attacker_rotates_ip", "score": 1}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    first = engine.act(inc.id, "block_ip", "192.0.2.1", "brute force source")
    assert first.effect is Effect.ATTACKER_ROTATES_IP
    assert engine.get(inc.id).status is IncidentStatus.ACTIVE
    stale = engine.act(inc.id, "block_ip", "192.0.2.1", "again")
    assert stale.rule is None  # the attacker moved on; old IP is not the target any more
    engine.act(inc.id, "block_ip", "192.0.2.2", "new source")
    inc = engine.get(inc.id)
    assert inc.status is IncidentStatus.ENDED and inc.outcome is Outcome.SUCCESS


def test_partially_contained_halts_progression(
    make_engine: EngineFactory, clock: ManualClock
) -> None:
    sc = with_actions("a", {"isolate_host": {"effect": "partially_contained"}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    engine.act(inc.id, "isolate_host", "srv-web-02", "contain")
    _advance(engine, clock, 120)
    inc = engine.get(inc.id)
    assert inc.status is IncidentStatus.HALTED
    assert inc.current_state == "a"
    assert inc.hidden["partially_contained"] is True


def test_escalates_immediately(make_engine: EngineFactory) -> None:
    sc = with_actions("a", {"reset_password": {"effect": "escalates_immediately"}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    engine.act(inc.id, "reset_password", "deploy", "reset")
    assert engine.get(inc.id).current_state == "b"


def test_goes_quiet_keeps_attack_running(make_engine: EngineFactory) -> None:
    sc = with_actions("a", {"block_ip": {"effect": "attacker_goes_quiet"}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    engine.act(inc.id, "block_ip", "192.0.2.1", "block")
    inc = engine.get(inc.id)
    assert inc.hidden["attacker_quiet"] is True
    assert inc.status is IncidentStatus.ACTIVE


def test_evidence_lost_halts(make_engine: EngineFactory, clock: ManualClock) -> None:
    sc = _slow_scenario("b", {"reimage_host": {"effect": "evidence_lost"}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    _advance(engine, clock, 120)
    engine.act(inc.id, "reimage_host", "srv-web-02", "rebuild")
    _advance(engine, clock, 5)  # still rebuilding
    assert engine.get(inc.id).status is IncidentStatus.ACTIVE
    _advance(engine, clock, 5)
    inc = engine.get(inc.id)
    assert inc.hidden["evidence_lost"] is True
    assert inc.status is IncidentStatus.HALTED


# ====================================================================== durations


def test_action_duration_lets_attack_progress(
    make_engine: EngineFactory, clock: ManualClock
) -> None:
    """Forensics takes 5 min; if the state escalates meanwhile, the new state's rules apply."""
    data = minimal_scenario()
    data["states"]["a"]["actions"] = {
        "collect_forensics": {"effect": "reveals", "reveals": ["early_artifact"]}
    }
    data["states"]["b"]["actions"] = {
        "collect_forensics": {"effect": "reveals", "reveals": ["late_artifact"]}
    }
    engine = _engine(make_engine, Scenario.model_validate(data))
    inc = engine.start("test-scenario")
    clock.advance(timedelta(minutes=7))
    record = engine.act(inc.id, "collect_forensics", "srv-web-02", "grab disk")
    assert record.pending
    _advance(engine, clock, 5)  # completes at T+12m, the state became 'b' at T+10m
    inc = engine.get(inc.id)
    assert inc.revealed == ["late_artifact"]
    assert inc.actions[0].state == "b"
    assert inc.actions[0].completed_at == T0 + timedelta(minutes=12)


def test_forensics_reveals_after_duration(make_engine: EngineFactory, clock: ManualClock) -> None:
    sc = with_actions("a", {"collect_forensics": {"effect": "reveals", "reveals": ["cron_job"]}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    engine.act(inc.id, "collect_forensics", "srv-web-02", "triage")
    _advance(engine, clock, 5)
    assert engine.get(inc.id).revealed == ["cron_job"]


# ====================================================================== rule matching


def test_compound_action_needs_all_parts(make_engine: EngineFactory) -> None:
    sc = with_actions("a", {"disable_account+kill_sessions": {"effect": "contained", "score": 5}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    first = engine.act(inc.id, "kill_sessions", "deploy", "kill")
    assert first.effect is Effect.NO_EFFECT
    second = engine.act(inc.id, "disable_account", "deploy", "disable")
    assert second.rule == "disable_account+kill_sessions"
    assert engine.get(inc.id).outcome is Outcome.SUCCESS


def test_compound_parts_must_target_the_right_asset(make_engine: EngineFactory) -> None:
    sc = with_actions("a", {"disable_account+kill_sessions": {"effect": "contained"}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    engine.act(inc.id, "kill_sessions", "l.kim", "wrong user")
    engine.act(inc.id, "disable_account", "deploy", "right user")
    assert engine.get(inc.id).status is IncidentStatus.ACTIVE


def test_compound_parts_reset_on_state_change(
    make_engine: EngineFactory, clock: ManualClock
) -> None:
    data = minimal_scenario()
    for state in ("a", "b"):
        data["states"][state]["actions"] = {
            "disable_account+kill_sessions": {"effect": "contained"}
        }
    engine = _engine(make_engine, Scenario.model_validate(data))
    inc = engine.start("test-scenario")
    engine.act(inc.id, "kill_sessions", "deploy", "kill")
    _advance(engine, clock, 10)  # now in 'b': the earlier kill doesn't count any more
    engine.act(inc.id, "disable_account", "deploy", "disable")
    assert engine.get(inc.id).status is IncidentStatus.ACTIVE


def _slow_scenario(state: str, actions: dict[str, object]) -> Scenario:
    """Like the minimal scenario, but every stage lasts 2h so timers never interfere."""
    data = minimal_scenario()
    for name in ("a", "b"):
        data["states"][name]["escalate_after"] = "2h"
    data["states"][state]["actions"] = actions
    return Scenario.model_validate(data)


def test_when_conditions_pick_the_rule(make_engine: EngineFactory, clock: ManualClock) -> None:
    sc = _slow_scenario(
        "a",
        {
            "collect_forensics": {
                "effect": "reveals",
                "reveals": ["cron_job"],
                "sets": {"scoped": True},
            },
            "reimage_host": [
                {"when": {"scoped": True}, "effect": "contained", "score": 3},
                {"effect": "evidence_lost", "score": -2},
            ],
        },
    )
    engine = _engine(make_engine, sc)

    rushed = engine.start(sc.id)
    record = engine.act(rushed.id, "reimage_host", "srv-web-02", "wipe it")
    assert record.pending
    _advance(engine, clock, 10)
    assert engine.get(rushed.id).actions[0].effect is Effect.EVIDENCE_LOST

    careful = engine.start(sc.id)
    engine.act(careful.id, "collect_forensics", "srv-web-02", "scope first")
    _advance(engine, clock, 5)
    engine.act(careful.id, "reimage_host", "srv-web-02", "now rebuild")
    _advance(engine, clock, 10)
    assert engine.get(careful.id).outcome is Outcome.SUCCESS


def test_timer_and_action_due_together_timer_wins(
    make_engine: EngineFactory, clock: ManualClock
) -> None:
    """An action that completes exactly when the state escalates lands in the new state."""
    sc = with_actions("a", {"reimage_host": {"effect": "contained"}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    engine.act(inc.id, "reimage_host", "srv-web-02", "rebuild")  # 10m, same as the timer
    _advance(engine, clock, 10)
    inc = engine.get(inc.id)
    assert inc.actions[0].state == "b"
    assert inc.status is IncidentStatus.ACTIVE


# ====================================================================== delayed consequences


def _reinfection_scenario() -> Scenario:
    return _slow_scenario(
        "b",
        {
            "reimage_host": {
                "effect": "evidence_lost",
                "delayed": {
                    "after": "2h",
                    "trigger_scenario_state": "a",
                    "unless": {"credentials_revoked": True},
                },
            },
            "disable_account": {"effect": "no_effect", "sets": {"credentials_revoked": True}},
        },
    )


def test_delayed_reinfection(make_engine: EngineFactory, clock: ManualClock) -> None:
    engine = _engine(make_engine, _reinfection_scenario())
    inc = engine.start("test-scenario")
    _advance(engine, clock, 120)  # attacker reaches 'b'
    engine.act(inc.id, "reimage_host", "srv-web-02", "rebuild")
    _advance(engine, clock, 10)
    assert engine.get(inc.id).status is IncidentStatus.HALTED
    _advance(engine, clock, 120)
    inc = engine.get(inc.id)
    assert inc.status is IncidentStatus.ACTIVE
    assert inc.current_state == "a"
    assert any(e.kind is TimelineKind.CONSEQUENCE_TRIGGERED for e in inc.timeline)


def test_delayed_reinfection_cancelled_by_condition(
    make_engine: EngineFactory, clock: ManualClock
) -> None:
    engine = _engine(make_engine, _reinfection_scenario())
    inc = engine.start("test-scenario")
    _advance(engine, clock, 120)
    engine.act(inc.id, "disable_account", "deploy", "revoke creds")
    engine.act(inc.id, "reimage_host", "srv-web-02", "rebuild")
    _advance(engine, clock, 200)
    inc = engine.get(inc.id)
    assert inc.status is IncidentStatus.HALTED
    assert any(e.kind is TimelineKind.CONSEQUENCE_CANCELLED for e in inc.timeline)


# ====================================================================== analyst workflow


def test_first_action_opens_incident(make_engine: EngineFactory, clock: ManualClock) -> None:
    engine = _engine(make_engine, Scenario.model_validate(minimal_scenario()))
    inc = engine.start("test-scenario")
    clock.advance(timedelta(minutes=3))
    engine.act(inc.id, "escalate_l2", note="need help")
    inc = engine.get(inc.id)
    assert inc.analyst_status is AnalystStatus.IN_PROGRESS
    assert inc.opened_at == T0 + timedelta(minutes=3)
    assert inc.escalated


def test_open_records_mttd_once(make_engine: EngineFactory, clock: ManualClock) -> None:
    engine = _engine(make_engine, Scenario.model_validate(minimal_scenario()))
    inc = engine.start("test-scenario")
    clock.advance(timedelta(minutes=4))
    engine.open(inc.id)
    clock.advance(timedelta(minutes=4))
    engine.open(inc.id)
    assert engine.get(inc.id).opened_at == T0 + timedelta(minutes=4)


def test_false_positive_close_lets_attack_continue(
    make_engine: EngineFactory, clock: ManualClock
) -> None:
    engine = _engine(make_engine, Scenario.model_validate(minimal_scenario()))
    inc = engine.start("test-scenario")
    engine.act(inc.id, "close_false_positive", note="looks benign")
    inc = engine.get(inc.id)
    assert inc.analyst_status is AnalystStatus.CLOSED
    assert inc.classification is Classification.FALSE_POSITIVE
    _advance(engine, clock, 30)
    inc = engine.get(inc.id)
    assert inc.outcome is Outcome.BREACH  # it kept going behind the analyst's back


def _endless_scenario() -> Scenario:
    """One stage that only raises an alert when it starts."""
    data = minimal_scenario()
    del data["states"]["a"]["escalate_after"], data["states"]["a"]["next"]
    data["states"]["a"]["actions"] = {"disable_account": {"effect": "contained"}}
    return Scenario.model_validate(data)


@pytest.mark.parametrize("closing", ["close_false_positive", "close_true_positive"])
def test_closed_attack_resurfaces_with_a_higher_severity(
    make_engine: EngineFactory, clock: ManualClock, closing: str
) -> None:
    engine = _engine(make_engine, _endless_scenario())
    inc = engine.start("test-scenario")
    engine.act(inc.id, closing, note="looks benign")
    _advance(engine, clock, 44)
    assert len(engine.get(inc.id).alerts) == 1
    _advance(engine, clock, 1)
    first, again = engine.get(inc.id).alerts
    assert (first.severity, again.severity) == ("P3", "P2")
    assert again.rule == RESURFACE_RULE
    assert again.target == first.target == "srv-web-02"
    assert again.at == T0 + timedelta(minutes=45)
    _advance(engine, clock, 600)
    assert len(engine.get(inc.id).alerts) == 2  # once is enough

    engine.open(inc.id)
    engine.act(inc.id, closing, note="still looks benign")
    _advance(engine, clock, 45)
    assert engine.get(inc.id).alerts[-1].severity == "P1"


def test_no_resurfacing_without_need(make_engine: EngineFactory, clock: ManualClock) -> None:
    def alerts_after(scenario: Scenario, *actions: str, reopen: bool = False) -> int:
        engine = _engine(make_engine, scenario)
        inc = engine.start(scenario.id)
        for action in actions:
            engine.act(inc.id, action, "deploy" if action == "disable_account" else None, "why")
        if reopen:
            engine.open(inc.id)
        _advance(engine, clock, 120)
        return len(engine.get(inc.id).alerts)

    endless = _endless_scenario()
    assert alerts_after(endless, "disable_account", "close_true_positive") == 1  # stopped
    assert alerts_after(endless, "close_false_positive", reopen=True) == 1  # being handled
    harmless = minimal_scenario(
        category="false_positive",
        answer={"classification": "false_positive", "why": "Nothing happened."},
    )
    assert alerts_after(Scenario.model_validate(harmless), "close_false_positive") == 1
    alerting = minimal_scenario()
    alerting["states"]["b"]["alert"] = {"rule": "B", "severity": "P1", "user": "deploy"}
    assert alerts_after(Scenario.model_validate(alerting), "close_false_positive") == 2  # its own


def test_colleagues_complain_about_disruption(make_engine: EngineFactory) -> None:
    sc = with_actions(
        "a",
        {
            "block_ip": {
                "business_impact": 5,
                "message": {"sender": "Web team", "text": "{target_host} can't be reached"},
            }
        },
    )
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    engine.act(inc.id, "block_ip", "192.0.2.1", "noisy")
    engine.act(inc.id, "disable_account", "a.okafor", "the CEO?")  # no rule: a standard complaint
    engine.act(inc.id, "kill_sessions", "r.costa", "nobody minds")
    messages = [e for e in engine.get(inc.id).visible_timeline() if e.kind is TimelineKind.MESSAGE]
    assert [(m.sender, m.message) for m in messages] == [
        ("Web team", "srv-web-02 can't be reached"),
        ("IT manager", "Amara Okafor (a.okafor) suddenly can't log in. Was that you?"),
    ]


def test_benign_true_positive_uses_its_own_rule_first(make_engine: EngineFactory) -> None:
    false_positive = {"close_false_positive": {"score": -3}}
    own = {"close_benign_true_positive": {"score": 5}}
    for rules, score in ((false_positive, -3), (false_positive | own, 5), ({}, 0)):
        sc = with_actions("a", rules)
        engine = _engine(make_engine, sc)
        inc = engine.start(sc.id)
        assert engine.act(inc.id, "close_benign_true_positive", note="planned").score == score
        assert engine.get(inc.id).classification is Classification.BENIGN_TRUE_POSITIVE


def test_actions_after_end_have_no_effect(make_engine: EngineFactory, clock: ManualClock) -> None:
    sc = with_actions("a", {"disable_account": {"effect": "contained"}})
    engine = _engine(make_engine, sc)
    inc = engine.start(sc.id)
    engine.act(inc.id, "disable_account", "deploy", "contain")
    late = engine.act(inc.id, "disable_account", "deploy", "again")
    assert late.rule is None
    closed = engine.act(inc.id, "close_true_positive", note="done")
    assert closed.effect is Effect.NO_EFFECT
    assert engine.get(inc.id).classification is Classification.TRUE_POSITIVE


def test_hidden_entries_not_in_visible_timeline(make_engine: EngineFactory) -> None:
    engine = _engine(make_engine, Scenario.model_validate(minimal_scenario()))
    inc = engine.start("test-scenario")
    visible = inc.visible_timeline()
    assert all(not e.hidden for e in visible)
    assert not any(e.kind is TimelineKind.STATE_ENTERED for e in visible)
    assert any(e.kind is TimelineKind.ALERT for e in visible)
