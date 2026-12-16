"""What the analyst is told after closing an incident."""

from __future__ import annotations

from datetime import timedelta
from typing import Self

import pytest

from app.engine.clock import ManualClock
from app.engine.report import render_report
from app.engine.review import ActionVerdict, Review, Side, Verdict, review
from app.engine.schema import Classification, Scenario
from app.engine.scoring import AttackResult
from app.engine.state_machine import Engine
from tests.conftest import EngineFactory, minimal_scenario

SSH = "ssh-bruteforce-01"
BACKUP = "backup-false-positive-01"
GOOD, NO_HELP, BAD = ActionVerdict.GOOD, ActionVerdict.NO_HELP, ActionVerdict.BAD


class Shift:
    """One incident, played until it is closed."""

    def __init__(self, engine: Engine, clock: ManualClock, scenario: str) -> None:
        self.engine, self.clock = engine, clock
        self.id = engine.start(scenario).id

    def wait(self, minutes: float) -> Self:
        self.clock.advance(timedelta(minutes=minutes))
        self.engine.tick()
        return self

    def act(self, action: str, target: str | None = None) -> Self:
        self.engine.act(self.id, action, target)
        return self

    def review(self) -> Review:
        incident = self.engine.get(self.id)
        result = review(incident, self.engine.scenario_of(incident))
        assert result is not None
        return result


def _verdicts(result: Review) -> list[tuple[str, ActionVerdict]]:
    return [("+".join(a.action for a in r.actions), r.verdict) for r in result.actions]


def _described(engine: Engine, state: str) -> str:
    scenario = engine.scenarios[SSH]
    return scenario.resolve(scenario.states[state].description)


def _stages(result: Review) -> list[str]:
    """What really happened, without the effects of the analyst's actions."""
    return [
        m.message
        for m in result.timeline
        if m.side is Side.ATTACKER and not m.message.startswith("The attack")
    ]


def _steps(result: Review) -> dict[str, bool]:
    """The steps that are actions, by their first word."""
    return {s.do.split()[0]: s.done for s in result.steps if s.done is not None}


def test_no_review_until_closed_and_none_after_reopening(
    engine: Engine, clock: ManualClock
) -> None:
    shift = Shift(engine, clock, SSH)
    scenario = engine.scenarios[SSH]
    assert review(engine.get(shift.id), scenario) is None
    shift.act("close_true_positive")
    assert shift.review().verdict is Verdict.PARTLY
    engine.open(shift.id)
    assert review(engine.get(shift.id), scenario) is None


def test_ideal_response(engine: Engine, clock: ManualClock) -> None:
    shift = Shift(engine, clock, SSH).wait(13)
    shift.act("disable_account", "deploy").act("kill_sessions", "deploy")
    result = shift.act("close_true_positive").review()
    assert result.verdict is Verdict.RIGHT
    assert result.attack is AttackResult.STOPPED
    assert _stages(result) == [_described(engine, s) for s in ("bruteforce", "initial_access")]
    # The two actions only worked together, so they are judged together.
    assert _verdicts(result) == [("disable_account+kill_sessions", GOOD)]
    # The attacker never got to leave anything behind: nothing to collect or to reimage.
    assert _steps(result) == {"Disable": True, "Block": False}


@pytest.mark.parametrize("closing", ["close_false_positive", "close_benign_true_positive"])
def test_dismissing_a_real_attack(engine: Engine, clock: ManualClock, closing: str) -> None:
    shift = Shift(engine, clock, SSH).wait(13).act(closing)
    result = shift.review()
    assert (result.verdict, result.accepted) == (Verdict.WRONG, False)
    assert result.best is Classification.TRUE_POSITIVE
    assert "srv-web-02" in result.why and "{" not in result.why
    assert result.attack is AttackResult.ACTIVE
    assert _steps(result) == {"Disable": False, "Block": False}

    # It goes on unnoticed. The verdict stays, the story gets longer.
    later = shift.wait(60).review()
    assert later.attack is AttackResult.ACTIVE
    assert len(_stages(later)) == 5
    assert [m.after_closing for m in later.timeline if m.message == _stages(later)[-1]] == [True]
    assert later.score == result.score  # what happens afterwards changes nothing
    assert _steps(later) == {"Disable": False, "Block": False, "Collect": False, "Reimage": False}


def test_closing_too_early_or_too_late(engine: Engine, clock: ManualClock) -> None:
    early = Shift(engine, clock, SSH).act("block_ip", "185.220.101.14").act("close_true_positive")
    result = early.review()
    assert (result.verdict, result.accepted) == (Verdict.PARTLY, True)
    assert result.attack is AttackResult.ACTIVE
    assert _verdicts(result) == [("block_ip", GOOD)]
    assert _steps(result) == {"Block": True}  # the address it was at the time

    late = Shift(engine, clock, SSH).wait(60).act("kill_sessions", "deploy")
    late.act("reset_password", "deploy")
    result = late.act("close_true_positive").review()
    assert (result.verdict, result.attack) == (Verdict.PARTLY, AttackResult.BREACH)
    assert _verdicts(result) == [("kill_sessions", GOOD), ("reset_password", NO_HELP)]
    assert all(a.why.startswith("Too late") for a in result.actions)


def test_explains_actions_the_scenario_has_no_feedback_for(
    engine: Engine, clock: ManualClock
) -> None:
    shift = Shift(engine, clock, SSH).wait(13)
    shift.act("kill_sessions", "deploy")  # half of what it takes
    shift.act("kill_sessions", "svc_backup")  # the wrong account
    shift.act("revoke_tokens", "deploy")
    shift.act("escalate_l2")
    shift.act("isolate_host", "srv-db-01").wait(1)  # critical, and not involved
    result = shift.act("close_true_positive").review()
    assert [(a.verdict, a.why) for a in result.actions] == [
        (
            NO_HELP,
            "Not enough on its own: it only works together with disable account, "
            "right after each other.",
        ),
        (NO_HELP, "Wrong target: at that point it was about deploy."),
        (NO_HELP, "It changed nothing for the attacker at that point."),
        (NO_HELP, "Asking for help is fine, but it doesn't stop the attack by itself."),
        (BAD, "The company depends on srv-db-01, so this disrupted its work."),
    ]


def test_cleaning_up_after_the_attack_is_good(engine: Engine, clock: ManualClock) -> None:
    shift = Shift(engine, clock, SSH).wait(41)  # lateral movement
    shift.act("disable_account", "deploy").act("kill_sessions", "deploy")
    shift.act("collect_forensics", "srv-web-02").wait(5)
    shift.act("reimage_host", "srv-web-02").wait(10)
    shift.act("block_ip", "45.155.205.99")  # an address of theirs that wasn't used yet
    result = shift.act("close_true_positive").review()
    assert result.verdict is Verdict.RIGHT
    assert {v for _, v in _verdicts(result)} == {GOOD}
    assert _steps(result) == {"Disable": True, "Collect": True, "Reimage": True, "Block": True}


def test_something_left_behind(engine: Engine, clock: ManualClock) -> None:
    shift = Shift(engine, clock, SSH).wait(21)
    shift.act("disable_account", "deploy").act("kill_sessions", "deploy")
    result = shift.act("close_true_positive").review()
    assert (result.verdict, result.attack) == (Verdict.PARTLY, AttackResult.PAUSED)


def test_harmless_activity(engine: Engine, clock: ManualClock) -> None:
    result = Shift(engine, clock, BACKUP).act("close_benign_true_positive").review()
    assert (result.verdict, result.attack, result.actions) == (Verdict.RIGHT, None, [])

    result = Shift(engine, clock, BACKUP).act("close_false_positive").review()
    assert (result.verdict, result.accepted) == (Verdict.RIGHT, True)
    assert result.best is Classification.BENIGN_TRUE_POSITIVE  # says what is more precise

    result = Shift(engine, clock, BACKUP).act("close_true_positive").review()
    assert (result.verdict, result.attack) == (Verdict.WRONG, None)

    shift = Shift(engine, clock, BACKUP).act("kill_sessions", "svc_backup")
    shift.act("block_ip", "198.51.100.20")
    result = shift.act("close_benign_true_positive").review()
    assert result.verdict is Verdict.PARTLY
    assert _verdicts(result) == [("kill_sessions", NO_HELP), ("block_ip", BAD)]
    assert result.actions[0].why.startswith("There was no attack")


def test_wrong_target_of_a_compound_step_is_not_done(
    make_engine: EngineFactory, clock: ManualClock
) -> None:
    step = {"do": "Isolate it", "why": "Because", "action": "isolate_host", "target": "srv-app-01"}
    scenario = Scenario.model_validate(minimal_scenario(playbook=[step]))
    shift = Shift(make_engine({scenario.id: scenario}), clock, scenario.id)
    shift.act("isolate_host", "srv-web-02").wait(1)
    assert [s.done for s in shift.act("close_true_positive").review().steps] == [False]
    shift.engine.open(shift.id)
    shift.act("isolate_host", "srv-app-01").wait(1)
    assert [s.done for s in shift.act("close_true_positive").review().steps] == [True]


# ====================================================================== the report


def test_timeline_shows_both_sides(engine: Engine, clock: ManualClock) -> None:
    shift = Shift(engine, clock, SSH)
    shift.act("block_ip", "185.220.101.14").wait(21)
    shift.engine.hint(shift.id)
    shift.act("disable_account", "deploy").act("kill_sessions", "deploy")
    shift.act("close_true_positive").wait(121)
    told = [(m.side, m.message, m.after_closing) for m in shift.review().timeline]
    attacker, analyst = Side.ATTACKER, Side.ANALYST
    assert told == [
        (attacker, _described(engine, "bruteforce"), False),
        (analyst, "Alert (P3): Multiple failed SSH logins from single source", False),
        (analyst, "Incident opened", False),
        (analyst, "Block IP 185.220.101.14", False),
        (attacker, "Attacker rotates to 45.155.205.99", False),
        (attacker, _described(engine, "initial_access"), False),
        (attacker, _described(engine, "persistence"), False),
        (analyst, "You asked for a hint", False),
        (analyst, "Disable account deploy", False),
        (analyst, "Kill sessions deploy", False),
        (attacker, "The attack was stopped for now", False),
        (analyst, "Incident closed as true positive", False),
        (attacker, "The attacker came back", True),
        (attacker, _described(engine, "reentry"), True),
        (analyst, "Alert (P1): Server connects to a known malicious address", True),
    ]


def test_says_what_was_missed(engine: Engine, clock: ManualClock) -> None:
    quick = Shift(engine, clock, SSH).wait(13)
    quick.act("disable_account", "deploy").act("kill_sessions", "deploy")
    assert quick.act("close_true_positive").review().missed == []

    late = Shift(engine, clock, SSH).wait(36)
    late.act("disable_account", "deploy").act("kill_sessions", "deploy")
    missed = late.act("close_true_positive").review().missed
    assert missed[0].startswith("The alert waited 36m.")
    assert "A login succeeds" in missed[1] and "authorized_keys" in missed[2]
    assert missed[3].startswith("The attacker left a way back in")
    assert len(missed) == 4

    assert Shift(engine, clock, BACKUP).act("close_benign_true_positive").review().missed == []


def test_techniques_have_names(scenarios: dict[str, Scenario], engine: Engine) -> None:
    first = Shift(engine, ManualClock(), SSH).act("close_true_positive").review().techniques[0]
    assert (first.id, first.name) == ("T1110.001", "Brute Force: Password Guessing")
    assert first.url == "https://attack.mitre.org/techniques/T1110/001/"


def test_report_as_markdown(engine: Engine, clock: ManualClock) -> None:
    shift = Shift(engine, clock, SSH).wait(21)
    engine.act(shift.id, "isolate_host", "srv-web-02", "stop the attacker")
    shift.wait(1).act("close_true_positive")
    notes = [(clock.now(), "a | b\n<script>")]
    report = render_report(engine.get(shift.id), shift.review(), "It was <b>bad</b>", notes)
    assert report.startswith(f"# After-action report: {shift.id}\n")
    assert "| Evidence saved | 0 / 5 |" in report
    assert "| 03:21:00 |  | Isolate host srv-web-02 |" in report
    assert "- **Isolate host srv-web-02** (good):" in report
    assert "5. **Follow" not in report  # the attacker never got that far
    assert "[T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts" in report
    assert "It was &lt;b>bad&lt;/b>" in report
    assert "- 03:22: a | b &lt;script>" in report
