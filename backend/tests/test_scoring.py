"""Every metric of the score, on the shipped scenarios."""

from __future__ import annotations

from typing import Self

import pytest

from app.engine.clock import ManualClock
from app.engine.scoring import Grade, Metric, MetricName, Score
from app.engine.state_machine import Engine
from tests.test_review import BACKUP, SSH, Shift

REASON = "the logs show an attacker"


class Scored(Shift):
    """Like a shift, with a proper reason for every action."""

    def act(self, action: str, target: str | None = None, note: str = REASON) -> Self:
        self.engine.act(self.id, action, target, note)
        return self

    def evict(self) -> Self:
        return self.act("disable_account", "deploy").act("kill_sessions", "deploy")

    def close(self, classification: str = "true_positive") -> Score:
        return self.act(f"close_{classification}").review().score


def _metric(score: Score, name: MetricName) -> Metric:
    (metric,) = [m for m in score.metrics if m.name is name]
    return metric


def _share(score: Score, name: MetricName) -> float:
    metric = _metric(score, name)
    return round(metric.points / metric.max, 2)


def _start(engine: Engine, clock: ManualClock, minutes: float, scenario: str = SSH) -> Scored:
    """Opened at once, then left for a while."""
    shift = Scored(engine, clock, scenario)
    engine.open(shift.id)
    shift.wait(minutes)
    return shift


def test_good_responses_get_good_grades(engine: Engine, clock: ManualClock) -> None:
    ideal = _start(engine, clock, 13).evict().close()
    assert (ideal.grade, ideal.total) == (Grade.A, 92)

    later = _start(engine, clock, 21).act("collect_forensics", "srv-web-02")
    later.wait(5).evict().act("reimage_host", "srv-web-02").wait(10)
    assert later.close().grade is Grade.B

    harmless = _start(engine, clock, 5, BACKUP).close("benign_true_positive")
    assert (harmless.grade, harmless.total) == (Grade.A, 100)


def test_bad_responses_get_bad_grades(engine: Engine, clock: ManualClock) -> None:
    assert _start(engine, clock, 13).close("false_positive").grade is Grade.F
    assert _start(engine, clock, 60).close().grade is Grade.D  # watched the data leave
    assert _start(engine, clock, 5, BACKUP).close("true_positive").grade is Grade.D


def test_classification(engine: Engine, clock: ManualClock) -> None:
    name = MetricName.CLASSIFICATION
    assert _share(_start(engine, clock, 0).close(), name) == 1
    assert _share(_start(engine, clock, 0).close("benign_true_positive"), name) == 0
    assert _share(_start(engine, clock, 0, BACKUP).close("false_positive"), name) == 0.9


@pytest.mark.parametrize(
    ("minutes", "evict", "share"),
    [
        (13, True, 0.8),  # damage 20
        (21, True, 0.3),  # damage 40, and something left behind
        (36, True, 0.2),  # contained, but they will be back
        (13, False, 0.0),
        (60, True, 0.0),  # too late
    ],
)
def test_containment(
    engine: Engine, clock: ManualClock, minutes: float, evict: bool, share: float
) -> None:
    shift = _start(engine, clock, minutes)
    score = (shift.evict() if evict else shift).close()
    assert _share(score, MetricName.CONTAINMENT) == share


def test_containment_before_any_damage(engine: Engine, clock: ManualClock) -> None:
    score = _start(engine, clock, 1).act("disable_account", "deploy").close()
    assert _share(score, MetricName.CONTAINMENT) == 1
    assert all(m.name is not MetricName.EVIDENCE for m in score.metrics)  # there was none


def test_harmless_activity_has_no_containment(engine: Engine, clock: ManualClock) -> None:
    score = _start(engine, clock, 0, BACKUP).close("benign_true_positive")
    assert {m.name for m in score.metrics} == {
        MetricName.CLASSIFICATION, MetricName.SPEED, MetricName.BUSINESS, MetricName.DOCUMENTATION,
    }  # fmt: skip
    assert score.stop_seconds is None


@pytest.mark.parametrize(("minutes", "share"), [(30, 1), (31, 0.5), (60, 0.5), (61, 0)])
def test_speed(engine: Engine, clock: ManualClock, minutes: float, share: float) -> None:
    late = Scored(engine, clock, SSH).wait(minutes)

    assert _share(late.close(), MetricName.SPEED) == share  # a P3 may wait 30 minutes


def test_business(engine: Engine, clock: ManualClock) -> None:
    name = MetricName.BUSINESS
    assert _share(_start(engine, clock, 1).act("disable_account", "deploy").close(), name) == 1
    isolated = _start(engine, clock, 1).act("isolate_host", "srv-web-02")
    isolated.wait(1)
    score = isolated.close()
    assert (_share(score, name), score.business_impact) == (0.5, 20)
    backup = _start(engine, clock, 1, BACKUP).act("isolate_host", "srv-backup-01")
    backup.wait(1)
    assert _share(backup.close("benign_true_positive"), name) == 0


def test_evidence(engine: Engine, clock: ManualClock) -> None:
    name = MetricName.EVIDENCE
    assert _share(_start(engine, clock, 21).evict().close(), name) == 0  # nobody looked

    saved = _start(engine, clock, 21).act("collect_forensics", "srv-web-02")
    saved.wait(5).act("reimage_host", "srv-web-02").wait(10)
    assert _share(saved.close(), name) == 1

    wiped = _start(engine, clock, 21).act("reimage_host", "srv-web-02")
    wiped.wait(10).act("collect_forensics", "srv-web-02").wait(5)
    score = wiped.close()
    assert _share(score, name) == 0
    assert "wiped" in _metric(score, name).why


def test_documentation(engine: Engine, clock: ManualClock) -> None:
    shift = _start(engine, clock, 13)
    shift.act("block_ip", "185.220.101.14", note="ok").evict()
    metric = _metric(shift.close(), MetricName.DOCUMENTATION)
    assert (metric.points, metric.max) == (8, 10)
    assert metric.why.startswith("3 of your 4 actions")


def test_times(engine: Engine, clock: ManualClock) -> None:
    shift = Scored(engine, clock, SSH)
    shift.wait(4)
    engine.open(shift.id)
    shift.wait(9)
    score = shift.evict().close()
    assert (score.detect_seconds, score.stop_seconds) == (4 * 60, 13 * 60)
    shift.wait(5)
    assert shift.review().score == score
    assert _start(engine, clock, 13).close().stop_seconds is None


def test_hints_are_counted_but_cost_nothing(engine: Engine, clock: ManualClock) -> None:
    plain = _start(engine, clock, 13).evict().close()
    shift = _start(engine, clock, 13)
    engine.hint(shift.id)
    helped = shift.evict().close()
    assert (plain.hints_used, helped.hints_used) == (0, 1)
    assert helped.total == plain.total


def test_closing_again_is_judged_again(engine: Engine, clock: ManualClock) -> None:
    shift = _start(engine, clock, 13)
    first = shift.close()
    engine.open(shift.id)
    second = shift.evict().close()
    assert second.total > first.total
