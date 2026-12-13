from datetime import UTC, datetime, timedelta

import pytest

from app.engine.clock import ManualClock, ScaledClock
from app.engine.units import format_duration, parse_duration, parse_rate


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("30s", timedelta(seconds=30)),
        ("12m", timedelta(minutes=12)),
        ("2h", timedelta(hours=2)),
        ("1h30m", timedelta(minutes=90)),
        ("1d", timedelta(days=1)),
        (90, timedelta(seconds=90)),
    ],
)
def test_parse_duration(text: str | int, expected: timedelta) -> None:
    assert parse_duration(text) == expected


@pytest.mark.parametrize("bad", ["", "12", "12x", "m12", "0m", "-5m", "12 minutes"])
def test_parse_duration_rejects(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_duration(bad)


def test_format_duration_roundtrip() -> None:
    for text in ["45s", "12m", "1h30m", "2h", "1d2h"]:
        assert format_duration(parse_duration(text)) == text
    assert format_duration(timedelta(0)) == "0s"


@pytest.mark.parametrize(
    ("text", "per_second"),
    [("400/min", 400 / 60), ("5/s", 5.0), ("2/h", 2 / 3600), ("1.5/sec", 1.5), (3, 3.0)],
)
def test_parse_rate(text: str | int, per_second: float) -> None:
    assert parse_rate(text) == pytest.approx(per_second)


@pytest.mark.parametrize("bad", ["400", "400/day", "/min", "0/min", "fast"])
def test_parse_rate_rejects(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_rate(bad)


T0 = datetime(2026, 1, 1, tzinfo=UTC)


def test_manual_clock() -> None:
    clock = ManualClock(T0)
    assert clock.now() == T0
    clock.advance(timedelta(minutes=5))
    assert clock.now() == T0 + timedelta(minutes=5)
    with pytest.raises(ValueError):
        clock.advance(timedelta(seconds=-1))
    with pytest.raises(ValueError):
        clock.set(T0)
    with pytest.raises(ValueError):
        ManualClock(datetime(2026, 1, 1))  # naive datetimes are rejected


def test_scaled_clock_runs_faster() -> None:
    real = [T0]
    clock = ScaledClock(time_scale=10, sim_start=T0, real_now=lambda: real[0])
    real[0] = T0 + timedelta(minutes=6)
    assert clock.now() == T0 + timedelta(hours=1)


def test_scaled_clock_rejects_bad_scale() -> None:
    with pytest.raises(ValueError):
        ScaledClock(time_scale=0)
