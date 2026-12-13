"""The clock shared by the API, worker and CLI."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.engine.clock import MAX_HEARTBEAT_AGE, SharedClock
from app.engine.store import InMemoryStore
from tests.conftest import T0


class RealTime:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def real() -> RealTime:
    return RealTime()


@pytest.fixture
def clock(real: RealTime) -> SharedClock:
    return SharedClock(InMemoryStore(), real)


def test_paused_until_run(clock: SharedClock, real: RealTime) -> None:
    clock.ensure()
    real.sleep(60)
    assert clock.now() == T0
    clock.run(time_scale=10)
    real.sleep(3)
    assert clock.now() == T0 + timedelta(seconds=30)


def test_two_processes_agree(real: RealTime) -> None:
    store = InMemoryStore()
    worker, api = SharedClock(store, real), SharedClock(store, real)
    worker.run(time_scale=2)
    real.sleep(4)
    assert worker.now() == api.now() == T0 + timedelta(seconds=8)
    api.advance(timedelta(minutes=5))
    assert worker.now() == T0 + timedelta(minutes=5, seconds=8)


def test_time_freezes_without_heartbeat(clock: SharedClock, real: RealTime) -> None:
    clock.run(time_scale=10)
    for _ in range(60):
        real.sleep(1)
        clock.heartbeat()
    assert clock.now() == T0 + timedelta(minutes=10)
    assert clock.alive()

    real.sleep(8 * 3600)  # the worker died overnight
    frozen = T0 + timedelta(minutes=10) + MAX_HEARTBEAT_AGE * 10
    assert clock.now() == frozen
    assert not clock.alive()

    clock.run()
    assert clock.now() == frozen  # neither a jump forward nor a step back
    real.sleep(1)
    assert clock.now() == frozen + timedelta(seconds=10)


def test_pause_survives_heartbeats(clock: SharedClock, real: RealTime) -> None:
    clock.run()
    real.sleep(5)
    clock.pause()
    for _ in range(5):
        real.sleep(1)
        clock.heartbeat()
    assert clock.now() == T0 + timedelta(seconds=5)
    assert clock.alive()


def test_changing_speed_keeps_the_time(clock: SharedClock, real: RealTime) -> None:
    clock.run(time_scale=10)
    real.sleep(2)
    clock.set_scale(1)
    assert clock.now() == T0 + timedelta(seconds=20)
    real.sleep(2)
    assert clock.now() == T0 + timedelta(seconds=22)


def test_never_goes_back(clock: SharedClock, real: RealTime) -> None:
    clock.run()
    real.sleep(-2)  # e.g. a container whose clock is slightly behind the host's
    assert clock.now() == T0
    with pytest.raises(ValueError, match="backwards"):
        clock.advance(timedelta(seconds=-1))
