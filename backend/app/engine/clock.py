"""Simulated time.

Every timer in the engine reads time from a :class:`Clock`, never from the system clock.
That gives two things:

- ``time_scale``: :class:`ScaledClock` runs simulated time faster than real time, so a
  9-hour shift can be played in under an hour;
- testability: :class:`ManualClock` only moves when told to, so tests can jump straight to
  "12 minutes later" and check what escalated.

:class:`SharedClock` is the one the real simulation uses: its state lives in the incident
store, so the API, the worker and the CLI all agree on what time it is.

All datetimes are timezone-aware UTC.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, Field


class Clock(Protocol):
    def now(self) -> datetime: ...


def utcnow() -> datetime:
    return datetime.now(UTC)


class ManualClock:
    """A clock that only moves when :meth:`advance` or :meth:`set` is called."""

    def __init__(self, start: datetime | None = None) -> None:
        start = start or utcnow().replace(microsecond=0)
        _require_aware(start)
        self._now = start

    def now(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> datetime:
        if delta < timedelta(0):
            raise ValueError("cannot move simulated time backwards")
        self._now += delta
        return self._now

    def set(self, when: datetime) -> None:
        _require_aware(when)
        if when < self._now:
            raise ValueError("cannot move simulated time backwards")
        self._now = when


class ScaledClock:
    """Simulated time = ``sim_start + (real elapsed) * time_scale``."""

    def __init__(
        self,
        time_scale: float = 1.0,
        sim_start: datetime | None = None,
        real_now: Callable[[], datetime] = utcnow,
    ) -> None:
        if time_scale <= 0:
            raise ValueError("time_scale must be positive")
        self.time_scale = time_scale
        self._real_now = real_now
        self._real_start = real_now()
        self._sim_start = sim_start or self._real_start
        _require_aware(self._sim_start)

    def now(self) -> datetime:
        elapsed = self._real_now() - self._real_start
        return self._sim_start + elapsed * self.time_scale


MAX_HEARTBEAT_AGE = timedelta(seconds=10)
"""Real time after which, without a heartbeat, the shared clock stops."""


class ClockState(BaseModel):
    """Simulated time as of a real instant, plus how fast it runs from there."""

    simulation_id: str = Field(default_factory=lambda: uuid4().hex)
    """Identifies one simulation, from its first start until it is reset."""
    sim: AwareDatetime
    real: AwareDatetime
    time_scale: float = Field(default=1.0, gt=0)
    running: bool = False


class ClockStore(Protocol):
    def load_clock(self) -> ClockState | None: ...
    def save_clock(self, state: ClockState) -> None: ...


class SharedClock:
    """A clock whose state is kept in the store and shared between processes.

    It runs only while something calls :meth:`heartbeat` (the worker does, every loop).
    When the worker stops or crashes, time freezes within :data:`MAX_HEARTBEAT_AGE` and
    picks up from there on restart: an attack never advances unobserved overnight.

    Methods that write (everything but :meth:`now` and :meth:`state`) are read-modify-write,
    so callers hold the store's engine lock.
    """

    def __init__(self, store: ClockStore, real_now: Callable[[], datetime] = utcnow) -> None:
        self._store = store
        self._real_now = real_now

    def state(self) -> ClockState | None:
        return self._store.load_clock()

    def now(self) -> datetime:
        state = self.state()
        if state is None:
            return self._real_now().replace(microsecond=0)
        return self._sim_time(state)

    def alive(self) -> bool:
        """Whether a worker has sent a heartbeat recently."""
        state = self.state()
        return state is not None and self._real_now() - state.real < MAX_HEARTBEAT_AGE

    def ensure(self) -> ClockState:
        """The current state, creating a paused clock if there is none yet."""
        state = self.state()
        if state is None:
            real = self._real_now()
            state = ClockState(sim=real.replace(microsecond=0), real=real)
            self._store.save_clock(state)
        return state

    def heartbeat(self) -> datetime:
        return self._rebase().sim

    def run(self, time_scale: float | None = None) -> datetime:
        """Start (or keep) the clock running, optionally at a new speed."""
        state = self.ensure()
        return self._rebase(running=True, time_scale=time_scale or state.time_scale).sim

    def set_scale(self, time_scale: float) -> datetime:
        """Change speed from now on, without starting or stopping the clock."""
        return self._rebase(time_scale=time_scale).sim

    def pause(self) -> datetime:
        return self._rebase(running=False).sim

    def advance(self, delta: timedelta) -> datetime:
        """Jump forward by ``delta`` of simulated time."""
        if delta < timedelta(0):
            raise ValueError("cannot move simulated time backwards")
        return self._rebase(jump=delta).sim

    def _sim_time(self, state: ClockState) -> datetime:
        if not state.running:
            return state.sim
        # Clamped below as well: containers and host may disagree slightly on real time.
        elapsed = max(self._real_now() - state.real, timedelta(0))
        return state.sim + min(elapsed, MAX_HEARTBEAT_AGE) * state.time_scale

    def _rebase(self, *, jump: timedelta = timedelta(0), **changes: object) -> ClockState:
        state = self.ensure()
        state = state.model_copy(
            update={"sim": self._sim_time(state) + jump, "real": self._real_now(), **changes}
        )
        self._store.save_clock(state)
        return state


def _require_aware(dt: datetime) -> None:
    if dt.tzinfo is None:
        raise ValueError("simulated time must be timezone-aware")
