"""Persistence for running incidents and the simulated clock.

:class:`RedisStore` is the real backend (spec: hidden state in Redis). :class:`InMemoryStore`
behaves the same without a server, for tests and the single-process ``sim play`` REPL.
Both store incidents as JSON, so callers never share mutable objects with the store.
"""

from __future__ import annotations

import threading
from contextlib import AbstractContextManager
from typing import Protocol

import redis

from app.engine.clock import ClockState
from app.engine.incident import Incident

ENGINE_LOCK = "engine"
"""Held while incidents or the clock are read, changed and written back."""
PUMP_LOCK = "pump"
"""Held while logs are written, so that no time window is written twice."""

LOCK_TTL_SECONDS = {ENGINE_LOCK: 30.0, PUMP_LOCK: 300.0}
"""Locks expire after this long, in case their holder crashed."""


class IncidentStore(Protocol):
    def next_id(self) -> str: ...
    def save(self, incident: Incident) -> None: ...
    def get(self, incident_id: str) -> Incident: ...
    def ids(self) -> list[str]: ...
    def load_clock(self) -> ClockState | None: ...
    def save_clock(self, state: ClockState) -> None: ...
    def get_meta(self, key: str) -> str | None: ...
    def set_meta(self, key: str, value: str) -> None: ...
    def lock(self, name: str) -> AbstractContextManager[object]: ...
    def clear(self) -> None: ...


def _format_id(n: int) -> str:
    return f"INC-{n:04d}"


class InMemoryStore:
    def __init__(self) -> None:
        self._incidents: dict[str, str] = {}
        self._counter = 0
        self._clock: str | None = None
        self._meta: dict[str, str] = {}
        self._locks = {name: threading.Lock() for name in LOCK_TTL_SECONDS}

    def next_id(self) -> str:
        self._counter += 1
        return _format_id(self._counter)

    def save(self, incident: Incident) -> None:
        self._incidents[incident.id] = incident.model_dump_json()

    def get(self, incident_id: str) -> Incident:
        try:
            return Incident.model_validate_json(self._incidents[incident_id])
        except KeyError:
            raise KeyError(f"unknown incident {incident_id!r}") from None

    def ids(self) -> list[str]:
        return sorted(self._incidents)

    def load_clock(self) -> ClockState | None:
        return ClockState.model_validate_json(self._clock) if self._clock else None

    def save_clock(self, state: ClockState) -> None:
        self._clock = state.model_dump_json()

    def get_meta(self, key: str) -> str | None:
        return self._meta.get(key)

    def set_meta(self, key: str, value: str) -> None:
        self._meta[key] = value

    def lock(self, name: str) -> AbstractContextManager[object]:
        return self._locks[name]

    def clear(self) -> None:
        self._incidents.clear()
        self._counter = 0
        self._clock = None
        self._meta.clear()


class RedisStore:
    """Keys: ``{prefix}:incident:{id}`` (JSON), ``{prefix}:incidents`` (set of ids),
    ``{prefix}:incident_counter``, ``{prefix}:clock_state`` (JSON), ``{prefix}:meta``
    (hash of small values such as the log cursor), ``{prefix}-lock:{name}``."""

    def __init__(self, client: redis.Redis, prefix: str = "soc") -> None:
        self._r = client
        self._p = prefix

    @classmethod
    def from_url(cls, url: str, prefix: str = "soc") -> RedisStore:
        return cls(redis.Redis.from_url(url, decode_responses=True), prefix)

    def next_id(self) -> str:
        return _format_id(int(self._r.incr(f"{self._p}:incident_counter")))

    def save(self, incident: Incident) -> None:
        pipe = self._r.pipeline()
        pipe.set(f"{self._p}:incident:{incident.id}", incident.model_dump_json())
        pipe.sadd(f"{self._p}:incidents", incident.id)
        pipe.execute()

    def get(self, incident_id: str) -> Incident:
        raw = self._r.get(f"{self._p}:incident:{incident_id}")
        if raw is None:
            raise KeyError(f"unknown incident {incident_id!r}")
        return Incident.model_validate_json(str(raw))

    def ids(self) -> list[str]:
        return sorted(str(m) for m in self._r.smembers(f"{self._p}:incidents"))

    def load_clock(self) -> ClockState | None:
        raw = self._r.get(f"{self._p}:clock_state")
        return ClockState.model_validate_json(str(raw)) if raw is not None else None

    def save_clock(self, state: ClockState) -> None:
        self._r.set(f"{self._p}:clock_state", state.model_dump_json())

    def get_meta(self, key: str) -> str | None:
        raw = self._r.hget(f"{self._p}:meta", key)
        return str(raw) if raw is not None else None

    def set_meta(self, key: str, value: str) -> None:
        self._r.hset(f"{self._p}:meta", key, value)

    def lock(self, name: str) -> AbstractContextManager[object]:
        """A lock shared by every process using this store. Raises
        :class:`redis.exceptions.LockError` if it can't be acquired in time."""
        ttl = LOCK_TTL_SECONDS[name]
        # Outside the "{prefix}:" namespace, so clear() can run while holding the lock.
        lock: AbstractContextManager[object] = self._r.lock(
            f"{self._p}-lock:{name}", timeout=ttl, blocking_timeout=ttl
        )
        return lock

    def clear(self) -> None:
        """Delete every key under this prefix (incidents, clock, cursors)."""
        keys = list(self._r.scan_iter(f"{self._p}:*"))
        if keys:
            self._r.delete(*keys)
