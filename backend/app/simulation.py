"""One player's running simulation, as the API and the worker use it.

Ties the engine, clock, logs, database and live events together. Every change to the engine
goes through :meth:`Simulation._change`: take the engine lock, apply the change, copy the
visible part to the database, release, publish. Engine calls from two processes therefore
never overwrite each other, and a request sees its own result in the database.
"""

from __future__ import annotations

import logging
import random
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cached_property

from sqlalchemy.orm import Session

from app.config import Settings
from app.db import projection
from app.db.session import SessionFactory
from app.engine.actions import ActionName
from app.engine.clock import SharedClock, utcnow
from app.engine.incident import CLOSES_AS, ActionRecord, AnalystStatus, Incident
from app.engine.scoring import score
from app.engine.state_machine import Engine
from app.engine.store import ENGINE_LOCK, PUMP_LOCK, IncidentStore
from app.events import EventBus, EventType, LiveEvent
from app.logs.generator import LOG_CURSOR_KEY, LogPump
from app.logs.sinks import OpenSearchSink

log = logging.getLogger(__name__)

KEEP_LOGS = timedelta(days=7)
"""Simulated time after which logs are deleted."""
LAST_DROP_KEY = "last_log_drop"


class NotStartedError(RuntimeError):
    """The game isn't ready yet: the worker prepares it."""


class TooManyIncidentsError(RuntimeError):
    """The player has to close some incidents first."""


@dataclass(frozen=True)
class Game:
    """Whose simulation it is."""

    id: str
    user_id: str
    analyst: str
    """The player's name, shown as the assignee of the incidents they open."""


class Simulation:
    def __init__(
        self,
        settings: Settings,
        game: Game,
        engine: Engine,
        clock: SharedClock,
        sink: OpenSearchSink,
        sessions: SessionFactory,
        bus: EventBus,
        real_now: Callable[[], datetime] = utcnow,
    ) -> None:
        self.settings = settings
        self.game = game
        self.engine = engine
        self.clock = clock
        self.sink = sink
        self.sessions = sessions
        self.bus = bus
        self.real_now = real_now
        self.rng = random.Random()

    @cached_property
    def pump(self) -> LogPump:
        return LogPump(self.engine, self.sink, rng=self.rng)

    @property
    def store(self) -> IncidentStore:
        return self.engine.store

    # ================================================================== analyst

    def open_incident(self, incident_id: str) -> None:
        def acknowledge(session: Session) -> list[LiveEvent]:
            self._acknowledge(session, incident_id)
            return []

        self._change(lambda _: self.engine.open(incident_id), after_sync=acknowledge)

    def act(
        self, incident_id: str, action: ActionName, target: str | None, note: str
    ) -> ActionRecord:
        def change(session: Session) -> ActionRecord:
            # Acting handles the alerts the analyst could see, not one raised by this catch-up.
            self._acknowledge(session, incident_id)
            record = self.engine.act(incident_id, action, target, note)
            if action in CLOSES_AS:
                self._record_result(session, incident_id)
            return record

        return self._change(change)

    def hint(self, incident_id: str) -> None:
        def change(session: Session) -> str:
            self._acknowledge(session, incident_id)
            return self.engine.hint(incident_id)

        self._change(change)

    def _acknowledge(self, session: Session, incident_id: str) -> None:
        projection.acknowledge(session, self.game.id, incident_id, self.clock.now())

    def _record_result(self, session: Session, incident_id: str) -> None:
        incident = self.engine.get(incident_id)
        projection.record_result(
            session,
            self.game.user_id,
            self.clock.ensure().simulation_id,
            incident,
            score(incident, self.engine.scenario_of(incident)),
            self.real_now(),
        )

    # ================================================================== controls

    def trigger(self, scenario_id: str | None = None) -> Incident:
        """Start an incident now: the given scenario, or a weighted random one.

        The more often a scenario came up in this game, the less likely it is to come up again.
        """
        spoiled = scenario_id is not None
        scenarios = list(self.engine.scenarios.values())
        if scenario_id is None:
            played = Counter(self.engine.get(i).scenario_id for i in self.store.ids())
            weights = [s.weight / (1 + played[s.id]) ** 2 for s in scenarios]
            (choice,) = self.rng.choices(scenarios, weights=weights)
            scenario_id = choice.id
        chosen = scenario_id

        def change(_: Session) -> Incident:
            still_open = [
                i
                for i in self.store.ids()
                if self.engine.get(i).analyst_status is not AnalystStatus.CLOSED
            ]
            if len(still_open) >= self.settings.max_open_incidents:
                raise TooManyIncidentsError(
                    f"you already have {len(still_open)} open incidents: close one first"
                )
            incident = self.engine.start(chosen)
            return self._spoil(incident.id) if spoiled else incident

        return self._change(change)

    def look_up(self, incident_id: str) -> Incident:
        """Show the player the answer: unless they had closed it, it doesn't count any more."""
        return self._change(lambda _: self._spoil(incident_id))

    def _spoil(self, incident_id: str) -> Incident:
        incident = self.engine.get(incident_id)
        if incident.analyst_status is not AnalystStatus.CLOSED:
            incident.spoiled = True
            self.store.save(incident)
        return incident

    def set_clock(
        self,
        *,
        running: bool | None = None,
        time_scale: float | None = None,
        advance: timedelta | None = None,
    ) -> None:
        def change(_: Session) -> None:
            if time_scale is not None:
                self.clock.set_scale(time_scale)
            if advance is not None:
                self.clock.advance(advance)
                self.engine.tick()
            if running is not None:
                self.clock.run() if running else self.clock.pause()

        self._change(change)
        self._publish(EventType.CLOCK_UPDATED)

    def reset(self) -> None:
        """Delete every incident, ticket and log. The worker then starts a new simulation."""
        with self.store.lock(PUMP_LOCK), self.store.lock(ENGINE_LOCK):
            self.store.clear()
            self.sink.delete_index()
            with self.sessions.begin() as session:
                projection.clear(session, self.game.id)
        self._publish(EventType.SIMULATION_RESET)

    def discard(self) -> None:
        """Remove what a deleted game leaves outside the database."""
        with self.store.lock(PUMP_LOCK), self.store.lock(ENGINE_LOCK):
            self.store.clear()
            self.sink.delete_index()

    # ================================================================== worker

    def is_ready(self) -> bool:
        return self.store.get_meta(LOG_CURSOR_KEY) is not None

    def prepare(self) -> None:
        """Create the simulation if there is none, with its history of benign logs.

        Until this has succeeded the log cursor is unset, so a failure part-way (OpenSearch
        still starting, say) is retried from a clean index.
        """
        if self.is_ready():
            return
        with self.store.lock(PUMP_LOCK):
            if self.is_ready():
                return
            with self.store.lock(ENGINE_LOCK):
                start = self.clock.ensure().sim
                # Before the cursor is set, so that no failure can leave a ready game paused.
                self.clock.run(self.settings.time_scale)
            self.sink.delete_index()
            written = self.pump.backfill(self.settings.backfill, until=start)
            log.info("game %s: wrote %d background events", self.game.id[:8], written)

    def tick(self) -> datetime:
        """Run everything that is due. Returns the sim time up to which it has run."""

        def change(_: Session) -> datetime:
            now = self.clock.heartbeat()
            self.engine.tick()
            return now

        return self._change(
            change,
            after_sync=lambda session: projection.check_slas(
                session, self.game.id, self.clock.now()
            ),
        )

    def write_logs(self, until: datetime) -> int:
        """Write logs up to ``until``, which :meth:`tick` must have reached."""
        with self.store.lock(PUMP_LOCK):
            written = self.pump.pump(until)
            self._drop_old_logs(until)
        return written

    def _drop_old_logs(self, now: datetime) -> None:
        """Once per simulated day: a player who keeps skipping time must not fill the disk."""
        last = self.store.get_meta(LAST_DROP_KEY)
        if last is not None and now - datetime.fromisoformat(last) < timedelta(days=1):
            return
        if last is not None:
            self.sink.delete_before(now - KEEP_LOGS)
        self.store.set_meta(LAST_DROP_KEY, now.isoformat())

    # ================================================================== helpers

    def _change[T](
        self,
        change: Callable[[Session], T],
        after_sync: Callable[[Session], list[LiveEvent]] | None = None,
    ) -> T:
        with self.store.lock(ENGINE_LOCK):
            if self.clock.state() is None:
                raise NotStartedError("your game isn't ready yet: the worker is preparing it")
            with self.sessions.begin() as session:
                result = change(session)
                events = self._sync(session)
                if after_sync is not None:
                    events += after_sync(session)
        self.bus.publish(*events)
        return result

    def _sync(self, session: Session) -> list[LiveEvent]:
        incidents = [self.engine.get(i) for i in self.store.ids()]
        simulation_id = self.clock.ensure().simulation_id
        return projection.sync(
            session, self.game.id, incidents, simulation_id, self.clock.now(), self.game.analyst
        )

    def _publish(self, event_type: EventType) -> None:
        self.bus.publish(LiveEvent(type=event_type, at=self.clock.now()))
