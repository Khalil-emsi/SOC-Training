"""The running simulation, as the API and the worker use it.

Ties the engine, clock, logs, database and live events together. Every change to the engine
goes through :meth:`Simulation._change`: take the engine lock, apply the change, copy the
visible part to the database, release, publish. Engine calls from two processes therefore
never overwrite each other, and a request sees its own result in the database.
"""

from __future__ import annotations

import logging
import random
from collections.abc import Callable
from datetime import datetime, timedelta

import redis
from sqlalchemy.orm import Session

from app.assets.inventory import load_inventory
from app.config import Settings
from app.db import projection
from app.db.session import SessionFactory, create_tables, make_session_factory
from app.engine.actions import ActionName
from app.engine.clock import SharedClock
from app.engine.incident import ActionRecord, Incident
from app.engine.scenario_loader import load_scenarios
from app.engine.state_machine import Engine
from app.engine.store import ENGINE_LOCK, PUMP_LOCK, IncidentStore, RedisStore
from app.events import EventBus, EventType, LiveEvent
from app.logs.generator import LogPump
from app.logs.sinks import OpenSearchSink

log = logging.getLogger(__name__)


class NotStartedError(RuntimeError):
    """No simulation exists yet: the worker creates it."""


class Simulation:
    def __init__(
        self,
        settings: Settings,
        engine: Engine,
        clock: SharedClock,
        sink: OpenSearchSink,
        sessions: SessionFactory,
        bus: EventBus,
        rng: random.Random | None = None,
    ) -> None:
        self.settings = settings
        self.engine = engine
        self.clock = clock
        self.sink = sink
        self.sessions = sessions
        self.bus = bus
        self.rng = rng or random.Random()
        self.pump = LogPump(engine, sink, rng=self.rng)

    @classmethod
    def from_settings(cls, settings: Settings) -> Simulation:
        inventory = load_inventory()
        scenarios = load_scenarios(settings.soc_scenarios_dir, inventory)
        client = redis.Redis.from_url(settings.redis_url, decode_responses=True)
        store = RedisStore(client)
        clock = SharedClock(store)
        return cls(
            settings,
            Engine(scenarios, inventory, store, clock),
            clock,
            OpenSearchSink.from_url(settings.opensearch_url, settings.opensearch_index),
            make_session_factory(settings.database_url),
            EventBus(client),
        )

    @property
    def store(self) -> IncidentStore:
        return self.engine.store

    def create_tables(self) -> None:
        with self.store.lock(ENGINE_LOCK):  # the API and the worker start at the same time
            create_tables(self.sessions)

    # ================================================================== analyst

    def open_incident(self, incident_id: str) -> None:
        def acknowledge(session: Session) -> list[LiveEvent]:
            projection.acknowledge(session, incident_id, self.clock.now())
            return []

        self._change(lambda _: self.engine.open(incident_id), after_sync=acknowledge)

    def act(
        self, incident_id: str, action: ActionName, target: str | None, note: str
    ) -> ActionRecord:
        def change(session: Session) -> ActionRecord:
            # Acting handles the alerts the analyst could see, not one raised by this catch-up.
            projection.acknowledge(session, incident_id, self.clock.now())
            return self.engine.act(incident_id, action, target, note)

        return self._change(change)

    def hint(self, incident_id: str) -> None:
        def change(session: Session) -> str:
            projection.acknowledge(session, incident_id, self.clock.now())
            return self.engine.hint(incident_id)

        self._change(change)

    # ================================================================== admin

    def trigger(self, scenario_id: str | None = None) -> Incident:
        """Start an incident now: the given scenario, or a weighted random one."""
        scenarios = list(self.engine.scenarios.values())
        if scenario_id is None:
            (choice,) = self.rng.choices(scenarios, weights=[s.weight for s in scenarios])
            scenario_id = choice.id
        chosen = scenario_id
        return self._change(lambda _: self.engine.start(chosen))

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
                projection.clear(session)
        self._publish(EventType.SIMULATION_RESET)

    # ================================================================== worker

    def prepare(self) -> None:
        """Create the simulation if there is none, with its history of benign logs.

        Until this has succeeded the log cursor is unset, so a failure part-way (OpenSearch
        still starting, say) is retried from a clean index.
        """
        with self.store.lock(ENGINE_LOCK):
            self.clock.ensure()
        if self.pump.cursor() is not None:
            return
        with self.store.lock(PUMP_LOCK):
            if self.pump.cursor() is not None:
                return
            # Incidents can predate the logs if they were started from the CLI.
            started = [self.engine.get(i).started_at for i in self.store.ids()]
            log.info("writing %s of background activity", self.settings.backfill)
            self.sink.delete_index()
            written = self.pump.backfill(
                self.settings.backfill, until=min([self.clock.now(), *started])
            )
            log.info("wrote %d background events", written)

    def tick(self) -> datetime:
        """Run everything that is due. Returns the sim time up to which it has run."""

        def change(_: Session) -> datetime:
            now = self.clock.heartbeat()
            self.engine.tick()
            return now

        return self._change(
            change, after_sync=lambda session: projection.check_slas(session, self.clock.now())
        )

    def write_logs(self, until: datetime) -> int:
        """Write logs up to ``until``, which :meth:`tick` must have reached."""
        with self.store.lock(PUMP_LOCK):
            return self.pump.pump(until)

    # ================================================================== helpers

    def _change[T](
        self,
        change: Callable[[Session], T],
        after_sync: Callable[[Session], list[LiveEvent]] | None = None,
    ) -> T:
        with self.store.lock(ENGINE_LOCK):
            if self.clock.state() is None:
                raise NotStartedError("the simulation has not started: is the worker running?")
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
            session, incidents, simulation_id, self.clock.now(), self.settings.analyst_name
        )

    def _publish(self, event_type: EventType) -> None:
        self.bus.publish(LiveEvent(type=event_type, at=self.clock.now()))
