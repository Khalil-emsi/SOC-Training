"""Turn running incidents into log events, and pump incident events + noise into a sink.

Incident events come from the engine's activity segments (see
:class:`app.engine.incident.ActivitySegment`): for a time window, each segment that
overlaps it produces its state's ``emits``. Rate-based emits are spread randomly over the
overlap (Poisson count); one-shot emits fire once, around the start of an entry segment.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.assets.inventory import Inventory
from app.engine.incident import Incident
from app.engine.schema import Scenario
from app.engine.state_machine import Engine
from app.logs.ecs import Doc
from app.logs.noise import NoiseGenerator, poisson
from app.logs.sinks import EventSink
from app.logs.templates import EventContext, render

QUIET_FACTOR = 0.2
"""Event volume multiplier once the attacker has gone quiet."""

ONE_SHOT_JITTER = timedelta(seconds=5)

LOG_CURSOR_KEY = "log_cursor"


@dataclass(frozen=True)
class GeneratedEvent:
    doc: Doc
    incident_id: str | None
    """Which incident produced it (ground truth; never written to the log index)."""


def incident_events(
    incident: Incident,
    scenario: Scenario,
    inventory: Inventory,
    start: datetime,
    end: datetime,
    rng: random.Random,
) -> list[GeneratedEvent]:
    events: list[GeneratedEvent] = []
    for segment in incident.activity:
        state = scenario.states.get(segment.state)
        if state is None:
            continue
        seg_end = segment.end or end
        overlap_start, overlap_end = max(segment.start, start), min(seg_end, end)

        for emit in state.emits:
            resolved = {
                k: scenario.resolve(v, segment.attacker_ip_index) for k, v in emit.vars.items()
            }
            if emit.rate is None:
                due = segment.start + (emit.after or timedelta(0))
                lasted = emit.after is None or segment.end is None or due < segment.end
                if segment.entry and lasted and start <= due < end:
                    at = due - (emit.before or timedelta(0)) + ONE_SHOT_JITTER * rng.random()
                    events.append(_event(emit.template, at, resolved, inventory, rng, incident))
                continue
            if overlap_start >= overlap_end:
                continue
            seconds = (overlap_end - overlap_start).total_seconds()
            rate = emit.rate * (QUIET_FACTOR if segment.quiet else 1.0)
            for _ in range(poisson(rng, rate * seconds)):
                at = overlap_start + (overlap_end - overlap_start) * rng.random()
                events.append(_event(emit.template, at, resolved, inventory, rng, incident))
    return events


def _event(
    template: str,
    at: datetime,
    variables: dict[str, str],
    inventory: Inventory,
    rng: random.Random,
    incident: Incident,
) -> GeneratedEvent:
    doc = render(template, EventContext(at, inventory, rng, variables))
    return GeneratedEvent(doc, incident.id)


class LogPump:
    """Writes logs for simulated time that has passed since the last pump.

    The cursor (end of the last window written) is kept in the incident store, so
    successive CLI calls or worker iterations never write the same window twice.
    """

    def __init__(
        self,
        engine: Engine,
        sink: EventSink,
        noise: NoiseGenerator | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.engine = engine
        self.sink = sink
        self.rng = rng or random.Random()
        self.noise = noise if noise is not None else NoiseGenerator(engine.inventory, self.rng)

    def cursor(self) -> datetime | None:
        raw = self.engine.store.get_meta(LOG_CURSOR_KEY)
        return datetime.fromisoformat(raw) if raw else None

    def pump(self, until: datetime | None = None) -> int:
        """Generate and write events for ``[cursor, until)``. Returns the number written.

        The engine must already have processed everything due up to ``until`` (call
        ``engine.tick()`` first), so that activity segments in the window are final.
        """
        until = until or self.engine.clock.now()
        start = self.cursor()
        if start is None:  # first pump: start from the earliest incident, if any
            start = min(
                (self.engine.get(i).started_at for i in self.engine.store.ids()), default=until
            )
            self.engine.store.set_meta(LOG_CURSOR_KEY, start.isoformat())
        if start >= until:  # never move the cursor back: that window is already written
            return 0
        events = self.generate(start, until)
        written = self.sink.write([e.doc for e in events])
        self.engine.store.set_meta(LOG_CURSOR_KEY, until.isoformat())
        return written

    def generate(self, start: datetime, end: datetime) -> list[GeneratedEvent]:
        events = [GeneratedEvent(doc, None) for doc in self.noise.generate(start, end)]
        for incident_id in self.engine.store.ids():
            incident = self.engine.get(incident_id)
            scenario = self.engine.scenario_of(incident)
            events += incident_events(
                incident, scenario, self.engine.inventory, start, end, self.rng
            )
        return events

    def backfill(self, duration: timedelta, until: datetime | None = None) -> int:
        """Write noise only for ``[until - duration, until)``: a history to investigate in.

        Sets the cursor to ``until`` if no logs were written yet.
        """
        until = until or self.engine.clock.now()
        written = self.sink.write(self.noise.generate(until - duration, until))
        if self.cursor() is None:
            self.engine.store.set_meta(LOG_CURSOR_KEY, until.isoformat())
        return written
