"""The worker process: makes simulated time pass.

Every loop it sends the clock heartbeat, runs whatever the engine has due, checks SLAs and
writes the logs. Run it with ``python -m app.worker``. Run only one: a second would do no
harm (every step takes a lock) but no good either.
"""

from __future__ import annotations

import logging
import signal
import threading

from opensearchpy.exceptions import OpenSearchException
from redis.exceptions import RedisError

from app.config import Settings
from app.engine.store import ENGINE_LOCK
from app.simulation import NotStartedError, Simulation

log = logging.getLogger(__name__)

TICK_SECONDS = 1.0
RETRY_SECONDS = 3.0


class Worker:
    def __init__(self, simulation: Simulation) -> None:
        self.sim = simulation
        self._running_id: str | None = None
        """The simulation whose clock this worker has started."""

    def step(self) -> None:
        self.sim.prepare()
        self._start_clock()
        now = self.sim.tick()
        self.sim.write_logs(now)

    def _start_clock(self) -> None:
        """Start the clock once per simulation, so that an admin can pause it afterwards."""
        with self.sim.store.lock(ENGINE_LOCK):
            state = self.sim.clock.ensure()
            if state.simulation_id == self._running_id:
                return
            self.sim.clock.run(self.sim.settings.time_scale)
        self._running_id = state.simulation_id
        log.info(
            "simulation %s running from %s at %gx",
            state.simulation_id[:8],
            f"{state.sim:%Y-%m-%d %H:%M:%S}",
            self.sim.settings.time_scale,
        )

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.step()
            except NotStartedError:
                continue  # reset in the middle of a step: start over
            except (OpenSearchException, RedisError) as exc:
                # Nothing is lost: the logs catch up from their cursor once it works again.
                log.warning("%s; retrying", exc)
                stop.wait(RETRY_SECONDS)
            else:
                stop.wait(TICK_SECONDS)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("opensearch").setLevel(logging.ERROR)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    simulation = Simulation.from_settings(Settings())
    _wait_for_redis(simulation, stop)
    if not stop.is_set():
        Worker(simulation).run(stop)
    log.info("stopped; simulated time is frozen until the worker runs again")


def _wait_for_redis(simulation: Simulation, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            simulation.create_tables()
            return
        except RedisError as exc:
            log.warning("%s; retrying", exc)
            stop.wait(RETRY_SECONDS)


if __name__ == "__main__":
    main()
