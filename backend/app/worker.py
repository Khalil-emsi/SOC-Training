"""The worker process: makes simulated time pass in every game somebody is playing.

Every second, each of those games gets one step: send the clock heartbeat, run whatever the
engine has due, check SLAs and write the logs. A game that nobody plays gets none, so its time
stands still. Run it with ``python -m app.worker``. Run only one: a second would do no harm
(every step takes a lock) but no good either.
"""

from __future__ import annotations

import logging
import signal
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from time import monotonic

from opensearchpy.exceptions import OpenSearchException
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from app.config import Settings
from app.db.projection import GameDeletedError
from app.games import Games
from app.simulation import Game, NotStartedError, Simulation

log = logging.getLogger(__name__)

TICK_SECONDS = 1.0
RETRY_SECONDS = 3.0
CLEAN_UP_SECONDS = 3600.0
THREADS = 8
"""Games that get their step at the same time. Writing the history of a new one takes seconds."""

UNAVAILABLE = (OpenSearchException, RedisError, SQLAlchemyError)
"""Nothing is lost: the logs catch up from their cursor once it works again."""


class Worker:
    def __init__(self, games: Games) -> None:
        self.games = games
        self._sims: dict[str, Simulation] = {}
        self._not_before: dict[str, float] = {}

    def step(self) -> None:
        """One step for every game being played, one after the other (for tests)."""
        self.games.presence.worker_beat()
        for game in self.games.being_played():
            self.play(game)

    def play(self, game: Game) -> None:
        sim = self._sims.get(game.id)
        if sim is None or sim.game != game:
            sim = self._sims[game.id] = self.games.simulation(game)
        sim.prepare()
        sim.write_logs(sim.tick())

    def run(self, stop: threading.Event) -> None:
        busy: dict[str, Future[None]] = {}
        next_clean_up = monotonic()
        with ThreadPoolExecutor(THREADS, thread_name_prefix="game") as pool:
            while not stop.is_set():
                busy = {game_id: f for game_id, f in busy.items() if not f.done()}
                try:
                    self.games.presence.worker_beat()
                    playing = self.games.being_played()
                    if monotonic() >= next_clean_up:
                        next_clean_up = monotonic() + CLEAN_UP_SECONDS
                        pool.submit(self._clean_up)
                except UNAVAILABLE as exc:
                    log.warning("%s; retrying", _first_line(exc))
                    stop.wait(RETRY_SECONDS)
                    continue
                self._forget_all_but({game.id for game in playing} | busy.keys())
                for game in playing:
                    if game.id not in busy and monotonic() >= self._not_before.get(game.id, 0):
                        busy[game.id] = pool.submit(self._play_safely, game)
                stop.wait(TICK_SECONDS)

    def _play_safely(self, game: Game) -> None:
        """A problem in one game must not stop the others."""
        try:
            self.play(game)
        except (NotStartedError, GameDeletedError):
            pass  # started over, or deleted, in the middle of the step
        except UNAVAILABLE as exc:
            log.warning("game %s: %s; retrying", game.id[:8], _first_line(exc))
            self._not_before[game.id] = monotonic() + RETRY_SECONDS
        except Exception:
            log.exception("game %s", game.id[:8])
            self._not_before[game.id] = monotonic() + RETRY_SECONDS

    def _clean_up(self) -> None:
        try:
            self.games.clean_up()
        except Exception:
            log.exception("clean-up failed; trying again later")

    def _forget_all_but(self, games: set[str]) -> None:
        for remembered in (self._sims, self._not_before):
            for game_id in remembered.keys() - games:
                remembered.pop(game_id, None)


def _first_line(exc: Exception) -> str:
    return (str(exc).splitlines() or [type(exc).__name__])[0]


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("opensearch").setLevel(logging.ERROR)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    games = Games.from_settings(Settings())
    _wait_for_services(games, stop)
    if not stop.is_set():
        log.info("ready")
        Worker(games).run(stop)
    log.info("stopped; simulated time is frozen until the worker runs again")


def _wait_for_services(games: Games, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            games.create_tables()
            return
        except (RedisError, SQLAlchemyError) as exc:
            log.warning("%s; retrying", _first_line(exc))
            stop.wait(RETRY_SECONDS)


if __name__ == "__main__":
    main()
