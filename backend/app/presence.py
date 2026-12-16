"""Which games somebody is playing right now. The others stand still.

Kept in Redis, where the API notes what it sees and the worker reads it. A player counts as
present while the console is open in a browser tab, for as long as they also do something
there now and then: a forgotten tab shouldn't run an attack all night.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta

import redis

from app.engine.clock import utcnow

SEEN, ONLINE, WORKER = "soc-seen", "soc-online", "soc-worker"

REQUEST_COUNTS_FOR = timedelta(seconds=60)
"""How long a request keeps a game going by itself, for who plays without the console."""
CONNECTION_COUNTS_FOR = timedelta(seconds=30)
FORGOTTEN_AFTER = timedelta(minutes=30)
"""Time without any request after which an open connection doesn't count any more."""
WORKER_COUNTS_FOR = timedelta(seconds=15)


class Presence:
    def __init__(self, client: redis.Redis, real_now: Callable[[], datetime] = utcnow) -> None:
        self._r = client
        self._now = real_now

    def request(self, game_id: str) -> None:
        """The player did something: the console asked the API for something."""
        self._r.zadd(SEEN, {game_id: self._now().timestamp()})

    def connection(self, game_id: str) -> None:
        """The player's live connection is still open. Repeat within CONNECTION_COUNTS_FOR."""
        self._r.zadd(ONLINE, {game_id: self._now().timestamp()})

    def forget(self, game_id: str) -> None:
        self._r.zrem(SEEN, game_id)
        self._r.zrem(ONLINE, game_id)

    def playing(self) -> list[str]:
        seen = self._since(SEEN, FORGOTTEN_AFTER)
        recent = self._since(SEEN, REQUEST_COUNTS_FOR)
        online = self._since(ONLINE, CONNECTION_COUNTS_FOR)
        self._r.zremrangebyscore(SEEN, "-inf", self._before(FORGOTTEN_AFTER))
        self._r.zremrangebyscore(ONLINE, "-inf", self._before(FORGOTTEN_AFTER))
        return sorted(recent | (online & seen))

    def is_playing(self, game_id: str) -> bool:
        seen = self._r.zscore(SEEN, game_id) or 0.0
        online = self._r.zscore(ONLINE, game_id) or 0.0
        return seen >= self._before(REQUEST_COUNTS_FOR) or (
            seen >= self._before(FORGOTTEN_AFTER) and online >= self._before(CONNECTION_COUNTS_FOR)
        )

    def worker_beat(self) -> None:
        self._r.set(WORKER, self._now().isoformat())

    def worker_alive(self) -> bool:
        beat = self._r.get(WORKER)
        return (
            beat is not None and self._now() - datetime.fromisoformat(str(beat)) < WORKER_COUNTS_FOR
        )

    def _before(self, span: timedelta) -> float:
        return (self._now() - span).timestamp()

    def _since(self, key: str, span: timedelta) -> set[str]:
        return {str(m) for m in self._r.zrangebyscore(key, self._before(span), "+inf")}
