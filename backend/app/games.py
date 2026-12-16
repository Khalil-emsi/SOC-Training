"""Every player's own game, and what they all share.

A game is a :class:`~app.simulation.Simulation`: its incidents and clock have their own keys in
Redis, its logs their own index, and its rows in the database carry its ID. Nothing in one game
is visible from another.
"""

from __future__ import annotations

import logging
import random
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from uuid import uuid4

import redis
from opensearchpy import OpenSearch
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.accounts import Player
from app.assets.inventory import Inventory, load_inventory
from app.config import Settings
from app.db.models import GameRow, UserRow
from app.db.session import SessionFactory, create_tables, make_session_factory
from app.engine.clock import SharedClock, utcnow
from app.engine.scenario_loader import load_scenarios
from app.engine.schema import Scenario
from app.engine.state_machine import Engine
from app.engine.store import RedisStore
from app.events import EventBus
from app.logs.sinks import OpenSearchSink
from app.presence import Presence
from app.simulation import Game, Simulation

log = logging.getLogger(__name__)

SETUP_LOCK = "soc-setup-lock"
NOTED_EVERY = timedelta(hours=1)
"""How exactly the database knows when a game was last played."""


def redis_prefix(game_id: str) -> str:
    """Not under ``soc:``, which belongs to the ``sim`` command line."""
    return f"soc-game:{game_id}"


def log_index(game_id: str) -> str:
    return f"soc-game-{game_id}"


class Games:
    def __init__(
        self,
        settings: Settings,
        scenarios: Mapping[str, Scenario],
        inventory: Inventory,
        client: redis.Redis,
        make_sink: Callable[[str], OpenSearchSink],
        sessions: SessionFactory,
        real_now: Callable[[], datetime] = utcnow,
        list_indices: Callable[[str], list[str]] = lambda pattern: [],
        vary: bool = True,
    ) -> None:
        """``vary``: whether a scenario is about other machines and accounts each time."""
        self.settings = settings
        self.scenarios = scenarios
        self.inventory = inventory
        self.sessions = sessions
        self.real_now = real_now
        self.presence = Presence(client, real_now)
        self._redis = client
        self._make_sink = make_sink
        self._list_indices = list_indices
        self._rng = random.Random() if vary else None

    @classmethod
    def from_settings(cls, settings: Settings) -> Games:
        inventory = load_inventory()
        search = OpenSearch(hosts=[settings.opensearch_url], timeout=30, pool_maxsize=20)
        return cls(
            settings,
            load_scenarios(settings.soc_scenarios_dir, inventory),
            inventory,
            redis.Redis.from_url(settings.redis_url, decode_responses=True),
            lambda index: OpenSearchSink(search, index),
            make_session_factory(settings.database_url),
            list_indices=lambda pattern: list(search.indices.get_alias(index=pattern)),
        )

    def create_tables(self) -> None:
        # The API and the worker start at the same time.
        with self._redis.lock(SETUP_LOCK, timeout=30, blocking_timeout=30):
            create_tables(self.sessions)

    def simulation(self, game: Game) -> Simulation:
        """The game, ready to use. Cheap: all its state is in the stores."""
        store = RedisStore(self._redis, redis_prefix(game.id))
        clock = SharedClock(store, self.real_now)
        return Simulation(
            self.settings,
            game,
            Engine(self.scenarios, self.inventory, store, clock, self._rng),
            clock,
            self._make_sink(log_index(game.id)),
            self.sessions,
            EventBus(self._redis, channel=f"{redis_prefix(game.id)}-events"),
            self.real_now,
        )

    def of(self, player: Player) -> Game:
        """The player's game. Their first visit creates it."""
        now = self.real_now()
        with self.sessions.begin() as session:
            row = session.scalar(select(GameRow).where(GameRow.user_id == player.id))
            if row is not None:
                if now - row.last_played_at > NOTED_EVERY:
                    row.last_played_at = now
                return Game(row.id, player.id, player.name)
        try:
            with self.sessions.begin() as session:
                row = GameRow(id=uuid4().hex, user_id=player.id, last_played_at=now)
                session.add(row)
                session.flush()
                return Game(row.id, player.id, player.name)
        except IntegrityError:  # the console sends several requests at once
            with self.sessions() as session:
                found = session.scalars(select(GameRow).where(GameRow.user_id == player.id)).one()
                return Game(found.id, player.id, player.name)

    def being_played(self) -> list[Game]:
        """The games that time passes in."""
        playing = self.presence.playing()
        if not playing:
            return []
        with self.sessions() as session:
            rows = session.execute(
                select(GameRow.id, UserRow.id, UserRow.name)
                .join(UserRow, UserRow.id == GameRow.user_id)
                .where(GameRow.id.in_(playing))
                .order_by(GameRow.id)
            )
            return [Game(*row) for row in rows]

    def delete_player(self, player: Player) -> None:
        """Delete the account with everything that belongs to it."""
        with self.sessions.begin() as session:
            ids = list(session.scalars(select(GameRow.id).where(GameRow.user_id == player.id)))
            user = session.get(UserRow, player.id)
            if user is not None:
                session.delete(user)
        for game_id in ids:
            self._discard(Game(game_id, player.id, player.name))

    def clean_up(self) -> None:
        self.delete_idle()
        self.delete_orphans()

    def delete_orphans(self) -> int:
        """Delete the logs of games that were deleted while the worker was busy with them."""
        found = {name.removeprefix(log_index("")) for name in self._list_indices(log_index("*"))}
        with self.sessions() as session:
            orphans = found - set(session.scalars(select(GameRow.id)))
        for game_id in orphans:
            self._discard(Game(game_id, "", ""))
        return len(orphans)

    def delete_idle(self) -> int:
        """Delete the games that nobody has played for a long time. Accounts and results stay."""
        limit = self.real_now() - timedelta(days=self.settings.game_idle_days)
        with self.sessions.begin() as session:
            rows = list(session.scalars(select(GameRow).where(GameRow.last_played_at < limit)))
            games = [Game(row.id, row.user_id, "") for row in rows]
            for row in rows:
                session.delete(row)
        for game in games:
            self._discard(game)
        if games:
            log.info("deleted %d idle game(s)", len(games))
        return len(games)

    def _discard(self, game: Game) -> None:
        self.presence.forget(game.id)
        self.simulation(game).discard()
