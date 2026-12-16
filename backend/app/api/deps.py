"""Dependencies shared by the routes.

A route that asks for ``Sim`` or ``CurrentGame`` gets those of the signed-in player, and there
is no other way to a game: nobody can ask for one that isn't theirs.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated, cast
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session
from starlette.requests import HTTPConnection

from app import accounts
from app.accounts import Player
from app.db.models import IncidentRow
from app.games import Games
from app.simulation import Game, Simulation

SESSION_COOKIE = "soc_session"

POLLED = {"/clock", "/company"}
"""The console asks for these by itself, so they don't show that somebody is there."""


def get_games(connection: HTTPConnection) -> Games:
    return cast(Games, connection.app.state.games)


AllGames = Annotated[Games, Depends(get_games)]


def get_session(games: AllGames) -> Iterator[Session]:
    with games.sessions.begin() as session:
        yield session


# "function" scope: commit before the response is sent, so the client's next read sees it.
Db = Annotated[Session, Depends(get_session, scope="function")]


def check_origin(connection: HTTPConnection, games: AllGames) -> None:
    """Refuse what another website makes the player's browser send.

    The session cookie is ``SameSite=Lax`` already: this is a second lock on the same door.
    """
    origin = connection.headers.get("origin")
    if origin is None or connection.scope.get("method") in ("GET", "HEAD", "OPTIONS"):
        return
    allowed = {urlsplit(games.settings.public_url).hostname, connection.url.hostname}
    if urlsplit(origin).hostname not in allowed:
        raise HTTPException(403, "this request came from another website")


def get_player(
    connection: HTTPConnection, games: AllGames, _: Annotated[None, Depends(check_origin)]
) -> Player:
    with games.sessions() as session:
        player = accounts.who_is(session, connection.cookies.get(SESSION_COOKIE), games.real_now())
    # Anybody can take a local name, so they are only good while that is allowed.
    if player is None or (player.provider == "local" and not games.settings.local_login):
        raise HTTPException(401, "sign in first")
    return player


SignedIn = Annotated[Player, Depends(get_player)]


def get_game(connection: HTTPConnection, player: SignedIn, games: AllGames) -> Game:
    game = games.of(player)
    if connection.scope["path"] not in POLLED:
        games.presence.request(game.id)
    return game


CurrentGame = Annotated[Game, Depends(get_game)]


def get_simulation(game: CurrentGame, games: AllGames) -> Simulation:
    return games.simulation(game)


Sim = Annotated[Simulation, Depends(get_simulation)]


def require_admin(player: SignedIn) -> None:
    if not player.is_admin:
        raise HTTPException(403, "only for administrators")


def get_incident(incident_id: str, game: Game, session: Session) -> IncidentRow:
    """The incident, if the analyst can know about it (an alert has fired)."""
    row = session.get(IncidentRow, (game.id, incident_id))
    if row is None:
        raise HTTPException(404, f"unknown incident {incident_id!r}")
    return row
