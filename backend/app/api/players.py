"""Signing in and out, and what the player has achieved."""

from __future__ import annotations

import logging
import secrets
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Cookie, Depends, HTTPException, Response
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app import accounts, progress
from app.api.deps import SESSION_COOKIE, AllGames, Db, SignedIn, check_origin
from app.api.schemas import LocalSignIn, PlayerOut, ProgressOut, ResultOut, SignInOptions
from app.db.models import ResultRow
from app.games import Games
from app.oauth import Identity, Provider, SignInError, providers

log = logging.getLogger(__name__)

router = APIRouter(tags=["players"], dependencies=[Depends(check_origin)])

STATE_COOKIE = "soc_signing_in"
TIME_TO_AGREE = timedelta(minutes=10)

Cookies = Cookie(include_in_schema=False)


@router.get("/auth")
def sign_in_options(games: AllGames) -> SignInOptions:
    """The ways to sign in here."""
    return SignInOptions(
        providers=list(providers(games.settings)), local=games.settings.local_login
    )


@router.post("/auth/local")
def sign_in_locally(body: LocalSignIn, response: Response, games: AllGames) -> PlayerOut:
    """Play under any name, without a password. Only on your own computer."""
    if not games.settings.local_login:
        raise HTTPException(404, "signing in with just a name is turned off")
    name = " ".join(body.name.split())
    token = _sign_in(games, "local", Identity(name.casefold(), name, name))
    _set_cookie(response, games, SESSION_COOKIE, token, accounts.SESSION_LIFE)
    with games.sessions() as session:
        player = accounts.who_is(session, token, games.real_now())
        assert player is not None  # just signed in
        return _player(session, player)


@router.post("/auth/sign-out", status_code=204)
def sign_out(response: Response, session: Db, soc_session: Annotated[str, Cookies] = "") -> None:
    accounts.sign_out(session, soc_session)
    response.delete_cookie(SESSION_COOKIE)


@router.get("/auth/{provider}/start", response_class=RedirectResponse)
def start_signing_in(provider: str, games: AllGames) -> RedirectResponse:
    """Send the browser to GitHub or Google."""
    chosen = _provider(games, provider)
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    response = RedirectResponse(
        chosen.redirect(_callback(games, provider), state, verifier), status_code=303
    )
    # Ties the answer to this browser: nobody can be signed in to an account that isn't theirs.
    _set_cookie(response, games, STATE_COOKIE, f"{provider}.{state}.{verifier}", TIME_TO_AGREE)
    return response


@router.get("/auth/{provider}/callback", response_class=RedirectResponse)
def finish_signing_in(
    provider: str,
    games: AllGames,
    code: str = "",
    state: str = "",
    soc_signing_in: Annotated[str, Cookies] = "",
) -> RedirectResponse:
    """Where GitHub or Google sends the browser back to."""
    chosen = _provider(games, provider)
    identity = None
    started = soc_signing_in.split(".")
    if code and len(started) == 3 and started[0] == provider and _same(started[1], state):
        try:
            identity = chosen.identify(code, _callback(games, provider), started[2])
        except SignInError as exc:
            log.warning("sign-in failed: %s", exc)
    if identity is None:
        response = RedirectResponse(f"{games.settings.public_url}/?sign-in=failed", 303)
    else:
        response = RedirectResponse(f"{games.settings.public_url}/", 303)
        token = _sign_in(games, provider, identity)
        _set_cookie(response, games, SESSION_COOKIE, token, accounts.SESSION_LIFE)
    response.delete_cookie(STATE_COOKIE)
    return response


@router.get("/me")
def read_player(player: SignedIn, session: Db) -> PlayerOut:
    """Who is signed in, and their level."""
    return _player(session, player)


@router.get("/me/progress")
def read_progress(player: SignedIn, session: Db) -> ProgressOut:
    """The player's results, newest first, and what they add up to."""
    closed, handled_well, average = progress.totals(session, player.id)
    _, next_level, still_needed = progress.level(handled_well)
    simulation_id = progress.current_simulation(session, player.id)
    return ProgressOut(
        closed=closed,
        handled_well=handled_well,
        average=average,
        next_level=next_level,
        still_needed=still_needed,
        good_enough=progress.GOOD_ENOUGH,
        results=[
            _result(row, row.simulation_id == simulation_id)
            for row in progress.latest(session, player.id)
        ],
    )


@router.delete("/me", status_code=204)
def delete_account(response: Response, player: SignedIn, games: AllGames) -> None:
    """Delete the account, its game and its results, for good."""
    games.delete_player(player)
    response.delete_cookie(SESSION_COOKIE)


# ====================================================================== helpers


def _provider(games: Games, name: str) -> Provider:
    chosen = providers(games.settings).get(name)
    if chosen is None:
        raise HTTPException(404, f"can't sign in with {name!r} here")
    return chosen


def _callback(games: Games, provider: str) -> str:
    """As the browser sees it: the console's server forwards ``/api`` to this one."""
    return f"{games.settings.public_url}/api/auth/{provider}/callback"


def _same(expected: str, given: str) -> bool:
    # As bytes: compare_digest refuses text that isn't ASCII.
    return secrets.compare_digest(expected.encode(), given.encode())


def _sign_in(games: Games, provider: str, identity: Identity) -> str:
    with games.sessions.begin() as session:
        return accounts.sign_in(
            session,
            provider=provider,
            subject=identity.subject,
            name=identity.name,
            is_admin=games.settings.is_admin(provider, identity.login),
            now=games.real_now(),
        )


def _set_cookie(response: Response, games: Games, name: str, value: str, life: timedelta) -> None:
    response.set_cookie(
        name,
        value,
        max_age=int(life.total_seconds()),
        httponly=True,
        samesite="lax",
        secure=games.settings.secure_cookies,
    )


def _result(row: ResultRow, can_be_opened: bool) -> ResultOut:
    return ResultOut(
        id=row.id,
        incident_id=row.incident_id if can_be_opened else None,
        title=row.title,
        score=row.score,
        grade=row.grade,
        hints_used=row.hints_used,
        counted=row.counted,
        closed_at=row.closed_at,
    )


def _player(session: Session, player: accounts.Player) -> PlayerOut:
    _, handled_well, _ = progress.totals(session, player.id)
    return PlayerOut(
        name=player.name, is_admin=player.is_admin, level=progress.level(handled_well)[0]
    )
