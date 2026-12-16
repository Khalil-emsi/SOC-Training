"""Accounts, several games side by side, and what players have achieved."""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from app import progress
from app.config import Settings
from app.db.models import Base, UserRow
from app.games import Games
from app.oauth import Identity, Provider, SignInError, providers
from app.worker import Worker
from tests.test_api import (
    SSH,
    Game,
    client,
    extra_scenarios,
    game,
    games,
    real,
    redis_server,
    settings,
    sign_in,
    worker,
)
from tests.test_shared_clock import RealTime

__all__ = [
    "client", "extra_scenarios", "game", "games", "real", "redis_server", "settings", "worker",
]  # fmt: skip

Join = Callable[[str], Game]


@pytest.fixture
def join(client: TestClient, worker: Worker, real: RealTime) -> Join:
    """Another player, in their own browser."""
    return lambda name: Game(TestClient(client.app), worker, real, name)


# ====================================================================== separate games


def test_players_only_see_their_own_game(game: Game, join: Join) -> None:
    other = join("other")
    incident_id = game.start()
    game.http.post(f"/incidents/{incident_id}/notes", json={"text": "my secret"})
    game.act(incident_id, "isolate_host", "srv-web-02")
    game.wait(2)

    assert other.http.get("/alerts").json() == []
    assert other.http.get("/incidents").json() == []
    assert other.http.get("/company").json() == {"health": 100, "messages": []}
    attacks = [
        other.http.get(f"/incidents/{incident_id}"),
        other.http.get(f"/incidents/{incident_id}/report"),
        other.http.get(f"/admin/incidents/{incident_id}/truth"),
        other.http.post(f"/incidents/{incident_id}/open"),
        other.http.post(f"/incidents/{incident_id}/hints"),
        other.http.post(f"/incidents/{incident_id}/notes", json={"text": "hello"}),
        other.http.patch(f"/incidents/{incident_id}/ticket", json={"summary": "changed"}),
        other.act(incident_id, "close_false_positive"),
    ]
    assert [r.status_code for r in attacks] == [404] * len(attacks)

    # Numbering starts over in each game: the same ID is a different incident.
    assert other.start("backup-false-positive-01") == incident_id
    other.act(incident_id, "close_benign_true_positive")
    assert other.incident(incident_id)["ticket"]["notes"] == []
    mine = game.incident(incident_id)
    assert (mine["status"], mine["assignee"]) == ("in_progress", "analyst")  # not closed
    assert [n["text"] for n in mine["ticket"]["notes"]] == ["my secret"]
    assert mine["ticket"]["notes"][0]["author"] == "analyst"


def test_players_have_their_own_time_and_logs(game: Game, join: Join) -> None:
    other = join("other")
    before = other.http.get("/clock").json()["now"]
    game.start()
    game.wait(30)
    assert other.http.get("/clock").json()["now"] == before
    assert game.sink is not other.sink and game.sink.index != other.sink.index
    attacker = "185.220.101.14"
    assert any(d.get("source", {}).get("ip") == attacker for d in game.sink.docs)
    assert not any(d.get("source", {}).get("ip") == attacker for d in other.sink.docs)

    game.http.post("/game/reset", json={"confirm": True})
    assert game.sink.docs == []
    assert other.sink.docs != []


def test_live_events_stay_in_their_game(game: Game, join: Join) -> None:
    other = join("other")
    with other.http.websocket_connect("/ws") as ws:
        assert ws.receive_json() == {"type": "ready"}
        game.start()
        other.http.patch("/game/clock", json={"running": False})
        received: list[Any] = []
        reader = threading.Thread(target=lambda: received.append(ws.receive_json()), daemon=True)
        reader.start()
        reader.join(timeout=10)
    assert [e["type"] for e in received] == ["clock.updated"]  # not the alert of the first game


def test_every_table_of_a_game_is_keyed_by_it() -> None:
    """A reminder for whoever adds a table: see the note in ``app/db/models.py``."""
    shared = {"users", "logins", "results", "games", "notes"}
    for table in Base.metadata.sorted_tables:
        assert table.name in shared or "game_id" in table.columns


# ====================================================================== only while playing


def test_time_stands_still_while_the_player_is_away(game: Game) -> None:
    incident_id = game.start()
    game.http.patch("/game/clock", json={"time_scale": 60})
    game.real.sleep(3600)
    for _ in range(100):
        game.real.sleep(1)
        game.worker.step()
    assert game.truth(incident_id)["current_state"] == "bruteforce"  # the first stage

    game.worker.step()  # looking at it was a request: time goes on
    game.real.sleep(5)
    assert game.http.get("/clock").json()["running"] is True


def test_polling_alone_does_not_keep_a_game_going(game: Game) -> None:
    for _ in range(13):
        game.real.sleep(5)
        game.http.get("/company")
        clock = game.http.get("/clock").json()
    assert clock["running"] is False
    assert game.worker.games.being_played() == []


def test_an_open_console_keeps_a_game_going_until_it_is_forgotten(
    game: Game, games: Games, real: RealTime
) -> None:
    (mine,) = games.being_played()
    for _ in range(29 * 3):
        real.sleep(20)
        games.presence.connection(mine.id)
        assert games.presence.is_playing(mine.id) and games.being_played() == [mine]
    for _ in range(6):
        real.sleep(20)
        games.presence.connection(mine.id)
    assert not games.presence.is_playing(mine.id) and games.being_played() == []


def test_a_problem_in_one_game_does_not_stop_the_others(game: Game, join: Join) -> None:
    other = join("other")
    game.sink.down = True
    game.start()
    incident_id = other.start()
    for player in (game, other):
        player.http.patch("/game/clock", json={"advance": "2m"})
    written = len(other.sink.docs)
    stop = threading.Event()
    runner = threading.Thread(target=game.worker.run, args=(stop,))
    runner.start()
    for _ in range(100):
        if len(other.sink.docs) > written:
            break
        stop.wait(0.1)
    stop.set()
    runner.join(timeout=20)
    assert not runner.is_alive()
    assert len(other.sink.docs) > written
    assert other.incident(incident_id)["status"] == "new"


# ====================================================================== accounts


def test_everything_needs_signing_in(client: TestClient) -> None:
    schema = client.app.openapi()  # type: ignore[attr-defined]
    open_to_all = {"/health", "/actions", "/auth", "/auth/local", "/auth/sign-out"}
    checked = 0
    for path, methods in schema["paths"].items():
        if path in open_to_all or path.startswith("/auth/{provider}"):
            continue
        for method in methods:
            url = path.replace("{incident_id}", "INC-0001").replace("{entity}", "host")
            response = client.request(method, url.replace("{value}", "srv-web-02"))
            assert response.status_code == 401, (method, path)
            checked += 1
    assert checked > 20
    with pytest.raises(WebSocketDisconnect), client.websocket_connect("/ws"):
        pass


def test_signing_in_and_out(client: TestClient, games: Games, real: RealTime) -> None:
    assert client.get("/auth").json() == {"providers": [], "local": True}
    response = client.post("/auth/local", json={"name": "  Sam   Doe "})
    assert response.json() == {"name": "Sam Doe", "is_admin": True, "level": "Trainee"}
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "secure" not in cookie
    assert client.get("/me").json()["name"] == "Sam Doe"

    token = client.cookies["soc_session"]
    with games.sessions() as session:
        stored = str(session.execute(select(Base.metadata.tables["logins"])).all())
    assert token not in stored

    assert client.post("/auth/sign-out").status_code == 204
    client.cookies.set("soc_session", token)  # a stolen cookie is no good either
    assert client.get("/me").status_code == 401
    client.cookies.clear()

    client.post("/auth/local", json={"name": "sam doe"})  # the same player
    with games.sessions() as session:
        assert len(session.scalars(select(UserRow)).all()) == 1
    real.sleep(31 * 86400)
    assert client.get("/me").status_code == 401
    assert client.post("/auth/local", json={"name": "   "}).status_code == 422


def test_local_names_are_only_for_your_own_computer(client: TestClient, games: Games) -> None:
    with pytest.raises(ValueError, match="LOCAL_LOGIN"):
        Settings(_env_file=None, local_login=True, public_url="https://soc.example.org")
    sign_in(client, "sam")
    games.settings.local_login = False
    assert client.get("/me").status_code == 401  # nor does an old session get anybody in
    assert client.post("/auth/local", json={"name": "sam"}).status_code == 404


def test_other_websites_cannot_act_for_the_player(game: Game) -> None:
    evil = {"Origin": "https://evil.example"}
    assert game.http.post("/game/incidents", headers=evil).status_code == 403
    assert game.http.request("DELETE", "/me", headers=evil).status_code == 403
    with pytest.raises(WebSocketDisconnect), game.http.websocket_connect("/ws", headers=evil):
        pass
    own = {"Origin": "http://localhost:3000"}
    assert game.http.post("/game/incidents", headers=own).status_code == 201


def test_only_administrators_get_the_answers(client: TestClient, games: Games) -> None:
    games.settings.admins = "github:someone"
    sign_in(client, "player")
    Worker(games).step()
    assert client.get("/me").json()["is_admin"] is False
    assert client.post("/game/incidents").status_code == 201
    for response in (
        client.get("/admin/scenarios"),
        client.get("/admin/incidents/INC-0001/truth"),
        client.post("/admin/incidents", json={"scenario_id": SSH}),
    ):
        assert response.status_code == 403


def test_deleting_the_account_deletes_everything(game: Game, join: Join, games: Games) -> None:
    other = join("other")
    for player in (game, other):
        player.act(player.start(), "close_true_positive")
    assert game.http.delete("/me").status_code == 204
    assert game.http.get("/me").status_code == 401
    assert game.sink.docs == []
    with games.sessions() as session:
        for table in Base.metadata.sorted_tables:
            left = len(session.execute(select(table)).all())
            assert left == (0 if table.name == "notes" else 1), table.name  # the other player's
    assert game.sim.store.ids() == []
    assert len(other.http.get("/incidents").json()) == 1
    game.worker.step()


def test_idle_games_are_deleted_but_not_their_results(game: Game, games: Games) -> None:
    game.act(game.start("backup-false-positive-01"), "close_benign_true_positive")
    game.real.sleep(13 * 86400)
    games.clean_up()
    assert game.sink.docs
    game.real.sleep(2 * 86400)
    games.clean_up()
    assert game.sink.docs == []
    assert game.http.get("/incidents").json() == []  # a new game
    assert len(game.http.get("/me/progress").json()["results"]) == 1


def test_leftover_logs_of_deleted_games_are_removed(game: Game, games: Games) -> None:
    ghost = games._make_sink("soc-game-ghost")
    ghost.write([{"@timestamp": "2026-01-01T00:00:00Z"}])
    assert games.delete_orphans() == 1
    assert game.sink.docs
    assert games.delete_orphans() == 0


# ====================================================================== GitHub and Google


def _provider(name: str = "github") -> Provider:
    values: dict[str, Any] = {f"{name}_client_id": "id", f"{name}_client_secret": "shh"}
    settings = Settings(_env_file=None, **values)
    return providers(settings)[name]


def _answers(token: dict[str, Any], profile: dict[str, Any]) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            sent = parse_qs(request.content.decode())
            assert sent["code"] == ["the-code"] and sent["code_verifier"] == ["verifier"]
            return httpx.Response(200, json=token)
        assert request.headers["authorization"] == "Bearer t"
        return httpx.Response(200, json=profile)

    return httpx.MockTransport(answer)


@pytest.mark.parametrize(
    ("provider", "profile", "expected"),
    [
        ("github", {"id": 7, "login": "sam", "name": "Sam"}, Identity("7", "Sam", "sam")),
        ("github", {"id": 7, "login": "sam", "name": None}, Identity("7", "sam", "sam")),
        (
            "google",
            {"sub": "9", "name": "Sam", "email": "s@example.org", "email_verified": True},
            Identity("9", "Sam", "s@example.org"),
        ),
        (
            "google",
            {"sub": "9", "name": "Sam", "email": "s@example.org", "email_verified": False},
            Identity("9", "Sam", None),
        ),
    ],
)
def test_reading_who_it_is(provider: str, profile: dict[str, Any], expected: Identity) -> None:
    transport = _answers({"access_token": "t"}, profile)
    found = _provider(provider).identify("the-code", "http://x/cb", "verifier", transport)
    assert found == expected


@pytest.mark.parametrize(
    ("token", "profile"),
    [({"error": "bad_verification_code"}, {}), ({"access_token": "t"}, {"message": "nope"})],
)
def test_a_refused_code(token: dict[str, Any], profile: dict[str, Any]) -> None:
    with pytest.raises(SignInError):
        _provider().identify("the-code", "http://x/cb", "verifier", _answers(token, profile))


@pytest.fixture
def github(games: Games, monkeypatch: pytest.MonkeyPatch) -> None:
    games.settings.github_client_id = "id"
    games.settings.github_client_secret = "shh"
    games.settings.admins = "github:Boss"

    def identify(self: Provider, code: str, callback: str, verifier: str) -> Identity:
        if code == "refused":
            raise SignInError("no")
        return Identity(f"id of {code}", code.title(), code)

    monkeypatch.setattr(Provider, "identify", identify)


def _start(client: TestClient) -> str:
    response = client.get("/auth/github/start", follow_redirects=False)
    target = urlsplit(response.headers["location"])
    query = parse_qs(target.query)
    assert target.hostname == "github.com"
    assert query["redirect_uri"] == ["http://localhost:3000/api/auth/github/callback"]
    assert query["code_challenge_method"] == ["S256"]
    return str(query["state"][0])


def _finish(client: TestClient, **params: str) -> str:
    response = client.get("/auth/github/callback", params=params, follow_redirects=False)
    assert response.status_code == 303
    return str(response.headers["location"])


@pytest.mark.usefixtures("github")
def test_signing_in_with_github(client: TestClient) -> None:
    assert client.get("/auth").json()["providers"] == ["github"]
    assert _finish(client, code="sam", state=_start(client)) == "http://localhost:3000/"
    assert client.get("/me").json() == {"name": "Sam", "is_admin": False, "level": "Trainee"}
    assert _finish(client, code="boss", state=_start(client)) == "http://localhost:3000/"
    assert client.get("/me").json()["is_admin"] is True


@pytest.mark.usefixtures("github")
def test_signing_in_that_goes_wrong(client: TestClient) -> None:
    failed = "http://localhost:3000/?sign-in=failed"
    assert _finish(client, code="sam", state="made-up") == failed  # nobody started it here
    state = _start(client)
    assert _finish(client, code="sam", state="é" + state) == failed
    assert _finish(client, code="sam", state=state) == failed  # only one try
    assert _finish(client, code="refused", state=_start(client)) == failed
    assert _finish(client, error="access_denied", state=_start(client)) == failed
    assert client.get("/me").status_code == 401
    assert client.get("/auth/google/start").status_code == 404  # not set up


def test_cookies_are_secure_on_a_public_site(client: TestClient, games: Games) -> None:
    games.settings.public_url = "https://soc.example.org"
    cookie = client.post("/auth/local", json={"name": "sam"}).headers["set-cookie"]
    assert "secure" in cookie.lower()


# ====================================================================== progress


def test_results_are_kept_and_counted(game: Game) -> None:
    empty = game.http.get("/me/progress").json()
    assert (empty["closed"], empty["average"], empty["results"]) == (0, None, [])

    def play(closing: str) -> str:
        """A random incident, so that it counts. Returns its ID."""
        incident_id = str(game.http.post("/game/incidents").json()["incident_id"])
        game.act(incident_id, closing)
        return incident_id

    first = play("close_benign_true_positive")
    progress_now = game.http.get("/me/progress").json()
    (result,) = progress_now["results"]
    review = game.incident(first)["review"]
    assert result["counted"] is True
    assert result["incident_id"] == first
    assert (result["score"], result["grade"]) == (
        review["score"]["total"], review["score"]["grade"],
    )  # fmt: skip
    assert progress_now["average"] == result["score"]

    # Trying again after reading the answer is practice: it doesn't change the result.
    game.http.post(f"/incidents/{first}/open")
    game.act(first, "close_false_positive")
    assert game.http.get("/me/progress").json() == progress_now

    game.http.post("/game/reset", json={"confirm": True})
    game.worker.step()
    second = play("close_benign_true_positive")
    results = game.http.get("/me/progress").json()["results"]
    # The first incident went with the old game, even though the new one has the same ID.
    assert [r["incident_id"] for r in results] == [second, None]


def test_an_incident_whose_answer_was_known_does_not_count(game: Game) -> None:
    chosen = game.start()
    looked_up = str(game.http.post("/game/incidents").json()["incident_id"])
    game.truth(looked_up)
    for incident_id in (chosen, looked_up):
        game.act(incident_id, "close_true_positive")
    answer = game.http.get("/me/progress").json()
    assert [r["counted"] for r in answer["results"]] == [False, False]
    assert (answer["closed"], answer["average"]) == (0, None)


@pytest.mark.parametrize(
    ("handled_well", "expected"),
    [
        (0, ("Trainee", "Junior analyst", 3)),
        (2, ("Trainee", "Junior analyst", 1)),
        (3, ("Junior analyst", "Analyst", 7)),
        (50, ("Lead analyst", None, 0)),
    ],
)
def test_levels(handled_well: int, expected: tuple[str, str | None, int]) -> None:
    assert progress.level(handled_well) == expected
