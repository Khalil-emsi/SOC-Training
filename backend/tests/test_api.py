"""The HTTP and WebSocket API, with the worker stepped by hand.

Redis is faked, the database is a temporary SQLite file, and the log sink records what it
is given. Search against a real OpenSearch is covered in ``test_generator.py``.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import fakeredis
import pytest
from fastapi.testclient import TestClient
from opensearchpy.exceptions import ConnectionError as OpenSearchConnectionError
from opensearchpy.exceptions import NotFoundError, RequestError
from sqlalchemy import text

from app.assets.inventory import Inventory
from app.config import Settings
from app.db.session import create_tables, make_session_factory
from app.engine.clock import SharedClock
from app.engine.schema import Scenario
from app.engine.state_machine import Engine
from app.engine.store import RedisStore
from app.events import EventBus
from app.logs.ecs import Doc
from app.logs.sinks import OpenSearchSink
from app.main import create_app
from app.simulation import Simulation
from app.worker import Worker
from tests.conftest import T0, minimal_scenario
from tests.test_shared_clock import RealTime

SSH = "ssh-bruteforce-01"
ATTACKER = "185.220.101.14"


class FakeOpenSearch:
    """Enough of the OpenSearch client for the sink: records searches, returns a canned reply."""

    def __init__(self) -> None:
        self.bodies: list[dict[str, Any]] = []
        self.error: Exception | None = None
        self.indices = self

    def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        self.bodies.append(body)
        if self.error:
            raise self.error
        bucket = {"buckets": [{"key": "srv-web-02", "doc_count": 3}]}
        return {
            "hits": {"total": {"value": 3}, "hits": [{"_source": {"message": "hello"}}]},
            "aggregations": {
                "first_seen": {"value_as_string": "2026-01-15T02:00:00.000Z"},
                "last_seen": {"value": None},
                **dict.fromkeys(("timeline", "actions", "HOST", "USER", "IP"), bucket),
            },
        }

    def delete(self, **_: Any) -> None:
        pass


class RecordingSink(OpenSearchSink):
    def __init__(self) -> None:
        self.fake = FakeOpenSearch()
        super().__init__(self.fake)  # type: ignore[arg-type]
        self.docs: list[Doc] = []
        self.down = False

    def write(self, docs: Any) -> int:
        if self.down:
            raise OpenSearchConnectionError("N/A", "down", Exception("down"))
        self.docs.extend(docs)
        return len(docs)

    def delete_index(self) -> None:
        self.docs.clear()


class Game:
    """A client, plus the worker and the real time it lives in."""

    def __init__(self, client: TestClient, worker: Worker, real: RealTime) -> None:
        self.http = client
        self.worker = worker
        self.sim = worker.sim
        self.real = real

    @property
    def sink(self) -> RecordingSink:
        assert isinstance(self.sim.sink, RecordingSink)
        return self.sim.sink

    def start(self, scenario_id: str = SSH) -> str:
        response = self.http.post("/admin/incidents", json={"scenario_id": scenario_id})
        assert response.status_code == 201, response.text
        return str(response.json()["incident_id"])

    def wait(self, minutes: float) -> None:
        """Let simulated time pass, as the worker would see it."""
        self.http.patch("/admin/clock", json={"advance": f"{int(minutes * 60)}s"})
        self.worker.step()

    def act(self, incident_id: str, action: str, target: str | None = None) -> Any:
        return self.http.post(
            f"/incidents/{incident_id}/actions",
            json={"action": action, "target": target, "note": "because of the evidence"},
        )

    def incident(self, incident_id: str) -> Any:
        return self.http.get(f"/incidents/{incident_id}").json()

    def truth(self, incident_id: str) -> Any:
        return self.http.get(f"/admin/incidents/{incident_id}/truth").json()["incident"]


@pytest.fixture
def redis_server() -> fakeredis.FakeServer:
    return fakeredis.FakeServer()


@pytest.fixture
def real() -> RealTime:
    return RealTime()


@pytest.fixture
def extra_scenarios() -> dict[str, Scenario]:
    return {}


@pytest.fixture
def simulation(
    tmp_path: Path,
    inventory: Inventory,
    scenarios: dict[str, Scenario],
    extra_scenarios: dict[str, Scenario],
    redis_server: fakeredis.FakeServer,
    real: RealTime,
) -> Simulation:
    database = f"sqlite:///{(tmp_path / 'test.sqlite3').as_posix()}"
    settings = Settings(_env_file=None, database_url=database, backfill=timedelta(minutes=10))
    client = fakeredis.FakeRedis(server=redis_server, decode_responses=True)
    store = RedisStore(client)
    clock = SharedClock(store, real)
    engine = Engine({**scenarios, **extra_scenarios}, inventory, store, clock)
    sessions = make_session_factory(database)
    return Simulation(settings, engine, clock, RecordingSink(), sessions, EventBus(client))


@pytest.fixture
def client(simulation: Simulation, redis_server: fakeredis.FakeServer) -> Iterator[TestClient]:
    async_redis = fakeredis.FakeAsyncRedis(server=redis_server, decode_responses=True)
    with TestClient(create_app(simulation, async_redis)) as client:
        yield client


@pytest.fixture
def game(client: TestClient, simulation: Simulation, real: RealTime) -> Game:
    worker = Worker(simulation)
    worker.step()
    return Game(client, worker, real)


# ====================================================================== playing


def test_play_ssh_scenario_over_http(game: Game) -> None:
    incident_id = game.start()
    (alert,) = game.http.get("/alerts", params={"status": "new"}).json()
    assert alert["rule"] == "Multiple failed SSH logins from single source"
    assert alert["incident_id"] == incident_id
    assert alert["source"] == {"type": "ip", "value": ATTACKER}
    assert alert["target"] == {"type": "host", "value": "srv-web-02"}
    assert alert["user"] is None

    game.wait(13)  # the attacker is in by now, and no alert says so
    assert len(game.http.get("/alerts").json()) == 1
    opened = game.http.post(f"/incidents/{incident_id}/open").json()
    assert (opened["status"], opened["assignee"]) == ("in_progress", "analyst")

    assert game.act(incident_id, "disable_account", "deploy").status_code == 201
    done = game.act(incident_id, "kill_sessions", "deploy").json()
    assert done["completed_at"] is not None
    assert game.truth(incident_id)["outcome"] == "success"

    note = game.http.post(f"/incidents/{incident_id}/notes", json={"text": " Login at T+12m "})
    assert note.status_code == 201 and note.json()["text"] == "Login at T+12m"
    game.http.patch(f"/incidents/{incident_id}/ticket", json={"summary": "SSH compromise"})
    assert game.act(incident_id, "close_true_positive").status_code == 201

    detail = game.incident(incident_id)
    assert detail["status"] == "closed"
    assert [a["action"] for a in detail["actions"]] == [
        "disable_account", "kill_sessions", "close_true_positive",
    ]  # fmt: skip
    ticket = detail["ticket"]
    assert ticket["classification"] == "true_positive"
    assert ticket["summary"] == "SSH compromise"
    assert ticket["closed_at"] is not None
    assert [n["text"] for n in ticket["notes"]] == ["Login at T+12m"]
    assert game.http.get("/alerts", params={"status": ["new", "in_progress"]}).json() == []


def test_slow_action_completes_in_the_worker(game: Game) -> None:
    incident_id = game.start()
    game.wait(21)
    assert game.act(incident_id, "collect_forensics", "srv-web-02").json()["completed_at"] is None
    assert game.incident(incident_id)["findings"] == []
    game.wait(5)
    detail = game.incident(incident_id)
    assert detail["actions"][0]["completed_at"] is not None
    assert detail["findings"] == ["authorized_keys", "cron_job"]


def test_worker_moves_the_attack_in_real_time(game: Game) -> None:
    incident_id = game.start()
    game.http.patch("/admin/clock", json={"time_scale": 60})
    for _ in range(13):
        game.real.sleep(1)
        game.worker.step()
    assert game.truth(incident_id)["current_state"] == "initial_access"


def test_logs_are_written_by_the_worker(game: Game) -> None:
    assert game.sink.docs  # background history
    game.start()
    game.wait(2)
    failures = [d for d in game.sink.docs if d.get("source", {}).get("ip") == ATTACKER]
    assert 600 < len(failures) < 1000  # 400/min


def test_logs_catch_up_after_an_outage(game: Game) -> None:
    game.start()
    game.sink.down = True
    with pytest.raises(OpenSearchConnectionError):
        game.wait(2)
    game.sink.down = False
    game.worker.step()
    failures = [d for d in game.sink.docs if d.get("source", {}).get("ip") == ATTACKER]
    assert 600 < len(failures) < 1000


# ====================================================================== hidden ground truth


def test_analyst_routes_never_reveal_the_truth(game: Game) -> None:
    incident_id = game.start()
    game.wait(13)
    responses = [
        game.http.post(f"/incidents/{incident_id}/open"),
        game.act(incident_id, "block_ip", ATTACKER),
        game.act(incident_id, "isolate_host", "srv-db-01"),
        game.act(incident_id, "close_false_positive"),
    ]
    game.wait(45)  # all the way to the breach
    responses += [
        game.http.get(path)
        for path in ("/alerts", "/incidents", f"/incidents/{incident_id}", "/clock", "/actions")
    ]
    scenario = game.sim.engine.scenarios[SSH]
    secrets = [
        SSH, scenario.name, "scenario", "current_state", "effect", "feedback", "score", "outcome",
        "no_effect", "damage", "hidden", "silently", *scenario.states,
        *(s.description for s in scenario.states.values()),
    ]  # fmt: skip
    for response in responses:
        assert response.is_success, response.text
        leaked = [secret for secret in secrets if secret in response.text]
        assert not leaked, (response.request.url, leaked)


def _silent_scenario() -> Scenario:
    data = minimal_scenario(id="silent")
    data["states"]["a"]["alert"] = None
    data["states"]["b"]["alert"] = {"rule": "Finally", "severity": "P1", "user": "deploy"}
    return Scenario.model_validate(data)


@pytest.mark.parametrize("extra_scenarios", [{"silent": _silent_scenario()}])
def test_incident_unknown_until_its_first_alert(game: Game) -> None:
    incident_id = game.start("silent")
    assert game.http.get("/incidents").json() == []
    assert game.http.get(f"/incidents/{incident_id}").status_code == 404
    assert game.http.post(f"/incidents/{incident_id}/open").status_code == 404
    assert game.act(incident_id, "block_ip", "192.0.2.1").status_code == 404
    assert game.truth(incident_id)["opened_at"] is None
    game.wait(11)
    (incident,) = game.http.get("/incidents").json()
    assert incident["title"] == "Finally"


# ====================================================================== validation


@pytest.mark.parametrize(
    "body",
    [
        {"action": "block_ip", "target": ATTACKER},
        {"action": "block_ip", "target": ATTACKER, "note": "   "},
        {"action": "block_ip", "target": "not-an-ip", "note": "valid note"},
        {"action": "block_ip", "note": "valid note"},
        {"action": "isolate_host", "target": "srv-web-99", "note": "valid note"},
        {"action": "disable_account", "target": "nobody", "note": "valid note"},
        {"action": "close_true_positive", "target": "deploy", "note": "valid note"},
        {"action": "hack_back", "target": ATTACKER, "note": "valid note"},
    ],
)
def test_invalid_actions(game: Game, body: dict[str, str]) -> None:
    incident_id = game.start()
    assert game.http.post(f"/incidents/{incident_id}/actions", json=body).status_code == 422
    assert game.incident(incident_id)["actions"] == []


def test_unknown_incident(game: Game) -> None:
    assert game.incident("INC-9999")["detail"] == "unknown incident 'INC-9999'"
    assert game.act("INC-9999", "block_ip", ATTACKER).status_code == 404
    assert game.http.post("/incidents/INC-9999/notes", json={"text": "x"}).status_code == 404
    assert game.http.get("/admin/incidents/INC-9999/truth").status_code == 404


def test_nothing_works_before_the_worker_has_started(client: TestClient) -> None:
    response = client.post("/admin/incidents", json={})
    assert response.status_code == 503 and "worker" in response.json()["detail"]
    assert client.get("/clock").json()["worker_alive"] is False
    assert client.get("/alerts").json() == []
    assert client.get("/health").json() == {"status": "ok"}


# ====================================================================== closing and reopening


def test_closing_as_benign_true_positive(game: Game) -> None:
    incident_id = game.start("backup-false-positive-01")
    assert game.act(incident_id, "close_benign_true_positive").status_code == 201
    ticket = game.incident(incident_id)["ticket"]
    assert ticket["classification"] == "benign_true_positive"
    assert ticket["closed_at"] is not None


def test_closed_incident_must_be_reopened(game: Game) -> None:
    incident_id = game.start()
    game.act(incident_id, "close_false_positive")
    assert game.act(incident_id, "block_ip", ATTACKER).status_code == 409

    game.wait(36)  # the attack went on: lateral movement raises a new alert
    (alert,) = game.http.get("/alerts", params={"status": "new"}).json()
    assert (alert["severity"], alert["assignee"]) == ("P2", None)
    assert game.incident(incident_id)["severity"] == "P2"

    detail = game.http.post(f"/incidents/{incident_id}/open").json()
    assert detail["status"] == "in_progress"
    assert detail["ticket"]["classification"] is None
    assert detail["ticket"]["closed_at"] is None
    assert {a["status"] for a in detail["alerts"]} == {"in_progress"}
    assert game.act(incident_id, "disable_account", "deploy").status_code == 201


# ====================================================================== queue and SLA


def test_alert_queue_order_and_filters(game: Game) -> None:
    game.start("backup-false-positive-01")
    game.wait(1)
    incident_id = game.start()
    game.wait(36)
    alerts = game.http.get("/alerts").json()
    assert [a["severity"] for a in alerts] == ["P2", "P3", "P3"]
    assert alerts[1]["sla_due_at"] < alerts[2]["sla_due_at"]
    assert len(game.http.get("/alerts", params={"severity": "P2"}).json()) == 1
    game.http.post(f"/incidents/{incident_id}/open")
    (waiting,) = game.http.get("/alerts", params={"status": "new"}).json()
    assert waiting["rule"].startswith("Large outbound")
    in_progress = game.http.get("/incidents", params={"status": "in_progress"}).json()
    assert [i["id"] for i in in_progress] == [incident_id]


def test_sla_breach_is_recorded_once_and_kept(game: Game) -> None:
    incident_id = game.start()  # P3: 30 minutes to open it
    game.wait(29)
    assert game.incident(incident_id)["alerts"][0]["sla_breached"] is False
    game.wait(1)
    assert game.incident(incident_id)["alerts"][0]["sla_breached"] is True
    detail = game.http.post(f"/incidents/{incident_id}/open").json()
    assert detail["alerts"][0]["sla_breached"] is True


# ====================================================================== live events


def _receive(ws: Any, count: int) -> list[dict[str, Any]]:
    """Read ``count`` events, failing rather than hanging if they don't come."""
    events: list[dict[str, Any]] = []
    reader = threading.Thread(
        target=lambda: events.extend(ws.receive_json() for _ in range(count)), daemon=True
    )
    reader.start()
    reader.join(timeout=10)
    assert len(events) == count, events
    return events


def test_websocket_pushes_alerts_and_sla_events(game: Game) -> None:
    with game.http.websocket_connect("/ws") as ws:
        assert ws.receive_json() == {"type": "ready"}
        incident_id = game.start()
        alert, updated = _receive(ws, 2)
        assert alert["type"] == "alert.new"
        assert alert["data"]["severity"] == "P3"
        assert alert["data"]["incident_id"] == incident_id
        assert updated["type"] == "incident.updated"

        game.wait(23)
        assert game.truth(incident_id)["current_state"] == "persistence"  # moved twice...
        game.wait(8)
        game.worker.step()
        game.http.post(f"/incidents/{incident_id}/open")
        assert [e["type"] for e in _receive(ws, 5)] == [  # ...and no event says so
            "clock.updated", "sla.warning", "clock.updated", "sla.breached", "incident.updated",
        ]  # fmt: skip


def test_changes_made_outside_the_api_are_picked_up(game: Game) -> None:
    incident = game.sim.engine.start(SSH)  # what `sim start` does
    assert game.http.get("/incidents").json() == []
    game.worker.step()
    assert [i["id"] for i in game.http.get("/incidents").json()] == [incident.id]


# ====================================================================== search


def test_search(game: Game) -> None:
    response = game.http.get("/search", params={"q": "user.name:deploy", "last": "1h", "size": 5})
    body = response.json()
    assert (body["total"], body["hits"]) == (3, [{"message": "hello"}])
    span = datetime.fromisoformat(body["end"]) - datetime.fromisoformat(body["start"])
    assert span == timedelta(hours=1)
    query = game.sink.fake.bodies[-1]
    assert query["query"]["bool"]["must"][0]["query_string"]["query"] == "user.name:deploy"
    assert query["size"] == 5


def test_search_range_never_reaches_the_future(game: Game) -> None:
    params = {"from": "2026-01-15T02:00:00Z", "to": "2030-01-01T00:00:00Z"}
    body = game.http.get("/search", params=params).json()
    assert datetime.fromisoformat(body["end"]) == T0


@pytest.mark.parametrize(
    "params",
    [
        {"last": "soon"},
        {"last": "999999999999d"},
        {"from": "2026-01-15T02:00:00Z", "to": "2026-01-15T01:00:00Z"},
        {"from": "2026-01-15T02:00:00"},  # no timezone
        {"offset": "9999"},
        {"size": "0"},
    ],
)
def test_invalid_search(game: Game, params: dict[str, str]) -> None:
    assert game.http.get("/search", params=params).status_code == 422


def test_search_errors(game: Game) -> None:
    cause = {"error": {"root_cause": [{"reason": "Failed to parse query [a:(b]"}]}}
    game.sink.fake.error = RequestError(400, "search_phase_execution_exception", cause)
    response = game.http.get("/search", params={"q": "a:(b"})
    assert response.status_code == 422
    assert response.json()["detail"] == "Failed to parse query [a:(b]"
    for error in (
        NotFoundError(404, "index_not_found_exception", {}),
        OpenSearchConnectionError("N/A", "refused", Exception("refused")),
    ):
        game.sink.fake.error = error
        assert game.http.get("/search").status_code == 503


def test_pivot(game: Game) -> None:
    body = game.http.get("/pivot/host/srv-web-02").json()
    assert body["host"]["criticality"] == "high"
    assert body["total"] == 3
    assert body["hosts"] == []  # the host itself is left out
    assert body["users"] == [{"key": "srv-web-02", "count": 3}]
    assert body["last_seen"] is None
    assert body["interval_seconds"] == 1800  # for the default range, 24 hours
    assert game.sink.fake.bodies[-1]["query"]["bool"]["filter"][0] == {
        "bool": {
            "should": [
                {"term": {"related.hosts": "srv-web-02"}},
                {"term": {"related.ip": "10.10.1.12"}},  # firewall logs don't have the name
            ]
        }
    }
    assert game.http.get("/pivot/host/unknown-host").json()["host"] is None
    assert game.http.get("/pivot/ip/10.10.1.12").json()["host"]["name"] == "srv-web-02"
    assert game.http.get("/pivot/ip/198.51.100.20").json()["external"]["name"] == "offsite-backup"
    assert game.http.get("/pivot/user/a.okafor").json()["user"]["vip"] is True
    assert game.http.get(f"/pivot/ip/{ATTACKER}").json()["host"] is None
    assert game.http.get("/pivot/ip/nope").status_code == 422
    assert game.http.get("/pivot/planet/mars").status_code == 422


# ====================================================================== reference data, admin


def test_reference_data(game: Game) -> None:
    assets = game.http.get("/assets").json()
    assert assets["company"]["name"] == "Halcyon Telecom"
    assert {h["name"] for h in assets["hosts"]} >= {"srv-web-02", "srv-db-01"}
    actions = {a["name"]: a for a in game.http.get("/actions").json()}
    assert actions["collect_forensics"]["duration_seconds"] == 300
    assert actions["block_ip"]["target_type"] == "ip"


def test_trigger(game: Game) -> None:
    assert game.http.post("/admin/incidents", json={}).json() == {"incident_id": "INC-0001"}
    unknown = game.http.post("/admin/incidents", json={"scenario_id": "nope"})
    assert unknown.status_code == 404
    assert {s["id"] for s in game.http.get("/admin/scenarios").json()} >= {SSH}


def test_clock_controls(game: Game) -> None:
    before = game.http.get("/clock").json()
    assert (before["running"], before["worker_alive"]) == (True, True)
    paused = game.http.patch("/admin/clock", json={"running": False}).json()
    assert (paused["running"], paused["worker_alive"]) == (False, True)
    game.real.sleep(5)
    game.worker.step()  # the worker must not restart a clock paused on purpose
    assert game.http.get("/clock").json()["now"] == before["now"]
    resumed = game.http.patch("/admin/clock", json={"running": True, "time_scale": 10}).json()
    assert (resumed["running"], resumed["time_scale"]) == (True, 10)
    assert game.http.patch("/admin/clock", json={"time_scale": 0}).status_code == 422
    assert game.http.patch("/admin/clock", json={"advance": "later"}).status_code == 422


def test_reset_starts_a_new_simulation(game: Game) -> None:
    incident_id = game.start()
    game.http.post(f"/incidents/{incident_id}/notes", json={"text": "old note"})
    assert game.http.post("/admin/reset", json={"confirm": False}).status_code == 422
    assert game.http.post("/admin/reset", json={"confirm": True}).status_code == 204
    assert game.http.get("/incidents").json() == []
    assert game.sink.docs == []

    game.worker.step()
    assert game.sink.docs
    assert game.http.get("/clock").json()["running"] is True
    assert game.start() == incident_id  # numbering restarts...
    assert game.incident(incident_id)["ticket"]["notes"] == []  # ...with a blank ticket


def test_stale_database_is_cleared_after_a_cli_reset(game: Game) -> None:
    incident_id = game.start()
    game.http.post(f"/incidents/{incident_id}/notes", json={"text": "old note"})
    game.sim.store.clear()  # what `sim reset` does: it doesn't know about the database
    game.worker.step()
    assert game.http.get("/incidents").json() == []


def test_hints_come_one_at_a_time_and_cost_nothing(game: Game) -> None:
    incident_id = game.start()
    assert game.incident(incident_id)["hints"]["shown"] == []
    path = f"/incidents/{incident_id}/hints"
    first = game.http.post(path)
    assert first.status_code == 201
    assert len(first.json()["shown"]) == 1
    detail = game.incident(incident_id)
    assert detail["status"] == "in_progress"  # asking for help is working on it
    assert detail["alerts"][0]["status"] == "in_progress"

    for _ in range(first.json()["total"] - 1):
        assert game.http.post(path).status_code == 201
    shown = game.incident(incident_id)["hints"]["shown"]
    assert len(set(shown)) == first.json()["total"]
    assert "srv-web-02" in shown[1] and "{" not in "".join(shown)
    assert game.http.post(path).status_code == 422  # no more
    assert game.truth(incident_id)["score"] == 0

    game.act(incident_id, "close_true_positive")
    assert game.http.post(path).status_code == 409


def test_tables_of_an_older_version_get_new_columns(tmp_path: Path) -> None:
    sessions = make_session_factory(f"sqlite:///{(tmp_path / 'old.db').as_posix()}")
    create_tables(sessions)
    with sessions.begin() as session:
        session.execute(text("ALTER TABLE alerts DROP COLUMN source"))
        session.execute(text("INSERT INTO simulation (id) VALUES ('kept')"))
    create_tables(sessions)
    create_tables(sessions)  # nothing left to do
    with sessions() as session:
        assert session.execute(text("SELECT source FROM alerts")).all() == []
        assert session.execute(text("SELECT id FROM simulation")).scalar() == "kept"
