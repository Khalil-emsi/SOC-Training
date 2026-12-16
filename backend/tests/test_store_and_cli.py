from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import fakeredis
import pytest
from typer.testing import CliRunner

from app import cli
from app.assets.inventory import Inventory, load_inventory
from app.engine.clock import ClockState, ManualClock
from app.engine.schema import Scenario
from app.engine.state_machine import Engine
from app.engine.store import ENGINE_LOCK, IncidentStore, InMemoryStore, RedisStore
from tests.conftest import T0


@pytest.fixture(params=["memory", "redis"])
def store(request: pytest.FixtureRequest) -> IncidentStore:
    if request.param == "memory":
        return InMemoryStore()
    return RedisStore(fakeredis.FakeRedis(decode_responses=True))


def test_store_roundtrip(
    store: IncidentStore, inventory: Inventory, scenarios: dict[str, Scenario]
) -> None:
    clock = ManualClock(T0)
    engine = Engine(scenarios, inventory, store, clock)
    inc = engine.start("ssh-bruteforce-01")
    engine.act(inc.id, "collect_forensics", "srv-web-02", "pending action survives storage")
    clock.advance(timedelta(minutes=5))
    engine.tick()

    loaded = store.get(inc.id)
    assert loaded.actions[0].completed_at == T0 + timedelta(minutes=5)
    assert loaded.timeline == engine.get(inc.id).timeline
    assert store.ids() == [inc.id]
    assert store.next_id() == "INC-0002"

    assert store.load_clock() is None
    state = ClockState(sim=clock.now(), real=clock.now(), time_scale=10, running=True)
    store.save_clock(state)
    assert store.load_clock() == state
    with pytest.raises(KeyError):
        store.get("INC-9999")


def test_store_clear(store: IncidentStore, scenarios: dict[str, Scenario]) -> None:
    Engine(scenarios, load_inventory(), store, ManualClock(T0)).start("ssh-bruteforce-01")
    store.set_meta("k", "v")
    with store.lock(ENGINE_LOCK):  # clearing must not drop the lock being held
        store.clear()
    assert store.ids() == []
    assert store.get_meta("k") is None
    assert store.next_id() == "INC-0001"


def test_store_returns_copies(inventory: Inventory, scenarios: dict[str, Scenario]) -> None:
    store = InMemoryStore()
    engine = Engine(scenarios, inventory, store, ManualClock(T0))
    inc = engine.start("ssh-bruteforce-01")
    inc.score = 999
    assert store.get(inc.id).score == 0


# ====================================================================== CLI

runner = CliRunner()


def test_cli_scenarios_and_validate() -> None:
    result = runner.invoke(cli.app, ["scenarios"])
    assert result.exit_code == 0
    assert "ssh-bruteforce-01" in result.output
    result = runner.invoke(cli.app, ["validate"])
    assert result.exit_code == 0
    assert "3 scenario(s) valid" in result.output


def test_cli_play_session() -> None:
    commands = "\n".join(
        [
            "help",
            "status",
            "advance 13m",
            "act disable_account deploy -- compromised",
            "act kill_sessions deploy -- live session",
            "reveal",
            "timeline all",
            "bogus",
            "act",
            "quit",
        ]
    )
    result = runner.invoke(cli.app, ["play", "ssh-bruteforce-01"], input=commands + "\n")
    assert result.exit_code == 0, result.output
    assert "[P3] Multiple failed SSH logins" in result.output
    assert "Attacker state: contained" in result.output
    assert "Unknown command 'bogus'" in result.output
    assert "usage: act" in result.output


def test_cli_play_writes_logs_file(tmp_path: Path) -> None:
    logs = tmp_path / "logs.jsonl"
    commands = "advance 13m\nsearch user.name:deploy\nquit\n"
    result = runner.invoke(
        cli.app,
        ["play", "ssh-bruteforce-01", "--logs-file", str(logs), "--backfill", "1h", "--seed", "1"],
        input=commands,
    )
    assert result.exit_code == 0, result.output
    assert "background events covering the last 1h" in result.output
    assert "log events written" in result.output
    assert "search needs OpenSearch" in result.output
    docs = [json.loads(line) for line in logs.read_text(encoding="utf-8").splitlines()]
    successes = [
        d for d in docs
        if d["event"]["action"] == "ssh_login" and d["event"]["outcome"] == "success"
        and d.get("source", {}).get("ip") == "185.220.101.14"
    ]  # fmt: skip
    assert len(successes) == 1


def test_cli_play_unknown_scenario() -> None:
    result = runner.invoke(cli.app, ["play", "nope"])
    assert result.exit_code == 1


def test_cli_one_shot_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(
        RedisStore, "from_url", classmethod(lambda cls, url, prefix="soc": cls(fake))
    )

    assert runner.invoke(cli.app, ["start", "ssh-bruteforce-01"]).exit_code == 0
    assert runner.invoke(cli.app, ["advance", "13m"]).exit_code == 0
    for action in ("disable_account", "kill_sessions"):
        result = runner.invoke(
            cli.app, ["act", "INC-0001", action, "--target", "deploy", "--note", "contain"]
        )
        assert result.exit_code == 0, result.output

    result = runner.invoke(cli.app, ["status", "INC-0001", "--reveal"])
    assert "Attacker state: contained" in result.output
    result = runner.invoke(cli.app, ["status"])
    assert "INC-0001" in result.output
    result = runner.invoke(cli.app, ["timeline", "INC-0001"])
    assert "disable_account" in result.output
