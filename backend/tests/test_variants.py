"""The same scenario about other machines, accounts and addresses each time."""

from __future__ import annotations

import random
import re
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest

from app.assets.inventory import Inventory
from app.engine.actions import DEFAULT_TARGET_VARS
from app.engine.clock import ManualClock
from app.engine.incident import Incident
from app.engine.review import review
from app.engine.scenario_loader import check_assets
from app.engine.schema import Outcome, Scenario
from app.engine.state_machine import Engine
from app.engine.store import InMemoryStore
from app.logs.ecs import flatten
from app.logs.generator import incident_events
from app.logs.noise import NoiseGenerator
from tests.conftest import T0, EngineFactory, minimal_scenario

SSH, BACKUP, PHISHING = "ssh-bruteforce-01", "backup-false-positive-01", "phishing-mailbox-01"


@pytest.fixture
def varied(scenarios: dict[str, Scenario], inventory: Inventory, clock: ManualClock) -> Engine:
    return Engine(scenarios, inventory, InMemoryStore(), clock, random.Random(1))


def _every_cast(scenarios: dict[str, Scenario]) -> Iterator[tuple[str, Scenario]]:
    for scenario in scenarios.values():
        for number, assets in enumerate(scenario.casts()):
            yield f"{scenario.id} {number}", scenario.with_assets(assets)


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)


def test_each_scenario_has_several_casts(scenarios: dict[str, Scenario]) -> None:
    assert all(len(s.casts()) >= 3 for s in scenarios.values())


def test_every_cast_gets_to_the_player_without_gaps(scenarios: dict[str, Scenario]) -> None:
    """No placeholder is left, and no text names what differs from one cast to the next."""
    for where, cast in _every_cast(scenarios):
        names = {
            str(assets[key])
            for assets in cast.casts()
            for key in (*DEFAULT_TARGET_VARS.values(), "pivot_host", "service_user", "reporter")
            if key in assets
        }
        for text in _texts(cast.model_dump(mode="json", exclude={"assets", "variants"})):
            shown = cast.resolve(text)
            assert not re.search(r"\{\w+\}", shown), (where, shown)
            written_out = [n for n in names if re.search(rf"\b{re.escape(n)}\b", text)]
            assert not written_out, (where, text, written_out)


def test_incidents_differ(varied: Engine) -> None:
    casts = len(varied.scenarios[SSH].casts())
    incidents = [varied.start(SSH) for _ in range(casts)]
    assert len({i.variant for i in incidents}) == casts  # none twice before all came up
    assert len({i.alerts[0].source for i in incidents}) == casts
    fixed = {"185.220.101.14", "45.155.205.99"}
    assert not fixed & {i.alerts[0].source for i in incidents}

    again = varied.start(SSH)
    (earlier,) = [i for i in incidents if i.variant == again.variant]
    assert again.alerts[0].target == earlier.alerts[0].target
    assert again.alerts[0].source != earlier.alerts[0].source


def test_without_randomness_incidents_are_as_written(engine: Engine) -> None:
    for _ in range(3):
        assert engine.start(SSH).alerts[0].source == "185.220.101.14"


def test_incidents_from_before_there_were_variants_still_work(
    engine: Engine, clock: ManualClock
) -> None:
    old = engine.start(SSH)
    stored = old.model_dump(mode="json", exclude={"variant", "assets"})
    engine.store.save(Incident.model_validate(stored))
    clock.advance(timedelta(minutes=13))
    engine.act(old.id, "disable_account", "deploy", "stolen")
    engine.act(old.id, "kill_sessions", "deploy", "stolen")
    assert engine.get(old.id).outcome is Outcome.SUCCESS


def test_every_ssh_cast_can_be_solved(varied: Engine, clock: ManualClock) -> None:
    for _ in varied.scenarios[SSH].casts():
        incident = varied.start(SSH)
        assets = varied.scenario_of(incident).variables()
        clock.advance(timedelta(minutes=13))
        varied.tick()
        for action in ("disable_account", "kill_sessions"):
            varied.act(incident.id, action, assets["compromised_user"], "stolen account")
        varied.act(incident.id, "close_true_positive", note="the attacker is out")
        incident = varied.get(incident.id)
        result = review(incident, varied.scenario_of(incident))
        assert result is not None and result.verdict == "right"
        assert assets["target_host"] in result.why

        start = incident.started_at
        events = [
            flatten(e.doc)
            for e in incident_events(
                incident,
                varied.scenario_of(incident),
                varied.inventory,
                start,
                start + timedelta(minutes=13),
                random.Random(0),
            )
        ]
        assert {e["source.ip"] for e in events} == {incident.alerts[0].source}
        assert {e["host.name"] for e in events} == {assets["target_host"]}


def test_each_harmless_transfer_also_runs_on_other_days(
    scenarios: dict[str, Scenario], engine: Engine, inventory: Inventory
) -> None:
    """Comparing with the day before is how the analyst finds out that this is normal."""
    noise = NoiseGenerator(inventory, random.Random(0))
    usual = [flatten(d) for job in noise.daily_jobs for d in job.emit(noise, T0)]

    def jobs(docs: list[dict[str, Any]]) -> set[tuple[str, str, str]]:
        return {
            (d["host.name"], d["user.name"], d["process.command_line"])
            for d in docs
            if d["event.action"] == "cron_job_started"
        }

    def gigabytes(docs: list[dict[str, Any]], address: str) -> float:
        sent = [int(d["source.bytes"]) for d in docs if d.get("destination.ip") == address]
        return sum(sent) / 1e9

    known = {str(e.address) for e in inventory.known_external}
    for assets in scenarios[BACKUP].casts():
        cast = scenarios[BACKUP].with_assets(assets)
        own = Engine({BACKUP: cast}, inventory, InMemoryStore(), ManualClock(T0)).start(BACKUP)
        docs = [
            flatten(e.doc)
            for e in incident_events(
                own, cast, inventory, T0, T0 + timedelta(minutes=40), random.Random(0)
            )
        ]
        address = cast.variables()["destination_ip"]
        assert address in known
        assert jobs(docs) <= jobs(usual)
        assert 0.5 * gigabytes(usual, address) < gigabytes(docs, address)
        assert gigabytes(docs, address) < 2 * gigabytes(usual, address)


def test_variants_are_checked(inventory: Inventory) -> None:
    for variant, problem in (
        ({"unknown": "x"}, "isn't in 'assets'"),
        ({"attacker_ips": "192.0.2.1"}, "not as a list"),
    ):
        with pytest.raises(ValueError, match=problem):
            Scenario.model_validate(minimal_scenario(variants=[variant]))
    scenario = Scenario.model_validate(minimal_scenario(variants=[{"target_host": "srv-nope"}]))
    assert check_assets(scenario, inventory) == []
    assert check_assets(scenario.with_assets(scenario.casts()[1]), inventory)


def test_events_before_and_after_a_stage_begins(make_engine: EngineFactory) -> None:
    data = minimal_scenario()
    ssh = {"host": "{target_host}", "src_ip": "{attacker_ip}"}
    data["states"]["a"]["emits"] = [
        {"template": "ssh_auth_failed", "before": "6m", "vars": {**ssh, "user": "early"}},
        {"template": "ssh_auth_failed", "after": "3m", "vars": {**ssh, "user": "late"}},
        {"template": "ssh_auth_failed", "after": "11m", "vars": {**ssh, "user": "never"}},
    ]
    engine = make_engine({"test-scenario": Scenario.model_validate(data)})
    incident = engine.start("test-scenario")
    assert isinstance(engine.clock, ManualClock)
    engine.clock.advance(timedelta(minutes=15))  # state a lasts 10 minutes
    engine.tick()
    at = {
        d["user.name"]: d["@timestamp"][11:16]
        for minute in range(15)  # written a minute at a time, and each event only once
        for e in incident_events(
            engine.get(incident.id),
            engine.scenario_of(incident),
            engine.inventory,
            T0 + timedelta(minutes=minute),
            T0 + timedelta(minutes=minute + 1),
            random.Random(0),
        )
        if (d := flatten(e.doc))
    }
    assert at == {"early": "02:54", "late": "03:03"}

    data["states"]["a"]["emits"] = [
        {"template": "ssh_auth_failed", "after": "3m", "rate": "1/min", "vars": ssh}
    ]
    with pytest.raises(ValueError, match="single events"):
        Scenario.model_validate(data)
