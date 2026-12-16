from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

import pytest

from app.assets.inventory import Inventory, load_inventory
from app.engine.clock import ManualClock
from app.engine.scenario_loader import load_scenarios
from app.engine.schema import Scenario
from app.engine.state_machine import Engine
from app.engine.store import InMemoryStore

T0 = datetime(2026, 1, 15, 3, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _isolated_from_the_real_simulation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a developer's environment point the tests at their running simulation."""
    for name in ("REDIS_URL", "OPENSEARCH_URL", "DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(scope="session")
def inventory() -> Inventory:
    return load_inventory()


@pytest.fixture(scope="session")
def scenarios(inventory: Inventory) -> dict[str, Scenario]:
    return load_scenarios(inventory=inventory)


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock(T0)


EngineFactory = Callable[[Mapping[str, Scenario]], Engine]


@pytest.fixture
def make_engine(inventory: Inventory, clock: ManualClock) -> EngineFactory:
    def factory(scenarios: Mapping[str, Scenario]) -> Engine:
        return Engine(scenarios, inventory, InMemoryStore(), clock)

    return factory


@pytest.fixture
def engine(make_engine: EngineFactory, scenarios: dict[str, Scenario]) -> Engine:
    """Engine loaded with the real scenarios from ./scenarios."""
    return make_engine(scenarios)


def minimal_scenario(**overrides: Any) -> dict[str, Any]:
    """A small valid scenario dict for engine and schema tests: a -> b -> breach."""
    data: dict[str, Any] = {
        "id": "test-scenario",
        "name": "Test scenario",
        "category": "true_positive",
        "severity": "P2",
        "assets": {
            "target_host": "srv-web-02",
            "compromised_user": "deploy",
            "attacker_ips": ["192.0.2.1", "192.0.2.2"],
        },
        "initial_state": "a",
        "states": {
            "a": {
                "description": "stage a",
                "alert": {
                    "rule": "Stage A alert",
                    "severity": "P3",
                    "target": "{target_host}",
                },
                "escalate_after": "10m",
                "next": "b",
                "actions": {},
            },
            "b": {
                "description": "stage b",
                "damage": 30,
                "escalate_after": "10m",
                "next": "breach",
                "actions": {},
            },
            "breach": {"description": "game over", "damage": 90},
        },
        "terminal_states": {
            "contained": {"outcome": "success"},
            "breach": {"outcome": "breach", "damage": 90},
        },
        "answer": {"classification": "true_positive", "why": "It was an attack."},
    }
    data.update(overrides)
    return data


def with_actions(state: str, actions: dict[str, Any], **overrides: Any) -> Scenario:
    data = minimal_scenario(**overrides)
    data["states"][state]["actions"] = actions
    return Scenario.model_validate(data)
