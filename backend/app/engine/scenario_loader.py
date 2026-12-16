"""Load scenario YAML files into validated :class:`Scenario` models.

Beyond the schema checks in :mod:`app.engine.schema`, the loader checks scenario assets
against the inventory, by naming convention:

- keys ending in ``_host`` / ``_hosts`` must name inventory hosts;
- keys ending in ``_user`` / ``_users`` must name inventory users.

The host, IP or user an alert names must exist as well, so that it can be looked up. All of
this goes for each variant of the scenario too.
"""

from __future__ import annotations

import os
import random
from datetime import UTC, datetime
from pathlib import Path

import yaml
from pydantic import ValidationError

from app.assets.inventory import Inventory, is_ip
from app.engine.schema import Scenario

REPO_ROOT = Path(__file__).resolve().parents[3]


class ScenarioError(ValueError):
    """A scenario file failed to load or validate."""

    def __init__(self, path: Path, message: str) -> None:
        super().__init__(f"{path.name}: {message}")
        self.path = path


def default_scenarios_dir() -> Path:
    return Path(os.environ.get("SOC_SCENARIOS_DIR", REPO_ROOT / "scenarios"))


def load_scenario(path: Path, inventory: Inventory | None = None) -> Scenario:
    try:
        with path.open(encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        raise ScenarioError(path, f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ScenarioError(path, "top level must be a mapping")

    try:
        scenario = Scenario.model_validate(raw)
    except ValidationError as exc:
        raise ScenarioError(path, _format_validation_error(exc)) from exc

    if inventory is not None:
        problems = []
        for number, assets in enumerate(scenario.casts()):
            cast = scenario.with_assets(assets)
            found = [
                *check_assets(cast, inventory),
                *check_alerts(cast, inventory),
                *check_templates(cast, inventory),
            ]
            problems += [f"variant {number}: {p}" if number else p for p in found]
        if problems:
            raise ScenarioError(path, "; ".join(problems))
    return scenario


def load_scenarios(
    directory: Path | None = None, inventory: Inventory | None = None
) -> dict[str, Scenario]:
    """Load every ``*.yaml`` / ``*.yml`` file in ``directory``, keyed by scenario id."""
    directory = directory or default_scenarios_dir()
    scenarios: dict[str, Scenario] = {}
    paths = sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")])
    for path in paths:
        scenario = load_scenario(path, inventory)
        if scenario.id in scenarios:
            raise ScenarioError(path, f"duplicate scenario id {scenario.id!r}")
        scenarios[scenario.id] = scenario
    return scenarios


def check_assets(scenario: Scenario, inventory: Inventory) -> list[str]:
    problems: list[str] = []
    for key, value in scenario.assets.items():
        values = value if isinstance(value, list) else [value]
        if key.endswith(("_host", "_hosts")):
            problems += [
                f"assets.{key}: unknown host {v!r}"
                for v in values
                if v not in inventory.hosts_by_name
            ]
        elif key.endswith(("_user", "_users")):
            problems += [
                f"assets.{key}: unknown user {v!r}"
                for v in values
                if v not in inventory.users_by_name
            ]
    return problems


def check_alerts(scenario: Scenario, inventory: Inventory) -> list[str]:
    problems: list[str] = []
    for sname, state in scenario.states.items():
        for role, text in (state.alert.entities if state.alert else {}).items():
            value = scenario.resolve(text)
            if role == "user":
                known = value in inventory.users_by_name
            else:
                known = value in inventory.hosts_by_name or is_ip(value)
            if not known:
                kind = "user" if role == "user" else "host or IP"
                problems.append(f"state {sname!r} alert {role}: unknown {kind} {value!r}")
    return problems


def check_templates(scenario: Scenario, inventory: Inventory) -> list[str]:
    """Trial-render every emit, so unknown templates or missing variables fail at load."""
    # Imported here: the log package depends on the engine, not the other way round.
    from app.logs.templates import EventContext, TemplateError, render

    problems: list[str] = []
    ctx_time = datetime(2026, 1, 1, tzinfo=UTC)
    for sname, state in scenario.states.items():
        for emit in state.emits:
            variables = {k: scenario.resolve(v) for k, v in emit.vars.items()}
            ctx = EventContext(ctx_time, inventory, random.Random(0), variables)
            try:
                render(emit.template, ctx)
            except (TemplateError, ValueError) as exc:
                problems.append(f"state {sname!r} emit {emit.template!r}: {exc}")
    return problems


def _format_validation_error(exc: ValidationError) -> str:
    lines = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"])
        msg = err["msg"].removeprefix("Value error, ")
        lines.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(lines)
