"""Scenario schema: each broken scenario must fail with a clear message."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import time, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from app.assets.inventory import Inventory
from app.engine.scenario_loader import ScenarioError, load_scenario, load_scenarios
from app.engine.schema import Effect, Scenario
from tests.conftest import minimal_scenario


def test_minimal_scenario_is_valid() -> None:
    sc = Scenario.model_validate(minimal_scenario())
    assert sc.states["a"].escalate_after == timedelta(minutes=10)
    assert sc.window == (time(0, 0), time(23, 59))


def test_single_rule_shorthand_becomes_list() -> None:
    data = minimal_scenario()
    data["states"]["a"]["actions"] = {"block_ip": {"effect": "attacker_rotates_ip", "score": 1}}
    sc = Scenario.model_validate(data)
    (rule,) = sc.states["a"].actions["block_ip"]
    assert rule.effect is Effect.ATTACKER_ROTATES_IP


Mutator = Callable[[dict[str, Any]], object]


def _break(mutate: Mutator) -> dict[str, Any]:
    data = minimal_scenario()
    mutate(data)
    return data


BROKEN: list[tuple[str, Mutator, str]] = [
    ("unknown initial state", lambda d: d.update(initial_state="nope"), "initial_state 'nope'"),
    ("dangling next", lambda d: d["states"]["a"].update(next="nope"), "next 'nope'"),
    (
        "escalate without next",
        lambda d: d["states"]["a"].pop("next"),
        "'escalate_after' and 'next' must be set together",
    ),
    ("bad duration", lambda d: d["states"]["a"].update(escalate_after="soon"), "invalid duration"),
    ("bad severity", lambda d: d.update(severity="P9"), "severity"),
    ("bad mitre id", lambda d: d.update(mitre=["T110"]), "mitre"),
    ("bad window", lambda d: d.update(start_window="25:00-26:00"), "start_window"),
    ("typo in field", lambda d: d["states"]["a"].update(escalte_after="5m"), "escalte_after"),
    (
        "unknown action",
        lambda d: d["states"]["a"].update(actions={"nuke_host": {}}),
        "unknown action in 'nuke_host'",
    ),
    (
        "unknown effect",
        lambda d: d["states"]["a"].update(actions={"block_ip": {"effect": "explode"}}),
        "effect",
    ),
    (
        "unknown variable",
        lambda d: d["states"]["a"].update(
            emits=[{"template": "x", "vars": {"host": "{missing_var}"}}]
        ),
        "unknown variable {missing_var}",
    ),
    (
        "alert about nothing",
        lambda d: d["states"]["a"].update(alert={"rule": "Something", "severity": "P3"}),
        "an alert needs a 'source', a 'target' or a 'user'",
    ),
    (
        "alert with unknown variable",
        lambda d: d["states"]["a"]["alert"].update(source="{missing_var}"),
        "unknown variable {missing_var}",
    ),
    (
        "hint with unknown variable",
        lambda d: d.update(hints=["Look at {missing_var}"]),
        "unknown variable {missing_var}",
    ),
    ("no answer", lambda d: d.pop("answer"), "answer"),
    (
        "answer that contradicts the category",
        lambda d: d["answer"].update(classification="false_positive"),
        "false_positive doesn't fit category true_positive",
    ),
    (
        "playbook with unknown variable",
        lambda d: d.update(playbook=[{"do": "Look", "why": "{missing_var}"}]),
        "unknown variable {missing_var}",
    ),
    (
        "playbook with unknown action",
        lambda d: d.update(playbook=[{"do": "x", "why": "y", "action": "nuke_host"}]),
        "unknown action in 'nuke_host'",
    ),
    (
        "playbook with unknown state",
        lambda d: d.update(playbook=[{"do": "x", "why": "y", "if_reached": "nope"}]),
        "if_reached 'nope' is not a state",
    ),
    (
        "reveals without items",
        lambda d: d["states"]["a"].update(actions={"collect_forensics": {"effect": "reveals"}}),
        "needs a non-empty 'reveals' list",
    ),
    (
        "contained without terminal",
        lambda d: (
            d["terminal_states"].pop("contained"),
            d["states"]["a"].update(actions={"isolate_host": {"effect": "contained"}}),
        ),
        "no 'contained' terminal state",
    ),
    (
        "rotation without attacker ips",
        lambda d: (
            d["assets"].pop("attacker_ips"),
            d["states"]["a"].update(
                actions={"block_ip": {"target": "192.0.2.9", "effect": "attacker_rotates_ip"}}
            ),
        ),
        "needs assets.attacker_ips",
    ),
    (
        "untargeted rule with nothing to infer",
        lambda d: d["states"]["a"].update(actions={"block_domain": {"effect": "contained"}}),
        "no assets.malicious_domain to infer it from",
    ),
    (
        "delayed to unknown state",
        lambda d: d["states"]["a"].update(
            actions={
                "reimage_host": {
                    "effect": "evidence_lost",
                    "delayed": {"after": "2h", "trigger_scenario_state": "nope"},
                }
            }
        ),
        "delayed state 'nope'",
    ),
    (
        "condition on unknown hidden var",
        lambda d: d["states"]["a"].update(
            actions={"isolate_host": {"when": {"persistance_found": True}, "effect": "contained"}}
        ),
        "'persistance_found', which nothing sets",
    ),
    (
        "compound action with target",
        lambda d: d["states"]["a"].update(
            actions={"disable_account+kill_sessions": {"target": "deploy", "effect": "contained"}}
        ),
        "cannot set a single 'target'",
    ),
]


@pytest.mark.parametrize(
    ("mutate", "message"), [(m, msg) for _, m, msg in BROKEN], ids=[name for name, _, _ in BROKEN]
)
def test_broken_scenarios_rejected(mutate: Mutator, message: str) -> None:
    with pytest.raises(ValidationError) as exc:
        Scenario.model_validate(_break(mutate))
    assert message in str(exc.value)


# ---------------------------------------------------------------- loader


def _write(path: Path, data: object) -> Path:
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_loader_checks_inventory(tmp_path: Path, inventory: Inventory) -> None:
    data = minimal_scenario()
    data["assets"]["target_host"] = "srv-nope-99"
    data["assets"]["compromised_user"] = "mallory"
    path = _write(tmp_path / "s.yaml", data)
    load_scenario(path)  # fine without an inventory
    with pytest.raises(ScenarioError) as exc:
        load_scenario(path, inventory)
    assert "unknown host 'srv-nope-99'" in str(exc.value)
    assert "unknown user 'mallory'" in str(exc.value)


def test_loader_checks_what_alerts_name(tmp_path: Path, inventory: Inventory) -> None:
    data = minimal_scenario()
    alert = data["states"]["a"]["alert"]
    alert.update(source="192.0.2.1", target="srv-nope-99", user="mallory")
    with pytest.raises(ScenarioError) as exc:
        load_scenario(_write(tmp_path / "s.yaml", data), inventory)
    assert "alert target: unknown host or IP 'srv-nope-99'" in str(exc.value)
    assert "alert user: unknown user 'mallory'" in str(exc.value)
    assert "192.0.2.1" not in str(exc.value)


def test_loader_checks_emit_templates(tmp_path: Path, inventory: Inventory) -> None:
    data = minimal_scenario()
    data["states"]["a"]["emits"] = [
        {"template": "no_such_template", "vars": {}},
        {"template": "ssh_auth_failed", "vars": {"host": "{target_host}"}},  # no src_ip
    ]
    path = _write(tmp_path / "s.yaml", data)
    with pytest.raises(ScenarioError) as exc:
        load_scenario(path, inventory)
    assert "unknown template 'no_such_template'" in str(exc.value)
    assert "missing variable 'src_ip'" in str(exc.value)


def test_loader_reports_file_name(tmp_path: Path) -> None:
    path = _write(tmp_path / "broken.yaml", minimal_scenario(initial_state="nope"))
    with pytest.raises(ScenarioError, match=r"^broken\.yaml: .*initial_state"):
        load_scenario(path)


def test_loader_rejects_invalid_yaml(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("id: [unclosed", encoding="utf-8")
    with pytest.raises(ScenarioError, match="invalid YAML"):
        load_scenario(path)
    path.write_text("- just a list", encoding="utf-8")
    with pytest.raises(ScenarioError, match="top level must be a mapping"):
        load_scenario(path)


def test_loader_rejects_duplicate_ids(tmp_path: Path) -> None:
    _write(tmp_path / "one.yaml", minimal_scenario())
    _write(tmp_path / "two.yml", minimal_scenario())
    with pytest.raises(ScenarioError, match="duplicate scenario id"):
        load_scenarios(tmp_path)


def test_new_scenario_needs_no_code(tmp_path: Path, inventory: Inventory) -> None:
    """Acceptance: dropping a YAML file in the directory is enough."""
    _write(tmp_path / "new.yaml", minimal_scenario(id="brand-new-01"))
    assert "brand-new-01" in load_scenarios(tmp_path, inventory)


def test_shipped_scenarios_load(scenarios: dict[str, Scenario]) -> None:
    assert {"ssh-bruteforce-01", "backup-false-positive-01"} <= set(scenarios)


def test_terminal_states_can_only_clean_up() -> None:
    def scenario(rule: Mapping[str, object]) -> Scenario:
        contained = {"outcome": "success", "actions": {"reimage_host": rule}}
        breach = {"outcome": "breach"}
        return Scenario.model_validate(
            minimal_scenario(terminal_states={"contained": contained, "breach": breach})
        )

    scenario({"effect": "evidence_lost", "sets": {"clean": True}})
    for rule in (
        {"effect": "contained"},
        {"delayed": {"after": "1h", "trigger_scenario_state": "a"}},
    ):
        with pytest.raises(ValidationError, match="the attack is over"):
            scenario(rule)
    with pytest.raises(ValidationError, match=r"terminal state 'contained'.*nothing sets"):
        scenario({"when": {"never_set": True}})
    with pytest.raises(ValidationError, match=r"unknown variable \{nope\}"):
        scenario({"message": {"sender": "IT manager", "text": "{nope} is down"}})
