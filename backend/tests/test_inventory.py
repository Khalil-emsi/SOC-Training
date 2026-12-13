from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from app.assets.inventory import (
    DEFAULT_INVENTORY_PATH,
    Criticality,
    Inventory,
    load_inventory,
)


@pytest.fixture(scope="module")
def inventory() -> Inventory:
    return load_inventory()


@pytest.fixture
def raw() -> dict[str, Any]:
    with DEFAULT_INVENTORY_PATH.open(encoding="utf-8") as fh:
        data: dict[str, Any] = yaml.safe_load(fh)
    return data


def test_default_inventory_loads(inventory: Inventory) -> None:
    assert inventory.company.domain == "halcyon.example"
    assert len(inventory.hosts) >= 15
    assert len(inventory.users) >= 15


def test_assets_referenced_by_spec_scenarios_exist(inventory: Inventory) -> None:
    # ssh-bruteforce-01 targets srv-web-02 with the 'deploy' account.
    assert inventory.host("srv-web-02").internet_facing
    assert inventory.user("deploy").service_account
    # Spec example: srv-db-01 is the critical production DB.
    assert inventory.host("srv-db-01").criticality is Criticality.CRITICAL
    # Backup false positive needs the backup server and its offsite target.
    assert inventory.host("srv-backup-01")
    assert any(e.name == "offsite-backup" for e in inventory.known_external)


def test_lookup_helpers(inventory: Inventory) -> None:
    ceo = inventory.user("a.okafor")
    assert ceo.vip
    ws = inventory.workstation_of("a.okafor")
    assert ws is not None and ws.name == "ws-ceo-01"
    assert inventory.workstation_of("deploy") is None
    with pytest.raises(KeyError, match="unknown host"):
        inventory.host("does-not-exist")


def test_duplicate_host_names_rejected(raw: dict[str, Any]) -> None:
    dup = dict(raw["hosts"][1])
    dup["ip"] = "10.10.1.99"
    raw["hosts"].append(dup)
    with pytest.raises(ValidationError, match="duplicate host name"):
        Inventory.model_validate(raw)


def test_duplicate_ips_rejected(raw: dict[str, Any]) -> None:
    raw["hosts"][2]["ip"] = raw["hosts"][1]["ip"]
    with pytest.raises(ValidationError, match="duplicate host ip"):
        Inventory.model_validate(raw)


def test_unknown_owner_rejected(raw: dict[str, Any]) -> None:
    raw["hosts"][-1]["owner"] = "ghost"
    with pytest.raises(ValidationError, match="unknown owner"):
        Inventory.model_validate(raw)


def test_ip_outside_networks_rejected(raw: dict[str, Any]) -> None:
    raw["hosts"][0]["ip"] = "192.168.50.5"
    with pytest.raises(ValidationError, match="outside every network"):
        Inventory.model_validate(raw)


def test_unknown_fields_rejected(raw: dict[str, Any]) -> None:
    raw["hosts"][0]["critcality"] = "high"  # typo must not be silently ignored
    with pytest.raises(ValidationError):
        Inventory.model_validate(raw)


def test_load_inventory_from_custom_path(tmp_path: Path, raw: dict[str, Any]) -> None:
    raw["company"]["name"] = "Test Corp"
    path = tmp_path / "inv.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    assert load_inventory(path).company.name == "Test Corp"
