from __future__ import annotations

import random
import statistics
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from app.assets.addresses import random_public_ip, random_public_ips
from app.assets.inventory import Inventory
from app.logs.ecs import flatten
from app.logs.mapping import mapped_fields
from app.logs.noise import (
    NoiseGenerator,
    office_curve,
    poisson,
    public_curve,
)

PARIS = ZoneInfo("Europe/Paris")
WEDNESDAY_10H = datetime(2026, 1, 14, 10, 0, tzinfo=PARIS)
WEDNESDAY_03H = datetime(2026, 1, 14, 3, 0, tzinfo=PARIS)
SATURDAY_10H = datetime(2026, 1, 17, 10, 0, tzinfo=PARIS)


def _hour(inventory: Inventory, start: datetime, seed: int = 1) -> list[dict[str, object]]:
    gen = NoiseGenerator(inventory, random.Random(seed))
    return [flatten(d) for d in gen.generate(start, start + timedelta(hours=1))]


def test_working_hours_are_busier_than_night(inventory: Inventory) -> None:
    day = _hour(inventory, WEDNESDAY_10H)
    night = _hour(inventory, WEDNESDAY_03H)
    weekend = _hour(inventory, SATURDAY_10H)
    assert len(day) > 3 * len(night)
    assert len(day) > 2 * len(weekend)
    logons = [d for d in day if d.get("winlog.event_id") == "4624"]
    night_logons = [d for d in night if d.get("winlog.event_id") == "4624"]
    assert len(logons) > 10 * max(1, len(night_logons))


def test_noise_is_deterministic_with_a_seed(inventory: Inventory) -> None:
    assert _hour(inventory, WEDNESDAY_10H, seed=7) == _hour(inventory, WEDNESDAY_10H, seed=7)


def test_noise_fields_are_mapped(inventory: Inventory) -> None:
    fields = set().union(*(d.keys() for d in _hour(inventory, WEDNESDAY_10H)))
    assert fields <= mapped_fields()


def test_noise_uses_inventory_and_starts_in_window(inventory: Inventory) -> None:
    docs = _hour(inventory, WEDNESDAY_10H)
    hosts = {d["host.name"] for d in docs if "host.name" in d}  # the cloud has no hosts
    assert hosts <= set(inventory.hosts_by_name)
    start = WEDNESDAY_10H.astimezone(UTC).isoformat()[:19]
    assert min(str(d["@timestamp"]) for d in docs) >= start


def test_noise_contains_lookalikes(inventory: Inventory) -> None:
    """Benign activity that resembles the attacks: the analyst must tell them apart."""
    gen = NoiseGenerator(inventory, random.Random(3))
    docs = [flatten(d) for d in gen.generate(WEDNESDAY_10H, WEDNESDAY_10H + timedelta(hours=8))]
    logins = [d for d in docs if d.get("event.action") == "ssh_login"]
    scans = [d for d in logins if d["event.outcome"] == "failure"]
    assert {d["host.name"] for d in scans} == {
        "srv-web-01", "srv-web-02", "srv-sftp-01", "srv-help-01",
    }  # fmt: skip
    deploys = [d for d in logins if d["event.outcome"] == "success" and d["user.name"] == "deploy"]
    assert deploys and all(d["source.ip"] == "203.0.113.10" for d in deploys)
    assert any(d.get("winlog.event_id") == "4625" for d in docs)


def test_nightly_backup_runs_at_two(inventory: Inventory) -> None:
    gen = NoiseGenerator(inventory, random.Random(1))
    start = datetime(2026, 1, 14, 1, 0, tzinfo=PARIS)
    docs = [flatten(d) for d in gen.generate(start, start + timedelta(hours=2))]
    cron = [d for d in docs if d.get("user.name") == "svc_backup"]
    assert len(cron) == 1
    assert cron[0]["@timestamp"] == "2026-01-14T01:00:00.000Z"  # 02:00 Paris = 01:00 UTC
    flows = [d for d in docs if d.get("destination.ip") == "198.51.100.20"]
    assert len(flows) == 40
    assert sum(int(str(f["source.bytes"])) for f in flows) > 20_000_000_000

    gen2 = NoiseGenerator(inventory, random.Random(1))
    later = datetime(2026, 1, 14, 3, 0, tzinfo=PARIS)
    assert not any(
        flatten(d).get("user.name") == "svc_backup"
        for d in gen2.generate(later, later + timedelta(hours=1))
    )


def test_curves() -> None:
    assert office_curve(WEDNESDAY_10H) == 1.0
    assert office_curve(WEDNESDAY_03H) < 0.1
    assert office_curve(SATURDAY_10H) < 0.1
    assert public_curve(datetime(2026, 1, 14, 16, 0, tzinfo=PARIS)) > 0.99
    assert public_curve(datetime(2026, 1, 14, 4, 0, tzinfo=PARIS)) < 0.36


def test_poisson_mean() -> None:
    rng = random.Random(0)
    for lam in (0.5, 4.0, 200.0):
        samples = [poisson(rng, lam) for _ in range(4000)]
        assert abs(statistics.mean(samples) - lam) < 0.1 * lam + 0.05
    assert poisson(rng, 0) == 0


def test_random_public_ip_avoids_private_ranges() -> None:
    rng = random.Random(0)
    for _ in range(500):
        first = int(random_public_ip(rng).split(".")[0])
        assert first not in (10, 127, 172, 192, 0) and first < 224
    assert len(set(random_public_ips(rng, 5))) == 5


def test_staff_use_email_from_france(inventory: Inventory) -> None:
    """What an attacker's sign-in is compared with."""
    docs = _hour(inventory, WEDNESDAY_10H)
    signins = [d for d in docs if d.get("event.action") == "cloud_signin"]
    assert signins and {d["source.geo.country_name"] for d in signins} == {"France"}
    assert len({d["source.ip"] for d in signins}) > 1  # the office, and homes
    assert {d["email.direction"] for d in docs if "email.direction" in d} == {"inbound", "internal"}
