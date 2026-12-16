"""Incident events from activity segments, and the log pump."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from app.engine.clock import ManualClock
from app.engine.schema import Scenario
from app.engine.state_machine import Engine
from app.engine.units import parse_duration
from app.logs.ecs import flatten, timestamp
from app.logs.generator import LogPump, incident_events
from app.logs.mapping import index_body
from app.logs.sinks import (
    JsonlSink,
    ListSink,
    LogsUnavailableError,
    OpenSearchSink,
    PivotField,
    QuerySyntaxError,
    bucket_seconds,
)
from tests.conftest import T0, EngineFactory, minimal_scenario


class _NoNoise:
    """Noise generator stand-in, so tests only see incident events."""

    def generate(self, start: datetime, end: datetime) -> list[dict[str, Any]]:
        return []


def _events(
    engine: Engine, incident_id: str, start: datetime, end: datetime, seed: int = 0
) -> list[dict[str, Any]]:
    inc = engine.get(incident_id)
    events = incident_events(
        inc, engine.scenario_of(inc), engine.inventory, start, end, random.Random(seed)
    )
    assert all(e.incident_id == incident_id for e in events)
    return [flatten(e.doc) for e in events]


def _by_template(docs: list[dict[str, Any]], action: str, outcome: str) -> list[dict[str, Any]]:
    return [d for d in docs if d["event.action"] == action and d["event.outcome"] == outcome]


# ====================================================================== incident events


def test_bruteforce_rate(engine: Engine, clock: ManualClock) -> None:
    inc = engine.start("ssh-bruteforce-01")
    clock.advance(timedelta(minutes=10))
    engine.tick()
    docs = _events(engine, inc.id, T0, T0 + timedelta(minutes=10))
    failures = _by_template(docs, "ssh_login", "failure")
    assert 3700 < len(failures) < 4300  # 400/min for 10 minutes
    assert {d["source.ip"] for d in failures} == {"185.220.101.14"}
    assert {d["host.name"] for d in failures} == {"srv-web-02"}
    assert all(T0.isoformat()[:16] <= d["@timestamp"] for d in failures)


def test_one_shot_emits_fire_once_across_windows(engine: Engine, clock: ManualClock) -> None:
    inc = engine.start("ssh-bruteforce-01")
    clock.advance(timedelta(minutes=20))
    engine.tick()  # initial_access entered at T+12m
    successes = []
    for minute in range(20):  # pump in 1-minute windows
        start = T0 + timedelta(minutes=minute)
        docs = _events(engine, inc.id, start, start + timedelta(minutes=1), seed=minute)
        successes += _by_template(docs, "ssh_login", "success")
    assert len(successes) == 1
    assert successes[0]["user.name"] == "deploy"
    assert successes[0]["@timestamp"].startswith(
        (T0 + timedelta(minutes=12)).strftime("%Y-%m-%dT%H:%M")
    )


def test_rotation_changes_source_ip(engine: Engine, clock: ManualClock) -> None:
    inc = engine.start("ssh-bruteforce-01")
    clock.advance(timedelta(minutes=2))
    engine.act(inc.id, "block_ip", "185.220.101.14", "block")
    clock.advance(timedelta(minutes=2))
    docs = _events(engine, inc.id, T0, T0 + timedelta(minutes=4))
    before = [d for d in docs if d["@timestamp"] < (T0 + timedelta(minutes=2)).isoformat()[:19]]
    after = [d for d in docs if d["@timestamp"] >= (T0 + timedelta(minutes=2)).isoformat()[:19]]
    assert {d["source.ip"] for d in before} == {"185.220.101.14"}
    assert {d["source.ip"] for d in after} == {"45.155.205.99"}


def test_containment_stops_events(engine: Engine, clock: ManualClock) -> None:
    inc = engine.start("ssh-bruteforce-01")
    clock.advance(timedelta(minutes=3))
    engine.act(inc.id, "disable_account", "deploy", "contain")
    clock.advance(timedelta(minutes=30))
    engine.tick()
    assert _events(engine, inc.id, T0 + timedelta(minutes=3), T0 + timedelta(minutes=30)) == []


def test_quiet_attacker_is_quieter(make_engine: EngineFactory, clock: ManualClock) -> None:
    data = minimal_scenario()
    data["states"]["a"].update(
        escalate_after="2h",
        emits=[{"template": "ssh_auth_failed", "rate": "100/min",
                "vars": {"host": "{target_host}", "src_ip": "{attacker_ip}"}}],
        actions={"block_ip": {"effect": "attacker_goes_quiet"}},
    )  # fmt: skip
    engine = make_engine({"test-scenario": Scenario.model_validate(data)})
    inc = engine.start("test-scenario")
    clock.advance(timedelta(minutes=10))
    engine.act(inc.id, "block_ip", "192.0.2.1", "block")
    loud = _events(engine, inc.id, T0, T0 + timedelta(minutes=10))
    quiet = _events(engine, inc.id, T0 + timedelta(minutes=10), T0 + timedelta(minutes=20))
    assert 800 < len(loud) < 1200
    assert 120 < len(quiet) < 280


def test_breach_keeps_emitting_for_a_while(engine: Engine, clock: ManualClock) -> None:
    inc = engine.start("ssh-bruteforce-01")
    clock.advance(timedelta(minutes=60))
    engine.tick()  # exfiltration reached at T+55m
    exfil_start = T0 + timedelta(minutes=55)
    docs = _events(engine, inc.id, exfil_start, exfil_start + timedelta(hours=1))
    flows = [d for d in docs if d["event.dataset"] == "firewall.traffic"]
    assert 350 < len(flows) < 550  # 30/min for the 15 minutes after the breach
    assert {d["destination.ip"] for d in flows} == {"185.220.101.14"}
    assert max(d["@timestamp"] for d in flows) < (exfil_start + timedelta(minutes=15)).isoformat()


def test_segments_recorded(engine: Engine, clock: ManualClock) -> None:
    inc = engine.start("ssh-bruteforce-01")
    clock.advance(timedelta(minutes=13))
    engine.tick()
    engine.act(inc.id, "disable_account", "deploy", "x")
    engine.act(inc.id, "kill_sessions", "deploy", "y")
    segments = engine.get(inc.id).activity
    assert [(s.state, s.entry) for s in segments] == [
        ("bruteforce", True),
        ("initial_access", True),
    ]
    assert segments[0].end == T0 + timedelta(minutes=12)
    assert segments[1].end == T0 + timedelta(minutes=13)


# ====================================================================== pump


def test_pump_writes_each_window_once(engine: Engine, clock: ManualClock) -> None:
    sink = ListSink()
    pump = LogPump(engine, sink, noise=_NoNoise(), rng=random.Random(0))  # type: ignore[arg-type]
    engine.start("ssh-bruteforce-01")
    clock.advance(timedelta(minutes=5))
    first = pump.pump()
    assert first == len(sink.docs) > 1500
    assert pump.pump() == 0  # nothing new
    clock.advance(timedelta(minutes=1))
    assert 300 < pump.pump() < 500
    assert pump.cursor() == clock.now()


def test_pump_never_rewrites_an_earlier_window(engine: Engine, clock: ManualClock) -> None:
    sink = ListSink()
    pump = LogPump(engine, sink, noise=_NoNoise(), rng=random.Random(0))  # type: ignore[arg-type]
    engine.start("ssh-bruteforce-01")
    clock.advance(timedelta(minutes=5))
    pump.pump()
    assert pump.pump(until=T0 + timedelta(minutes=2)) == 0  # another process was faster
    assert pump.cursor() == clock.now()


def test_pump_with_noise(engine: Engine, clock: ManualClock) -> None:
    sink = ListSink()
    pump = LogPump(engine, sink, rng=random.Random(0))
    engine.start("backup-false-positive-01")
    clock.advance(timedelta(minutes=10))
    engine.tick()
    pump.pump()
    datasets = {flatten(d)["event.dataset"] for d in sink.docs}
    assert {"firewall.traffic", "dns.query_log", "system.syslog", "nginx.access"} <= datasets


def test_backfill_sets_cursor(engine: Engine, clock: ManualClock) -> None:
    sink = ListSink()
    pump = LogPump(engine, sink, rng=random.Random(0))
    written = pump.backfill(timedelta(hours=1))
    assert written == len(sink.docs) > 100
    assert pump.cursor() == clock.now()
    assert all(flatten(d)["@timestamp"] >= (T0 - timedelta(hours=1)).isoformat()[:19]
               for d in sink.docs)  # fmt: skip


def test_first_pump_without_incidents_only_sets_cursor(engine: Engine) -> None:
    pump = LogPump(engine, ListSink())
    assert pump.pump() == 0
    assert pump.cursor() == T0


# ====================================================================== sinks


def test_jsonl_sink(tmp_path: Path) -> None:
    path = tmp_path / "logs.jsonl"
    sink = JsonlSink(path)
    sink.write([{"@timestamp": "2026-01-01T00:00:02Z", "message": "b"},
                {"@timestamp": "2026-01-01T00:00:01Z", "message": "a"}])  # fmt: skip
    sink.write([{"@timestamp": "2026-01-01T00:00:03Z", "message": "c"}])
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [d["message"] for d in lines] == ["a", "b", "c"]


def test_opensearch_sink_search_body() -> None:
    client = MagicMock()
    client.search.return_value = {"hits": {"total": {"value": 3}, "hits": [{"_source": {"m": 1}}]}}
    sink = OpenSearchSink(client, index="test-logs")
    result = sink.search("user.name:deploy", T0, T0 + timedelta(hours=1), size=5)
    assert result.total == 3 and result.hits == [{"m": 1}]
    body = client.search.call_args.kwargs["body"]
    assert body["query"]["bool"]["must"][0]["query_string"]["query"] == "user.name:deploy"
    assert body["query"]["bool"]["filter"][0]["range"]["@timestamp"]["lte"].endswith("Z")
    assert body["size"] == 5


def test_opensearch_sink_creates_index_once() -> None:
    client = MagicMock()
    client.indices.exists.return_value = False
    sink = OpenSearchSink(client, index="test-logs")
    sink.ensure_index()
    client.indices.create.assert_called_once()
    client.indices.put_mapping.assert_not_called()
    assert sink.write([]) == 0


def test_opensearch_sink_adds_new_fields_to_an_older_index_once() -> None:
    client = MagicMock()
    client.indices.exists.return_value = True
    sink = OpenSearchSink(client, index="test-logs")
    sink.ensure_index()
    sink.ensure_index()
    client.indices.create.assert_not_called()
    client.indices.put_mapping.assert_called_once()
    assert "email" in client.indices.put_mapping.call_args.kwargs["body"]["properties"]


@pytest.fixture
def opensearch_sink() -> OpenSearchSink:
    url = _opensearch_url()
    if url is None:
        pytest.skip("set SOC_TEST_OPENSEARCH_URL to run OpenSearch integration tests")
    sink = OpenSearchSink.from_url(url, index="soc-logs-test")
    sink.delete_index()
    return sink


def _opensearch_url() -> str | None:
    import os

    return os.environ.get("SOC_TEST_OPENSEARCH_URL")


@pytest.mark.parametrize(
    ("span", "seconds"),
    [("15m", 30), ("1h", 60), ("6h", 300), ("24h", 1800), ("7d", 3 * 3600), ("300d", 5 * 86400)],
)
def test_pivot_timeline_buckets_follow_the_time_range(span: str, seconds: int) -> None:
    assert bucket_seconds(T0, T0 + parse_duration(span)) == seconds


def test_opensearch_accepts_new_fields_in_an_older_index(opensearch_sink: OpenSearchSink) -> None:
    older = index_body()
    for field in ("email", "application"):
        del older["mappings"]["properties"][field]
    opensearch_sink.client.indices.create(index=opensearch_sink.index, body=older)
    doc = {"@timestamp": timestamp(T0), "email": {"subject": "Invoice"}}
    assert opensearch_sink.write([doc]) == 1


def test_opensearch_roundtrip(
    opensearch_sink: OpenSearchSink, engine: Engine, clock: ManualClock
) -> None:
    pump = LogPump(engine, opensearch_sink, rng=random.Random(0))
    inc = engine.start("ssh-bruteforce-01")
    clock.advance(timedelta(minutes=13))
    engine.tick()
    assert pump.pump() > 4000  # strict mapping accepted every document
    window = (T0 - timedelta(hours=1), clock.now())
    hit = opensearch_sink.search(
        "event.outcome:success AND source.ip:185.220.101.14", *window, size=5
    )
    assert hit.total == 1
    assert flatten(hit.hits[0])["user.name"] == "deploy"

    with pytest.raises(QuerySyntaxError, match="Failed to parse query"):
        opensearch_sink.search("user.name:(deploy", *window)

    pivot = opensearch_sink.pivot({PivotField.IP: "185.220.101.14"}, *window, size=5)
    assert pivot.total == sum(b.count for b in pivot.timeline) > 4000
    assert pivot.first_seen is not None and pivot.last_seen is not None
    assert pivot.first_seen < pivot.last_seen
    assert [b.key for b in pivot.related[PivotField.HOST]] == ["srv-web-02"]
    assert "185.220.101.14" not in {b.key for b in pivot.related[PivotField.IP]}
    assert pivot.actions[0].key == "ssh_login"
    assert len(pivot.latest) == 5
    assert opensearch_sink.pivot({PivotField.USER: "nobody-here"}, *window).total == 0
    # Either identity is enough, and neither is listed as related to itself.
    both = {PivotField.HOST: "srv-web-02", PivotField.IP: "185.220.101.14"}
    pivot = opensearch_sink.pivot(both, *window)
    assert pivot.total > 4000
    assert "srv-web-02" not in {b.key for b in pivot.related[PivotField.HOST]}

    assert inc.id
    opensearch_sink.delete_before(T0 + timedelta(minutes=10))
    opensearch_sink.client.indices.refresh(index=opensearch_sink.index)
    assert (
        opensearch_sink.search("*", T0 - timedelta(hours=1), T0 + timedelta(minutes=9)).total == 0
    )
    assert opensearch_sink.search("*", *window).total > 500
    opensearch_sink.delete_index()
    with pytest.raises(LogsUnavailableError):
        opensearch_sink.search("*", *window)
