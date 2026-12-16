from __future__ import annotations

import random
from datetime import UTC, datetime
from typing import Any

import pytest

from app.assets.inventory import Inventory
from app.logs.ecs import flatten, nest, timestamp
from app.logs.mapping import index_body, mapped_fields
from app.logs.templates import TEMPLATES, EventContext, TemplateError, render

AT = datetime(2026, 1, 14, 9, 30, 15, tzinfo=UTC)

# Representative variables for every template. A new template must be added here,
# which makes the mapping test below cover it.
SAMPLE_VARS: dict[str, dict[str, str]] = {
    "ssh_auth_failed": {"host": "srv-web-02", "src_ip": "185.220.101.14"},
    "ssh_auth_success": {"host": "srv-web-02", "src_ip": "185.220.101.14", "user": "deploy"},
    "cron_modified": {"host": "srv-web-02", "user": "deploy"},
    "cron_job_run": {"host": "srv-backup-01", "user": "svc_backup", "command_line": "/x --y"},
    "process_start": {"host": "srv-app-01", "user": "deploy", "command_line": "psql -c x"},
    "file_created": {"host": "srv-web-02", "path": "/home/deploy/.ssh/authorized_keys"},
    "network_flow": {"src_host": "srv-app-01", "dst_ip": "45.155.205.99", "bytes": "5000"},
    "dns_query": {"host": "ws-ceo-01", "query": "github.com", "answer": "140.82.121.3"},
    "email_delivered": {
        "sender": "it@fake.example",
        "recipients": "d.moreau, c.rossi",
        "subject": "Hello",
        "message_id": "m-1",
        "url": "https://fake.example/signin?x=1",
    },
    "email_reported": {"user": "p.duarte", "message_id": "m-1", "subject": "Hello"},
    "cloud_signin": {"user": "d.moreau", "src_ip": "45.155.205.99", "country": "Brazil"},
    "mailbox_read": {"user": "d.moreau", "src_ip": "45.155.205.99"},
    "mailbox_rule_created": {
        "user": "d.moreau",
        "src_ip": "45.155.205.99",
        "name": "x",
        "rule": "delete all",
    },
    "app_connected": {"user": "d.moreau", "src_ip": "45.155.205.99", "app": "Backup"},
    "http_access": {"host": "srv-web-01", "src_ip": "93.184.216.34", "url": "/a?q=1"},
    "win_logon_success": {"host": "ws-hr-01", "user": "p.duarte", "src_ip": "10.10.10.121"},
    "win_logon_failed": {"host": "ws-hr-01", "user": "p.duarte"},
    "win_process_created": {
        "host": "ws-fin-01",
        "user": "e.schmidt",
        "command_line": r'"C:\Program Files\App\app.exe" --flag',
    },
}


def _render(inventory: Inventory, name: str, **extra: str) -> dict[str, Any]:
    variables = {**SAMPLE_VARS[name], **extra}
    return render(name, EventContext(AT, inventory, random.Random(0), variables))


def test_every_template_has_sample_vars() -> None:
    assert set(SAMPLE_VARS) == set(TEMPLATES)


@pytest.mark.parametrize("name", sorted(TEMPLATES))
def test_template_fields_are_mapped(inventory: Inventory, name: str) -> None:
    flat = flatten(_render(inventory, name))
    unmapped = set(flat) - mapped_fields()
    assert not unmapped, f"{name} writes fields missing from the mapping: {unmapped}"


@pytest.mark.parametrize("name", sorted(TEMPLATES))
def test_template_required_fields(inventory: Inventory, name: str) -> None:
    flat = flatten(_render(inventory, name))
    for field in ("@timestamp", "message", "event.kind", "event.category", "event.action",
                  "event.dataset"):  # fmt: skip
        assert flat.get(field), f"{name} is missing {field}"
    assert ("host.name" in flat) != (flat["event.module"] == "cloud_accounts")
    assert flat["@timestamp"] == "2026-01-14T09:30:15.000Z"
    assert flat.get("related.hosts") == ([flat["host.name"]] if "host.name" in flat else None)


def test_ssh_failed_marks_invalid_users(inventory: Inventory) -> None:
    unknown = _render(inventory, "ssh_auth_failed", user="oracle")
    known = _render(inventory, "ssh_auth_failed", user="deploy")
    assert "invalid user oracle" in unknown["message"]
    assert "invalid user" not in known["message"]
    assert "Failed password for deploy from 185.220.101.14" in known["message"]


def test_related_fields_collect_ips_and_users(inventory: Inventory) -> None:
    flat = flatten(_render(inventory, "ssh_auth_success"))
    assert flat["related.ip"] == ["185.220.101.14", "10.10.1.12"]
    assert flat["related.user"] == ["deploy"]


def test_network_flow_direction(inventory: Inventory) -> None:
    out = flatten(_render(inventory, "network_flow"))
    assert out["network.direction"] == "outbound"
    assert out["source.ip"] == "10.10.2.21"
    assert out["observer.name"] == "fw-edge-01"
    variables = {"src_ip": "45.155.205.99", "dst_host": "srv-web-01", "dst_port": "443"}
    inbound = flatten(
        render("network_flow", EventContext(AT, inventory, random.Random(0), variables))
    )
    assert inbound["network.direction"] == "inbound"
    assert inbound["destination.ip"] == "10.10.1.11"


def test_dns_failure_without_answer(inventory: Inventory) -> None:
    variables = {"host": "ws-ceo-01", "query": "nope.invalid"}
    doc = flatten(render("dns_query", EventContext(AT, inventory, random.Random(0), variables)))
    assert doc["dns.response_code"] == "NXDOMAIN"
    assert doc["event.outcome"] == "failure"
    assert "dns.answers.data" not in doc


def test_http_access_splits_query(inventory: Inventory) -> None:
    doc = flatten(_render(inventory, "http_access", url="/search?q=1' OR '1'='1", status="500"))
    assert doc["url.path"] == "/search"
    assert doc["url.query"] == "q=1' OR '1'='1"
    assert doc["event.outcome"] == "failure"


def test_windows_events(inventory: Inventory) -> None:
    ok = flatten(_render(inventory, "win_logon_success", logon_type="10"))
    assert ok["winlog.event_id"] == "4624"
    assert ok["winlog.logon.type"] == "RemoteInteractive"
    failed = flatten(_render(inventory, "win_logon_failed"))
    assert failed["event.code"] == "4625"
    assert failed["winlog.event_data.SubStatus"] == "0xC000006A"
    proc = flatten(_render(inventory, "win_process_created"))
    assert proc["process.name"] == "app.exe"


def test_unknown_template_and_missing_variable(inventory: Inventory) -> None:
    ctx = EventContext(AT, inventory, random.Random(0), {"host": "srv-web-02"})
    with pytest.raises(TemplateError, match="unknown template"):
        render("nope", ctx)
    with pytest.raises(TemplateError, match="missing variable 'src_ip'"):
        render("ssh_auth_failed", ctx)
    bad_host = EventContext(AT, inventory, random.Random(0), {"host": "nope", "src_ip": "1.2.3.4"})
    with pytest.raises(TemplateError, match="unknown host"):
        render("ssh_auth_failed", bad_host)


# ---------------------------------------------------------------- ecs helpers & mapping


def test_nest_and_flatten_roundtrip() -> None:
    flat = {"@timestamp": "t", "host.name": "h", "host.os.type": "linux", "tags": ["a"]}
    nested = nest(flat)
    assert nested == {"@timestamp": "t", "host": {"name": "h", "os": {"type": "linux"}},
                      "tags": ["a"]}  # fmt: skip
    assert flatten(nested) == flat


def test_nest_rejects_conflicts_and_drops_none() -> None:
    with pytest.raises(ValueError, match="conflicts"):
        nest({"host": "x", "host.name": "y"})
    with pytest.raises(ValueError, match="conflicts"):
        nest({"host.name": "y", "host": "x"})
    assert nest({"a": None, "b": 1}) == {"b": 1}


def test_timestamp_format() -> None:
    assert timestamp(datetime(2026, 1, 1, 3, 4, 5, 678900, tzinfo=UTC)) == (
        "2026-01-01T03:04:05.678Z"
    )


def test_index_body_is_strict_and_nested() -> None:
    body = index_body()
    props = body["mappings"]["properties"]
    assert body["mappings"]["dynamic"] == "strict"
    assert props["@timestamp"] == {"type": "date"}
    assert props["host"]["properties"]["ip"] == {"type": "ip"}
    assert props["process"]["properties"]["parent"]["properties"]["name"]["type"] == "keyword"
    assert body["settings"]["number_of_replicas"] == 0


def test_email_names_everybody_involved(inventory: Inventory) -> None:
    outside = flatten(_render(inventory, "email_delivered"))
    assert outside["email.direction"] == "inbound"
    assert outside["email.to.address"] == ["d.moreau@halcyon.example", "c.rossi@halcyon.example"]
    assert outside["related.user"] == ["d.moreau", "c.rossi"]
    assert outside["url.domain"] == "fake.example"

    inside = flatten(_render(inventory, "email_delivered", from_user="l.kim"))
    assert inside["email.direction"] == "internal"
    assert inside["email.from.address"] == "l.kim@halcyon.example"
    assert inside["related.user"] == ["l.kim", "d.moreau", "c.rossi"]


def test_signing_in_says_from_where(inventory: Inventory) -> None:
    flat = flatten(_render(inventory, "cloud_signin"))
    assert flat["message"] == "d.moreau signed in to Webmail from 45.155.205.99 (Brazil)"
    failed = flatten(_render(inventory, "cloud_signin", outcome="failure"))
    assert failed["event.outcome"] == "failure" and "failed to sign in" in failed["message"]
