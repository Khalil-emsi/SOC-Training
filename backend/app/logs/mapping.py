"""OpenSearch index mapping for the log index (an ECS-like subset).

The mapping is ``dynamic: strict``: a document with a field that isn't declared here is
rejected. Tests check every template against :func:`mapped_fields`, so a typo in a
template fails in CI rather than silently creating a new field.
"""

from __future__ import annotations

from typing import Any

KEYWORD = {"type": "keyword"}
IP = {"type": "ip"}
LONG = {"type": "long"}
DATE = {"type": "date"}
TEXT = {"type": "text"}
KEYWORD_AND_TEXT = {"type": "keyword", "fields": {"text": {"type": "text"}}}

# Leaf fields, by dotted name.
FIELDS: dict[str, dict[str, Any]] = {
    "@timestamp": DATE,
    "message": TEXT,
    # event
    "event.kind": KEYWORD,
    "event.category": KEYWORD,
    "event.type": KEYWORD,
    "event.action": KEYWORD,
    "event.outcome": KEYWORD,
    "event.dataset": KEYWORD,
    "event.module": KEYWORD,
    "event.code": KEYWORD,
    "event.severity": LONG,
    "event.duration": LONG,
    # host
    "host.name": KEYWORD,
    "host.hostname": KEYWORD,
    "host.ip": IP,
    "host.os.type": KEYWORD,
    "host.os.name": KEYWORD,
    # user
    "user.name": KEYWORD,
    "user.domain": KEYWORD,
    "user.target.name": KEYWORD,
    # source / destination
    "source.ip": IP,
    "source.port": LONG,
    "source.bytes": LONG,
    "source.domain": KEYWORD,
    "source.geo.country_name": KEYWORD,
    "destination.ip": IP,
    "destination.port": LONG,
    "destination.bytes": LONG,
    "destination.domain": KEYWORD,
    # network
    "network.transport": KEYWORD,
    "network.protocol": KEYWORD,
    "network.direction": KEYWORD,
    "network.bytes": LONG,
    # process
    "process.name": KEYWORD,
    "process.pid": LONG,
    "process.executable": KEYWORD,
    "process.command_line": KEYWORD_AND_TEXT,
    "process.parent.name": KEYWORD,
    "process.parent.pid": LONG,
    # file
    "file.path": KEYWORD_AND_TEXT,
    "file.name": KEYWORD,
    "file.directory": KEYWORD,
    # dns
    "dns.question.name": KEYWORD,
    "dns.question.type": KEYWORD,
    "dns.answers.data": KEYWORD,
    "dns.response_code": KEYWORD,
    # web
    "url.original": KEYWORD_AND_TEXT,
    "url.path": KEYWORD,
    "url.query": KEYWORD,
    "http.request.method": KEYWORD,
    "http.response.status_code": LONG,
    "http.response.body.bytes": LONG,
    "user_agent.original": KEYWORD_AND_TEXT,
    "url.domain": KEYWORD,
    # email and cloud accounts
    "email.message_id": KEYWORD,
    "email.direction": KEYWORD,
    "email.from.address": KEYWORD,
    "email.to.address": KEYWORD,
    "email.subject": KEYWORD_AND_TEXT,
    "application.name": KEYWORD,
    # windows
    "winlog.event_id": KEYWORD,
    "winlog.channel": KEYWORD,
    "winlog.provider_name": KEYWORD,
    "winlog.logon.type": KEYWORD,
    "winlog.event_data.Status": KEYWORD,
    "winlog.event_data.SubStatus": KEYWORD,
    # observer (firewall, gateways)
    "observer.name": KEYWORD,
    "observer.type": KEYWORD,
    "observer.vendor": KEYWORD,
    "observer.product": KEYWORD,
    "rule.name": KEYWORD,
    # related: for pivots ("every event touching this IP/user/host")
    "related.ip": IP,
    "related.user": KEYWORD,
    "related.hosts": KEYWORD,
}


def mapped_fields() -> frozenset[str]:
    return frozenset(FIELDS)


def index_body() -> dict[str, Any]:
    """Settings and mappings for ``indices.create``."""
    properties: dict[str, Any] = {}
    for dotted, spec in FIELDS.items():
        node = properties
        parts = dotted.split(".") if dotted != "@timestamp" else ["@timestamp"]
        for part in parts[:-1]:
            node = node.setdefault(part, {"properties": {}})["properties"]
        node[parts[-1]] = spec
    return {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {"dynamic": "strict", "properties": properties},
    }
