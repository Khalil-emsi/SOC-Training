"""Event templates: one function per kind of log line, grouped by log source.

A template receives an :class:`EventContext` (time, variables, inventory, RNG) and returns
a flat dotted-key dict. :func:`render` adds ``@timestamp``, ``related.*`` and nests it.

Scenario YAML refers to templates by name (``template: ssh_auth_failed``); the noise
generator uses the same templates, so attack events and benign events look alike.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv4Address
from typing import Any

from app.assets.inventory import Host, Inventory
from app.logs.ecs import Doc, nest, timestamp


class TemplateError(ValueError):
    """A template is unknown or was called without a required variable."""


@dataclass(frozen=True)
class EventContext:
    at: datetime
    inventory: Inventory
    rng: random.Random
    vars: Mapping[str, str] = field(default_factory=dict)

    def var(self, name: str, default: str | None = None) -> str:
        value = self.vars.get(name, default)
        if value is None:
            raise TemplateError(f"missing variable {name!r}")
        return value

    def host(self, name: str) -> Host:
        try:
            return self.inventory.host(name)
        except KeyError as exc:
            raise TemplateError(str(exc)) from None

    def is_internal(self, ip: str) -> bool:
        addr = IPv4Address(ip)
        return any(addr in net.cidr for net in self.inventory.networks)

    def host_by_ip(self, ip: str) -> Host | None:
        return next((h for h in self.inventory.hosts if str(h.ip) == ip), None)

    def pid(self) -> int:
        return self.rng.randint(1000, 65000)

    def port(self) -> int:
        return self.rng.randint(32768, 60999)


Template = Callable[[EventContext], dict[str, Any]]
TEMPLATES: dict[str, Template] = {}


def template(name: str) -> Callable[[Template], Template]:
    def register(fn: Template) -> Template:
        if name in TEMPLATES:
            raise ValueError(f"template {name!r} registered twice")
        TEMPLATES[name] = fn
        return fn

    return register


def ip_of(ctx: EventContext, host_var: str, ip_var: str) -> str:
    """An endpoint given either as an inventory host name or as a raw IP."""
    if host_var in ctx.vars:
        return str(ctx.host(ctx.vars[host_var]).ip)
    return ctx.var(ip_var)


def host_fields(ctx: EventContext, name: str) -> dict[str, Any]:
    host = ctx.host(name)
    os_type = "windows" if host.os.startswith("windows") else "linux"
    if host.os in ("appliance", "fortios", "network-os"):
        os_type = "other"
    return {
        "host.name": host.name,
        "host.hostname": host.name,
        "host.ip": [str(host.ip)],
        "host.os.type": os_type,
        "host.os.name": host.os,
    }


def render(name: str, ctx: EventContext) -> Doc:
    """Render template ``name`` into a nested document."""
    try:
        fn = TEMPLATES[name]
    except KeyError:
        raise TemplateError(f"unknown template {name!r}") from None
    flat = fn(ctx)
    flat["@timestamp"] = timestamp(ctx.at)
    flat.setdefault("event.kind", "event")
    _add_related(flat)
    return nest(flat)


def _add_related(flat: dict[str, Any]) -> None:
    ips: list[str] = []
    for key in ("source.ip", "destination.ip", "host.ip"):
        value = flat.get(key)
        for ip in value if isinstance(value, list) else [value]:
            if ip and ip not in ips:
                ips.append(ip)
    users: list[str] = []
    for key in ("user.name", "user.target.name"):
        value = flat.get(key) or []
        users += value if isinstance(value, list) else [value]
    hosts = [h for k in ("host.name",) if (h := flat.get(k))]
    if ips:
        flat["related.ip"] = ips
    if users:
        flat["related.user"] = list(dict.fromkeys(users))
    if hosts:
        flat["related.hosts"] = hosts


# Register every template module (import for side effects).
from app.logs.templates import linux, mail, network, web, windows  # noqa: E402

__all__ = [
    "TEMPLATES",
    "EventContext",
    "TemplateError",
    "host_fields",
    "ip_of",
    "linux",
    "mail",
    "network",
    "render",
    "template",
    "web",
    "windows",
]
