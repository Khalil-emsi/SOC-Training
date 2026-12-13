"""Asset inventory models and loader.

The inventory describes the simulated company: its hosts, users and known-good external
endpoints. It is validated on load so that scenarios and the noise generator can rely on
every reference (host owner, user workstation, IP) being consistent.
"""

from __future__ import annotations

from collections import Counter
from enum import StrEnum
from functools import cached_property
from ipaddress import IPv4Address, IPv4Network, ip_address
from pathlib import Path
from typing import Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

DEFAULT_INVENTORY_PATH = Path(__file__).with_name("inventory.yaml")


class Criticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class UserRole(StrEnum):
    EXECUTIVE = "executive"
    ADMIN = "admin"
    DEVELOPER = "developer"
    NOC = "noc"
    HR = "hr"
    FINANCE = "finance"
    SALES = "sales"
    SUPPORT = "support"
    SERVICE = "service"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Company(_Model):
    name: str
    domain: str
    country: str = Field(pattern=r"^[A-Z]{2}$", description="ISO 3166-1 alpha-2")
    timezone: str


class Network(_Model):
    name: str
    cidr: IPv4Network
    description: str = ""


class Host(_Model):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    ip: IPv4Address
    os: str
    role: str
    description: str = ""
    criticality: Criticality
    internet_facing: bool = False
    owner: str | None = None


class User(_Model):
    username: str
    display_name: str
    title: str = ""
    department: str
    role: UserRole
    vip: bool = False
    privileged: bool = False
    service_account: bool = False


class ExternalService(_Model):
    name: str
    address: IPv4Address
    domain: str
    purpose: str


class Inventory(_Model):
    company: Company
    networks: list[Network]
    hosts: list[Host]
    users: list[User]
    known_external: list[ExternalService] = []

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        _ensure_unique("host name", [h.name for h in self.hosts])
        _ensure_unique("host ip", [str(h.ip) for h in self.hosts])
        _ensure_unique("username", [u.username for u in self.users])
        _ensure_unique("network name", [n.name for n in self.networks])

        usernames = {u.username for u in self.users}
        for host in self.hosts:
            if host.owner is not None and host.owner not in usernames:
                raise ValueError(f"host {host.name!r} has unknown owner {host.owner!r}")
            if not any(host.ip in net.cidr for net in self.networks):
                raise ValueError(f"host {host.name!r} ip {host.ip} is outside every network")
        return self

    @cached_property
    def hosts_by_name(self) -> dict[str, Host]:
        return {h.name: h for h in self.hosts}

    @cached_property
    def users_by_name(self) -> dict[str, User]:
        return {u.username: u for u in self.users}

    def host(self, name: str) -> Host:
        try:
            return self.hosts_by_name[name]
        except KeyError:
            raise KeyError(f"unknown host {name!r}") from None

    def user(self, username: str) -> User:
        try:
            return self.users_by_name[username]
        except KeyError:
            raise KeyError(f"unknown user {username!r}") from None

    def workstation_of(self, username: str) -> Host | None:
        """The workstation a user owns, if any."""
        return next(
            (h for h in self.hosts if h.owner == username and h.role == "workstation"), None
        )


def _ensure_unique(label: str, values: list[str]) -> None:
    dupes = sorted(v for v, count in Counter(values).items() if count > 1)
    if dupes:
        raise ValueError(f"duplicate {label}: {', '.join(dupes)}")


def load_inventory(path: Path = DEFAULT_INVENTORY_PATH) -> Inventory:
    """Load and validate an inventory YAML file."""
    with path.open(encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    return Inventory.model_validate(raw)


def is_ip(value: str) -> bool:
    try:
        ip_address(value)
    except ValueError:
        return False
    return True
