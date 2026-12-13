"""Parsers for the human-friendly units used in scenario YAML: durations and event rates."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Annotated

from pydantic import BeforeValidator, PlainSerializer

_DURATION_PART = re.compile(r"(\d+)\s*([smhd])")
_DURATION_FULL = re.compile(r"^\s*(\d+\s*[smhd]\s*)+$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

_RATE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*/\s*(s|sec|min|h|hour)\s*$")
_RATE_UNIT_SECONDS = {"s": 1, "sec": 1, "min": 60, "h": 3600, "hour": 3600}


def parse_duration(value: str | int | float | timedelta) -> timedelta:
    """Parse ``"12m"``, ``"2h"``, ``"1h30m"``, ``"45s"``. Bare numbers are seconds."""
    if isinstance(value, timedelta):
        return value
    if isinstance(value, int | float):
        return timedelta(seconds=value)
    if not _DURATION_FULL.match(value):
        raise ValueError(f"invalid duration {value!r} (expected e.g. '30s', '12m', '1h30m')")
    seconds = sum(int(n) * _UNIT_SECONDS[u] for n, u in _DURATION_PART.findall(value))
    if seconds <= 0:
        raise ValueError(f"duration must be positive, got {value!r}")
    return timedelta(seconds=seconds)


def format_duration(td: timedelta) -> str:
    """Inverse of :func:`parse_duration`, e.g. ``1h30m``."""
    total = int(td.total_seconds())
    parts = []
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        n, total = divmod(total, size)
        if n:
            parts.append(f"{n}{unit}")
    return "".join(parts) or "0s"


def parse_rate(value: str | int | float) -> float:
    """Parse ``"400/min"``, ``"5/s"``, ``"2/h"`` into events per second."""
    if isinstance(value, int | float):
        return float(value)
    m = _RATE.match(value)
    if not m:
        raise ValueError(f"invalid rate {value!r} (expected e.g. '400/min', '5/s')")
    count, unit = float(m.group(1)), m.group(2)
    if count <= 0:
        raise ValueError(f"rate must be positive, got {value!r}")
    return count / _RATE_UNIT_SECONDS[unit]


Duration = Annotated[
    timedelta,
    BeforeValidator(parse_duration),
    PlainSerializer(format_duration, return_type=str),
]
"""A ``timedelta`` that accepts ``"12m"``-style strings and serialises back to them."""

EventsPerSecond = Annotated[float, BeforeValidator(parse_rate)]
"""Events per second, accepting ``"400/min"``-style strings."""
