"""Helpers for ECS-like documents.

Templates build documents as flat dicts with dotted keys (``{"host.name": "srv-web-02"}``),
which is easy to read and write. :func:`nest` turns them into the nested JSON OpenSearch
stores; :func:`flatten` goes the other way (used by tests and the CLI).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

Doc = dict[str, Any]


def nest(flat: Mapping[str, Any]) -> Doc:
    """``{"a.b": 1, "a.c": 2}`` -> ``{"a": {"b": 1, "c": 2}}``. ``@timestamp`` stays as is."""
    out: Doc = {}
    for key, value in flat.items():
        if value is None:
            continue
        parts = key.split(".")
        node = out
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            if not isinstance(child, dict):
                raise ValueError(f"field {key!r} conflicts with a non-object field")
            node = child
        if parts[-1] in node and isinstance(node[parts[-1]], dict):
            raise ValueError(f"field {key!r} conflicts with an object field")
        node[parts[-1]] = value
    return out


def flatten(doc: Mapping[str, Any], prefix: str = "") -> Doc:
    """Inverse of :func:`nest`. Lists are kept as leaf values."""
    out: Doc = {}
    for key, value in doc.items():
        full = f"{prefix}.{key}" if prefix else key
        if isinstance(value, Mapping):
            out.update(flatten(value, full))
        else:
            out[full] = value
    return out


def timestamp(at: datetime) -> str:
    """ISO-8601 UTC with millisecond precision, as OpenSearch prefers."""
    return at.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
