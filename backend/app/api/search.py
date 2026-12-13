"""Log search and pivots over OpenSearch."""

from __future__ import annotations

from datetime import datetime
from ipaddress import ip_address
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query
from pydantic import AwareDatetime

from app.api.deps import Sim
from app.api.schemas import BucketOut, EntityType, PivotOut, SearchOut
from app.engine.units import parse_duration
from app.logs.sinks import PivotField
from app.simulation import Simulation

router = APIRouter(tags=["search"])

MAX_RESULT_WINDOW = 10_000
"""OpenSearch refuses to page deeper than this."""

Start = Annotated[
    AwareDatetime | None, Query(alias="from", description="Start of the range. Overrides `last`.")
]
End = Annotated[
    AwareDatetime | None, Query(alias="to", description="End of the range. Default: now.")
]
Last = Annotated[str, Query(description="Length of the range before its end, e.g. `30m`, `24h`.")]


@router.get("/search")
def search(
    sim: Sim,
    q: Annotated[str, Query(max_length=2000, description="Lucene query. Empty = all.")] = "",
    start: Start = None,
    end: End = None,
    last: Last = "24h",
    size: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> SearchOut:
    """Search the logs, newest first, with Lucene `query_string` syntax.

    For example `user.name:deploy AND event.outcome:success`, `source.ip:"185.220.101.0/24"`
    or `process.command_line.text:psql AND NOT host.name:srv-db-01`.
    """
    if offset + size > MAX_RESULT_WINDOW:
        raise HTTPException(422, f"can't page past {MAX_RESULT_WINDOW} results: narrow the search")
    window = _window(sim, start, end, last)
    result = sim.sink.search(q, *window, size=size, offset=offset)
    return SearchOut(total=result.total, start=window[0], end=window[1], hits=result.hits)


@router.get("/pivot/{entity}/{value}")
def pivot(
    sim: Sim,
    entity: EntityType,
    value: str,
    start: Start = None,
    end: End = None,
    last: Last = "24h",
    size: Annotated[int, Query(ge=0, le=500)] = 50,
) -> PivotOut:
    """Everything the logs say about one host, user or IP, and who it is if known."""
    if entity is EntityType.IP:
        try:
            value = str(ip_address(value))
        except ValueError:
            raise HTTPException(422, f"{value!r} is not an IP address") from None
    window = _window(sim, start, end, last)
    inventory = sim.engine.inventory
    host = user = external = None
    if entity is EntityType.HOST:
        host = inventory.hosts_by_name.get(value)
    elif entity is EntityType.USER:
        user = inventory.users_by_name.get(value)
    else:
        host = next((h for h in inventory.hosts if str(h.ip) == value), None)
        external = next((e for e in inventory.known_external if str(e.address) == value), None)

    identities = {PivotField[entity.name]: value}
    if entity is EntityType.HOST and host:
        # Firewall, proxy and DNS logs only know hosts by their address.
        identities[PivotField.IP] = str(host.ip)
    result = sim.sink.pivot(identities, *window, size=size)

    def buckets(field: PivotField) -> list[BucketOut]:
        return [BucketOut.model_validate(b) for b in result.related[field]]

    return PivotOut(
        type=entity,
        value=value,
        host=host,
        user=user,
        external=external,
        total=result.total,
        start=window[0],
        end=window[1],
        first_seen=_parse(result.first_seen),
        last_seen=_parse(result.last_seen),
        interval_seconds=result.interval_seconds,
        timeline=[BucketOut.model_validate(b) for b in result.timeline],
        actions=[BucketOut.model_validate(b) for b in result.actions],
        hosts=buckets(PivotField.HOST),
        users=buckets(PivotField.USER),
        ips=buckets(PivotField.IP),
        latest=result.latest,
    )


def _window(
    sim: Simulation, start: datetime | None, end: datetime | None, last: str
) -> tuple[datetime, datetime]:
    now = sim.clock.now()
    end = min(end or now, now)
    if start is None:
        try:
            start = end - parse_duration(last)
        except (ValueError, OverflowError) as exc:
            raise HTTPException(422, str(exc)) from None
    if start > end:
        raise HTTPException(422, "empty time range: it starts after its end, or in the future")
    return start, end


def _parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None
