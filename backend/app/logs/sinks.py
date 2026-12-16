"""Where generated events go: OpenSearch, a JSON Lines file, or a list (tests)."""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from math import ceil
from pathlib import Path
from typing import Any, Protocol

from opensearchpy import OpenSearch, helpers
from opensearchpy.exceptions import ConnectionError as OpenSearchConnectionError
from opensearchpy.exceptions import NotFoundError, RequestError

from app.logs.ecs import Doc, timestamp
from app.logs.mapping import index_body

DEFAULT_INDEX = "soc-logs"
CHUNK_SIZE = 5000


class EventSink(Protocol):
    def write(self, docs: Sequence[Doc]) -> int: ...


class ListSink:
    def __init__(self) -> None:
        self.docs: list[Doc] = []

    def write(self, docs: Sequence[Doc]) -> int:
        self.docs.extend(docs)
        return len(docs)


class JsonlSink:
    """Appends one JSON document per line: logs without needing OpenSearch."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def write(self, docs: Sequence[Doc]) -> int:
        ordered = sorted(docs, key=lambda d: str(d["@timestamp"]))
        with self.path.open("a", encoding="utf-8") as fh:
            for doc in ordered:
                fh.write(json.dumps(doc, ensure_ascii=False) + "\n")
        return len(docs)


@dataclass(frozen=True)
class SearchResult:
    total: int
    hits: list[Doc]


class PivotField(StrEnum):
    """Entities to pivot on, and the field that lists them on every event."""

    HOST = "related.hosts"
    USER = "related.user"
    IP = "related.ip"


@dataclass(frozen=True)
class Bucket:
    key: str
    count: int


@dataclass(frozen=True)
class PivotResult:
    """Everything the logs say about one host, user or IP."""

    total: int
    first_seen: str | None
    last_seen: str | None
    interval_seconds: int
    """Length of a time bucket."""
    timeline: list[Bucket]
    """Event count per time bucket, oldest first, without the empty ones."""
    actions: list[Bucket]
    related: dict[PivotField, list[Bucket]]
    """The other hosts, users and IPs seen on the same events, most frequent first."""
    latest: list[Doc]


class LogsUnavailableError(RuntimeError):
    """OpenSearch can't be reached, or the log index doesn't exist yet."""


class QuerySyntaxError(ValueError):
    """OpenSearch rejected the analyst's query."""


class OpenSearchSink:
    def __init__(self, client: OpenSearch, index: str = DEFAULT_INDEX) -> None:
        self.client = client
        self.index = index
        self._fields_added = False

    @classmethod
    def from_url(cls, url: str, index: str = DEFAULT_INDEX) -> OpenSearchSink:
        return cls(OpenSearch(hosts=[url], timeout=30), index)

    def ensure_index(self) -> None:
        body = index_body()
        if not self.client.indices.exists(index=self.index):
            self.client.indices.create(index=self.index, body=body)
        elif not self._fields_added:
            # The index of a game started before an update lacks the fields added since, and
            # would refuse every event that has one.
            self.client.indices.put_mapping(index=self.index, body=body["mappings"])
        self._fields_added = True

    def delete_index(self) -> None:
        self.client.indices.delete(index=self.index, ignore_unavailable=True)

    def delete_before(self, limit: datetime) -> None:
        body = {"query": {"range": {"@timestamp": {"lt": timestamp(limit)}}}}
        self.client.delete_by_query(index=self.index, body=body, params={"conflicts": "proceed"})

    def write(self, docs: Sequence[Doc]) -> int:
        if not docs:
            return 0
        self.ensure_index()
        # Made searchable once, at the end: doing that for every chunk of a long history is slow.
        in_one_go = len(docs) <= CHUNK_SIZE
        ok, _ = helpers.bulk(
            self.client, self._actions(docs), chunk_size=CHUNK_SIZE, refresh=in_one_go
        )
        if not in_one_go:
            self.client.indices.refresh(index=self.index)
        return int(ok)

    def _actions(self, docs: Sequence[Doc]) -> Iterator[dict[str, Any]]:
        for doc in docs:
            yield {"_index": self.index, "_source": doc}

    def search(
        self, query: str, start: datetime, end: datetime, size: int = 20, offset: int = 0
    ) -> SearchResult:
        """Lucene ``query_string`` search, newest first, within ``[start, end]``."""
        body = {
            "from": offset,
            "size": size,
            "track_total_hits": True,
            "sort": [{"@timestamp": "desc"}],
            "query": {
                "bool": {
                    "must": [{"query_string": {"query": query.strip() or "*", "lenient": True}}],
                    "filter": [_time_range(start, end)],
                }
            },
        }
        resp = self._search(body)
        return SearchResult(int(resp["hits"]["total"]["value"]), _sources(resp))

    def pivot(
        self, entity: dict[PivotField, str], start: datetime, end: datetime, size: int = 50
    ) -> PivotResult:
        """Events involving one host, user or IP within ``[start, end]``, summarised.

        ``entity`` is every way logs can refer to it: an event that matches one is enough.
        """
        interval = bucket_seconds(start, end)
        identities = [{"term": {field.value: value}} for field, value in entity.items()]
        body = {
            "size": size,
            "track_total_hits": True,
            "sort": [{"@timestamp": "desc"}],
            "query": {
                "bool": {"filter": [{"bool": {"should": identities}}, _time_range(start, end)]}
            },
            "aggs": {
                "first_seen": {"min": {"field": "@timestamp"}},
                "last_seen": {"max": {"field": "@timestamp"}},
                "timeline": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "fixed_interval": f"{interval}s",
                        "min_doc_count": 1,
                    }
                },
                "actions": {"terms": {"field": "event.action", "size": 10}},
                **{f.name: {"terms": {"field": f.value, "size": 11}} for f in PivotField},
            },
        }
        resp = self._search(body)
        aggs = resp["aggregations"]
        return PivotResult(
            total=int(resp["hits"]["total"]["value"]),
            first_seen=aggs["first_seen"].get("value_as_string"),
            last_seen=aggs["last_seen"].get("value_as_string"),
            interval_seconds=interval,
            timeline=_buckets(aggs["timeline"]),
            actions=_buckets(aggs["actions"]),
            related={
                # One extra bucket was requested, as the entity itself is always among its kind.
                f: [b for b in _buckets(aggs[f.name]) if b.key != entity.get(f)][:10]
                for f in PivotField
            },
            latest=_sources(resp),
        )

    def _search(self, body: dict[str, Any]) -> Any:
        try:
            return self.client.search(index=self.index, body=body)
        except RequestError as exc:
            raise QuerySyntaxError(_reason(exc)) from exc
        except NotFoundError as exc:
            raise LogsUnavailableError("no logs yet: the simulation has not started") from exc
        except OpenSearchConnectionError as exc:
            raise LogsUnavailableError("cannot reach OpenSearch") from exc


def bucket_seconds(start: datetime, end: datetime) -> int:
    """The shortest round duration that splits a time range into at most 72 buckets.

    It depends on the range only, so that a burst and a steady trickle look different.
    """
    minute, hour, day = 60, 3600, 86400
    steps = [1, 5, 10, 30]
    steps += [n * minute for n in (1, 2, 5, 10, 30)] + [n * hour for n in (1, 3, 6, 12)]
    seconds = (end - start).total_seconds()
    for step in steps:
        if seconds <= step * 72:
            return step
    return day * ceil(seconds / day / 72)


def _time_range(start: datetime, end: datetime) -> dict[str, Any]:
    return {"range": {"@timestamp": {"gte": timestamp(start), "lte": timestamp(end)}}}


def _sources(resp: Any) -> list[Doc]:
    return [h["_source"] for h in resp["hits"]["hits"]]


def _buckets(agg: Any) -> list[Bucket]:
    return [Bucket(str(b.get("key_as_string", b["key"])), b["doc_count"]) for b in agg["buckets"]]


def _reason(exc: RequestError) -> str:
    """The part of an OpenSearch 400 that helps fix the query."""
    info = exc.info if isinstance(exc.info, dict) else {}
    error = info.get("error")
    causes = error.get("root_cause") if isinstance(error, dict) else None
    reason = str(causes[0].get("reason", "")) if causes else ""
    return reason.splitlines()[0] if reason else "invalid query"
