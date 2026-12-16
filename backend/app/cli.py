"""``sim``: command-line interface to the scenario engine and log generator.

Two ways to play:

- ``sim play <scenario>``: interactive session, in memory, no Redis needed. Simulated
  time only moves when you type ``advance``. Add ``--opensearch-url`` to generate
  searchable logs.
- One-shot commands (``sim start``, ``sim act``, ``sim advance``, ``sim status``,
  ``sim timeline``, ``sim search``) keep incidents and the simulated clock in Redis
  between calls, and write logs to OpenSearch when ``OPENSEARCH_URL`` is set. That is a
  simulation of its own: it doesn't touch the games of the players of the console.
"""

from __future__ import annotations

import random
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated

import typer
from opensearchpy.exceptions import ConnectionError as OpenSearchConnectionError

from app.assets.inventory import Inventory, load_inventory
from app.engine.actions import ACTIONS, ActionName
from app.engine.clock import ManualClock, SharedClock, utcnow
from app.engine.incident import ActionRecord, Incident, TimelineEntry
from app.engine.report import render_report
from app.engine.review import review
from app.engine.scenario_loader import ScenarioError, default_scenarios_dir, load_scenarios
from app.engine.schema import Scenario
from app.engine.state_machine import Engine, EngineError
from app.engine.store import ENGINE_LOCK, PUMP_LOCK, InMemoryStore, RedisStore
from app.engine.units import format_duration, parse_duration
from app.logs.ecs import flatten
from app.logs.generator import LogPump
from app.logs.sinks import (
    EventSink,
    JsonlSink,
    LogsUnavailableError,
    OpenSearchSink,
    QuerySyntaxError,
)

app = typer.Typer(help="SOC Shift Simulator: scenario engine CLI.", no_args_is_help=True)

ScenariosDir = Annotated[
    Path | None, typer.Option("--scenarios", help="Scenario directory (default: ./scenarios).")
]
RedisUrl = Annotated[
    str,
    typer.Option("--redis-url", envvar="REDIS_URL", help="Redis for one-shot commands."),
]
DEFAULT_REDIS = "redis://localhost:6379/0"
OpenSearchUrl = Annotated[
    str | None,
    typer.Option(
        "--opensearch-url",
        envvar="OPENSEARCH_URL",
        help="Write logs to OpenSearch, e.g. http://localhost:9200",
    ),
]
LogsFile = Annotated[
    Path | None, typer.Option("--logs-file", help="Append logs to a JSON Lines file instead.")
]
DEFAULT_SEARCH_WINDOW = timedelta(hours=24)


# ====================================================================== setup


def _make_sink(opensearch_url: str | None, logs_file: Path | None) -> EventSink | None:
    if opensearch_url:
        sink = OpenSearchSink.from_url(opensearch_url)
        _guard(sink.ensure_index)
        return sink
    if logs_file:
        return JsonlSink(logs_file)
    return None


def _guard[T](fn: Callable[[], T]) -> T:
    """Run an OpenSearch call; turn connection failures into a readable error."""
    try:
        return fn()
    except QuerySyntaxError as exc:
        typer.secho(f"Invalid query: {exc}", fg="red", err=True)
        raise typer.Exit(1) from None
    except (OpenSearchConnectionError, LogsUnavailableError):
        typer.secho(
            "Cannot reach OpenSearch. Is it running? (docker compose up -d opensearch)",
            fg="red",
            err=True,
        )
        raise typer.Exit(1) from None


def _print_search(sink: OpenSearchSink, query: str, start: datetime, end: datetime) -> None:
    result = _guard(lambda: sink.search(query, start, end, size=SEARCH_PAGE))
    for doc in reversed(result.hits):
        flat = flatten(doc)
        when = str(flat["@timestamp"])[11:19]
        typer.echo(
            f"{when}  {flat.get('host.name', '-'):<14} {flat.get('event.dataset', '-'):<18} "
            f"{str(flat.get('message', ''))[:110]}"
        )
    shown = len(result.hits)
    typer.secho(
        f"{result.total} hit(s){f', newest {shown} shown' if result.total > shown else ''}.",
        fg="cyan",
    )


SEARCH_PAGE = 25


def _load(scenarios_dir: Path | None) -> tuple[Inventory, dict[str, Scenario]]:
    inventory = load_inventory()
    try:
        scenarios = load_scenarios(scenarios_dir or default_scenarios_dir(), inventory)
    except ScenarioError as exc:
        typer.secho(f"Scenario error: {exc}", fg="red", err=True)
        raise typer.Exit(1) from None
    return inventory, scenarios


def _redis_engine(redis_url: str, scenarios_dir: Path | None) -> tuple[Engine, SharedClock]:
    inventory, scenarios = _load(scenarios_dir)
    store = RedisStore.from_url(redis_url)
    clock = SharedClock(store)
    return Engine(scenarios, inventory, store, clock), clock


# ====================================================================== rendering


def _ts(at: datetime, start: datetime) -> str:
    offset = format_duration(at - start) if at > start else "0s"
    return f"{at:%H:%M:%S} (T+{offset})"


def render_status(incident: Incident, scenario: Scenario, now: datetime, reveal: bool) -> str:
    lines = [
        f"{incident.id}   sim time {now:%Y-%m-%d %H:%M:%S} UTC   "
        f"status: {incident.analyst_status}"
        + (f" ({incident.classification})" if incident.classification else "")
        + ("   [escalated to L2]" if incident.escalated else ""),
        f"Business impact so far: {incident.business_impact}/100",
        "",
        "Alerts:",
    ]
    lines += [f"  {_ts(a.at, incident.started_at)}  {a}" for a in incident.alerts]
    if not incident.alerts:
        lines.append("  (none yet)")
    if incident.revealed:
        lines += ["", "Forensic findings: " + ", ".join(incident.revealed)]
    if incident.actions:
        lines += ["", "Your actions:"]
        lines += [f"  {_render_action(a, incident.started_at)}" for a in incident.actions]

    if reveal:
        lines += [
            "",
            "---- GROUND TRUTH (hidden from the analyst) ----",
            f"Scenario:       {scenario.name} ({scenario.category})",
            f"Attacker state: {incident.current_state}   incident: {incident.status}"
            + (f" -> {incident.outcome}" if incident.outcome else ""),
            f"Damage: {incident.damage}/100   score: {incident.score:+d}",
            f"Hidden vars:    {incident.hidden or '{}'}",
        ]
        for item in sorted(incident.scheduled, key=lambda s: s.due_at):
            what = item.state or (
                incident.actions[item.action_index].action if item.action_index is not None else ""
            )
            lines.append(
                f"Scheduled:      {item.kind} -> {what} at {_ts(item.due_at, incident.started_at)}"
            )
    return "\n".join(lines)


def _render_action(a: ActionRecord, start: datetime) -> str:
    target = f" {a.target}" if a.target else ""
    when = _ts(a.requested_at, start)
    state = "pending" if a.pending else "done"
    note = f'  "{a.note}"' if a.note else "  (no note!)"
    return f"{when}  {a.action}{target} [{state}]{note}"


def render_timeline(incident: Incident, reveal: bool) -> str:
    entries: list[TimelineEntry] = incident.timeline if reveal else incident.visible_timeline()
    lines = []
    for e in entries:
        marker = "*" if e.hidden else " "
        lines.append(f"{marker} {_ts(e.at, incident.started_at)}  {e.actor:<8} {e.message}")
    if reveal:
        lines.append("\n(* = hidden ground truth, only shown in the debrief)")
    return "\n".join(lines)


def render_actions() -> str:
    return "\n".join(
        f"  {name:<22} target: {spec.target_type:<9}"
        + (f" takes {format_duration(spec.duration)}" if spec.duration else "")
        for name, spec in ACTIONS.items()
    )


def _echo_record(record: ActionRecord) -> None:
    if record.pending:
        typer.echo(
            f"{record.action} started; it completes in "
            f"{format_duration(ACTIONS[record.action].duration)} of simulated time."
        )
    else:
        typer.echo(f"{record.action} done.")


# ====================================================================== commands


@app.command()
def scenarios(scenarios_dir: ScenariosDir = None) -> None:
    """List available scenarios."""
    _, loaded = _load(scenarios_dir)
    for sc in loaded.values():
        typer.echo(
            f"{sc.id:<28} {sc.severity}  {sc.category:<15} window {sc.start_window}  "
            f"{', '.join(sc.mitre)}"
        )


@app.command()
def validate(scenarios_dir: ScenariosDir = None) -> None:
    """Validate every scenario file against the schema and the asset inventory."""
    _, loaded = _load(scenarios_dir)
    typer.secho(f"{len(loaded)} scenario(s) valid.", fg="green")


@app.command()
def play(
    scenario_id: str,
    opensearch_url: OpenSearchUrl = None,
    logs_file: LogsFile = None,
    backfill: Annotated[
        str, typer.Option(help="Noise history written before the incident starts.")
    ] = "2h",
    seed: Annotated[int | None, typer.Option(help="Random seed, for a repeatable run.")] = None,
    scenarios_dir: ScenariosDir = None,
) -> None:
    """Interactive session against one scenario (in memory, no Redis needed).

    With --opensearch-url (or OPENSEARCH_URL), logs are written to OpenSearch and the
    'search' command works; with --logs-file they are appended to a JSON Lines file.
    """
    inventory, loaded = _load(scenarios_dir)
    clock = ManualClock(utcnow().replace(microsecond=0))
    engine = Engine(loaded, inventory, InMemoryStore(), clock)
    sink = _make_sink(opensearch_url, logs_file)
    pump = LogPump(engine, sink, rng=random.Random(seed)) if sink else None
    if pump is not None and parse_duration(backfill):
        written = _guard(lambda: pump.backfill(parse_duration(backfill)))
        typer.echo(f"Wrote {written} background events covering the last {backfill}.")
    try:
        incident = engine.start(scenario_id)
    except EngineError as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(1) from None

    session = PlaySession(engine, clock, incident.id, loaded[scenario_id], pump, sink)
    typer.echo(f"Paged: new incident {incident.id}. Type 'help' for commands.\n")
    typer.echo(render_status(incident, loaded[scenario_id], clock.now(), reveal=False))

    while True:
        try:
            line = input("\nsim> ").lstrip("﻿").strip()  # PowerShell pipes add a BOM
        except (EOFError, KeyboardInterrupt):
            typer.echo()
            return
        if not line:
            continue
        try:
            if session.run(line):
                return
        except (EngineError, ValueError) as exc:
            typer.secho(str(exc), fg="red")


REPL_HELP = """Commands:
  status                         what the analyst can see
  reveal                         ground truth (cheat / debrief view)
  timeline [all]                 visible timeline; 'all' includes hidden attacker steps
  actions                        list response actions
  act <action> [target] -- note  take an action, with a justification note, e.g.
                                   act block_ip 185.220.101.14 -- brute force source
  report                         how you did, once you have closed the incident
  hint                           where to look next, if you are stuck
  advance <duration>             move simulated time forward, e.g.  advance 5m
  search [-<dur>] <query>        search logs (needs OpenSearch), newest first. Lucene syntax:
                                   search event.outcome:success AND source.ip:185.220.101.14
                                   search -30m host.name:srv-web-02
  quit"""


@dataclass
class PlaySession:
    engine: Engine
    clock: ManualClock
    incident_id: str
    scenario: Scenario
    pump: LogPump | None
    sink: EventSink | None

    def run(self, line: str) -> bool:
        """Run one REPL command. Returns True to quit."""
        head, _, note = line.partition(" -- ")
        cmd, _, rest = head.strip().partition(" ")
        cmd = cmd.lower()
        args = shlex.split(rest) if cmd != "search" else []

        if cmd in ("quit", "exit", "q"):
            return True
        if cmd == "help":
            typer.echo(REPL_HELP)
        elif cmd in ("status", "reveal"):
            inc = self.engine.get(self.incident_id)
            typer.echo(render_status(inc, self.scenario, self.clock.now(), cmd == "reveal"))
        elif cmd == "timeline":
            inc = self.engine.get(self.incident_id)
            typer.echo(render_timeline(inc, reveal=args[:1] == ["all"]))
        elif cmd == "actions":
            typer.echo(render_actions())
        elif cmd == "act":
            self.act(args, note)
        elif cmd == "hint":
            typer.echo(self.engine.hint(self.incident_id))
        elif cmd == "report":
            incident = self.engine.get(self.incident_id)
            result = review(incident, self.scenario)
            if result is None:
                raise ValueError("close the incident first, e.g.  act close_true_positive -- why")
            typer.echo(render_report(incident, result))
        elif cmd == "advance":
            self.advance(args)
        elif cmd == "search":
            self.search(rest)
        else:
            typer.echo(f"Unknown command {cmd!r}. Type 'help'.")
        return False

    def act(self, args: list[str], note: str) -> None:
        if not args:
            raise ValueError("usage: act <action> [target] -- justification note")
        if not note.strip():
            typer.secho(
                "Warning: no justification note (it counts against documentation).", fg="yellow"
            )
        target = args[1] if len(args) > 1 else None
        _echo_record(self.engine.act(self.incident_id, args[0], target, note))

    def advance(self, args: list[str]) -> None:
        if len(args) != 1:
            raise ValueError("usage: advance <duration>, e.g. advance 5m")
        before = self.clock.now()
        self.clock.advance(parse_duration(args[0]))
        self.engine.tick()
        written = _guard(self.pump.pump) if self.pump else None
        inc = self.engine.get(self.incident_id)
        logs = f" {written} log events written." if written is not None else ""
        typer.echo(f"Sim time is now {self.clock.now():%H:%M:%S}.{logs}")
        for a in (a for a in inc.alerts if a.at > before):
            typer.secho(f"New alert: {a}", fg="red")

    def search(self, rest: str) -> None:
        if not isinstance(self.sink, OpenSearchSink):
            raise ValueError("search needs OpenSearch: start with --opensearch-url")
        since = DEFAULT_SEARCH_WINDOW
        rest = rest.strip()
        if rest.startswith("-"):
            window, _, rest = rest.partition(" ")
            since = parse_duration(window[1:])
        _print_search(self.sink, rest, self.clock.now() - since, self.clock.now())


# ---------------------------------------------------------------------- one-shot (Redis)


def _pump(engine: Engine, opensearch_url: str | None) -> str:
    """Write logs up to the current sim time, if OpenSearch is configured."""
    if not opensearch_url:
        return ""
    sink = _make_sink(opensearch_url, None)
    assert sink is not None
    with engine.store.lock(PUMP_LOCK):
        written = _guard(LogPump(engine, sink).pump)
    return f" {written} log events written."


@app.command()
def start(
    scenario_id: str,
    redis_url: RedisUrl = DEFAULT_REDIS,
    opensearch_url: OpenSearchUrl = None,
    scenarios_dir: ScenariosDir = None,
) -> None:
    """Start an incident (stored in Redis)."""
    engine, clock = _redis_engine(redis_url, scenarios_dir)
    with engine.store.lock(ENGINE_LOCK):
        clock.ensure()
    logs = _pump(engine, opensearch_url)  # logs up to now, before the incident exists
    try:
        with engine.store.lock(ENGINE_LOCK):
            incident = engine.start(scenario_id)
    except EngineError as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"Started {incident.id} ({scenario_id}) at {clock.now():%H:%M:%S}.{logs}")


@app.command()
def act(
    incident_id: str,
    action: ActionName,
    note: Annotated[str, typer.Option("--note", "-n", prompt="Justification note")],
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    redis_url: RedisUrl = DEFAULT_REDIS,
    opensearch_url: OpenSearchUrl = None,
    scenarios_dir: ScenariosDir = None,
) -> None:
    """Take a response action on an incident."""
    engine, _ = _redis_engine(redis_url, scenarios_dir)
    _pump(engine, opensearch_url)  # attacker activity up to the moment of the action
    try:
        with engine.store.lock(ENGINE_LOCK):
            record = engine.act(incident_id, action, target, note)
    except EngineError as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(1) from None
    _echo_record(record)


@app.command()
def advance(
    duration: str,
    redis_url: RedisUrl = DEFAULT_REDIS,
    opensearch_url: OpenSearchUrl = None,
    scenarios_dir: ScenariosDir = None,
) -> None:
    """Move the shared simulated clock forward (e.g. 5m), run what is due, write logs."""
    engine, clock = _redis_engine(redis_url, scenarios_dir)
    with engine.store.lock(ENGINE_LOCK):
        clock.advance(parse_duration(duration))
        changed = engine.tick()
    logs = _pump(engine, opensearch_url)
    typer.echo(f"Sim time is now {clock.now():%H:%M:%S}; {len(changed)} incident(s) changed.{logs}")


@app.command()
def backfill(
    duration: Annotated[str, typer.Argument(help="How much history, e.g. 24h.")] = "24h",
    redis_url: RedisUrl = DEFAULT_REDIS,
    opensearch_url: OpenSearchUrl = None,
    scenarios_dir: ScenariosDir = None,
) -> None:
    """Write background noise for the period before the current sim time."""
    if not opensearch_url:
        typer.secho("backfill needs --opensearch-url (or OPENSEARCH_URL).", fg="red", err=True)
        raise typer.Exit(1)
    engine, clock = _redis_engine(redis_url, scenarios_dir)
    sink = _make_sink(opensearch_url, None)
    assert sink is not None
    with engine.store.lock(ENGINE_LOCK):
        clock.ensure()
    with engine.store.lock(PUMP_LOCK):
        written = _guard(lambda: LogPump(engine, sink).backfill(parse_duration(duration)))
    typer.echo(f"Wrote {written} background events covering the {duration} before now.")


@app.command()
def search(
    query: Annotated[str, typer.Argument(help="Lucene query, e.g. 'user.name:deploy'.")] = "*",
    since: Annotated[str, typer.Option(help="How far back from sim time.")] = "24h",
    redis_url: RedisUrl = DEFAULT_REDIS,
    opensearch_url: OpenSearchUrl = None,
    scenarios_dir: ScenariosDir = None,
) -> None:
    """Search the logs, newest first."""
    if not opensearch_url:
        typer.secho("search needs --opensearch-url (or OPENSEARCH_URL).", fg="red", err=True)
        raise typer.Exit(1)
    _, clock = _redis_engine(redis_url, scenarios_dir)
    sink = OpenSearchSink.from_url(opensearch_url)
    _print_search(sink, query, clock.now() - parse_duration(since), clock.now())


@app.command()
def reset(
    yes: Annotated[bool, typer.Option("--yes", help="Confirm.")] = False,
    redis_url: RedisUrl = DEFAULT_REDIS,
    opensearch_url: OpenSearchUrl = None,
) -> None:
    """Delete all incidents, the sim clock, and (with OpenSearch) the log index."""
    if not yes:
        typer.secho("This deletes every incident and all logs. Re-run with --yes.", fg="yellow")
        raise typer.Exit(1)
    RedisStore.from_url(redis_url).clear()
    if opensearch_url:
        _guard(OpenSearchSink.from_url(opensearch_url).delete_index)
    typer.echo("Simulation reset.")


@app.command()
def status(
    incident_id: Annotated[str | None, typer.Argument()] = None,
    reveal: Annotated[bool, typer.Option(help="Show hidden ground truth.")] = False,
    redis_url: RedisUrl = DEFAULT_REDIS,
    scenarios_dir: ScenariosDir = None,
) -> None:
    """Show one incident, or list all incidents."""
    engine, clock = _redis_engine(redis_url, scenarios_dir)
    if incident_id is None:
        for iid in engine.store.ids():
            inc = engine.get(iid)
            top = min((a.severity.value for a in inc.alerts), default="-")  # P1 is highest
            typer.echo(f"{iid}  {inc.analyst_status:<12} alerts: {len(inc.alerts)}  highest: {top}")
        return
    inc = engine.get(incident_id)
    typer.echo(render_status(inc, engine.scenarios[inc.scenario_id], clock.now(), reveal))


@app.command()
def timeline(
    incident_id: str,
    reveal: Annotated[bool, typer.Option(help="Include hidden attacker steps.")] = False,
    redis_url: RedisUrl = DEFAULT_REDIS,
    scenarios_dir: ScenariosDir = None,
) -> None:
    """Show an incident's timeline."""
    engine, _ = _redis_engine(redis_url, scenarios_dir)
    typer.echo(render_timeline(engine.get(incident_id), reveal))


def main() -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
