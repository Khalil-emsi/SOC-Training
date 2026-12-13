# SOC Shift Simulator

A training simulator for SOC analysts. Security incidents start at random times during a
shift. You investigate in a SIEM-like console, take real response actions, and a
consequence engine moves the attack forward based on what you did, or didn't do. Every
incident ends with an after-action report comparing what you thought happened with what
actually happened.

> Status: **M4 complete, first playable build.** Both scenarios can be played from alert to
> closed ticket in the console. Scoring and the after-action report come next (M5).

## Quick start

Requirements: Docker, with ~2 GB of free RAM and ~5 GB of disk.

```bash
docker compose up --build -d
docker compose logs -f worker     # ready once it says "simulation ... running"
```

Open the console on **http://localhost:3000** and play a shift:

1. **Simulation > Start a random incident.** Its alert appears in the queue by itself.
2. **Open incident.** This assigns it to you and stops the SLA countdown.
3. **Investigate.** The alert names the machines it is about: click one to see everything it
   did, who owns it, and when it was active (a pivot). Then search the logs for the details.
   **Assets** lists what the company has.
4. **Respond.** Choose an action and its target, and say why. Some actions take time, and the
   attack continues meanwhile. Use **Simulation > Skip** when there is nothing to do but wait.
5. **Close** it as a true positive, a benign true positive (the alert is right, the activity is
   legitimate) or a false positive (the alert is wrong), with your evidence.

Stuck? **Show a hint** on the incident page gives the next step without the answer, and doesn't
lower your score.

The console never says whether an action helped: check the logs, like on a real shift.

### The API

The console only uses the API, documented at http://localhost:8000/docs. Routes under `/admin`
control the game and can spoil it: `GET /admin/incidents/INC-0001/truth` is the full reveal,
and `POST /admin/incidents` `{"scenario_id": "ssh-bruteforce-01"}` starts a chosen scenario.

`ws://localhost:8000/ws` pushes `alert.new`, `incident.updated`, `sla.warning`,
`sla.breached`, `clock.updated` and `simulation.reset` as JSON.

Time only passes while the worker runs, so an attack never advances while everything is
off. An alert must be opened within its SLA, in simulated time: P1 5 min, P2 15 min,
P3 30 min, P4 60 min. `POST /admin/reset` `{"confirm": true}` starts over.

### Without Docker for the backend

With Redis and OpenSearch running, from `backend/`:

```bash
uv run uvicorn app.main:create_app --factory     # API
uv run python -m app.worker                      # worker, in a second terminal
```

Settings come from the environment or `.env` (see `.env.example`).

## Play in the terminal, without any service

Requirements: [uv](https://docs.astral.sh/uv/).

```bash
cd backend
uv sync
uv run sim scenarios                  # list scenarios
uv run sim play ssh-bruteforce-01     # interactive, in memory, no Docker needed
```

Inside `sim play`:

```
sim> status                                  # what the analyst sees: alerts, your actions
sim> advance 5m                              # move simulated time forward
sim> act block_ip 185.220.101.14 -- brute force source
sim> reveal                                  # ground truth (cheating / debrief)
sim> timeline all                            # full timeline incl. hidden attacker steps
```

### Investigate with real log search

Start OpenSearch (needs ~1.5 GB RAM and ~1.5 GB disk for the image), then play with logs:

```bash
docker compose up -d opensearch
uv run sim play ssh-bruteforce-01 --opensearch-url http://localhost:9200 --backfill 6h
```

```
sim> advance 14m
sim> search event.action:ssh_login AND event.outcome:success
sim> search -30m source.ip:185.220.101.14 AND NOT event.outcome:failure
sim> search host.name:srv-web-02 AND event.dataset:file_integrity
```

Search uses Lucene `query_string` syntax over ECS-style fields (`host.name`, `user.name`,
`source.ip`, `event.action`, `event.outcome`, `process.command_line`, `related.ip`...).
`--backfill` writes a few hours of benign activity before the incident starts, so there is
a baseline to compare against. No Docker? `--logs-file logs.jsonl` writes the same events
to a file instead.

Optional: `docker compose --profile dashboards up -d` starts OpenSearch Dashboards on
http://localhost:5601 for free-form exploration.

### One-shot commands (state kept in Redis)

These act on the same simulation as the API and worker. If the worker is running, time
passes by itself and it writes the logs; without it, time only moves with `sim advance`.

```bash
docker compose up -d redis opensearch
export OPENSEARCH_URL=http://localhost:9200     # PowerShell: $env:OPENSEARCH_URL="..."
uv run sim backfill 24h                          # a day of background noise
uv run sim start ssh-bruteforce-01
uv run sim advance 13m                           # moves the clock, writes the logs
uv run sim search "user.name:deploy AND event.outcome:success" --since 1h
uv run sim act INC-0001 disable_account --target deploy --note "compromised account"
uv run sim status INC-0001 --reveal
uv run sim timeline INC-0001 --reveal
uv run sim reset --yes                           # wipe incidents and logs
```

## Development

```bash
cd backend
uv run pytest           # tests (set SOC_TEST_OPENSEARCH_URL to include OpenSearch)
uv run ruff check .     # lint
uv run mypy             # type check
uv run sim validate     # check every scenario against the schema and inventory
```

The console, from `frontend/`, with Node 26 and the API on port 8000:

```bash
npm ci
npm run dev             # http://localhost:5173, reloads on change
npm run check           # lint, format and type check
npm test
npm run gen:api         # regenerate src/api/schema.d.ts after changing the API
```

Without Node, run the dev server in Docker instead:

```powershell
docker run --rm -it -v "${PWD}:/app" -w /app -p 127.0.0.1:5173:5173 -e API_URL=http://host.docker.internal:8000 -e VITE_POLL=1 node:26-alpine sh -c "npm ci && npm run dev"
```

Install the git hooks once, from the repo root:

```bash
uv run --directory backend pre-commit install
```

## Layout

```
backend/app/assets/inventory.yaml   # simulated company: hosts, users, criticality
backend/app/engine/                 # scenario schema, loader, state machine, clock, store
backend/app/logs/templates/         # one module per log source (linux, windows, network, web)
backend/app/logs/noise.py           # benign background activity with a daily curve
backend/app/logs/generator.py       # incident events + the log pump
backend/app/logs/mapping.py         # strict OpenSearch mapping (ECS-like fields)
backend/app/simulation.py           # ties engine, clock, logs, database and events together
backend/app/worker.py               # worker process: makes simulated time pass
backend/app/main.py, api/           # API process: REST routes and WebSocket
backend/app/db/                     # what the analyst sees and writes (SQLite)
backend/app/cli.py                  # `sim` command
backend/tests/                      # pytest suite
frontend/src/                       # analyst console (React, TypeScript, Tailwind)
scenarios/                          # scenario YAML files: drop a file here to add one
docs/writing-scenarios.md           # scenario format reference
```
