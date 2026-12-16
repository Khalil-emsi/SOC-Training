# SOC Shift Simulator

A training simulator for SOC analysts. Security incidents start at random times during a
shift. You investigate in a SIEM-like console, take real response actions, and a
consequence engine moves the attack forward based on what you did, or didn't do. Every
incident ends with an after-action report comparing what you thought happened with what
actually happened.

> Status: **M5 complete, with accounts.** Three scenarios can be played from alert to graded
> report, each about different machines, accounts and addresses every time. Every player has their
> own game, level and results. Next: more scenarios, and putting it online.

## Quick start

Requirements: Docker, with ~2 GB of free RAM and ~5 GB of disk.

On Windows, double-click **`start.cmd`**. It starts everything and opens the console in your
browser. Elsewhere:

```bash
docker compose up --build -d
docker compose logs -f worker     # started once it says "ready"
```

The console is on **http://localhost:3000**. Type any name to start: the same name finds your
game and progress again. A new game takes up to half a minute to get ready, as it begins with a
day of company logs. Then there is a tab for each job:

| Tab | What it is for |
| --- | --- |
| Alerts | What needs your attention, most urgent first |
| INC-0001 | An incident you are working on: hints, response actions, closing it |
| Search | Every log of the company |
| Assets | Its machines and accounts |
| Results | The incidents you have closed, with the grade and score of each |
| Game | Your own game: start an incident, pause or skip time, start over |
| Admin | The answers, and starting an incident of your choice. Only for administrators |

Your name, at the top right, leads to your level and to signing out.

Play a shift:

1. **Start a random incident**, under Alerts or Game. Its alert appears by itself.
2. **Open incident.** This assigns it to you and stops the SLA countdown.
3. **Investigate.** The alert names the machines it is about: click one to see everything it
   did, who owns it, and when it was active (a pivot). Then use **Search** for the details.
   **Assets** lists what the company has.
4. **Respond.** Choose an action and its target, and say why. Some actions take time, and the
   attack continues meanwhile. Use **Time > Skip** when there is nothing to do but wait.
5. **Close** it as a true positive, a benign true positive (the alert is right, the activity is
   legitimate) or a false positive (the alert is wrong), with your evidence.

Stuck? **Show a hint** on the incident page gives the next step without the answer, and doesn't
lower your score.

While you are working, the console never says whether an action helped: check the logs, like on
a real shift. When you close the incident, it tells you whether that was the right choice, what
each of your actions did, and what a good response looks like and why, with a grade and a report
to download. You can then reopen it and try again, but only the first time counts.

Levels go from Trainee to Lead analyst. Each takes a number of incidents handled well, which
means a score of 60 or more. An incident whose answer you looked up, or that you chose yourself
under Admin, doesn't count.

## Accounts

Started as above, players sign in by typing a name, without a password, and all of them are
administrators. That only works on your own computer: the API refuses to start with
`LOCAL_LOGIN=true` and a public address.

For a website, players sign in with GitHub or Google. No password or email address is stored,
only their ID and name there. To set it up, copy `.env.example` to `.env` and:

1. Set `PUBLIC_URL` to the address of the console, for example `https://soc.example.org`.
2. Register an application at [GitHub](https://github.com/settings/developers) ("OAuth app"), at
   [Google](https://console.cloud.google.com/apis/credentials) ("OAuth client ID", web
   application), or both. The address to return to is `PUBLIC_URL` followed by
   `/api/auth/github/callback` or `/api/auth/google/callback`.
3. Put the IDs and secrets they give you in `.env`.
4. Set `LOCAL_LOGIN=false`, and `ADMINS` to yourself, for example `github:your-login`.

You can try it on your own computer first, with `PUBLIC_URL=http://localhost:3000`.

`docker-compose.yml` itself isn't ready for a public server: it has no HTTPS, and the database
has a well-known password. Its ports can only be reached from the computer it runs on.

### The API

The console only uses the API, documented at http://localhost:8000/docs. Sign in first, with
`POST /auth/local` `{"name": "sam"}`: everything else is about the game of whoever is signed in.
Routes under `/game` control it. Those under `/admin` spoil it:
`GET /admin/incidents/INC-0001/truth` is the full reveal, and `POST /admin/incidents`
`{"scenario_id": "ssh-bruteforce-01"}` starts a chosen scenario.

`ws://localhost:8000/ws` pushes `alert.new`, `incident.updated`, `message.new`, `sla.warning`,
`sla.breached`, `clock.updated` and `simulation.reset` as JSON.

Time only passes in a game while somebody plays it: it stops about a minute after the console is
closed, and after half an hour without doing anything. An alert must be opened within its SLA, in
simulated time: P1 5 min, P2 15 min, P3 30 min, P4 60 min.

To keep the server small, a player can have 5 incidents open at once, logs are deleted after 7
simulated days, and a game nobody has played for 14 days is deleted. Results are kept.

### Without Docker for the backend

With Redis and OpenSearch running, `LOCAL_LOGIN=true` in `.env`, and SQLite as the database, from
`backend/`:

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

This is a simulation of its own, apart from the games of the console. Time only moves with
`sim advance`.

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
uv run pytest           # SOC_TEST_OPENSEARCH_URL and SOC_TEST_DATABASE_URL: use real ones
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
backend/app/engine/                 # scenario schema, loader, state machine, review, scoring, clock, store
backend/app/logs/templates/         # one module per log source (linux, windows, network, web, mail)
backend/app/logs/noise.py           # benign background activity with a daily curve
backend/app/logs/generator.py       # incident events + the log pump
backend/app/logs/mapping.py         # strict OpenSearch mapping (ECS-like fields)
backend/app/simulation.py           # one game: ties engine, clock, logs, database, events together
backend/app/games.py                # every player's game, and deleting them
backend/app/presence.py             # who is playing right now: only their time passes
backend/app/accounts.py, oauth.py   # players, sessions, signing in with GitHub and Google
backend/app/progress.py             # results and levels
backend/app/worker.py               # worker process: makes simulated time pass
backend/app/main.py, api/           # API process: REST routes and WebSocket
backend/app/db/                     # players, and what they see and write (PostgreSQL, SQLite)
backend/app/cli.py                  # `sim` command
backend/tests/                      # pytest suite
frontend/src/                       # analyst console (React, TypeScript, Tailwind)
scenarios/                          # scenario YAML files: drop a file here to add one
docs/writing-scenarios.md           # scenario format reference
```
