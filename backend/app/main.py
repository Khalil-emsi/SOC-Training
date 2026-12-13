"""The API process. Run it with ``uvicorn app.main:create_app --factory``.

It serves the analyst console and never moves time itself: that is the worker's job.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import redis.asyncio
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError

from app.api import admin, analyst, live, search
from app.config import Settings
from app.engine.state_machine import EngineError, UnknownIncidentError
from app.logs.sinks import LogsUnavailableError, QuerySyntaxError
from app.simulation import NotStartedError, Simulation

DESCRIPTION = """
Investigate and respond to simulated security incidents.

All times are simulated time, in UTC. To play without the console: start an incident with
`POST /admin/incidents`, read `GET /alerts`, investigate with `GET /search` and
`GET /pivot/...`, and respond with `POST /incidents/{id}/actions`. Routes under `/admin`
can give the answer away.
"""

STATUS_CODES: dict[type[Exception], int] = {
    UnknownIncidentError: 404,
    EngineError: 422,
    QuerySyntaxError: 422,
    LogsUnavailableError: 503,
    NotStartedError: 503,
    RedisError: 503,
}


def create_app(
    simulation: Simulation | None = None, async_redis: redis.asyncio.Redis | None = None
) -> FastAPI:
    """Tests pass their own simulation; otherwise it is built from the environment."""
    sim = simulation or Simulation.from_settings(Settings())
    live_redis = async_redis or redis.asyncio.Redis.from_url(
        sim.settings.redis_url, decode_responses=True
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await run_in_threadpool(sim.create_tables)
        yield
        await live_redis.aclose()

    app = FastAPI(
        title="SOC Shift Simulator", version="0.1.0", description=DESCRIPTION, lifespan=lifespan
    )
    app.state.simulation = sim
    app.state.async_redis = live_redis
    for module in (analyst, search, admin, live):
        app.include_router(module.router)
    for error in STATUS_CODES:
        app.add_exception_handler(error, _error_response)

    @app.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


def _error_response(_: Request, exc: Exception) -> JSONResponse:
    status = next(STATUS_CODES[t] for t in type(exc).__mro__ if t in STATUS_CODES)
    detail = "Redis is unavailable" if isinstance(exc, RedisError) else str(exc)
    return JSONResponse({"detail": detail}, status_code=status)
