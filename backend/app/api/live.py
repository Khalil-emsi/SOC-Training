"""Live updates over WebSocket."""

from __future__ import annotations

import asyncio
import contextlib

import redis.asyncio
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.api.deps import AllGames, CurrentGame
from app.presence import CONNECTION_COUNTS_FOR, Presence

router = APIRouter()


@router.websocket("/ws")
async def live_events(websocket: WebSocket, game: CurrentGame, games: AllGames) -> None:
    """Forward every :class:`app.events.LiveEvent` of the player's game, as JSON text.

    The server sends nothing about the past: on (re)connection, fetch the current state from
    the REST API once the ``{"type": "ready"}`` message has arrived. Time passes in the game
    while this connection is open.
    """
    client: redis.asyncio.Redis = websocket.app.state.async_redis
    await websocket.accept()
    async with client.pubsub() as pubsub:
        await pubsub.subscribe(games.simulation(game).bus.channel)
        await asyncio.to_thread(games.presence.connection, game.id)
        await websocket.send_json({"type": "ready"})
        tasks = {
            asyncio.create_task(_forward(pubsub, websocket)),
            asyncio.create_task(_until_closed(websocket)),
            asyncio.create_task(_stay_present(games.presence, game.id)),
        }
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        with contextlib.suppress(WebSocketDisconnect):
            for task in done:
                task.result()


async def _forward(pubsub: redis.asyncio.client.PubSub, websocket: WebSocket) -> None:
    while True:
        message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
        if message is not None:
            await websocket.send_text(message["data"])


async def _until_closed(websocket: WebSocket) -> None:
    while True:
        await websocket.receive_text()  # raises WebSocketDisconnect; content is ignored


async def _stay_present(presence: Presence, game_id: str) -> None:
    while True:
        await asyncio.sleep(CONNECTION_COUNTS_FOR.total_seconds() / 3)
        await asyncio.to_thread(presence.connection, game_id)
