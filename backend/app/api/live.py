"""Live updates over WebSocket."""

from __future__ import annotations

import asyncio
import contextlib

import redis.asyncio
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter()


@router.websocket("/ws")
async def live_events(websocket: WebSocket) -> None:
    """Forward every :class:`app.events.LiveEvent` to the client, as JSON text.

    The server sends nothing about the past: on (re)connection, fetch the current state from
    the REST API once the ``{"type": "ready"}`` message has arrived.
    """
    client: redis.asyncio.Redis = websocket.app.state.async_redis
    channel: str = websocket.app.state.simulation.bus.channel
    await websocket.accept()
    async with client.pubsub() as pubsub:
        await pubsub.subscribe(channel)
        await websocket.send_json({"type": "ready"})
        forward = asyncio.create_task(_forward(pubsub, websocket))
        closed = asyncio.create_task(_until_closed(websocket))
        done, pending = await asyncio.wait({forward, closed}, return_when=asyncio.FIRST_COMPLETED)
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
