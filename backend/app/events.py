"""Live events for the console, carried over Redis pub/sub.

The worker and the API both publish; every ``/ws`` connection subscribes. Events only say
that something happened and carry analyst-visible data: the REST API stays the reference.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

import redis
from pydantic import BaseModel

DEFAULT_CHANNEL = "soc:events"


class EventType(StrEnum):
    ALERT_NEW = "alert.new"
    INCIDENT_UPDATED = "incident.updated"
    SLA_WARNING = "sla.warning"
    SLA_BREACHED = "sla.breached"
    CLOCK_UPDATED = "clock.updated"
    SIMULATION_RESET = "simulation.reset"


class LiveEvent(BaseModel):
    type: EventType
    at: datetime
    """Simulated time."""
    data: dict[str, Any] = {}


class EventBus:
    def __init__(self, client: redis.Redis, channel: str = DEFAULT_CHANNEL) -> None:
        self._r = client
        self.channel = channel

    def publish(self, *events: LiveEvent) -> None:
        for event in events:
            self._r.publish(self.channel, event.model_dump_json())
