"""Dependencies shared by the routes."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated, cast

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.db.models import IncidentRow
from app.simulation import Simulation


def get_simulation(request: Request) -> Simulation:
    return cast(Simulation, request.app.state.simulation)


Sim = Annotated[Simulation, Depends(get_simulation)]


def get_session(simulation: Sim) -> Iterator[Session]:
    with simulation.sessions.begin() as session:
        yield session


# "function" scope: commit before the response is sent, so the client's next read sees it.
Db = Annotated[Session, Depends(get_session, scope="function")]


def get_incident(incident_id: str, session: Session) -> IncidentRow:
    """The incident, if the analyst can know about it (an alert has fired)."""
    row = session.get(IncidentRow, incident_id)
    if row is None:
        raise HTTPException(404, f"unknown incident {incident_id!r}")
    return row
