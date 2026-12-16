"""What players control in their own game: start an incident, time, start over."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.api.analyst import clock_out
from app.api.deps import AllGames, Sim
from app.api.schemas import ClockIn, ClockOut, ResetIn, TriggerOut

router = APIRouter(prefix="/game", tags=["game"])


@router.post("/incidents", status_code=201)
def start_incident(sim: Sim) -> TriggerOut:
    """Start a random incident now."""
    return TriggerOut(incident_id=sim.trigger().id)


@router.patch("/clock")
def update_clock(body: ClockIn, sim: Sim, games: AllGames) -> ClockOut:
    """Pause or resume time, change its speed, or jump forward."""
    sim.set_clock(running=body.running, time_scale=body.time_scale, advance=body.advance)
    return clock_out(sim, games.presence)


@router.post("/reset", status_code=204)
def reset(body: ResetIn, sim: Sim) -> None:
    """Delete every incident, ticket and log, and start over. Results are kept."""
    if not body.confirm:
        raise HTTPException(422, "set 'confirm' to true to delete everything")
    sim.reset()
