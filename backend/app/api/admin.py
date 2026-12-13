"""Simulation controls. Some of these reveal ground truth: the console keeps them apart."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.api.analyst import clock_out
from app.api.deps import Sim
from app.api.schemas import (
    ClockIn,
    ClockOut,
    ResetIn,
    ScenarioOut,
    TriggerIn,
    TriggerOut,
    TruthOut,
)

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/scenarios")
def list_scenarios(sim: Sim) -> list[ScenarioOut]:
    """Loaded scenarios (spoilers)."""
    return [
        ScenarioOut.model_validate(s, from_attributes=True) for s in sim.engine.scenarios.values()
    ]


@router.post("/incidents", status_code=201)
def trigger_incident(body: TriggerIn, sim: Sim) -> TriggerOut:
    """Start an incident now."""
    if body.scenario_id is not None and body.scenario_id not in sim.engine.scenarios:
        raise HTTPException(404, f"unknown scenario {body.scenario_id!r}")
    return TriggerOut(incident_id=sim.trigger(body.scenario_id).id)


@router.get("/incidents/{incident_id}/truth")
def read_truth(incident_id: str, sim: Sim) -> TruthOut:
    """The hidden ground truth of an incident (spoilers)."""
    try:
        incident = sim.engine.get(incident_id)
    except KeyError:
        raise HTTPException(404, f"unknown incident {incident_id!r}") from None
    scenario = sim.engine.scenarios[incident.scenario_id]
    return TruthOut(
        scenario_id=scenario.id,
        scenario_name=scenario.name,
        category=scenario.category,
        incident=incident.model_dump(mode="json"),
    )


@router.patch("/clock")
def update_clock(body: ClockIn, sim: Sim) -> ClockOut:
    """Pause or resume time, change its speed, or jump forward."""
    sim.set_clock(running=body.running, time_scale=body.time_scale, advance=body.advance)
    return clock_out(sim)


@router.post("/reset", status_code=204)
def reset(body: ResetIn, sim: Sim) -> None:
    """Delete every incident, ticket and log, and start over."""
    if not body.confirm:
        raise HTTPException(422, "set 'confirm' to true to delete everything")
    sim.reset()
