"""Spoilers, for administrators only: which scenarios there are, and what really happened.

Administrators play their own game like everybody else. These routes give them the answers to
it, so an incident they looked up doesn't count towards their level.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import Sim, require_admin
from app.api.schemas import ScenarioOut, TriggerIn, TriggerOut, TruthOut

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_admin)])


@router.get("/scenarios")
def list_scenarios(sim: Sim) -> list[ScenarioOut]:
    """Loaded scenarios."""
    return [
        ScenarioOut.model_validate(s, from_attributes=True) for s in sim.engine.scenarios.values()
    ]


@router.post("/incidents", status_code=201)
def start_chosen_incident(body: TriggerIn, sim: Sim) -> TriggerOut:
    """Start an incident of your choice now."""
    if body.scenario_id not in sim.engine.scenarios:
        raise HTTPException(404, f"unknown scenario {body.scenario_id!r}")
    return TriggerOut(incident_id=sim.trigger(body.scenario_id).id)


@router.get("/incidents/{incident_id}/truth")
def read_truth(incident_id: str, sim: Sim) -> TruthOut:
    """The hidden ground truth of an incident."""
    try:
        incident = sim.look_up(incident_id)
    except KeyError:
        raise HTTPException(404, f"unknown incident {incident_id!r}") from None
    scenario = sim.engine.scenarios[incident.scenario_id]
    return TruthOut(
        scenario_id=scenario.id,
        scenario_name=scenario.name,
        category=scenario.category,
        incident=incident.model_dump(mode="json"),
    )
