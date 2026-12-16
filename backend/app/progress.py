"""What a player has achieved: the results of closed incidents, and a level.

Only the first time an incident is closed counts, as closing it shows the answer. Results are
kept when the player starts over.
"""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import GameRow, ResultRow

GOOD_ENOUGH = 60
"""The score from which an incident counts as handled well: a C or better."""

LEVELS = [
    (0, "Trainee"),
    (3, "Junior analyst"),
    (10, "Analyst"),
    (25, "Senior analyst"),
    (50, "Lead analyst"),
]
"""Incidents handled well, and the level they earn."""


def level(handled_well: int) -> tuple[str, str | None, int]:
    """The level, the next one, and how many more incidents that takes."""
    reached = [(least, name) for least, name in LEVELS if handled_well >= least]
    ahead = [(least, name) for least, name in LEVELS if handled_well < least]
    following = ahead[0] if ahead else None
    return (
        reached[-1][1],
        following[1] if following else None,
        following[0] - handled_well if following else 0,
    )


def totals(session: Session, user_id: str) -> tuple[int, int, int | None]:
    """Counted results: how many, how many handled well, and the average score."""
    counted = select(ResultRow.score).where(ResultRow.user_id == user_id, ResultRow.counted)
    scores = counted.subquery()
    count, average = session.execute(
        select(func.count(), func.avg(scores.c.score)).select_from(scores)
    ).one()
    well = session.scalar(
        select(func.count()).select_from(scores).where(scores.c.score >= GOOD_ENOUGH)
    )
    return count, well or 0, None if average is None else round(average)


def current_simulation(session: Session, user_id: str) -> str | None:
    """The one whose incidents can still be opened. Results of earlier ones are all that's left."""
    return session.scalar(select(GameRow.simulation_id).where(GameRow.user_id == user_id))


def latest(session: Session, user_id: str, limit: int = 50) -> list[ResultRow]:
    return list(
        session.scalars(
            select(ResultRow)
            .where(ResultRow.user_id == user_id)
            .order_by(ResultRow.closed_at.desc(), ResultRow.id.desc())
            .limit(limit)
        )
    )
