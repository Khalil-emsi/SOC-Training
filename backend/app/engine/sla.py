"""Triage SLA: how long the analyst has to open an alert, in simulated time."""

from __future__ import annotations

from datetime import datetime, timedelta

from app.engine.schema import Severity

TRIAGE_SLA: dict[Severity, timedelta] = {
    Severity.P1: timedelta(minutes=5),
    Severity.P2: timedelta(minutes=15),
    Severity.P3: timedelta(minutes=30),
    Severity.P4: timedelta(minutes=60),
}

WARNING_FRACTION = 0.25
"""Warn once this share of the SLA is left."""


def due_at(severity: Severity, raised_at: datetime) -> datetime:
    return raised_at + TRIAGE_SLA[severity]


def warn_at(severity: Severity, raised_at: datetime) -> datetime:
    return raised_at + TRIAGE_SLA[severity] * (1 - WARNING_FRACTION)
