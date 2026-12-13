"""Settings for the API and worker, read from environment variables or ``.env``."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.engine.scenario_loader import REPO_ROOT
from app.engine.units import Duration


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=REPO_ROOT / ".env", extra="ignore")

    time_scale: float = Field(default=1.0, gt=0, le=1000)
    """Simulated seconds per real second. Used when the worker creates a new simulation."""
    backfill: Duration = timedelta(hours=24)
    """Background noise written before a new simulation starts, as a baseline."""

    redis_url: str = "redis://localhost:6379/0"
    opensearch_url: str = "http://localhost:9200"
    opensearch_index: str = "soc-logs"
    database_url: str = f"sqlite:///{(REPO_ROOT / 'backend' / 'soc.sqlite3').as_posix()}"
    soc_scenarios_dir: Path = REPO_ROOT / "scenarios"

    analyst_name: str = "analyst"
    """Shown as the assignee of incidents the analyst has opened (single-player for now)."""
