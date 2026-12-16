"""Settings for the API and worker, read from environment variables or ``.env``."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.engine.scenario_loader import REPO_ROOT
from app.engine.units import Duration

THIS_COMPUTER = {"localhost", "127.0.0.1", "::1"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=REPO_ROOT / ".env", extra="ignore")

    time_scale: float = Field(default=1.0, gt=0, le=60)
    """Simulated seconds per real second, for new games."""
    backfill: Duration = timedelta(hours=24)
    """Background noise written before a new game starts, as a baseline."""

    redis_url: str = "redis://localhost:6379/0"
    opensearch_url: str = "http://localhost:9200"
    database_url: str = f"sqlite:///{(REPO_ROOT / 'backend' / 'soc.sqlite3').as_posix()}"
    soc_scenarios_dir: Path = REPO_ROOT / "scenarios"

    public_url: str = "http://localhost:3000"
    """Where players open the console. Google and GitHub send them back here."""
    local_login: bool = False
    """Sign in by typing any name, without a password. Only for playing on your own computer."""
    github_client_id: str = ""
    github_client_secret: str = ""
    google_client_id: str = ""
    google_client_secret: str = ""
    admins: str = "local:*"
    """Who may see the answers: ``github:<login>`` or ``google:<email>``, separated by commas."""

    max_open_incidents: int = Field(default=5, ge=1)
    """Per player. Every running attack writes logs."""
    game_idle_days: int = Field(default=14, ge=1)
    """A game nobody has played for this long is deleted. Results are kept."""

    @field_validator("public_url")
    @classmethod
    def _no_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @model_validator(mode="after")
    def _local_login_stays_local(self) -> Self:
        if self.local_login and urlsplit(self.public_url).hostname not in THIS_COMPUTER:
            raise ValueError(
                "LOCAL_LOGIN lets anyone in under any name, so PUBLIC_URL must be on this computer"
            )
        return self

    @property
    def secure_cookies(self) -> bool:
        return self.public_url.startswith("https://")

    def is_admin(self, provider: str, login: str | None) -> bool:
        """``login`` is the GitHub login, the Google address, or the local name."""
        entries = {entry.strip().casefold() for entry in self.admins.split(",")}
        if provider == "local" and "local:*" in entries:
            return True
        return login is not None and f"{provider}:{login}".casefold() in entries
