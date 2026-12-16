"""Signing in with GitHub or Google (OAuth 2.0 authorization code flow, with PKCE)."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from app.config import Settings


class SignInError(RuntimeError):
    """The provider didn't confirm who this is."""


@dataclass(frozen=True)
class Identity:
    subject: str
    """Never changes, unlike a login or an address."""
    name: str
    login: str | None
    """GitHub login or verified Google address: what ADMINS refers to. Not stored."""


@dataclass(frozen=True)
class Provider:
    name: str
    client_id: str
    client_secret: str
    authorize_url: str
    token_url: str
    profile_url: str
    scope: str

    def redirect(self, callback: str, state: str, verifier: str) -> str:
        """Where to send the browser so that the player can agree."""
        digest = hashlib.sha256(verifier.encode()).digest()
        query = {
            "client_id": self.client_id,
            "redirect_uri": callback,
            "response_type": "code",
            "scope": self.scope,
            "state": state,
            "code_challenge": base64.urlsafe_b64encode(digest).decode().rstrip("="),
            "code_challenge_method": "S256",
        }
        return f"{self.authorize_url}?{urlencode(query)}"

    def identify(
        self, code: str, callback: str, verifier: str, transport: httpx.BaseTransport | None = None
    ) -> Identity:
        """Exchange the code the browser came back with for who the player is."""
        try:
            with httpx.Client(timeout=10, transport=transport) as client:
                answer = client.post(
                    self.token_url,
                    data={
                        "client_id": self.client_id,
                        "client_secret": self.client_secret,
                        "code": code,
                        "code_verifier": verifier,
                        "grant_type": "authorization_code",
                        "redirect_uri": callback,
                    },
                    headers={"Accept": "application/json"},
                )
                token = answer.raise_for_status().json().get("access_token")
                if not token:  # GitHub reports errors with status 200
                    raise SignInError(f"{self.name} refused the code")
                profile = client.get(
                    self.profile_url,
                    headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
                )
                return self._read(profile.raise_for_status().json())
        except (httpx.HTTPError, ValueError, KeyError, AttributeError) as exc:
            raise SignInError(f"{self.name}: {type(exc).__name__}") from exc

    def _read(self, profile: dict[str, Any]) -> Identity:
        if self.name == "github":
            login = str(profile["login"])
            return Identity(str(profile["id"]), str(profile.get("name") or login), login)
        # The address is only there if asked for, which `scope` does when it is needed.
        verified = profile.get("email") if profile.get("email_verified") is True else None
        return Identity(str(profile["sub"]), str(profile.get("name") or "Analyst"), verified)


def providers(settings: Settings) -> dict[str, Provider]:
    """The ones that have been set up."""
    known = [
        Provider(
            "github",
            settings.github_client_id,
            settings.github_client_secret,
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            "https://api.github.com/user",
            scope="",  # the public profile is enough
        ),
        Provider(
            "google",
            settings.google_client_id,
            settings.google_client_secret,
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            "https://openidconnect.googleapis.com/v1/userinfo",
            # The address is only read to recognise administrators.
            scope="openid profile email" if "google:" in settings.admins else "openid profile",
        ),
    ]
    return {p.name: p for p in known if p.client_id and p.client_secret}
