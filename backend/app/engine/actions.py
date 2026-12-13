"""Catalogue of analyst response actions (spec §4).

Each action has a target type, a simulated duration (the attack timer keeps running while
it executes), and a flag saying whether it disrupts the business when aimed at the wrong
thing. The engine uses this for target inference and default consequences.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum


class ActionName(StrEnum):
    ISOLATE_HOST = "isolate_host"
    DISABLE_ACCOUNT = "disable_account"
    KILL_SESSIONS = "kill_sessions"
    REVOKE_TOKENS = "revoke_tokens"
    RESET_PASSWORD = "reset_password"
    BLOCK_IP = "block_ip"
    BLOCK_DOMAIN = "block_domain"
    COLLECT_FORENSICS = "collect_forensics"
    REIMAGE_HOST = "reimage_host"
    ROTATE_CLOUD_KEYS = "rotate_cloud_keys"
    QUARANTINE_EMAIL = "quarantine_email"
    ESCALATE_L2 = "escalate_l2"
    CLOSE_FALSE_POSITIVE = "close_false_positive"
    CLOSE_BENIGN_TRUE_POSITIVE = "close_benign_true_positive"
    CLOSE_TRUE_POSITIVE = "close_true_positive"


class TargetType(StrEnum):
    HOST = "host"
    USER = "user"
    IP = "ip"
    DOMAIN = "domain"
    CLOUD_KEY = "cloud_key"
    MESSAGE = "message"
    INCIDENT = "incident"


@dataclass(frozen=True)
class ActionSpec:
    target_type: TargetType
    duration: timedelta = timedelta(0)
    disruptive: bool = False
    """Hurts the business if aimed at a critical host or a VIP user that isn't compromised."""


ACTIONS: dict[ActionName, ActionSpec] = {
    ActionName.ISOLATE_HOST: ActionSpec(TargetType.HOST, timedelta(minutes=1), disruptive=True),
    ActionName.DISABLE_ACCOUNT: ActionSpec(TargetType.USER, disruptive=True),
    ActionName.KILL_SESSIONS: ActionSpec(TargetType.USER),
    ActionName.REVOKE_TOKENS: ActionSpec(TargetType.USER),
    ActionName.RESET_PASSWORD: ActionSpec(TargetType.USER),
    ActionName.BLOCK_IP: ActionSpec(TargetType.IP),
    ActionName.BLOCK_DOMAIN: ActionSpec(TargetType.DOMAIN, disruptive=True),
    ActionName.COLLECT_FORENSICS: ActionSpec(TargetType.HOST, timedelta(minutes=5)),
    ActionName.REIMAGE_HOST: ActionSpec(TargetType.HOST, timedelta(minutes=10), disruptive=True),
    ActionName.ROTATE_CLOUD_KEYS: ActionSpec(TargetType.CLOUD_KEY),
    ActionName.QUARANTINE_EMAIL: ActionSpec(TargetType.MESSAGE),
    ActionName.ESCALATE_L2: ActionSpec(TargetType.INCIDENT),
    ActionName.CLOSE_FALSE_POSITIVE: ActionSpec(TargetType.INCIDENT),
    ActionName.CLOSE_BENIGN_TRUE_POSITIVE: ActionSpec(TargetType.INCIDENT),
    ActionName.CLOSE_TRUE_POSITIVE: ActionSpec(TargetType.INCIDENT),
}

# Asset keys the engine looks at when a scenario rule omits `target`, by target type.
# `attacker_ip` is a runtime variable: the attacker's current IP after any rotations.
DEFAULT_TARGET_VARS: dict[TargetType, str] = {
    TargetType.HOST: "target_host",
    TargetType.USER: "compromised_user",
    TargetType.IP: "attacker_ip",
    TargetType.DOMAIN: "malicious_domain",
    TargetType.CLOUD_KEY: "leaked_key",
    TargetType.MESSAGE: "message_id",
}

# An action no rule covers is judged by the rule for this one, if the state has it. Both of
# these say "this is not an attack", so scenarios only need to tell them apart if they want to.
RULE_FALLBACKS: dict[ActionName, ActionName] = {
    ActionName.CLOSE_BENIGN_TRUE_POSITIVE: ActionName.CLOSE_FALSE_POSITIVE,
}

# Business impact when an action that no rule covers hits a critical host or VIP user.
DEFAULT_CRITICAL_IMPACT = 25


def parse_action_key(key: str) -> tuple[ActionName, ...]:
    """Split a rule key such as ``disable_account+kill_sessions`` into action names."""
    parts = [p.strip() for p in key.split("+")]
    try:
        names = tuple(ActionName(p) for p in parts)
    except ValueError:
        valid = ", ".join(a.value for a in ActionName)
        raise ValueError(f"unknown action in {key!r}; valid actions: {valid}") from None
    if len(set(names)) != len(names):
        raise ValueError(f"action {key!r} repeats an action")
    return names
