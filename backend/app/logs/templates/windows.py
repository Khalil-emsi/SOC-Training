"""Windows Security event log: 4624 logon, 4625 failed logon, 4688 process creation."""

from __future__ import annotations

from typing import Any

from app.logs.templates import EventContext, host_fields, template

DOMAIN = "HALCYON"

LOGON_TYPES = {
    "2": "Interactive",
    "3": "Network",
    "7": "Unlock",
    "10": "RemoteInteractive",
    "11": "CachedInteractive",
}

# 4625 failure reasons: (Status, SubStatus, text)
FAILURE_REASONS = {
    "bad_password": ("0xC000006D", "0xC000006A", "Unknown user name or bad password."),
    "unknown_user": ("0xC000006D", "0xC0000064", "Unknown user name or bad password."),
    "locked_out": ("0xC0000234", "0x0", "Account locked out."),
}


def _win(ctx: EventContext, host: str, event_id: str) -> dict[str, Any]:
    return {
        **host_fields(ctx, host),
        "event.code": event_id,
        "event.module": "windows",
        "event.dataset": "windows.security",
        "winlog.event_id": event_id,
        "winlog.channel": "Security",
        "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
        "user.domain": DOMAIN,
    }


@template("win_logon_success")
def win_logon_success(ctx: EventContext) -> dict[str, Any]:
    host, user = ctx.var("host"), ctx.var("user")
    logon_type = ctx.var("logon_type", "2")
    src_ip = ctx.vars.get("src_ip")
    fields = {
        **_win(ctx, host, "4624"),
        "message": (
            f"An account was successfully logged on. Account: {DOMAIN}\\{user} "
            f"Logon Type: {logon_type} ({LOGON_TYPES.get(logon_type, '?')})"
            + (f" Source Network Address: {src_ip}" if src_ip else "")
        ),
        "event.category": ["authentication"],
        "event.type": ["start"],
        "event.action": "logged-in",
        "event.outcome": "success",
        "user.name": user,
        "winlog.logon.type": LOGON_TYPES.get(logon_type, logon_type),
    }
    if src_ip:
        fields["source.ip"] = src_ip
    return fields


@template("win_logon_failed")
def win_logon_failed(ctx: EventContext) -> dict[str, Any]:
    host, user = ctx.var("host"), ctx.var("user")
    logon_type = ctx.var("logon_type", "2")
    status, sub_status, reason = FAILURE_REASONS[ctx.var("reason", "bad_password")]
    src_ip = ctx.vars.get("src_ip")
    fields = {
        **_win(ctx, host, "4625"),
        "message": (
            f"An account failed to log on. Account: {DOMAIN}\\{user} "
            f"Logon Type: {logon_type} Failure Reason: {reason}"
            + (f" Source Network Address: {src_ip}" if src_ip else "")
        ),
        "event.category": ["authentication"],
        "event.type": ["start"],
        "event.action": "logon-failed",
        "event.outcome": "failure",
        "user.name": user,
        "winlog.logon.type": LOGON_TYPES.get(logon_type, logon_type),
        "winlog.event_data.Status": status,
        "winlog.event_data.SubStatus": sub_status,
    }
    if src_ip:
        fields["source.ip"] = src_ip
    return fields


@template("win_process_created")
def win_process_created(ctx: EventContext) -> dict[str, Any]:
    host, user, command = ctx.var("host"), ctx.var("user"), ctx.var("command_line")
    parent = ctx.var("parent", "explorer.exe")
    executable = command.split('"')[1] if command.startswith('"') else command.split()[0]
    name = executable.rsplit("\\", 1)[-1]
    return {
        **_win(ctx, host, "4688"),
        "message": f"A new process has been created. Creator: {DOMAIN}\\{user} "
        f"New Process Name: {executable} Process Command Line: {command}",
        "event.category": ["process"],
        "event.type": ["start"],
        "event.action": "created-process",
        "event.outcome": "success",
        "user.name": user,
        "process.name": name,
        "process.executable": executable,
        "process.pid": ctx.pid(),
        "process.command_line": command,
        "process.parent.name": parent,
    }
