"""Linux sources: sshd (auth.log), cron, auditd process execution, file integrity."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any

from app.logs.templates import EventContext, host_fields, ip_of, template

# Usernames brute-force tools cycle through when the scenario doesn't name one.
SPRAY_USERNAMES = [
    "root", "admin", "ubuntu", "test", "user", "oracle", "postgres", "git", "ftpuser",
    "deploy", "jenkins", "pi", "support", "guest", "www-data", "ansible",
]  # fmt: skip

# Accounts that exist on every Linux host even though they aren't in the inventory.
SYSTEM_ACCOUNTS = {"root", "www-data", "postgres"}


def _account_exists(ctx: EventContext, user: str) -> bool:
    return user in SYSTEM_ACCOUNTS or user in ctx.inventory.users_by_name


def _syslog(ctx: EventContext, host: str, program: str, pid: int, text: str) -> str:
    return f"{ctx.at:%b %d %H:%M:%S} {host} {program}[{pid}]: {text}"


@template("ssh_auth_failed")
def ssh_auth_failed(ctx: EventContext) -> dict[str, Any]:
    host = ctx.var("host")
    src_ip = ip_of(ctx, "src_host", "src_ip")
    user = ctx.vars.get("user") or ctx.rng.choice(SPRAY_USERNAMES)
    port, pid = ctx.port(), ctx.pid()
    invalid = "" if _account_exists(ctx, user) else "invalid user "
    return {
        **host_fields(ctx, host),
        "message": _syslog(
            ctx, host, "sshd", pid,
            f"Failed password for {invalid}{user} from {src_ip} port {port} ssh2",
        ),
        "event.category": ["authentication"],
        "event.type": ["start"],
        "event.action": "ssh_login",
        "event.outcome": "failure",
        "event.module": "system",
        "event.dataset": "system.auth",
        "user.name": user,
        "source.ip": src_ip,
        "source.port": port,
        "process.name": "sshd",
        "process.pid": pid,
    }  # fmt: skip


@template("ssh_auth_success")
def ssh_auth_success(ctx: EventContext) -> dict[str, Any]:
    host = ctx.var("host")
    src_ip = ip_of(ctx, "src_host", "src_ip")
    user = ctx.var("user")
    method = ctx.var("method", "password")
    port, pid = ctx.port(), ctx.pid()
    return {
        **host_fields(ctx, host),
        "message": _syslog(
            ctx, host, "sshd", pid, f"Accepted {method} for {user} from {src_ip} port {port} ssh2"
        ),
        "event.category": ["authentication", "session"],
        "event.type": ["start"],
        "event.action": "ssh_login",
        "event.outcome": "success",
        "event.module": "system",
        "event.dataset": "system.auth",
        "user.name": user,
        "source.ip": src_ip,
        "source.port": port,
        "process.name": "sshd",
        "process.pid": pid,
    }


@template("cron_modified")
def cron_modified(ctx: EventContext) -> dict[str, Any]:
    host, user = ctx.var("host"), ctx.var("user")
    pid = ctx.pid()
    return {
        **host_fields(ctx, host),
        "message": _syslog(ctx, host, "crontab", pid, f"({user}) REPLACE ({user})"),
        "event.category": ["configuration"],
        "event.type": ["change"],
        "event.action": "crontab_replaced",
        "event.outcome": "success",
        "event.module": "system",
        "event.dataset": "system.syslog",
        "user.name": user,
        "process.name": "crontab",
        "process.pid": pid,
        "file.path": f"/var/spool/cron/crontabs/{user}",
    }


@template("cron_job_run")
def cron_job_run(ctx: EventContext) -> dict[str, Any]:
    host, user, command = ctx.var("host"), ctx.var("user"), ctx.var("command_line")
    pid = ctx.pid()
    return {
        **host_fields(ctx, host),
        "message": _syslog(ctx, host, "CRON", pid, f"({user}) CMD ({command})"),
        "event.category": ["process"],
        "event.type": ["start"],
        "event.action": "cron_job_started",
        "event.outcome": "success",
        "event.module": "system",
        "event.dataset": "system.syslog",
        "user.name": user,
        "process.name": "cron",
        "process.pid": pid,
        "process.command_line": command,
    }


@template("process_start")
def process_start(ctx: EventContext) -> dict[str, Any]:
    host, user, command = ctx.var("host"), ctx.var("user"), ctx.var("command_line")
    parent = ctx.var("parent", "bash")
    executable = command.split()[0]
    name = PurePosixPath(executable).name
    pid = ctx.pid()
    return {
        **host_fields(ctx, host),
        "message": f"execve by {user}: {command}",
        "event.category": ["process"],
        "event.type": ["start"],
        "event.action": "executed",
        "event.outcome": "success",
        "event.module": "auditd",
        "event.dataset": "auditd.log",
        "user.name": user,
        "process.name": name,
        "process.executable": executable,
        "process.pid": pid,
        "process.command_line": command,
        "process.parent.name": parent,
        "process.parent.pid": ctx.pid(),
    }


@template("file_created")
def file_created(ctx: EventContext) -> dict[str, Any]:
    host, path = ctx.var("host"), ctx.var("path")
    user = ctx.var("user", "root")
    p = PurePosixPath(path)
    return {
        **host_fields(ctx, host),
        "message": f"File created: {path}",
        "event.category": ["file"],
        "event.type": ["creation"],
        "event.action": "created",
        "event.outcome": "success",
        "event.module": "file_integrity",
        "event.dataset": "file_integrity",
        "user.name": user,
        "file.path": path,
        "file.name": p.name,
        "file.directory": str(p.parent),
    }
