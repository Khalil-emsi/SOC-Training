"""Email and cloud accounts: the mail gateway, mailboxes, and signing in to them.

Staff read their email in the cloud, from anywhere. So an attacker with somebody's password
needs none of the company's machines, and these logs name no computer: only an account, an
address, and the country that address is in.
"""

from __future__ import annotations

from typing import Any

from app.logs.templates import EventContext, host_fields, template

GATEWAY = "gw-mail-01"


def _address_of(ctx: EventContext, user: str) -> str:
    return f"{user}@{ctx.inventory.company.domain}"


def _domain_of(url: str) -> str:
    return url.partition("://")[2].partition("/")[0]


@template("email_delivered")
def email_delivered(ctx: EventContext) -> dict[str, Any]:
    """``from_user`` for a colleague, or ``sender`` for an address outside the company."""
    colleague = ctx.vars.get("from_user")
    sender = _address_of(ctx, colleague) if colleague else ctx.var("sender")
    recipients = [name.strip() for name in ctx.var("recipients").split(",")]
    to = [_address_of(ctx, name) for name in recipients]
    subject, message_id, url = ctx.var("subject"), ctx.var("message_id"), ctx.vars.get("url")
    fields: dict[str, Any] = {
        **host_fields(ctx, GATEWAY),
        "message": f'Email {message_id} from {sender} to {", ".join(to)}: "{subject}"'
        + (f" link={url}" if url else ""),
        "event.category": ["email"],
        "event.type": ["info"],
        "event.action": "email_delivered",
        "event.outcome": "success",
        "event.module": "mail_gateway",
        "event.dataset": "mail_gateway.log",
        "email.message_id": message_id,
        "email.direction": "internal" if colleague else "inbound",
        "email.from.address": sender,
        "email.to.address": to,
        "email.subject": subject,
        "user.target.name": recipients,
    }
    if colleague:
        fields["user.name"] = colleague
    if url:
        fields["url.original"] = url
        fields["url.domain"] = _domain_of(url)
    return fields


@template("email_reported")
def email_reported(ctx: EventContext) -> dict[str, Any]:
    """Somebody pressed the "report this email" button."""
    user, message_id, subject = ctx.var("user"), ctx.var("message_id"), ctx.var("subject")
    return {
        **host_fields(ctx, GATEWAY),
        "message": f'{user} reported email {message_id} as suspicious: "{subject}"',
        "event.category": ["email"],
        "event.type": ["info"],
        "event.action": "email_reported",
        "event.outcome": "success",
        "event.module": "mail_gateway",
        "event.dataset": "mail_gateway.log",
        "email.message_id": message_id,
        "email.subject": subject,
        "user.name": user,
    }


def _cloud(ctx: EventContext, action: str, text: str) -> dict[str, Any]:
    """Something done with a cloud account, over the internet."""
    src_ip, country = ctx.var("src_ip"), ctx.var("country", "France")
    return {
        "message": f"{text} from {src_ip} ({country})",
        "event.action": action,
        "event.outcome": "success",
        "event.module": "cloud_accounts",
        "event.dataset": "cloud_accounts.audit",
        "user.name": ctx.var("user"),
        "source.ip": src_ip,
        "source.geo.country_name": country,
    }


@template("cloud_signin")
def cloud_signin(ctx: EventContext) -> dict[str, Any]:
    user, app = ctx.var("user"), ctx.var("app", "Webmail")
    outcome = ctx.var("outcome", "success")
    result = "signed in to" if outcome == "success" else "failed to sign in to"
    return {
        **_cloud(ctx, "cloud_signin", f"{user} {result} {app}"),
        "event.category": ["authentication"],
        "event.type": ["start"],
        "event.outcome": outcome,
        "application.name": app,
    }


@template("mailbox_read")
def mailbox_read(ctx: EventContext) -> dict[str, Any]:
    user, app = ctx.var("user"), ctx.var("app", "Webmail")
    count = int(ctx.var("count", str(ctx.rng.randint(1, 12))))
    emails = "1 email" if count == 1 else f"{count} emails"
    return {
        **_cloud(ctx, "mailbox_read", f"{app} read {emails} in the mailbox of {user}"),
        "event.category": ["email"],
        "event.type": ["access"],
        "application.name": app,
    }


@template("mailbox_rule_created")
def mailbox_rule_created(ctx: EventContext) -> dict[str, Any]:
    user, name, rule = ctx.var("user"), ctx.var("name"), ctx.var("rule")
    return {
        **_cloud(ctx, "mailbox_rule_created", f'{user} created mailbox rule "{name}": {rule},'),
        "event.category": ["email", "configuration"],
        "event.type": ["creation"],
        "rule.name": name,
    }


@template("app_connected")
def app_connected(ctx: EventContext) -> dict[str, Any]:
    user, app = ctx.var("user"), ctx.var("app")
    allowed = ctx.var("allowed", "read your calendar")
    return {
        **_cloud(ctx, "app_connected", f'{user} allowed the app "{app}" to {allowed},'),
        "event.category": ["iam", "configuration"],
        "event.type": ["creation"],
        "application.name": app,
    }
