"""Web server access logs (nginx combined format)."""

from __future__ import annotations

from typing import Any

from app.logs.templates import EventContext, host_fields, template


@template("http_access")
def http_access(ctx: EventContext) -> dict[str, Any]:
    host = ctx.var("host")
    src_ip = ctx.var("src_ip")
    method = ctx.var("method", "GET")
    url = ctx.var("url", "/")
    status = int(ctx.var("status", "200"))
    size = int(ctx.var("bytes", str(ctx.rng.randint(300, 90_000))))
    agent = ctx.var("user_agent", "-")
    referrer = ctx.var("referrer", "-")
    path, _, query = url.partition("?")
    fields: dict[str, Any] = {
        **host_fields(ctx, host),
        "message": (
            f'{src_ip} - - [{ctx.at:%d/%b/%Y:%H:%M:%S +0000}] "{method} {url} HTTP/1.1" '
            f'{status} {size} "{referrer}" "{agent}"'
        ),
        "event.category": ["web"],
        "event.type": ["access"],
        "event.action": "http_request",
        "event.outcome": "success" if status < 400 else "failure",
        "event.module": "nginx",
        "event.dataset": "nginx.access",
        "source.ip": src_ip,
        "http.request.method": method,
        "http.response.status_code": status,
        "http.response.body.bytes": size,
        "url.original": url,
        "url.path": path,
        "user_agent.original": agent,
    }
    if query:
        fields["url.query"] = query
    return fields
