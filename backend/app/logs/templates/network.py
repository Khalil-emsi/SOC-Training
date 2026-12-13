"""Network sources: perimeter firewall traffic logs and the internal DNS resolver."""

from __future__ import annotations

from typing import Any

from app.logs.templates import EventContext, host_fields, template

FIREWALL = "fw-edge-01"
DNS_RESOLVER = "srv-dc-01"


def _ip_of(ctx: EventContext, host_var: str, ip_var: str) -> str:
    """An endpoint given either as an inventory host name or as a raw IP."""
    if host_var in ctx.vars:
        return str(ctx.host(ctx.vars[host_var]).ip)
    return ctx.var(ip_var)


def _direction(src_internal: bool, dst_internal: bool) -> str:
    if src_internal and dst_internal:
        return "internal"
    if src_internal:
        return "outbound"
    if dst_internal:
        return "inbound"
    return "external"


@template("network_flow")
def network_flow(ctx: EventContext) -> dict[str, Any]:
    src_ip = _ip_of(ctx, "src_host", "src_ip")
    dst_ip = _ip_of(ctx, "dst_host", "dst_ip")
    dst_port = int(ctx.var("dst_port", "443"))
    out_bytes = int(ctx.var("bytes", str(ctx.rng.randint(800, 60_000))))
    in_bytes = int(ctx.var("bytes_in", str(ctx.rng.randint(400, 20_000))))
    action = ctx.var("action", "allow")
    direction = _direction(ctx.is_internal(src_ip), ctx.is_internal(dst_ip))
    src_port = ctx.port()
    duration_ms = ctx.rng.randint(50, 120_000)
    fields: dict[str, Any] = {
        **host_fields(ctx, FIREWALL),
        "message": (
            f"action={action} proto=tcp src={src_ip} sport={src_port} dst={dst_ip} "
            f"dport={dst_port} sentbyte={out_bytes} rcvdbyte={in_bytes} duration={duration_ms}"
        ),
        "event.category": ["network"],
        "event.type": ["connection", "allowed" if action == "allow" else "denied"],
        "event.action": action,
        "event.outcome": "success" if action == "allow" else "failure",
        "event.module": "firewall",
        "event.dataset": "firewall.traffic",
        "event.duration": duration_ms * 1_000_000,
        "observer.name": FIREWALL,
        "observer.type": "firewall",
        "observer.vendor": "Fortinet",
        "observer.product": "FortiGate",
        "rule.name": ctx.var("rule", f"{direction}-default"),
        "source.ip": src_ip,
        "source.port": src_port,
        "source.bytes": out_bytes,
        "destination.ip": dst_ip,
        "destination.port": dst_port,
        "destination.bytes": in_bytes,
        "network.transport": "tcp",
        "network.direction": direction,
        "network.bytes": out_bytes + in_bytes,
    }
    if "dst_domain" in ctx.vars:
        fields["destination.domain"] = ctx.vars["dst_domain"]
    return fields


@template("dns_query")
def dns_query(ctx: EventContext) -> dict[str, Any]:
    client = ctx.host(ctx.var("host"))
    query = ctx.var("query")
    answer = ctx.vars.get("answer")
    qtype = ctx.var("qtype", "A")
    rcode = "NOERROR" if answer else ctx.var("response_code", "NXDOMAIN")
    fields: dict[str, Any] = {
        **host_fields(ctx, DNS_RESOLVER),
        "message": f"client {client.ip}#{ctx.port()} ({client.name}): query: {query} IN {qtype} "
        f"-> {answer or rcode}",
        "event.category": ["network"],
        "event.type": ["protocol"],
        "event.action": "dns_query",
        "event.outcome": "success" if answer else "failure",
        "event.module": "dns",
        "event.dataset": "dns.query_log",
        "source.ip": str(client.ip),
        "source.domain": client.name,
        "network.protocol": "dns",
        "network.transport": "udp",
        "dns.question.name": query,
        "dns.question.type": qtype,
        "dns.response_code": rcode,
    }
    if answer:
        fields["dns.answers.data"] = [answer]
    return fields
