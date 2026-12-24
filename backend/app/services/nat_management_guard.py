"""Would this port forward or 1:1 NAT take the management traffic away from the firewall? (R12, G7/G8)

A destination NAT rewrites the destination of a packet BEFORE the filter rules look at it. A forward for "this firewall,
port 443" on the WAN sends the packet to some server inside, and nobody reaches the firewall's own web interface any more,
whatever the filter rules say. The same holds for a 1:1 NAT whose external address is the firewall's address. So a NAT
change is checked like a rule: the verdict for the packets OPNexus (and the configured management sources) send to the
firewall's management ports, before against after; "redirected" counts as lost.

How the firewall decides, as far as it matters here: the forwards are tried in the listed order and the first one that
matches decides. The ones OPNsense generates itself come first and are "no redirect" rules for the web interface and SSH
on the LAN address, so a forward cannot take those away. A forward whose fields cannot all be resolved is "unknown", never
"redirected". Outbound NAT only changes the source of packets that leave the firewall and is not checked.
"""
from __future__ import annotations

import copy
import ipaddress
from dataclasses import replace

from app.services.rule_analysis import context as ctx_mod, resolve
from app.services.rule_analysis.engine import UNKNOWN, Query
from app.services.rule_analysis.model import Endpoint, Outcome, t_and, t_not
from app.services import management_guard

SURE = "sure"
DRAFT = "opnexus-draft"


def _truthy(value) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _token(item: str) -> str:
    """OPNexus (and the OPNsense forms) also write the address of an interface as "wan_address"; the analysis knows it as "wanip"."""
    item = item.strip()
    return f"{item[:-len('_address')]}ip" if item.lower().endswith("_address") and len(item) > len("_address") else item


def _endpoint(raw, negated=False) -> Endpoint:
    raw = str(raw or "").strip()
    items = [] if raw.lower() in ("", "any") else [_token(i) for i in raw.split(",") if i.strip()]
    return Endpoint(raw=raw, negated=negated, items=items)


def _match(*outcomes: Outcome) -> Outcome:
    """All of them must match (Kleene AND; the reasons of the unknown ones are kept)."""
    return Outcome(t_and(*(o.value for o in outcomes)), [r for o in outcomes if o.value is None for r in o.reasons])


def _protocol_ok(value) -> bool | None:
    proto = str(value or "").strip().lower()
    if proto in ("", "any", "tcp", "tcp/udp"):
        return True
    return False if proto in ("udp", "icmp", "gre", "esp", "ah", "igmp", "ospf", "carp", "pfsync") else None


def _family_ok(value, src) -> bool:
    family = str(value or "").strip().lower()
    return not ((family == "inet" and src.version == 6) or (family == "inet6" and src.version == 4))


def _forward_matches(row: dict, ctx: ctx_mod.Context, q: Query, iface: str) -> Outcome:
    if _truthy(row.get("disabled")) or str(row.get("enabled", "1")).strip() == "0":
        return Outcome(False)
    proto = _protocol_ok(row.get("protocol"))
    if proto is False or not _family_ok(row.get("ipprotocol"), q.src):
        return Outcome(False)
    interfaces = {i.strip().lower() for i in str(row.get("interface") or "").split(",") if i.strip()}
    return _match(
        Outcome(proto),
        resolve.iface_match(interfaces, False, iface, ctx),
        resolve.endpoint_match(_endpoint(row.get("source.network"), _truthy(row.get("source.not"))), q.src, ctx),
        resolve.endpoint_match(_endpoint(row.get("destination.network"), _truthy(row.get("destination.not"))), q.dst, ctx),
        resolve.port_match(str(row.get("destination.port") or ""), q.dport, ctx),
        resolve.port_match(str(row.get("source.port") or ""), q.sport, ctx, ephemeral_default=True),
    )


def forward_verdict(ctx: ctx_mod.Context, q: Query, iface: str) -> tuple[str | None, str]:
    """("pass", sure): reaches the firewall; ("redirect", sure): sent elsewhere; (None, unknown): cannot tell."""
    rows = ctx.port_forwards
    if rows is None:
        return None, UNKNOWN
    unclear = False
    for row in rows:
        hit = _forward_matches(row, ctx, q, iface)
        if hit.value is False:
            continue
        if hit.value is None:
            unclear = True
            continue
        return ("pass", SURE) if _truthy(row.get("nordr")) else ("redirect", SURE)
    return (None, UNKNOWN) if unclear else ("pass", SURE)


def _binat_matches(row: dict, ctx: ctx_mod.Context, q: Query, iface: str) -> Outcome:
    """A 1:1 mapping takes the packets sent to its external address (the firewall's own address, when it is that)."""
    if str(row.get("enabled", "1")).strip() == "0" or _truthy(row.get("disabled")):
        return Outcome(False)
    if str(row.get("type") or "binat").strip().lower() != "binat":
        return Outcome(False)             # "nat" only translates the source of what leaves the firewall
    interfaces = {i.strip().lower() for i in str(row.get("interface") or "").split(",") if i.strip()}
    return _match(
        resolve.iface_match(interfaces, False, iface, ctx),
        resolve.endpoint_match(_endpoint(row.get("external")), q.dst, ctx),
        resolve.endpoint_match(_endpoint(row.get("destination_net"), _truthy(row.get("destination_not"))), q.src, ctx),
    )


def one_to_one_verdict(ctx: ctx_mod.Context, q: Query, iface: str) -> tuple[str | None, str]:
    rows = ctx.one_to_one
    if rows is None:
        return None, UNKNOWN
    unclear = False
    for row in rows:
        hit = _binat_matches(row, ctx, q, iface)
        if hit.value is False:
            continue
        if hit.value is None:
            unclear = True
            continue
        return "redirect", SURE
    return (None, UNKNOWN) if unclear else ("pass", SURE)


# ── Scenarios ────────────────────────────────────────────────────────────────────────────────────────────────

def _forward_row(payload: dict, uuid_: str) -> dict:
    source, destination = payload.get("source") or {}, payload.get("destination") or {}
    return {"uuid": uuid_, "disabled": payload.get("disabled", "0"), "interface": payload.get("interface"), "ipprotocol": payload.get("ipprotocol"),
            "protocol": payload.get("protocol"), "source.network": source.get("network"), "source.port": source.get("port"),
            "source.not": source.get("not", "0"), "destination.network": destination.get("network"), "destination.port": destination.get("port"),
            "destination.not": destination.get("not", "0"), "target": payload.get("target"), "local-port": payload.get("local-port"), "nordr": "0"}


def _put(rows: list[dict] | None, row: dict, existing_uuid: str | None) -> list[dict]:
    rows = copy.deepcopy(rows or [])
    for i, old in enumerate(rows):
        if existing_uuid and str(old.get("uuid", "")).lower() == existing_uuid.lower():
            rows[i] = {**row, "uuid": old["uuid"]}
            return rows
    return [*rows, row]


def port_forward_scenario(payload: dict, existing_uuid: str | None, ctx: ctx_mod.Context) -> management_guard.Scenario:
    after = _put(ctx.port_forwards, _forward_row(payload, DRAFT), existing_uuid)
    return management_guard.Scenario(before=replace(ctx), after=replace(ctx, port_forwards=after), verdict=forward_verdict,
                                     unreadable=ctx.port_forwards is None)


def one_to_one_scenario(payload: dict, existing_uuid: str | None, ctx: ctx_mod.Context) -> management_guard.Scenario:
    row = {"uuid": DRAFT, "enabled": payload.get("enabled", "1"), "type": payload.get("type"), "interface": payload.get("interface"),
           "external": payload.get("external"), "destination_net": payload.get("destination_net"), "destination_not": payload.get("destination_not", "0")}
    after = _put(ctx.one_to_one, row, existing_uuid)
    return management_guard.Scenario(before=replace(ctx), after=replace(ctx, one_to_one=after), verdict=one_to_one_verdict,
                                     unreadable=ctx.one_to_one is None)


# ── NPTv6 (1.47, B-6) ────────────────────────────────────────────────────────────────────────────────────────────
# pf: ``binat on <interface> inet6 from <internal prefix> -> <external prefix>`` (opnsense/core NptRule.php). What comes IN on that interface for an
# address of the external prefix is translated to the internal prefix, so it no longer reaches the firewall's own address. IPv4 is not touched.
# The external prefix of a rule with a track interface (or without any) is only known to the firewall: such a rule is "unknown" for an IPv6 packet.

def _npt_matches(row: dict, ctx: ctx_mod.Context, q: Query, iface: str) -> Outcome:
    if str(row.get("enabled", "1")).strip() == "0" or q.dst.version != 6:
        return Outcome(False)
    interfaces = {str(row.get("interface") or "").strip().lower()} - {""}
    external = str(row.get("destination_net") or "").strip()
    if external and not str(row.get("trackif") or "").strip():
        try:
            inside = Outcome(q.dst in ipaddress.ip_network(external, strict=False))
        except ValueError:
            inside = Outcome(None, ["NPT_PREFIX_UNREADABLE"])
    else:
        inside = Outcome(None, ["NPT_EXTERNAL_PREFIX_DYNAMIC"])
    return _match(resolve.iface_match(interfaces, False, iface, ctx), inside)


def npt_verdict(rows: list[dict], ctx: ctx_mod.Context, q: Query, iface: str) -> tuple[str | None, str]:
    unclear = False
    for row in rows:
        hit = _npt_matches(row, ctx, q, iface)
        if hit.value is False:
            continue
        if hit.value is None:
            unclear = True
            continue
        return "redirect", SURE
    return (None, UNKNOWN) if unclear else ("pass", SURE)


def npt_scenario(payload: dict, existing_uuid: str | None, live_rows: list[dict] | None, ctx: ctx_mod.Context) -> management_guard.Scenario:
    """``live_rows``: the NPT rules on the firewall now (None: not readable)."""
    row = {"uuid": DRAFT, "enabled": payload.get("enabled", "1"), "interface": payload.get("interface"),
           "destination_net": payload.get("destination_net"), "trackif": payload.get("trackif")}
    before, after = replace(ctx), replace(ctx)
    before_rows, after_rows = list(live_rows or []), _put(live_rows, row, existing_uuid)

    def verdict(c: ctx_mod.Context, q: Query, iface: str) -> tuple[str | None, str]:
        return npt_verdict(after_rows if c is after else before_rows, c, q, iface)

    return management_guard.Scenario(before=before, after=after, verdict=verdict, unreadable=live_rows is None)
