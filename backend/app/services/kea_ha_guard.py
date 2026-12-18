"""The protection of Kea's high availability when it is WRITTEN (1.45 K1; plan 1.44.1 sections 3.2 and 3.3).

What the firewall does not check: its model has no rule across the HA fields (`KeaDhcpv4::performValidation` has none), so a wrong peer list or a name that
does not match the node is saved, applied, and Kea then waits for a partner that never comes (live 2026-12-14: the primary stays in "waiting" and answers
no DHCP) or does not start at all. The change flow asks here what the change would do, ``assess`` turns the answer into the verdicts below. Like
``kea_settings_guard``: ``read`` makes the reads (one place, a batch memo or a test can replace them), ``assess`` is a pure function of the change and that
answer. Nothing of a lease and no secret passes here: names, roles, host and port of a peer URL (cut down like ``kea_ha_service`` does), a service state, a
firmware version.

Changes of the table `kea_peer` (name, role, url) and of the three HA fields of `kea_settings` (`ha.enabled`, `ha.this_server_name`,
`ha.max_unacked_clients`):

    HA comes ON without exactly one primary and one standby peer     -> block   kea_ha_peers_invalid (also a peer change that breaks a valid pair while
                                                                                HA is on; a pair that was wrong before is not blocked for being edited)
    the name of this node (or of a partner) is none of the peer names  -> block   kea_ha_name_not_in_peers (LIVE-K0: with an empty `this_server_name` Kea
                                                                                takes the HOST NAME; no peer of that name = "no peer configuration specified",
                                                                                Kea stays off and `reconfigure` still answers ok. HA comes on, the name is
                                                                                changed, or a peer change would take the node's own name out of the list)
    a peer is deleted while HA is on                                 -> block   kea_ha_delete_peer_while_on (switch HA off first)
    an explicit server name while Kea is in the OPNsense sync        -> block   kea_ha_name_explicit_synced (LIVE-K0: the sync copies it, the partner then binds
                                                                                the address of the primary and its Kea does not start; empty = every node
                                                                                takes its own host name)
    the port of a peer URL is the port of the Control Agent          -> risk    kea_ha_peer_port_ctrl_agent (LIVE-K0: HA ran with the agent on loopback and the
                                                                                peers on its port; an agent that is switched off holds no port)
    HA comes ON                                                      -> risk    kea_ha_dhcp_gap (LIVE-K0: about 25 s without DHCP even in the best order)
    HA comes ON while dnsmasq hands out addresses on this firewall   -> risk    kea_ha_dnsmasq_dhcp_active (Kea gets no socket and `service/status` still says running)
    HA comes ON and the partner runs no Kea (off, not installed, not
        readable) or Kea is not in the OPNsense sync from here       -> risk    kea_ha_partner_not_ready (the primary answers no DHCP until the partner is there)
    HA comes ON and OPNexus knows no partner of this firewall          -> risk    kea_ha_partner_unknown (the same hazard, nobody to ask)
    the address of a peer URL belongs to no node of the cluster      -> risk    kea_ha_peer_not_a_node (an IP address only; not decided while an interface
                                                                                list of a node is incomplete)
    HA comes ON and the nodes run different firmware                 -> risk    kea_ha_firmware_differs
    HA or Kea is switched OFF while Kea is in the sync to a partner   -> risk    kea_ha_partner_daemon_may_keep_running (live K1 2026-12-15: after the teardown over the
                                                                                sync the Kea daemon of the partner kept running although `kea/service/status` said
                                                                                "disabled"; only a restart of the firewall stopped it, and dnsmasq could not start on the
                                                                                busy DHCP port. OPNexus cannot repair that, it says so. UNCHECKED: whether this is the
                                                                                26.7 behaviour or the order of the sync)

The block on a receiver of the sync (``kea_ha_sync_target``) is the general one of ``network_kinds_dhcp`` and applies to both kinds as to every Kea kind.
Measured live (LIVE-K0.md, 2026-12-14, OPNsense 26.7.10, Kea 3.0.5): the name rules, the Control Agent port, the gap, the dnsmasq socket. UNCHECKED: the
service states of a partner that has Kea switched off beyond "stopped" and "disabled" (read as given by ``service/status``).
"""
from __future__ import annotations

import asyncio

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.services import dhcp_service, ha_sync_service, kea_ha_service, kea_settings_guard, network_service, opnsense_client
from app.services.network_kinds_core import flatten, memoized
from app.services.network_kinds_core import ip as _ip
from app.services.network_kinds_core import risk as _risk
from app.services.opnsense_client import OpnsenseAPIError

PEER_KIND = "kea_peer"
ROLES = ("primary", "standby")
ENABLED, NAME, UNACKED = kea_settings_guard.HA_ENABLED, kea_settings_guard.HA_NAME, kea_settings_guard.HA_UNACKED
KEA_ENABLED = kea_settings_guard.ENABLED          # `general.enabled`: Kea itself
HA_FIELDS = kea_settings_guard.HA_FIELDS
MAX_PEERS = kea_ha_service.MAX_PEERS
SHOWN = 5                               # names in a message


def concerns(kind: str, fields) -> bool:
    """Whether a change of ``kind`` with these fields has anything to do with the high availability (the read is made for these only): the peers, the HA
    fields, and a switch that turns Kea itself OFF (the partner may keep its daemon, see ``kea_ha_partner_daemon_may_keep_running``)."""
    return kind == PEER_KIND or (kind == "kea_settings" and (any(f in HA_FIELDS for f in fields) or (isinstance(fields, dict) and fields.get(KEA_ENABLED) == "0")))


def default_port(url) -> int | None:
    """The port a peer URL means: the one it names, else the default of its scheme (http 80, https 443). None when the URL cannot be read."""
    host, port = kea_ha_service.split_url(url)
    if not host:
        return None
    if port is not None:
        return port
    return 443 if str(url).strip().lower().startswith("https:") else 80


def _row(raw: dict) -> dict:
    host, port = kea_ha_service.split_url(raw.get("url"))
    return {"uuid": str(raw.get("uuid") or ""), "name": str(raw.get("name") or "").strip(), "role": str(raw.get("role") or "").strip().lower(),
            "url_host": host, "port": default_port(raw.get("url"))}


def valid_pair(peers: list[dict]) -> bool:
    """Exactly two peers, one primary and one standby: the only layout OPNsense's hot-standby HA has."""
    roles = sorted(p["role"] for p in peers)
    return roles == ["primary", "standby"]


def after_peers(peers: list[dict], action: str, uuid: str | None, after: dict) -> list[dict]:
    """The peer list as it will be after the change (``after`` = the object as it will be; empty for a delete)."""
    new = {"uuid": uuid or "", "name": str(after.get("name") or "").strip(), "role": str(after.get("role") or "").strip().lower(),
           "url_host": kea_ha_service.split_url(after.get("url"))[0], "port": default_port(after.get("url"))}
    if action == "add":
        return [*peers, {**new, "uuid": "(new)"}]
    if action == "del":
        return [p for p in peers if p["uuid"] != uuid]
    return [new if p["uuid"] == uuid else p for p in peers]


# ── reads ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@memoized
async def _partners(db: AsyncSession, host: OpnsenseHost) -> list[OpnsenseHost]:
    if not host.cluster_name:
        return []
    return list((await db.scalars(select(OpnsenseHost).where(
        OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.id != host.id, OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all())


async def _kea_state(host: OpnsenseHost) -> str:
    """"running" | "stopped" | "disabled" | "not_installed" | "unknown" of the Kea service of a node (``kea/service/status``; 404 = no Kea)."""
    try:
        state = kea_ha_service.parse_service_state(await opnsense_client.service_status(host, "kea"))
    except OpnsenseAPIError as exc:
        return "not_installed" if int(getattr(exc, "status", 0) or 0) == 404 else "unknown"
    return state or "unknown"


async def _firmware(host: OpnsenseHost) -> str | None:
    try:
        version = str((await opnsense_client.get_firmware_info(host)).get("product_version") or "").strip()
    except OpnsenseAPIError:
        return None
    return version or None


async def _ctrl_agent(host: OpnsenseHost) -> dict:
    """{"port": int | None, "enabled": bool | None} of the Control Agent. A restricted API user may lack the right (page-dhcp-kea-v4-ctrl-agent, LIVE-K0): then both are None and no
    verdict is made."""
    try:
        _host, port, enabled = kea_ha_service.parse_ctrl_agent(await opnsense_client.kea_ctrl_agent_settings(host))
    except OpnsenseAPIError:
        return {"port": None, "enabled": None}
    return {"port": port, "enabled": enabled}


async def _peers(host: OpnsenseHost) -> list[dict] | None:
    """The peers as they are now (None = not readable)."""
    try:
        answer = await opnsense_client.kea_search_peers(host)
    except OpnsenseAPIError:
        return None
    rows = answer.get("rows", []) if isinstance(answer, dict) else []
    return [_row(r) for r in rows if isinstance(r, dict)][:MAX_PEERS]


async def _node_name(host: OpnsenseHost) -> str:
    """The name a node uses in the HA ("" = not readable): its `this_server_name`, else the answer's `%this_server_name` (the host name)."""
    try:
        read_ = kea_ha_service.parse(await opnsense_client.kea_dhcpv4_settings(host), None)
    except OpnsenseAPIError:
        return ""
    return read_.ha.this_server_name_effective if read_.ha else ""


async def _ha_now(host: OpnsenseHost) -> bool:
    node = flatten("kea_settings", await opnsense_client.get_settings_item(host, "kea_settings", [ENABLED]))
    return node.get(ENABLED, "") == "1"


# Public names for the sync trigger (ha_sync_restart_service), which reads the same two facts.
kea_state = _kea_state
ha_enabled = _ha_now
partners = _partners


async def read(db: AsyncSession, host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict, *, ahead: dict | None = None) -> dict:
    """What ``assess`` needs. Keys: ``uuid``; ``ha_on`` (bool: HA is on now); ``peers`` (list | None: the peers now, [{uuid, name, role, url_host, port}]);
    ``ctrl`` ({"port", "enabled"}); ``partners`` ([{name, state, firmware}] of the other enabled nodes of the cluster, ``state`` as ``_kea_state``);
    ``own_firmware``; ``own_name`` (this node's effective name), ``partner_names`` ([(host, effective name)]), ``dnsmasq_dhcp`` (True / False / None: dnsmasq hands out addresses here); ``in_sync`` (bool | None: this firewall is the source of the Kea sync; None = not known); ``addresses`` (frozenset | None: the addresses
    of all nodes) and ``addresses_complete`` (bool). Only what the change can need is read: a peer delete asks nothing but the HA switch.
    ``ahead`` (1.45 K2, the rows of a batch; None = judge the firewall as it is): ``peers`` = the peers as the rows before this one leave them (same shape as
    ``peers``), it stands for the list read from the firewall, so that the switch-on row of the assistant is judged against the peers its own batch adds;
    ``ha_on`` = the HA switch as the batch leaves it (False when a later row switches it off: the peers may go with it, the batch is applied as a whole)."""
    ahead = ahead or {}
    ctx: dict = {"uuid": uuid}
    if kind == PEER_KIND:
        ctx["ha_on"] = ahead["ha_on"] if "ha_on" in ahead else await _ha_now(host)
    if kind == PEER_KIND and action == "del":
        return ctx
    settings = kind == "kea_settings"
    enabling = settings and fields.get(ENABLED) == "1"
    renaming = settings and bool(fields.get(NAME))
    if enabling or renaming or kind == PEER_KIND:
        ctx["peers"] = ahead["peers"] if ahead.get("peers") is not None else await _peers(host)
    if enabling or (kind == PEER_KIND and ctx.get("ha_on")):
        ctx["own_name"] = await _node_name(host)
    if kind == PEER_KIND and "url" in fields:
        ctx["ctrl"] = await _ctrl_agent(host)
    switching_off = settings and (fields.get(ENABLED) == "0" or fields.get(KEA_ENABLED) == "0")
    if switching_off and not (enabling or renaming):
        partners = await _partners(db, host)
        if partners:
            try:
                role = await ha_sync_service.sync_role(db, host, ha_sync_service.KEA)
                ctx["in_sync"] = {"source": True, "none": False}.get(role.role)
            except OpnsenseAPIError:
                ctx["in_sync"] = None
            ctx["partners"] = [{"name": p.name, "state": "", "firmware": ""} for p in partners]
        return ctx
    if not (enabling or renaming or (kind == PEER_KIND and "url" in fields)):
        return ctx
    partners = await _partners(db, host)
    if enabling or renaming:
        try:
            role = await ha_sync_service.sync_role(db, host, ha_sync_service.KEA)
            ctx["in_sync"] = {"source": True, "none": False}.get(role.role)
        except OpnsenseAPIError:
            ctx["in_sync"] = None
    if enabling:
        names = await asyncio.gather(*(_node_name(p) for p in partners))
        ctx["partner_names"] = [(p.name, n) for p, n in zip(partners, names) if n]
        try:
            ctx["dnsmasq_dhcp"] = (await dhcp_service.detect(host, fresh=True)).dnsmasq.enabled
        except OpnsenseAPIError:
            ctx["dnsmasq_dhcp"] = None
        states = await asyncio.gather(*(_kea_state(p) for p in partners))
        versions = await asyncio.gather(_firmware(host), *(_firmware(p) for p in partners))
        ctx["partners"] = [{"name": p.name, "state": s, "firmware": v} for p, s, v in zip(partners, states, versions[1:])]
        ctx["own_firmware"] = versions[0]
    if kind == PEER_KIND and "url" in fields:
        nodes = await asyncio.gather(*(ha_sync_service.node_addresses(h) for h in [host, *partners]))
        ctx["addresses"] = frozenset().union(*(a for a, _c in nodes)) if partners else None
        ctx["addresses_complete"] = all(c for _a, c in nodes)
    return ctx


# ── verdicts ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _names(items: list[str]) -> str:
    rest = len(items) - SHOWN
    return ", ".join(items[:SHOWN]) + (f" (+{rest})" if rest > 0 else "")


def _counts(peers: list[dict]) -> dict:
    return {"count": len(peers), "primary": sum(1 for p in peers if p["role"] == "primary"), "standby": sum(1 for p in peers if p["role"] == "standby")}


def assess(kind: str, action: str, before: dict, after: dict, ctx: dict | None, risks: list, warnings: list, blocks: list) -> None:
    """The verdicts in the module docstring. No ``ctx`` = nothing was read (a change that has nothing to do with HA): no verdict."""
    if not ctx:
        return
    if kind == "kea_settings":
        _assess_settings(before, after, ctx, risks, blocks)
    elif kind == PEER_KIND:
        _assess_peer(action, before, after, ctx, risks, blocks)


def _name_known(name: str, peers: list[dict]) -> bool:
    return name.casefold() in {p["name"].casefold() for p in peers}


def _assess_settings(before: dict, after: dict, ctx: dict, risks: list, blocks: list) -> None:
    on_before, on_after = before.get(ENABLED, "") == "1", after.get(ENABLED, "") == "1"
    name = after.get(NAME, "")
    peers = ctx.get("peers")
    kea_off = before.get(KEA_ENABLED, "") == "1" and after.get(KEA_ENABLED, "") == "0"
    if ((on_before and not on_after) or kea_off) and ctx.get("in_sync") is True and ctx.get("partners"):
        risks.append(_risk("kea_ha_partner_daemon_may_keep_running", partners=_names([p["name"] for p in ctx["partners"]])))
    if on_after and not on_before:
        if peers is not None and not valid_pair(peers):
            blocks.append(_risk("kea_ha_peers_invalid", **_counts(peers)))
        if peers is not None:
            # the node's own name (the explicit one of this change, else the one it uses now) and the partners' names must be peer names, or Kea does not start
            own = name or ctx.get("own_name") or ""
            missing = ([own] if own and not _name_known(own, peers) else []) + [n for _h, n in ctx.get("partner_names", []) if not _name_known(n, peers)]
            if missing:
                blocks.append(_risk("kea_ha_name_not_in_peers", names=_names(sorted(set(missing))), peers=_names([p["name"] for p in peers]) or "-"))
        problems = _partner_problems(ctx)
        if ctx.get("partners") == []:
            risks.append(_risk("kea_ha_partner_unknown"))
        elif problems:
            risks.append(_risk("kea_ha_partner_not_ready", partners=_names(problems)))
        if ctx.get("dnsmasq_dhcp") is True:
            risks.append(_risk("kea_ha_dnsmasq_dhcp_active"))
        versions = {p["firmware"] for p in ctx.get("partners", []) if p["firmware"]} | ({ctx["own_firmware"]} if ctx.get("own_firmware") else set())
        if len(versions) > 1:
            risks.append(_risk("kea_ha_firmware_differs", versions=_names(sorted(versions))))
        risks.append(_risk("kea_ha_dhcp_gap"))
    elif on_after and name and name != before.get(NAME, "") and peers is not None and not _name_known(name, peers):
        blocks.append(_risk("kea_ha_name_not_in_peers", names=name[:80], peers=_names([p["name"] for p in peers]) or "-"))
    if name and name != before.get(NAME, "") and ctx.get("in_sync") is True:
        blocks.append(_risk("kea_ha_name_explicit_synced", name=name[:80]))


def _partner_problems(ctx: dict) -> list[str]:
    """The partners that will not be there when HA comes up: those without a running Kea (off, not installed, not readable), and every partner when Kea is
    not in the sync from this firewall (it then never gets the HA configuration). No registered partner: ``kea_ha_partner_unknown`` says it, not this list."""
    partners = ctx.get("partners")
    if not partners:
        return []
    names = [p["name"] for p in partners if p["state"] != "running"]
    if ctx.get("in_sync") is False:
        names += [p["name"] for p in partners if p["name"] not in names]       # not in the sync: every partner is without the configuration
    return names


def _assess_peer(action: str, before: dict, after: dict, ctx: dict, risks: list, blocks: list) -> None:
    peers = ctx.get("peers")
    if action == "del":
        if ctx.get("ha_on"):
            blocks.append(_risk("kea_ha_delete_peer_while_on", name=(before.get("name") or "")[:80]))
        return
    if ctx.get("ha_on") and peers is not None:
        now, then = after_peers(peers, action, ctx.get("uuid"), after), peers
        if not valid_pair(now) and (action == "add" or valid_pair(then)):
            blocks.append(_risk("kea_ha_peers_invalid", **_counts(now)))
        own = ctx.get("own_name") or ""
        if own and _name_known(own, then) and not _name_known(own, now):
            blocks.append(_risk("kea_ha_name_not_in_peers", names=own[:80], peers=_names([p["name"] for p in now]) or "-"))
    if action == "add" or before.get("url") != after.get("url"):
        _assess_url(after, ctx, risks, blocks)


def _assess_url(after: dict, ctx: dict, risks: list, blocks: list) -> None:
    url = after.get("url", "")
    host, _port = kea_ha_service.split_url(url)
    if not host:
        return
    ctrl = ctx.get("ctrl") or {}
    if ctrl.get("port") is not None and ctrl.get("enabled") is not False and default_port(url) == ctrl["port"]:
        risks.append(_risk("kea_ha_peer_port_ctrl_agent", port=ctrl["port"], name=(after.get("name") or "")[:80]))
    addresses = ctx.get("addresses")
    address = _ip(host)
    if address is not None and addresses is not None and ctx.get("addresses_complete") and address not in addresses:
        risks.append(_risk("kea_ha_peer_not_a_node", name=(after.get("name") or "")[:80], address=host))
