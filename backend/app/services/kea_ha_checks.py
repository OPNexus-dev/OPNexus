"""Checks of the Kea high availability configuration (1.44 Phase 2, P2-09): pure functions, configuration in, findings out.

OPNsense does not check the HA settings of Kea against each other (`KeaDhcpv4::performValidation` has no HA rule): an empty `this_server_name`
falls back to the host name, and with the XMLRPC config sync both nodes can easily end up with the same name, one peer list, or no peer list at
all. Nothing here knows the running state of the pair (OPNsense has no call for it): these are checks of what is configured.

Same shape as the other DHCP findings (`DhcpFinding`): ``passed`` True = nothing found, False = found, None = could not be decided
(``params.reason`` says why). Severity: error = HA cannot work as configured, warning = probably a mistake, info = a hint.

Per node (`node_findings`, needs one node, none of them without HA switched on there):
  kea_ha.single_peer        warning  exactly one peer is configured (a hot-standby pair has a primary and a standby)
  kea_ha.roles              error    the peers are not exactly one primary and one standby (with one peer `single_peer` speaks)
  kea_ha.name_not_in_peers  error    the name this node uses (`this_server_name`, or the host name) is none of the peer names
  kea_ha.enabled_without_kea warning HA is switched on but Kea itself is off
  kea_ha.peer_port_is_ctrl_agent warning the port of a peer URL is the port of the Control Agent (H6, 1.45; measured live LIVE-K0: HA runs with both on 8000 while the
                                     agent listens on loopback only, so this is a warning, not an error)

Per cluster (`cluster_findings`, needs two readable nodes, nothing unless HA is switched on on at least one of them):
  kea_ha.same_name          error    two nodes use the same effective name (both then act as the same peer)
  kea_ha.peers_differ       error    the peer lists (name, role, host, port) differ between the nodes
  kea_ha.enabled_on_one_node warning HA is on on some nodes and off on others
  kea_ha.url_not_a_node     warning  the URL of a peer names an address that is none of the nodes' (compared like the HA sync target, S-2)
  kea_ha.lease_skew         info     the active leases of the nodes differ by more than 10 % and more than 5 (needs the samples of P2-08)
  kea_ha.not_in_config_sync info     the peer lists differ and Kea is not part of the OPNsense HA config sync
  kea_ha.ctrl_agent_not_loopback warning Kea is in the OPNsense config sync and a node's Control Agent does not listen on loopback (H6): the address
                                     is synced and is wrong on the partner. The HA traffic runs over the peer URL, so 127.0.0.1 is enough
  kea_ha.partner_not_running error   HA is on on some node, but Kea does not run on a node or is switched off there (H6): the primary stays in
                                     "waiting" and answers no DHCP until the partner is there

No personal data: a finding names configuration objects (peer names, peer addresses, node names), never a lease or a client.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from app.schemas.dhcp import DhcpFinding, KeaHa, KeaPeer
from app.services.kea_ha_service import KeaHaRead

NODE_IDS = ("kea_ha.single_peer", "kea_ha.roles", "kea_ha.name_not_in_peers", "kea_ha.enabled_without_kea", "kea_ha.peer_port_is_ctrl_agent")
CLUSTER_IDS = ("kea_ha.same_name", "kea_ha.peers_differ", "kea_ha.enabled_on_one_node", "kea_ha.url_not_a_node", "kea_ha.lease_skew",
               "kea_ha.not_in_config_sync", "kea_ha.ctrl_agent_not_loopback", "kea_ha.partner_not_running")
SEVERITY = {
    "kea_ha.single_peer": "warning", "kea_ha.roles": "error", "kea_ha.name_not_in_peers": "error", "kea_ha.enabled_without_kea": "warning",
    "kea_ha.same_name": "error", "kea_ha.peers_differ": "error", "kea_ha.enabled_on_one_node": "warning", "kea_ha.url_not_a_node": "warning",
    "kea_ha.lease_skew": "info", "kea_ha.not_in_config_sync": "info",
    "kea_ha.peer_port_is_ctrl_agent": "warning", "kea_ha.ctrl_agent_not_loopback": "warning", "kea_ha.partner_not_running": "error",
}
SKEW_RATIO = 0.10        # the nodes differ by more than this share of the larger count ...
SKEW_MIN = 5             # ... and by more than this many leases


def _f(id_: str, passed: bool | None, **params) -> DhcpFinding:
    return DhcpFinding(id=id_, severity=SEVERITY[id_], passed=passed, params=params)


# ── per node ─────────────────────────────────────────────────────────────────────────────────────────────────────

def node_findings(read: KeaHaRead) -> list[DhcpFinding]:
    """The checks of one node. Empty when its Kea HA settings were not read or HA is not switched on there (nothing to check)."""
    ha = read.ha
    if read.status != "ok" or ha is None or not ha.enabled:
        return []
    roles = [p.role for p in ha.peers]
    primaries, standbys = roles.count("primary"), roles.count("standby")
    out = [_f(NODE_IDS[0], len(ha.peers) != 1, peers=len(ha.peers))]
    if len(ha.peers) == 1:
        out.append(_f(NODE_IDS[1], True, primary=primaries, standby=standbys))      # one peer: `single_peer` is the finding, not this one twice
    else:
        out.append(_f(NODE_IDS[1], primaries == 1 and standbys == 1 and len(ha.peers) == 2, primary=primaries, standby=standbys, peers=len(ha.peers)))
    if not ha.this_server_name_effective:
        out.append(_f(NODE_IDS[2], None, reason="name_unknown"))
    else:
        names = {p.name.casefold() for p in ha.peers}
        out.append(_f(NODE_IDS[2], ha.this_server_name_effective.casefold() in names, name=ha.this_server_name_effective, explicit=ha.explicit_name))
    if read.kea_enabled is None:
        out.append(_f(NODE_IDS[3], None, reason="kea_state_unknown"))
    else:
        out.append(_f(NODE_IDS[3], read.kea_enabled))
    out.append(_peer_port_is_ctrl_agent(ha))
    return out


def _peer_port_is_ctrl_agent(ha: KeaHa) -> DhcpFinding:
    """H6: a peer URL that uses the port of the Control Agent. LIVE-K0 (2026-12-14): with the agent on 127.0.0.1:8000 and peer URLs on port 8000 HA ran
    to hot-standby, so this is a warning (an agent on a wildcard address was not measured); an agent that is switched off holds no port."""
    id_ = NODE_IDS[4]
    if ha.ctrl_port is None:
        return _f(id_, None, reason="ctrl_agent_unknown")
    clashing = [p.name for p in ha.peers if p.url_port == ha.ctrl_port]
    if ha.ctrl_enabled is False:
        return _f(id_, True)
    if clashing:
        return _f(id_, False, port=ha.ctrl_port, count=len(clashing), peers=clashing)
    if any(not p.url_host for p in ha.peers):
        return _f(id_, None, reason="peer_url_unknown")           # a URL that could not be read may carry the port
    return _f(id_, True)


# ── per cluster ──────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ClusterNode:
    name: str
    read: KeaHaRead
    # The addresses a peer URL can name for this node (interface addresses without CARP, plus the address OPNexus reaches it by), and whether
    # the interface list was read completely (ha_sync_service.node_addresses). None = not known at all.
    addresses: frozenset | None = None
    complete: bool = False


def peer_signature(ha: KeaHa) -> tuple[tuple[str, str, str, int | None], ...]:
    """The peer list as a comparable value (names compared without case, as Kea's HA peers are matched by name; sorted)."""
    return tuple(sorted((p.name.casefold(), p.role, p.url_host.casefold(), p.url_port) for p in ha.peers))


def _ip(text: str):
    try:
        return ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return None


def _url_not_a_node(nodes: list[ClusterNode]) -> DhcpFinding:
    known = frozenset().union(*(n.addresses or frozenset() for n in nodes))
    complete = all(n.addresses is not None and n.complete for n in nodes)
    seen: set[str] = set()
    items, names, undecided = [], 0, False
    for node in nodes:
        for peer in node.read.ha.peers:
            host = peer.url_host
            key = host.casefold()
            if key in seen:
                continue
            seen.add(key)
            ip = _ip(host)
            if ip is None:
                names += 1                    # a host name or an empty URL: it cannot be compared with addresses
                continue
            if ip not in known:
                items.append({"peer": peer.name, "url_host": host})
    if items and not complete:
        undecided = True                      # a node whose interface list is incomplete may own the address
    if items and not undecided:
        return _f("kea_ha.url_not_a_node", False, count=len(items), items=items)
    if undecided:
        return _f("kea_ha.url_not_a_node", None, reason="addresses_unknown")
    if names:
        return _f("kea_ha.url_not_a_node", None, reason="peer_url_is_name")
    return _f("kea_ha.url_not_a_node", True)


def _lease_skew(nodes: list[ClusterNode], counts: dict[str, int] | None) -> DhcpFinding:
    have = {n.name: counts[n.name] for n in nodes if counts and counts.get(n.name) is not None}
    if len(have) < 2:
        return _f("kea_ha.lease_skew", None, reason="no_samples")
    high, low = max(have.values()), min(have.values())
    gap = high - low
    if gap > SKEW_MIN and gap > SKEW_RATIO * high:
        return _f("kea_ha.lease_skew", False, count=1, items=[{"leases": dict(sorted(have.items()))}])
    return _f("kea_ha.lease_skew", True)


def cluster_findings(nodes: list[ClusterNode], *, in_config_sync: bool | None, lease_counts: dict[str, int] | None = None) -> list[DhcpFinding]:
    """The checks over the nodes of one cluster. `nodes` are the nodes whose Kea HA settings were read (status "ok"); fewer than two or no
    node with HA switched on gives an empty list. `in_config_sync`: Kea is ticked in the HA sync of the cluster (None = not known).
    `lease_counts`: node name -> active leases from the sampler of P2-08 (None or too few = "no_samples", undecided)."""
    nodes = [n for n in nodes if n.read.status == "ok" and n.read.ha is not None]
    if len(nodes) < 2 or not any(n.read.ha.enabled for n in nodes):
        return []
    out: list[DhcpFinding] = []
    # same name: a node whose name is unknown (empty fallback) is no verdict
    named: dict[str, list[str]] = {}
    for n in nodes:
        if n.read.ha.this_server_name_effective:
            named.setdefault(n.read.ha.this_server_name_effective.casefold(), []).append(n.name)
    dups = [{"name": key, "nodes": sorted(names)} for key, names in sorted(named.items()) if len(names) > 1]
    if dups:
        out.append(_f("kea_ha.same_name", False, count=len(dups), items=dups))
    elif sum(len(v) for v in named.values()) < len(nodes):
        out.append(_f("kea_ha.same_name", None, reason="name_unknown"))
    else:
        out.append(_f("kea_ha.same_name", True))
    # Only nodes with HA switched on have a peer list that means anything (a node with HA off is not asked for its peers): comparing it with the
    # other node would be a false error. The switch itself is `enabled_on_one_node`.
    sigs = {n.name: peer_signature(n.read.ha) for n in nodes if n.read.ha.enabled}
    differ = len(set(sigs.values())) > 1
    if len(sigs) < 2:
        out.append(_f("kea_ha.peers_differ", None, reason="ha_off_on_a_node"))
    else:
        out.append(_f("kea_ha.peers_differ", False, count=len(set(sigs.values())), nodes={n: len(s) for n, s in sorted(sigs.items())}) if differ
                   else _f("kea_ha.peers_differ", True))
    enabled = {n.name: n.read.ha.enabled for n in nodes}
    out.append(_f("kea_ha.enabled_on_one_node", False, on=sorted(k for k, v in enabled.items() if v), off=sorted(k for k, v in enabled.items() if not v))
               if len(set(enabled.values())) > 1 else _f("kea_ha.enabled_on_one_node", True))
    out.append(_url_not_a_node(nodes))
    out.append(_lease_skew(nodes, lease_counts))
    if not differ:
        out.append(_f("kea_ha.not_in_config_sync", True))
    elif in_config_sync is None:
        out.append(_f("kea_ha.not_in_config_sync", None, reason="sync_unknown"))
    else:
        out.append(_f("kea_ha.not_in_config_sync", in_config_sync))        # found = the peers differ and Kea is NOT in the sync
    out.append(_ctrl_agent_not_loopback(nodes, in_config_sync))
    out.append(_partner_not_running(nodes))
    return out


def _is_loopback(host: str) -> bool:
    if host.casefold() == "localhost":
        return True
    ip = _ip(host)
    return ip is not None and ip.is_loopback


def _ctrl_agent_not_loopback(nodes: list[ClusterNode], in_config_sync: bool | None) -> DhcpFinding:
    """H6: with Kea in the OPNsense sync the Control Agent address is copied to the partner; only loopback is right on both. Not in the sync: each
    node keeps its own address, nothing to find. UNCHECKED live: that a synced non-loopback address breaks the partner is the plan's reading
    (the HA traffic does not use the Control Agent)."""
    id_ = "kea_ha.ctrl_agent_not_loopback"
    if in_config_sync is False:
        return _f(id_, True)
    wrong = [{"node": n.name, "host": n.read.ha.ctrl_host} for n in sorted(nodes, key=lambda n: n.name)
             if n.read.ha.ctrl_host and not _is_loopback(n.read.ha.ctrl_host)]
    if in_config_sync is None:
        return _f(id_, None, reason="sync_unknown")
    if wrong:
        return _f(id_, False, count=len(wrong), items=wrong)
    if any(not n.read.ha.ctrl_host for n in nodes):
        return _f(id_, None, reason="ctrl_agent_unknown")
    return _f(id_, True)


def _partner_not_running(nodes: list[ClusterNode]) -> DhcpFinding:
    """H6: HA is on on some node (the caller returned early otherwise) and Kea does not run on a node, or is switched off there. The service state
    of the firewall decides; when it could not be read, `general.enabled` = off still says Kea will not run. Names of nodes only."""
    id_ = "kea_ha.partner_not_running"
    off, unknown = [], False
    for n in sorted(nodes, key=lambda n: n.name):
        state = n.read.ha.kea_state
        if state in ("stopped", "disabled"):
            off.append({"node": n.name, "state": state})
        elif state != "running":
            if n.read.kea_enabled is False:
                off.append({"node": n.name, "state": "disabled"})
            else:
                unknown = True
    if off:
        return _f(id_, False, count=len(off), items=off)
    return _f(id_, None, reason="kea_service_unknown") if unknown else _f(id_, True)


# ── 1.45 K4: the state of the pair (needs the Kea log, `kea_ha_state_service`) ───────────────────────────────────────

SINGLE_NODE_ID = "dhcp.kea_single_node"


def single_node_finding(read: KeaHaRead, state, cluster_nodes: int) -> DhcpFinding | None:
    """`dhcp.kea_single_node` (warning, K4): HA is switched on here, but only this node serves DHCP, because the partner is cut off (state
    "partner-down", or two failed contacts in a row, or "communication interrupted") or has not come up. That is the case the configuration checks cannot see: both
    nodes are configured right and one of them is gone. None = nothing to say (HA off or not read). `state` is the `KeaHaState` of this node
    (Kea service state applied), `cluster_nodes` the enabled firewalls of its cluster in OPNexus (1 = the partner is not registered there; the
    finding then says so, but the verdict comes from the log, never from that count). A log that cannot be read, a Kea that is off, a node that has
    just restarted, or no line at all is undecided, never "passed". Names no client and no address."""
    ha = read.ha
    if read.status != "ok" or ha is None or not ha.enabled:
        return None

    def f(passed, **params) -> DhcpFinding:
        return DhcpFinding(id=SINGLE_NODE_ID, severity="warning", passed=passed, params=params)

    if state.status == "forbidden":
        return f(None, reason="log_forbidden")
    if state.status != "ok":
        return f(None, reason="log_unavailable")
    if state.service in ("stopped", "disabled"):
        return f(None, reason="kea_off")
    if state.partner_interrupted or state.state == "partner-down":
        return f(False, state=state.state, since=state.interrupted_since or state.changed_at, dhcp=state.local_dhcp, partner_in_opnexus=cluster_nodes >= 2)
    if state.state == "unknown":
        return f(None, reason="no_state_line")
    if state.state in ("waiting", "syncing"):
        return f(None, reason="starting")
    return f(True, state=state.state, partner=state.partner_state)
