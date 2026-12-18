"""The register of every route that changes a firewall's configuration forward, and what the approval gate needs to know about each (R18).

One entry per route that is subject to the approval duty ("G" in DESIGN-APPROVAL 3.2): its key, method and path template, the kind of
object, the action, which fields of the call may be stored in a request, which of them are acknowledgements the approver gives, and
the right needed to ask for it. Next to the register stand the lists of every other write route that is deliberately NOT gated:
the ways back (WAY_BACK, never blocked), operations (OPERATIONAL, 1.44 maybe), central drafts (CENTRAL, write no firewall) and the
one exception (EXEMPT, rule cleanup). tests/test_approval_registry.py fails when a deploy-tier route of the route table is in none of
them, so a new write path cannot slip past the duty unnoticed.

``source`` is the handler (file:line as of the code the register was written against, before the gate lines were added: for finding
the place, not checked to the line) and is checked against the real route table by the test.

The functions below load the object of a route, name the firewalls it affects (``affected_hosts``: what decides whether the duty
applies) and describe it for a request. The fingerprint that binds an approval to the content is in approval_fingerprints.py.
Routers are imported lazily: this module is imported by the routers' own import chain once the gate sits in them.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost


@dataclass(frozen=True)
class Route:
    key: str                       # "rules.deploy"
    method: str
    path: str                      # FastAPI template, e.g. "/api/rules/{rule_id}/deploy"
    kind: str                      # object kind stored in approval_items.object_kind
    action: str                    # deploy | delete | remove | push | register | sign | execute | move | reassert
    request_permission: str        # the write right of the area that asking for it needs
    source: str                    # "routers/rules.py:312 deploy"
    id_param: str | None = None    # the path parameter that names the object
    host_param: str | None = None  # the path parameter that names a firewall (remove, network, order)
    body: frozenset = frozenset()  # body fields a request may keep (everything else is dropped)
    query: frozenset = frozenset()
    ack: frozenset = frozenset()   # acknowledgements (body or query): taken out when asking, given by the approver
    bulk: bool = False             # the body carries a list of items, each its own object ...
    item_route: str | None = None  # ... checked and bound as this single route (a bulk deploy of rules: "rules.deploy")
    extra_permission: str | None = None  # a second right that asking for it AND reading the request need (1.46 P12 M-1: "hosts.leases", personal data)

    @property
    def request_permissions(self) -> tuple[str, ...]:
        """Every right the requester must hold (besides ``approvals.request``)."""
        return (self.request_permission, self.extra_permission) if self.extra_permission else (self.request_permission,)

    @property
    def host_scoped(self) -> bool:
        return self.host_param is not None


_DEPLOY = frozenset({"preview_token", "acknowledge_management_risk", "comment"})
_VPN_DEPLOY = frozenset({"preview_token", "acknowledge_management_risk"})
_ACK = frozenset({"acknowledge_management_risk"})
_P, _V, _C, _H = "policy.write", "vpn.write", "certificates.write", "hosts.prepare"


def _r(key, method, path, kind, action, perm, id_param=None, host_param=None, body=(), query=(), ack=(), **extra) -> Route:
    return Route(key, method, path, kind, action, perm, "", id_param, host_param, frozenset(body), frozenset(query), frozenset(ack), **extra)


def _central(prefix: str, kind: str, base: str, id_param: str, *, body, ack, delete_query=()) -> list[Route]:
    """deploy, delete, remove of one kind of central object (rules, aliases, NAT, VPN)."""
    return [
        _r(f"{prefix}.deploy", "POST", f"{base}/{{{id_param}}}/deploy", kind, "deploy", _V if prefix in ("ipsec", "openvpn", "wireguard") else _P, id_param, body=body, ack=ack),
        _r(f"{prefix}.delete", "DELETE", f"{base}/{{{id_param}}}", kind, "delete", _V if prefix in ("ipsec", "openvpn", "wireguard") else _P, id_param, query=delete_query, ack=delete_query),
        _r(f"{prefix}.remove", "POST", f"{base}/{{{id_param}}}/deployments/{{host_id}}/remove", kind, "remove", _V if prefix in ("ipsec", "openvpn", "wireguard") else _P, id_param, "host_id", body=body, ack=ack),
    ]


ROUTES: tuple[Route, ...] = tuple(
    [_r("rules.bulk_deploy", "POST", "/api/rules/bulk/deploy", "rule", "deploy", _P, body={"items", "comment"}, ack={"items[].acknowledge_management_risk"}, bulk=True, item_route="rules.deploy")]
    + _central("rules", "rule", "/api/rules", "rule_id", body=_DEPLOY, ack=_ACK, delete_query=_ACK)
    + _central("aliases", "alias", "/api/aliases", "alias_id", body=_DEPLOY, ack=_ACK)
    + _central("port_forward", "port_forward", "/api/port-forward", "rule_id", body=_DEPLOY, ack=_ACK)
    + _central("one_to_one", "one_to_one", "/api/one-to-one", "rule_id", body=_DEPLOY, ack=_ACK)
    + _central("outbound_nat", "outbound_nat", "/api/outbound-nat", "rule_id", body=_DEPLOY, ack=_ACK)
    + _central("hierarchy", "hierarchy_rule", "/api/policy-hierarchy/rules", "rule_id", body=_VPN_DEPLOY, ack=_ACK, delete_query=_ACK)
    + [_r("hierarchy.reassert", "POST", "/api/policy-hierarchy/groups/{group_id}/reassert-ordering", "hierarchy_group", "reassert", _P,
          "group_id", query=_ACK, ack=_ACK)]
    + [_r("order.move", "POST", "/api/rule-order/hosts/{host_id}/move", "rule_order", "move", _P, None, "host_id",
          body={"rule_uuid", "before_uuid", "acknowledge_management_risk"}, ack=_ACK)]
    + _central("ipsec", "ipsec", "/api/ipsec/tunnels", "tunnel_id", body=_VPN_DEPLOY, ack=_ACK, delete_query=_ACK)
    + _central("openvpn", "openvpn", "/api/openvpn/instances", "instance_id", body=_VPN_DEPLOY, ack=_ACK, delete_query=_ACK)
    + _central("wireguard", "wireguard", "/api/wireguard/tunnels", "tunnel_id", body=_VPN_DEPLOY, ack=_ACK, delete_query=_ACK)
    + [
        _r("certificates.push", "POST", "/api/certificates/managed/{cert_id}/push", "certificate", "push", _C, "cert_id"),
        _r("certificates.delete", "DELETE", "/api/certificates/managed/{cert_id}", "certificate", "delete", _C, "cert_id"),
        _r("acme_accounts.push", "POST", "/api/acme/accounts/{account_id}/push", "acme_account", "push", _C, "account_id"),
        _r("acme_accounts.register", "POST", "/api/acme/accounts/{account_id}/register", "acme_account", "register", _C, "account_id"),
        _r("acme_accounts.delete", "DELETE", "/api/acme/accounts/{account_id}", "acme_account", "delete", _C, "account_id"),
        _r("acme_requests.push", "POST", "/api/acme/certificates/{request_id}/push", "acme_request", "push", _C, "request_id"),
        _r("acme_requests.sign", "POST", "/api/acme/certificates/{request_id}/sign", "acme_request", "sign", _C, "request_id"),
        _r("acme_requests.delete", "DELETE", "/api/acme/certificates/{request_id}", "acme_request", "delete", _C, "request_id"),
        _r("network.execute", "POST", "/api/hosts/{host_id}/network/changes", "network", "execute", _H, None, "host_id",
           body={"kind", "action", "uuid", "fields", "preview_token", "acknowledge", "acknowledged_risks", "undo_of"}, ack={"acknowledge", "acknowledged_risks"}),
        # 1.44 Phase 2, P2-06: up to 100 DNS/DHCP changes of one firewall as one call. `source`, `label` and `planned_at` (P2-20) are kept (else they would be dropped from the stored call).
        _r("network.batch_execute", "POST", "/api/hosts/{host_id}/network/batches", "network_batch", "execute", _H, None, "host_id",
           body={"items", "source", "label", "planned_at", "defer_apply", "undo_of", "preview_token", "acknowledge", "acknowledged_risks", "comment"}, ack={"acknowledged_risks", "acknowledge"}),
        # 1.45 K3: trigger OPNsense's own config sync now (restarts the partner's Kea). `item` is the sync item (fixed list), the token is that of its preview.
        _r("ha_sync.restart", "POST", "/api/hosts/{host_id}/ha-sync/restart", "ha_sync", "restart", _H, None, "host_id",
           body={"item", "preview_token", "acknowledge", "acknowledged_risks"}, ack={"acknowledged_risks", "acknowledge"}),
        # 1.46 K6: forget one Kea lease (`kea/leases4/delLease`). `address` is the lease; the token is that of its preview. Not undoable.
        _r("dhcp_lease.delete", "POST", "/api/hosts/{host_id}/dhcp/leases/delete", "dhcp_lease", "delete", _H, None, "host_id",
           body={"address", "preview_token", "acknowledge", "acknowledged_risks"}, ack={"acknowledged_risks", "acknowledge"}, extra_permission="hosts.leases"),
    ]
)
# file:line and name of each handler (the def line, as of the code this register was written against; the test checks file and name)
_HANDLERS: dict[str, tuple[str, int, str]] = {
    "rules.bulk_deploy": ("routers/rules.py", 189, "bulk_deploy"),
    "rules.deploy": ("routers/rules.py", 313, "deploy"),
    "rules.delete": ("routers/rules.py", 345, "delete_rule"),
    "rules.remove": ("routers/rules.py", 423, "remove_previous_target"),
    "aliases.deploy": ("routers/aliases.py", 122, "deploy"),
    "aliases.delete": ("routers/aliases.py", 160, "delete_alias"),
    "aliases.remove": ("routers/aliases.py", 225, "remove_previous_target"),
    "port_forward.deploy": ("routers/port_forward.py", 130, "deploy"),
    "port_forward.delete": ("routers/port_forward.py", 186, "delete_port_forward_rule"),
    "port_forward.remove": ("routers/port_forward.py", 241, "remove_previous_target"),
    "one_to_one.deploy": ("routers/one_to_one.py", 128, "deploy"),
    "one_to_one.delete": ("routers/one_to_one.py", 184, "delete_one_to_one_rule"),
    "one_to_one.remove": ("routers/one_to_one.py", 239, "remove_previous_target"),
    "outbound_nat.deploy": ("routers/outbound_nat.py", 132, "deploy"),
    "outbound_nat.delete": ("routers/outbound_nat.py", 178, "delete_outbound_nat_rule"),
    "outbound_nat.remove": ("routers/outbound_nat.py", 233, "remove_previous_target"),
    "hierarchy.deploy": ("routers/policy_hierarchy.py", 253, "deploy"),
    "hierarchy.delete": ("routers/policy_hierarchy.py", 327, "delete_rule"),
    "hierarchy.remove": ("routers/policy_hierarchy.py", 358, "remove_previous_target"),
    "hierarchy.reassert": ("routers/policy_hierarchy.py", 416, "reassert_ordering"),
    "order.move": ("routers/rule_order.py", 146, "move"),
    "ipsec.deploy": ("routers/ipsec.py", 170, "deploy"),
    "ipsec.delete": ("routers/ipsec.py", 189, "delete_tunnel"),
    "ipsec.remove": ("routers/ipsec.py", 203, "remove_previous_target"),
    "openvpn.deploy": ("routers/openvpn.py", 172, "deploy"),
    "openvpn.delete": ("routers/openvpn.py", 191, "delete_instance"),
    "openvpn.remove": ("routers/openvpn.py", 205, "remove_previous_target"),
    "wireguard.deploy": ("routers/wireguard.py", 181, "deploy"),
    "wireguard.delete": ("routers/wireguard.py", 202, "delete_tunnel"),
    "wireguard.remove": ("routers/wireguard.py", 217, "remove_previous_target"),
    "certificates.push": ("routers/certificates.py", 103, "push_managed_certificate"),
    "certificates.delete": ("routers/certificates.py", 114, "delete_managed_certificate"),
    "acme_accounts.push": ("routers/certificates.py", 172, "push_acme_account"),
    "acme_accounts.register": ("routers/certificates.py", 183, "register_acme_account"),
    "acme_accounts.delete": ("routers/certificates.py", 202, "delete_acme_account"),
    "acme_requests.push": ("routers/certificates.py", 261, "push_acme_certificate_request"),
    "acme_requests.sign": ("routers/certificates.py", 275, "sign_acme_certificate_request"),
    "acme_requests.delete": ("routers/certificates.py", 306, "delete_acme_certificate_request"),
    "network.execute": ("routers/network.py", 50, "execute_change"),
    "network.batch_execute": ("routers/network_batch.py", 73, "execute_batch"),
    "ha_sync.restart": ("routers/ha_sync.py", 42, "execute_restart"),
    "dhcp_lease.delete": ("routers/dhcp_lease_delete.py", 54, "execute_delete"),
}
ROUTES = tuple(replace(r, source=f"{_HANDLERS[r.key][0]}:{_HANDLERS[r.key][1]} {_HANDLERS[r.key][2]}") for r in ROUTES)
BY_KEY: dict[str, Route] = {r.key: r for r in ROUTES}
BY_ROUTE: dict[tuple[str, str], Route] = {(r.method, r.path): r for r in ROUTES}

# ── What is deliberately not gated (every entry must exist in route_permissions.ROUTES, see the test) ──────────────────────────
# The ways back: they restore a state OPNexus already reached or keep a change that was approved. Blocking them would prolong an outage.
WAY_BACK: frozenset[tuple[str, str]] = frozenset(
    [("POST", f"{base}/{{{p}}}/{what}") for base, p in (
        ("/api/rules", "rule_id"), ("/api/aliases", "alias_id"), ("/api/port-forward", "rule_id"), ("/api/one-to-one", "rule_id"),
        ("/api/outbound-nat", "rule_id"), ("/api/policy-hierarchy/rules", "rule_id")) for what in ("confirm", "deployments/{host_id}/retry-rollback")]
    + [("POST", "/api/rules/bulk/confirm"), ("POST", "/api/rule-order/hosts/{host_id}/confirm"), ("POST", "/api/rule-order/hosts/{host_id}/revert"),
       ("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/confirm"), ("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/revert"),
       ("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/retry"), ("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/cancel"),
       ("POST", "/api/hosts/{host_id}/rule-cleanup/items/{item_id}/restore"),
       ("POST", "/api/hosts/{host_id}/maintenance/{operation_id}/cancel"), ("POST", "/api/hosts/{host_id}/maintenance/{operation_id}/acknowledge")])
# Operations (updates, restarts, rollouts, maintenance plans, services, snapshots): their own narrow flows, not part of 1.43 (E1).
OPERATIONAL: frozenset[tuple[str, str]] = frozenset([
    ("POST", "/api/acme/certificates/{request_id}/poll"),
    ("POST", "/api/hosts/{host_id}/maintenance/execute"), ("POST", "/api/hosts/{host_id}/maintenance/carp-execute"),
    ("POST", "/api/hosts/{host_id}/maintenance/check-updates"), ("POST", "/api/hosts/{host_id}/maintenance/schedule"),
    ("DELETE", "/api/hosts/{host_id}/maintenance/schedule/{schedule_id}"),
    ("POST", "/api/maintenance-windows"), ("PUT", "/api/maintenance-windows/{window_id}"), ("DELETE", "/api/maintenance-windows/{window_id}"),
    ("POST", "/api/maintenance-windows/{window_id}/exceptions"), ("DELETE", "/api/maintenance-windows/{window_id}/exceptions/{exception_id}"),
    ("POST", "/api/rollouts/plans/{plan_id}/activate"), ("POST", "/api/rollouts/plans/{plan_id}/start"),
    ("POST", "/api/rollouts/runs/{run_id}/abort"), ("POST", "/api/rollouts/runs/{run_id}/approve"),
    ("POST", "/api/rollouts/runs/{run_id}/resume"), ("POST", "/api/rollouts/runs/{run_id}/skip-host"),
    ("POST", "/api/hosts/{host_id}/services/{name}/restart"), ("POST", "/api/hosts/{host_id}/services/{name}/start"),
    ("POST", "/api/hosts/{host_id}/services/{name}/stop"), ("POST", "/api/hosts/{host_id}/snapshots"),
    ("POST", "/api/hosts/{host_id}/network/batches/{batch_id}/apply"),      # 1.45 K2: only applies what a saved (approved) batch wrote
    ("DELETE", "/api/hosts/{host_id}/snapshots/{snapshot_uuid}"),
])
# Central drafts and OPNexus's own records: nothing is written to a firewall.
CENTRAL: frozenset[tuple[str, str]] = frozenset([
    ("POST", "/api/rule-order/hosts/{host_id}/links/repair"),
    # R22: these only store the decision "switch this rule off at ...". The switch-off itself runs as the expiry job through the normal
    # deploy path and is not blocked (B5); setting or removing an automatic expiry is allowed only to a caller who may deploy without an
    # approval (rule_lifecycle.py, RULE_EXPIRY_NEEDS_APPROVER).
    ("PUT", "/api/rules/{rule_id}/lifecycle/expiry"), ("POST", "/api/rules/{rule_id}/lifecycle/retry-expiry"),
])
# The steps of setting up a NEW firewall from a blueprint (R20, DESIGN-BLUEPRINT 12). They are not in the register above because they are not
# one stored call that an approver can run later: a run goes on step by step with a person in the browser (session only). The run has ONE
# approval step of its own, ``approval_gate.initial_run``, in ``start``: the first run on a firewall that has nothing deployed yet is free
# for an account that could decide an approval itself; anyone else gets APPROVAL_REQUIRED (can_request False). ``advance``, ``verify``
# and ``abort`` continue or end a run that was started that way; every object they write goes through the same checks as a deploy
# (``checked_deploy``, origin "run") and the way back (taking an unconfirmed object back, ``abort``) is never blocked.
BLUEPRINT_RUN: frozenset[tuple[str, str]] = frozenset([
    ("POST", "/api/blueprint-runs/{run_id}/start"), ("POST", "/api/blueprint-runs/{run_id}/advance"), ("POST", "/api/blueprint-runs/{run_id}/confirm"),
    ("POST", "/api/blueprint-runs/{run_id}/verify"), ("POST", "/api/blueprint-runs/{run_id}/abort"),
])
# The one exception of 1.43: the rule cleanup has its own five-minute preview, bound to the person, and a typed host name (E1).
EXEMPT: frozenset[tuple[str, str]] = frozenset([("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/deploy")])

CLASSIFIED: frozenset[tuple[str, str]] = frozenset(BY_ROUTE) | WAY_BACK | OPERATIONAL | CENTRAL | EXEMPT | BLUEPRINT_RUN

# Permissions of the route table that mean "changes a firewall" (or its rollout): every route holding one must be classified above.
FIREWALL_WRITE_PERMISSIONS = frozenset({"policy.deploy", "vpn.deploy", "certificates.deploy", "policy.cleanup", "maintenance.execute", "hosts.operate"})


def is_classified(method: str, path: str) -> bool:
    return (method, path) in CLASSIFIED


def route_permission(route: Route) -> str | None:
    """The right the route table asks for (the approver needs it too, DESIGN-APPROVAL 7.1)."""
    from app.route_permissions import ROUTES as TABLE
    return next((perm for m, p, perm, _ in TABLE if (m, p) == (route.method, route.path)), None)


# ── Reading a stored call against the register ──────────────────────────────────────────────────────────────────────────────────

def _template_regex(path: str) -> re.Pattern:
    # An id is a canonical lower-case UUID (or a plain name segment for the few non-UUID parameters): nothing else, no trailing slash.
    return re.compile("^" + re.sub(r"\{(\w+)\}", lambda m: rf"(?P<{m.group(1)}>[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}})", re.escape(path).replace(r"\{", "{").replace(r"\}", "}")) + r"\Z")   # not "$": that also matches before a trailing newline


_PATTERNS = [(r, _template_regex(r.path)) for r in ROUTES]


def match(method: str, path: str) -> tuple[Route, dict[str, uuid.UUID]] | None:
    """The register entry a concrete call belongs to, with its path parameters. Only an exact canonical path matches (no ``//``, no
    upper case, no dot segments, no query part): anything else is not a call the register knows."""
    method = method.upper()
    for route, pattern in _PATTERNS:
        if route.method != method:
            continue
        found = pattern.match(path)
        if found:
            try:
                params = {k: uuid.UUID(v) for k, v in found.groupdict().items()}
            except ValueError:
                return None
            if any(str(v) != found.group(k) for k, v in params.items()):
                return None
            return route, params
    return None


# ── Object kinds ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Kind:
    name: str
    model: str                           # "module:Class" of the model
    loader: str | None = None            # "router_module:function" taking (db, id): loads with relations (and takes the policy lock)
    preview: str | None = None           # "module:function" taking the object: the existing preview whose "token" binds the content
    effective: str = "app.services.policy_service:effective_hosts"
    needs_groups: bool = False           # preview and effective hosts take the list of all hierarchy groups (hierarchy rules)
    deployed_attrs: tuple[str, ...] = ()  # deployment columns that say "this is on the firewall"


def _kind(name, model, loader=None, preview=None, effective="app.services.policy_service:effective_hosts", needs_groups=False, deployed=()):
    return Kind(name, model, loader, preview, effective, needs_groups, tuple(deployed))


KINDS: dict[str, Kind] = {k.name: k for k in (
    _kind("rule", "app.models.rule:FirewallRule", "app.routers.rules:_load_rule", "app.services.policy_service:preview", deployed=("opnsense_rule_uuid",)),
    _kind("alias", "app.models.alias:FirewallAlias", "app.routers.aliases:_load_alias", "app.services.alias_policy_service:preview", deployed=("opnsense_alias_uuid",)),
    _kind("port_forward", "app.models.port_forward:PortForwardRule", "app.routers.port_forward:_load_rule",
          "app.services.port_forward_policy_service:preview", deployed=("opnsense_port_forward_uuid",)),
    _kind("one_to_one", "app.models.one_to_one:OneToOneRule", "app.routers.one_to_one:_load_rule",
          "app.services.one_to_one_policy_service:preview", deployed=("opnsense_one_to_one_uuid",)),
    _kind("outbound_nat", "app.models.outbound_nat:OutboundNatRule", "app.routers.outbound_nat:_load_rule",
          "app.services.outbound_nat_policy_service:preview", deployed=("opnsense_outbound_nat_uuid",)),
    _kind("hierarchy_rule", "app.models.policy_hierarchy_rule:PolicyHierarchyRule", "app.routers.policy_hierarchy:_load_rule",
          "app.services.policy_hierarchy_service:preview", "app.services.policy_hierarchy_service:effective_hosts", True,
          ("opnsense_policy_hierarchy_uuid",)),
    _kind("ipsec", "app.models.ipsec_tunnel:IpsecTunnel", "app.routers.ipsec:_load_tunnel", "app.services.ipsec_service:preview",
          deployed=("opnsense_connection_uuid", "opnsense_local_uuid", "opnsense_remote_uuid", "opnsense_child_uuid", "opnsense_psk_uuid")),
    _kind("openvpn", "app.models.openvpn_instance:OpenVpnInstance", "app.routers.openvpn:_load_instance", "app.services.openvpn_service:preview",
          deployed=("opnsense_statickey_uuid", "opnsense_instance_uuid")),
    _kind("wireguard", "app.models.wireguard_tunnel:WireguardTunnel", "app.routers.wireguard:_load_tunnel", "app.services.wireguard_service:preview",
          deployed=("opnsense_server_uuid", "opnsense_peer_uuid")),
    _kind("certificate", "app.models.managed_certificate:ManagedCertificate"),
    _kind("acme_account", "app.models.acme_account:AcmeAccount"),
    _kind("acme_request", "app.models.acme_certificate_request:AcmeCertificateRequest"),
    _kind("hierarchy_group", "app.models.policy_hierarchy_group:PolicyHierarchyGroup"),
)}
# The kinds whose object is the firewall itself (no object id; the path names the firewall): a network change, a batch of them, a move of a rule,
# the trigger of the config sync (1.45 K3), forgetting one Kea lease (1.46 K6).
HOST_KINDS = frozenset({"network", "network_batch", "rule_order", "ha_sync", "dhcp_lease"})
POLICY_KINDS = frozenset(k for k, v in KINDS.items() if v.preview)    # the eight with a preview token (and a deployment row per firewall)
CERT_KINDS = frozenset({"certificate", "acme_account", "acme_request"})


def _resolve(spec: str):
    import importlib
    module, name = spec.split(":")
    return getattr(importlib.import_module(module), name)


async def load(db: AsyncSession, route: Route, params: dict[str, uuid.UUID]):
    """The object of a call (with the relations the preview needs), or the firewall for network and order. None: it does not exist."""
    if route.kind in HOST_KINDS:
        return await db.get(OpnsenseHost, params[route.host_param])
    kind = KINDS[route.kind]
    if kind.loader:
        return await _resolve(kind.loader)(db, params[route.id_param])
    return await db.get(_resolve(kind.model), params[route.id_param])


def deployed_hosts(kind: Kind, obj, only_host_id: uuid.UUID | None = None) -> list[OpnsenseHost]:
    """The firewalls this object is really on (a deployment row with a firewall-side uuid), optionally just one."""
    out = []
    for d in getattr(obj, "deployments", None) or []:
        host = getattr(d, "host", None)
        if host is None or (only_host_id is not None and d.host_id != only_host_id):
            continue
        if any(getattr(d, attr, None) for attr in kind.deployed_attrs):
            out.append(host)
    return out


async def all_groups(db: AsyncSession) -> list:
    from app.routers.policy_hierarchy import _load_all_groups
    return await _load_all_groups(db)


async def target_hosts(db: AsyncSession, kind: Kind, obj) -> list[OpnsenseHost]:
    """The enabled firewalls a deploy of this object would write to."""
    effective = _resolve(kind.effective)
    hosts = effective(obj, await all_groups(db)) if kind.needs_groups else effective(obj)
    return [h for h in hosts if h.enabled]


async def affected_hosts(route: Route, db: AsyncSession, obj, *, host: OpnsenseHost | None = None, payload: Any = None) -> list[OpnsenseHost]:
    """The firewalls this call would change: what the approval duty is decided on (a call that touches no firewall needs no approval).
    ``obj`` is the loaded object (the firewall itself for network and order), ``host`` the firewall named in the path of a remove."""
    kind = route.kind
    if kind in HOST_KINDS:
        return [obj]
    if kind in CERT_KINDS:
        if route.action == "delete" and not obj.opnsense_uuid:
            return []   # never written to the firewall: deleting the record touches no firewall (DESIGN-APPROVAL 3.2)
        return [h for h in [await db.get(OpnsenseHost, obj.host_id)] if h is not None]
    if kind == "hierarchy_group":
        from app.services.policy_hierarchy_deploy_service import reassert_targets
        return [h for h, _ in await reassert_targets(db, obj)]
    spec = KINDS[kind]
    if route.action == "deploy":
        if route.bulk:
            return await bulk_hosts(db, payload)
        return await target_hosts(db, spec, obj)
    if route.action == "delete":
        return deployed_hosts(spec, obj)
    if route.action == "remove":
        only = host.id if host is not None else None
        return deployed_hosts(spec, obj, only_host_id=only) if only is not None else []
    return []


async def bulk_hosts(db: AsyncSession, payload: Any) -> list[OpnsenseHost]:
    """Every firewall of every rule in a bulk deploy (``payload`` = the list of rule objects, already loaded)."""
    hosts: dict[uuid.UUID, OpnsenseHost] = {}
    for rule in payload or []:
        for h in await target_hosts(db, KINDS["rule"], rule):
            hosts[h.id] = h
    return list(hosts.values())


def object_id(route: Route, obj) -> str | None:
    """What ``approval_items.object_id`` holds for this call: the object, nothing for a network change or a move (they are of a firewall)."""
    return None if route.kind in HOST_KINDS else str(obj.id)


def item_host_id(route: Route, obj, host: OpnsenseHost | None) -> uuid.UUID | None:
    if route.kind in HOST_KINDS:
        return obj.id
    return host.id if host is not None and route.action == "remove" else None


def object_name(obj) -> str:
    for attr in ("name", "description", "commonname"):
        value = getattr(obj, attr, None)
        if isinstance(value, str) and value:
            return value[:120]
    return str(getattr(obj, "id", ""))


async def preview_of(route: Route, db: AsyncSession, obj, *, host: OpnsenseHost | None = None, payload: Any = None) -> dict:
    """What the request stores to show later what was asked: the existing preview of the object (policy kinds and network), else a
    short statement. Never read for the decision; the live preview is recomputed whenever the request is looked at."""
    kind = KINDS.get(route.kind)
    if kind is not None and kind.preview:
        preview = _resolve(kind.preview)
        return preview(obj, await all_groups(db)) if kind.needs_groups else preview(obj)
    if route.kind == "network":
        from app.services import network_change_service as svc
        body = payload if isinstance(payload, dict) else payload.model_dump()
        plan = await svc.preview(db, obj, body["kind"], body["action"], body.get("uuid"), body.get("fields") or {})
        return {k: v for k, v in plan.items() if not k.startswith("_")}
    if route.kind == "network_batch":
        return await batch_preview(db, obj, payload)
    if route.kind == "ha_sync":
        from app.services import ha_sync_restart_service
        body = payload if isinstance(payload, dict) else payload.model_dump()
        return await ha_sync_restart_service.preview(db, obj, body.get("item") or "kea", with_pending=False)      # the token and the sync pair only: the pending list is a read of both nodes
    if route.kind == "dhcp_lease":
        from app.services import kea_lease_delete_service
        body = payload if isinstance(payload, dict) else payload.model_dump()
        return await kea_lease_delete_service.preview(db, obj, body["address"])
    return {"object": object_name(obj) if route.kind not in ("rule_order",) else None,
            "hosts": [h.name for h in await affected_hosts(route, db, obj, host=host, payload=payload)]}


def summary_of(route: Route, obj, host: OpnsenseHost | None = None, payload: Any = None) -> dict:
    """``{code, params}`` for the line in the list: the front end writes the sentence (no prose in the database)."""
    params: dict[str, Any] = {"name": object_name(obj) if route.kind not in HOST_KINDS else obj.name, "action": route.action}
    if host is not None:
        params["host"] = host.name
    if route.kind == "network" and payload is not None:
        body = payload if isinstance(payload, dict) else payload.model_dump()
        params.update({"object": body.get("kind"), "change": body.get("action")})
    if route.kind == "dhcp_lease" and payload is not None:
        body = payload if isinstance(payload, dict) else payload.model_dump()
        params.update({"address": str(body.get("address") or "")[:15]})
    if route.kind == "network_batch" and payload is not None:
        body = payload if isinstance(payload, dict) else payload.model_dump()
        params.update({"count": len(body.get("items") or []), "source": body.get("source") or "api", "label": (body.get("label") or "")[:120]})
    return {"code": f"approvals.summary.{route.key}", "params": params}


# ── The preview of a batch, once per call (P2-06) ────────────────────────────────────────────────────────────────────────────────────
# A batch preview reads about 130 values from the firewall. Making a request, deciding it and showing it each need the preview AND the fingerprint
# (which is made of the preview's token): inside ``batch_preview_memo()`` the second ask of the same (firewall, body) gets the first answer. The memo
# lives for the one call of the block and is never shared between calls: the gate and the endpoint under the lock always read anew.
_batch_memo: ContextVar[dict | None] = ContextVar("opnexus_batch_preview_memo", default=None)
_batch_display: ContextVar[bool] = ContextVar("opnexus_batch_preview_display", default=False)
_batch_gate: ContextVar[bool] = ContextVar("opnexus_batch_preview_gate", default=False)


@contextmanager
def batch_preview_memo(display: bool = False, gate: bool = False):
    """``display``: the block is about showing (asking for approval, looking at a request): a preview read in the last 30 s may be shown again and a
    new read keeps the 5 s rhythm of the preview route. Without it (the decision, the gate, the execute) every read is made anew.
    ``gate``: the replay check of an approved call (it must not be refused by the read gate: that would end the approval for a busy moment)."""
    token, shown, gated = _batch_memo.set({}), _batch_display.set(display), _batch_gate.set(gate)
    try:
        yield
    finally:
        _batch_gate.reset(gated)
        _batch_display.reset(shown)
        _batch_memo.reset(token)


async def batch_preview(db: AsyncSession, host: OpnsenseHost, payload: Any) -> dict:
    """The preview of the batch in ``payload`` (a dict or the request model) for the picture of a request and for the fingerprint."""
    from app.schemas.network_batch import NetworkBatchRequest
    from app.services import network_batch_service
    body = payload if isinstance(payload, dict) else payload.model_dump()
    request = NetworkBatchRequest(**{k: body[k] for k in ("items", "source", "label", "planned_at", "defer_apply") if k in body})
    memo = _batch_memo.get()
    key = (str(host.id), hashlib.sha256(json.dumps(request.model_dump(), sort_keys=True, default=str).encode()).hexdigest())
    if memo is not None and key in memo:
        return memo[key]
    display = _batch_display.get()
    plan = network_batch_service.cached_preview(host, request) if display else None
    if plan is None:
        # The same gate as the preview route (two reads at a time in this process; with `display` also one per firewall every 5 s).
        plan = await network_batch_service.guarded_preview(db, host, request, interval=display, limit=not _batch_gate.get())
        if display:
            network_batch_service.remember_preview(host, request, plan)
    if memo is not None:
        memo[key] = plan
    return plan
