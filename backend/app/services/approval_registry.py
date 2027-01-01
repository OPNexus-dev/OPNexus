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

import asyncio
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
_CATEGORY_DEPLOY = frozenset({"preview_token", "comment"})      # a category cannot cut the way to the firewall: no management-risk acknowledgement
_ACK = frozenset({"acknowledge_management_risk"})
_IDS_DEPLOY = frozenset({"preview_token", "host_id", "acknowledged_risks", "confirm_name", "comment"})       # 1.47 B-3: one firewall per call
_IDS_REMOVE = frozenset({"restore", "preview_token", "acknowledged_risks"})
_IDS_UNDO = frozenset({"preview_token", "acknowledged_risks"})
_P, _V, _C, _H, _I, _A = "policy.write", "vpn.write", "certificates.write", "hosts.prepare", "ids.write", "accounts.write"
_ACCOUNT_DEPLOY = frozenset({"preview_token", "comment", "host_ids", "acknowledged_risks"})      # 1.47 B-2a: a wave (host_ids) and the risks the approver confirms (by code)
_ACCOUNT_REMOVE = frozenset({"preview_token", "acknowledged_risks"})
_ACCOUNT_RISKS = frozenset({"acknowledged_risks"})


def _r(key, method, path, kind, action, perm, id_param=None, host_param=None, body=(), query=(), ack=(), **extra) -> Route:
    return Route(key, method, path, kind, action, perm, "", id_param, host_param, frozenset(body), frozenset(query), frozenset(ack), **extra)


def _central(prefix: str, kind: str, base: str, id_param: str, *, body, ack, delete_query=(), delete_ack=None) -> list[Route]:
    """deploy, delete, remove of one kind of central object (rules, aliases, NAT, VPN)."""
    return [
        _r(f"{prefix}.deploy", "POST", f"{base}/{{{id_param}}}/deploy", kind, "deploy", _V if prefix in ("ipsec", "openvpn", "wireguard") else _P, id_param, body=body, ack=ack),
        _r(f"{prefix}.delete", "DELETE", f"{base}/{{{id_param}}}", kind, "delete", _V if prefix in ("ipsec", "openvpn", "wireguard") else _P, id_param, query=delete_query, ack=delete_query if delete_ack is None else delete_ack),
        _r(f"{prefix}.remove", "POST", f"{base}/{{{id_param}}}/deployments/{{host_id}}/remove", kind, "remove", _V if prefix in ("ipsec", "openvpn", "wireguard") else _P, id_param, "host_id", body=body, ack=ack),
    ]


ROUTES: tuple[Route, ...] = tuple(
    [_r("rules.bulk_deploy", "POST", "/api/rules/bulk/deploy", "rule", "deploy", _P, body={"items", "comment"}, ack={"items[].acknowledge_management_risk"}, bulk=True, item_route="rules.deploy")]
    + _central("rules", "rule", "/api/rules", "rule_id", body=_DEPLOY, ack=_ACK, delete_query=_ACK | {"keep_on_firewalls"}, delete_ack=_ACK)
    + _central("aliases", "alias", "/api/aliases", "alias_id", body=_DEPLOY, ack=_ACK)
    + _central("port_forward", "port_forward", "/api/port-forward", "rule_id", body=_DEPLOY, ack=_ACK)
    + _central("one_to_one", "one_to_one", "/api/one-to-one", "rule_id", body=_DEPLOY, ack=_ACK)
    + _central("npt", "npt", "/api/npt", "rule_id", body=_DEPLOY, ack=_ACK)
    + _central("categories", "category", "/api/categories", "category_id", body=_CATEGORY_DEPLOY, ack=frozenset())
    + _central("outbound_nat", "outbound_nat", "/api/outbound-nat", "rule_id", body=_DEPLOY, ack=_ACK)
    + [_r("ids_profile.deploy", "POST", "/api/ids/profiles/{profile_id}/deploy", "ids_profile", "deploy", _I, "profile_id", body=_IDS_DEPLOY, ack={"acknowledged_risks", "confirm_name"}),
       _r("ids_profile.remove", "POST", "/api/ids/profiles/{profile_id}/deployments/{host_id}/remove", "ids_profile", "remove", _I, "profile_id", "host_id", body=_IDS_REMOVE, ack={"acknowledged_risks"}),
       # 1.47 review H1: the undo of a confirmed roll-out writes an OLD state (maybe IPS on) forward, so it is a gated change, not a way back
       _r("ids_profile.undo", "POST", "/api/ids/profiles/{profile_id}/deployments/{host_id}/undo", "ids_profile", "undo", _I, "profile_id", "host_id", body=_IDS_UNDO, ack={"acknowledged_risks"})]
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
        # 1.47 B-4: start a fleet job that installs, removes, locks or unlocks a plugin on its firewalls. ONE route for the four actions: the action is part of the frozen
        # content of the draft (the fingerprint), not of the call. The draft writes nothing to a firewall; this call lets the runner begin.
        _r("plugin_jobs.start", "POST", "/api/plugin-jobs/{job_id}/start", "plugin_job", "execute", "maintenance.plan", "job_id",
           body={"preview_token", "acknowledged_risks", "comment"}, ack={"acknowledged_risks"}),
        # 1.47 A-13: start a settings roll-out (a tunable or log target on many firewalls, in waves). The draft froze the setting, the firewalls, their actions and the state
        # they were read in; the call lets the runner begin. Area "system" (the same area as the single change of these kinds).
        _r("setting_rollouts.start", "POST", "/api/setting-rollouts/{job_id}/start", "setting_rollout", "execute", "hosts.prepare", "job_id",
           body={"preview_token", "acknowledged_risks", "comment"}, ack={"acknowledged_risks"}),
        # 1.47 B-3b: start an IDS/IPS roll-out of a profile over several firewalls, in waves (canary first). ONE approval covers the whole run (F-B3-1): the draft froze the
        # profile content, the waves and the firewalls; every wave checks the token, the confirmation and the health again. Area "ids".
        _r("ids_rollouts.start", "POST", "/api/ids/rollouts/{job_id}/start", "ids_rollout", "execute", _I, "job_id",
           body={"preview_token", "acknowledged_risks", "confirm_name", "comment"}, ack={"acknowledged_risks", "confirm_name"}),
        # 1.47 A-12: write the objects back that OPNexus rolled out and somebody changed by hand on the firewall (fix a deviation from the baseline). The token is that of
        # the preview of exactly these objects; writing needs backups.baseline as well (the baseline is the decision what "right" is).
        _r("baseline.fix", "POST", "/api/hosts/{host_id}/baseline/fix", "baseline_fix", "reassert", _P, None, "host_id",
           body={"action_ids", "preview_token", "acknowledge_management_risk", "comment"}, ack=_ACK, extra_permission="backups.baseline"),
        # 1.47 B-2a: firewall accounts and groups. Asking needs accounts.write AND hosts.accounts (the request shows the account name: personal data). Rolling out to
        # a firewall needs accounts.deploy (administrators only, F-B2-3), so does the approver (``route_permission``).
        _r("fw_groups.deploy", "POST", "/api/fw-groups/{group_id}/deploy", "fw_group", "deploy", _A, "group_id", body=_ACCOUNT_DEPLOY, ack=_ACCOUNT_RISKS, extra_permission="hosts.accounts"),
        _r("fw_groups.remove", "POST", "/api/fw-groups/{group_id}/deployments/{host_id}/remove", "fw_group", "remove", _A, "group_id", "host_id",
           body=_ACCOUNT_REMOVE, ack=_ACCOUNT_RISKS, extra_permission="hosts.accounts"),
        _r("fw_accounts.deploy", "POST", "/api/fw-accounts/{account_id}/deploy", "fw_account", "deploy", _A, "account_id", body=_ACCOUNT_DEPLOY, ack=_ACCOUNT_RISKS,
           extra_permission="hosts.accounts"),
        _r("fw_accounts.remove", "POST", "/api/fw-accounts/{account_id}/deployments/{host_id}/remove", "fw_account", "remove", _A, "account_id", "host_id",
           body=_ACCOUNT_REMOVE, ack=_ACCOUNT_RISKS, extra_permission="hosts.accounts"),
        _r("fw_accounts.scramble", "POST", "/api/fw-accounts/{account_id}/scramble-password", "fw_account", "scramble", _A, "account_id",
           body={"host_ids", "acknowledged_risks"}, ack=_ACCOUNT_RISKS, extra_permission="hosts.accounts"),
        _r("fw_accounts.otp_remove", "POST", "/api/fw-accounts/{account_id}/otp/remove", "fw_account", "otp_remove", _A, "account_id",
           body={"host_ids"}, extra_permission="hosts.accounts"),
        _r("fw_accounts.key_revoke", "POST", "/api/fw-accounts/{account_id}/hosts/{host_id}/api-keys/revoke", "fw_account", "key_revoke", _A, "account_id", "host_id",
           body={"key_ref"}, extra_permission="hosts.accounts"),
        # 1.47 B-2c: the permission of ONE person to run ONE secret action (a password, an OTP seed, an API key) on chosen firewalls. The three actions themselves are not in the
        # register (SECRET_STEP below): an approver must never see the secret, so what is approved is the TICKET, which belongs to the person who asked. It holds no secret.
        # Asking needs accounts.deploy as well: a person who cannot run the action has no use for the ticket.
        _r("fw_accounts.secret_ticket", "POST", "/api/fw-accounts/{account_id}/secret-tickets", "fw_account", "secret_ticket", "accounts.deploy", "account_id",
           body={"action", "host_ids"}, extra_permission="hosts.accounts"),
        # Guarded Change (Beta B5.2): one guarded change on one firewall - profile and change in the body, the firewall in the path
        _r("guarded_change.start", "POST", "/api/guarded-change/hosts/{host_id}/operations", "guarded_change", "execute", "guarded_change.write", None, "host_id",
           body={"profile_id", "level", "window_seconds", "change", "request_key", "source_rule_id",
                 "source_rule_action", "comment"}),   # review B6R-14: a guarded rule deploy stays one; a basic start stays basic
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
    "npt.deploy": ("routers/npt.py", 180, "deploy"),
    "npt.delete": ("routers/npt.py", 136, "delete_npt_rule"),
    "npt.remove": ("routers/npt.py", 196, "remove_previous_target"),
    "ids_profile.deploy": ("routers/ids_profiles.py", 155, "deploy_profile"),
    "ids_profile.remove": ("routers/ids_profiles.py", 236, "remove_deployment"),
    "ids_profile.undo": ("routers/ids_profiles.py", 200, "undo"),
    "categories.deploy": ("routers/categories.py", 164, "deploy"),
    "categories.delete": ("routers/categories.py", 118, "delete_category"),
    "categories.remove": ("routers/categories.py", 180, "remove_previous_target"),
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
    "plugin_jobs.start": ("routers/plugin_jobs.py", 81, "start_job"),
    "setting_rollouts.start": ("routers/setting_rollouts.py", 97, "start_job"),
    "ids_rollouts.start": ("routers/ids_rollouts.py", 69, "start_job"),
    "baseline.fix": ("routers/baseline_fix.py", 73, "fix_execute"),
    "fw_groups.deploy": ("routers/fw_groups.py", 135, "deploy"),
    "fw_groups.remove": ("routers/fw_groups.py", 152, "remove_previous_target"),
    "fw_accounts.deploy": ("routers/fw_accounts.py", 174, "deploy"),
    "fw_accounts.remove": ("routers/fw_accounts.py", 189, "remove_previous_target"),
    "fw_accounts.scramble": ("routers/fw_accounts.py", 221, "scramble_password"),
    "fw_accounts.otp_remove": ("routers/fw_accounts.py", 233, "remove_otp"),
    "fw_accounts.key_revoke": ("routers/fw_accounts.py", 261, "revoke_api_key"),
    "fw_accounts.secret_ticket": ("routers/fw_accounts.py", 279, "secret_ticket"),
    "guarded_change.start": ("routers/guarded_change.py", 265, "start_operation"),
}
ROUTES = tuple(replace(r, source=f"{_HANDLERS[r.key][0]}:{_HANDLERS[r.key][1]} {_HANDLERS[r.key][2]}") for r in ROUTES)
BY_KEY: dict[str, Route] = {r.key: r for r in ROUTES}
BY_ROUTE: dict[tuple[str, str], Route] = {(r.method, r.path): r for r in ROUTES}

# ── What is deliberately not gated (every entry must exist in route_permissions.ROUTES, see the test) ──────────────────────────
# The ways back: they restore a state OPNexus already reached or keep a change that was approved. Blocking them would prolong an outage.
WAY_BACK: frozenset[tuple[str, str]] = frozenset(
    [("POST", f"{base}/{{{p}}}/{what}") for base, p in (
        ("/api/rules", "rule_id"), ("/api/aliases", "alias_id"), ("/api/port-forward", "rule_id"), ("/api/one-to-one", "rule_id"),
        ("/api/npt", "rule_id"), ("/api/categories", "category_id"), ("/api/outbound-nat", "rule_id"), ("/api/policy-hierarchy/rules", "rule_id"),
        ("/api/fw-accounts", "account_id"), ("/api/fw-groups", "group_id")) for what in ("confirm", "deployments/{host_id}/retry-rollback")]
    + [("POST", f"/api/ids/profiles/{{profile_id}}/{what}") for what in ("confirm", "deployments/{host_id}/revert-now", "deployments/{host_id}/retry-rollback")]     # (`undo` is gated since the 1.47 review: it writes an old state again)
    + [("POST", "/api/rules/bulk/confirm"), ("POST", "/api/rule-order/hosts/{host_id}/confirm"), ("POST", "/api/rule-order/hosts/{host_id}/revert"),
       ("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/confirm"), ("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/revert"),
       ("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/retry"), ("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/cancel"),
       ("POST", "/api/hosts/{host_id}/rule-cleanup/items/{item_id}/restore"),
       ("POST", "/api/hosts/{host_id}/maintenance/{operation_id}/cancel"), ("POST", "/api/hosts/{host_id}/maintenance/{operation_id}/acknowledge"),
       ("POST", "/api/plugin-jobs/{job_id}/cancel"),         # 1.47 B-4: stops a fleet job, never writes (a step under way is watched to its end)
       # 1.47 B-3b: `confirm` keeps a wave that passed its observation (like the single confirm), `abort` takes what is not confirmed back (a way back, never gated)
       ("POST", "/api/ids/rollouts/{job_id}/confirm"), ("POST", "/api/ids/rollouts/{job_id}/abort"),
       # 1.47 A-13: the decision after a wave. confirm keeps what an approved roll-out wrote, revert is the counter-change through the single path (all its protection rules hold),
       # cancel stops and never writes.
       ("POST", "/api/setting-rollouts/{job_id}/confirm"), ("POST", "/api/setting-rollouts/{job_id}/revert"), ("POST", "/api/setting-rollouts/{job_id}/cancel"),
       ("POST", "/api/hosts/{host_id}/baseline/fix/{fix_id}/confirm"),        # 1.47 A-12: keeps what a fix wrote (like every other confirm)
       # 1.48 A1: "take back now" of the pending bar only brings the automatic revert of an unconfirmed account or group change forward
       ("POST", "/api/pending-confirmations/accounts/{kind}/{entity_id}/revert")])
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
    ("POST", "/api/hosts/{host_id}/ids/rules-update"),       # 1.47 B-3b: loads the rule files (never undoable, observed once afterwards), writes no setting
    ("POST", "/api/hosts/{host_id}/services/{name}/restart"), ("POST", "/api/hosts/{host_id}/services/{name}/start"),
    ("POST", "/api/hosts/{host_id}/services/{name}/stop"), ("POST", "/api/hosts/{host_id}/snapshots"),
    ("POST", "/api/hosts/{host_id}/network/batches/{batch_id}/apply"),      # 1.45 K2: only applies what a saved (approved) batch wrote
    ("DELETE", "/api/hosts/{host_id}/snapshots/{snapshot_uuid}"),
    # 1.48 N2: ends the open connections of an address whose block is already rolled out (pf states only, no configuration).
    ("POST", "/api/blocklist/end-connections"),
])
# Central drafts and OPNexus's own records: nothing is written to a firewall.
CENTRAL: frozenset[tuple[str, str]] = frozenset([
    ("PUT", "/api/settings/git-export"),      # 1.47 A-11: the settings of the Git export (a remote, a credential); no firewall is written, the export pushes only the stored backups
    ("POST", "/api/rule-order/hosts/{host_id}/links/repair"),
    # R22: these only store the decision "switch this rule off at ...". The switch-off itself runs as the expiry job through the normal
    # deploy path and is not blocked (B5); setting or removing an automatic expiry is allowed only to a caller who may deploy without an
    # approval (rule_lifecycle.py, RULE_EXPIRY_NEEDS_APPROVER).
    ("PUT", "/api/rules/{rule_id}/lifecycle/expiry"), ("POST", "/api/rules/{rule_id}/lifecycle/retry-expiry"),
    # 1.47 B-4: a plugin job draft is OPNexus' own record (nothing is written to a firewall until `plugin_jobs.start`); `undo` makes a NEW draft whose start is gated again.
    ("POST", "/api/plugin-jobs"), ("DELETE", "/api/plugin-jobs/{job_id}"), ("POST", "/api/plugin-jobs/{job_id}/undo"),
    # 1.47 A-13: the same for a settings roll-out: a draft is OPNexus' own record, `undo` makes a NEW draft whose start is gated again.
    ("POST", "/api/setting-rollouts"), ("DELETE", "/api/setting-rollouts/{job_id}"), ("POST", "/api/setting-rollouts/{job_id}/undo"),
    # 1.47 B-3b: the draft of an IDS roll-out (frozen waves) is OPNexus' own record; nothing is written to a firewall until `ids_rollouts.start`.
    ("POST", "/api/ids/rollouts"), ("DELETE", "/api/ids/rollouts/{job_id}"),
    # 1.47 B-3b: the download token of a profile is kept in a file next to the other secrets; setting or forgetting it writes no firewall (the next roll-out carries it)
    ("PUT", "/api/ids/profiles/{profile_id}/token"), ("DELETE", "/api/ids/profiles/{profile_id}/token"),
    # 1.47 B-2a: the drafts of the firewall accounts and groups; a delete is refused while a firewall still has the object, "release" lets go of a firewall (the object stays
    # there as it is) and the take-over only creates records.
    ("DELETE", "/api/fw-accounts/{account_id}"), ("DELETE", "/api/fw-groups/{group_id}"),
    ("POST", "/api/fw-accounts/{account_id}/deployments/{host_id}/release"), ("POST", "/api/fw-groups/{group_id}/deployments/{host_id}/release"),
])
# A fleet job that was started (and approved when the duty asked for it) goes on: ``resume`` puts a paused job back to running. The targets are frozen (the
# fingerprint of the draft must still fit) and every step reads the firewall first, so this adds nothing a second approval would see (1.47 B-4).
JOB_RUN: frozenset[tuple[str, str]] = frozenset([("POST", "/api/plugin-jobs/{job_id}/resume"), ("POST", "/api/setting-rollouts/{job_id}/resume"),
                                                  # 1.47 B-3b (F-B3-1): the next wave of an approved IDS roll-out; it only goes with the unchanged profile, after the soak time and a green health check
                                                  ("POST", "/api/ids/rollouts/{job_id}/advance"), ("POST", "/api/ids/rollouts/{job_id}/resume")])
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
# 1.47 B-2b/B-2c: the three actions of a firewall account that carry a SECRET (set a password, set up an OTP seed, create an API key). Each is its own route, session only,
# with the person's own password asked again; none can be an approved call (the answer of the call would go to the approver, or the secret would have to be stored).
# Under the four-eyes duty each takes the place of the register: it runs only for a person who may roll out freely OR who holds the TICKET an approver granted
# (``fw_accounts.secret_ticket`` above); the test makes every one call ``fw_account_secret_service.find_ticket``.
SECRET_STEP: frozenset[tuple[str, str]] = frozenset([
    ("POST", "/api/fw-accounts/{account_id}/password"), ("POST", "/api/fw-accounts/{account_id}/otp/new"),
    ("POST", "/api/fw-accounts/{account_id}/hosts/{host_id}/api-keys"),
])
# 1.48: the bulk delete of rules is not an approvable call. Under the duty every rule that needs an approval is refused inside it
# (``approval_gate.ensure_free_to_deploy``) and is deleted on its own through ``rules.delete``, which asks.
REFUSES_UNDER_DUTY: frozenset[tuple[str, str]] = frozenset([("POST", "/api/rules/bulk/delete")])
# The one exception of 1.43: the rule cleanup has its own five-minute preview, bound to the person, and a typed host name (E1).
EXEMPT: frozenset[tuple[str, str]] = frozenset([("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/deploy")])

# ── Q-1 (1.47): the area of each route, for the four-eyes duty "by kind of change" ──────────────────────────────────────────────────
# The settings may take whole areas out of the duty (``approval_settings.exempt_areas``). The catalogue, in the order the settings page shows it. A new
# area is added at the end of the catalogue: because the settings store the areas that are EXEMPT, an area a later update adds is under the duty at once.
# "accounts" and "ids" have no register route yet (packages B-2 and B-3); "plugins" has one since B-4 (plugin_jobs.start). They are in the catalogue so that those
# packages only add their routes (``available_areas`` shows an area only once a route falls into it).
APPROVAL_AREAS: tuple[str, ...] = ("policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids")

# Route.kind -> area, for every kind EXCEPT the two network kinds (their area is the kind in the body, NETWORK_KIND_AREA). The test
# tests/test_approval_registry.py makes this table EQUAL to the kinds of the register: a route without an area, and an entry without a route, are red.
# Whoever adds a register route enters its kind here (and a route that carries kinds in its body: each of them in NETWORK_KIND_AREA).
AREA_OF_KIND: dict[str, str] = {
    **dict.fromkeys(("rule", "alias", "port_forward", "one_to_one", "outbound_nat", "npt", "category", "hierarchy_rule", "hierarchy_group", "rule_order"), "policy"),
    "ids_profile": "ids",
    **dict.fromkeys(("ipsec", "openvpn", "wireguard"), "vpn"),
    **dict.fromkeys(("certificate", "acme_account", "acme_request"), "certificates"),
    **dict.fromkeys(("ha_sync", "dhcp_lease"), "network"),
    "plugin_job": "plugins",
    "ids_rollout": "ids",              # 1.47 B-3b: the same area as the single roll-out of a profile
    "setting_rollout": "system",       # 1.47 A-13: the same area as the single change of a tunable or log target
    "baseline_fix": "policy",      # 1.47 A-12: writes rules, aliases and NAT objects back: the area of those objects
    **dict.fromkeys(("fw_account", "fw_group"), "accounts"),
}
# ``network.execute`` and ``network.batch_execute`` write many kinds of object through one route: the kind in the body decides. Cron jobs (they run as
# root on the firewall), tunables and syslog targets are "system", everything else (interfaces, routes, DNS, DHCP) is "network". The test compares this
# table with ``network_change_service.FIELDS``, so a kind added there without an entry here is red; a kind missing here anyway is the STRICTEST case.
NETWORK_KIND_AREA: dict[str, str] = {
    **dict.fromkeys(("vlan", "vip", "gateway", "route", "interface", "gateway_group", "lagg", "bridge", "loopback", "gre", "gif", "vxlan"), "network"),
    **dict.fromkeys(("dns_host", "dns_forward", "dns_dot", "dns_host_alias", "dns_acl", "dnsmasq_domain", "dns_dnsbl", "unbound_settings", "dnsmasq_settings"), "network"),
    **dict.fromkeys(("dhcp_host", "dhcp_range", "kea_subnet", "kea_reservation", "kea_option", "kea_settings", "kea_ctrl_agent", "kea_peer", "kea_ddns",
                     "kea_subnet_ddns", "dnsmasq_option", "dnsmasq_boot", "dnsmasq_tag", "dhcrelay_relay", "dhcrelay_dest"), "network"),
    **dict.fromkeys(("tunable", "cron_job", "syslog_destination"), "system"),
}
NETWORK_KINDS = frozenset({"network", "network_batch"})
# A Guarded Change start (``guarded_change.start``) changes what its body says: the area follows the ``type`` of the change (None = a filter rule),
# a change set touches the areas of all its parts. The test compares the keys with what ``guarded_change.service.validate_change`` accepts.
GUARDED_CHANGE_TYPE_AREA: dict[str | None, str] = {
    **dict.fromkeys((None, "rule", "alias"), "policy"),
    **dict.fromkeys(("route", "gateway", "interface_ip", "vip", "vlan_interface"), "network"),
    "wireguard_peer": "vpn",
}
# The objects of a blueprint run (blueprint_service.OBJECT_KINDS) are not register routes but are rolled out by the same deploy services: each has
# the area of the route that would roll it out. The test compares the keys with ``blueprint_service.OBJECT_KINDS``.
BLUEPRINT_KIND_AREA: dict[str, str] = {
    **dict.fromkeys(("alias", "port_forward", "one_to_one", "outbound_nat", "rule", "policy_hierarchy_rule"), "policy"),
    **dict.fromkeys(("ipsec_tunnel", "openvpn_instance", "wireguard_tunnel"), "vpn"),
}


def run_areas(kinds) -> frozenset | None:
    """The areas of the objects of a blueprint run (``kinds``: their blueprint kinds). A kind that is not in the table is unknown: None in the set
    (= strict). A run without any object has no area to be exempt from: None, which the policy reads as strict, as before Q-1."""
    areas = {BLUEPRINT_KIND_AREA.get(k) for k in kinds}
    return frozenset(areas) if areas else None


def _as_dict(value: Any) -> dict | None:
    if isinstance(value, dict):
        return value
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        try:
            result = dump()
        except Exception:                                                      # noqa: BLE001 - anything unreadable is the strictest case
            return None
        return result if isinstance(result, dict) else None
    return None


def _kind_area(kind: Any) -> str | None:
    return NETWORK_KIND_AREA.get(kind) if isinstance(kind, str) else None


def _guarded_change_areas(payload: Any) -> frozenset:
    body = _as_dict(payload)
    change = _as_dict(body.get("change")) if body is not None else None
    if change is None:
        return frozenset({None})
    parts = change.get("parts") if change.get("type") == "changeset" else [change]
    if not isinstance(parts, (list, tuple)) or not parts:
        return frozenset({None})
    out = set()
    for part in parts:
        row = _as_dict(part)
        kind = row.get("type") if row is not None else ""
        out.add(GUARDED_CHANGE_TYPE_AREA.get(kind) if kind is None or isinstance(kind, str) else None)
    return frozenset(out)


def areas_of(route: Route, payload: Any = None) -> frozenset:
    """The areas a call touches: one for every route but a network batch, the areas of its rows for a batch. ``None`` in the set is the STRICTEST
    case (a kind no table knows, a body without a readable kind, a batch without rows): the duty then applies whichever areas are exempt.
    ``payload`` is the body (a dict or the request model)."""
    if route.kind == "guarded_change":
        return _guarded_change_areas(payload)
    if route.kind == "network":
        body = _as_dict(payload)
        return frozenset({_kind_area(body.get("kind")) if body is not None else None})
    if route.kind == "network_batch":
        body = _as_dict(payload)
        items = body.get("items") if body is not None else None
        if not isinstance(items, (list, tuple)) or not items:
            return frozenset({None})
        out = set()
        for item in items:
            row = _as_dict(item)
            out.add(_kind_area(row.get("kind")) if row is not None else None)
        return frozenset(out)
    return frozenset({AREA_OF_KIND.get(route.kind)})


def area_of(route: Route, payload: Any = None) -> str | None:
    """The one area of a call, or None when it has none (unknown kind) or several (a batch that mixes areas): None is the strict answer.
    The gate asks ``areas_of``, which keeps the several areas apart."""
    areas = areas_of(route, payload)
    return next(iter(areas)) if len(areas) == 1 else None


def available_areas() -> tuple[str, ...]:
    """The areas that have at least one route (or body kind) in this release, in catalogue order: what the settings page offers."""
    used = {AREA_OF_KIND.get(r.kind) for r in ROUTES if r.kind not in NETWORK_KINDS and r.kind != "guarded_change"}
    if any(r.kind == "guarded_change" for r in ROUTES):
        used |= set(GUARDED_CHANGE_TYPE_AREA.values())
    if any(r.kind in NETWORK_KINDS for r in ROUTES):
        used |= set(NETWORK_KIND_AREA.values())
    return tuple(a for a in APPROVAL_AREAS if a in used)


# Guarded Change (beta): starting ONE operation is in the register above (guarded_change.start). A rollout (several firewalls one after the
# other) cannot be one stored request: while the duty applies to one of its firewalls it is refused (can_request false) and the steps are
# started one by one (approval_gate.require_free). abort/acknowledge/resolve and the alarm checks end or record an operation (the abort
# is the way back and never blocked).
GUARDED_CHANGE_BETA: frozenset[tuple[str, str]] = frozenset([
    ("POST", "/api/guarded-change/rollouts"),
    ("POST", "/api/guarded-change/operations/{op_id}/abort"), ("POST", "/api/guarded-change/operations/{op_id}/acknowledge"),
    ("POST", "/api/guarded-change/operations/{op_id}/keep"),            # ends a change that was already approved at its start
    ("POST", "/api/guarded-change/operations/{op_id}/resolve"),
    ("POST", "/api/guarded-change/alerts/{alert_id}/acknowledge"), ("POST", "/api/guarded-change/alerts/{alert_id}/verify"),
])

CLASSIFIED: frozenset[tuple[str, str]] = frozenset(BY_ROUTE) | WAY_BACK | OPERATIONAL | CENTRAL | EXEMPT | BLUEPRINT_RUN | JOB_RUN | SECRET_STEP | REFUSES_UNDER_DUTY | GUARDED_CHANGE_BETA

# Permissions of the route table that mean "changes a firewall" (or its rollout): every route holding one must be classified above.
FIREWALL_WRITE_PERMISSIONS = frozenset({"policy.deploy", "vpn.deploy", "certificates.deploy", "policy.cleanup", "maintenance.execute", "hosts.operate", "ids.deploy", "accounts.deploy",
                                        "guarded_change.operate"})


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
    reasserts_order: bool = True         # a deploy also re-establishes the order of the hierarchy rules (alias, NAT, rules): the fingerprint then covers that order too; a category does not


def _kind(name, model, loader=None, preview=None, effective="app.services.policy_service:effective_hosts", needs_groups=False, deployed=(), reasserts_order=True):
    return Kind(name, model, loader, preview, effective, needs_groups, tuple(deployed), reasserts_order)


KINDS: dict[str, Kind] = {k.name: k for k in (
    _kind("rule", "app.models.rule:FirewallRule", "app.routers.rules:_load_rule", "app.services.policy_service:preview", deployed=("opnsense_rule_uuid",)),
    _kind("alias", "app.models.alias:FirewallAlias", "app.routers.aliases:_load_alias", "app.services.alias_policy_service:preview", deployed=("opnsense_alias_uuid",)),
    _kind("port_forward", "app.models.port_forward:PortForwardRule", "app.routers.port_forward:_load_rule",
          "app.services.port_forward_policy_service:preview", deployed=("opnsense_port_forward_uuid",)),
    _kind("one_to_one", "app.models.one_to_one:OneToOneRule", "app.routers.one_to_one:_load_rule",
          "app.services.one_to_one_policy_service:preview", deployed=("opnsense_one_to_one_uuid",)),
    _kind("npt", "app.models.npt:NptRule", "app.routers.npt:_load_rule",
          "app.services.npt_policy_service:preview", deployed=("opnsense_npt_uuid",)),
    _kind("ids_profile", "app.models.ids_profile:IdsProfile", "app.routers.ids_profiles:_load_profile", "app.services.ids_profile_policy_service:preview",
          deployed=("profile_id",), reasserts_order=False),
    _kind("category", "app.models.category:FirewallCategory", "app.routers.categories:_load_category",
          "app.services.category_policy_service:preview", deployed=("opnsense_category_uuid",), reasserts_order=False),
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
    # 1.47 B-2a: no ``preview`` here (the preview takes the wave of the call, see ``preview_of``); the loader takes the object with its relations
    _kind("fw_account", "app.models.fw_account:FwAccount", "app.services.fw_account_store:load_account", deployed=("opnsense_fw_account_uuid",), reasserts_order=False),
    _kind("fw_group", "app.models.fw_account:FwGroup", "app.services.fw_account_store:load_group", deployed=("opnsense_fw_group_uuid",), reasserts_order=False),
)}
# The kinds whose object is the firewall itself (no object id; the path names the firewall): a network change, a batch of them, a move of a rule,
# the trigger of the config sync (1.45 K3), forgetting one Kea lease (1.46 K6).
HOST_KINDS = frozenset({"network", "network_batch", "rule_order", "ha_sync", "dhcp_lease", "baseline_fix", "guarded_change"})
# The kinds whose object is a fleet job (services/fleet_job_runner.py), and the prefix of the job kinds each one stands for.
FLEET_JOB_KINDS = {"plugin_job": "plugin_", "setting_rollout": "setting_", "ids_rollout": "ids_"}
# The actions whose path names a firewall next to the object (a remove of a deployment, the undo of an IDS/IPS roll-out): the call is bound to that firewall.
HOST_ACTIONS = frozenset({"remove", "undo", "key_revoke"})      # the actions that name the firewall they act on in the path (B-2a key_revoke, 1.47 review: IDS undo)
POLICY_KINDS = frozenset(k for k, v in KINDS.items() if v.preview)    # the eight with a preview token (and a deployment row per firewall)
CERT_KINDS = frozenset({"certificate", "acme_account", "acme_request"})
ACCOUNT_KINDS = frozenset({"fw_account", "fw_group"})                  # 1.47 B-2a: their calls take the wave / the firewalls / the key from the body


def _resolve(spec: str):
    import importlib
    module, name = spec.split(":")
    return getattr(importlib.import_module(module), name)


async def load(db: AsyncSession, route: Route, params: dict[str, uuid.UUID]):
    """The object of a call (with the relations the preview needs), or the firewall for network and order. None: it does not exist."""
    if route.kind in HOST_KINDS:
        return await db.get(OpnsenseHost, params[route.host_param])
    if route.kind in FLEET_JOB_KINDS:
        job = await db.get(_resolve("app.models.fleet_job:FleetJob"), params[route.id_param])
        return job if job is not None and job.kind.startswith(FLEET_JOB_KINDS[route.kind]) else None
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
    if kind in FLEET_JOB_KINDS:
        from app.services import fleet_job_runner
        hosts = [await db.get(OpnsenseHost, i.host_id) for i in await fleet_job_runner.items_of(db, obj.id) if i.host_id is not None]
        return [h for h in hosts if h is not None and h.enabled]
    if kind in CERT_KINDS:
        if route.action == "delete" and not obj.opnsense_uuid:
            return []   # never written to the firewall: deleting the record touches no firewall (DESIGN-APPROVAL 3.2)
        return [h for h in [await db.get(OpnsenseHost, obj.host_id)] if h is not None]
    if kind == "hierarchy_group":
        from app.services.policy_hierarchy_deploy_service import reassert_targets
        return [h for h, _ in await reassert_targets(db, obj)]
    if kind in ACCOUNT_KINDS:
        return account_hosts(route, obj, host, payload)
    spec = KINDS[kind]
    if kind == "ids_profile" and route.action == "deploy":
        # one firewall per call: the one the body names (the duty is decided on THAT firewall, not on every target of the profile)
        body = _as_dict(payload) or {}
        wanted = str(body.get("host_id") or "")
        targets = await target_hosts(db, spec, obj)
        if not wanted and len(targets) == 1:
            return targets                                      # a profile with one target: a call without host_id means that firewall
        return [h for h in targets if str(h.id) == wanted]
    if route.action == "deploy":
        if route.bulk:
            return await bulk_hosts(db, payload)
        return await target_hosts(db, spec, obj)
    if route.action == "delete":
        return deployed_hosts(spec, obj)
    if route.action in HOST_ACTIONS:
        only = host.id if host is not None else None
        return deployed_hosts(spec, obj, only_host_id=only) if only is not None else []
    return []


def wave_ids(payload: Any) -> list[str] | None:
    """The firewalls a call of the accounts names in its body (``host_ids``): None when it names none (= all). A value that is no list of ids is the strictest case
    too: None, so the duty is decided on everything the object touches."""
    body = _as_dict(payload)
    ids = body.get("host_ids") if body is not None else None
    if not isinstance(ids, (list, tuple)) or not ids:
        return None
    try:
        return sorted({str(uuid.UUID(str(i))) for i in ids})
    except ValueError:
        return None


def account_hosts(route: Route, obj, host: OpnsenseHost | None, payload: Any) -> list[OpnsenseHost]:
    """The firewalls a firewall-account call changes: the targets (or the wave) of a deploy, the one of a remove or a key revoke, the chosen firewalls of the secret-free
    actions. A name that is no firewall of the object is not in the list (the endpoint refuses it)."""
    from app.services.policy_service import effective_hosts
    spec = KINDS[route.kind]
    if route.action == "deploy":
        wanted = wave_ids(payload)
        return [h for h in effective_hosts(obj) if h.enabled and (wanted is None or str(h.id) in wanted)]
    if route.action in ("remove", "key_revoke"):
        return [host] if host is not None else []
    if route.action in ("scramble", "otp_remove", "secret_ticket"):
        wanted = wave_ids(payload)
        return [h for h in deployed_hosts(spec, obj) if wanted is None or str(h.id) in wanted]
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
    return host.id if host is not None and route.action in HOST_ACTIONS else None


def object_name(obj) -> str:
    for attr in ("name", "username", "description", "commonname"):
        value = getattr(obj, attr, None)
        if isinstance(value, str) and value:
            return value[:120]
    # A WireGuard tunnel has no name of its own: it is "server -> peer" everywhere in the app (RV21b A1: the title showed its UUID).
    server, peer = getattr(obj, "server_name", None), getattr(obj, "peer_name", None)
    if isinstance(server, str) and server and isinstance(peer, str) and peer:
        return f"{server} → {peer}"[:120]
    return str(getattr(obj, "id", ""))


async def preview_of(route: Route, db: AsyncSession, obj, *, host: OpnsenseHost | None = None, payload: Any = None) -> dict:
    """What the request stores to show later what was asked: the existing preview of the object (policy kinds and network), else a
    short statement. Never read for the decision; the live preview is recomputed whenever the request is looked at."""
    kind = KINDS.get(route.kind)
    if route.kind in ACCOUNT_KINDS and route.action in ("deploy", "remove"):
        from app.services import fw_account_service
        return fw_account_service.preview(obj, wave_ids(payload))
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
    if route.kind == "plugin_job":
        from app.services import plugin_job_service
        return await plugin_job_service.preview_job(db, obj)
    if route.kind == "setting_rollout":
        from app.services import setting_rollout_service
        return await setting_rollout_service.preview_job(db, obj)
    if route.kind == "ids_rollout":
        from app.services import ids_rollout_service
        return await ids_rollout_service.preview_job(db, obj)
    if route.kind == "baseline_fix":
        from app.services import baseline_fix_service
        body = payload if isinstance(payload, dict) else payload.model_dump()
        return await baseline_fix_service.preview(db, obj, list(body.get("action_ids") or []))
    if route.kind == "guarded_change":
        from app.services.guarded_change import service as gc_service
        body = payload if isinstance(payload, dict) else payload.model_dump()
        return await gc_service.approval_preview(db, obj, body)
    return {"object": object_name(obj) if route.kind not in ("rule_order",) else None,
            "hosts": [h.name for h in await affected_hosts(route, db, obj, host=host, payload=payload)]}


FIELD_CHANGE_CONCURRENCY = 3        # firewalls read at the same time for the field table (RV2-3)
FIELD_CHANGE_HOST_TIMEOUT = 8.0     # seconds for one firewall; slower ones keep their row without a table
FIELD_CHANGE_TOTAL_TIMEOUT = 15.0   # seconds for all of them: opening a request never waits longer than this for the table
ACCOUNT_VIEW_PERMISSION = "hosts.accounts"
PERSONAL_PERMISSION = "accounts.write"              # like /accounts: without it the e-mail address and the note of an account are left out
PERSONAL_FIELDS = ("email", "comment")              # free text about a person (the same two fields as ``fw_accounts.PERSONAL``)


async def with_field_changes(route: Route, db: AsyncSession, obj, plan: dict) -> dict:
    """The preview of a roll-out of a firewall account or group that an approver reads: the stored preview of these kinds (database only, it is part of the fingerprint)
    has no field table, so the changes the requester saw on the Rollout tab are read the same way here (a read of each firewall, nothing is written, no secret in it)
    and added to the row of each firewall. Only for what is SHOWN (the picture of a request, its live view), never for the fingerprint. A firewall that cannot be read,
    or does not answer in time, keeps its row as it is.

    The firewalls are read up to ``FIELD_CHANGE_CONCURRENCY`` at a time, each in its own database session (a session is not for concurrent use), each at most
    ``FIELD_CHANGE_HOST_TIMEOUT`` seconds and all together at most ``FIELD_CHANGE_TOTAL_TIMEOUT`` seconds. Who may SEE the table is decided by the caller
    (``strip_account_changes``, ``hosts.accounts``): these are personal data of the accounts."""
    if route.kind not in ACCOUNT_KINDS or route.action != "deploy" or not isinstance(plan.get("hosts"), list):
        return plan
    from app.database import SessionLocal
    from app.services import fw_account_deploy_service as engine
    from app.services.fw_account_service import effective_hosts
    adapter = engine.adapter_of(obj)
    by_id = {str(h.id): h for h in effective_hosts(obj)}
    asked = [r["host_id"] for r in plan["hosts"] if r.get("action") in ("create", "update") and r.get("host_id") in by_id]
    names = {by_id[i].name for i in asked}
    gate = asyncio.Semaphore(FIELD_CHANGE_CONCURRENCY)
    found: dict[str, list] = {}

    async def read(host_id: str) -> None:
        async with gate:
            try:
                async with SessionLocal() as own:
                    check = await asyncio.wait_for(engine.check_host(own, adapter, obj, by_id[host_id], target_names=names, record=False), FIELD_CHANGE_HOST_TIMEOUT)
                found[host_id] = check.changes
            except Exception:                                                   # noqa: BLE001 - a picture only: it never stops asking for the approval
                pass

    tasks = [asyncio.ensure_future(read(i)) for i in asked]
    if tasks:
        _, pending = await asyncio.wait(tasks, timeout=FIELD_CHANGE_TOTAL_TIMEOUT)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
    return {**plan, "hosts": [({**row, "changes": found[row["host_id"]]} if row.get("host_id") in found else row) for row in plan["hosts"]]}


def account_changes_shown(preview: Any) -> dict[str, tuple[str, int]]:
    """The firewalls whose field table is part of this picture: host id -> (name, number of changes). For the audit entry of showing it."""
    out: dict[str, tuple[str, int]] = {}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("changes") and node.get("host_id"):
                out[str(node["host_id"])] = (str(node.get("host_name") or "")[:150], len(node["changes"]))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(preview)
    return out


def strip_account_changes(preview: Any) -> Any:
    """The picture without the field tables of firewall accounts (before/after of e-mail, comment, rights, shell, expiry ...): for a reader who does not hold
    ``hosts.accounts``. Defence in depth - the route table already hides these requests from such a reader (``extra_permission``) - and the stored picture of
    a request keeps the table for the ones who may see it (RV2-3)."""
    if isinstance(preview, dict):
        if preview.get("host_id") and "changes" in preview:
            return {k: strip_account_changes(v) for k, v in preview.items() if k != "changes"}
        return {k: strip_account_changes(v) for k, v in preview.items()}
    if isinstance(preview, list):
        return [strip_account_changes(v) for v in preview]
    return preview


def hide_personal_changes(preview: Any) -> Any:
    """The picture with the personal fields of the field tables of firewall accounts (``PERSONAL_FIELDS``) emptied, for a reader who may see the accounts but not the
    people behind them (no ``PERSONAL_PERMISSION``): the row stays (it tells that the field changes), its values are gone and ``personal_hidden`` says why. The original is not changed
    (RV3-B1: same rule as ``GET /api/fw-accounts``)."""
    if isinstance(preview, dict):
        if preview.get("host_id") and isinstance(preview.get("changes"), list):
            rows = [({**c, "before": "", "after": "", "personal_hidden": True} if isinstance(c, dict) and c.get("field") in PERSONAL_FIELDS else c) for c in preview["changes"]]
            return {**{k: hide_personal_changes(v) for k, v in preview.items() if k != "changes"}, "changes": rows}
        return {k: hide_personal_changes(v) for k, v in preview.items()}
    if isinstance(preview, list):
        return [hide_personal_changes(v) for v in preview]
    return preview


def summary_of(route: Route, obj, host: OpnsenseHost | None = None, payload: Any = None) -> dict:
    """``{code, params}`` for the line in the list: the front end writes the sentence (no prose in the database)."""
    if route.kind == "plugin_job":
        # what the approver reads in the list: which plugin, which action, on how many firewalls (the names are in the stored picture)
        subject = obj.subject or {}
        action = obj.kind.removeprefix("plugin_")
        return {"code": f"approvals.summary.{route.key}_{action}", "params": {"name": str(subject.get("plugin") or "")[:120], "action": action,
                                                                                "count": int(subject.get("host_count") or 0)}}
    if route.kind == "setting_rollout":
        # which setting, in which mode, on how many firewalls (the names are in the stored picture)
        subject = obj.subject or {}
        return {"code": f"approvals.summary.{route.key}", "params": {"name": str(subject.get("key") or "")[:120], "action": str(subject.get("mode") or ""),
                                                                      "object": str(subject.get("kind") or ""), "count": int(subject.get("host_count") or 0)}}
    if route.kind == "ids_rollout":
        # which profile, in which mode, on how many firewalls in how many waves (the names are in the stored picture)
        subject = obj.subject or {}
        return {"code": f"approvals.summary.{route.key}", "params": {"name": str(subject.get("profile_name") or "")[:120], "mode": str(subject.get("mode") or ""),
                                                                      "count": int(subject.get("host_count") or 0), "waves": len(subject.get("waves") or [])}}
    params: dict[str, Any] = {"name": object_name(obj) if route.kind not in HOST_KINDS else obj.name, "action": route.action}
    if host is not None:
        params["host"] = host.name
    if route.kind == "network" and payload is not None:
        body = payload if isinstance(payload, dict) else payload.model_dump()
        params.update({"object": body.get("kind"), "change": body.get("action")})
    if route.key == "fw_accounts.secret_ticket" and payload is not None:
        body = payload if isinstance(payload, dict) else payload.model_dump()
        params.update({"object": body.get("action") if body.get("action") in ("password", "otp", "api_key") else ""})
    if route.kind == "baseline_fix" and payload is not None:
        body = payload if isinstance(payload, dict) else payload.model_dump()
        params.update({"count": len(set(body.get("action_ids") or []))})
    if route.kind == "dhcp_lease" and payload is not None:
        body = payload if isinstance(payload, dict) else payload.model_dump()
        params.update({"address": str(body.get("address") or "")[:15]})
    if route.kind == "network_batch" and payload is not None:
        body = payload if isinstance(payload, dict) else payload.model_dump()
        params.update({"count": len(body.get("items") or []), "source": body.get("source") or "api", "label": (body.get("label") or "")[:120]})
    if route.kind == "guarded_change" and payload is not None:
        body = payload if isinstance(payload, dict) else payload.model_dump()
        change = body.get("change") or {}
        params.update({"object": change.get("type") or "rule", "change": change.get("op")})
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
