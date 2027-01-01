"""The fingerprint that binds an approval to what was approved (DESIGN-APPROVAL 5.3).

``sha256(route key | object | firewall | basis | extra)``: the basis is the existing preview token of the object (it covers the draft,
the targets, variables, firewall addresses and the deployment states), the extra is what the token does not see:

* rules, aliases, NAT, hierarchy rules: the desired order of the hierarchy rules on every affected firewall that has a hierarchy
  group. Every alias, NAT and hierarchy deploy also re-establishes that order (reassert_after_managed_change), so an unapproved
  change to the order draft would otherwise ride along with an approved deploy (finding L2).
* VPN: the preview token only (it already carries the secrets as hashes and a change marker of the key files).
* network changes: the token of network_change_service.preview, which reads the firewall live (secrets hashed).
* "enforce the order again", "move a rule": the desired order per firewall and interface, resp. the live order of the firewall.
* certificates, ACME account and request: the editable fields, updated_at, the firewall-side uuid and state, the firewall's address
  and a hash of the stored key material.

Computed when a request is made, again when somebody decides, again by the gate inside the endpoint under the lock, and by the sweeper.
Reading the firewall (network, order) can fail: that is an answer of the firewall, not a reason to wave the change through.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import approval_registry as registry
from app.services.opnsense_client import OpnsenseAPIError

# What a certificate, ACME account or ACME request is bound on (editable fields and the state the call acts on).
CERT_FIELDS: dict[str, tuple[str, ...]] = {
    "certificate": ("host_id", "action", "description", "commonname", "country", "state", "city", "organization", "email", "key_type", "digest",
                    "cert_type", "lifetime", "caref", "csr_payload", "crt_payload", "private_key_set", "opnsense_uuid", "status", "updated_at"),
    "acme_account": ("host_id", "name", "description", "email", "ca", "custom_ca", "eab_kid", "eab_hmac_set", "enabled", "opnsense_uuid", "status",
                     "register_status", "updated_at"),
    "acme_request": ("host_id", "name", "alt_names", "account_id", "validation_ref", "key_length", "ocsp", "auto_renewal", "renew_interval", "enabled",
                     "opnsense_uuid", "status", "sign_status", "updated_at"),
}


def digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()


def _sha(text: str | None) -> str | None:
    return None if text is None else hashlib.sha256(text.encode()).hexdigest()


def _payload_dict(payload: Any) -> dict:
    if payload is None:
        return {}
    return payload if isinstance(payload, dict) else payload.model_dump()


def _host_state(host: OpnsenseHost | None) -> list | None:
    return None if host is None else [str(host.id), host.base_url, bool(host.enabled), bool(host.verify_tls)]


async def hierarchy_order(db: AsyncSession, hosts) -> dict[str, dict]:
    """The desired order of the hierarchy rules (their firewall uuids) per affected firewall and interface. Database only."""
    from app.services import policy_hierarchy_deploy_service as svc
    from app.services import variables_service
    from app.services.policy_hierarchy_service import ancestor_chain
    wanted = [h for h in hosts if getattr(h, "policy_hierarchy_group_id", None) is not None]
    if not wanted:
        return {}
    groups, rules = await svc._load_all_groups(db), await svc._load_all_rules(db)
    out: dict[str, dict] = {}
    for host in sorted(wanted, key=lambda h: str(h.id)):
        chain = {g.id for g in ancestor_chain(host, groups)}
        interfaces = {variables_service.interface_for(r.interface, host) for r in rules if r.hierarchy_group_id in chain} - {None}
        out[str(host.id)] = {iface: await svc.desired_order(db, host, iface) for iface in sorted(interfaces)}
    return out


def _cert_state(route: registry.Route, obj, host: OpnsenseHost | None) -> dict:
    fields = {}
    for name in CERT_FIELDS[route.kind]:
        value = getattr(obj, name)
        fields[name] = _sha(value) if name in ("csr_payload", "crt_payload") and value else value
    secret = None
    if route.kind == "certificate":
        from app.services import cert_key_store
        secret = cert_key_store.read_secret(obj.id)
    elif route.kind == "acme_account":
        from app.services import acme_secret_store
        secret = acme_secret_store.read_secret(obj.id)
    return {"fields": fields, "host": _host_state(host), "secret": _sha(secret)}


async def _account_fingerprint(route: registry.Route, db: AsyncSession, obj, host: OpnsenseHost | None, payload: Any, ident: list) -> str:
    """1.47 B-2a. A deploy or a remove: the token of the preview (draft, targets, deployments, the wave) and the wave itself. The actions on the firewall itself (scramble
    the password, remove the OTP, revoke a key): the firewalls named, the deployment state of the account on each, the key id - the state of the secret is never part of it."""
    body = _payload_dict(payload)
    wave = registry.wave_ids(body)
    if route.action in ("deploy", "remove"):
        basis = (await registry.preview_of(route, db, obj, host=host, payload=body))["token"]
        return digest(ident, basis, wave, _host_state(host))
    deployed = sorted((str(d.host_id), d.status, getattr(d, "opnsense_fw_account_uuid", None)) for d in obj.deployments if wave is None or str(d.host_id) in wave)
    if route.action == "secret_ticket":          # B-2c: which secret action, on which firewalls; the ticket carries no secret
        return digest(ident, wave, deployed, str(body.get("action")), _host_state(host))
    return digest(ident, wave, deployed, body.get("key_ref"), _host_state(host))


async def compute(route: registry.Route, db: AsyncSession, obj, *, host: OpnsenseHost | None = None, payload: Any = None) -> str:
    """The fingerprint of one call (one object of a bulk call: use the route's ``item_route``). ``obj`` is the loaded object (the
    firewall itself for network and order), ``host`` the firewall named in the path of a remove, ``payload`` the body (network, order)."""
    if route.bulk:
        raise ValueError("a bulk route has one fingerprint per item: use route.item_route")
    ident = [route.key, registry.object_id(route, obj), str(registry.item_host_id(route, obj, host) or "")]
    kind = route.kind

    if kind == "ids_profile":
        # one firewall per call: what was approved is THIS profile state on THAT firewall (the deploy names it in the body, the remove in the path)
        body = _payload_dict(payload) if route.action == "deploy" else {}
        ident.append(str(body.get("host_id") or ""))
        return digest(ident, (await registry.preview_of(route, db, obj))["token"])
    if kind in registry.ACCOUNT_KINDS:
        return await _account_fingerprint(route, db, obj, host, payload, ident)

    if kind in registry.POLICY_KINDS:
        basis = (await registry.preview_of(route, db, obj))["token"]
        if not registry.KINDS[kind].reasserts_order:
            return digest(ident, basis)       # a category touches no rule order: the hierarchy order is no part of what was approved
        hosts = await registry.affected_hosts(route, db, obj, host=host)
        return digest(ident, basis, await hierarchy_order(db, hosts))

    if kind in registry.CERT_KINDS:
        return digest(ident, _cert_state(route, obj, await db.get(OpnsenseHost, obj.host_id)))

    if kind == "network":
        body = _payload_dict(payload)
        try:
            basis = (await registry.preview_of(route, db, obj, payload=body))["token"]
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=obj.name) from exc
        return digest(ident, basis, _host_state(obj))

    if kind == "guarded_change":
        from app.services.guarded_change import service as gc_service
        return digest(ident, _host_state(obj), await gc_service.approval_basis(db, obj, _payload_dict(payload)))

    if kind == "rule_order":
        from app.services import rule_order_service
        body = _payload_dict(payload)
        try:
            rows = sorted(await rule_order_service.live_rows(obj), key=rule_order_service.order_of)
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.ORDER_HOST_UNREACHABLE, host=obj.name, reason=str(exc)[:200]) from exc
        return digest(ident, _host_state(obj), body.get("rule_uuid"), body.get("before_uuid"), [r["uuid"] for r in rows])

    if kind == "network_batch":
        # One token over every row (order, before values, the uuid sets of the kinds that are added to), read live like a single change; a row
        # that cannot be planned makes the token None, so a request whose rows turn bad afterwards is outdated.
        body = _payload_dict(payload)
        try:
            basis = (await registry.preview_of(route, db, obj, payload=body))["token"]
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=obj.name) from exc
        return digest(ident, basis, _host_state(obj))

    if kind == "ha_sync":
        # The token covers the sync pair as it is now (roles, receivers, ticked items, service): a request whose pair changed is outdated.
        body = _payload_dict(payload)
        try:
            basis = (await registry.preview_of(route, db, obj, payload=body))["token"]
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=obj.name) from exc
        return digest(ident, basis, _host_state(obj))

    if kind == "dhcp_lease":
        # The token covers the lease as it is now (address, interface, kind and a hash of the device): a request whose lease changed hands is outdated.
        body = _payload_dict(payload)
        try:
            basis = (await registry.preview_of(route, db, obj, payload=body))["token"]
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=obj.name) from exc
        return digest(ident, basis, _host_state(obj))

    if kind == "plugin_job":
        # The frozen content of the draft: which plugin, which action, which firewalls (with their addresses) in which waves and order, the options, and that it is still a
        # draft. Database only (no firewall is read): the live preview shows the approver the state of the firewalls, the approval binds the content.
        from app.models.fleet_job import FleetJobItem
        from sqlalchemy import select
        items = (await db.scalars(select(FleetJobItem).where(FleetJobItem.job_id == obj.id).order_by(FleetJobItem.wave, FleetJobItem.position, FleetJobItem.id))).all()
        hosts = [(i.wave, i.position, i.action, _host_state(await db.get(OpnsenseHost, i.host_id)) if i.host_id else None) for i in items]
        return digest(ident, obj.kind, obj.subject, obj.status, obj.options, hosts)

    if kind == "setting_rollout":
        # The frozen content of the draft: which setting (kind, key, mode, desired fields, source), which firewalls in which waves and order with which action on which row, the
        # state each was frozen against and what is sent, the options, and that it is still a draft. Database only: the live preview shows the approver the firewalls now; the
        # approval binds the content AND the starting state, so a firewall that changed before the start no longer fits (409, new preview, new request).
        from app.models.fleet_job import FleetJobItem
        from sqlalchemy import select
        items = (await db.scalars(select(FleetJobItem).where(FleetJobItem.job_id == obj.id).order_by(FleetJobItem.wave, FleetJobItem.position, FleetJobItem.id))).all()
        rows = [(str(i.host_id), i.action, i.target_uuid, digest(i.expected_before or {}), digest((i.after or {}).get("send") or {}), i.wave, i.position) for i in items]
        return digest(ident, obj.kind, obj.subject, obj.status, obj.options, sorted(rows))
    if kind == "ids_rollout":
        # The frozen content of the draft: the profile (its content hash, the download token only as a digest), the waves, the firewalls (with their addresses) in their order,
        # the options and that it is still a draft. Database only: the approval is for the whole run (F-B3-1); every wave checks the content again.
        from app.models.fleet_job import FleetJobItem
        from sqlalchemy import select
        items = (await db.scalars(select(FleetJobItem).where(FleetJobItem.job_id == obj.id).order_by(FleetJobItem.wave, FleetJobItem.position, FleetJobItem.id))).all()
        hosts = [(i.wave, i.position, _host_state(await db.get(OpnsenseHost, i.host_id)) if i.host_id else None) for i in items]
        return digest(ident, obj.kind, obj.subject, obj.status, obj.options, hosts)
    if kind == "baseline_fix":
        # The token covers the plan (baseline, newest backup, objects, their deployments) and what the firewall has now for every chosen object: a request
        # whose deviation, deployment or firewall state changed afterwards is outdated.
        body = _payload_dict(payload)
        try:
            basis = (await registry.preview_of(route, db, obj, payload=body))["token"]
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=obj.name) from exc
        return digest(ident, basis, _host_state(obj))

    if kind == "hierarchy_group":
        from app.services.policy_hierarchy_deploy_service import reassert_targets
        targets = await reassert_targets(db, obj)
        return digest(ident, [(_host_state(h), interfaces) for h, interfaces in targets], await hierarchy_order(db, [h for h, _ in targets]))

    raise ValueError(f"no fingerprint for {kind}")
