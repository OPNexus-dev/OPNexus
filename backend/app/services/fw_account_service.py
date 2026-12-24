"""The central firewall accounts and groups (1.47, B-2a): checking an input, the payloads, the history and the preview.

The preview reads the DATABASE only (like every central object): the live reading - what the firewall has now, whether the guard blocks - is the
``target-check`` of the routers (``fw_account_deploy_service.check``). The token binds the preview to the object, its targets, the deployments and - for a wave -
the chosen firewalls, so an approval or a click is good for exactly this."""
from __future__ import annotations

import hashlib
import json
from datetime import date

from app.errors import ErrorCode, api_error
from app.models.fw_account import FwAccount, FwAccountDeployment, FwAccountRevision, FwGroup, FwGroupDeployment, FwGroupRevision
from app.services import fw_account_wire as wire
from app.services.policy_service import effective_hosts

OPEN = ("pending", "revert_failed")
MAX_KEYS_PER_ACCOUNT = wire.MAX_KEYS

ACCOUNT_FIELDS = ("username", "full_name", "email", "comment", "disabled", "expires", "shell", "privileges", "admin_group", "memberships_managed",
                  "ssh_keys_managed", "ssh_keys", "ensure")
GROUP_FIELDS = ("name", "description", "privileges", "source_networks", "ensure")


# ── Input ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _invalid(field: str):
    return api_error(422, ErrorCode.ACCOUNTS_INPUT_INVALID, field=field)           # the VALUE is never part of the answer


def clean_privileges(values: list[str]) -> list[str]:
    out = sorted({v.strip() for v in values if v and v.strip()})
    if any(not wire.valid_priv(v) for v in out):
        raise _invalid("privileges")
    return out


def clean_ssh_keys(lines: list[str]) -> list[str]:
    """Normalised public keys (``type base64 [comment]``), no duplicates. A pasted PRIVATE key is refused with its own code and is neither stored nor logged."""
    text = "\n".join(lines or [])
    if wire.contains_private_key(text):
        raise api_error(422, ErrorCode.ACCOUNTS_SSH_PRIVATE_KEY_REJECTED)
    out: list[str] = []
    for index, raw in enumerate(lines or []):
        for line in str(raw).splitlines():
            line = " ".join(line.split(None, 2))
            if not line:
                continue
            try:
                wire.parse_public_key(line)
            except wire.Malformed as exc:
                raise api_error(422, ErrorCode.ACCOUNTS_SSH_KEY_INVALID, index=index, reason=str(exc)) from exc
            if line not in out:
                out.append(line)
    if len(out) > MAX_KEYS_PER_ACCOUNT:
        raise _invalid("ssh_keys")
    return out


def clean_networks(values: list[str]) -> str:
    out = []
    for value in values:
        value = value.strip()
        if not value:
            continue
        if not wire.valid_network(value):
            raise _invalid("source_networks")
        out.append(value)
    if len(",".join(out)) > 1024:
        raise _invalid("source_networks")
    return ",".join(out)


def check_account_input(payload) -> dict:
    """The fields of an account input, checked and normalised, for ``FwAccount(**fields)``."""
    if not wire.valid_username(payload.username):
        raise _invalid("username")
    if not wire.valid_email(payload.email):
        raise _invalid("email")
    if not wire.valid_shell(payload.shell):
        raise _invalid("shell")
    if payload.expires is not None and payload.expires.year < 2000:
        raise _invalid("expires")
    return {
        "username": payload.username, "full_name": payload.full_name, "email": payload.email, "comment": payload.comment, "disabled": payload.disabled,
        "expires": payload.expires, "shell": payload.shell, "privileges": clean_privileges(payload.privileges), "admin_group": payload.admin_group,
        "memberships_managed": payload.memberships_managed, "ssh_keys_managed": payload.ssh_keys_managed, "ssh_keys": clean_ssh_keys(payload.ssh_keys),
        "ensure": payload.ensure,
    }


def check_group_input(payload) -> dict:
    if not wire.valid_groupname(payload.name):
        raise _invalid("name")
    return {"name": payload.name, "description": payload.description, "privileges": clean_privileges(payload.privileges),
            "source_networks": clean_networks(payload.source_networks), "ensure": "present"}


def networks_list(group: FwGroup) -> list[str]:
    return [n for n in (group.source_networks or "").split(",") if n]


def key_facts(keys: list[str]) -> list[dict]:
    out = []
    for key in keys:
        try:
            out.append(wire.parse_public_key(key))
        except wire.Malformed:
            continue
    return out


# ── The payload (what is sent to a firewall): only ``SENT_USER`` / ``SENT_GROUP`` fields ──────────────────────────────────────

def group_payload(group: FwGroup) -> dict:
    return wire.only_sent({"name": group.name, "description": group.description, "priv": ",".join(sorted(group.privileges or [])),
                           "source_networks": group.source_networks or ""}, wire.SENT_GROUP)


def account_group_names(account: FwAccount) -> list[str]:
    names = {g.name for g in account.member_of}
    if account.admin_group:
        names.add(wire.ADMINS_GROUP)
    return sorted(names)


def account_payload(account: FwAccount, gids: dict[str, str] | None = None) -> dict:
    """``gids``: group name -> gid ON THIS FIREWALL (read live). Without it the memberships are left out (the display of the preview)."""
    out = {"name": account.username, "disabled": "1" if account.disabled else "0", "expires": wire.expires_to_wire(account.expires), "descr": account.full_name,
           "email": account.email, "comment": account.comment, "shell": account.shell, "priv": ",".join(sorted(account.privileges or []))}
    if account.memberships_managed and gids is not None:
        out["group_memberships"] = ",".join(sorted(gids[n] for n in account_group_names(account) if n in gids))
    if account.ssh_keys_managed:
        out["authorizedkeys"] = "\n".join(account.ssh_keys or [])
    return wire.only_sent(out, wire.SENT_USER)


# ── History ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def account_snapshot(account: FwAccount) -> dict:
    return {**{k: (getattr(account, k).isoformat() if isinstance(getattr(account, k), date) else getattr(account, k)) for k in ACCOUNT_FIELDS},
            "group_ids": sorted(str(g.id) for g in account.member_of),
            "target_host_ids": sorted(str(h.id) for h in account.targets), "target_group_ids": sorted(str(g.id) for g in account.groups)}


def group_snapshot(group: FwGroup) -> dict:
    return {**{k: getattr(group, k) for k in GROUP_FIELDS},
            "target_host_ids": sorted(str(h.id) for h in group.targets), "target_group_ids": sorted(str(g.id) for g in group.groups)}


def account_revision(db, account: FwAccount, note: str) -> None:
    db.add(FwAccountRevision(account_id=account.id, note=note, snapshot=account_snapshot(account)))


def group_revision(db, group: FwGroup, note: str) -> None:
    db.add(FwGroupRevision(group_id=group.id, note=note, snapshot=group_snapshot(group)))


# ── Workflow state and the preview ────────────────────────────────────────────────────────────────────────────────────────────

# ── The hand-made deviation: ONE definition for the list, the rollout tab and the comparison ─────────────────────────────────────────

def diff_payload(live_payload: dict, payload: dict) -> list[str]:
    """The fields of ``payload`` whose value on the firewall (``live_payload``) differs (rights and memberships compared as sets, keys line by line)."""
    def norm(key: str, value: str) -> str:
        if key in ("priv", "group_memberships"):
            return ",".join(sorted(p for p in (value or "").split(",") if p))
        if key == "authorizedkeys":
            return "\n".join(sorted(p.strip() for p in (value or "").splitlines() if p.strip()))
        return value or ""
    return sorted(k for k in payload if norm(k, live_payload.get(k, "")) != norm(k, payload[k]))


ABSENT = "absent"        # the object is gone from the firewall (removed by hand)


def drift_of(dep, live_payload: dict | None) -> list[str] | None:
    """What a reading of the firewall says about a rolled-out object: the fields that were changed by hand since OPNexus wrote it (``[]``: none), ``[ABSENT]`` when it is
    gone, None when nothing can be said (the deployment is not settled, or it was never written). ``live_payload``: the object as the firewall has it, None when it is not there."""
    if dep is None or dep.status != "success" or dep.ensure != "present" or not dep.last_payload:
        return None
    if live_payload is None:
        return [ABSENT]
    return diff_payload(live_payload, {k: v for k, v in dep.last_payload.items() if k != "name"})


def drift_fields(dep) -> list[str]:
    """The deviation stored by the last reading (what the list and the tab show); empty when the deployment is not settled."""
    if dep.status != "success" or dep.ensure != "present":
        return []
    return list(dep.drift_fields or [])


def _changed(obj, dep) -> bool:
    # "reverted" (an automatic or hand rollback) is a change: the firewall holds the OLD state again (live test C, 1.47). A deploy whose payload equals the
    # live state is turned into "success" without a write (fw_account_deploy_service).
    return dep is None or dep.status != "success" or dep.ensure != obj.ensure or obj.updated_at > dep.deployed_at


def workflow(obj, deployments) -> tuple[str, dict]:
    hosts = effective_hosts(obj)
    active = [h for h in hosts if h.enabled]
    by_host = {d.host_id: d for d in deployments}
    target_ids = {h.id for h in hosts}
    counts = {
        "targets": len(hosts), "active_targets": len(active),
        "changes": sum(1 for h in active if (obj.ensure == "absent" and h.id in by_host) or (obj.ensure == "present" and _changed(obj, by_host.get(h.id)))),
        "pending": sum(d.status == "pending" for d in deployments),
        "errors": sum(d.status in ("error", "revert_failed") for d in deployments),
        "retained": sum(d.host_id not in target_ids for d in deployments),
        # a firewall where somebody changed the object by hand after OPNexus rolled it out (seen at the last reading; not counted when a change is pending there anyway)
        "drift": sum(1 for h in active if obj.ensure == "present" and by_host.get(h.id) is not None and not _changed(obj, by_host[h.id]) and drift_fields(by_host[h.id])),
    }
    if counts["errors"]:
        state = "attention"
    elif counts["pending"]:
        state = "pending"
    elif counts["retained"]:
        state = "cleanup"
    elif not hosts:
        state = "unassigned"
    elif not active:
        state = "disabled"
    elif obj.ensure == "absent" and deployments:
        state = "removing"
    elif counts["changes"]:
        state = "draft"
    elif counts["drift"]:
        state = "drift"
    else:
        state = "synced"
    return state, counts


def _warn(code: str, **params) -> dict:
    return {"code": code, "params": params}


def preview(obj, host_ids: list | None = None) -> dict:
    """The preview of a central group or account (database only). ``host_ids``: a wave - the token then covers exactly these firewalls."""
    is_account = isinstance(obj, FwAccount)
    deployments = {d.host_id: d for d in obj.deployments}
    hosts = effective_hosts(obj)
    wave = {str(h) for h in host_ids} if host_ids else None
    blocked = any(d.status in OPEN for d in obj.deployments)
    rows = []
    for host in hosts:
        dep = deployments.get(host.id)
        in_wave = wave is None or str(host.id) in wave
        if not host.enabled:
            action = "disabled"
        elif not in_wave:
            action = "later"
        elif obj.ensure == "absent":
            action = "remove" if dep is not None else "none"
        elif dep is None or not (dep.opnsense_fw_account_uuid if is_account else dep.opnsense_fw_group_uuid):
            action = "create"
        elif _changed(obj, dep):
            action = "update"
        elif drift_fields(dep):
            action = "update"                  # changed by hand since the last rollout: rolling out again puts it back
        else:
            action = "unchanged"
        rows.append({"host_id": str(host.id), "host_name": host.name, "action": action, "status": dep.status if dep else None,
                     "drift": drift_fields(dep) if dep else [],
                     "message": dep.message if dep else None, "can_remove": False,
                     "can_retry_rollback": bool(dep and dep.status == "revert_failed" and host.enabled)})
    target_ids = {h.id for h in hosts}
    for dep in obj.deployments:
        if dep.host_id not in target_ids:
            has_remote = dep.opnsense_fw_account_uuid if is_account else dep.opnsense_fw_group_uuid
            rows.append({"host_id": str(dep.host_id), "host_name": dep.host.name, "action": "retained", "status": dep.status, "message": dep.message,
                         "can_remove": bool(not blocked and dep.host.enabled and has_remote),
                         "can_retry_rollback": bool(dep.status == "revert_failed" and dep.host.enabled)})
    warnings = []
    if blocked:
        warnings.append(_warn("blocked_open"))
    if any(r["action"] == "retained" for r in rows):
        warnings.append(_warn("retained"))
    if any(r["action"] == "disabled" for r in rows):
        warnings.append(_warn("disabled_hosts"))
    if any(d.status == "error" for d in obj.deployments):
        warnings.append(_warn("previous_error"))
    if obj.ensure == "absent":
        warnings.append(_warn("ensure_absent"))
    if getattr(obj, "needs_review", False):
        warnings.append(_warn("needs_review"))
    snapshot = account_snapshot(obj) if is_account else group_snapshot(obj)
    state = {"snapshot": snapshot, "updated": str(obj.updated_at), "wave": sorted(wave) if wave else None,
             "hosts": [(str(h.id), h.base_url, h.enabled, h.verify_tls) for h in hosts],
             "deployments": sorted([(str(d.host_id), d.opnsense_fw_account_uuid if is_account else d.opnsense_fw_group_uuid, d.ensure, d.status, str(d.deployed_at),
                                     d.last_payload, d.previous_payload, d.host.base_url, d.host.enabled, d.host.verify_tls, drift_fields(d)) for d in obj.deployments], key=lambda r: r[0])}
    token = hashlib.sha256(json.dumps(state, sort_keys=True, default=str).encode()).hexdigest()
    actionable = ("create", "update", "remove")
    return {"token": token, "hosts": rows, "warnings": warnings, "wave": sorted(wave) if wave else None,
            "can_deploy": not blocked and any(r["action"] in actionable for r in rows)}


def in_use_by_accounts(group: FwGroup, accounts) -> list[str]:
    return sorted(a.username for a in accounts if any(g.id == group.id for g in a.member_of))
