"""Pushes a centrally-authored alias to its target hosts via the OPNsense
API — the alias equivalent of rule_deploy_service.py. Same deploy lockout
protection: a successful push goes to "pending" with a revert_deadline,
not straight to "success", since editing an alias's content changes
enforcement for every rule that references it on that host. See
rule_deploy_service.py for the full rationale; this mirrors it exactly,
kept as a separate module rather than a shared generic implementation so a
bug in alias handling can't affect the already-relied-upon rule deploy
path.
"""
import asyncio
import json
import re
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.host import OpnsenseHost
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.services.audit_service import tracked_rollback
from app.services.policy_service import effective_hosts
from app.services import alias_content, alias_secrets, category_wire, opnsense_client, sync_link, variables_service
from app.services.deploy_flow import HostPush, push_hosts, push_to_host, reassert_push
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AliasUsedOnFirewall(OpnsenseAPIError):
    """EVERY firewall that failed to delete the alias refused because something there still uses it (typically a rule OPNexus does
    not manage). Nothing was changed on those firewalls; the alias stays in OPNexus (R12b-4). ``refusals`` = [(host, usage)]."""

    def __init__(self, message: str, *, alias: str, refusals: list[tuple[str, str]]):
        super().__init__(message)
        self.alias, self.refusals = alias, refusals

    @property
    def host(self) -> str:
        return ", ".join(h for h, _ in self.refusals)

    @property
    def usage(self) -> str:
        if len(self.refusals) == 1:
            return self.refusals[0][1]
        return "; ".join(f"{h}: {u or '?'}" for h, u in self.refusals)


# OPNsense (Firewall\Api\AliasController::delItemAction): HTTP 500 {"errorMessage": "Cannot delete alias. Currently in use by <where>"} up to
# 26.1; 26.7 and later name the alias: "Cannot delete alias <name>. Currently in use by <where>". The name is therefore optional.
_IN_USE = re.compile(r"Cannot delete alias(?:\s+(?P<alias>[^\s.]+))?\.\s*Currently in use by\s*(?P<usage>.*)", re.IGNORECASE | re.DOTALL)


def in_use_refusal(exc: Exception) -> tuple[str | None, str] | None:
    """(alias name or None when the firewall does not say, what uses it) when this error is the firewall's "alias is in use" refusal, else None."""
    text = str(exc)
    candidates = [text]
    start = text.find("{")
    if start >= 0:
        try:
            body = json.loads(text[start:])
            if isinstance(body, dict) and body.get("errorMessage"):
                candidates.insert(0, str(body["errorMessage"]))
        except ValueError:
            pass
    for candidate in candidates:
        found = _IN_USE.search(candidate)
        if found:
            usage = re.sub(r"\s+", " ", found.group("usage")).strip().strip('"}').strip()
            return found.group("alias"), usage[:300]
    return None


def _build_payload(alias: FirewallAlias, host: OpnsenseHost | None = None) -> dict:
    payload = _base_payload(alias)
    return variables_service.resolve(payload, host, variables_service.list_fields(alias)) if host is not None else payload


def _base_payload(alias: FirewallAlias) -> dict:
    return {
        "enabled": "1" if alias.enabled else "0",
        "name": alias.name,
        "type": alias.type,
        "content": alias.content,
        "description": alias.description,
        **type_settings(alias),
        **category_wire.payload_part(alias),   # only while the alias manages its categories; the central ids, translated per firewall when written
    }


# Settings only some types have (1.48). A key appears in the payload only for its type, so aliases of the other types keep the payload they had.
TYPE_KEYS = ("proto", "updatefreq")


def type_settings(alias) -> dict:
    if alias.type == "geoip":
        return {"proto": alias.proto or "IPv4,IPv6"}
    if alias.type == "asn":                  # only when set: an ASN alias without a restriction keeps the payload it had before the setting existed
        return {"proto": alias.proto} if alias.proto else {}
    if alias.type == "urltable":
        return {"updatefreq": f"{alias.update_days or 1:g}"}
    return {}


def cleared(wire: dict, before: dict | None) -> dict:
    """``wire`` plus an empty value for every type setting ``before`` had and ``wire`` has not: the firewall keeps a field
    it is not sent, and an old fetch interval would go on to apply to the new type."""
    gone = {key: "" for key in TYPE_KEYS if before and key in before and key not in wire}
    return {**wire, **gone} if gone else wire


# ── An alias with site variables is compared with the firewall before "nothing to write" (1.48) ────────────────
# "What OPNexus would send is what it sent last" says nothing about what the firewall holds NOW. For an alias with site variables
# the rule deploy and Guarded Change check exactly that and refuse a firewall that was changed by hand (or by an HA sync), so the
# alias deploy has to be able to write the definition back. Plain aliases are not read: they behave as before.

NOT_COMPARED = "Nicht mit der Firewall verglichen (nicht lesbar). Es wurde nichts geschrieben."
CHANGED_ON_FIREWALL = "Auf der Firewall geändert: dort steht etwas anderes als in der Definition."
CHANGED_WARNING = ("Mindestens eine Firewall weicht von der Definition ab (Änderung von Hand oder durch die HA-Synchronisation). "
                   "Das Ausrollen schreibt die Definition dorthin zurück.")
UNREADABLE_WARNING = "Nicht jede Firewall ließ sich lesen: eine Änderung von Hand dort wird in dieser Vorschau nicht erkannt."
COMPARE_TIMEOUT = 8.0       # seconds per firewall in the preview


def uses_site_variables(alias: FirewallAlias) -> bool:
    return bool(variables_service.names_in(alias.content))


def holds_definition(alias: FirewallAlias, host: OpnsenseHost, rows: list[dict]) -> bool:
    """Do the alias rows of ``host`` hold exactly what the central definition gives for it? "Exactly" is the comparison of adopting
    and linking (the live row through ``object_adopt_service``), for type, enabled and content (the entries in any order). A missing value: no."""
    from app.services import object_adopt_service                  # lazily: it imports this module
    live_alias = object_adopt_service.KINDS["alias"]
    try:
        wanted = live_alias.build(_build_payload(alias, host))     # normalised like the live row (a blank at the end of a value)
    except variables_service.MissingVariables:
        return False
    live = [live_alias.build(row) for row in rows if row.get("name") == alias.name]
    return (len(live) == 1 and all(live[0][key] == wanted[key] for key in ("type", "enabled"))
            and alias_content.same(live[0]["content"], wanted["content"]))


async def _live_rows(host: OpnsenseHost) -> list[dict] | None:
    """The aliases of the firewall; None: it cannot be read."""
    try:
        data = await opnsense_client.search_aliases(host)
    except OpnsenseAPIError:
        return None
    return data.get("rows", []) if isinstance(data, dict) else None


def _live_row(rows: list[dict], name: str, uuid_: str | None) -> dict | None:
    """The alias of this name on the firewall, else the object OPNexus wrote there (renamed by hand)."""
    return next((r for r in rows if r.get("name") == name), None) or next((r for r in rows if uuid_ and r.get("uuid") == uuid_), None)


def _state_of(row: dict, last_payload: dict) -> dict:
    """What the firewall holds now, in the form of a payload: the way back of a write over a change made there."""
    from app.services import object_adopt_service                  # lazily: it imports this module
    live = object_adopt_service.KINDS["alias"].build(row)
    kept = {key: value for key, value in last_payload.items() if key not in TYPE_KEYS}
    return {**kept, "enabled": "1" if live["enabled"] else "0", **{key: live[key] for key in ("name", "type", "content", "description")},
            **type_settings(SimpleNamespace(type=live["type"], proto=live.get("proto"), update_days=live.get("update_days")))}


async def mark_hand_changes(alias: FirewallAlias, plan: dict) -> dict:
    """For the preview a person looks at (and the picture of an approval request): a firewall of an alias with site variables whose
    row says "unchanged" is read and, when it no longer holds the definition, shown as a change. The token of the preview stays the
    one of ``alias_policy_service.preview`` (the stored state): what is written is the definition that was looked at either way.
    The sentence "not a live comparison" (``basis``) is left out only when EVERY target was read: none is switched off or has a changed definition."""
    if not uses_site_variables(alias):
        return plan
    hosts = {str(h.id): h for h in effective_hosts(alias)}
    rows = [r for r in plan["hosts"] if r["action"] == "unchanged"]
    compared = bool(rows) and len(rows) == sum(r["action"] != "retained" for r in plan["hosts"])      # asked before the rows are changed below

    async def read(row):
        try:
            return await asyncio.wait_for(_live_rows(hosts[row["host_id"]]), COMPARE_TIMEOUT)
        except asyncio.TimeoutError:
            return None

    for row, live_rows in zip(rows, await asyncio.gather(*(read(r) for r in rows))):
        host = hosts[row["host_id"]]
        if live_rows is None:
            compared = False
            if UNREADABLE_WARNING not in plan["warnings"]:
                plan["warnings"].append(UNREADABLE_WARNING)
            continue
        if holds_definition(alias, host, live_rows):
            continue
        payload = _build_payload(alias, host)
        live = _live_row(live_rows, alias.name, next((d.opnsense_alias_uuid for d in alias.deployments if d.host_id == host.id), None))
        before = alias_secrets.mask_payload(_state_of(live, payload)) if live else {}
        after = alias_secrets.mask_payload(payload)
        row["action"], row["message"] = "update" if live else "create", CHANGED_ON_FIREWALL
        row["changes"] = [{"field": k, "before": before.get(k), "after": after.get(k)}
                          for k in ("name", "type", "enabled", "content", "description", *TYPE_KEYS) if before.get(k) != after.get(k)
                          and not (k == "content" and alias_content.same(before.get(k), after.get(k)))]
    if compared:
        plan["basis"] = ""
    if any(r["message"] == CHANGED_ON_FIREWALL for r in rows):
        plan["warnings"].append(CHANGED_WARNING)
        blocked = any(d.status in ("pending", "revert_failed") for d in alias.deployments)
        plan["can_deploy"] = not blocked and not any(r["action"] in ("missing_variable", "variable_conflict") for r in plan["hosts"])
    return plan


async def _deploy_to_host(db: AsyncSession, alias: FirewallAlias, host: OpnsenseHost) -> AliasDeployment:
    planned = await _plan_host(db, alias, host)
    return await planned.push(db) if isinstance(planned, HostPush) else planned


async def _plan_host(db: AsyncSession, alias: FirewallAlias, host: OpnsenseHost) -> AliasDeployment | HostPush:
    """What has to happen on this firewall: the finished deployment when nothing is to be written, else the write and apply."""
    payload = _build_payload(alias, host)
    existing = await db.scalar(
        select(AliasDeployment).where(AliasDeployment.alias_id == alias.id, AliasDeployment.host_id == host.id)
    )

    live_rows = None             # set when the firewall was changed by hand and has to be written although OPNexus' record is unchanged
    if existing and existing.status in ("success", "reverted") and existing.last_payload == payload:
        rows = await _live_rows(host) if uses_site_variables(alias) else None
        if rows is None or holds_definition(alias, host, rows):
            existing.status = "success"
            existing.message = NOT_COMPARED if rows is None and uses_site_variables(alias) else None
            existing.revert_deadline = None
            existing.deployed_at = _now()
            return existing
        live_rows = rows

    if existing and existing.status in ("pending", "revert_failed"):
        return existing

    resolved = await sync_link.resolve_uuid(db, sync_link.ALIAS, alias.id, host, existing.opnsense_alias_uuid if existing else None)
    if resolved.relinked_from:        # the HA sync put the partner's copy there
        existing = await sync_link.relink(db, sync_link.ALIAS, alias, host, existing, resolved)
    prior_uuid = resolved.uuid
    prior_live_payload = existing.last_payload if existing and not resolved.gone else None
    if live_rows is not None:
        # The way back is what the firewall holds now, not the record: an unconfirmed write restores the hand-made state (it may be
        # what lets OPNexus or an administrator in). Gone from the firewall: created again, the way back deletes it.
        live = _live_row(live_rows, alias.name, prior_uuid)
        prior_uuid = live.get("uuid") if live else None
        prior_live_payload = _state_of(live, payload) if live else None

    async def prepare():
        wire, _ = await category_wire.wire_payload(db, host, payload)      # the category UUIDs of THIS firewall; the payload itself stays central
        return wire

    # Only what OPNexus set itself is emptied. After a change by hand ``prior_live_payload`` is the firewall's state (the way back):
    # an IP version somebody set there on an ASN alias stays, as it does for an ASN alias without site variables.
    # (``live_rows`` is only set when the record says what ``payload`` says, so "not in payload" means "OPNexus never sent it last".)
    emptied = prior_live_payload
    if live_rows is not None and prior_live_payload and prior_live_payload["type"] == payload["type"] == "asn" and "proto" not in payload:
        emptied = {key: value for key, value in prior_live_payload.items() if key != "proto"}

    async def write(uuid_, wire):
        if uuid_:
            await opnsense_client.set_alias_item(host, uuid_, cleared(wire, emptied))
            return uuid_
        result = await opnsense_client.add_alias_item(host, wire)
        new_uuid = result.get("uuid") if isinstance(result, dict) else None
        if not new_uuid:
            raise OpnsenseAmbiguousError("Firewall hat keine Alias-UUID zurückgegeben; Stand manuell prüfen")
        return new_uuid

    alias_id, host_id = alias.id, host.id
    return HostPush(
        host=host, existing=existing, uuid_attr="opnsense_alias_uuid",
        make=lambda **fields: AliasDeployment(alias_id=alias_id, host_id=host_id, **fields),
        prior_uuid=prior_uuid, prior_live_payload=prior_live_payload, payload=payload,
        prepare=prepare, write=write, apply=lambda: opnsense_client.reconfigure_aliases(host),
    )



async def reassert_to_host(db: AsyncSession, obj: FirewallAlias, host: OpnsenseHost) -> tuple[AliasDeployment, bool]:
    """1.47 A-12: puts the state OPNexus last rolled out back on THIS firewall after it was changed by hand there. ``(deployment, written)``; nothing is
    written when the firewall already says the same. Not ``_deploy_to_host``: that one skips the write when ``last_payload`` equals what it would send,
    and it would take a revert back to ``last_payload``; here the revert goes back to what the firewall had (see ``deploy_flow.reassert_push``).
    The checks in front of the push (maintenance, management path, sync receiver) are those of ``checked_deploy.reassert_checked``."""
    existing = await db.scalar(select(AliasDeployment).where(AliasDeployment.alias_id == obj.id, AliasDeployment.host_id == host.id))
    async def set_item(uuid_, payload):
        wire, _ = await category_wire.wire_payload(db, host, payload)      # B-1b: the central category ids become the UUIDs of THIS firewall (nothing changes without the key)
        if wire.get("type") == "asn":        # an ASN alias without a restriction: one that was set on the firewall by hand has to be emptied, not left out
            wire = {"proto": "", **wire}
        return await opnsense_client.set_alias_item(host, uuid_, wire)

    return await reassert_push(
        db, kind="alias", existing=existing, uuid_attr="opnsense_alias_uuid", host=host, set_item=set_item, apply=lambda: opnsense_client.reconfigure_aliases(host))


def content_lines(payload: dict | None) -> list[str]:
    return [line.strip() for line in ((payload or {}).get("content") or "").split("\n") if line.strip()]


def without_lines(payload: dict, gone: set[str]) -> dict:
    """``payload`` with these entries of its content taken out; everything else as it is."""
    return {**payload, "content": "\n".join(line for line in content_lines(payload) if line not in gone)}


def only_takes_away(before: dict, after: dict) -> bool:
    """``after`` is ``before`` minus entries of its content, and nothing else."""
    def rest(payload):
        return {key: value for key, value in payload.items() if key != "content"}
    return rest(before) == rest(after) and set(content_lines(after)) <= set(content_lines(before))


async def lift_on_host(db: AsyncSession, alias: FirewallAlias, existing: AliasDeployment, host: OpnsenseHost,
                       payload: dict) -> tuple[AliasDeployment, bool] | None:
    """N2, the one write of the block list's expiry job (no request, no approval): what was rolled out to THIS firewall last
    (``existing.last_payload``) minus entries of its content, never anything else - no draft of anybody goes out with it.
    The way back is the content that is written ("previous" = what is sent): a sweep of an unconfirmed lift completes it
    and never puts an entry back. ``(row, applied)``; None: the alias is gone from the firewall, nothing was sent. Commits."""
    from app.services.host_maintenance_service import ensure_no_maintenance
    from app.services.policy_hierarchy_deploy_service import reassert_after_managed_change
    if not only_takes_away(existing.last_payload or {}, payload):
        raise ValueError("a lift only takes entries away from what was rolled out")
    await ensure_no_maintenance(db, [host])
    resolved = await sync_link.resolve_uuid(db, sync_link.ALIAS, alias.id, host, existing.opnsense_alias_uuid)
    if resolved.relinked_from:
        existing = await sync_link.relink(db, sync_link.ALIAS, alias, host, existing, resolved)
    if resolved.gone:
        return None

    async def write(uuid_):
        wire, _ = await category_wire.wire_payload(db, host, payload, lenient=True)     # a missing label never keeps a block in place
        await opnsense_client.set_alias_item(host, uuid_, wire)
        return uuid_

    row = await push_to_host(db, existing=existing, make=None, uuid_attr="opnsense_alias_uuid", prior_uuid=resolved.uuid,
                             prior_live_payload=payload, payload=payload, write=write,
                             apply=lambda: opnsense_client.reconfigure_aliases(host), host=host)
    applied = row.status == "pending"
    if applied:
        try:
            await reassert_after_managed_change(db, host)
        except OpnsenseAPIError as exc:
            row.status = "error"
            row.message = f"Alias wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: {exc}"
    await db.commit()
    return row, applied


async def deploy_alias(db: AsyncSession, alias: FirewallAlias, hosts: list[OpnsenseHost]) -> list[AliasDeployment]:
    from app.services.host_maintenance_service import ensure_no_maintenance
    from app.services.policy_hierarchy_deploy_service import reassert_after_managed_change
    await ensure_no_maintenance(db, hosts)
    variables_service.ensure_resolvable(_build_payload, alias, hosts)  # before anything is written
    async with push_hosts(db, hosts, lambda host: _plan_host(db, alias, host)) as deployments:
        await db.flush()
        by_host = {host.id: host for host in hosts}
        for deployment in deployments:
            host = by_host[deployment.host_id]
            if deployment.status != "pending":
                continue
            try:
                await reassert_after_managed_change(db, host)
            except OpnsenseAPIError as exc:
                deployment.status = "error"
                deployment.message = f"Alias wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: {exc}"
                # The change is live: keep the revert deadline so an unconfirmed result is still undone.
        await db.commit()
    return deployments


async def confirm_alias(db: AsyncSession, alias: FirewallAlias) -> list[AliasDeployment]:
    result = await db.execute(
        select(AliasDeployment).where(AliasDeployment.alias_id == alias.id, AliasDeployment.status == "pending", AliasDeployment.revert_deadline > _now())
    )
    deployments = list(result.scalars().all())
    for deployment in deployments:
        deployment.status = "success"
        deployment.revert_deadline = None
    from app.services.blocklist_service import confirmed_by_hand      # lazily: it imports this module
    await confirmed_by_hand(db, alias, deployments)
    await db.commit()
    return deployments


async def sweep_expired_alias_deployments(db: AsyncSession) -> list[AliasDeployment]:
    from app.services.policy_service import policy_lock
    await policy_lock(db)
    result = await db.execute(
        select(AliasDeployment).where(AliasDeployment.status.in_(("pending", "error")), AliasDeployment.revert_deadline <= _now())
    )
    from app.services.host_maintenance_service import without_held
    expired = await without_held(db, list(result.scalars().all()))
    touched: list[AliasDeployment] = []

    for deployment in expired:
        await revert_alias_deployment(db, deployment)
        touched.append(deployment)

    await db.commit()
    return touched


async def undeploy_alias(db: AsyncSession, alias: FirewallAlias) -> None:
    # Deleting writes to the firewalls: not while a rule cleanup (1.31) owns one of them (or its cluster).
    from app.services.host_maintenance_service import ensure_no_open_cleanup_on
    await ensure_no_open_cleanup_on(db, AliasDeployment, AliasDeployment.alias_id == alias.id)
    failures = []
    refusals: list[tuple[str, str]] = []
    refused_alias: str | None = None
    result = await db.execute(select(AliasDeployment).where(AliasDeployment.alias_id == alias.id))
    for deployment in result.scalars().all():
        host = await db.get(OpnsenseHost, deployment.host_id)
        if host and deployment.opnsense_alias_uuid:
            try:
                uuid_ = (await sync_link.follow(db, sync_link.ALIAS, deployment, host)).uuid
                if uuid_:
                    await opnsense_client.del_alias_item(host, uuid_)
                    await opnsense_client.reconfigure_aliases(host)
            except OpnsenseAPIError as exc:
                failures.append(f"{host.name} ({str(exc)[:200]})")
                refusal = in_use_refusal(exc)
                if refusal:
                    # The firewall said no and changed nothing: the deployment there is as it was (no "error" state).
                    refusals.append((host.name, refusal[1]))
                    refused_alias = refused_alias or refusal[0]
                else:
                    deployment.status = "error"
                    deployment.message = str(exc)
                continue
        await db.delete(deployment)
    await db.flush()
    if failures:
        await db.commit()
        message = "Alias konnte nicht von allen Hosts entfernt werden: " + ", ".join(failures)
        if refusals and len(refusals) == len(failures):
            # Only when EVERY failure is such a refusal: another kind of failure must stay visible (502 with all of them).
            raise AliasUsedOnFirewall(message, alias=refused_alias or alias.name, refusals=sorted(refusals))
        raise OpnsenseAPIError(message)


@tracked_rollback("alias")
async def revert_alias_deployment(db: AsyncSession, deployment: AliasDeployment) -> bool:
    host = await db.get(OpnsenseHost, deployment.host_id)
    if host is None:
        await db.delete(deployment)
        return True
    try:
        resolved = await sync_link.follow(db, sync_link.ALIAS, deployment, host)
        if deployment.previous_payload is None:
            if resolved.uuid:
                await opnsense_client.del_alias_item(host, resolved.uuid)
                await opnsense_client.reconfigure_aliases(host)
            await db.delete(deployment)
        elif resolved.gone:        # nothing to restore on; a later deploy creates it again
            deployment.opnsense_alias_uuid = None
            deployment.last_payload = deployment.previous_payload
            deployment.status = "reverted"
            deployment.message = None
            deployment.revert_deadline = None
        else:
            # A category that has gone from the firewall since is left out (a label never fails a rollback) and named in the message.
            wire, missing = await category_wire.wire_payload(db, host, deployment.previous_payload, lenient=True)
            await opnsense_client.set_alias_item(host, resolved.uuid, cleared(wire, deployment.last_payload))
            await opnsense_client.reconfigure_aliases(host)
            deployment.last_payload = deployment.previous_payload
            deployment.status = "reverted"
            deployment.message = f"Zurückgenommen ohne die Kategorie {', '.join(missing)} (nicht mehr auf der Firewall)" if missing else None
            deployment.revert_deadline = None
        return True
    except OpnsenseAPIError as exc:
        deployment.status = "revert_failed"
        deployment.message = str(exc)
        deployment.revert_deadline = None
        return False
