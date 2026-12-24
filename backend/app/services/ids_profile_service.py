"""The read-only target check of an IDS/IPS profile (1.47 B-3, S6): what the preview cannot know because it reads the database only.

Per target firewall, read live, nothing written. The answer has three lists of codes with parameters (the texts are ``network.blocks|risks|warnings.<code>`` in the web interface):

* ``blocks``: the rollout is refused, nothing to acknowledge (no IDS API or right, divert on an old firewall, an interface or rule set the firewall does not have, the firewall
  follows another profile, it only RECEIVES the HA sync item, IPS on the management path).
* ``risks``: the rollout is possible when a person acknowledges the code (``acknowledged_risks`` of the deploy): IDS to IPS, new drops, an unclear management path, a rule download.
* ``warnings``: to read, never to acknowledge.

The same function runs again at the deploy itself (fresh), so a check that was green when it was shown cannot be stale at the write.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.services import ha_sync_service, ids_client, ids_download_plan, ids_management_guard, ids_profile_deploy_service as deploy, ids_wire, variables_service
from app.services.network_kinds_core import risk
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError, OpnsenseNotFoundError
from app.services.policy_service import effective_hosts

HEAVY_RULES = 60000          # installed enabled rules from which IPS asks for a lot of memory
SLOW_RULES = 30000           # from which a reconfigure takes noticeably long (live: 28 s with 51 500 rules)


async def _rule_count(host: OpnsenseHost) -> int | None:
    try:
        data = await ids_client.count_enabled_rules(host)
        return int(data.get("total"))
    except (OpnsenseAPIError, TypeError, ValueError, AttributeError):
        return None


async def _admin_sources() -> list[str]:
    from app.database import SessionLocal
    from app.routers.governance import get_settings
    async with SessionLocal() as db:
        return list((await get_settings(db)).cleanup_management_sources or [])


async def check_host(db: AsyncSession, profile: IdsProfile, host: OpnsenseHost, target_names: set[str], *, live: ids_wire.Live | None = None) -> dict:
    blocks: list[dict] = []
    risks: list[dict] = []
    warnings: list[dict] = []
    status = "ok"
    name = host.name
    if live is None:
        try:
            live = await deploy.read_live(host)
        except OpnsenseForbiddenError:
            blocks.append(risk("ids_forbidden", host=name))
        except OpnsenseNotFoundError:
            blocks.append(risk("ids_unsupported", host=name))
        except OpnsenseAPIError as exc:
            if getattr(exc, "status", None) == 404:
                blocks.append(risk("ids_unsupported", host=name))
            else:
                status = "unavailable"          # not reachable: the deploy reports its own error
    other = await db.scalar(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == host.id, IdsProfileDeployment.profile_id != profile.id))
    if other is not None:
        owner = await db.get(IdsProfile, other.profile_id)
        blocks.append(risk("ids_host_has_other_profile", host=name, profile=owner.name if owner else "?"))
    sync = await ha_sync_service.sync_role(db, host, ha_sync_service.SURICATA)
    if sync.role == "receiver" and sync.source_host not in target_names:
        blocks.append(risk("ids_ha_sync_receiver", host=name, source=sync.source_host))
    elif sync.role == "unknown":
        warnings.append(risk("ids_ha_sync_unclear", host=name, unreadable=", ".join(sync.unreadable) or name))
    elif sync.role == "source" and host.cluster_name:
        nodes = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all())
        received = await ha_sync_service.receiver_items(nodes)
        receivers = sorted(n for n, items in received.items() if ha_sync_service.SURICATA in items and n not in target_names and n != name)
        if receivers:
            warnings.append(risk("ids_sync_copies_to_partner", host=name, receivers=", ".join(receivers)))
        followers = sorted(n for n, items in received.items() if ha_sync_service.SURICATA in items and n in target_names and n != name)
        if followers:
            warnings.append(risk("ids_sync_partner_in_rollout", host=name, partners=", ".join(followers)))          # the partner is part of this roll-out, but the next sync copies this firewall's settings to it again
    try:
        desired = deploy._build_payload(profile, host)
    except variables_service.MissingVariables:
        desired = None
    if live is not None and desired is not None:
        await _check_live(db, profile, host, desired, live, blocks, risks, warnings)
    return {"host_id": str(host.id), "host_name": name, "status": status, "blocks": blocks, "risks": risks, "warnings": warnings}


async def _check_live(db, profile, host, desired: dict, live: ids_wire.Live, blocks: list, risks: list, warnings: list) -> None:
    name = host.name
    if live.shape is None or live.general is None:
        blocks.append(risk("ids_unsupported", host=name))
        return
    ips_on = desired["mode"] == "ips" and desired["enabled"]
    if desired["mode"] == "ips" and desired["ips_engine"] == "divert" and live.shape != ids_wire.SHAPE_MODE:
        blocks.append(risk("ids_divert_unsupported", host=name))
        return                                                    # nothing more to say: the plan of such a profile cannot even be made
    offered = live.choices.get("interfaces") or []
    for interface in desired["interfaces"]:
        if offered and interface not in offered:
            blocks.append(risk("ids_interface_missing", host=name, interface=interface))
            break
    for file in desired["rulesets"]:
        if file not in live.rulesets:
            blocks.append(risk("ids_ruleset_unknown", host=name, ruleset=file))
            break
    if live.content_options:
        for policy in desired["policies"]:
            missing = [c for c in policy.get("content") or [] if c not in live.content_options]
            if missing:
                blocks.append(risk("ids_content_unknown", host=name, policy=policy["key"], content=missing[0]))
                break
    dep = await db.scalar(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == host.id))
    owned = dict((dep.item_uuids if dep is not None else None) or {})
    owned, _renewed = ids_wire.relink(owned, desired, live)          # after an HA sync the copies of the partner are this profile's items again (live test D2)
    reload_files = dep is None or bool((dep.observe or {}).get("rolled_back"))          # what the roll-out will do (a first one loads its rule sets again)
    plan = ids_wire.plan(desired, live, owned, token_digests=ids_download_plan.token_digests(profile), force_download=reload_files)
    if ips_on:
        answer = await ids_management_guard.check(db, host, desired, desired["interfaces"])
        sure = [f for f in answer["findings"] if f.get("sure")]
        if sure:
            blocks.append(risk("ids_ips_on_management_path", host=name, interface=sure[0]["interface"], reason=sure[0]["reason"]))
        elif answer["findings"]:
            risks.append(risk("ids_management_unclear", host=name, reason=answer["findings"][0]["reason"]))
        if answer.get("carp_interfaces"):
            risks.append(risk("ids_ips_on_carp_interface", host=name, interfaces=", ".join(answer["carp_interfaces"])))
        exposed = ids_management_guard.admin_sources_exposed(await _admin_sources(), desired["user_rules"])
        if exposed:
            risks.append(risk("ids_admin_source_exposed", host=name, count=len(exposed)))
        if live.general.get("mode") != "ips":
            risks.append(risk("ids_mode_to_ips", host=name))
    live_all = {"policies": live.policies, "user_rules": live.user_rules, "overrides": live.overrides}
    if ips_on and ids_wire.drops(desired) and not ids_wire.drops(live_all):
        risks.append(risk("ids_new_drop", host=name))          # only where Suricata can drop (IPS): in IDS mode a drop rule only reports, ``ids_drop_in_ids_mode`` says so
    wanted = desired.get("schedule")
    if wanted is not None:
        if not live.schedule_readable:
            warnings.append(risk("ids_schedule_unreadable", host=name))
        elif live.schedule is not None and (live.schedule["hour"] is None or live.schedule["minute"] is None):
            warnings.append(risk("ids_schedule_replaced", host=name, current=live.schedule.get("raw") or "?", wanted=f"{wanted['hour']:02d}:{wanted['minute']:02d}"))
    token_property = str((profile.schedule or {}).get("token_property") or "")
    if token_property:
        if not profile.token_set:
            warnings.append(risk("ids_token_missing", host=name, property=token_property))
        elif live.properties is not None and token_property not in live.properties:
            warnings.append(risk("ids_token_property_unknown", host=name, property=token_property))
    if plan.download:
        warnings.append(risk("ids_download_needs_internet", host=name, count=len(plan.download)))      # information, nothing a person has to acknowledge (design 3.4)
    local_drops = sum(1 for p in live.policies if p["uuid"] not in (owned.get("policies") or {}).values() and p["enabled"] and ("drop" in p["action"] or p["new_action"] == "drop"))
    if ips_on and local_drops:
        risks.append(risk("ids_local_drop", host=name, count=local_drops))
    if ips_on or ids_wire.drops(desired):
        warnings.append(risk("ids_undo_limits", host=name))
    if desired["mode"] == "ids" and ids_wire.drops(desired):
        warnings.append(risk("ids_drop_in_ids_mode", host=name))
    if desired["mode"] == "ips" and desired["ips_engine"] == "divert":
        warnings.append(risk("ids_divert_needs_rules", host=name))
    if (desired.get("logging") or {}).get("log_payload"):
        warnings.append(risk("ids_log_payload", host=name))
    switched_off = [f for f in plan.rulesets_off]
    if switched_off:
        warnings.append(risk("ids_ruleset_disabled_by_profile", host=name, count=len(switched_off)))
    local_items = sum(1 for p in live.policies if p["uuid"] not in (owned.get("policies") or {}).values()) + sum(
        1 for r in live.user_rules if r["uuid"] not in (owned.get("user_rules") or {}).values())
    if local_items:
        warnings.append(risk("ids_local_items", host=name, count=local_items))
    total = await _rule_count(host)
    if total is not None:
        if ips_on and total >= HEAVY_RULES:
            risks.append(risk("ids_memory_heavy", host=name, count=total))
        if total >= SLOW_RULES:
            warnings.append(risk("ids_reconfigure_slow", host=name, count=total))


async def target_check(db: AsyncSession, profile: IdsProfile, hosts: list[OpnsenseHost]) -> dict:
    """``hosts``: the enabled targets the profile would be written to (role-less hosts left out by the router)."""
    target_names = {h.name for h in effective_hosts(profile) if h.enabled}
    return {"hosts": [await check_host(db, profile, host, target_names) for host in hosts]}
