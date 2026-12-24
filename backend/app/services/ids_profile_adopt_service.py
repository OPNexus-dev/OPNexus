"""Adopt and link (1.47 B-3, S11): bring a firewall's existing IDS/IPS setup under a profile. Writes the database only, never a firewall.

``adopt``: read the firewall, turn what it has into a new profile (draft, this firewall as its only target) and record a ``success`` deployment that OWNS every policy, user rule and
signature adjustment found: a later rollout of the unchanged profile writes nothing. There is no way back to a state before OPNexus (``previous_payload`` is empty): ``remove`` lets go
of the firewall and leaves it as it is.

``link``: the same for an existing profile: items of the firewall that match an item of the profile (policies and user rules by description, adjustments by SID) become owned, the rest
stays local. The next rollout writes the differences.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.services import ids_profile_deploy_service as deploy, ids_wire
from app.services import ids_profile_validate as validate
from app.services import variables_service
from app.services.opnsense_client import OpnsenseAPIError


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _read(host: OpnsenseHost) -> ids_wire.Live:
    try:
        live = await deploy.read_live(host)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)[:300]) from exc
    if live.shape is None or live.general is None:
        raise api_error(409, ErrorCode.IDS_BLOCKED, hosts=host.name, codes="ids_unsupported")
    return live


def _fields(live: ids_wire.Live, name: str, description: str) -> dict:
    """The profile fields a firewall's current setup amounts to (what ``validate.normalize`` takes)."""
    general = live.general or {}
    logging = {k: v for k, v in (general.get("logging") or {}).items() if v is not None and not (k == "alert_save_logs" and not 1 <= int(v) <= 99)}
    sets = sorted(f for f, s in live.rulesets.items() if s["enabled"])
    policies = [{"key": f"policy-{i}", "description": p["description"], "enabled": p["enabled"], "prio": p["prio"], "action": p["action"],
                 "rulesets": [f for f in p["rulesets"] if f in sets], "content": p["content"], "new_action": p["new_action"]}
                for i, p in enumerate(sorted(live.policies, key=lambda r: (r["prio"], r["description"], r["uuid"])), 1)]
    rules = [{"key": f"rule-{i}", "description": r["description"] or f"Rule {i}", "enabled": r["enabled"], "source": r["source"], "destination": r["destination"],
              "fingerprint": r["fingerprint"], "action": r["action"], "bypass": r["bypass"]}
             for i, r in enumerate(sorted(live.user_rules, key=lambda r: (r["description"], r["uuid"])), 1)]
    return {"name": name, "description": description, "enabled": bool(general.get("enabled")), "mode": general.get("mode") or "ids",
            "ips_engine": general.get("ips_engine") or "netmap", "interfaces": general.get("interfaces") or [], "promisc": bool(general.get("promisc")),
            "homenet": general.get("homenet") or [], "mpm_algo": general.get("mpm_algo") or "", "detect_profile": general.get("detect_profile") or "", "logging": logging,
            "rulesets": sets, "policies": policies, "user_rules": rules, "overrides": [{"sid": o["sid"], "action": o["action"]} for o in sorted(live.overrides, key=lambda o: o["sid"])]}


def _ownership(live: ids_wire.Live, fields: dict, *, by_description: bool) -> dict:
    """``item_uuids`` for the items of ``fields`` that exist on the firewall (matched by description, or in order when the profile came from this firewall)."""
    owned: dict = {"policies": {}, "user_rules": {}, "overrides": {}}
    for group, rows in (("policies", live.policies), ("user_rules", live.user_rules)):
        free = list(rows)
        for item in fields[group]:
            found = next((r for r in free if r["description"] == item["description"]), None)
            if found is not None:
                owned[group][item["key"]] = found["uuid"]
                free.remove(found)
    present = {o["sid"]: o["uuid"] for o in live.overrides}
    for item in fields["overrides"]:
        if item["sid"] in present:
            owned["overrides"][str(item["sid"])] = present[item["sid"]]
    return owned


async def _ensure_free(db: AsyncSession, host: OpnsenseHost) -> None:
    existing = await db.scalar(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == host.id))
    if existing is not None:
        other = await db.get(IdsProfile, existing.profile_id)
        raise api_error(409, ErrorCode.IDS_HOST_HAS_OTHER_PROFILE, host=host.name, profile=other.name if other else "?")


async def adopt(db: AsyncSession, host: OpnsenseHost, name: str, description: str = "") -> IdsProfile:
    await _ensure_free(db, host)
    live = await _read(host)
    fields = validate.normalize(_fields(live, name, description))
    profile = IdsProfile(**fields, targets=[host], groups=[])
    db.add(profile)
    await db.flush()
    owned = _ownership(live, fields, by_description=True)
    state = ids_wire.managed_state(live, owned, {o["sid"] for o in fields["overrides"]})
    db.add(IdsProfileDeployment(profile_id=profile.id, host_id=host.id, status="success", message=None, previous_payload=None, original_payload=state,
                                last_payload=deploy._build_payload(profile, host), item_uuids=owned, shape=live.shape, observe={"adopted": True},
                                deployed_at=_now(), confirmed_at=_now()))
    return profile


async def link(db: AsyncSession, profile: IdsProfile, host: OpnsenseHost) -> IdsProfileDeployment:
    await _ensure_free(db, host)
    live = await _read(host)
    desired = deploy._build_payload(profile, host)
    owned = _ownership(live, desired, by_description=True)
    state = ids_wire.managed_state(live, owned, {o["sid"] for o in desired["overrides"]})
    row = IdsProfileDeployment(profile_id=profile.id, host_id=host.id, status="success", message=None, previous_payload=None, original_payload=state,
                              last_payload=state, item_uuids=copy.deepcopy(owned), shape=live.shape, observe={"linked": True}, deployed_at=_now(), confirmed_at=_now())
    db.add(row)
    return row


def live_view(host: OpnsenseHost, live: ids_wire.Live, deployment: IdsProfileDeployment | None, profile: IdsProfile | None) -> dict:
    """What the firewall has now, with the items OPNexus owns marked, and what a rollout of its profile would still change (nothing written)."""
    owned = (deployment.item_uuids or {}) if deployment is not None else {}
    mine = {g: set((owned.get(g) or {}).values()) for g in ("policies", "user_rules")}
    owned_sids = {int(k) for k in (owned.get("overrides") or {})}
    view = {"host_id": str(host.id), "host_name": host.name, "shape": live.shape, "general": live.general,
            "rulesets": [{"file": f, "enabled": s["enabled"], "downloaded": s["downloaded"]} for f, s in sorted(live.rulesets.items())],
            "policies": [{**p, "owned": p["uuid"] in mine["policies"]} for p in live.policies],
            "user_rules": [{**r, "owned": r["uuid"] in mine["user_rules"]} for r in live.user_rules],
            "overrides": [{**o, "owned": o["sid"] in owned_sids} for o in live.overrides],
            "profile": {"id": str(profile.id), "name": profile.name} if profile is not None else None, "status": deployment.status if deployment is not None else None,
            "drift": None}
    if profile is not None and live.general is not None:
        try:
            plan = ids_wire.plan(deploy._build_payload(profile, host), live, owned)
        except variables_service.MissingVariables:          # a role the firewall lacks: the diff is unknown, the live picture stays
            return view
        view["drift"] = {"in_sync": plan.empty, "general": plan.general_changes, "rulesets_on": plan.rulesets_on, "rulesets_off": plan.rulesets_off,
                         "ops": [{"group": o.group, "kind": o.kind, "key": o.key} for o in plan.ops]}
    return view
