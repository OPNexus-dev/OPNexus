"""Categories on a central rule or alias: the payload form, the translation to one firewall and the checks in front of a write (1.47, B-1b).

The payload OPNexus keeps (``last_payload``, the preview, the approval token) names the categories by their CENTRAL ids, sorted and joined with commas:
every firewall gives a category its own UUID, so a payload with UUIDs would differ from firewall to firewall and a rename would look like a change of the
rule. Only when a rule or alias is written does ``wire_payload`` replace the ids by the UUIDs of THAT firewall (the category deployment of the firewall,
checked against the category list read just now, found again by name when the UUID is stale, e.g. after an HA sync).

The key ``categories`` is only part of the payload while ``categories_managed`` is true (see ``payload_part``): an unmanaged rule or alias has the payload it
had before categories existed, byte for byte, and ``setRule`` / ``setItem`` never touch the categories somebody set by hand on the firewall.

UNVERIFIED LIVE (docs/PLAN-1.47-DESIGN-B1.md 3.5, live record C2): ``addRule`` / ``setRule`` accept ``"categories": "<category-uuid>"`` as a string (seen on
OPNsense 26.7.10). Several categories as a comma-separated list of UUIDs is what OPNsense does for every multi-select field (``lan,wan`` for interfaces) but was
NOT tried against a firewall. The whole format lives in ``categories_value`` so that a different answer from a firewall changes one function."""
from __future__ import annotations

import uuid
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.category import CategoryDeployment, FirewallCategory
from app.models.host import OpnsenseHost
from app.services import audit_service
from app.services.network_kinds_core import risk
from app.services.opnsense_client import OpnsenseAPIError

KEY = "categories"
SETTLED = ("success", "reverted")           # a category deployment that is finished (a pending one may still be rolled back, taking the category away)


def categories_value(values: Iterable) -> str:
    """The value of the field ``categories``: the identifiers without blanks and duplicates, in a stable (sorted) order, joined with commas; nothing = "".

    This is the ONE place that knows the format. Used for the central ids in the payload and for the firewall UUIDs on the wire. A single category is
    the live-verified form (a plain UUID); the comma-joined form for several is not verified against a firewall (see the module docstring)."""
    return ",".join(sorted({str(v).strip() for v in values if str(v).strip()}))


def split_value(value) -> list[str]:
    return [part for part in (p.strip() for p in str(value or "").split(",")) if part]


def payload_part(entity) -> dict:
    """``{"categories": "<ids>"}`` for an object that manages its categories, ``{}`` for one that does not (then nothing about categories is in its payload)."""
    if not getattr(entity, "categories_managed", False):
        return {}
    return {KEY: categories_value(c.id for c in entity.categories)}


def snapshot_part(entity) -> dict:
    """What the draft snapshot (revisions, preview token) adds for categories: nothing for an object that does not manage them (so its snapshot and token stay
    what they were), else the switch and the sorted ids."""
    if not getattr(entity, "categories_managed", False):
        return {}
    return {"categories_managed": True, "category_ids": sorted(str(c.id) for c in entity.categories)}


def central_ids(payload: dict | None) -> list[str]:
    return split_value((payload or {}).get(KEY))


async def name_changes(db: AsyncSession, plan: dict) -> dict:
    """The change lines of a rule or alias preview name the categories by their central ids (that is what the payload and the token hold). The person reads names:
    this puts the names, sorted, in ``before`` and ``after`` of every ``categories`` line (an id nobody knows any more, e.g. a deleted category, stays as it is).
    Called on the way out, after the token was made, so it changes nothing about the decision (1.47 live test C, finding 5)."""
    lines = [c for row in plan.get("hosts") or [] for c in row.get("changes") or [] if c.get("field") == KEY]
    if not lines:
        return plan
    found = await _central(db, sorted({i for c in lines for side in ("before", "after") for i in split_value(c.get(side))}))
    for line in lines:
        for side in ("before", "after"):
            line[side] = ", ".join(sorted((found[i].name if i in found else i) for i in split_value(line.get(side))))
    return plan


async def _central(db: AsyncSession, ids: list[str]) -> dict[str, FirewallCategory]:
    valid = []
    for item in ids:
        try:
            valid.append(uuid.UUID(item))
        except ValueError:
            continue
    rows = (await db.scalars(select(FirewallCategory).where(FirewallCategory.id.in_(valid)))).all() if valid else []
    return {str(c.id): c for c in rows}


async def wire_payload(db: AsyncSession, host: OpnsenseHost, payload: dict, *, lenient: bool = False,
                       relink: bool = True) -> tuple[dict, list[str]]:
    """``payload`` with the central category ids replaced by the UUIDs ``host`` knows them by; plus the names that could not be found there.

    Without the key the payload comes back unchanged and nothing is read (the common case, no extra call to the firewall). With it, the category list of
    the firewall is read ONCE. A category that is not on the firewall (not rolled out, or deleted by hand) raises OpnsenseAPIError before anything is
    written - or, with ``lenient`` (a rollback may not fail over a label), is left out and named in the second value. A list that cannot be read raises
    in both cases: the firewall cannot be reached for the write either. ``relink=False``: the recorded UUID is left as it is (for a look that writes
    nothing)."""
    if KEY not in payload:
        return payload, []
    ids = central_ids(payload)
    if not ids:
        return {**payload, KEY: ""}, []
    central = await _central(db, ids)
    deployments = {str(d.category_id): d for d in (await db.scalars(select(CategoryDeployment).where(
        CategoryDeployment.host_id == host.id, CategoryDeployment.category_id.in_([c.id for c in central.values()])))).all()} if central else {}
    from app.services import category_service      # here, not on top: category_service imports policy_service, which imports the rule deploy, which imports this module
    try:
        live = await category_service.list_live(host)
    except OpnsenseAPIError as exc:
        raise OpnsenseAPIError(f"Kategorien von {host.name} nicht lesbar ({exc}); nichts geschrieben") from exc
    by_uuid = {r["uuid"]: r for r in live}
    uuids: list[str] = []
    missing: list[str] = []
    for item in ids:
        category, dep = central.get(item), deployments.get(item)
        found = None
        if dep is not None and dep.opnsense_category_uuid in by_uuid:
            found = dep.opnsense_category_uuid
        elif category is not None:
            names = [category.name] + [n for n in ((dep.last_payload or {}).get("name") if dep else None,) if n]
            row = next((r for r in live if r["name"] in names), None)
            if row is not None:
                found = row["uuid"]
                if relink and dep is not None and dep.status in SETTLED and dep.opnsense_category_uuid != found:
                    await _relink(db, dep, category, host, found)
        if found is None:
            missing.append(category.name if category is not None else item)
        else:
            uuids.append(found)
    if missing and not lenient:
        raise OpnsenseAPIError(f"Kategorie {', '.join(missing)} ist auf {host.name} nicht vorhanden; zuerst die Kategorie ausrollen. Nichts geschrieben")
    return {**payload, KEY: categories_value(uuids)}, missing


async def _relink(db: AsyncSession, dep: CategoryDeployment, category: FirewallCategory, host: OpnsenseHost, new_uuid: str) -> None:
    """The firewall has the category under another UUID than the one recorded (an HA sync replaced the categories): follow it, like a category deploy does."""
    old = dep.opnsense_category_uuid
    dep._skip_audit = True      # the new UUID is recorded by the entry below, not as a state change
    dep.opnsense_category_uuid = new_uuid
    await db.flush()
    dep._skip_audit = False
    await audit_service.persist(kind="category", action="relink", status="accepted", entity_id=str(category.id), entity_name=category.name,
                                host_id=str(host.id), host_name=host.name, details={"remote_uuid": new_uuid, "before_uuid": old})


async def _not_settled(db: AsyncSession, entity, hosts: list[OpnsenseHost]) -> dict[str, list[str]]:
    """{category name: [host names]} for every category of ``entity`` that has no finished deployment (with a UUID) on one of ``hosts``."""
    if not entity.categories:
        return {}
    rows = (await db.execute(select(CategoryDeployment.category_id, CategoryDeployment.host_id).where(
        CategoryDeployment.category_id.in_([c.id for c in entity.categories]), CategoryDeployment.status.in_(SETTLED),
        CategoryDeployment.opnsense_category_uuid.is_not(None)))).all()
    done = {(c, h) for c, h in rows}
    out: dict[str, list[str]] = {}
    for category in entity.categories:
        names = sorted(h.name for h in hosts if (category.id, h.id) not in done)
        if names:
            out[category.name] = names
    return out


async def ensure_settled(db: AsyncSession, entity, hosts: list[OpnsenseHost]) -> None:
    """Refuses to write an object that carries categories to a firewall where one of them is not rolled out (or its rollout is still unconfirmed): a pending
    category is taken away again when its window runs out, and OPNsense then refuses to delete it while a rule uses it. 409, nothing written."""
    if not getattr(entity, "categories_managed", False) or not hosts:
        return
    missing = await _not_settled(db, entity, hosts)
    if missing:
        raise api_error(409, ErrorCode.CATEGORY_NOT_ON_HOST, name=", ".join(sorted(missing)),
                        hosts=", ".join(sorted({h for names in missing.values() for h in names})))


async def preview_blocks(db: AsyncSession, entity, hosts: list[OpnsenseHost]) -> list[dict]:
    """The preview's answer to the same question (database only): one ``category_not_on_host`` block per category that is not rolled out on a target."""
    if not getattr(entity, "categories_managed", False):
        return []
    return [risk("category_not_on_host", name=name, hosts=", ".join(names)) for name, names in sorted((await _not_settled(db, entity, hosts)).items())]
