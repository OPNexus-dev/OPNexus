"""Independent category deploy / confirm / rollback state machine (1.47, B-1a): the shape of alias_deploy_service.py, with two differences that
come from the name being the identity of a category (the UUID is different on every firewall):

  * "Take over instead of overwrite": before every write the category list of the firewall is read ONCE and decides (design 3.4)
      1. the deployment has a UUID that is on the firewall: set it;
      2. the deployment has a UUID that is NOT there any more (the HA sync replaced the categories): the category of the same name is found again
         and the deployment moved to its UUID (audited as "relink"), then 1.;
      3. there is no deployment but the firewall has a category of that name: a deployment row is made first, holding the live state as ``last_payload``
         (like an adopted object), so the rollback puts the old colour back and NEVER deletes a category somebody else made; then 1.;
      4. nothing there: add it (and remember that OPNexus created it, ``created_by_opnexus``).
  * Taking a category off a firewall (remove, delete) deletes it only when OPNexus created it; one that was there before is only let go of.

A category needs no apply (``apply`` is a no-op): it is configuration only. It changes no traffic and no rule order, so there is no hierarchy
re-assertion either."""
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.category import CategoryDeployment, FirewallCategory
from app.models.host import OpnsenseHost
from app.errors import ErrorCode, api_error
from app.services import audit_service, category_service, firewall_errors, opnsense_client
from app.services.audit_service import tracked_rollback
from app.services.deploy_flow import REVERTED_MESSAGE, HostPush, push_hosts
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError, OpnsenseInUseError

# RV33: a deploy that finds the object on the firewall already says the same as the other kinds ("Linked to an existing object"); "Adopted from the firewall" is only what the adopt page does.
TAKEN_OVER_MESSAGE = "Mit vorhandenem Objekt verknüpft"
ADOPTED_MESSAGE = "Von der Firewall übernommen"
RELINK_NOTE = "Die HA-Synchronisation hatte die Kategorien ersetzt; OPNexus hat die gleichnamige Kategorie verknüpft."


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _build_payload(category: FirewallCategory, host: OpnsenseHost | None = None) -> dict:
    # `auto` is always sent as 0: a category OPNsense made "automatically" is deleted by its own sync() as soon as nothing uses it.
    return {"name": category.name, "color": category.color or "", "auto": "0"}


def _without_unset_color(payload: dict, recorded: dict | None) -> dict:
    """``payload`` as it is posted to a category that is on the firewall. OPNexus has no colour for it and never recorded one there: the field is left out
    (setItem keeps what is not posted), an empty value would wipe the colour the firewall shows."""
    if payload.get("color") or (recorded or {}).get("color"):
        return payload
    return {k: v for k, v in payload.items() if k != "color"}


@dataclass(frozen=True)
class Resolved:
    uuid: str | None                 # the UUID to write to; None: the category is not on the firewall
    verified: bool                   # False: the list could not be read, ``uuid`` is the stored one, unchecked
    live: dict | None = None         # the live row behind ``uuid`` (when the list was read)
    found_by_name: bool = False      # ``uuid`` is not the stored one: the category was found again by its name


async def resolve(host: OpnsenseHost, stored_uuid: str | None, names: list[str]) -> Resolved:
    """Where is this category on ``host``? By the stored UUID, else by name (``names``: the names it may have had there). A list that cannot be
    read changes nothing: the stored UUID is used as it is and the write reports its own error."""
    try:
        live = await category_service.list_live(host)
    except OpnsenseAPIError:
        return Resolved(stored_uuid, False)
    by_uuid = {r["uuid"]: r for r in live}
    if stored_uuid and stored_uuid in by_uuid:
        return Resolved(stored_uuid, True, by_uuid[stored_uuid])
    for name in names:
        row = next((r for r in live if r["name"] == name), None)
        if row is not None:
            return Resolved(row["uuid"], True, row, found_by_name=True)
    return Resolved(None, True)


def _names(category: FirewallCategory, deployment: CategoryDeployment | None) -> list[str]:
    names = [category.name]
    for payload in ((deployment.last_payload if deployment else None), (deployment.previous_payload if deployment else None)):
        if payload and payload.get("name") and payload["name"] not in names:
            names.append(payload["name"])
    return names


async def _take_over(db: AsyncSession, category: FirewallCategory, host: OpnsenseHost, existing: CategoryDeployment | None,
                     resolved: Resolved) -> CategoryDeployment:
    """Record the category the firewall already has under this name as the deployment of ``host`` (nothing is written to the firewall): a new row
    for a category OPNexus did not make (case 3), or the new UUID in the existing row after an HA sync replaced it (case 2, audited as "relink")."""
    state = category_service.state_of(resolved.live)
    old = existing.opnsense_category_uuid if existing is not None else None
    if existing is None:
        existing = CategoryDeployment(category_id=category.id, host_id=host.id, status="success", message=TAKEN_OVER_MESSAGE,
                                      opnsense_category_uuid=resolved.uuid, created_by_opnexus=False, last_payload=state, previous_payload=None)
        db.add(existing)
    else:
        existing.opnsense_category_uuid = resolved.uuid
        existing.last_payload = state if existing.status in ("success", "reverted") else existing.last_payload
    existing._skip_audit = True       # the new UUID is recorded by the entry below, not as a state change
    await db.flush()
    existing._skip_audit = False
    await audit_service.persist_planned(db, kind="category", action="relink" if old else "adopt", status="accepted", entity_id=str(category.id), entity_name=category.name,
                                host_id=str(host.id), host_name=host.name, details={"remote_uuid": resolved.uuid, "before_uuid": old})
    return existing


async def _deploy_to_host(db: AsyncSession, category: FirewallCategory, host: OpnsenseHost) -> CategoryDeployment:
    planned = await _plan_host(db, category, host)
    return await planned.push(db) if isinstance(planned, HostPush) else planned


async def _plan_host(db: AsyncSession, category: FirewallCategory, host: OpnsenseHost) -> CategoryDeployment | HostPush:
    """What has to happen on this firewall (reads only, and the take-over of a category the firewall has): the finished deployment when
    nothing is to be written, else the write."""
    payload = _build_payload(category, host)
    existing = await db.scalar(
        select(CategoryDeployment).where(CategoryDeployment.category_id == category.id, CategoryDeployment.host_id == host.id)
    )

    def unchanged(row: CategoryDeployment | None) -> bool:
        return row is not None and row.status in ("success", "reverted") and row.last_payload == payload

    if unchanged(existing):
        existing.status = "success"
        existing.message = None
        existing.revert_deadline = None
        existing.deployed_at = _now()
        return existing
    if existing and existing.status in ("pending", "revert_failed"):
        return existing

    # What OPNexus itself recorded here; the take-over below replaces it with the live state (a new UUID after an HA sync).
    had_row = existing is not None
    recorded = existing.last_payload if had_row else None
    resolved = await resolve(host, existing.opnsense_category_uuid if existing else None, _names(category, existing))
    if resolved.found_by_name and resolved.live is not None:
        existing = await _take_over(db, category, host, existing, resolved)
        if unchanged(existing):
            existing.deployed_at = _now()
            return existing
    prior_uuid = resolved.uuid
    # A category that is no longer on the firewall is created again; what the revert then restores is "no category", not the old content.
    prior_live_payload = existing.last_payload if existing and prior_uuid else None
    if existing is not None and prior_uuid is None:
        existing.created_by_opnexus = True
    body = _without_unset_color(payload, recorded if had_row else prior_live_payload)
    # The rollback target has a colour only when this rollout posts one: a revert records what it writes, and a recorded colour is one a later
    # rollout may clear. A posted colour over one that was never recorded (taken over before 1.48) is taken back to the firewall's colour.
    if prior_live_payload is not None:
        if "color" not in body:
            prior_live_payload = {**prior_live_payload, "color": ""}
        elif resolved.live and resolved.live["color"] and not prior_live_payload.get("color"):
            prior_live_payload = {**prior_live_payload, "color": resolved.live["color"]}

    async def write(uuid_, _wire):
        if uuid_:
            await opnsense_client.set_category(host, uuid_, body)
            return uuid_
        result = await opnsense_client.add_category(host, payload)
        new_uuid = result.get("uuid") if isinstance(result, dict) else None
        if not new_uuid:
            raise OpnsenseAmbiguousError("Firewall hat keine Kategorie-UUID zurückgegeben; Stand manuell prüfen")
        return new_uuid

    async def apply():          # a category needs no apply
        return None

    async def prepare():
        return None

    category_id, host_id = category.id, host.id
    return HostPush(
        host=host, existing=existing, uuid_attr="opnsense_category_uuid",
        make=lambda **fields: CategoryDeployment(category_id=category_id, host_id=host_id, created_by_opnexus=True, **fields),
        prior_uuid=prior_uuid, prior_live_payload=prior_live_payload, payload=payload, prepare=prepare, write=write, apply=apply, samples=False,
    )


async def deploy_category(db: AsyncSession, category: FirewallCategory, hosts: list[OpnsenseHost]) -> list[CategoryDeployment]:
    from app.services.host_maintenance_service import ensure_no_maintenance
    await ensure_no_maintenance(db, hosts)
    async with push_hosts(db, hosts, lambda host: _plan_host(db, category, host), category_service.list_live) as deployments:
        await db.commit()
    return deployments


async def confirm_category(db: AsyncSession, category: FirewallCategory) -> list[CategoryDeployment]:
    result = await db.execute(
        select(CategoryDeployment).where(
            CategoryDeployment.category_id == category.id,
            CategoryDeployment.status == "pending",
            CategoryDeployment.revert_deadline > _now(),
        )
    )
    deployments = list(result.scalars().all())
    for deployment in deployments:
        deployment.status = "success"
        deployment.revert_deadline = None
    await db.commit()
    return deployments


async def sweep_expired_category_deployments(db: AsyncSession) -> list[CategoryDeployment]:
    from app.services.policy_service import policy_lock
    await policy_lock(db)
    result = await db.execute(
        select(CategoryDeployment).where(
            CategoryDeployment.status.in_(("pending", "error")), CategoryDeployment.revert_deadline <= _now()
        )
    )
    expired = list(result.scalars().all())
    touched: list[CategoryDeployment] = []
    for deployment in expired:
        await revert_deployment(db, deployment)
        touched.append(deployment)
    await db.commit()
    return touched


async def undeploy_from_host(db: AsyncSession, deployment: CategoryDeployment, host: OpnsenseHost) -> None:
    """Take the category off ``host`` (remove a former target, delete the central category): a category OPNexus created is deleted there, one that
    was there before is only let go of. The caller deletes the deployment row. Raises OpnsenseAPIError when the firewall refuses (typically:
    a rule there still uses it)."""
    if not (deployment.created_by_opnexus and deployment.opnsense_category_uuid):
        return
    category = await db.get(FirewallCategory, deployment.category_id)
    resolved = await resolve(host, deployment.opnsense_category_uuid, _names(category, deployment) if category else [])
    if resolved.uuid:
        await opnsense_client.del_category(host, resolved.uuid)


async def _rules_using(host: OpnsenseHost, category_uuid: str) -> int | None:
    """How many filter rules of ``host`` carry the category (by its UUID there; a rule row lists the UUIDs of its categories joined by commas, and
    the names under ``%categories``, which are not used: a name is not unique proof on its own). None: that cannot be determined safely - the list could not be read or has no rows list."""
    try:
        data = await opnsense_client.search_rules(host, all_rows=True)
    except OpnsenseAPIError:
        return None
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return None
    count = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        uuids = {u.strip() for u in str(row.get("categories") or "").split(",")}
        if category_uuid in uuids:
            count += 1
    return count


async def ensure_unused_on_targets(db: AsyncSession, category: FirewallCategory) -> None:
    """Before the first firewall is touched: a category that OPNexus would DELETE somewhere (it made it there) must not be used by a rule on ANY of
    those firewalls, else the delete would go through on some and be refused on others (live finding 3). One that was there before is only let go of
    and needs no check. A firewall whose use cannot be determined stops the delete as well. Reads only; the firewall's own refusal stays the last word."""
    result = await db.execute(select(CategoryDeployment).where(CategoryDeployment.category_id == category.id))
    for deployment in result.scalars().all():
        host = await db.get(OpnsenseHost, deployment.host_id)
        if host is None or not (deployment.created_by_opnexus and deployment.opnsense_category_uuid):
            continue
        resolved = await resolve(host, deployment.opnsense_category_uuid, _names(category, deployment))
        if not resolved.verified:
            raise api_error(502, ErrorCode.CATEGORY_USE_CHECK_FAILED, host=host.name)
        if not resolved.uuid:
            continue                    # gone from this firewall already: nothing to delete there
        used = await _rules_using(host, resolved.uuid)
        if used is None:
            raise api_error(502, ErrorCode.CATEGORY_USE_CHECK_FAILED, host=host.name)
        if used:
            raise api_error(409, ErrorCode.CATEGORY_IN_USE_ON_HOST, host=host.name, count=used)


async def undeploy_category(db: AsyncSession, category: FirewallCategory) -> None:
    # Deleting writes to the firewalls: not while a rule cleanup (1.31) owns one of them (or its cluster).
    from app.services.host_maintenance_service import ensure_no_open_cleanup_on
    await ensure_no_open_cleanup_on(db, CategoryDeployment, CategoryDeployment.category_id == category.id)
    await ensure_unused_on_targets(db, category)          # all or nothing: before the first delete
    failures: list[tuple[str, OpnsenseAPIError]] = []
    result = await db.execute(select(CategoryDeployment).where(CategoryDeployment.category_id == category.id))
    deployments = list(result.scalars().all())
    for deployment in deployments:
        host = await db.get(OpnsenseHost, deployment.host_id)
        if host and deployment.opnsense_category_uuid:
            try:
                await undeploy_from_host(db, deployment, host)
            except OpnsenseAPIError as exc:
                deployment.status = "error"
                deployment.message = firewall_errors.clip(exc)
                failures.append((host.name, exc))
                continue
        await db.delete(deployment)
    await db.flush()
    if failures:
        await db.commit()
        if all(isinstance(exc, OpnsenseInUseError) for _, exc in failures):
            # The refusal of a category that rules use, as the sentence; with the firewall name when there is more than one place.
            if len(deployments) == 1:
                raise failures[0][1]
            raise OpnsenseAPIError("; ".join(f"{name}: {exc}" for name, exc in failures))
        raise OpnsenseAPIError("Kategorie konnte nicht von allen Hosts entfernt werden: " + ", ".join(f"{name} ({firewall_errors.clip(exc)})" for name, exc in failures))


@tracked_rollback("category")
async def revert_deployment(db: AsyncSession, deployment: CategoryDeployment) -> bool:
    host = await db.get(OpnsenseHost, deployment.host_id)
    if host is None:
        await db.delete(deployment)
        return True
    try:
        category = await db.get(FirewallCategory, deployment.category_id)
        resolved = await resolve(host, deployment.opnsense_category_uuid, _names(category, deployment) if category else [])
        uuid_ = resolved.uuid
        if deployment.previous_payload is None:
            # OPNexus created it with this deployment: take it off again (a category that was there before always has a previous payload).
            if uuid_ and deployment.created_by_opnexus:
                await opnsense_client.del_category(host, uuid_)
            await db.delete(deployment)
        elif uuid_ is None:
            # The category is gone from the firewall by itself: nothing to restore the old content on. A later deploy creates it again.
            deployment.opnsense_category_uuid = None
            deployment.last_payload = deployment.previous_payload
            deployment.status = "reverted"
            deployment.message = REVERTED_MESSAGE
            deployment.revert_deadline = None
        else:
            await opnsense_client.set_category(host, uuid_, _without_unset_color(deployment.previous_payload, deployment.last_payload))
            deployment.opnsense_category_uuid = uuid_
            deployment.last_payload = deployment.previous_payload
            deployment.status = "reverted"
            deployment.message = REVERTED_MESSAGE
            deployment.revert_deadline = None
        return True
    except OpnsenseAPIError as exc:
        deployment.status = "revert_failed"
        deployment.message = str(exc)
        deployment.revert_deadline = None
        return False
