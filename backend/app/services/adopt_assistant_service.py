"""Assistant "take over what already exists" (1.48 N3): everything on one firewall that OPNexus does not manage yet, in the order it has to be taken over
(categories, aliases, NAT, rules), with a suggestion per object. What is adoptable, what matches and how it is recorded stays with ``object_adopt_service``,
``rule_adopt_service`` and ``adopt_link_service``; this module only orders, suggests and runs the chosen ones. It writes to the OPNexus database only.

The second node of a CARP pair: its objects equal what the first node's take-over created, so they are suggested as "link". Where several central objects are
equal, the one that holds the same firewall UUID on a partner of the cluster wins (OPNsense's HA sync copies the UUIDs)."""
import logging

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.rule_deployment import RuleDeployment
from app.services import object_adopt_service, rule_adopt_service
from app.services.adopt_common import LINK_ERRORS, NotAdoptable, NotFoundOnHost, clean, link_api_error
from app.services.host_maintenance_service import ensure_no_open_cleanup
from app.services.opnsense_client import OpnsenseAPIError

logger = logging.getLogger(__name__)

ORDER = ("category", "alias", "port_forward", "one_to_one", "outbound_nat", "npt", "rule")
RULE_INFO = ("interface_label", "direction", "action", "ipprotocol", "protocol", "source_net", "source_port", "destination_net", "destination_port")


def _problem(exc: HTTPException) -> dict:
    detail = exc.detail if isinstance(exc.detail, dict) else {}
    return {"error_code": detail.get("code"), "error_params": {k: str(v) for k, v in (detail.get("params") or {}).items()}}


def _rule_item(row: dict) -> dict:
    return {
        "uuid": row["uuid"], "title": row["description"], "enabled": row["enabled"], "adoptable": row["adoptable"], "bulk_adoptable": row["adoptable"],
        "reasons": row["reasons"], "kept": row["kept"], "matches": row["matches"], "similar": row["similar"], "linkable": row["linkable"],
        "interface_roles": row["interface_roles"],
        "info": {**{key: row[key] for key in RULE_INFO}, "log": "1" if row["log"] else "", "categories": ", ".join(row["categories"])},
    }


async def peers_of(db: AsyncSession, host: OpnsenseHost) -> list[OpnsenseHost]:
    name = (host.cluster_name or "").strip()
    if not name:
        return []
    hosts = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.cluster_name.is_not(None), OpnsenseHost.id != host.id).order_by(OpnsenseHost.name))).all()
    return [h for h in hosts if (h.cluster_name or "").strip() == name]


async def _peer_uuids(db: AsyncSession, kind: str, peers: list[OpnsenseHost]) -> dict:
    """central object id -> the firewall UUIDs it has on the cluster partners."""
    if not peers:
        return {}
    if kind == "rule":
        model, fk, attr = RuleDeployment, "rule_id", "opnsense_rule_uuid"
    else:
        spec = object_adopt_service.KINDS[kind]
        model, fk, attr = spec.deployment, spec.fk, spec.uuid_attr
    rows = await db.execute(select(getattr(model, fk), getattr(model, attr)).where(model.host_id.in_([p.id for p in peers])))
    found: dict = {}
    for object_id, remote in rows.all():
        found.setdefault(object_id, set()).add(clean(remote))
    return found


def suggest(items: list[dict], on_peers: dict) -> None:
    """Sets ``choice`` / ``link_to`` / ``why`` on the items of one kind. A central object is suggested at most once."""
    taken: set = set()

    def link(item: dict, match: dict) -> None:
        item.update(choice="link", link_to=match["id"], why=None)
        taken.add(match["id"])

    for item in items:
        item.update(choice="skip", link_to=None, why=None)
    for item in items:      # the partner's own twin first: same object, same UUID
        if item["linkable"]:
            twin = next((m for m in item["matches"] if not m["busy"] and m["id"] not in taken and item["uuid"] in on_peers.get(m["id"], ())), None)
            if twin:
                link(item, twin)
    for item in items:
        if item["choice"] != "skip":
            continue
        free = [m for m in item["matches"] if not m["busy"] and m["id"] not in taken]
        if item["linkable"] and free:
            preferred = free if len(item["matches"]) == 1 else [m for m in free if m["id"] in on_peers]
            if len(preferred) == 1:
                link(item, preferred[0])
            else:
                item["why"] = "several_twins"       # never guessed between, and never a further copy
        elif item["matches"] and all(m["busy"] for m in item["matches"]):
            item["why"] = "twin_busy"
        elif any(s.get("choose") for s in item["similar"]):
            fields = next(s["choose"] for s in item["similar"] if s.get("choose"))
            item["why"] = "description_categories" if len(fields) > 1 else f"{fields[0]}_only"
        elif item["similar"]:
            item["why"] = "similar"
        elif item["adoptable"] or item["bulk_adoptable"]:
            item["choice"] = "new"


def hold_back_dependents(items: list[dict]) -> None:
    """Aliases only: one that is suggested as new but needs an alias that is not suggested would fail: leave it out too."""
    changed = True
    while changed:
        changed = False
        chosen = {i["title"] for i in items if i["choice"] != "skip"}
        unmanaged = {i["title"] for i in items}
        for item in items:
            needs = [n for n in (item["reason_details"].get("references_unmanaged_alias") or "").split(", ") if n]
            if item["choice"] == "new" and any(n in unmanaged and n not in chosen for n in needs):
                item.update(choice="skip", why="needs_reference")
                changed = True


async def overview(db: AsyncSession, host: OpnsenseHost) -> dict:
    peers = await peers_of(db, host)
    sections = []
    for kind in ORDER:
        section: dict = {"kind": kind, "items": []}
        try:
            if kind == "rule":
                items = [_rule_item(r) for r in await rule_adopt_service.list_unmanaged(db, host)]
            else:
                items = await object_adopt_service.list_unmanaged(db, kind, host)
        except OpnsenseAPIError:
            section.update(_problem(api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name)))
        except HTTPException as exc:       # e.g. outbound NAT in automatic mode: manual rules are not listed
            section.update(_problem(exc))
        else:
            items = [i for i in items if i["reasons"] != ["system"]]
            for item in items:
                item.setdefault("reason_details", {})
            suggest(items, await _peer_uuids(db, kind, peers))
            if kind == "alias":
                hold_back_dependents(items)
            section["items"] = items
        sections.append(section)
    return {"host_id": host.id, "host_name": host.name, "cluster_name": host.cluster_name, "peers": [p.name for p in peers], "sections": sections}


async def apply(db: AsyncSession, host: OpnsenseHost, choices: list) -> list[dict]:
    """Runs the chosen take-overs in dependency order. Every object has its own savepoint; the caller commits."""
    host_id, host_name = host.id, host.name
    results: list[dict] = []

    def record(choice, title: str, outcome: str, **extra) -> None:
        results.append({"kind": choice.kind, "uuid": choice.uuid, "title": title, "outcome": outcome, **extra})

    async def attempt(choice, title: str, work) -> bool:
        current = await db.get(OpnsenseHost, host_id, populate_existing=True)      # a rolled back savepoint expires what it touched
        try:
            async with db.begin_nested():
                await work(current)
        except NotAdoptable as exc:
            record(choice, title, "failed", reasons=exc.reasons, reason_details=exc.details)
        except NotFoundOnHost:
            code = ErrorCode.REGEL_NICHT_GEFUNDEN if choice.kind == "rule" else ErrorCode.ADOPT_OBJECT_NOT_FOUND
            record(choice, title, "failed", **_problem(api_error(404, code)))
        except LINK_ERRORS as exc:
            record(choice, title, "failed", **_problem(link_api_error(exc)))
        except HTTPException as exc:
            record(choice, title, "failed", **_problem(exc))
        except Exception:  # noqa: BLE001 - one broken object must not cost the whole run; the savepoint is rolled back
            logger.exception("take-over of %s %s on %s failed", choice.kind, choice.uuid, host_name)
            record(choice, title, "failed", reasons=["internal"])
        else:
            record(choice, title, "linked" if choice.action == "link" else "adopted")
            return True
        return False

    for kind in ORDER:
        mine = list({c.uuid: c for c in choices if c.kind == kind}.values())      # an object named twice is taken once
        if not mine:
            continue
        current = await db.get(OpnsenseHost, host_id, populate_existing=True)
        try:
            if kind == "rule":
                await ensure_no_open_cleanup(db, [current])
                rows = await rule_adopt_service._live_rows(current)  # noqa: SLF001
                await _apply_rules(db, mine, rows, attempt)
            else:
                await object_adopt_service.apply_choices(db, kind, current, mine, attempt)
        except OpnsenseAPIError:
            for choice in mine:
                record(choice, choice.uuid, "failed", **_problem(api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host_name)))
        except HTTPException as exc:
            for choice in mine:
                record(choice, choice.uuid, "failed", **_problem(exc))
    return results


async def _apply_rules(db: AsyncSession, choices: list, rows: list[dict], attempt) -> None:
    titles = {clean(r.get("uuid")): clean(r.get("description")) for r in rows}
    order = {clean(r.get("uuid")): n for n, r in enumerate(rows)}      # the firewall's own order
    for choice in sorted(choices, key=lambda c: order.get(c.uuid, len(order))):
        async def work(current: OpnsenseHost, choice=choice):
            await rule_adopt_service.adopt(db, current, choice.uuid, link_to=choice.link_to, interface_role=choice.interface_role, rows=rows,
                                           categories_from=choice.categories_from)

        await attempt(choice, titles.get(choice.uuid) or choice.uuid, work)
