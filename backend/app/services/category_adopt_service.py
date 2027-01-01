"""Categories of a hand-made rule or alias that OPNexus takes over (1.47, B-1b).

Taking over writes NOTHING to a firewall. When the live rule or alias carries categories, they are matched BY NAME to central categories: a missing one is
taken over in the same step (only the database: a central category with this name, colour as the firewall has it, targets = this firewall, and a finished
deployment row with the firewall's UUID, like a category that was adopted on its own). Then the rule or alias manages its categories
(``categories_managed``) and the preview directly afterwards says "unchanged". When a category cannot be matched - the same name exists centrally in another
spelling, or the firewall's answer has no UUID for it - nothing is created, the object is still taken over, but unmanaged: its categories stay as they are on
the firewall and the list says so (``kept`` = ``categories``).

How a search row names its categories (live, OPNsense 26.7.10, filter rules): ``categories`` = the UUID (several: not tried, probably comma-separated),
``%categories`` = the name, ``category_colors`` = ``[{"uuid", "name", "color": "#rrggbb"}]``; a rule without a category has no ``categories`` key at all. The
search of ALIASES (live, 26.7) has ``categories`` and ``%categories`` but NO ``category_colors``: the colour is then read from the firewall's category list.
A colour that cannot be read is unknown, never "none": such a category is neither created nor recorded on the firewall, else a later rollout would wipe it."""
from __future__ import annotations

from dataclasses import dataclass, replace

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.category import CategoryDeployment, FirewallCategory
from app.models.host import OpnsenseHost
from app.services import category_policy_service, category_service, category_wire
from app.services.adopt_common import NotAdoptable, clean
from app.services.adopt_link_service import Match
from app.services.opnsense_client import OpnsenseAPIError

ADOPT_NOTE = "Von Firewall übernommen"
ADOPT_MESSAGE = "Von der Firewall übernommen"
NAME_MAX = 64       # FirewallCategory.name


@dataclass(frozen=True)
class Live:
    name: str
    uuid: str
    color: str | None   # six hex digits without '#', lower case; "" = none, None = the row does not say


def _color(value) -> str:
    return clean(value).lstrip("#").lower()


def live_categories(row: dict) -> list[Live]:
    """The categories a search (or getRule) row carries, each once, in the order of the row."""
    out: list[Live] = []
    colors = row.get("category_colors")
    if isinstance(colors, list):
        out = [Live(clean(c.get("name")), clean(c.get("uuid")), _color(c.get("color"))) for c in colors if isinstance(c, dict) and clean(c.get("name"))]
    if not out:
        value = row.get("categories")
        if isinstance(value, dict):                  # the select dictionary of getRule: {"<uuid>": {"value": "<name>", "selected": 1}}
            out = [Live(clean(v.get("value")), clean(k), None) for k, v in value.items() if isinstance(v, dict) and v.get("selected") in (1, "1", True) and clean(v.get("value"))]
        else:
            names, uuids = category_wire.split_value(row.get("%categories")), category_wire.split_value(value)
            if names:
                out = [Live(name, uuids[i] if len(uuids) == len(names) else "", None) for i, name in enumerate(names)]
            else:      # only ``categories`` and no name for it (an alias search row, not seen live): it cannot be matched, so it is "kept", never guessed
                out = [Live(item, "", None) for item in uuids]
    seen: set[str] = set()
    return [c for c in out if not (c.name in seen or seen.add(c.name))]


def names_of(row: dict) -> list[str]:
    return [c.name for c in live_categories(row)]


async def _central(db: AsyncSession) -> dict[str, FirewallCategory]:
    rows = (await db.scalars(select(FirewallCategory).options(
        selectinload(FirewallCategory.targets), selectinload(FirewallCategory.groups), selectinload(FirewallCategory.deployments)))).unique().all()
    return {c.name: c for c in rows}


def _unmatchable(live: list[Live], names) -> list[str]:
    """The categories of a live object OPNexus cannot represent: the same name in another spelling is central (or twice on the object), the row gave no UUID
    for a category that would have to be recorded, or the name is longer than OPNexus stores. ``names``: the central category names."""
    lower = {n.lower() for n in names}
    spellings = [c.name.lower() for c in live]
    return [c.name for c in live
            if not c.uuid or len(c.name) > NAME_MAX or (c.name not in names and (c.name.lower() in lower or spellings.count(c.name.lower()) > 1))]


async def central_names(db: AsyncSession) -> set[str]:
    return set((await db.scalars(select(FirewallCategory.name))).all())


def kept_for(row: dict, names: set[str]) -> bool:
    """True when the live object has categories OPNexus cannot match (listing: they will stay as they are on the firewall). ``names``: ``central_names``."""
    return bool(unmatchable(row, names))


def unmatchable(row: dict, names: set[str]) -> list[str]:
    return _unmatchable(live_categories(row), names)


async def _with_colors(host: OpnsenseHost, live: list[Live], central: dict[str, FirewallCategory]) -> tuple[list[Live], list[str]]:
    """``live`` with the colours the row did not name, from the firewall's category list; plus the names whose colour stays unknown (list not readable, or
    the category is not in it). Only the categories that still have to be created or recorded on ``host`` need one; with none of them nothing is read."""
    def needed(item: Live) -> bool:
        category = central.get(item.name)
        return item.color is None and (category is None or not any(d.host_id == host.id for d in category.deployments))

    if not any(needed(c) for c in live):
        return live, []
    try:
        rows = await category_service.list_live(host)
    except OpnsenseAPIError:
        rows = []
    by_uuid = {r["uuid"]: r["color"] for r in rows}
    by_name = {r["name"]: r["color"] for r in rows}
    live = [c if c.color is not None else replace(c, color=by_uuid.get(c.uuid, by_name.get(c.name))) for c in live]
    return live, [c.name for c in live if needed(c)]


async def attach(db: AsyncSession, host: OpnsenseHost, entity, row: dict) -> str:
    """Give ``entity`` (a new central rule or alias that is taken over from ``host``) the categories of the live object.
    Returns ``"none"`` (the live object has none: the entity stays unmanaged), ``"managed"`` or ``"kept"`` (see the module docstring)."""
    live = live_categories(row)
    if not live:
        return "none"
    central = await _central(db)
    if _unmatchable(live, central):
        return "kept"
    live, unknown = await _with_colors(host, live, central)
    if unknown:
        return "kept"
    categories = await _take_over(db, host, live, central)
    entity.categories = sorted(categories, key=lambda c: c.name.lower())
    entity.categories_managed = True
    return "managed"


async def _take_over(db: AsyncSession, host: OpnsenseHost, live: list[Live], central: dict[str, FirewallCategory]) -> list[FirewallCategory]:
    """The central categories for ``live`` (matchable ones only), created where missing and recorded as present on ``host``. Database only."""
    categories: list[FirewallCategory] = []
    for item in live:
        category = central.get(item.name)
        if category is None:
            category = FirewallCategory(name=item.name, color=item.color, targets=[host], groups=[], deployments=[])
            db.add(category)
            await db.flush()
            category_policy_service.revision(db, category, ADOPT_NOTE)
            central[item.name] = category
        _register(db, host, category, item)
        categories.append(category)
    await db.flush()
    return categories


async def firewall_categories(db: AsyncSession, host: OpnsenseHost, row: dict) -> list[FirewallCategory]:
    """For a link where the categories differ: the central categories that stand for the ones the live object carries. Whichever side wins, they are needed
    (to take them over, or to record them as what the firewall holds), so one OPNexus cannot represent refuses the link and nothing is changed."""
    live = live_categories(row)
    central = await _central(db)
    problem = _unmatchable(live, central)
    if problem:
        raise NotAdoptable(["categories_unmatched"], {"categories_unmatched": ", ".join(problem)})
    live, unknown = await _with_colors(host, live, central)
    if unknown:
        raise NotAdoptable(["categories_unreadable"], {"categories_unreadable": ", ".join(unknown)})
    return await _take_over(db, host, live, central)


def _register(db: AsyncSession, host: OpnsenseHost, category: FirewallCategory, item: Live) -> None:
    """The category exists on ``host`` (the live object carries it): make the host a target of the central category and record the firewall's UUID."""
    if host.id not in {h.id for h in category.targets}:
        category.targets.append(host)
    if not any(d.host_id == host.id for d in category.deployments):
        state = {"name": item.name, "color": item.color, "auto": "0"}
        dep = CategoryDeployment(category_id=category.id, host_id=host.id, status="success", message=ADOPT_MESSAGE,
                                 opnsense_category_uuid=item.uuid, created_by_opnexus=False, last_payload=state, previous_payload=None)
        db.add(dep)
        category.deployments.append(dep)


async def register_linked(db: AsyncSession, host: OpnsenseHost, entity, row: dict) -> None:
    """After a LINK: the central object (which manages its categories and equals the live one by name, see ``link_diff``) now also lives on ``host``,
    so each category it carries must be known there too - otherwise the next preview would say "not on this firewall"."""
    if not getattr(entity, "categories_managed", False):
        return
    carried = {c.name for c in entity.categories}
    central = await _central(db)       # with targets and deployments loaded (the collection of the entity holds bare categories)
    colored, unknown = await _with_colors(host, [c for c in live_categories(row) if c.name in carried], central)
    live = {c.name: c for c in colored if c.name not in unknown}      # colour unknown: not recorded; the preview names the category and its rollout reads it
    for name in [c.name for c in entity.categories]:
        item, category = live.get(name), central.get(name)
        if item is not None and item.uuid and category is not None:
            _register(db, host, category, item)
    await db.flush()


def link_choices(match: Match, row: dict, names: set[str], choosable: tuple[str, ...]) -> dict:
    """What the list offers for a similar central object: ``choose`` when everything that differs is in ``choosable`` (the operator then says which side
    counts), ``categories_blocked`` when the categories differ and the firewall carries ones OPNexus cannot represent, else nothing. ``names``: ``central_names``."""
    fields = [d["field"] for d in match.diff]
    if match.busy or not fields or not set(fields) <= set(choosable):
        return {}
    blocked = unmatchable(row, names) if "categories" in fields else []
    return {"categories_blocked": blocked} if blocked else {"choose": [f for f in choosable if f in fields]}


def link_diff(obj, row: dict) -> list[dict]:
    """A central object that manages its categories only equals a live object that carries the same ones (by name); an unmanaged one equals any."""
    if not getattr(obj, "categories_managed", False):
        return []
    want, live = sorted(c.name for c in obj.categories), sorted(names_of(row))
    return [] if want == live else [{"field": "categories", "central": ", ".join(want), "live": ", ".join(live)}]


def refine(exact: list[Match], similar: list[Match], row: dict) -> tuple[list[Match], list[Match]]:
    """An exact twin whose categories differ is only a hint (``similar``, with the differing field), never linked without a decision. A similar one
    names that difference too, next to its others."""
    kept: list[Match] = []
    similar = [Match(m.obj, m.diff + link_diff(m.obj, row), m.busy) for m in similar]
    for match in exact:
        extra = link_diff(match.obj, row)
        if extra:
            similar.append(Match(match.obj, match.diff + extra, match.busy))
        else:
            kept.append(match)
    return kept, similar
