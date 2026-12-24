"""The layout of the dashboard (1.47, A-15): which tiles and cards an account sees, in which order.

A layout is a small JSON ``{"v": 1, "tiles": [...], "cards": [...]}`` that lists the entries that are SHOWN, in order; what is not listed is off.
That one rule gives "a new card is off ab Werk and an update never changes an existing layout": a new card is in no stored list. Who sees what is
decided by order of precedence ``own layout > default of the role > default for everybody > factory layout`` (``effective``).

The keys are the same as in ``frontend/lib/dashboardCards.ts`` (``scripts/check_dashboard_cards.py`` compares both). A layout holds no data and no
rights: whether a card shows its content or a lock is decided when it is shown, by the rights the account holds then, and the data of a card
comes from an endpoint of its own with its own right.
"""
import json
import re
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.preferences import DashboardLayoutDefault, UserPreferences
from app.services import edit_version

# The entries that exist (a data source for them exists). A card is added here when its endpoint exists (``baseline_drift``: A-5, ``GET /api/baselines``; ``reports_due``: A-8, ``GET /api/report-schedules/summary``).
TILE_KEYS: tuple[str, ...] = ("hosts", "online", "pending", "warnings", "approvals")
CARD_KEYS: tuple[str, ...] = ("fleet", "gateways", "posture", "pending", "warnings", "activity", "approvals", "baseline_drift", "reports_due")

# Frozen: an update never adds an entry (a different factory layout would be a V2 and a decision about everybody who never customized).
FACTORY_LAYOUT_V1: dict = {
    "v": 1,
    "tiles": ["hosts", "online", "pending", "warnings"],
    "cards": ["fleet", "gateways", "posture", "pending", "warnings", "activity"],
}
# Entries that came after the first version of the dashboard: never part of the factory layout.
NEW_IN_147: tuple[str, ...] = ("approvals", "baseline_drift", "reports_due")

MAX_BYTES = 2048
MAX_ENTRIES = 16
_KEY = re.compile(r"^[a-z_]{1,32}\Z")
_SCOPE = re.compile(r"^(global|role:[a-z0-9_-]{1,40})\Z")      # the built-in role read_only has an underscore


def factory() -> dict:
    return {"v": 1, "tiles": list(FACTORY_LAYOUT_V1["tiles"]), "cards": list(FACTORY_LAYOUT_V1["cards"])}


def _bad(field: str, reason: str):
    return api_error(422, ErrorCode.DASHBOARD_LAYOUT_INVALID, field=field, reason=reason)


def _clean(items: list, allowed: tuple[str, ...]) -> list[str]:
    """Unknown keys are dropped (an older browser tab after an update must not fail), doubles are removed; the first one stays."""
    out: list[str] = []
    for item in items:
        if item in allowed and item not in out:
            out.append(item)
    return out


def validate_for_write(raw) -> dict:
    """The layout as it is stored; 422 ``DASHBOARD_LAYOUT_INVALID`` (field, reason) for what cannot be a layout. Rights play no role here."""
    if not isinstance(raw, dict):
        raise _bad("layout", "not_an_object")
    if len(json.dumps(raw, default=str)) > MAX_BYTES:
        raise _bad("layout", "too_large")
    if raw.get("v") != 1 or isinstance(raw.get("v"), bool):
        raise _bad("v", "unsupported_version")
    lists: dict[str, list[str]] = {}
    for field, allowed in (("tiles", TILE_KEYS), ("cards", CARD_KEYS)):
        value = raw.get(field)
        if not isinstance(value, list):
            raise _bad(field, "not_a_list")
        if len(value) > MAX_ENTRIES:
            raise _bad(field, "too_many")
        if not all(isinstance(k, str) and _KEY.match(k) for k in value):
            raise _bad(field, "key_format")
        lists[field] = _clean(value, allowed)
    return {"v": 1, "tiles": lists["tiles"], "cards": lists["cards"]}   # other fields are ignored (forward compatible), not stored


def read_stored(raw) -> dict | None:
    """A stored layout as it is shown: ``None`` when there is none or it is of another version (then the next step of the precedence applies); keys that no longer exist are left out."""
    if not isinstance(raw, dict) or raw.get("v") != 1 or isinstance(raw.get("v"), bool):
        return None
    tiles, cards = raw.get("tiles"), raw.get("cards")
    if not isinstance(tiles, list) or not isinstance(cards, list):
        return None
    return {"v": 1, "tiles": _clean(tiles, TILE_KEYS), "cards": _clean(cards, CARD_KEYS)}


async def effective(db: AsyncSession, user) -> dict:
    """The layout that applies to the account, where it comes from (``user``, ``role``, ``global``, ``factory``) and its role key."""
    prefs = await db.get(UserPreferences, user.id)
    own = read_stored(prefs.dashboard_layout) if prefs is not None else None
    if own is not None:
        return {"layout": own, "source": "user", "role": user.role}
    rows = {r.scope: r for r in (await db.scalars(select(DashboardLayoutDefault).where(DashboardLayoutDefault.scope.in_([f"role:{user.role}", "global"])))).all()}
    for scope, source in ((f"role:{user.role}", "role"), ("global", "global")):
        row = rows.get(scope)
        layout = read_stored(row.layout) if row is not None else None
        if layout is not None:
            return {"layout": layout, "source": source, "role": user.role}
    return {"layout": factory(), "source": "factory", "role": user.role}


async def save_own(db: AsyncSession, user_id: uuid.UUID, layout: dict | None) -> None:
    """Stores (or, with ``None``, removes) the own layout. Only this column is written: the theme, the language and the setup flag stay as they are."""
    from sqlalchemy.dialects.postgresql import insert
    stmt = insert(UserPreferences).values(user_id=user_id, theme="system", setup_done=False, dashboard_layout=layout)
    await db.execute(stmt.on_conflict_do_update(index_elements=["user_id"], set_={"dashboard_layout": layout}))


def check_scope(scope: str) -> str:
    if not _SCOPE.match(scope):
        raise _bad("scope", "scope_format")
    return scope


def defaults_version(rows) -> str:
    return edit_version.version_of(defaults=sorted((r.scope, r.layout) for r in rows))
