"""Assigning categories to a central rule or alias (1.47, B-1b): resolving the ids of a request and writing them onto the object.

``category_ids`` of a request: ``None`` = OPNexus does not manage the categories of this object (the field is never sent to a firewall, categories set by
hand there stay), a list - also an empty one, "none" - = OPNexus owns the field. Only the database changes here; what reaches a firewall is decided by the
deploy (services/category_wire.py)."""
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.category import FirewallCategory


async def resolve(db: AsyncSession, ids: list[uuid.UUID] | None) -> list[FirewallCategory] | None:
    """The categories behind ``ids`` (each once, by name); ``None`` stays ``None``. An id that does not exist is a 400."""
    if ids is None:
        return None
    wanted = list(dict.fromkeys(ids))
    rows = list((await db.scalars(select(FirewallCategory).where(FirewallCategory.id.in_(wanted)))).all()) if wanted else []
    if len(rows) != len(wanted):
        raise api_error(400, ErrorCode.CATEGORY_NOT_FOUND)
    return sorted(rows, key=lambda c: c.name.lower())


def assign(entity, categories: list[FirewallCategory] | None) -> None:
    """Set the categories of a rule or alias; ``None`` = not managed (the assignment is dropped with it)."""
    entity.categories_managed = categories is not None
    entity.categories = list(categories or [])


def read_fields(entity) -> dict:
    return {"categories_managed": bool(entity.categories_managed), "category_ids": [c.id for c in entity.categories]}
