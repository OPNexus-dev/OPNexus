"""Is the object a FIRST deploy would create on a firewall there already? (RV30, audit finding 5)

A firewall that already holds the same port forward, 1:1 NAT entry, outbound NAT rule, hierarchy rule or alias (made by hand, or by an earlier tool) used to be
shown as "Create" and was written a second time (an alias with the same name even ended in an error row). The blueprint preview already knew the answer
(``blueprint_preview._against_firewall``: create / link / conflict, from the live read of the firewall and ``adopt_link_service.diff_fields``); this module is that
judgement, taken out of it, plus the two things the plain deploy needs:

  * ``twins``  (read only; the hint next to a preview, a separate call like the overlap hint so the preview token stays independent)
  * ``link_or_refuse``  (in front of the push of ``checked_deploy``): a host WITHOUT a deployment row that holds an exactly equal object gets that object LINKED
    (``object_adopt_service.adopt(link_to=...)``, nothing is written to the firewall), a host whose object the firewall would reject is refused with a named
    sentence, before anything is written to any firewall. A host WITH a deployment row is never looked at: the deploy of an object that is rolled out already works
    exactly as before.

``judge`` is pure (rows in, verdict out). ``strict`` (the blueprint) calls every object of the same name a conflict; the plain deploy only refuses what the
firewall itself would refuse (a second alias of the same name, a hierarchy rule of the same description that has no link path), a NAT entry with other content
stays a "create": descriptions of NAT entries are not unique.
"""
import asyncio
import logging

from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import adopt_link_service, object_adopt_service, rule_adopt_service, variables_service
from app.services.adopt_common import HostAlreadyHasObject, LinkTargetBusy, LinkTargetChanged, LinkTargetNotFound, NotAdoptable, NotFoundOnHost, clean

logger = logging.getLogger(__name__)

HIERARCHY_RULE = "hierarchy_rule"      # the name of the kind in ``checked_deploy`` (the blueprint says "policy_hierarchy_rule": both mean the same)
HIERARCHY_KINDS = frozenset({HIERARCHY_RULE, "policy_hierarchy_rule"})
TWIN_KINDS = ("alias", "port_forward", "one_to_one", "outbound_nat", HIERARCHY_RULE)
CREATE, LINK, CONFLICT, UNKNOWN = "create", "link", "conflict", "unknown"
REFUSAL = {"exists_live": ErrorCode.FIREWALL_TWIN_EXISTS, "differs": ErrorCode.FIREWALL_TWIN_DIFFERS, "system_alias": ErrorCode.FIREWALL_TWIN_SYSTEM,
           "ambiguous": ErrorCode.FIREWALL_TWIN_AMBIGUOUS}


def judge(kind: str, entity, host: OpnsenseHost, rows: list[dict], *, strict: bool = False) -> dict:
    """``{"state": "create"}``, ``{"state": "link", "live_uuid"}`` or ``{"state": "conflict", "code", "params"[, "diff"]}`` for ``entity`` against the firewall's ``rows`` of
    its kind (what ``object_adopt_service.KINDS[kind].fetch`` / ``rule_adopt_service._live_rows`` read)."""
    if kind in HIERARCHY_KINDS:
        description = variables_service.resolve({"description": entity.description}, host)["description"]      # what a deploy would write there
        found = [r for r in rows if not r.get("is_automatic") and clean(r.get("description")) == clean(description)]
        if found:      # no link path exists for a hierarchy rule: a rule of the same description is never silently duplicated
            return {"state": CONFLICT, "code": "exists_live", "params": {"name": description}}
        return {"state": CREATE}
    adopt = object_adopt_service.KINDS[kind]
    wanted = adopt_link_service._norm(getattr(entity, adopt.identity))  # noqa: SLF001
    candidates = [(row, adopt.build(row)) for row in rows]
    candidates = [(row, values) for row, values in candidates if adopt_link_service._norm(values[adopt.identity]) == wanted]  # noqa: SLF001
    if kind == "alias":
        if [row for row, _ in candidates if object_adopt_service._alias_is_system(row)]:  # noqa: SLF001
            return {"state": CONFLICT, "code": "system_alias", "params": {"name": entity.name}}
    if not candidates:
        return {"state": CREATE}
    name = str(getattr(entity, adopt.identity))
    if len(candidates) > 1:
        if kind == "alias" or strict:
            return {"state": CONFLICT, "code": "ambiguous", "params": {"name": name, "count": len(candidates)}}
        return {"state": CREATE}
    row, values = candidates[0]
    diff = adopt_link_service.diff_fields(entity, values, host)
    if diff:
        if kind == "alias" or strict:      # the firewall refuses a second alias of the same name; the blueprint never overwrites
            return {"state": CONFLICT, "code": "differs", "params": {"name": name, "fields": [d["field"] for d in diff]}, "diff": diff}
        return {"state": CREATE}
    return {"state": LINK, "live_uuid": clean(row.get("uuid"))}


async def read(host: OpnsenseHost, kind: str) -> list[dict]:
    if kind in HIERARCHY_KINDS:
        return await rule_adopt_service._live_rows(host)  # noqa: SLF001
    return await object_adopt_service.KINDS[kind].fetch(host)


def _has_deployment(entity, host: OpnsenseHost) -> bool:
    return any(d.host_id == host.id for d in entity.deployments)


async def _verdicts(kind: str, entity, hosts: list[OpnsenseHost]) -> dict:
    """host id -> verdict for the hosts that have no deployment row of this object; one read per host, all at once; a firewall that cannot be read is "unknown"
    (never a block: the deploy goes on as it always did)."""
    fresh = [h for h in hosts if not _has_deployment(entity, h)]

    async def one(host: OpnsenseHost) -> dict:
        try:
            return judge(kind, entity, host, await read(host, kind))
        except Exception as exc:  # noqa: BLE001 - a hint, never a reason for a failed preview or deploy
            logger.info("twin check of %s on %s failed: %s", kind, host.name, type(exc).__name__)
            return {"state": UNKNOWN}

    return {h.id: v for h, v in zip(fresh, await asyncio.gather(*(one(h) for h in fresh)))}


async def twins(kind: str, entity, hosts: list[OpnsenseHost]) -> list[dict]:
    """The hint next to a preview: one entry per firewall without a deployment row whose object is there already (or whose same-named object the firewall would
    refuse): ``{host_id, host_name, state: link | conflict, code, params}``. Reads the firewalls, writes nothing."""
    out = []
    for host_id, verdict in (await _verdicts(kind, entity, hosts)).items():
        if verdict["state"] in (LINK, CONFLICT):
            host = next(h for h in hosts if h.id == host_id)
            out.append({"host_id": str(host_id), "host_name": host.name, "state": verdict["state"], "code": verdict.get("code"), "params": verdict.get("params") or {}})
    return out


async def link_or_refuse(db: AsyncSession, kind: str, entity, hosts: list[OpnsenseHost]) -> list[OpnsenseHost]:
    """In front of the push: the hosts that still need one. A host that holds an exactly equal object is LINKED (written nowhere); a conflict refuses the whole deploy
    (409 ``FIREWALL_TWIN_EXISTS`` / ``_DIFFERS`` / ``_SYSTEM`` / ``_AMBIGUOUS``) before any host is touched."""
    if kind not in TWIN_KINDS:
        return hosts
    verdicts = await _verdicts(kind, entity, hosts)
    for host in hosts:
        found = verdicts.get(host.id) or {}
        if found.get("state") == CONFLICT:
            params = found.get("params") or {}
            raise api_error(409, REFUSAL[found["code"]], host=host.name, name=str(params.get("name") or ""), count=params.get("count", 0),
                            fields=", ".join(params.get("fields") or []))
    push = []
    for host in hosts:
        found = verdicts.get(host.id) or {}
        if found.get("state") != LINK:
            push.append(host)
            continue
        try:
            await object_adopt_service.adopt(db, kind, host, found["live_uuid"], link_to=entity.id)
        except (NotAdoptable, NotFoundOnHost, LinkTargetBusy, LinkTargetChanged, LinkTargetNotFound, HostAlreadyHasObject) as exc:      # never fall back to a second copy: say why it is not linked
            raise api_error(409, ErrorCode.FIREWALL_TWIN_NOT_LINKABLE, host=host.name, reason=(", ".join(exc.reasons) if isinstance(exc, NotAdoptable) else type(exc).__name__)[:80],
                            name=str(getattr(entity, object_adopt_service.KINDS[kind].identity, ""))) from exc
    return push
