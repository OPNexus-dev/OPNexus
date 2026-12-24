"""Protection rules for the system tunables (sysctl) a person changes through OPNexus (1.47, B-5; docs/PLAN-1.47-DESIGN-B5.md 3.1).

A tunable can change how the whole system behaves, and a wrong one can stop the API OPNexus reaches the firewall by (the kernel-TLS case: ``kern.ipc.tls.enable``
corrupts large API answers). So a tunable change is judged by more than "it is risky":

* names that are never written (routing off, CARP off, ``kern.securelevel``): a BLOCK,
* ``kern.ipc.tls.enable`` may only be written as ``0`` and its ``0`` row is never removed: a BLOCK (the lines OPNexus itself advises on a broken API),
* areas where a wrong value can slow down, cut off or crash the firewall: a risk with its own acknowledgement,
* boot-time tunables (type ``t`` in the firewall's own list; a name the list does not know counts as boot): the value acts only after a reboot, OPNexus never
  reboots and cannot check the effect: a risk, with a second one in a risky area,
* an integer tunable takes an integer (422 with the field ``value``),
* the tunables API exists from OPNsense 25.1: a firewall without it is a BLOCK.

The lists are judgement, not a protocol: they are in this one file so a review can read them in one place. Pure functions plus ONE read (the firewall's own list,
``read``); the flow (``network_change_service``) puts the answer into the context of ``assess``.
"""
from __future__ import annotations

import re

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import opnsense_client
from app.services.network_kinds_core import risk
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError

KTLS = "kern.ipc.tls.enable"
# Never written: a wrong value stops the firewall from forwarding, switches CARP off in a pair or can stop further changes.
BLOCKED = frozenset({"net.inet.ip.forwarding", "net.inet6.ip6.forwarding", "kern.securelevel", "net.inet.carp.allow"})
# Areas (name prefixes) where a wrong value can slow down, cut off or crash the firewall.
RISKY_PREFIXES = ("kern.ipc.", "net.inet.tcp.", "net.inet.carp.", "net.pf.", "net.link.", "net.isr.", "dev.netmap.", "hw.", "vm.", "vfs.", "kern.maxfiles")
_INTEGER = re.compile(r"-?[0-9]+")


def names_of(before: dict, after: dict, action: str) -> set[str]:
    """The tunable names a change touches: the one it holds now and the one it will hold."""
    names = {before.get("tunable") or ""}
    if action != "del":
        names.add(after.get("tunable") or "")
    return {n for n in names if n}


def area_of(name: str) -> str | None:
    """The risky area (the matching prefix) a tunable name is in, or None."""
    return next((prefix for prefix in RISKY_PREFIXES if name.startswith(prefix)), None)


def is_integer(value) -> bool:
    return bool(_INTEGER.fullmatch(str(value or "").strip()))


async def read(host: OpnsenseHost) -> dict:
    """The firewall's own list of tunables, once: ``{"status": "ok" | "api_missing" | "forbidden", "rows": {name: row}}``. A row of the firewall's own (its id is a UUID)
    wins over the built-in row of the same name. Any other failure is raised (the flow answers 502)."""
    try:
        rows = await opnsense_client.search_network_objects(host, "tunable")
    except OpnsenseForbiddenError:
        return {"status": "forbidden", "rows": {}}
    except OpnsenseAPIError as exc:
        if getattr(exc, "status", None) == 404 or " 404 " in f" {exc} ":
            return {"status": "api_missing", "rows": {}}
        raise
    by_name: dict[str, dict] = {}
    for row in rows:
        name = str(row.get("tunable") or "")
        if not name:
            continue
        own = "-" in str(row.get("uuid") or "")
        if name not in by_name or own:
            by_name[name] = {**row, "_own": own}
    return {"status": "ok", "rows": by_name}


def type_of(context: dict, name: str) -> str | None:
    """``w`` (runtime), ``t`` (boot) as the firewall's list says, None when the list does not hold the name or could not be read."""
    row = (context.get("tunables") or {}).get("rows", {}).get(name)
    value = str((row or {}).get("type") or "").strip().lower()
    return value if value in ("w", "t") else None


def is_boot(context: dict, name: str) -> bool:
    """A tunable that acts only after a reboot: type ``t``, and a name the firewall does not list (unknown counts as boot: that is the cautious reading)."""
    return type_of(context, name) != "w"


def check_value(action: str, fields: dict, before: dict, context: dict) -> None:
    """422 ``NETWORK_FIELD_INVALID`` (field ``value``) when the default or the current value of the tunable is an integer and the new one is not."""
    if action == "del" or "value" not in fields:
        return
    name = fields.get("tunable") or before.get("tunable") or ""
    row = (context.get("tunables") or {}).get("rows", {}).get(name) or {}
    known = [v for v in (row.get("default_value"), before.get("value")) if str(v or "").strip() != ""]
    if any(is_integer(v) for v in known) and not is_integer(fields["value"]):
        raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field="value")


def ktls_blocks(action: str, before: dict, after: dict) -> bool:
    """True when the change would write ``kern.ipc.tls.enable`` as anything but 0 or take its 0 row away. Also the answer to "can this be taken back": the way back of a
    roll-out of this setting would remove the row (it was added) or write the old value (not 0), so it never can."""
    after_name, after_value = (after.get("tunable") or ""), str(after.get("value") or "").strip()
    writes_other = action != "del" and after_name == KTLS and after_value != "0"
    drops_zero = before.get("tunable") == KTLS and str(before.get("value") or "").strip() == "0" and (
        action == "del" or after_name != KTLS or after_value != "0")
    return writes_other or drops_zero


def assess(host_name: str, action: str, before: dict, after: dict, context: dict, risks: list, warnings: list, blocks: list) -> None:
    """The checks of a tunable change, appended to the three lists (after the general ``tunable_change`` risk)."""
    state = context.get("tunables") or {}
    status = state.get("status")
    if status == "api_missing":
        blocks.append(risk("tunable_api_missing", host=host_name))
        return
    names = sorted(names_of(before, after, action))
    for name in names:
        if name in BLOCKED:
            blocks.append(risk("tunable_blocked", name=name))
    # kern.ipc.tls.enable: only "0" is written, and the "0" row stays (a row that says anything else may go, it protects nothing)
    if ktls_blocks(action, before, after):
        blocks.append(risk("tunable_ktls_protects_api"))
    for name in names:
        area = area_of(name)
        if area:
            risks.append(risk("tunable_risky_area", name=name, area=area))
        if is_boot(context, name):
            risks.append(risk("tunable_boot_after_reboot", name=name))
            if area:
                risks.append(risk("tunable_boot_risky", area=area))
        if status == "ok" and name not in state.get("rows", {}):
            warnings.append(risk("tunable_unknown_name", host=host_name, name=name))
