"""Guarded Change Beta 1.5: operations of OTHER OPNexus installations on the same firewall.

The write lock in gate.py lives in this installation's database: it binds every backend process of ONE installation,
but a second OPNexus (e.g. a test instance managing the same lab firewall) does not see it. The firewall knows every
open Guarded Change operation and, since plugin 0.1.17, which installation armed it. Before a write this installation asks
the firewall (cached for a few seconds) and refuses the write while an operation of ANOTHER installation is open.

* Plugin not installed (404 / no Guarded Change answer): remembered for 5 minutes, writes are not delayed.
* Plugin installed but not answering: the write is NOT blocked (fail-open). The firewall still guards its own
  operation: a foreign write during the window is detected (foreign-change alarm, conflict instead of overwrite).
* An open operation without an installation id (armed by an OPNexus before Beta 1.5) counts as foreign.
"""
import time
import uuid

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.database import side_engine
from app.models.runtime_setting import RuntimeSetting

KEY = "guarded_change.installation_id"
TTL_OPEN, TTL_NONE, TTL_ABSENT, TTL_ERROR = 3.0, 10.0, 300.0, 10.0
INFO_TIMEOUT = 5.0
_cache: dict[str, tuple[float, dict | None]] = {}
_installation: str | None = None


async def installation_id() -> str:
    """Stable id of this OPNexus installation (created once, kept in runtime_settings)."""
    global _installation
    if _installation:
        return _installation
    # Not the request pool: this runs inside a firewall write, and the holder of the global write lock must never wait for a
    # connection that a request waiting for that lock keeps (database.side_engine).
    async with side_engine.connect() as conn:
        await conn.execute(insert(RuntimeSetting).values(key=KEY, value=str(uuid.uuid4()), updated_by="guarded_change")
                           .on_conflict_do_nothing(index_elements=["key"]))
        await conn.commit()
        _installation = str(await conn.scalar(select(RuntimeSetting.value).where(RuntimeSetting.key == KEY)))
    return _installation


def installation_label() -> str:
    import os
    return os.uname().nodename[:80]


def forget(host_id) -> None:
    _cache.pop(str(host_id), None)


async def foreign_operation(host) -> dict | None:
    """The open Guarded Change operation of another installation on this firewall, or None."""
    from app.services import opnsense_client as client
    from app.services.guarded_change import fwapi
    k = str(host.id)
    hit = _cache.get(k)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    try:
        info = await fwapi._get(host, "info", timeout=INFO_TIMEOUT)
    except client.OpnsenseAPIError as e:
        # 404: no Guarded Change plugin. 403: the API user may not read it - this installation cannot see foreign
        # operations on that firewall (documented: grant page-guardedchange-status for the cross-installation lock).
        absent = getattr(e, "status", None) in (403, 404)
        _cache[k] = (time.monotonic() + (TTL_ABSENT if absent else TTL_ERROR), None)
        return None
    except Exception:  # noqa: BLE001 - not answering: never block a write on it (see module doc)
        _cache[k] = (time.monotonic() + TTL_ERROR, None)
        return None
    mine = await installation_id()
    found = None
    for op in info.get("open_operations") or []:
        inst = (op.get("installation") or {}) if isinstance(op, dict) else {}
        if inst.get("id") != mine:
            found = {"op_id": op.get("op_id"), "installation": inst.get("id") or None, "label": inst.get("label") or None,
                     "deadline_ts": op.get("deadline_ts"), "state": op.get("state")}
            break
    _cache[k] = (time.monotonic() + (TTL_OPEN if found else TTL_NONE), found)
    return found


def message(host_name: str, found: dict) -> str:
    from datetime import datetime, timezone
    who = found.get("label") or found.get("installation") or "unbekannt (OPNexus vor Beta 1.5)"
    until = ""
    if found.get("deadline_ts"):
        until = ", Frist bis " + datetime.fromtimestamp(float(found["deadline_ts"]), timezone.utc).strftime("%H:%M:%S UTC")
    return (f"Guarded Change: Auf {host_name} läuft ein Vorgang einer anderen OPNexus-Installation ({who}{until}). "
            f"Schreibzugriffe dieser Installation sind bis zum Ende des Vorgangs gesperrt.")
