"""The health check after a runtime tunable was applied, and the way back when it shows damage (1.47, B-5; docs/PLAN-1.47-DESIGN-B5.md 3.2).

A wrong runtime tunable can disturb the API OPNexus reaches the firewall by (kernel TLS corrupts the large answers; ``opnsense_client`` knows that failure as a broken
HTTP answer). The network change flow has no automatic rollback on purpose (``network_change_service``), so this is the ONE exception, and it is narrow:

* only a change of a tunable of type ``w`` (acts at once). A boot tunable acts after a reboot, nothing can be checked now,
* only on PROVEN damage: the small read (``core/tunables/searchItem``) or the large one (the config.xml download, ``core/backup/download/this``: the big answer is
  what a broken connection corrupts) fails, twice in a row (one retry after a short pause: a single dropped packet is no proof),
* what is taken back is exactly what this change wrote, and the check is run again.

If the way back does not work either (the API is gone) nothing more can be done through the API: the entry of the change history says ``revert_failed``, the alarm
``setting_api_damaged`` goes to every channel, and the answer carries the way back through the firewall's console. OPNexus never restarts a firewall.

The config.xml that proves health is stored as the "after" backup, so the settings matrix and the baselines see the new state at once.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

from app.models.host import OpnsenseHost
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError

logger = logging.getLogger(__name__)

ATTEMPT_SECONDS = 15.0        # one look (both reads) must end in this time; two looks make the 30 seconds of the design
RETRY_PAUSE_SECONDS = 1.0


@dataclass
class Health:
    ok: bool
    backup: bytes | None = None          # the config.xml that was read (only when ok)
    reason: str = ""                     # the kind of failure, never a message of the firewall


async def _look(host: OpnsenseHost) -> bytes:
    await opnsense_client.search_network_objects(host, "tunable")
    data = await opnsense_client.download_backup(host)
    if not data or not data.lstrip().startswith(b"<"):
        raise OpnsenseAPIError("backup is not a configuration file")
    return data


async def check(host: OpnsenseHost) -> Health:
    """The small and the large read, once more after a pause when either fails."""
    reason = ""
    for attempt in range(2):
        if attempt:
            await asyncio.sleep(RETRY_PAUSE_SECONDS)
        try:
            return Health(True, await asyncio.wait_for(_look(host), ATTEMPT_SECONDS))
        except asyncio.TimeoutError:
            reason = "timeout"
        except OpnsenseAPIError as exc:
            reason = type(exc).__name__
        except Exception as exc:  # noqa: BLE001 - anything that is not an answer of the firewall is a failed look, never a crash of the change flow
            logger.warning("Health check of %s failed unexpectedly (%s)", host.name, type(exc).__name__)
            reason = type(exc).__name__
    return Health(False, None, reason)


def counter_of(action: str, uuid: str | None, new_uuid: str | None, before: dict, sent: dict) -> tuple[str, str | None, dict]:
    """What takes back one tunable change: ``(action, uuid, fields)`` to hand to ``opnsense_client.write_network_item``. add -> delete the row it made,
    set -> the old values of the fields that were sent, del -> add the row again with its old values."""
    if action == "add":
        return "del", new_uuid, {}
    if action == "set":
        return "set", uuid, {k: before.get(k, "") for k in sent}
    return "add", None, {k: before[k] for k in ("tunable", "value", "descr") if k in before}


def console_way_back(name: str, before: dict, action: str) -> dict:
    """The parameters of the text that tells a person at the console what to do: the row to delete (or the value to put back)."""
    return {"name": name, "old": (before.get("value") if action in ("set", "del") else None) or ""}
