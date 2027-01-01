"""What the log of a plugin action says, and what of it may be kept (1.47, B-4).

`GET core/firmware/upgradestatus` answers the log of the LAST firmware action of the firewall (one shared file for checks, updates and plugin actions).
After a plugin action it is the only place that says WHY something did not work: the API answers "ok" even when the script did nothing.

* ``classify``: fixed patterns turn the log into a short code (core_outdated, not_found, already_in_state, other). The patterns come from the firmware
  scripts of opnsense/core (UNCHECKED live: the texts differ a little between releases; an unknown text is "other", never a guess).
* ``reboot_marker``: the log carries ``***REBOOT***`` when the firewall wants a restart. OPNexus never restarts a firewall from here; it says so.
* ``excerpt``: what is stored. NEVER the raw log: it can name the address of the package mirror, and with a business subscription the key stands in the
  path. Kept are the last ``MAX_LINES`` lines, every address replaced by ``<url>``, every long hex or base64-like piece by ``<redacted>``, the secrets of
  the firewall itself removed (the same sanitiser as the firmware log, ``firmware_log_service.sanitize``), each line cut.
"""
from __future__ import annotations

import re

from app.services import firmware_log_service

MAX_LINES = 20
MAX_LINE_CHARS = 200
MAX_EXCERPT_CHARS = 4000

_URL = re.compile(r"(?<![A-Za-z0-9+.\-])([0-9+.\-]*)([A-Za-z][A-Za-z0-9+.\-]*://\S+)")       # tried only where a word starts; group 1 stays
_LONG = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")

_NOT_FOUND = ("no packages available to install matching", "no packages matching", "unable to find", "no such package", "package not found")
_ALREADY = ("already installed", "is not installed", "no packages installed matching", "already locked", "is not locked")


def classify(log: str) -> str:
    """core_outdated | not_found | already_in_state | other (an unknown text is "other", never a guess)."""
    text = (log or "").lower()
    if "installation out of date" in text or ("out of date" in text and "update to" in text):
        return "core_outdated"
    if any(p in text for p in _NOT_FOUND):
        return "not_found"
    if any(p in text for p in _ALREADY):
        return "already_in_state"
    return "other"


def reboot_marker(log: str) -> bool:
    return "***reboot***" in (log or "").lower()


def mentions(log: str, plugin: str) -> bool:
    """The log names the package (so it is the log of THIS action, not an older one that still stands in the file)."""
    return bool(plugin) and plugin.lower() in (log or "").lower()


def excerpt(log: str, known_secrets: tuple[str, ...] = ()) -> list[str]:
    """The last lines of the log with every address and long token removed. A list of text lines, at most ``MAX_LINES``, at most ``MAX_EXCERPT_CHARS`` in all."""
    text, _ = firmware_log_service.sanitize(log if isinstance(log, str) else "", known_secrets)
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
    out: list[str] = []
    for line in lines[-MAX_LINES:]:
        line = _URL.sub(r"\1<url>", line)
        line = _LONG.sub("<redacted>", line)
        if firmware_log_service.leftover(line, known_secrets):
            line = firmware_log_service.REMOVED_LINE
        out.append(line[:MAX_LINE_CHARS])
    while sum(len(x) for x in out) > MAX_EXCERPT_CHARS and out:
        out.pop(0)
    return out
