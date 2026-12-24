"""1.47 A-2: fields of the OPNsense config.xml that change by themselves ("noise"), and the filter that removes them from an area diff.

The nightly baseline alarm (A-4) compares the newest backup with the approved baseline through :func:`config_sections.diff_sections`. What it must report
are real changes; a stamp that ticks whenever a model is saved is not one. This module holds the evidence-based list (:data:`NOISE`) and
:func:`filter_diff`, which takes the result of ``diff_sections`` and returns the same structure without the noise plus a counter ``suppressed``.

Rules the list obeys
--------------------
* Too narrow beats too wide. An entry is only added when the measurement shows the value is nothing but a clock reading or a counter, and a
  match additionally has to look like one (the *check*): a stamp that becomes text, or appears or disappears, stays visible.
* Rules, NAT, aliases, users, certificates and interfaces (:data:`NEVER_NOISE`) never lose a *value*. The only thing that may be dropped there is a
  timestamp attribute (kind ``attribute`` with the check ``epoch``), which carries no configuration.
* A path is data from an untrusted firewall (the key of an item sits inside ``[...]``). Keys are removed before matching, and a path that still has a
  bracket afterwards is never noise.

Measurement (2026-12-18, read-only): 87 pairs of consecutive backups of test-fw-1/-2/-3 (29 pairs each, 30 backups each, 2026-12-16 .. 2026-12-18),
compared per area with ``diff_sections``. The series come from test runs, so every pair contains a deliberate change: there is no quiet night in it.
Everything that is not a stamp in these pairs was a hand change (rules, aliases, relays, users, DNS hosts ...) and is therefore not on the list.
What is *not* measured (so not on the list): ACME renewal (no certificate was renewed in the period), ``@version`` bumps after a firmware update
(none in the period), counters of plugin models that do not exist on the test firewalls. They belong to the extra measurement proposed in the A-2 report.

Not in the list because it is already gone before the diff: the ``<revision>`` block (user, API token, time of the last change), removed by
``backup_diff_service.parse_redacted``.

Pure functions, standard library only.
"""
import copy
import re
from dataclasses import dataclass

from app.services.config_sections import SECTIONS

# Areas where a value can be a real decision: nothing but a timestamp attribute may ever be listed for them.
NEVER_NOISE = frozenset({"rules", "nat", "aliases", "users", "certs", "interfaces"})


@dataclass(frozen=True)
class Noise:
    section: str       # area name, or "*" for any area
    pattern: str       # path with "*" (one element) and "**" (any number of elements); item keys are not part of it
    kind: str          # "attribute" (last element is @name), "leaf" (a single value) or "subtree" (the node and everything below it)
    reason: str        # why this changes by itself (short, English)
    evidence: str      # the measured numbers behind it
    check: str = ""    # "epoch": before and after must both look like a Unix time; "": no value check
    changes: tuple = ("changed",)  # which kinds of change may be dropped


NOISE: tuple[Noise, ...] = (
    Noise(
        "*", "*/**/@persisted_at", "attribute",
        "OPNsense rewrites this save stamp (a Unix time) of a model whenever the model is saved, also when the saved content ends up the same.",
        "3 test firewalls: changed in 79 of 87 consecutive pairs (112 changes, 15 different models); in 11 of the 112 nothing else below the same "
        "model differed (a change that was undone); in all other 101 a real content change of the same model came with it and stays visible.",
        check="epoch",
    ),
)

_KEY = re.compile(r"\[[^\]]*\]")
_EPOCH = re.compile(r"1\d{9}(\.\d{1,9})?")


def _segments(path: str):
    """The path without item keys as a list of names, or None when it cannot be trusted (a bracket is left over)."""
    plain = _KEY.sub("", path)
    if "[" in plain or "]" in plain:
        return None
    return [s for s in plain.split("/") if s]


def _match(pattern: list, parts: list) -> bool:
    if not pattern:
        return not parts
    head = pattern[0]
    if head == "**":
        return any(_match(pattern[1:], parts[i:]) for i in range(len(parts) + 1))
    if not parts:
        return False
    return (head == "*" or head == parts[0]) and _match(pattern[1:], parts[1:])


def _check(entry: Noise, before, after) -> bool:
    if entry.check == "epoch":
        return all(isinstance(v, str) and _EPOCH.fullmatch(v) for v in (before, after))
    return True


def is_noise(section: str, path: str, change: str = "changed", before=None, after=None) -> bool:
    """True when this entry of a diff is on the noise list. ``change`` is ``changed``, ``added``, ``removed`` or ``reordered``; ``before`` and ``after``
    are the values of a ``changed`` entry. An entry whose list line has a value check is never noise without values (strict)."""
    parts = _segments(path)
    if not parts:
        return False
    for entry in NOISE:
        if entry.section not in ("*", section) or change not in entry.changes:
            continue
        if section in NEVER_NOISE and not (entry.kind == "attribute" and entry.check == "epoch"):
            continue
        if entry.kind == "attribute" and not path.rsplit("/", 1)[-1].startswith("@"):
            continue
        pattern = entry.pattern.split("/")
        if entry.kind == "subtree":
            pattern = pattern + ["**"]
        if _match(pattern, parts) and _check(entry, before, after):
            return True
    return False


def filter_diff(diff: dict) -> dict:
    """The result of ``diff_sections`` without the noise. Same structure (``identical``, ``sections``, ``unknown``); every remaining area has a
    ``suppressed`` count and the top level a ``suppressed`` dict ``{area: n}`` that also lists areas that became empty. The input is not changed.
    An area the diff had to cut (``truncated``) stays, flagged: the cut may have removed real entries, so it is never reported as clean."""
    sections: dict = {}
    suppressed: dict = {}
    for area, sec in diff.get("sections", {}).items():
        out = {"changed": [], "added": [], "removed": [], "reordered": [], "truncated": bool(sec.get("truncated")), "suppressed": 0}
        for kind in ("changed", "added", "removed"):
            for entry in sec.get(kind, []):
                if is_noise(area, entry["path"], kind, entry.get("before"), entry.get("after")):
                    out["suppressed"] += 1
                else:
                    out[kind].append(copy.deepcopy(entry))
        for path in sec.get("reordered", []):
            if is_noise(area, path, "reordered"):
                out["suppressed"] += 1
            else:
                out["reordered"].append(path)
        if out["suppressed"]:
            suppressed[area] = out["suppressed"]
        if out["truncated"] or any(out[k] for k in ("changed", "added", "removed", "reordered")):
            sections[area] = out
    order = {name: i for i, name in enumerate(SECTIONS)}
    return {
        "identical": not sections,
        "sections": sections,
        "unknown": list(diff.get("unknown", [])),
        "suppressed": dict(sorted(suppressed.items(), key=lambda kv: order.get(kv[0], len(order)))),
    }
