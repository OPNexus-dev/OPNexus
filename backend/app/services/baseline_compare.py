"""1.47 A-4: the comparison of the configuration baseline with the newest backup of a firewall. A pure function: two files and a key in, a result out,
no database, no firewall, no clock.

What it does, in this order
---------------------------
1. ``config_sections.diff_sections`` per area (users, rules, ...), with a **fixed salt** derived from the key of the installation. The marks that stand
   for secrets (``‹0123456789ab›``) are salted hashes; with a random salt per run the mark of an unchanged secret would be different every night, and
   so would the fingerprint below. With the fixed key the same change has the same fingerprint every night (and neither value nor mark is ever stored).
2. ``config_noise.filter_diff``: the stamps OPNsense rewrites by itself are counted (``suppressed``), not reported.
   So are a mere renumbering of a list and an alias content that holds the same entries in another order (``alias_content``): neither changes anything.
3. **Re-created objects:** a removed and an added item of the same list with equal content (the identifier ``uuid`` is not part of the content) are one
   ``rekeyed`` entry (level low, shown, never alarming). Without this a rule that was deleted and created again would stay "removed plus added" for good.
4. Level per entry (``baseline_severity``), level per area, an optional marker ``expected(area, kind, entry)`` for what OPNexus rolled out itself (such an
   entry is listed but counts for nothing), and a **fingerprint per area**: HMAC over the entries that count, 16 hex digits. An area that had to be cut at
   the entry limit adds the complete text of the area of the newest backup (without the stamps), so a change behind the cut still changes the fingerprint.

``compare`` returns everything including the values (for the page, on request, with a random per-request salt that the caller may pass instead of the
key). ``summarize`` is what the service STORES: per area counts, level, fingerprint and at most three generalised paths (item keys removed:
``system/user/disabled``, never ``system/user[anna]/...``): no value, no mark, no name.

Pure functions; the XML is parsed by ``backup_diff_service.parse_redacted`` (defusedxml, secrets replaced).
"""
import hashlib
import hmac
import json
import re

from app.services import alias_content
from app.services import baseline_severity as sev
from app.services import config_noise, config_sections as cs
from app.services.backup_diff_service import parse_redacted

KINDS = ("changed", "added", "removed", "reordered")
MAX_STORED_PATHS = 3
_FP_LENGTH = 16
_NAME = re.compile(r"[A-Za-z0-9_.@:-]{1,80}")
_STAMP = re.compile(r'\s+persisted_at="[^"]*"')
_LIST_KEY = re.compile(r"\[[^\]]*\]$")
_TRUNCATION_MARK = "…"


def salt_for(key: bytes) -> bytes:
    """The fixed salt of the secret marks: derived, so the key itself never touches the parser."""
    return hmac.new(key, b"opnexus/baseline/marks", hashlib.sha256).digest()[:16]


def _fp(key: bytes, payload) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(key, raw, hashlib.sha256).hexdigest()[:_FP_LENGTH]


def _entry_id(area: str, kind: str, path: str) -> str:
    """A stable name of an entry for the page and for the action that comes later; only ever in an answer, never stored."""
    return hashlib.sha256(f"{area}\0{kind}\0{path}".encode("utf-8")).hexdigest()[:12]


def generalise(path: str) -> str | None:
    """The path without item keys, or None when it cannot be trusted (a bracket is left over, an element name outside the plain set, too long).
    The element names come from a firewall: nothing else than names of this kind is ever stored."""
    plain = re.sub(r"\[[^\]]*\]", "", path)
    if "[" in plain or "]" in plain:
        return None
    parts = [p for p in plain.split("/") if p]
    if not parts or len(plain) > 160 or not all(_NAME.fullmatch(p) for p in parts):
        return None
    return "/".join(parts)


# ── re-created objects ──────────────────────────────────────────────────────────────────────────────────────────

def _comparable(value):
    """The content of an item without its identifier, or None when it cannot be compared (a single value, empty, or cut by the leaf limit)."""
    if not isinstance(value, dict) or not value or _TRUNCATION_MARK in value:
        return None
    return {k: v for k, v in value.items() if k != "uuid"}


_SEQUENCE_PATH = re.compile(r"^(?P<list>.*)\[(?P<key>[^\]]+)\]/sequence$")


def _renumbered(filtered: dict, baseline_xml, newest_xml, salt: bytes) -> set[tuple[str, str]]:
    """RV3-B2: ``(area, path)`` of the ``sequence`` changes of rules (filter rules, port forwards, 1:1 NAT ...) that are only a renumbering: the items that are in both
    files keep their order among each other. OPNsense itself does it (a rule moved to the top: the others become 1 -> 51, 11 -> 101, and the numbers stay so after
    that rule is deleted again). Such a change is counted as suppressed like a stamp, never reported. As soon as the order of the common items of a list differs, every
    sequence change of that list stays (a real reordering)."""
    found = {(area, e["path"]): _SEQUENCE_PATH.match(e["path"]) for area, source in filtered["sections"].items() if area in ("rules", "nat")
             for e in source["changed"] if _SEQUENCE_PATH.match(e["path"])}
    if not found:
        return set()
    old, new = cs.item_sequences(baseline_xml, salt), cs.item_sequences(newest_xml, salt)
    verdict: dict[str, bool] = {}

    def keeps_order(name: str) -> bool:
        if name not in verdict:
            before, after = old.get(name, {}), new.get(name, {})
            common = [k for k in before if k in after]
            verdict[name] = bool(common) and sorted(common, key=lambda k: before[k]) == sorted(common, key=lambda k: after[k])
        return verdict[name]

    return {hit for hit, match in found.items() if keeps_order(re.sub(r"\[[^\]]*\]", "", match["list"]))}


_BOOKKEEPING_PATH = re.compile(r"(?:\]|/rule)/(?:audit|created|updated)(?:\[[^\]]*\])?(?:/|$)")


_ALIAS_CONTENT = re.compile(r"OPNsense/Firewall/Alias/aliases/alias(\[[^\]]*\])?/content")


def _resorted(filtered: dict) -> set[tuple[str, str]]:
    """The changed entries that are an alias content with the same entries in another order. The order has no meaning (``alias_content``), so such a change
    is counted as suppressed like a stamp, never reported."""
    return {("aliases", e["path"]) for e in filtered["sections"].get("aliases", {}).get("changed", [])
            if _ALIAS_CONTENT.fullmatch(e["path"]) and alias_content.same(e.get("before"), e.get("after"))}


def _is_bookkeeping(area: str, path: str) -> bool:
    """RV3-V8: the change stamp OPNsense writes into a rule / port forward / 1:1 NAT when someone saves it (``updated`` / ``created`` with user, time and the text of the
    change; ``audit`` in the model based lists) is bookkeeping of the item, never a deviation of its own. Only the nodes directly below an item of the rules and the NAT areas."""
    return area in ("rules", "nat") and _BOOKKEEPING_PATH.search(path) is not None


def _merge_rekeyed(sec: dict) -> list[dict]:
    """Moves an added item and a removed item of one list with equal content out of ``added`` / ``removed``; returns them as ``rekeyed`` entries."""
    pool: dict[tuple, list[dict]] = {}
    for entry in sec["removed"]:
        content = _comparable(entry.get("value"))
        if content is not None and _LIST_KEY.search(entry["path"]):
            pool.setdefault((_LIST_KEY.sub("", entry["path"]), json.dumps(content, sort_keys=True)), []).append(entry)
    rekeyed, used_removed, used_added = [], set(), set()
    for entry in sec["added"]:
        content = _comparable(entry.get("value"))
        if content is None or not _LIST_KEY.search(entry["path"]):
            continue
        bucket = pool.get((_LIST_KEY.sub("", entry["path"]), json.dumps(content, sort_keys=True)))
        if bucket:
            old = bucket.pop(0)
            used_removed.add(id(old))
            used_added.add(id(entry))
            rekeyed.append({"path": entry["path"], "was": old["path"]})
    sec["removed"] = [e for e in sec["removed"] if id(e) not in used_removed]
    sec["added"] = [e for e in sec["added"] if id(e) not in used_added]
    return rekeyed


# ── the comparison ──────────────────────────────────────────────────────────────────────────────────────────────

def compare(baseline_xml, newest_xml, key: bytes, expected=None, salt: bytes | None = None) -> dict:
    """``{"clean": bool, "sections": {area: section}, "unknown": [...], "suppressed": {area: n}}``.

    A section: ``{"severity", "reason", "counts": {changed, added, removed, reordered, rekeyed, expected}, "changed": [entry], "added": [...], "removed": [...],
    "reordered": [...], "rekeyed": [{"path", "was", "severity", "reason", "id"}], "truncated", "suppressed", "fp"}``. An entry has ``id``, ``path``,
    ``severity``, ``reason`` and ``before`` / ``after`` or ``value``; ``expected: True`` when ``expected(area, kind, entry)`` said so (a ``dict`` with ``deployed_at`` is kept as ``rolled_out_at``; ``baseline_map.Expectation`` is the hook of the service).
    ``salt`` is only for the page (a random one per request, so a value cannot be looked up); the service always uses the key (fixed salt).
    Raises ``InvalidConfig`` for anything that is not a parseable OPNsense configuration."""
    salt = salt if salt is not None else salt_for(key)
    raw = cs.diff_sections(baseline_xml, newest_xml, salt)
    filtered = config_noise.filter_diff(raw)
    meaningless = _renumbered(filtered, baseline_xml, newest_xml, salt) | _resorted(filtered)
    sections: dict[str, dict] = {}
    bookkeeping: dict[str, int] = {}
    for area, source in filtered["sections"].items():
        sec = {kind: [dict(e) for e in source[kind]] for kind in ("changed", "added", "removed")}
        sec["changed"] = [e for e in sec["changed"] if (area, e["path"]) not in meaningless]
        stamps = 0
        for kind in ("changed", "added", "removed"):
            kept = [e for e in sec[kind] if not _is_bookkeeping(area, e["path"])]
            stamps += len(sec[kind]) - len(kept)
            sec[kind] = kept
        if stamps:
            bookkeeping[area] = stamps
        sec["reordered"] = [{"path": p} for p in source["reordered"]]
        sec["truncated"] = bool(source.get("truncated"))
        sec["suppressed"] = int(source.get("suppressed", 0)) + sum(1 for hit in meaningless if hit[0] == area) + stamps
        sec["rekeyed"] = _merge_rekeyed(sec)
        for entry in [e for e in sec["changed"] if e["path"].endswith("/@uuid")]:      # the only item of a list, created again: paired directly, the identifier changed
            sec["changed"].remove(entry)
            parent = entry["path"][:-len("/@uuid")]
            sec["rekeyed"].append({"path": parent, "was": parent})
        if not sec["truncated"] and not sec["rekeyed"] and not any(sec[kind] for kind in KINDS):
            continue                                                                    # nothing but a renumbering was left in this area: it is not part of the result
        for kind in KINDS:
            for entry in sec[kind]:
                entry["severity"], entry["reason"] = sev.entry_severity(area, kind, entry["path"], entry.get("before", entry.get("value")), entry.get("after"))
                entry["id"] = _entry_id(area, kind, entry["path"])
                hit = expected(area, kind, entry) if expected is not None else False
                if hit:
                    entry["expected"] = True
                    entry["severity"], entry["reason"] = sev.EXPECTED, "expected"
                    if isinstance(hit, dict) and hit.get("deployed_at"):
                        entry["rolled_out_at"] = hit["deployed_at"]          # for the page: "rolled out by OPNexus on ..." (a time, no value)
        for entry in sec["rekeyed"]:
            entry["severity"], entry["reason"] = sev.REKEYED
            entry["id"] = _entry_id(area, "rekeyed", entry["path"])
        sections[area] = sec
    newest_text = None
    for area, sec in sections.items():
        counted = _counted(sec)
        sec["counts"] = {kind: sum(1 for e in sec[kind] if not e.get("expected")) for kind in KINDS}
        sec["counts"]["rekeyed"] = len(sec["rekeyed"])
        sec["counts"]["expected"] = sum(1 for kind in KINDS for e in sec[kind] if e.get("expected"))
        if not counted and not sec["truncated"]:
            sec["severity"], sec["reason"], sec["fp"] = sev.EXPECTED, "expected", None
            continue
        sec["severity"] = sev.section_severity(area, counted, sec["truncated"])
        sec["reason"] = max(counted, key=lambda e: sev.rank(e["severity"]))["reason"] if counted else sev.AREA_SEVERITY.get(area, sev.AREA_SEVERITY["other"])[1]
        payload = [[kind[0], e["path"], e.get("before"), e.get("after"), e.get("value")] for kind in KINDS for e in sec[kind] if not e.get("expected")]
        payload += [["k", e["path"], e["was"]] for e in sec["rekeyed"]]
        if sec["truncated"]:
            if newest_text is None:
                newest_text = cs.split_sections(newest_xml, salt)["sections"]
            payload.append(["full", _STAMP.sub("", newest_text.get(area, ""))])
        sec["fp"] = _fp(key, [area, sorted(payload, key=lambda row: json.dumps(row, sort_keys=True, ensure_ascii=False))])
    clean = all(sec["fp"] is None for sec in sections.values())
    suppressed = dict(filtered.get("suppressed", {}))
    for area, _path in meaningless:
        suppressed[area] = suppressed.get(area, 0) + 1
    for area in bookkeeping:
        suppressed[area] = suppressed.get(area, 0) + bookkeeping[area]
    return {"clean": clean, "sections": sections, "unknown": list(filtered["unknown"]), "suppressed": suppressed}


def _counted(sec: dict) -> list[dict]:
    """The entries of a section that count: everything but what OPNexus rolled out itself."""
    return [e for kind in (*KINDS, "rekeyed") for e in sec[kind] if not e.get("expected")]


# ── what the service stores ─────────────────────────────────────────────────────────────────────────────────────

def summarize(result: dict) -> list[dict]:
    """One row per area, in the order of ``config_sections.SECTIONS``: counts, level, fingerprint and at most three generalised paths. Nothing else."""
    rows = []
    for area in cs.SECTIONS:
        sec = result["sections"].get(area)
        if sec is None:
            continue
        counts = sec["counts"]
        paths: list[str] = []
        for entry in sorted(_counted(sec), key=lambda e: -sev.rank(e["severity"])):
            path = generalise(entry["path"])
            if path and path not in paths:
                paths.append(path)
            if len(paths) >= MAX_STORED_PATHS:
                break
        rows.append({"area": area, "severity": sec["severity"], "changed": counts["changed"], "added": counts["added"], "removed": counts["removed"],
                     "reordered": counts["reordered"], "rekeyed": counts["rekeyed"], "suppressed": sec["suppressed"], "truncated": sec["truncated"],
                     "expected": counts["expected"], "fp": sec["fp"], "paths": paths})
    return rows


def total_fingerprint(key: bytes, rows: list[dict], baseline_id: str) -> str | None:
    """One fingerprint over every area that counts and the baseline; None when nothing counts."""
    parts = sorted((r["area"], r["fp"]) for r in rows if r.get("fp"))
    return _fp(key, [str(baseline_id), parts]) if parts else None


def sync_source(xml) -> bool:
    """True when the configuration names a target to copy to (``hasync/synchronizetoip``): this node is the source of the HA sync. The element
    holds an address, no secret."""
    root = parse_redacted(xml.encode("utf-8") if isinstance(xml, str) else bytes(xml), b"0" * 16)
    node = root.find("hasync/synchronizetoip")
    return bool(node is not None and (node.text or "").strip())
