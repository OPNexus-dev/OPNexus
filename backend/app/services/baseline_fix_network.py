"""1.47 A-12 (S15): the DNS rows of a deviation as a batch for the existing batch change (``network.batch_execute``), not a write path of its own.

Why not written by ``baseline.fix``: DNS and DHCP objects are not objects of OPNexus (nothing was rolled out, there is no "last rolled out" state to write back). What the
baseline has is the only source, and putting it back is a change of the network area: it goes through the batch preview and through the approval duty of THAT area,
exactly like a batch from a file. This module only turns deviations into the rows of such a batch; the page opens the existing review with them.

Only the kinds whose structure in the configuration file was checked against real files are translated: Unbound host overrides (``dns_host``), forwards (``dns_forward``)
and DNS over TLS (``dns_dot``). The leaf names of these items in the file are the field names of the firewall's own API (``network_kinds_dns.FIELDS``), so the
translation is the identity on the fields that may be sent. Everything else in the network areas (DHCP, Kea, settings, ACLs, aliases of hosts, blocklists, dnsmasq) is NOT
fixable here and says so: no translation was verified, a wrong one would write something nobody asked for.

* a field of an object that is in both files changed -> ``set`` with the baseline's row (all fields that may be sent)
* an object that only the firewall has (``added``) -> ``del``
* an object that only the baseline has (``removed``) -> ``add`` with the baseline's row (the firewall gives it a new identifier)
"""
import hashlib
from typing import Any

from app.services import baseline_map
from app.services.network_kinds_dns import FIELDS

LISTS = {"dns_host": "OPNsense/unboundplus/hosts/host", "dns_dot": "OPNsense/unboundplus/dots/dot"}      # key of the list -> element path
TYPE_KIND = {"forward": "dns_forward", "dot": "dns_dot"}
LABEL = "baseline"
TITLE_LIMIT = 120


def locate(path: str) -> tuple[str, str | None, str | None] | None:
    """``(list key, item key, rest)`` of a path in one of the lists, or None."""
    for key, list_path in LISTS.items():
        if path.startswith(list_path):
            found = baseline_map.split_item_path(path, list_path)
            return (key, *found) if found is not None else None
    return None


def kind_of(list_key: str, row: dict | None) -> str | None:
    if row is None:
        return None
    return list_key if list_key == "dns_host" else TYPE_KIND.get(row.get("type", ""))


def _fields(kind: str, row: dict) -> dict[str, str]:
    """The fields of the row the firewall's API takes for this kind (nothing else is ever sent)."""
    return {k: v for k, v in row.items() if k in FIELDS[kind] and isinstance(v, str)}


def _title(kind: str, row: dict | None) -> str:
    for name in ("description", "hostname", "domain"):
        value = (row or {}).get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()[:TITLE_LIMIT]
    return kind


def judge(list_key: str, ident: str, rows: list[dict], base: baseline_map.Objects, new: baseline_map.Objects) -> dict | None:
    """Gives the entries of one object their way. Returns the action (``{id, kind, op, title, entry_ids, item}``) or None with the reason on the entries."""
    def refuse(reason: str) -> None:
        for row in rows:
            row["reason"] = reason

    in_base, in_new = ident in base.uuids(list_key), ident in new.uuids(list_key)
    base_row, new_row = base.fields(list_key, ident), new.fields(list_key, ident)
    if (in_base and base_row is None) or (in_new and new_row is None):
        return refuse("not_plain")
    if in_base and in_new:
        kind = kind_of(list_key, base_row)
        if kind is None or kind != kind_of(list_key, new_row):
            return refuse("kind_unsupported")
        if any(r["_rest"] is None or r["_rest"] not in FIELDS[kind] for r in rows):
            return refuse("field_not_managed")
        op, item = "set", {"kind": kind, "action": "set", "uuid": ident, "fields": _fields(kind, base_row)}
        shown = base_row
    elif in_new:
        kind = kind_of(list_key, new_row)
        if kind is None:
            return refuse("kind_unsupported")
        op, item, shown = "del", {"kind": kind, "action": "del", "uuid": ident, "fields": {}}, new_row
    elif in_base:
        kind = kind_of(list_key, base_row)
        if kind is None:
            return refuse("kind_unsupported")
        op, item, shown = "add", {"kind": kind, "action": "add", "fields": _fields(kind, base_row)}, base_row
    else:
        return refuse("not_resolvable")
    action_id = "n" + hashlib.sha256(f"{list_key}\0{ident}".encode()).hexdigest()[:15]
    for row in rows:
        row["way"], row["action_id"] = "network_batch", action_id
    return {"id": action_id, "kind": kind, "op": op, "title": _title(kind, shown), "entry_ids": [r["id"] for r in rows], "item": item}


def request_body(actions: list[dict]) -> dict[str, Any]:
    """The body of ``POST .../network/batches/preview`` for these actions: the rows in the order set, add, del (a deletion last: nothing refers to a deleted object)."""
    order = {"set": 0, "add": 1, "del": 2}
    items = [a["item"] for a in sorted(actions, key=lambda a: order[a["op"]])]
    return {"items": items, "source": "api", "label": LABEL}
