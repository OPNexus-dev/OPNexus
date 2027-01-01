"""1.47 A-4 S7 / A-12: an object of a configuration backup (config.xml) in the language of OPNexus.

Two users, one translation:

* **"expected"** (A-4, 2.4): what OPNexus rolled out itself must not raise the baseline alarm. An entry of the comparison counts as expected only when
  (a) the object it belongs to has an identifier, (b) there is a deployment of THIS firewall with exactly that identifier (status ``success``, rolled out after the
  baseline was approved) and (c) the object in the newest backup, translated into the fields OPNexus sends, is equal to the ``last_payload`` of that deployment. If
  one of the three cannot be shown (no deployment, a kind without a translation, the translation is refused, the object differs): not expected, so the alarm
  stays. Doubt means alarm.
* **"fix"** (A-12): the object of the BASELINE file, translated the same way, is what the repair writes back (``baseline_fix_service``).

The translation: the XML element of an object becomes a flat row (child names, nested ones joined by a dot: ``source.network``). That row has the same keys as
the answer of the search call of the firewall, which is what the take-over of objects (``object_adopt_service``, ``rule_adopt_service``) is built on, so the
checks and the builders of the take-over are used as they are: ``check`` refuses what OPNexus cannot describe without distortion, ``values`` gives the fields of
the OPNexus object, the payload function of the deploy service gives what would be sent. Nothing is stored, nothing is guessed: a field the translation does not
know makes the object "not translatable".

Seven kinds, in 1.47: filter rules, aliases, port forwards, outbound NAT, 1:1 NAT, NPTv6 and (for "rolled out by OPNexus" only) categories. Where the objects sit in the file (the MVC models of OPNsense):
``OPNsense/Firewall/Filter/{rules,snatrules,onetoone,npt}/...``, ``OPNsense/Firewall/Alias/aliases/alias``, the legacy list ``nat/rule`` (port forwards; ``OPNsense/Firewall/DNat/rule`` is read too).

Pure functions and classes: no database, no firewall, no clock. The XML is parsed with defusedxml; a leaf whose name looks like a secret is dropped while reading.
"""
import re
from dataclasses import dataclass
from typing import Any, Callable
from xml.etree.ElementTree import Element

import defusedxml.ElementTree as safe_ET

from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.services import alias_content, object_adopt_service as adopt, rule_adopt_service, rule_deploy_service
from app.services.backup_diff_service import MAX_BYTES, InvalidConfig, _secret_name

_UUID = re.compile(r"[A-Za-z0-9-]{8,64}")
IGNORED_PAYLOAD_KEYS = frozenset({"placement", "categories"})       # "placement": part of the rule payload, never sent to the firewall (where a new rule lands); "categories" (B-1b): the central ids, which the firewall knows by other UUIDs, so they are neither compared nor read back
BOOKKEEPING = "audit"                                  # a child node of a model item that OPNsense keeps itself (who and when); never a decision
BOOKKEEPING_NODES = (BOOKKEEPING, "created", "updated")   # "audit" in the MVC models; "created" / "updated" in the legacy lists (``nat/rule``)


@dataclass(frozen=True)
class Spec:
    key: str                                                # the kind (the key of ``object_adopt_service.KINDS`` for all but filter rules)
    list_path: str                                          # the element that repeats, below the root
    model: type
    deployment: type
    fk: str                                                 # column of the deployment that points at the central object
    uuid_attr: str                                          # column of the deployment that holds the identifier on the firewall
    check: Callable[[dict], list[str]]                      # why the object cannot be described without distortion (empty = it can)
    values: Callable[[dict], dict]                          # the fields of the OPNexus object, from the row
    payload: Callable[[Any], dict]                          # what OPNexus sends for such an object
    enabled: bool = True                                    # a kind is only switched on where the translation was shown equal to the search answer (S12a)
    alt_paths: tuple[str, ...] = ()                         # other places the same kind sits in (older or newer firmware); read and located like ``list_path``
    fixable: bool = True                                    # False: only "rolled out by OPNexus" is decided for this kind, the fix of a hand change has no write path (categories)

    @property
    def paths(self) -> tuple[str, ...]:
        return (self.list_path, *self.alt_paths)


def _rule_check(row: dict) -> list[str]:
    return rule_adopt_service.reasons_not_adoptable(row, set())


def _adopt_check(kind: str) -> Callable[[dict], list[str]]:
    def check(row: dict) -> list[str]:
        ctx = {"central_names": set(), "central_lower": set()}
        return list(adopt.KINDS[kind].check(row, ctx)[0])
    return check


def _spec(kind: str, list_path: str, alt_paths: tuple[str, ...] = (), fixable: bool = True) -> Spec:
    k = adopt.KINDS[kind]
    return Spec(kind, list_path, k.model, k.deployment, k.fk, k.uuid_attr, _adopt_check(kind), k.build, k.payload, alt_paths=alt_paths, fixable=fixable)


SPECS: dict[str, Spec] = {
    "rule": Spec("rule", "OPNsense/Firewall/Filter/rules/rule", FirewallRule, RuleDeployment, "rule_id", "opnsense_rule_uuid", _rule_check,
                 rule_adopt_service._values, rule_deploy_service._build_payload),  # noqa: SLF001
    "alias": _spec("alias", "OPNsense/Firewall/Alias/aliases/alias"),
    # Live (26.7): the port forwards are the legacy list ``nat/rule`` of the file (nested ``source`` / ``destination``, nodes ``created`` / ``updated``), not the MVC list
    # ``OPNsense/Firewall/DNat/rule`` that the search call suggests; both are read.
    "port_forward": _spec("port_forward", "nat/rule", ("OPNsense/Firewall/DNat/rule",)),
    "outbound_nat": _spec("outbound_nat", "OPNsense/Firewall/Filter/snatrules/rule"),
    "one_to_one": _spec("one_to_one", "OPNsense/Firewall/Filter/onetoone/rule"),
    "npt": _spec("npt", "OPNsense/Firewall/Filter/npt/rule"),
    # Categories (live, 26.7: ``<Category><categories><category uuid><name/><auto/><color/>``). They are part of the area "rules" (high), so one rolled out through OPNexus alarmed
    # like a rule did. Only "rolled out by OPNexus" is decided here; a hand change of a category is not fixed from the baseline page.
    "category": _spec("category", "OPNsense/Firewall/Category/categories/category", fixable=False),
}


# ── reading the objects of a file ───────────────────────────────────────────────────────────────────────────────

def _text(el: Element) -> str:
    return (el.text or "").strip()


def _flat(el: Element, prefix: str, out: dict, bad: list) -> None:
    for child in el:
        if _secret_name(child.tag):
            continue
        name = prefix + child.tag
        if len(child):
            _flat(child, name + ".", out, bad)
        elif name in out:
            bad.append(name)                                  # a repeated leaf: not a plain field
        else:
            out[name] = _text(child)


class Objects:
    """The objects of the six kinds in one configuration file: ``fields(kind, uuid)`` is the flat row (or None when the object is not plain: repeated leaves),
    ``uuids(kind)`` lists the identifiers in file order, ``sole(kind)`` the identifier when the list holds exactly one item (a diff of two files with one item
    each shows that item's entries without a key in the path)."""

    def __init__(self, xml, lists: dict[str, str] | None = None):
        """``lists``: ``{key: element path}`` of the lists to read; by default the six kinds (the network rows of ``baseline_fix_network`` bring their own)."""
        raw = xml.encode("utf-8") if isinstance(xml, str) else bytes(xml)
        if not raw.strip() or len(raw) > MAX_BYTES:
            raise InvalidConfig("leer oder zu groß")
        try:
            root = safe_ET.fromstring(raw)
        except Exception as exc:                              # defusedxml raises several parse / forbidden-entity types
            raise InvalidConfig(type(exc).__name__) from None
        if root.tag != "opnsense":
            raise InvalidConfig("keine OPNsense-Konfiguration")
        self._rows: dict[str, dict[str, dict | None]] = {}
        for key, list_paths in (lists if lists is not None else {k: v.paths for k, v in SPECS.items()}).items():
            rows: dict[str, dict | None] = {}
            for list_path in ((list_paths,) if isinstance(list_paths, str) else list_paths):
                *parents, tag = list_path.split("/")
                for parent in root.iterfind("/".join(parents)):
                    for item in parent.findall(tag):
                        ident = item.attrib.get("uuid", "")
                        if not _UUID.fullmatch(ident):
                            continue
                        row: dict = {}
                        bad: list = []
                        _flat(item, "", row, bad)
                        rows[ident] = None if bad or ident in rows else row
            self._rows[key] = rows

    def uuids(self, kind: str) -> list[str]:
        return list(self._rows.get(kind, {}))

    def fields(self, kind: str, ident: str) -> dict | None:
        return self._rows.get(kind, {}).get(ident)

    def sole(self, kind: str) -> str | None:
        rows = self._rows.get(kind, {})
        return next(iter(rows)) if len(rows) == 1 else None


LABEL_LEAVES = ("description", "descr", "name")        # the leaf that names an item, best first
LABEL_LIMIT = 120
MAX_LABELS = 20000
_LAST_KEY = re.compile(r"\[([^\]]*)\](?!.*\[)")


def item_labels(xml) -> dict[str, str]:
    """``{identifier: name}`` of every item of a file that has an identifier and a leaf that names it (``description``, ``descr`` or ``name``): what the page shows
    for a path with a key. Secrets are never a label (a leaf whose name looks like one is skipped while reading). An unreadable file gives no labels."""
    raw = xml.encode("utf-8") if isinstance(xml, str) else bytes(xml)
    if not raw.strip() or len(raw) > MAX_BYTES:
        return {}
    try:
        root = safe_ET.fromstring(raw)
    except Exception:
        return {}
    out: dict[str, str] = {}
    for el in root.iter():
        ident = el.attrib.get("uuid", "")
        if not ident or not _UUID.fullmatch(ident):
            continue
        for leaf in LABEL_LEAVES:
            child = el.find(leaf)
            if child is not None and not len(child) and not _secret_name(child.tag) and _text(child):
                out[ident] = _text(child)[:LABEL_LIMIT]
                break
        if len(out) >= MAX_LABELS:
            break
    return out


def single_item_labels(xml) -> dict[str, str]:
    """``{tag path: name}`` of the items that are alone at their tag path (``nat/rule``) and have an identifier and a name. The comparison leaves the key out of the
    path of a list that has exactly one item on each side (``nat/rule/target``), so the name cannot be found by key: this finds it by the tag path (RV9 B3)."""
    raw = xml.encode("utf-8") if isinstance(xml, str) else bytes(xml)
    if not raw.strip() or len(raw) > MAX_BYTES:
        return {}
    try:
        root = safe_ET.fromstring(raw)
    except Exception:
        return {}
    counts: dict[str, int] = {}
    named: dict[str, str] = {}
    stack = [("", child) for child in root]
    while stack and len(counts) < MAX_LABELS:
        base, el = stack.pop()
        path = f"{base}/{el.tag}" if base else el.tag
        counts[path] = counts.get(path, 0) + 1
        ident = el.attrib.get("uuid", "")
        if ident and _UUID.fullmatch(ident) and len(el):
            for leaf in LABEL_LEAVES:
                child = el.find(leaf)
                if child is not None and not len(child) and not _secret_name(child.tag) and _text(child):
                    named[path] = _text(child)[:LABEL_LIMIT]
                    break
        stack.extend((path, child) for child in el)
    return {path: label for path, label in named.items() if counts.get(path) == 1}


def single_label(path: str, single: dict[str, str]) -> tuple[str, int] | None:
    """For a path WITHOUT any key (a list with one item on each side): ``(name, index of the path segment the name belongs to)`` of the nearest enclosing item
    that has a name (``nat/rule/target`` -> ``("RV9 port forward", 1)``), or None."""
    parts = path.split("/")
    for depth in range(len(parts) - 1, 0, -1):
        label = single.get("/".join(parts[:depth]))
        if label:
            return label, depth - 1
    return None


def label_of_path(path: str, labels: dict[str, str], single: dict[str, str] | None = None) -> str | None:
    """The name of the item a path of the comparison points into (the LAST ``[key]`` of the path), or None. A path without any key is looked up by its tag
    path in ``single`` (``single_item_labels``, RV9 B3)."""
    found = _LAST_KEY.search(path)
    if found:
        return labels.get(found.group(1))
    hit = single_label(path, single or {})
    return hit[0] if hit else None


# ── the translation ─────────────────────────────────────────────────────────────────────────────────────────────

def translate(kind: str, row: dict | None) -> tuple[dict | None, list[str]]:
    """``(values, reasons)``: the fields of the OPNexus object for this row, or ``(None, reasons)`` when it cannot be described without distortion (also when
    the row itself is not plain). Reasons are the machine-readable codes of the take-over."""
    spec = SPECS.get(kind)
    if spec is None or not spec.enabled:
        return None, ["kind_unsupported"]
    if row is None:
        return None, ["not_plain"]
    reasons = spec.check(row)
    if reasons:
        return None, reasons
    return spec.values(row), []


def payload_of(kind: str, values: dict) -> dict:
    """What OPNexus would send for these values (the transient model is never stored)."""
    spec = SPECS[kind]
    return clean_payload(spec.payload(spec.model(**values)))


def clean_payload(payload: dict) -> dict:
    """The payload as it is compared: without the keys that are never sent to the firewall, and with the protocol in one spelling. The form sends ``tcp``, the firewall
    keeps ``TCP`` (and answers ``TCP``): the spelling is not a difference (live finding of 1.47, U3a)."""
    out = {k: v for k, v in payload.items() if k not in IGNORED_PAYLOAD_KEYS}
    if isinstance(out.get("protocol"), str):
        out["protocol"] = out["protocol"].strip().lower()
    return out


def flat_keys(payload: dict, prefix: str = "") -> set[str]:
    """The keys a payload sends, nested ones dotted like in the rows (``source.network``)."""
    keys: set[str] = set()
    for name, value in payload.items():
        if isinstance(value, dict):
            keys |= flat_keys(value, prefix + name + ".")
        else:
            keys.add(prefix + name)
    return keys


def unowned_keys(kind: str, payload: dict) -> set[str]:
    """Keys of ``payload`` that OPNexus does not own although it records them: a category without a colour is written without the field
    (``category_deploy_service``), so the firewall keeps whatever colour it shows."""
    return {"color"} if kind == "category" and not payload.get("color") else set()


def managed_keys(kind: str, payload: dict) -> set[str]:
    """The fields OPNexus owns on the firewall: what ``payload`` sends, plus the IP version of an ASN alias. An ASN alias without a
    restriction sends no ``proto``, but OPNexus empties one it had set, and the repair from the baseline empties one set by hand."""
    keys = flat_keys(payload)
    if kind == "alias" and payload.get("type") == "asn":
        keys.add("proto")
    return keys - unowned_keys(kind, payload)


def aligned(kind: str, payload: dict, other: dict) -> dict:
    """``payload`` with the content of an alias written like the one of ``other`` when both hold the same entries: their order has no meaning
    (``alias_content``), so it is no difference between two payloads."""
    if kind == "alias" and "content" in payload and "content" in other and alias_content.same(payload["content"], other["content"]):
        return {**payload, "content": other["content"]}
    return payload


def matches_payload(kind: str, row: dict | None, last_payload: dict | None) -> bool:
    """True when the object (a row of the newest file) is translatable and, translated, sends exactly what the deployment last sent."""
    if not isinstance(last_payload, dict):
        return False
    values, reasons = translate(kind, row)
    if values is None:
        return False
    try:
        sent = clean_payload(last_payload)
        found = payload_of(kind, values)
        for key in unowned_keys(kind, sent):
            sent.pop(key, None)
            found.pop(key, None)
        return aligned(kind, found, sent) == sent
    except (TypeError, ValueError):
        return False


# ── where an entry of the comparison belongs ────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Located:
    kind: str
    key: str | None          # the item key shown in the path (the identifier), None when the path has none
    rest: str | None         # the rest below the item, dotted (``source.network``), None for the whole item


def split_item_path(path: str, list_path: str) -> tuple[str | None, str | None] | None:
    """``(key, rest)`` of a path inside the list ``list_path``: the item key (None when the path has none), the rest below the item (None for the item itself).
    None when the path is not in this list, has a key that is no identifier, a bracket in the rest, or only starts like the list's name."""
    if not path.startswith(list_path):
        return None
    tail = path[len(list_path):]
    key = None
    if tail.startswith("["):
        end = tail.find("]")
        key = tail[1:end] if end > 1 else ""
        if not _UUID.fullmatch(key):
            return None
        tail = tail[end + 1:]
    if tail and not tail.startswith("/"):
        return None                                           # a longer element name that only starts like this one
    rest = tail[1:] if tail else None
    if rest is not None and ("[" in rest or "]" in rest or not rest):
        return None
    return key, (rest.replace("/", ".") if rest is not None else None)


def locate(path: str) -> Located | None:
    """The kind, key and rest of a path of the comparison (``OPNsense/Firewall/Alias/aliases/alias[uuid]/content``), or None when it is no object of the six
    kinds (or the path does not have the plain form: a bracket in the rest, a key that is not an identifier)."""
    for spec in SPECS.values():
        for list_path in spec.paths:
            if not path.startswith(list_path):
                continue
            tail = path[len(list_path):]
            if tail and tail[0] not in "[/":
                continue                                      # a longer element name that only starts like this one
            found = split_item_path(path, list_path)
            return Located(spec.key, *found) if found is not None else None
    return None


def is_bookkeeping(rest: str) -> bool:
    """True for a node OPNsense keeps itself (who and when) - below ``audit`` or ``created`` / ``updated`` of an item."""
    return any(rest == name or rest.startswith(name + ".") for name in BOOKKEEPING_NODES)


class Expectation:
    """The hook ``baseline_compare.compare(..., expected=...)``: says for an entry whether OPNexus rolled it out itself.

    ``deployments`` is ``{(kind, identifier on the firewall): (last_payload, deployed_at)}`` of the successful deployments of THIS firewall after the baseline was
    approved; ``newest_xml`` the newest backup. The file is read once, at the first entry that could be expected. An entry is expected when its object is in
    ``deployments``, the object of the newest file sends what ``last_payload`` says (see the module text), and the entry itself is about a field OPNexus sends
    (or bookkeeping of the item): a hand change of any other field of the same object stays visible. Removed entries and re-ordered lists are never expected."""

    def __init__(self, newest_xml, deployments: dict[tuple[str, str], tuple[dict | None, Any]]):
        self._xml = newest_xml
        self._deployments = deployments
        self._objects: Objects | None = None
        self._verdict: dict[tuple[str, str], bool] = {}

    def _read(self) -> Objects:
        if self._objects is None:
            self._objects = Objects(self._xml)
        return self._objects

    def _object_ok(self, kind: str, ident: str) -> bool:
        if (kind, ident) not in self._verdict:
            last_payload, _ = self._deployments[(kind, ident)]
            self._verdict[(kind, ident)] = matches_payload(kind, self._read().fields(kind, ident), last_payload)
        return self._verdict[(kind, ident)]

    def __call__(self, area: str, change: str, entry: dict):
        if change not in ("changed", "added") or not self._deployments:
            return False
        where = locate(entry.get("path", ""))
        if where is None or (change == "changed" and where.rest is None):
            return False
        try:
            ident = where.key or self._read().sole(where.kind)
            if ident is None or (where.kind, ident) not in self._deployments or not self._object_ok(where.kind, ident):
                return False
        except InvalidConfig:
            return False
        last_payload, deployed_at = self._deployments[(where.kind, ident)]
        if where.rest is not None and not (is_bookkeeping(where.rest) or where.rest in managed_keys(where.kind, clean_payload(last_payload))):
            return False
        return {"deployed_at": deployed_at.isoformat() if hasattr(deployed_at, "isoformat") else (str(deployed_at) if deployed_at else None)}
