"""Site variables: ``{{NAME}}`` placeholders in centrally authored objects, filled per host.

A rule, alias or NAT entry can say ``{{LAN_NET}}`` instead of a literal network; every host that object is
deployed to supplies its own value (Host page > Variables). Resolution happens when the payload for one host is
built, so preview, deploy, the change counters and the audit all see the host's real values.

A value may be a comma separated list. In the content of an alias (not of the URL types, a comma can be part of an
address) each item becomes an entry of its own: the firewall takes one entry per line and refuses the whole list as one.

Fail closed: a placeholder without a value for a target host is never pushed. Preview marks that host
``missing_variable``, the deploy is refused before anything is written, and as a last line of defence
``opnsense_client`` refuses to send any payload that still contains a placeholder.
"""
import re
from typing import Callable

from app.models.alias import FirewallAlias
from app.models.host import OpnsenseHost
from app.schemas.alias import URL_TYPES

NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,39}\Z")
VALUE_RE = re.compile(r"^[\w .:/,@+\-]{1,255}\Z")  # networks, addresses, hostnames, names, lists: no braces, quotes or newlines
PLACEHOLDER = re.compile(r"\{\{\s*([A-Z][A-Z0-9_]{0,39})\s*\}\}")

# Interface roles: a variable named IF_<NAME> whose value is this host's OPNsense interface identifier. Used as the whole
# interface field of a central object ({{IF_GUEST}}). Unlike other variables a missing role is not an error: the host simply
# does not take part (it has no such interface), see applicable_hosts().
ROLE_PREFIX = "IF_"
ROLE_NAME_RE = re.compile(r"^IF_[A-Z0-9][A-Z0-9_]{0,36}\Z")
INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}\Z")  # an OPNsense interface identifier (lan, opt3, vlan0.20, ...)


class MissingVariables(Exception):
    """One or more hosts lack values for placeholders the object uses. ``missing`` maps host name -> names."""

    def __init__(self, missing: dict[str, list[str]]):
        self.missing = missing
        super().__init__("; ".join(f"{host}: {', '.join(names)}" for host, names in missing.items()))


class ListConflict(MissingVariables):
    """One line of a list holds two placeholders whose values are both lists: which items belong together is not guessed.
    A kind of MissingVariables (there is no value to send), so every place that fails closed on that does so here too.
    ``missing`` maps host name -> the names in that line."""


def names_in(value) -> set[str]:
    # "{{" first: almost no value has a placeholder, and this runs for every field of every rule and firewall in a list
    return set(PLACEHOLDER.findall(value)) if isinstance(value, str) and "{{" in value else set()


def names_in_payload(payload: dict) -> set[str]:
    found: set[str] = set()
    for value in payload.values():
        found |= names_in(value)
    return found


def host_values(host: OpnsenseHost) -> dict[str, str]:
    return {v.name: v.value for v in host.variables}


def list_fields(entity) -> tuple[str, ...]:
    """The fields of an object in which a list value becomes one line per item."""
    return ("content",) if isinstance(entity, FirewallAlias) and entity.type not in URL_TYPES else ()


def _fill(text: str, values: dict[str, str]) -> str:
    return PLACEHOLDER.sub(lambda m: values[m.group(1)], text)


def _one_line_per_item(text: str, values: dict[str, str], host_name: str) -> str:
    """``text`` filled line by line; a line with a list value is repeated once per item (what stands around it, a "!" for one, applies to each)."""
    lines: list[str] = []
    for line in text.split("\n"):
        lists = [n for n in PLACEHOLDER.findall(line) if "," in values[n]]
        if not lists:
            lines.append(_fill(line, values))
            continue
        if len(lists) > 1:
            raise ListConflict({host_name: sorted(set(lists))})
        items = [item.strip() for item in values[lists[0]].split(",") if item.strip()]
        if not items:      # only commas: dropping the line would silently change what the alias holds
            raise MissingVariables({host_name: lists})
        lines.extend(_fill(line, {**values, lists[0]: item}) for item in items)
    return "\n".join(lines)


def resolve(payload: dict, host: OpnsenseHost, list_fields: tuple[str, ...] = ()) -> dict:
    """The payload with this host's values filled in; raises MissingVariables if one is not defined. ``list_fields``: see
    ``list_fields()``; a field without a list value comes out exactly as it would without it."""
    wanted = names_in_payload(payload)
    if not wanted:
        return dict(payload)
    values = host_values(host)
    missing = sorted(n for n in wanted if n not in values)
    if missing:
        raise MissingVariables({host.name: missing})

    def filled(key: str, text: str) -> str:
        if key in list_fields and any("," in values[n] for n in names_in(text)):
            return _one_line_per_item(text, values, host.name)
        return _fill(text, values)

    return {k: filled(k, v) if isinstance(v, str) else v for k, v in payload.items()}


def is_role(name: str) -> bool:
    return name.startswith(ROLE_PREFIX)


def skips_host(names) -> bool:
    """A host that lacks an interface role is skipped (not an error), whatever else is missing there."""
    return any(is_role(n) for n in names)


def is_skipped(builder: Callable, entity, host: OpnsenseHost) -> bool:
    try:
        builder(entity, host)
    except MissingVariables as exc:
        return skips_host(exc.missing.get(host.name, []))
    return False


def applicable_hosts(builder: Callable, entity, hosts: list[OpnsenseHost]) -> list[OpnsenseHost]:
    """The hosts the object applies to: those that are not missing one of its interface roles."""
    return [h for h in hosts if not is_skipped(builder, entity, h)]


def interface_for(raw: str, host: OpnsenseHost) -> str | None:
    """The interface identifier a central object's interface field means on `host` (a literal stays as it is);
    None when the field is a role the host has not assigned."""
    if not names_in(raw):
        return raw
    try:
        return resolve({"interface": raw}, host)["interface"]
    except MissingVariables:
        return None


def malformed_placeholders(*values) -> list[str]:
    """Every ``{{...}}`` that is no placeholder (a lower case name, a blank in it): nothing fills it, it would reach the firewall as it is written."""
    found = []
    for value in values:
        if isinstance(value, str) and "{{" in value:
            found += re.findall(r"\{\{[^{}]*\}\}", PLACEHOLDER.sub("", value))
    return found


def refuse_malformed_placeholder(cls, value):
    """Pydantic field validator of the text fields of a filter or hierarchy rule."""
    bad = malformed_placeholders(value)
    if bad:
        raise ValueError(f"Ungültiger Platzhalter {bad[0][:60]}: Variablennamen bestehen aus Großbuchstaben, Ziffern und Unterstrich "
                         "und beginnen mit einem Buchstaben (Beispiel: {{LAN_NET}}).")
    return value


def validate_interface_field(value: str) -> str:
    """The interface of a central object is a literal identifier or exactly one role, never a mix or another variable."""
    if "{{" in value or "}}" in value:
        match = PLACEHOLDER.fullmatch(value)
        if not match or not is_role(match.group(1)):
            raise ValueError("Interface: entweder ein Bezeichner (z. B. lan, opt3) oder genau eine Rolle {{IF_NAME}}")
        return "{{" + match.group(1) + "}}"
    return value


def ensure_resolvable(builder: Callable, entity, hosts: list[OpnsenseHost]) -> None:
    """Raise MissingVariables (listing every affected host) before anything is written; ListConflict when no value is missing
    but a host has two lists in one line. Hosts missing an interface role are skipped here (callers filter them with
    applicable_hosts)."""
    missing: dict[str, list[str]] = {}
    conflicts: dict[str, list[str]] = {}
    for host in hosts:
        try:
            builder(entity, host)
        except ListConflict as exc:
            conflicts.update(exc.missing)
        except MissingVariables as exc:
            if not skips_host(exc.missing.get(host.name, [])):
                missing.update(exc.missing)
    if missing:
        raise MissingVariables(missing)
    if conflicts:
        raise ListConflict(conflicts)


def payload_or_none(builder: Callable, entity, host: OpnsenseHost):
    try:
        return builder(entity, host)
    except MissingVariables:
        return None


def preview_row_conflict(host: OpnsenseHost, names: list[str], dep) -> dict:
    return {
        "host_id": str(host.id), "host_name": host.name, "action": "variable_conflict",
        "status": dep.status if dep else None,
        "message": "Zwei Listen-Variablen in einer Zeile: " + ", ".join(names), "can_remove": False,
        "can_retry_rollback": False, "changes": [],
    }


def preview_row_missing(host: OpnsenseHost, names: list[str], dep) -> dict:
    roles = [n[len(ROLE_PREFIX):] for n in names if is_role(n)]
    if roles:
        return {
            "host_id": str(host.id), "host_name": host.name, "action": "not_applicable",
            "status": dep.status if dep else None,
            "message": "Schnittstellen-Rolle nicht zugeordnet: " + ", ".join(roles), "can_remove": False,
            "can_retry_rollback": False, "changes": [],
        }
    return {
        "host_id": str(host.id), "host_name": host.name, "action": "missing_variable",
        "status": dep.status if dep else None,
        "message": "Variable fehlt: " + ", ".join(names), "can_remove": False,
        "can_retry_rollback": False, "changes": [],
    }
