"""Schema v1 der Konfigurationsdatei. Strikt: unbekannte Felder, falsche Typen und Steuerzeichen sind Fehler.

Die Grenzen entsprechen den API-Schemas der jeweiligen Objekte (schemas/rule.py usw.); `tests/test_config_code_schema.py`
hält beide gleich. Steuerzeichen sind überall verboten, außer Tab und Zeilenumbruch in Beschreibungen (die UI erlaubt
mehrzeilige Beschreibungen). Namen und Schlüssel (die Identität eines Objekts) dürfen keine umgebenden Leerzeichen haben;
alle anderen Werte säubert der Planer mit demselben API-Schema wie die UI (plan._check_api_model).
"""
import re
from typing import Any, Annotated, Literal

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints

from app.models.config_key import CONFIG_KEY_RE
from app.schemas import _checks
from app.services.variables_service import NAME_RE as VARIABLE_NAME_RE, VALUE_RE as VARIABLE_VALUE_RE

SCHEMA_VERSION = 1
MAX_SCALAR = 8000

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_CONTROL_TEXT = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")  # tab and newline allowed


def _clean(value: str) -> str:
    """Names and keys: they identify an object, so no control characters and no surrounding whitespace."""
    if _CONTROL.search(value):
        raise ValueError("control_character")
    if value != value.strip():
        raise ValueError("surrounding_whitespace")
    return value


def _clean_value(value: str) -> str:
    if _CONTROL.search(value):
        raise ValueError("control_character")
    return value


def _clean_text(value: str) -> str:
    if _CONTROL_TEXT.search(value):
        raise ValueError("control_character")
    return value


def _port(value):
    # YAML liest `53` als Zahl; Ports sind in OPNsense Text (auch Bereiche wie "8000-8100"). bool bleibt ein Typfehler.
    return str(value) if isinstance(value, int) and not isinstance(value, bool) else value


Text = Annotated[str, AfterValidator(_clean)]
Key = Annotated[str, StringConstraints(pattern=CONFIG_KEY_RE.pattern.replace("\\Z", "$")), AfterValidator(_clean)]
Description = Annotated[str, Field(max_length=255), AfterValidator(_clean_text)]
RuleDescription = Annotated[str, Field(min_length=1, max_length=255), AfterValidator(_clean_text)]
GroupDescription = Annotated[str, Field(max_length=2000), AfterValidator(_clean_text)]
Interface = Annotated[str, Field(min_length=1, max_length=64), AfterValidator(_clean_value)]
Protocol = Annotated[str, Field(min_length=1, max_length=16), AfterValidator(_clean_value)]
Net = Annotated[str, Field(min_length=1, max_length=128), AfterValidator(_clean_value)]
PortText = Annotated[str, Field(max_length=32), AfterValidator(_clean_value)]
Port = Annotated[PortText | None, BeforeValidator(_port)]
GroupName = Annotated[str, Field(min_length=1, max_length=120), AfterValidator(_clean)]
HostName = Annotated[str, Field(min_length=1, max_length=120), AfterValidator(_clean)]
AliasName = Annotated[str, Field(min_length=1, max_length=256, pattern=_checks.ALIAS_NAME_PATTERN)]      # the same as AliasCreate.name (RV18b N1)
AliasEntry = Annotated[str, Field(min_length=1, max_length=MAX_SCALAR), AfterValidator(_clean_value)]

def _category_name(value: str) -> str:
    """The name rules of a category (Category.xml: no comma), on top of the identity rules of every name."""
    if "," in value:
        raise ValueError("comma_in_name")
    return value


def _category_color(value: str) -> str:
    if value and not re.fullmatch(r"[0-9a-fA-F]{6}", value):
        raise ValueError("bad_color")
    return value.lower()


CategoryName = Annotated[str, Field(min_length=1, max_length=64), AfterValidator(_clean), AfterValidator(_category_name)]
CategoryColor = Annotated[str, AfterValidator(_category_color)]       # no length limit before the check: it would answer "at most 6 characters" instead of the hint (live finding 4)

NptPrefix = Annotated[str, Field(min_length=1, max_length=64), AfterValidator(_clean_value)]
NptPrefixOptional = Annotated[str, Field(max_length=64), AfterValidator(_clean_value)]
NptTrackIf = Annotated[str, Field(max_length=64), AfterValidator(_clean_value)]

IpProtocol = Literal["inet", "inet6"]                    # NAT: one IP version per entry
RuleIpProtocol = Literal["inet", "inet6", "inet46"]     # filter rules can also cover both


class _Doc(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Targets(_Doc):
    hosts: list[HostName] = Field(default_factory=list)
    groups: list[GroupName] = Field(default_factory=list)


class TargetsWithHierarchy(Targets):
    hierarchy_group: GroupName | None = None


class DeviceGroupDoc(_Doc):
    name: GroupName
    description: GroupDescription = ""
    hosts: list[HostName] = Field(default_factory=list)


class HierarchyGroupDoc(_Doc):
    name: GroupName
    parent: GroupName | None = None
    description: GroupDescription = ""
    hosts: list[HostName] = Field(default_factory=list)


class CategoryDoc(_Doc):
    """A firewall category (1.47): its identity is the name, like an alias. The colour is six hex digits (any case, stored in lower case) or empty."""
    name: CategoryName
    color: CategoryColor = ""
    targets: Targets = Field(default_factory=Targets)


class AliasDoc(_Doc):
    name: AliasName
    type: Literal["host", "network", "port", "networkgroup", "mac", "asn", "geoip", "url", "urltable"] = "host"
    description: Description = ""
    enabled: bool = True
    # geoip: country codes; url / urltable: addresses. An address with an access token is exported masked (https://***@host/?key=***); an import
    # keeps the stored address for a masked line and refuses a masked line it has no address for (1.48).
    entries: list[AliasEntry] = Field(default_factory=list)
    proto: list[Literal["IPv4", "IPv6"]] | None = None        # geoip and asn only; missing = both (asn: no setting is sent)
    update_hours: int | None = Field(default=None, ge=1, le=8760)    # urltable only; missing = 24 (every day)
    # Category names (1.47, B-1b). Missing/null = OPNexus does not manage the categories of this alias (categories set by hand on the firewall stay);
    # a list - also an empty one, "none" - = OPNexus owns the field. Every name must be a category of this file or of OPNexus.
    categories: list[CategoryName] | None = None
    targets: TargetsWithHierarchy = Field(default_factory=TargetsWithHierarchy)


class RuleDoc(_Doc):
    key: Key
    description: RuleDescription
    interface: Interface
    direction: Literal["in", "out"] = "in"
    ipprotocol: RuleIpProtocol = "inet"
    protocol: Protocol = "any"
    action: Literal["pass", "block", "reject"] = "pass"
    source_net: Net = "any"
    source_port: Port = None
    destination_net: Net = "any"
    destination_port: Port = None
    enabled: bool = True
    log: bool = False
    placement: Literal["end", "top"] = "end"
    # Category names (1.47, B-1b): null = not managed by OPNexus, a list (also empty) = managed. See AliasDoc.categories.
    categories: list[CategoryName] | None = None
    targets: Targets = Field(default_factory=Targets)


class PortForwardDoc(_Doc):
    key: Key
    description: RuleDescription
    interface: Interface
    ipprotocol: IpProtocol = "inet"
    protocol: Protocol = "tcp"
    source_net: Net = "any"
    source_port: Port = None
    destination_net: Net = "any"
    destination_port: Port = None
    target: Net
    local_port: Port = None
    natreflection: Literal["", "purenat", "disable"] = ""
    enabled: bool = True
    targets: TargetsWithHierarchy = Field(default_factory=TargetsWithHierarchy)


class OneToOneDoc(_Doc):
    key: Key
    description: RuleDescription
    interface: Interface
    type: Literal["binat", "nat"] = "binat"
    external: Net
    source_net: Net = "any"
    destination_net: Net = "any"
    source_not: bool = False
    destination_not: bool = False
    natreflection: Literal["", "enable", "disable"] = ""
    log: bool = False
    enabled: bool = True
    targets: TargetsWithHierarchy = Field(default_factory=TargetsWithHierarchy)


class NptDoc(_Doc):
    """NPTv6 (1.47): the prefix rules (IPv6, same length, track interface or external prefix) are checked by the planner (plan._check_api_model)."""
    key: Key
    description: RuleDescription
    interface: Interface
    source_net: NptPrefix
    destination_net: NptPrefixOptional = ""
    trackif: NptTrackIf = ""
    log: bool = False
    enabled: bool = True
    targets: TargetsWithHierarchy = Field(default_factory=TargetsWithHierarchy)


class OutboundNatDoc(_Doc):
    key: Key
    description: RuleDescription
    interface: Interface
    ipprotocol: IpProtocol = "inet"
    protocol: Protocol = "any"
    source_net: Net = "any"
    source_port: Port = None
    destination_net: Net = "any"
    destination_port: Port = None
    source_not: bool = False
    destination_not: bool = False
    target: Annotated[str, Field(max_length=128), AfterValidator(_clean_value)] = ""
    target_port: Port = None
    enabled: bool = True
    targets: TargetsWithHierarchy = Field(default_factory=TargetsWithHierarchy)


class HierarchyRuleDoc(_Doc):
    key: Key
    group: GroupName
    rulebase: Literal["pre", "post"] = "pre"
    description: RuleDescription
    interface: Interface
    direction: Literal["in", "out"] = "in"
    ipprotocol: RuleIpProtocol = "inet"
    protocol: Protocol = "any"
    action: Literal["pass", "block", "reject"] = "pass"
    source_net: Net = "any"
    source_port: Port = None
    destination_net: Net = "any"
    destination_port: Port = None
    enabled: bool = True


def _variable_name(value: str) -> str:
    if not VARIABLE_NAME_RE.match(value):
        raise ValueError("bad_variable_name")
    return value


def _variable_value(value: str) -> str:
    if not VARIABLE_VALUE_RE.match(value):
        raise ValueError("bad_variable_value")
    return value


VariableName = Annotated[str, AfterValidator(_variable_name)]
VariableValue = Annotated[str, AfterValidator(_variable_value)]


class GuardedChangeProfileDoc(_Doc):
    """A Guarded Change test profile of one firewall (the probes are checked like the web interface checks them)."""
    name: Annotated[str, Field(min_length=1, max_length=120), AfterValidator(_clean)]
    source_iface: Annotated[str, Field(min_length=1, max_length=40)]
    test_ip: Annotated[str, Field(min_length=1, max_length=64)]
    window_seconds: int = 300
    probes: list[dict[str, Any]] = Field(min_length=1, max_length=12)


class ConfigDoc(_Doc):
    """One file. A missing section leaves the kind untouched (None); an empty section is an empty desired state."""

    opnexus_config: Literal[1]
    device_groups: list[DeviceGroupDoc] | None = None
    policy_hierarchy_groups: list[HierarchyGroupDoc] | None = None
    categories: list[CategoryDoc] | None = None
    aliases: list[AliasDoc] | None = None
    rules: list[RuleDoc] | None = None
    port_forwards: list[PortForwardDoc] | None = None
    one_to_one: list[OneToOneDoc] | None = None
    npt: list[NptDoc] | None = None
    outbound_nat: list[OutboundNatDoc] | None = None
    policy_hierarchy_rules: list[HierarchyRuleDoc] | None = None
    variables: dict[HostName, dict[VariableName, VariableValue]] | None = None
    guarded_change_profiles: dict[HostName, list[GuardedChangeProfileDoc]] | None = None


# Abschnittsfolge der Datei = Reihenfolge, in der Export und Plan die Arten behandeln.
KINDS = (
    "device_groups",
    "policy_hierarchy_groups",
    "categories",
    "aliases",
    "rules",
    "port_forwards",
    "one_to_one",
    "npt",
    "outbound_nat",
    "policy_hierarchy_rules",
    "variables",
    "guarded_change_profiles",
)


SCHEMA_FILE = "opnexus-config-v1.schema.json"


def json_schema_text() -> str:
    """JSON Schema of the file for editors and CI; checked in next to this module and compared by a test."""
    import json

    schema = ConfigDoc.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "OPNexus configuration (schema v1)"
    return json.dumps(schema, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
