"""Takes over aliases, port forwards, 1:1 NAT and outbound NAT rules that were created by hand on a
firewall, so they can be edited, versioned and deployed from OPNexus like any other object. This is
the generalisation of rule_adopt_service.py (filter rules keep their own module: their model has
more special cases and the code is relied upon).

Adoption itself writes NOTHING to the firewall. It records the object as it is right now (read fresh
from the host at adoption time, never from what the browser sent) together with its OPNsense UUID
(`remote_uuid` = the deployment's opnsense_*_uuid), and stores the payload OPNexus would send for it as
the deployment's last_payload. So the preview directly afterwards says "unchanged", a later deploy
updates the same object via setItem/setRule (no duplicate), and the normal preview → push →
confirm/auto-revert flow applies from the first change on.

An object that already exists centrally for another firewall is LINKED instead of adopted a second time
(adopt_link_service.py: exact match after resolving the host's variables, never automatic for a mere
resemblance).

Only objects OPNexus can describe without distortion are adopted. Anything the model cannot express
is refused with machine-readable reasons (the UI translates them) instead of being imported in a way
that would silently change its meaning on the next edit. Fields OPNexus does not manage (log flag of a
port forward, pool options, tags, categories, ...) are never sent, and OPNsense's set*/setItem only
overwrites the posted fields (ApiMutableModelControllerBase::setBase -> setNodes), so they stay as
they are; the candidate list shows them as `kept`.

Evidence (OPNsense core master, src/opnsense/mvc/app/…, read 2026-10-20, and live against OPNsense
26.7 on test-fw-3 on the same day with hand-made objects of every case below):

* Aliases — controllers/OPNsense/Firewall/Api/AliasController.php::searchItemAction -> searchBase
  ("aliases.alias"), model models/OPNsense/Firewall/Alias.xml. Row keys used: uuid, name, type
  ("host", "network", "port", "networkgroup", "mac", "asn", "geoip", "url", "urltable", plus the unsupported
  "urljson", "dynipv6host", "authgroup", and the system types "internal"/"external"),
  enabled "1"/"0", content (entries separated by "\n", live-verified; for "authgroup" the controller
  rewrites it to group names), description, proto (only meaningful for asn/geoip). The built-in rows
  are bogons, bogonsv6, sshlockout, virusprot (type external) and one __<if>_network per interface
  (type internal); they are OPNsense's own and never adoptable. A "networkgroup" lists alias NAMES;
  host/network/port aliases may also contain alias names (nesting).
* Port forward — controllers/OPNsense/Firewall/Api/DNatController.php::searchRuleAction merges the
  configured rules (getFlatNodes: dotted keys "source.network", "source.port", "source.not",
  "destination.network", "destination.port", "destination.not", plus descr, disabled, interface,
  ipprotocol, protocol, target, local-port, natreflection, nordr, pass, log, poolopts, tag, tagged,
  nosync, categories, sequence) with synthetic automatic rows (uuid "automatic_*"/"lockout_*",
  is_automatic true) that setRule/delRule cannot target. models/OPNsense/Firewall/DNat.xml: interface is
  Multiple=Y (comma separated), ipprotocol may be blank/inet/inet6/inet46, protocol blank = any,
  `nordr` ("no redirect") requires an empty target/local-port (live: "Target must be empty when No
  RDR is set"), `pass` ("" manual / "pass" / "rule") links an associated filter rule, natreflection is
  ""/purenat/disable. OPNexus sends pass "" and not "0", so a rule using one of those would change
  meaning on its first edit and is refused.
* 1:1 NAT — OneToOneController::searchRuleAction (flat keys), model Filter.xml onetoone.rule:
  enabled, log, interface, type (binat/nat), source_net/source_not, destination_net/destination_not,
  external, natreflection ""/enable/disable, description. All of these are managed by OPNexus.
* NPTv6 (1.47) — NptController::searchRuleAction, model Filter.xml npt.rule: enabled, log, interface, source_net (internal prefix), destination_net
  (external prefix), trackif, description (+ sequence, categories, which OPNexus never sends). Up to OPNsense 25.7 the search answers only
  enabled, sequence, source_net, destination_net, trackif and description: npt_service.list_rules completes interface and log from getRule.
* Categories (1.47) — CategoryController::searchItemAction, model Category.xml: uuid, name (unique, no comma), color (six hex digits or empty),
  auto (1: OPNsense made it from a rule and deletes it again when nothing uses it, so it is not adopted: rolling out a central category of the same
  name takes it over and clears the flag). The identity is the name, as with aliases.
* Outbound NAT — SourceNatController::searchRuleAction returns the configured rules ONLY when the
  global mode (filter.settings.nat.snat_mode) is hybrid or advanced; in automatic/disabled mode the
  manual rules do not show up at all, so adopting is refused up front (outbound_nat_mode.py) instead
  of presenting an empty list. Model Filter.xml snatrules.rule: `nonat` rules ("do not NAT") are not
  expressible and refused; staticnatport, poolopts, log, tag, tagged, nosync, endpoint-independent
  are left alone.
"""
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, get_args

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.host import OpnsenseHost
from app.models.category import CategoryDeployment, FirewallCategory
from app.models.npt import NptDeployment, NptRule
from app.models.one_to_one import OneToOneRule
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat import OutboundNatRule
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.port_forward import PortForwardRule
from app.models.port_forward_deployment import PortForwardDeployment
from app.schemas.alias import PROTOCOLS, URL_TYPES, AliasType
from app.services import alias_deploy_service, alias_policy_service, alias_secrets
from app.services import category_deploy_service, category_policy_service, category_service
from app.services import npt_deploy_service, npt_policy_service, npt_prefix, npt_service
from app.services import one_to_one_deploy_service, one_to_one_policy_service
from app.services import opnsense_client, outbound_nat_deploy_service, outbound_nat_policy_service
from app.services import port_forward_deploy_service, port_forward_policy_service, rule_family
from app.services import adopt_link_service, category_adopt_service
from app.services.adopt_common import NotAdoptable, NotFoundOnHost, clean, interface_role_for, kept_fields, on, roles_matching
from app.services.nat_live_service import split_rows
from app.services.outbound_nat_mode import host_mode

ADOPT_NOTE = "Von Firewall übernommen"
ADOPT_MESSAGE = "Von der Firewall übernommen"

ALIAS_NAME = re.compile(r"^[A-Za-z0-9_]+\Z")  # adopting copies what the firewall holds: stays lenient (RV18b N1: AliasCreate.name is stricter, for new aliases only)
ALIAS_TYPES = frozenset(get_args(AliasType))
ALIAS_CONTENT_MAX = 8000  # schemas/alias.py AliasCreate.content
# OPNsense's own aliases that are not user objects (Firewall/Alias.php: bogons & co. are `external`
# rows created by the system, __<if>_network are `internal`).
SYSTEM_ALIAS_NAMES = frozenset({"bogons", "bogonsv6", "sshlockout", "virusprot"})
LINK_TOLERATED = frozenset({"name_exists", "references_unmanaged_alias"})


@dataclass
class Entry:
    row: dict
    reasons: list[str] = field(default_factory=list)
    details: dict[str, str] = field(default_factory=dict)
    bulk: bool = False  # not adoptable alone yet, but adoptable in the same run (its references come first)
    matches: list = field(default_factory=list)  # central objects equal to the live object (link candidates)
    similar: list = field(default_factory=list)  # same name/description but different content (hint only)
    categories: list[str] = field(default_factory=list)  # aliases: the categories the live alias carries (names)
    categories_kept: bool = False  # ... and they cannot be matched to central ones, so they stay as they are on the firewall

    @property
    def linkable(self) -> bool:
        """An exact central twin exists and nothing but "the name is taken" / "its references are not
        managed here yet" speaks against it (both are moot when the twin is linked, its content is equal)."""
        return any(not m.busy for m in self.matches) and set(self.reasons) <= LINK_TOLERATED

    @property
    def busy_twin(self) -> bool:
        """The one exact twin waits for a confirmation: \"adopt all\" leaves this entry alone (neither link nor duplicate)."""
        return len(self.matches) == 1 and self.matches[0].busy

    @property
    def uuid(self) -> str:
        return clean(self.row.get("uuid"))


@dataclass(frozen=True)
class Kind:
    key: str
    model: type
    deployment: type
    fk: str  # deployment column pointing at the central object
    uuid_attr: str  # deployment column holding the OPNsense UUID (= remote_uuid)
    fetch: Callable[[OpnsenseHost], Awaitable[list[dict]]]
    check: Callable[[dict, dict], tuple[list[str], dict[str, str]]]
    title: Callable[[dict], str]
    info: Callable[[dict], dict[str, str]]
    build: Callable[[dict], dict]
    payload: Callable[[Any], dict]
    revision: Callable
    kept: Callable[[dict], list[str]] = lambda row: []
    context: Callable[[AsyncSession, list[dict]], Awaitable[dict]] | None = None
    refs: Callable[[dict], set[str]] | None = None
    name: Callable[[dict], str] | None = None
    identity: str = "description"  # attribute that names the object (the alias name for aliases)

    @property
    def link_spec(self) -> adopt_link_service.LinkSpec:
        return adopt_link_service.LinkSpec(
            model=self.model, deployment=self.deployment, fk=self.fk, uuid_attr=self.uuid_attr,
            identity=self.identity, payload=self.payload, revision=self.revision,
        )


# ── shared helpers ───────────────────────────────────────────────────────

def _single_interface(row: dict) -> bool:
    interface = clean(row.get("interface"))
    return bool(interface) and "," not in interface


def _too_long(kind_model: type, values: dict) -> list[str]:
    """Columns are bounded; a live value that does not fit would fail (or be cut) on the first edit."""
    columns = kind_model.__table__.columns
    return [name for name, value in values.items()
            if name in columns and getattr(columns[name].type, "length", None)
            and isinstance(value, str) and len(value) > columns[name].type.length]


def _port(value) -> str | None:
    return clean(value) or None


_kept = kept_fields


def _fetch_nat(search) -> Callable[[OpnsenseHost], Awaitable[list[dict]]]:
    async def fetch(host: OpnsenseHost) -> list[dict]:
        data = await search(host)
        # split_rows drops automatic_*/lockout_* and is_automatic rows: they are OPNsense's own
        return [r for r in split_rows(data)["rules"] if clean(r.get("uuid"))]
    return fetch


# ── aliases ──────────────────────────────────────────────────────────────

def _alias_content(row: dict) -> str:
    # same normalisation as AliasCreate.clean_content
    return "\n".join(line.strip() for line in str(row.get("content") or "").splitlines() if line.strip())


def _alias_is_system(row: dict) -> bool:
    name = clean(row.get("name"))
    return clean(row.get("type")) == "internal" or name.startswith("__") or name in SYSTEM_ALIAS_NAMES


async def _fetch_aliases(host: OpnsenseHost) -> list[dict]:
    data = await opnsense_client.search_aliases(host)
    rows = data.get("rows", []) if isinstance(data, dict) else []
    return [r for r in rows if isinstance(r, dict) and clean(r.get("uuid")) and clean(r.get("name"))]


async def _alias_context(db: AsyncSession, rows: list[dict]) -> dict:
    return {"central_names": set((await db.scalars(select(FirewallAlias.name))).all())}


def _alias_refs(row: dict) -> set[str]:
    return {line.lstrip("!").strip() for line in _alias_content(row).splitlines()} - {""}


def _alias_check(row: dict, ctx: dict) -> tuple[list[str], dict[str, str]]:
    if _alias_is_system(row):
        return ["system"], {}
    reasons: list[str] = []
    details: dict[str, str] = {}
    name, type_ = clean(row.get("name")), clean(row.get("type"))
    if type_ not in ALIAS_TYPES:
        reasons.append("unsupported_type")
        details["unsupported_type"] = clean(row.get("%type")) or type_
    if not ALIAS_NAME.fullmatch(name) or len(name) > 64:
        reasons.append("name_invalid")
    if name in ctx["central_names"]:
        reasons.append("name_exists")
    if len(_alias_content(row)) > ALIAS_CONTENT_MAX:
        reasons.append("content_too_large")
    if type_ in URL_TYPES and clean(row.get("authtype")):
        reasons.append("url_auth")  # the login of the address is a setting OPNexus has no field for: a deploy elsewhere would fetch without it
    if _too_long(FirewallAlias, {"description": clean(row.get("description"))}):
        reasons.append("value_too_long")
    return reasons, details


def _alias_info(row: dict) -> dict[str, str]:
    lines = alias_secrets.mask_content(_alias_content(row)).splitlines()
    return {
        "type": clean(row.get("type")),
        "type_label": clean(row.get("%type")) or clean(row.get("type")),
        "description": clean(row.get("description")),
        "content": "\n".join(lines[:6]) + ("\n…" if len(lines) > 6 else ""),
        "entries": str(len(lines)),
    }


def _alias_build(row: dict) -> dict:
    values = {
        "name": clean(row.get("name")),
        "type": clean(row.get("type")),
        "content": _alias_content(row),
        "description": clean(row.get("description")),
        "enabled": on(row.get("enabled")),
    }
    # only for the types that have them (see FirewallAlias): the other aliases are compared and created as before
    if values["type"] in ("geoip", "asn"):
        chosen = set(re.split(r"[,\s]+", clean(row.get("proto"))))
        values["proto"] = ",".join(p for p in PROTOCOLS if p in chosen)     # an ASN alias may have none; it is compared either way
        if values["type"] == "geoip":
            values["proto"] = values["proto"] or ",".join(PROTOCOLS)
    if values["type"] == "urltable":
        try:
            values["update_days"] = float(clean(row.get("updatefreq"))) or 1.0
        except ValueError:
            values["update_days"] = 1.0
    return values


# ── port forward ─────────────────────────────────────────────────────────

def _pf_check(row: dict, ctx: dict) -> tuple[list[str], dict[str, str]]:
    reasons = []
    if not _single_interface(row):
        reasons.append("interface_not_single")
    if clean(row.get("ipprotocol")) not in ("inet", "inet6"):
        reasons.append("ipprotocol_unsupported")  # blank / inet46 have no counterpart in OPNexus
    if rule_family.icmp6_conflict(clean(row.get("ipprotocol")), clean(row.get("protocol"))):
        reasons.append("icmp6_family")
    if not clean(row.get("protocol")):
        reasons.append("protocol_any")
    if on(row.get("nordr")):
        reasons.append("no_redirect")
    elif not clean(row.get("target")):
        reasons.append("no_target")
    if clean(row.get("pass")):
        reasons.append("filter_rule_linked")  # OPNexus sends pass "" (manual) and would cut the link
    if on(row.get("source.not")):
        reasons.append("negated_source")
    if on(row.get("destination.not")):
        reasons.append("negated_destination")
    if clean(row.get("natreflection")) not in ("", "purenat", "disable"):
        reasons.append("natreflection_unsupported")
    if not clean(row.get("descr")):
        reasons.append("no_description")
    if _too_long(PortForwardRule, _pf_build(row)):
        reasons.append("value_too_long")
    return reasons, {}


def _pf_build(row: dict) -> dict:
    return {
        "description": clean(row.get("descr")),
        "interface": clean(row.get("interface")),
        "ipprotocol": clean(row.get("ipprotocol")),
        "protocol": clean(row.get("protocol")),
        "source_net": clean(row.get("source.network")) or "any",
        "source_port": _port(row.get("source.port")),
        "destination_net": clean(row.get("destination.network")) or "any",
        "destination_port": _port(row.get("destination.port")),
        "target": clean(row.get("target")),
        "local_port": _port(row.get("local-port")),
        "natreflection": clean(row.get("natreflection")),
        "enabled": not on(row.get("disabled")),
    }


def _pf_info(row: dict) -> dict[str, str]:
    return {
        "interface_label": clean(row.get("%interface")) or clean(row.get("interface")),
        "protocol": clean(row.get("%protocol")) or clean(row.get("protocol")) or "any",
        "source": clean(row.get("source.network")) or "any",
        "source_port": clean(row.get("source.port")),
        "destination": clean(row.get("destination.network")) or "any",
        "destination_port": clean(row.get("destination.port")),
        "target": clean(row.get("target")),
        "target_port": clean(row.get("local-port")),
    }


# ── 1:1 NAT ──────────────────────────────────────────────────────────────

def _o2o_check(row: dict, ctx: dict) -> tuple[list[str], dict[str, str]]:
    reasons = []
    if not _single_interface(row):
        reasons.append("interface_not_single")
    if clean(row.get("type")) not in ("binat", "nat"):
        reasons.append("type_unsupported")
    if clean(row.get("natreflection")) not in ("", "enable", "disable"):
        reasons.append("natreflection_unsupported")
    if not clean(row.get("source_net")) or not clean(row.get("external")):
        reasons.append("incomplete")
    if not clean(row.get("description")):
        reasons.append("no_description")
    if _too_long(OneToOneRule, _o2o_build(row)):
        reasons.append("value_too_long")
    return reasons, {}


def _o2o_build(row: dict) -> dict:
    return {
        "description": clean(row.get("description")),
        "interface": clean(row.get("interface")),
        "source_net": clean(row.get("source_net")),
        "destination_net": clean(row.get("destination_net")) or "any",
        "source_not": on(row.get("source_not")),
        "destination_not": on(row.get("destination_not")),
        "enabled": on(row.get("enabled")),
        "type": clean(row.get("type")),
        "external": clean(row.get("external")),
        "natreflection": clean(row.get("natreflection")),
        "log": on(row.get("log")),
    }


def _o2o_info(row: dict) -> dict[str, str]:
    return {
        "interface_label": clean(row.get("%interface")) or clean(row.get("interface")),
        "type": clean(row.get("type")),
        "source": ("! " if on(row.get("source_not")) else "") + clean(row.get("source_net")),
        "destination": ("! " if on(row.get("destination_not")) else "") + (clean(row.get("destination_net")) or "any"),
        "external": clean(row.get("external")),
    }


# ── NPTv6 ────────────────────────────────────────────────────────────────

async def _fetch_npt(host: OpnsenseHost) -> list[dict]:
    return await npt_service.list_rules(host)


def _npt_check(row: dict, ctx: dict) -> tuple[list[str], dict[str, str]]:
    reasons = []
    if not _single_interface(row):
        reasons.append("interface_not_single")
    if not clean(row.get("source_net")):
        reasons.append("incomplete")
    if not clean(row.get("description")):
        reasons.append("no_description")
    if clean(row.get("trackif")) and clean(row.get("destination_net")):
        reasons.append("trackif_and_destination")       # the firewall refuses this combination; a hand-edited config.xml may hold it
    elif not npt_prefix._lengths_match(clean(row.get("source_net")), clean(row.get("destination_net"))):     # noqa: SLF001
        reasons.append("prefix_length_mismatch")
    if _too_long(NptRule, _npt_build(row)):
        reasons.append("value_too_long")
    return reasons, {}


def _npt_build(row: dict) -> dict:
    source, destination = clean(row.get("source_net")), clean(row.get("destination_net"))
    return {
        "description": clean(row.get("description")),
        "interface": clean(row.get("interface")),
        "source_net": npt_prefix.normalise(source) or source,
        "destination_net": (npt_prefix.normalise(destination) or destination) if destination else "",
        "trackif": clean(row.get("trackif")),
        "enabled": on(row.get("enabled")),
        "log": on(row.get("log")),
    }


def _npt_info(row: dict) -> dict[str, str]:
    return {
        "interface_label": clean(row.get("%interface")) or clean(row.get("interface")),
        "source": clean(row.get("source_net")),
        "destination": clean(row.get("destination_net")),
        "trackif": clean(row.get("%trackif")) or clean(row.get("trackif")),
    }


# ── categories ───────────────────────────────────────────────────────────

async def _fetch_categories(host: OpnsenseHost) -> list[dict]:
    return [{**row, "enabled": "1"} for row in await category_service.list_live(host)]


async def _category_context(db: AsyncSession, rows: list[dict]) -> dict:
    names = set((await db.scalars(select(FirewallCategory.name))).all())
    return {"central_names": names, "central_lower": {n.lower() for n in names}}


def _category_build(row: dict) -> dict:
    return {"name": clean(row.get("name")), "color": clean(row.get("color")).lstrip("#").lower()}


def _category_check(row: dict, ctx: dict) -> tuple[list[str], dict[str, str]]:
    reasons = []
    name = clean(row.get("name"))
    if name in ctx["central_names"]:
        reasons.append("name_exists")
    elif name.lower() in ctx["central_lower"]:
        reasons.append("name_conflict_case")        # the same name in another spelling is central already: two would confuse on the firewall
    if row.get("auto") in (True, "1", 1):
        reasons.append("auto_category")
    if _too_long(FirewallCategory, _category_build(row)):
        reasons.append("value_too_long")
    return reasons, {}


def _category_info(row: dict) -> dict[str, str]:
    return {"color": clean(row.get("color")), "auto": "1" if row.get("auto") in (True, "1", 1) else "0"}


# ── outbound NAT ─────────────────────────────────────────────────────────

async def _fetch_outbound(host: OpnsenseHost) -> list[dict]:
    # In automatic/disabled mode OPNsense does not list manual rules at all (see module docstring):
    # say so instead of showing an empty list.
    state = await host_mode(host)
    if not state["can_deploy"]:
        raise api_error(409, ErrorCode.OUTBOUND_MODE_BLOCKS_ADOPT, host=host.name, mode=state["mode"])
    return await _fetch_nat(opnsense_client.search_outbound_nat_rules)(host)


def _snat_check(row: dict, ctx: dict) -> tuple[list[str], dict[str, str]]:
    reasons = []
    if not _single_interface(row):
        reasons.append("interface_not_single")
    if on(row.get("nonat")):
        reasons.append("no_nat_rule")
    if clean(row.get("ipprotocol")) not in ("inet", "inet6"):
        reasons.append("ipprotocol_unsupported")
    if rule_family.icmp6_conflict(clean(row.get("ipprotocol")), clean(row.get("protocol"))):
        reasons.append("icmp6_family")
    if not clean(row.get("protocol")):
        reasons.append("protocol_missing")
    if not clean(row.get("description")):
        reasons.append("no_description")
    if _too_long(OutboundNatRule, _snat_build(row)):
        reasons.append("value_too_long")
    return reasons, {}


def _snat_build(row: dict) -> dict:
    return {
        "description": clean(row.get("description")),
        "interface": clean(row.get("interface")),
        "source_net": clean(row.get("source_net")) or "any",
        "destination_net": clean(row.get("destination_net")) or "any",
        "source_not": on(row.get("source_not")),
        "destination_not": on(row.get("destination_not")),
        "enabled": on(row.get("enabled")),
        "ipprotocol": clean(row.get("ipprotocol")),
        "protocol": clean(row.get("protocol")),
        "source_port": _port(row.get("source_port")),
        "destination_port": _port(row.get("destination_port")),
        "target": clean(row.get("target")),
        "target_port": _port(row.get("target_port")),
    }


def _snat_info(row: dict) -> dict[str, str]:
    return {
        "interface_label": clean(row.get("%interface")) or clean(row.get("interface")),
        "protocol": clean(row.get("protocol")) or "any",
        "source": ("! " if on(row.get("source_not")) else "") + (clean(row.get("source_net")) or "any"),
        "source_port": clean(row.get("source_port")),
        "destination": ("! " if on(row.get("destination_not")) else "") + (clean(row.get("destination_net")) or "any"),
        "destination_port": clean(row.get("destination_port")),
        "target": clean(row.get("target")),
        "target_port": clean(row.get("target_port")),
    }


KINDS: dict[str, Kind] = {
    "alias": Kind(
        key="alias", model=FirewallAlias, deployment=AliasDeployment, fk="alias_id",
        uuid_attr="opnsense_alias_uuid", fetch=_fetch_aliases, check=_alias_check,
        title=lambda row: clean(row.get("name")), info=_alias_info, build=_alias_build,
        payload=alias_deploy_service._build_payload, revision=alias_policy_service.revision,
        context=_alias_context, refs=_alias_refs, name=lambda row: clean(row.get("name")), identity="name",
    ),
    "port_forward": Kind(
        key="port_forward", model=PortForwardRule, deployment=PortForwardDeployment, fk="port_forward_id",
        uuid_attr="opnsense_port_forward_uuid", fetch=_fetch_nat(opnsense_client.search_port_forward_rules),
        check=_pf_check, title=lambda row: clean(row.get("descr")), info=_pf_info, build=_pf_build,
        payload=port_forward_deploy_service._build_payload, revision=port_forward_policy_service.revision,
        kept=lambda row: _kept(row, ("log", "poolopts", "tag", "tagged", "nosync", "categories")),
    ),
    "one_to_one": Kind(
        key="one_to_one", model=OneToOneRule, deployment=OneToOneDeployment, fk="one_to_one_id",
        uuid_attr="opnsense_one_to_one_uuid", fetch=_fetch_nat(opnsense_client.search_one_to_one_rules),
        check=_o2o_check, title=lambda row: clean(row.get("description")), info=_o2o_info, build=_o2o_build,
        payload=one_to_one_deploy_service._build_payload, revision=one_to_one_policy_service.revision,
        kept=lambda row: _kept(row, ("categories",)),
    ),
    "npt": Kind(
        key="npt", model=NptRule, deployment=NptDeployment, fk="npt_id",
        uuid_attr="opnsense_npt_uuid", fetch=_fetch_npt,
        check=_npt_check, title=lambda row: clean(row.get("description")), info=_npt_info, build=_npt_build,
        payload=npt_deploy_service._build_payload, revision=npt_policy_service.revision,
        kept=lambda row: ["sequence"] * bool(clean(row.get("sequence"))) + _kept(row, ("categories",)),
    ),
    "category": Kind(
        key="category", model=FirewallCategory, deployment=CategoryDeployment, fk="category_id",
        uuid_attr="opnsense_category_uuid", fetch=_fetch_categories,
        check=_category_check, title=lambda row: clean(row.get("name")), info=_category_info, build=_category_build,
        payload=category_deploy_service._build_payload, revision=category_policy_service.revision,
        context=_category_context, identity="name",
    ),
    "outbound_nat": Kind(
        key="outbound_nat", model=OutboundNatRule, deployment=OutboundNatDeployment, fk="outbound_nat_id",
        uuid_attr="opnsense_outbound_nat_uuid", fetch=_fetch_outbound,
        check=_snat_check, title=lambda row: clean(row.get("description")), info=_snat_info, build=_snat_build,
        payload=outbound_nat_deploy_service._build_payload, revision=outbound_nat_policy_service.revision,
        kept=lambda row: _kept(row, ("log", "staticnatport", "poolopts", "poolopts_sourcehashkey", "tag", "tagged",
                                      "nosync", "endpoint-independent", "categories")),
    ),
}


# ── engine ───────────────────────────────────────────────────────────────

async def _managed_uuids(db: AsyncSession, kind: Kind, host: OpnsenseHost) -> set[str]:
    column = getattr(kind.deployment, kind.uuid_attr)
    rows = await db.scalars(select(column).where(kind.deployment.host_id == host.id, column.is_not(None)))
    return set(rows.all())


def _resolve_references(kind: Kind, entries: list[Entry], rows: list[dict], managed: set[str], ctx: dict) -> list[Entry]:
    """Aliases may refer to other aliases by name. A reference to a live alias OPNexus does not manage
    (and that is not OPNsense's own) would be dangling in the central model, so the referring alias
    waits until its target is managed. Returns the entries in an order in which they can be adopted
    in ONE run (dependencies first); entries whose references can never be satisfied (target is a
    url alias, a user-defined external alias, ...) keep the reason `references_unmanaged_alias`."""
    live = {kind.name(r): r for r in rows}
    available = set(ctx["central_names"])
    available |= {n for n, r in live.items() if _alias_is_system(r) or clean(r.get("uuid")) in managed}

    candidates = [e for e in entries if not e.reasons]
    for entry in candidates:
        missing = {ref for ref in kind.refs(entry.row) if ref in live and ref not in available}
        if missing:
            entry.reasons.append("references_unmanaged_alias")
            entry.details["references_unmanaged_alias"] = ", ".join(sorted(missing))

    order: list[Entry] = []
    ready = set(available)
    progress = True
    while progress:
        progress = False
        for entry in candidates:
            if entry in order:
                continue
            if all(ref not in live or ref in ready for ref in kind.refs(entry.row)):
                order.append(entry)
                ready.add(kind.name(entry.row))
                progress = True
    for entry in order:
        entry.bulk = "references_unmanaged_alias" in entry.reasons
    return order


async def _plan(db: AsyncSession, kind: Kind, host: OpnsenseHost) -> tuple[list[Entry], list[Entry]]:
    """(all unmanaged entries with their reasons, the ones adoptable in one run in a safe order)."""
    rows = await kind.fetch(host)
    managed = await _managed_uuids(db, kind, host)
    ctx = await kind.context(db, rows) if kind.context else {}
    central = await adopt_link_service.load_central(db, kind.link_spec)
    category_names = await category_adopt_service.central_names(db) if kind.key == "alias" else set()
    entries = []
    for row in rows:
        if clean(row.get("uuid")) in managed:
            continue
        reasons, details = kind.check(row, ctx)
        entry = Entry(row, list(reasons), dict(details))
        if kind.key == "alias":
            entry.categories = category_adopt_service.names_of(row)
            entry.categories_kept = category_adopt_service.kept_for(row, category_names)
        if reasons != ["system"]:
            entry.matches, entry.similar = adopt_link_service.find(central, kind.link_spec, host, kind.build(row))
            if kind.key == "alias":
                entry.matches, entry.similar = category_adopt_service.refine(entry.matches, entry.similar, row)    # an exact twin with other categories is only a hint
        entries.append(entry)
    if kind.refs:
        order = _resolve_references(kind, entries, rows, managed, ctx)
    else:
        order = [e for e in entries if not e.reasons]
    return entries, order


def _bulk_actions(entries: list[Entry], order: list[Entry], link_existing: bool) -> dict[str, tuple[str, Any]]:
    """What "adopt all" does with each entry: ("link", central object) when exactly one central twin exists
    (and no other entry of this run took it), ("new", None), or nothing. One function for the dialog's
    summary and for the real run, so they cannot disagree. Several twins are never guessed between."""
    actions: dict[str, tuple[str, Any]] = {}
    taken: set = set()
    if link_existing:
        for entry in entries:
            if entry.linkable and len(entry.matches) == 1 and entry.matches[0].obj.id not in taken:
                actions[entry.uuid] = ("link", entry.matches[0].obj)
                taken.add(entry.matches[0].obj.id)
    for entry in order:
        if link_existing and entry.busy_twin:
            continue
        actions.setdefault(entry.uuid, ("new", None))
    return actions


CHOOSABLE = ("description", "categories")


def _choices(kind: Kind, entry: Entry, match, category_names: set[str]) -> dict:
    """An alias of the same name that differs in nothing but the description and/or the categories can be linked once the operator says which side counts
    (``choose``). Categories OPNexus cannot represent are named (``categories_blocked``) and then nothing is offered."""
    if kind.key != "alias" or not set(entry.reasons) <= LINK_TOLERATED:
        return {}
    return category_adopt_service.link_choices(match, entry.row, category_names, CHOOSABLE)


def _describe(kind: Kind, entry: Entry, category_names: set[str], action: str | None = None) -> dict:
    spec = kind.link_spec
    return {
        "matches": [adopt_link_service.describe(spec, m) for m in entry.matches],
        "similar": [{**adopt_link_service.describe(spec, m), **_choices(kind, entry, m, category_names)} for m in entry.similar],
        "linkable": entry.linkable,
        "bulk_action": action,
        "uuid": entry.uuid,
        "title": kind.title(entry.row),
        "enabled": on(entry.row.get("enabled")) if "disabled" not in entry.row else not on(entry.row.get("disabled")),
        "adoptable": not entry.reasons,
        "bulk_adoptable": not entry.reasons or entry.bulk,
        "reasons": entry.reasons,
        "reason_details": entry.details,
        "kept": kind.kept(entry.row) + (["categories"] if entry.categories_kept else []),
        "info": {**kind.info(entry.row), **({"categories": ", ".join(entry.categories)} if entry.categories else {})},
    }


async def list_unmanaged(db: AsyncSession, kind_key: str, host: OpnsenseHost) -> list[dict]:
    kind = KINDS[kind_key]
    entries, order = await _plan(db, kind, host)
    actions = _bulk_actions(entries, order, True)
    category_names = await category_adopt_service.central_names(db) if kind.key == "alias" else set()
    described = [_describe(kind, e, category_names, actions.get(e.uuid, ("skip", None))[0]) for e in entries]
    for entry, item in zip(entries, described):
        interface = clean(entry.row.get("interface")) if kind.key != "alias" else ""
        item["interface_roles"] = roles_matching(host, interface) if interface else []
    return described


def _create(db: AsyncSession, kind: Kind, host: OpnsenseHost, entry: Entry):
    extra = {"categories": []} if kind.key == "alias" else {}      # a loaded (empty) collection: the categories are set on it right after
    obj = kind.model(**kind.build(entry.row), targets=[host], groups=[], **extra)
    db.add(obj)
    return obj


async def _record(db: AsyncSession, kind: Kind, host: OpnsenseHost, obj, remote_uuid: str) -> None:  # payload resolved for this host
    await db.flush()
    kind.revision(db, obj, ADOPT_NOTE)
    db.add(kind.deployment(**{
        kind.fk: obj.id, "host_id": host.id, "status": "success", "message": ADOPT_MESSAGE,
        kind.uuid_attr: remote_uuid, "last_payload": kind.payload(obj, host), "previous_payload": None,
    }))
    await db.flush()


async def adopt(db: AsyncSession, kind_key: str, host: OpnsenseHost, remote_uuid: str, link_to=None, interface_role: str | None = None,
                description_from: str | None = None, categories_from: str | None = None):
    """Takes over one object as a NEW central object, or - with `link_to` - links it to that existing
    central object (adopt_link_service). Either way the live state is read fresh here."""
    kind = KINDS[kind_key]
    if link_to is not None:
        existing = await db.scalar(select(kind.deployment).where(
            kind.deployment.host_id == host.id, getattr(kind.deployment, kind.uuid_attr) == remote_uuid))
        if existing is not None:
            if getattr(existing, kind.fk) == link_to:
                return await db.get(kind.model, link_to)  # second click: already linked, nothing to do
            raise NotAdoptable(["already_managed"])
    entries, _ = await _plan(db, kind, host)
    entry = next((e for e in entries if e.uuid == remote_uuid), None)
    if entry is None:
        # either gone from the host or already managed
        if remote_uuid in await _managed_uuids(db, kind, host):
            raise NotAdoptable(["already_managed"])
        raise NotFoundOnHost(remote_uuid)
    return await _take(db, kind, host, entry, link_to, interface_role, description_from, categories_from)


async def _take(db: AsyncSession, kind: Kind, host: OpnsenseHost, entry: Entry, link_to=None, interface_role: str | None = None,
                description_from: str | None = None, categories_from: str | None = None):
    """One planned entry taken over: linked to ``link_to``, or (without it) recorded as a new central object."""
    remote_uuid = entry.uuid
    if link_to is not None:
        if not set(entry.reasons) <= LINK_TOLERATED:
            raise NotAdoptable(entry.reasons, entry.details)
        target = await db.get(kind.model, link_to) if kind.key == "alias" else None
        extra = category_adopt_service.link_diff(target, entry.row) if target is not None else []
        choices = {"description_from": description_from, "categories_from": categories_from,
                   "firewall_categories": lambda: category_adopt_service.firewall_categories(db, host, entry.row)} if kind.key == "alias" else {}
        obj = await adopt_link_service.link(db, kind.link_spec, host, link_to, remote_uuid, kind.build(entry.row), extra_diff=extra, **choices)
        if kind.key == "alias":
            await category_adopt_service.register_linked(db, host, obj, entry.row)
        return obj
    if entry.reasons:
        raise NotAdoptable(entry.reasons, entry.details)
    obj = _create(db, kind, host, entry)
    obj.adopt_kept = kind.kept(entry.row)       # not stored: the answer of the adoption names what stays as it is on the firewall (routers/adopt_routes.py)
    if kind.key == "alias":
        if await category_adopt_service.attach(db, host, obj, entry.row) == "kept":     # the categories it carries, matched by name; nothing is written to the firewall
            obj.adopt_kept = [*obj.adopt_kept, "categories"]
    if interface_role:
        if kind.key in ("alias", "category"):
            raise NotAdoptable(["role_not_applicable"])
        obj.interface = interface_role_for(host, interface_role, clean(entry.row.get("interface")))
    await _record(db, kind, host, obj, remote_uuid)
    return obj


async def apply_choices(db: AsyncSession, kind_key: str, host: OpnsenseHost, choices: list, attempt) -> None:
    """The take-over assistant: the operator's choice per object of one kind (each with ``uuid``, ``action`` "new" | "link", ``link_to``, ``interface_role``,
    ``description_from``, ``categories_from``), with one live read for all of them. Linked first, then new in dependency order (as ``adopt_all``). ``attempt(choice, title, work)``
    runs ``work(host)`` on its own savepoint and records the outcome, so one refusal leaves the others standing."""
    kind = KINDS[kind_key]
    wanted = {c.uuid: c for c in choices}
    entries, order = await _plan(db, kind, host)
    found = {e.uuid: e for e in entries}
    managed = await _managed_uuids(db, kind, host)
    position = {e.uuid: n for n, e in enumerate(order)}
    ranked = sorted(choices, key=lambda c: (c.action != "link", position.get(c.uuid, len(position))))
    available: set[str] = set()
    if kind.refs:
        rows = [e.row for e in entries]
        live = {kind.name(r) for r in rows}
        central = set((await db.scalars(select(FirewallAlias.name))).all())
        # a live name that is not among the unmanaged entries is managed or not there at all: only the unmanaged ones can be missing
        pending = {kind.name(r) for r in rows if not _alias_is_system(r)} - central
        available = (live | central) - pending
    for choice in ranked:
        entry = found.get(wanted[choice.uuid].uuid)

        async def work(current: OpnsenseHost, entry=entry, choice=choice):
            if entry is None:
                if choice.uuid in managed:
                    raise NotAdoptable(["already_managed"])
                raise NotFoundOnHost(choice.uuid)
            if choice.action == "link":
                await _take(db, kind, current, entry, choice.link_to, description_from=choice.description_from, categories_from=choice.categories_from)
                return
            reasons = [r for r in entry.reasons if not (r == "references_unmanaged_alias" and entry.bulk)]
            if reasons:
                raise NotAdoptable(reasons, entry.details)
            if kind.refs:
                missing = sorted(ref for ref in kind.refs(entry.row) if ref in pending and ref not in available)
                if missing:
                    raise NotAdoptable(["references_unmanaged_alias"], {"references_unmanaged_alias": ", ".join(missing)})
            fresh = Entry(entry.row, [], entry.details, categories=entry.categories, categories_kept=entry.categories_kept)
            await _take(db, kind, current, fresh, interface_role=choice.interface_role)

        title = kind.title(entry.row) if entry else choice.uuid
        if await attempt(choice, title, work) and kind.refs and entry:
            available.add(kind.name(entry.row))


async def adopt_all(db: AsyncSession, kind_key: str, host: OpnsenseHost, link_existing: bool = False) -> dict:
    """Adopts everything adoptable in one transaction (the caller commits), nested aliases in
    dependency order. With `link_existing`, entries with exactly one exact central twin are linked to it
    instead (see _bulk_actions). System objects are not reported; everything else that stays behind is,
    with reasons."""
    kind = KINDS[kind_key]
    entries, order = await _plan(db, kind, host)
    actions = _bulk_actions(entries, order, link_existing)
    adopted = []
    done: set[str] = set()
    for entry in entries:  # linked first: their names are central already, so nested aliases can refer to them
        action, target = actions.get(entry.uuid, ("skip", None))
        if action == "link":
            extra = category_adopt_service.link_diff(target, entry.row) if kind.key == "alias" else []
            obj = await adopt_link_service.link(db, kind.link_spec, host, target.id, entry.uuid, kind.build(entry.row), extra_diff=extra)
            if kind.key == "alias":
                await category_adopt_service.register_linked(db, host, obj, entry.row)
            adopted.append({"uuid": entry.uuid, "title": kind.title(entry.row), "id": obj.id, "linked": True})
            done.add(entry.uuid)
    for entry in order:
        if actions.get(entry.uuid, ("skip", None))[0] != "new":
            continue
        obj = _create(db, kind, host, entry)
        if kind.key == "alias":
            await category_adopt_service.attach(db, host, obj, entry.row)
        await _record(db, kind, host, obj, entry.uuid)
        adopted.append({"uuid": entry.uuid, "title": kind.title(entry.row), "id": obj.id, "linked": False})
        done.add(entry.uuid)
    skipped = [
        {"uuid": e.uuid, "title": kind.title(e.row),
         "reasons": e.reasons + (["twin_busy"] if link_existing and e.busy_twin else []), "reason_details": e.details}
        for e in entries if e.uuid not in done and e.reasons != ["system"]
    ]
    return {"adopted": adopted, "skipped": skipped}
