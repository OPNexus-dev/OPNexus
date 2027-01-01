"""Changes to VLANs, virtual IPs, gateways and static routes of ONE firewall.

Unlike rules, these objects are specific to a firewall (own IPs, own VLAN
layout), so there is no central copy and no multi-host push: the firewall is the
source of truth and every change goes straight to it, but only through a
preview/execute pair:

  preview  reads the live state, computes the diff and the risks, and returns a
           token that covers exactly that state.
  execute  re-reads the live state, refuses if it no longer matches the token,
           refuses risky changes without an explicit acknowledgement, saves a
           fresh config backup, writes the object, applies it, and reads it back
           to check that the firewall really holds what was asked for.

The main risk is cutting the connection OPNexus itself uses (the interface or
address the firewall is reached on, the default route, a route that swallows the
management address). Those cases are detected from the firewall's own
interface list and need the acknowledgement. OPNexus cannot undo a change that
cuts it off, so there is deliberately NO automatic rollback here — the backup
taken before the change is the way back.

Secrets (the CARP password) are never returned, hashed into the token only, and
never written to the audit log.
"""
import asyncio
import hashlib
import json
import logging
import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import audit_service, backup_store, ha_sync_service, dns_e8_service, dhcrelay_guard, isc_source, network_kinds_dhcp, network_kinds_dns, network_service, opnsense_client, syslog_guard, tunable_guard, tunable_health
from app.services.deploy_lease import resource_lease
from app.services.host_maintenance_service import ensure_no_maintenance
from app.services.network_kinds_core import SECRET_FIELDS, SINGLETON_KINDS, explode_deep, flatten, memoized, redact_secrets
from app.services.network_kinds_core import explode as _explode
from app.services.network_kinds_core import ip as _ip
from app.services.network_kinds_core import network as _network
from app.services.network_kinds_core import risk as _risk
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError
from app.services.guarded_change import gate as guarded_change_gate
# The kinds of DNS and DHCP live in their own modules (1.44 Phase 2, P2-00). The names below stay importable from here, as before the split.
from app.services.network_kinds_dhcp import (  # noqa: F401
    DHCP_KINDS, DHCP_SYNC_ITEMS, KEA_AUTOCOLLECT_FIELDS, RANGE_KINDS, RESERVATION_FIELDS, RESOLVE_SECONDS, _assess_dhcp_lockout, _ips, _macs, _own_macs,
    assess_dhcp, change_labels, dhcp_context, release_guard_throttle, validate_kea,
)
from app.services.network_kinds_dns import (  # noqa: F401
    COLUMN_SOURCE, DIGITS_ONLY, DNS_KINDS, FIELD_CHARS, FORWARD_TYPES, LIST_FIELDS, RUNNING_CHECK_KINDS, SENSITIVE_FIELDS, assess_dns, audit_view, base_url_hostname,
    dns_change_labels, dns_context, ensure_forward_type, normalise_list, present, redact_message, require_fields, sensitive_values, unbound_running, validate_dns, wait_until_running,
)

# Only these fields can be sent; anything else is rejected, never forwarded. The DNS and DHCP kinds bring their own tables
# (network_kinds_dns / network_kinds_dhcp); the flow works on the merge of all three.
logger = logging.getLogger(__name__)

CORE_FIELDS: dict[str, set[str]] = {
    "vlan": {"if", "tag", "pcp", "proto", "descr"},
    "vip": {"interface", "mode", "network", "vhid", "advbase", "advskew", "password", "descr", "nosync", "peer", "peer6"},
    "gateway": {"disabled", "name", "descr", "interface", "ipprotocol", "gateway", "defaultgw", "fargw",
                "monitor_disable", "monitor", "priority", "weight"},
    "route": {"network", "gateway", "descr", "enabled"},
    "tunable": {"tunable", "value", "descr"},
    "cron_job": {"enabled", "minutes", "hours", "days", "months", "weekdays", "who", "command", "parameters", "description"},
    "syslog_destination": {"enabled", "transport", "program", "level", "facility", "hostname", "port", "rfc5424", "description"},
    "gateway_group": {"name", "item", "item2", "item3", "item4", "item5", "trigger", "poolopts", "descr"},
    "lagg": {"members", "primary_member", "proto", "lacp_fast_timeout", "use_flowid", "lagghash", "lacp_strict", "mtu", "descr"},
    "bridge": {"members", "linklocal", "enablestp", "proto", "descr"},
    "loopback": {"deviceId", "description"},
    "gre": {"local-addr", "remote-addr", "tunnel-local-addr", "tunnel-remote-addr", "tunnel-remote-net", "descr"},
    "gif": {"local-addr", "remote-addr", "tunnel-local-addr", "tunnel-remote-addr", "tunnel-remote-net", "descr"},
    "vxlan": {"deviceId", "vxlanid", "vxlanlocal", "vxlanlocalport", "vxlanremote", "vxlanremoteport", "vxlangroup", "vxlandev"},
    "interface": {"if", "descr", "enable", "type4", "ipaddr", "gateway", "type6", "ipaddrv6", "gatewayv6", "mtu",
                  "blockpriv", "blockbogons", "lock"},
}
FIELDS: dict[str, set[str]] = {**CORE_FIELDS, **network_kinds_dns.FIELDS, **network_kinds_dhcp.FIELDS}
# Secret fields: the shared object of network_kinds_core (``flatten`` reads it), extended by the kind modules.
for _part in (network_kinds_dns, network_kinds_dhcp):
    for _kind, _names in _part.SECRET_FIELDS.items():
        SECRET_FIELDS.setdefault(_kind, set()).update(_names)
# Section of HostNetwork that must be readable for the kind to be managed on this firewall.
SECTION = {"vlan": "vlans", "vip": "vips", "gateway": "gateways", "route": "routes", "interface": "assignments",
           **network_kinds_dns.SECTION, **network_kinds_dhcp.SECTION}
# Columns the generic object lists show (the firewall's own field names). Lists never carry fields outside FIELDS.
CORE_OBJECT_COLUMNS: dict[str, list[str]] = {
    "tunable": ["tunable", "value", "default_value", "type", "descr"],      # 1.47 B-5: `type` (w = runtime, t = boot) says whether a change acts at once
    "cron_job": ["enabled", "minutes", "hours", "days", "months", "weekdays", "command", "description"],
    "syslog_destination": ["enabled", "transport", "hostname", "port", "program", "level", "description"],
    "gateway_group": ["name", "item", "item2", "item3", "trigger", "descr"],
    "lagg": ["laggif", "members", "proto", "descr"],
    "bridge": ["bridgeif", "members", "proto", "descr"],
    "loopback": ["deviceId", "description"],
    "gre": ["greif", "local-addr", "remote-addr", "tunnel-local-addr", "tunnel-remote-addr", "descr"],
    "gif": ["gifif", "local-addr", "remote-addr", "tunnel-local-addr", "tunnel-remote-addr", "descr"],
    "vxlan": ["deviceId", "vxlanid", "vxlanlocal", "vxlanremote", "vxlangroup", "vxlandev"],
}
OBJECT_COLUMNS: dict[str, list[str]] = {**CORE_OBJECT_COLUMNS, **network_kinds_dns.OBJECT_COLUMNS, **network_kinds_dhcp.OBJECT_COLUMNS}
# These change how the network is wired. The others (DNS/DHCP data) cannot cut the connection by themselves; where OPNexus's own address can
# come from the firewall's DHCP (or Unbound resolves its name) they have their own checks: DNS_KINDS (hostname_dns) and DHCP_KINDS (WP-18).
# The kinds whose apply is a download: a read-back of the configuration cannot say the lists are loaded (P2-18).
LOADING_KINDS = frozenset({"dns_dnsbl"})
RELAY_OFF_NOT_DELETED_NOTE = "Relay ausgeschaltet, das Löschen wurde abgelehnt: Das Relay ist jetzt aus und besteht noch"
WIRING_KINDS = {"vlan", "vip", "gateway", "route", "interface", "lagg", "bridge", "gre", "gif", "vxlan"}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# One field takes a line break on purpose: the pools of a Kea subnet are one per line (P2-20: the move from ISC merges several ranges into one subnet). Only the
# line feed; every other control character, and a carriage return, stays refused. UNCHECKED against a live Kea that the firewall takes the lines as separate pools
# (live step L-D2): until then a refusal of the firewall rolls the batch back, it never half-applies.
MULTILINE_FIELDS = {("kea_subnet", "pools")}
_CONTROL_LINES = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
# Integer ranges of the firewall's own model (Interfaces/Vlan.xml, Interfaces/Vip.xml, read 2026-10-23). Checked before the
# preview so a wrong number is a 422 with the field name, not a 502 after the firewall refused it (T6 of the 1.31.0 test
# run). Only fields whose range is stated in the model; an empty value is left to the firewall (e.g. vhid of a non-CARP VIP).
RANGES: dict[tuple[str, str], tuple[int, int]] = {
    ("vlan", "tag"): (1, 4094), ("vlan", "pcp"): (0, 7),
    ("vip", "vhid"): (1, 255), ("vip", "advbase"): (1, 254), ("vip", "advskew"): (0, 254),
    ("syslog_destination", "port"): (1, 65535),      # 1.47 B-5; an empty port is the firewall's default (514)
}


# The lists of the DNS kinds (networks, domains) are longer than one line of text: OPNsense's own default for the private ranges is 201 characters.
LIST_FIELD_CHARS = 4000


def validate_fields(kind: str, fields: dict) -> dict[str, str]:
    allowed = FIELDS[kind]
    clean: dict[str, str] = {}
    for key, value in fields.items():
        if key not in allowed:
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=str(key)[:40])
        if isinstance(value, bool):
            value = "1" if value else "0"
        if value is None:
            value = ""
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=key)
        text = str(value).strip()
        if len(text) > FIELD_CHARS.get((kind, key), LIST_FIELD_CHARS if (kind, key) in LIST_FIELDS else 255) or (_CONTROL_LINES if (kind, key) in MULTILINE_FIELDS else _CONTROL).search(text):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=key)
        bounds = RANGES.get((kind, key))
        if bounds and text and not (text.isdecimal() and bounds[0] <= int(text) <= bounds[1]):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=key)
        if (kind, key) in DIGITS_ONLY and text and not (text.isascii() and text.isdecimal()):
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=key)
        clean[key] = normalise_list(kind, key, text)
    network_kinds_dhcp.check_fields(kind, clean)
    clean = network_kinds_dhcp.normalize(kind, clean)
    if kind in SINGLETON_KINDS:
        try:
            opnsense_client._nest_deep(clean)      # two paths that cannot both be sent (one the parent of the other) are refused here, before any backup or audit
        except ValueError as exc:
            raise api_error(422, ErrorCode.NETWORK_FIELD_INVALID, field=str(exc)[:40]) from exc
    return clean


# 1.47 B-5: the HA sync item that copies a kind (the whole section is copied: a change on the receiver is lost at the next sync).
SYSTEM_SYNC_ITEM = {"tunable": ha_sync_service.SYSCTL, "syslog_destination": ha_sync_service.SYSLOG}
SYSTEM_SYNC_LABEL = {ha_sync_service.SYSCTL: "System Tunables", ha_sync_service.SYSLOG: "System logging"}      # the names OPNsense's sync page shows


async def system_context(db: AsyncSession, host: OpnsenseHost, kind: str) -> dict:
    """The role of the firewall in the config sync of the item that copies this kind (tunables, log targets): ``{"system_sync": SyncRole, "system_item": id, "system_receivers":
    [names]}`` (the receivers only for a source), empty for another kind or a firewall that is in no cluster."""
    item = SYSTEM_SYNC_ITEM.get(kind)
    if item is None or not host.cluster_name:
        return {}
    sync = await ha_sync_service.sync_role(db, host, item)
    context: dict = {"system_sync": sync, "system_item": item}
    if sync.role == "source":
        nodes = list((await db.scalars(select(OpnsenseHost).where(
            OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all())
        received = await ha_sync_service.receiver_items(nodes)
        context["system_receivers"] = sorted(name for name, items in received.items() if item in items and name != host.name)
    return context


def assess_system_sync(context: dict, warnings: list, blocks: list) -> None:
    """The HA rules of tunables and log targets: the receiver of the sync is blocked (the next sync overwrites the change), the source warns that the sync copies the change
    to its partner, an unreadable role warns. ``context["written_too"]``: the firewalls the same job writes as well (a receiver whose source is one of them is not blocked, and
    a partner that is written too is not told about)."""
    sync = context.get("system_sync")
    if sync is None:
        return
    item, name = SYSTEM_SYNC_LABEL[context["system_item"]], context.get("host_name") or ""
    written = set(context.get("written_too") or ())
    if sync.role == "receiver" and sync.source_host not in written:
        blocks.append(_risk("system_ha_sync_receiver", host=name, item=item, source=sync.source_host))
    elif sync.role == "unknown":
        warnings.append(_risk("system_ha_sync_unclear", host=name, item=item, unreadable=", ".join(sync.unreadable) or name))
    elif sync.role == "source":
        receivers = [r for r in context.get("system_receivers") or [] if r not in written]
        if receivers:
            warnings.append(_risk("system_sync_copies_to_partner", host=name, item=item, receivers=", ".join(receivers)))


def vault_fields(kind: str) -> set[str]:
    """The fields of a kind that a stored approval request keeps out of the database (in its private file, like a CARP password): the secrets, and the values
    that must not sit in the clear anywhere (the list URLs of a blocklist policy can carry a token)."""
    return SECRET_FIELDS.get(kind, set()) | SENSITIVE_FIELDS.get(kind, set())


def settings_kinds_without_a_service() -> list[str]:
    """Settings kinds that have fields (a non-empty whitelist) but are in neither DHCP_KINDS nor DNS_KINDS: for those the HA-sync block of the
    service (Kea on the receiver, Unbound) would not apply. A test keeps this empty, so filling a whitelist cannot bypass the block by forgetting the map."""
    return sorted(k for k in SINGLETON_KINDS if FIELDS.get(k) and k not in DHCP_KINDS and k not in DNS_KINDS)


def assess(kind: str, action: str, uuid: str | None, before: dict, after: dict,
           net, mgmt_addresses: set, peers: list[str], context: dict | None = None) -> tuple[list[dict], list[dict], list[dict]]:
    """Returns (risks needing acknowledgement, plain warnings, hard blocks)."""
    risks: list[dict] = []
    warnings: list[dict] = []
    blocks: list[dict] = []
    mgmt_device = net.management_device
    mgmt_iface = next((i for i in net.interfaces if i.device == mgmt_device), None)
    mgmt_ident = mgmt_iface.identifier if mgmt_iface else None

    if SECTION.get(kind) in net.unavailable:
        blocks.append(_risk("api_unavailable", section=SECTION[kind]))
    if mgmt_device is None and kind in WIRING_KINDS:
        # We cannot tell what this change could cut, so treat every change to existing objects as risky.
        if action in ("set", "del"):
            risks.append(_risk("management_unknown"))

    context = context or {}
    # DNS and DHCP kinds: their own checks (network_kinds_dns / network_kinds_dhcp), in the order they always had.
    assess_dns(kind, action, before, after, context, risks, warnings, blocks)
    assess_dhcp(kind, action, before, after, context, risks, warnings, blocks)

    if kind == "interface":
        if not net.can_configure_interfaces:
            blocks.append(_risk("interface_api_unavailable"))
        if context.get("pending"):
            blocks.append(_risk("interface_changes_pending"))
        if action in ("set", "del") and mgmt_ident and uuid == mgmt_ident:
            risks.append(_risk("management_interface", device=mgmt_device))
        if action == "del" and before.get("lock") == "1":
            # OPNsense refuses to remove a locked interface; say so now instead of failing at apply time.
            blocks.append(_risk("interface_locked"))
        if action == "del":
            rules = context.get("rules_using") or []
            if rules:
                risks.append(_risk("interface_rules_removed", count=len(rules), names=", ".join(rules[:5])))
        if action == "del" and context.get("isc_section"):
            isc = context["isc_section"]
            warnings.append(_risk("interface_isc_section", ranges=isc["ranges"], reservations=isc["reservations"]))
        if action in ("set", "del") and uuid in ("wan", "lan") and uuid != mgmt_ident:
            warnings.append(_risk("core_interface", name=uuid))

    if kind in ("lagg", "bridge"):
        members = {m for side in (before, after) for m in side.get("members", "").split(",") if m}
        if mgmt_device and mgmt_device in members:
            risks.append(_risk("management_member", device=mgmt_device))
        elif mgmt_device is None and action in ("set", "del"):
            pass  # already covered by management_unknown above
    if kind == "cron_job":
        # A job another service registered (IDS: "ids rule updates", origin "IDS") cannot be deleted, and its command and parameters cannot be changed: the firewall refuses
        # both ("Cannot delete this automatically registered cron job."). Saying so now is better than a refusal after the preview said "can execute" (live test of 1.47 B-3).
        origin = str(context.get("cron_origin") or "").strip()
        if origin and origin != "cron":
            if action == "del":
                blocks.append(_risk("cron_service_job", origin=origin))
            elif action == "set" and any(before.get(k, "") != after.get(k, "") for k in ("command", "parameters")):
                blocks.append(_risk("cron_service_job_command", origin=origin))
    if kind == "tunable":
        # sysctl values can change how the whole system behaves (and some only apply after a reboot).
        risks.append(_risk("tunable_change"))
        if action in ("set", "del") and uuid and "-" not in uuid:
            # A built-in default (its id is not a UUID): the firewall would create a new entry instead of
            # changing it, so overriding one is an "add", not an edit.
            blocks.append(_risk("tunable_default_row"))
        tunable_guard.assess(context.get("host_name") or "", action, before, after, context, risks, warnings, blocks)      # 1.47 B-5: protection rules
        assess_system_sync(context, warnings, blocks)
    if kind == "syslog_destination":
        syslog_guard.assess(context.get("host_name") or "", action, uuid, before, after, context, warnings, blocks)      # 1.47 B-5: duplicates, cleartext, TLS
        assess_system_sync(context, warnings, blocks)
    if kind == "gateway_group" and action == "del":
        warnings.append(_risk("gateway_group_in_use"))

    if kind == "vlan" and action in ("set", "del"):
        device = next((v.device for v in net.vlans if v.uuid == uuid), None)
        if device and device == mgmt_device:
            risks.append(_risk("management_interface", device=device))

    if kind == "vip":
        for side in (before, after) if action != "add" else (after,):
            ip = _ip(side.get("network", "")) if side.get("network") else None
            if ip is not None and ip in mgmt_addresses:
                risks.append(_risk("management_address", address=str(ip)))
                break
        if "carp" in (before.get("mode"), after.get("mode")):
            warnings.append(_risk("carp_change"))

    if kind == "gateway":
        current = next((g for g in net.gateways if g.uuid == uuid), None)
        if current is not None and action in ("set", "del"):
            if current.is_default:
                risks.append(_risk("default_gateway", name=current.name))
            if mgmt_ident and current.interface == mgmt_ident:
                risks.append(_risk("management_gateway", name=current.name))
        if action in ("add", "set") and after.get("defaultgw") == "1" and (current is None or not current.is_default):
            risks.append(_risk("default_gateway_change"))

    if kind == "route":
        for side in (before, after) if action != "add" else (after,):
            network = _network(side.get("network", "")) if side.get("network") else None
            if network is None:
                continue
            if network.prefixlen == 0:
                risks.append(_risk("default_route", network=str(network)))
                break
            if any(a.version == network.version and a in network for a in mgmt_addresses):
                risks.append(_risk("route_covers_management", network=str(network)))
                break

    if peers:
        # A tunable or a log target is a setting of the whole system: the sentence about VIPs and gateways (which the HA sync does not carry) does not belong to it.
        # RV18b F-3: nor does it belong to DNS and DHCP objects (the sync carries them, VIPs and gateways have nothing to do with them), and on the SOURCE of that sync the
        # right sentence is that the HA sync carries the change to the partner.
        sync = (context or {}).get("ha_sync") or (context or {}).get("dhcp_ha_sync")
        if kind in DNS_KINDS or kind in DHCP_KINDS:
            if sync is not None and sync.role == "source":
                warnings.append(_risk("cluster_synced_by_ha", hosts=", ".join(peers)))
            elif sync is not None and sync.role == "receiver":
                pass      # the receiver has its own sentence (blocked or warned: the source carries it)
            else:
                warnings.append(_risk("cluster_peers_setting", hosts=", ".join(peers)))
        else:
            warnings.append(_risk("cluster_peers_setting" if kind in SYSTEM_SYNC_ITEM else "cluster_peers", hosts=", ".join(peers)))
    # De-duplicate while keeping order.
    seen, unique = set(), []
    for r in risks:
        key = json.dumps(r, sort_keys=True)
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return unique, warnings, blocks


def _token(host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict, before: dict, mgmt_device) -> str:
    state = {
        "host": str(host.id), "url": host.base_url, "kind": kind, "action": action, "uuid": uuid,
        # hash, so a secret never sits in the token's input in the clear
        "fields": hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest(),
        "before": before, "mgmt": mgmt_device,
    }
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


def _public(kind: str, fields: dict) -> dict:
    """The sent fields as the history may keep them: a secret as "(gesetzt)"; an EMPTY secret is left out, except for a kind that may clear it on purpose
    (``network_kinds_dhcp.CLEARABLE_SECRETS``: it stays as an empty value, so the history says the secret was removed and a taking back of it is refused)."""
    secret = SECRET_FIELDS.get(kind, set())
    keep_empty = kind in network_kinds_dhcp.CLEARABLE_SECRETS
    return {k: ("(gesetzt)" if k in secret and v else v) for k, v in fields.items() if not (k in secret and not v and not keep_empty)}


@memoized
async def _peers(db: AsyncSession, host: OpnsenseHost) -> list[str]:
    if not host.cluster_name:
        return []
    rows = await db.scalars(select(OpnsenseHost.name).where(
        OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.id != host.id).order_by(OpnsenseHost.name))
    return list(rows.all())


async def list_objects(host: OpnsenseHost, kind: str) -> dict:
    """Rows of one generic object kind, reduced to the columns above (plus uuid) — never whole rows,
    so nothing the list does not need (or must not show) leaves the server."""
    columns = OBJECT_COLUMNS[kind]
    labelled = network_kinds_dhcp.LABEL_COLUMNS.get(kind, set())
    try:
        rows = await opnsense_client.search_network_objects(host, kind)
    except OpnsenseForbiddenError:
        # The API user lacks the OPNsense privilege for this list (e.g. "Services: Unbound" for forwards and DNS over TLS): say so instead of a
        # 502 that the page shows as "request failed" (live 1.44 with a restricted user, issue #7/#8).
        return {"available": False, "reason": "forbidden", "columns": columns, "rows": []}
    except OpnsenseAPIError as exc:
        if "404" in str(exc):
            return {"available": False, "columns": columns, "rows": []}   # this OPNsense version lacks the API
        raise
    out = []
    for row in rows:
        item = {"uuid": str(row.get("uuid", ""))}
        for col in columns:
            # A column that holds an id of another object (a tag, an interface) shows the firewall's own label of it when the row has one.
            source = COLUMN_SOURCE.get((kind, col), col)
            value = row.get(f"%{col}") if col in labelled and row.get(f"%{col}") else row.get(source)
            item[col] = "" if value is None or isinstance(value, (dict, list)) else str(value)
        out.append(item)
    return {"available": True, "columns": columns, "rows": out}


async def _rules_using(host: OpnsenseHost, identifier: str) -> list[str]:
    """Descriptions of the user-made rules that name this interface (OPNsense deletes them with it)."""
    data = await opnsense_client.search_rules(host, all_rows=True)
    rows = data.get("rows", []) if isinstance(data, dict) else []
    return [str(r.get("description") or r.get("uuid")) for r in rows
            if isinstance(r, dict) and not r.get("is_automatic")
            and identifier in str(r.get("interface") or "").split(",")]


async def _isc_section_of(host: OpnsenseHost, identifier: str | None) -> dict | None:
    """The DHCP section of the old ISC server under this interface's name (1.46, LE-9): OPNsense deletes the rules and NAT entries that use an interface with it,
    but not this section of the config.xml, which then lingers under a name a new interface may get again. ``{"ranges", "reservations"}`` when the section
    is there and holds a range or assignments, else None. A read that fails or is throttled decides nothing (no warning); only the counts leave this function."""
    if not identifier:
        return None
    try:
        config, status = await isc_source.live(host)
    except Exception:  # noqa: BLE001 - a warning that needs one more read is never a reason to stop the preview of a delete
        return None
    if config is None or status != "ok":
        return None
    section = next((i for i in config.interfaces if i.if_ == identifier), None)
    if section is None:
        return None
    ranges = 1 if (section.range_from.strip() and section.range_to.strip()) else 0
    reservations = len(section.staticmaps)
    return {"ranges": ranges, "reservations": reservations} if ranges or reservations else None


async def preview(db: AsyncSession, host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict, *, fresh: bool = False,
                  net=None, ahead: dict | None = None, written_too: frozenset[str] = frozenset(), skip_uuids: frozenset[str] = frozenset()) -> dict:
    """``skip_uuids`` (only the batch preview, RV30): the objects an earlier row of the batch deletes or edits; they are not "in the way" of an add that takes their place.
    ``fresh`` (only the execute step): the reads that are throttled for a preview are made anyway, because this call decides a write.
    ``net`` (only the batch preview, P2-06): the inventory the change is judged against, when it differs from the firewall's own (a row that
    refers to an object an earlier row of the batch adds); None reads it. ``ahead`` (only the batch preview, 1.45 K2): what the rest of the batch
    does that the rules of the Kea high availability must know (``peers``: the peers as the rows before this one leave them; ``ha_on``: the switch is off at the end
    of the batch); None reads the firewall's own state. ``written_too`` (1.47 A-13): the names of the other firewalls the same job writes (the HA sync rule of tunables and log targets)."""
    fields = validate_fields(kind, fields)
    network_kinds_dhcp.check_required(kind, action, fields)
    if kind in SINGLETON_KINDS:
        # A settings object: there is one per firewall, so no uuid, and it can only be changed (never added or deleted).
        if action != "set" or uuid:
            raise api_error(422, ErrorCode.NETWORK_ACTION_INVALID, kind=kind, action=action)
    elif action in ("set", "del") and not uuid:
        raise api_error(404, ErrorCode.NETWORK_ITEM_NOT_FOUND)
    if action not in network_kinds_dhcp.ALLOWED_ACTIONS.get(kind, ("add", "set", "del")):
        raise api_error(422, ErrorCode.NETWORK_ACTION_INVALID, kind=kind, action=action)      # 1.46 V2a: the DDNS fields exist only on a subnet that exists
    net = net if net is not None else await network_service.get_host_network(host)
    before: dict[str, str] = {}
    cron_origin = ""
    if kind in SINGLETON_KINDS:
        # Only the whitelisted paths are read, so nothing else (a secret next to a setting) reaches the token or the audit log.
        before = network_kinds_dhcp.normalize(kind, {k: v for k, v in flatten(kind, await opnsense_client.get_settings_item(host, kind, FIELDS[kind])).items() if k in FIELDS[kind]})
    elif action in ("set", "del"):
        node = await opnsense_client.get_network_item(host, kind, uuid)
        if not node or not any(v not in ("", None) for v in node.values() if not isinstance(v, dict)):
            raise api_error(404, ErrorCode.NETWORK_ITEM_NOT_FOUND)
        ensure_forward_type(kind, node)
        cron_origin = str(node.get("origin") or "") if kind == "cron_job" else ""
        # Only the fields that may be sent (and the read-only flags of the kind): the rest never reaches the token or the audit log. The TSIG secret of a Kea subnet is not
        # among them, and the client has replaced it by a flag already.
        before = {k: v for k, v in flatten(kind, node).items() if k in network_kinds_dhcp.kept_fields(kind, FIELDS[kind])}
    after = {} if action == "del" else ({**before, **fields} if action == "set" else dict(fields))
    validate_kea(kind, action, after, net, set(fields) if action == "set" else None)
    # The data of an own Kea option against its encoding, on the object as it will be (P2-14, C1): an edit of the data alone, of the encoding alone,
    # or an add without an encoding (the firewall's default) is judged too.
    network_kinds_dhcp.check_option_data(kind, action, {**await network_kinds_dhcp.option_defaults(host, kind, action, fields), **after},
                                         set(fields) if action == "set" else None)
    validate_dns(kind, fields)
    require_fields(kind, action, after)
    mgmt_addresses = await network_service.management_addresses(host)
    context: dict = {"sent": fields, "host_name": host.name, "written_too": written_too}
    if kind == "cron_job":
        context["cron_origin"] = cron_origin
    if kind == "tunable":
        # 1.47 B-5: the firewall's own list (type, default, which names exist) decides the boot hint and the integer check; one read, no write
        context["tunables"] = await tunable_guard.read(host)
        tunable_guard.check_value(action, fields, before, context)
    if kind == "syslog_destination":
        context["syslog"] = await syslog_guard.read(host)
    context.update(await system_context(db, host, kind))      # 1.47 B-5: the HA sync of tunables and log targets (nothing for another kind)
    # The reads of the DNS and DHCP kinds (nothing for any other kind): network_kinds_dns / network_kinds_dhcp.
    context.update(await dns_context(db, host, kind, action, uuid, fields, net=net))
    context.update(await dhcp_context(db, host, kind, action, uuid, fields, fresh=fresh, net=net, ahead=ahead, before=before))
    ha_sync = context.get("ha_sync") or context.get("dhcp_ha_sync") or context.get("system_sync")      # the DNS kinds read the role of Unbound/dnsmasq, the Kea kinds that of Kea (LBC-11)
    if kind == "interface":
        if net.can_configure_interfaces:
            context["pending"] = await opnsense_client.interface_changes_pending(host)
        if action == "del":
            context["rules_using"] = await _rules_using(host, uuid)
            context["isc_section"] = await _isc_section_of(host, uuid)
    risks, warnings, blocks = assess(kind, action, uuid, before, after, net, mgmt_addresses, await _peers(db, host), context)
    if action == "add":
        await _entry_exists(host, kind, fields, warnings, blocks, skip_uuids)
    secret = SECRET_FIELDS.get(kind, set())
    changes = []
    for key in sorted(set(before) | set(fields)):
        old, new = before.get(key), fields.get(key) if action != "del" else None
        if action == "del":
            if old not in (None, "") and key in FIELDS[kind]:
                changes.append({"field": key, "before": present(kind, key, old, None)[0], "after": None})
        elif key in fields and (action == "add" or old != new):
            if key in secret:
                was = "(gesetzt)" if before.get(network_kinds_dhcp.SECRET_FLAGS.get(key, "")) == "1" else None      # a secret that is replaced or removed was there
                changes.append({"field": key, "before": was, "after": "(gesetzt)" if new else None})
            else:
                shown_before, shown_after = present(kind, key, old, new)      # a long list or a list of URLs is summarised (P2-18)
                changes.append({"field": key, "before": shown_before, "after": shown_after})
    token = _token(host, kind, action, uuid, fields, before, net.management_device)
    return {
        "token": token, "kind": kind, "action": action, "uuid": uuid, "host_id": str(host.id), "host_name": host.name,
        "changes": changes, "labels": {**change_labels(kind, changes, net, context), **dns_change_labels(kind, changes, context)}, "risks": risks, "warnings": warnings, "blocks": blocks,
        "requires_acknowledgement": bool(risks), "management_device": net.management_device,
        "can_execute": not blocks and (action == "del" or bool(changes)),
        # 1.47 B-5: a tunable of type "t" (and one the firewall does not list) acts after a reboot; OPNexus never reboots
        "reboot_needed": kind == "tunable" and any(tunable_guard.is_boot(context, n) for n in tunable_guard.names_of(before, after, action)),
        "_tunable_types": {n: tunable_guard.type_of(context, n) for n in tunable_guard.names_of(before, after, action)} if kind == "tunable" else {},
        # Tells the dialog whether the firewall is the sync source of Unbound (then the sync spreads the change itself).
        "ha_sync": {"role": ha_sync.role, "source_host": ha_sync.source_host} if ha_sync else None,
        "_fields": fields, "_before": before,
    }


async def _entry_exists(host: OpnsenseHost, kind: str, fields: dict, warnings: list, blocks: list, skip: frozenset[str]) -> None:
    """RV29/RV30, ONE place for every caller of the preview (the dialog, the batch with its baseline fix and its undo, the transfer to a partner): the object an add is
    about to create is there already with the same values (a warning: the person ticks that a second identical entry is wanted) or another object holds a key the
    firewall enforces (a block: the firewall would refuse the write only after the backup, as a raw 502). A live read of the one list; a firewall that cannot be read
    says nothing."""
    from app.services import network_exists_service      # here, not on top: that module reads this one
    found = await network_exists_service.check(host, kind, fields, skip)
    if found.existence.state == "same":
        # RV33: what writing it again does depends on the kind: the firewall refuses a second one where it enforces a key, otherwise it keeps two identical entries
        outcome = "refused" if kind in network_exists_service.ENFORCED or kind == "tunable" else "twice"
        warnings.append(_risk("entry_exists_same", host=host.name, outcome=outcome))
    elif kind == "route" and found.existence.state == "different" and not found.taken:
        # RV33: the firewall accepts two routes for one network (verified), so no block: a warning that names the one that is there
        warnings.append(_risk("entry_route_network_exists", host=host.name, via=found.existence.via or "-"))
    elif found.taken:
        blocks.append(_risk("entry_key_taken", host=host.name, key=", ".join(found.taken), value=found.taken_value))


def _same_value(kind: str, key: str, expected: str, actual: str) -> bool:
    """A list field (networks, private ranges) is the same when it holds the same entries: the firewall may read it back in its own order."""
    if (kind, key) in LIST_FIELDS:
        return sorted(p.strip() for p in expected.split(",") if p.strip()) == sorted(p.strip() for p in actual.split(",") if p.strip())
    return actual == expected


def _matches(expected: dict[str, str], actual: dict[str, str], secret: set[str], kind: str = "") -> list[str]:
    return [k for k, v in expected.items() if k not in secret and not _same_value(kind, k, v, actual.get(k, ""))]


async def _verify(host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict) -> tuple[bool, list[str]]:
    try:
        if kind in SINGLETON_KINDS:
            actual = network_kinds_dhcp.normalize(kind, flatten(kind, await opnsense_client.get_settings_item(host, kind, FIELDS[kind])))
            mismatches = _matches(fields, actual, SECRET_FIELDS.get(kind, set()), kind)
            return (not mismatches), mismatches
        if action == "del":
            present = await opnsense_client.list_network_item_uuids(host, kind)
            return (uuid not in present), ([] if uuid not in present else ["still_present"])
        actual = flatten(kind, await opnsense_client.get_network_item(host, kind, uuid))
        mismatches = _matches(fields, actual, SECRET_FIELDS.get(kind, set()), kind)
        return (not mismatches), mismatches
    except OpnsenseAPIError:
        return False, ["unreadable"]


async def _carp_vip_active(host: OpnsenseHost, vhid: str, attempts: int = 5) -> bool:
    """True once the firewall reports the VHID as MASTER or BACKUP, i.e. the VIP really is on the interface and
    taking part in CARP (not DISABLED/INIT). The config can look right while the live VIP is gone."""
    for attempt in range(attempts):
        if attempt:
            await asyncio.sleep(2)
        data = await opnsense_client.get_vip_status(host)
        rows = data.get("rows") if isinstance(data, dict) else None
        states = {str(r.get("vhid")): str(r.get("status", "")).upper() for r in rows or [] if isinstance(r, dict)}
        if states.get(vhid) in ("MASTER", "BACKUP"):
            return True
    return False


def network_lease(host: OpnsenseHost):
    """One network change at a time per firewall, and never waiting: a second change of the same firewall is refused at once with a message of its own
    (NETWORK_CHANGE_RUNNING). Ordinary changes are serialised by the policy lock anyway, so this costs them nothing; it matters for the kinds whose apply
    runs OUTSIDE the policy lock (``LOADING_KINDS``: a blocklist download takes minutes and must not stop the changes of the other firewalls)."""
    return resource_lease("network", host.id, ErrorCode.NETWORK_CHANGE_RUNNING)


async def execute(db: AsyncSession, host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict,
                  token: str, acknowledged: bool, *, acknowledged_risks: list[str] | None = None, undo_of: str | None = None,
                  written_too: frozenset[str] = frozenset()) -> dict:
    async with network_lease(host):
        return await _execute(db, host, kind, action, uuid, fields, token, acknowledged, acknowledged_risks=acknowledged_risks, undo_of=undo_of, written_too=written_too)


async def _execute(db: AsyncSession, host: OpnsenseHost, kind: str, action: str, uuid: str | None, fields: dict,
                   token: str, acknowledged: bool, *, acknowledged_risks: list[str] | None = None, undo_of: str | None = None,
                   written_too: frozenset[str] = frozenset()) -> dict:
    """``acknowledged_risks`` (Q7-03): the risk codes the person was shown. Given, it must be exactly the risks of the plan computed now; absent, the
    plain ``acknowledged`` flag decides as before. The preview token does not cover it (so a pending approval keeps its fingerprint)."""
    await ensure_no_maintenance(db, [host])
    from app.services import network_undo_service      # here, not on top: that module reads this one
    await network_undo_service.check_marker(db, host, undo_of, change={"kind": kind, "action": action, "uuid": uuid, "fields": fields})
    try:
        plan = await preview(db, host, kind, action, uuid, fields, fresh=True, written_too=written_too)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc
    address_lost = network_kinds_dhcp.own_address_lost(host)      # taken back at every execute
    if plan["token"] != token:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    if plan["blocks"]:
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons=", ".join(b["code"] for b in plan["blocks"]))
    if not plan["can_execute"]:
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons="nothing_to_change")
    if acknowledged_risks is not None:
        seen, now = sorted(set(acknowledged_risks)), sorted({r["code"] for r in plan["risks"]})
        if seen != now:
            # What was confirmed is not what the firewall's state shows now (e.g. "own address unknown" confirmed, a concrete risk found at execute).
            # The read that found it was forced and restarted the guard's throttle: give it back, or the next preview (and an approval, which does not
            # force) is refused the read for 10 s, still shows only "unknown", and the person is sent round in circles. Only here: a refusal for another
            # reason, and a write that did not go through, keep the throttle (it is the protection against a flood).
            release_guard_throttle(host)
            raise api_error(409, ErrorCode.NETWORK_ACK_STALE, seen=", ".join(seen), now=", ".join(now) or "none")
    if plan["requires_acknowledgement"] and not acknowledged:
        codes = [r["code"] for r in plan["risks"]]
        if address_lost and acknowledged_risks is None and "dhcp_opnexus_address_unknown" in codes:
            # Live 1.44 (LD-2): the preview knew OPNexus's address and showed no risk, the read at execute failed (twice). Not a bare "confirmation required"
            # for something that was never on screen: the same answer as for any risk that changed since the preview, so the dialog shows the new one.
            raise api_error(409, ErrorCode.NETWORK_ACK_STALE, seen="none", now=", ".join(codes))
        raise api_error(409, ErrorCode.NETWORK_ACK_REQUIRED, reasons=", ".join(codes))

    fields = plan["_fields"]
    send = dict(fields)
    if kind == "vip" and action == "set" and plan["_before"].get("network"):
        # VipSettingsController::getVipOverlay blanks address and prefix whenever "network" is missing from
        # the request, so every VIP update must repeat it (found live: a partial set was rejected / could wipe it).
        send.setdefault("network", plan["_before"]["network"])
        # VipSettingsController::setItemAction queues "delete the old address" whenever the posted interface differs
        # from the stored one, and a partial update that leaves "interface" out counts as different. The following
        # reconfigure then removes the live VIP and, working from a stale address list, never puts it back (found
        # live 2026-10-20: CARP VIP stuck on DISABLED after a description edit). So repeat the interface as well.
        if plan["_before"].get("interface"):
            send.setdefault("interface", plan["_before"]["interface"])
    # What the object must look like afterwards: for an edit that is everything it had, plus the change.
    expected = network_kinds_dhcp.expected_after(kind, {**plan["_before"], **send} if action == "set" else dict(send), send)
    before_row = plan["_before"]
    entity = (fields.get("name") or fields.get("descr") or fields.get("description") or before_row.get("name") or before_row.get("descr")
              or before_row.get("description") or (before_row.get("subnet") if kind == "kea_subnet_ddns" else None) or kind)
    audit = {"kind": "network", "action": f"{kind}.{action}"[:40], "entity_id": uuid, "entity_name": entity,
             "host_id": str(host.id), "host_name": host.name}
    known = sensitive_values(kind, fields, plan["_before"])      # what must not stand in a message of the firewall (redact_message)
    secrets = [fields[name] for name in SECRET_FIELDS.get(kind, ()) if fields.get(name)]      # a secret that was sent: it must not stand in a message either (redact_secrets)
    details = {"before": audit_view(kind, plan["_before"]), "after": audit_view(kind, _public(kind, fields)) if action != "del" else None,
               "risks": [r["code"] for r in plan["risks"]], "warnings": [w["code"] for w in plan["warnings"]], "acknowledged": acknowledged}
    if undo_of:
        details["undo_of"] = undo_of
    if acknowledged_risks is not None:
        details["acknowledged_risks"] = sorted(set(acknowledged_risks))

    # Way back: a config backup taken right before the change. No backup, no change.
    try:
        backup_id = backup_store.save_snapshot(host.id, await opnsense_client.download_backup(host))
    except OpnsenseAPIError as exc:
        await audit_service.persist(**audit, status="aborted", message="Backup vor der Änderung fehlgeschlagen", details=details)
        raise api_error(502, ErrorCode.NETWORK_BACKUP_FAILED, host=host.name) from exc
    details["backup_id"] = backup_id
    await audit_service.persist(**audit, status="started", message=None, details=details)

    switched_off = False
    if dhcrelay_guard.off_first(kind, action, plan["_before"]):
        # F-C1: OPNsense stops the dhcrelay daemon of a relay only while the relay is still in the configuration, so a relay that is deleted while it is on keeps
        # running and the read-back ("the row is gone") would call that verified. The same apply that deletes it first switches it off, which does stop it.
        try:
            await opnsense_client.write_network_item(host, kind, "set", uuid, {"enabled": "0"})
        except OpnsenseAPIError as exc:
            await audit_service.persist(**audit, status="rejected", message=redact_message(kind, str(exc), known)[:500], details=details)
            raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=redact_message(kind, str(exc), known)[:300]) from exc
        try:
            await opnsense_client.reconfigure_network(host, kind)
        except OpnsenseAPIError as exc:
            await audit_service.persist(**audit, status="apply_uncertain", message=redact_message(kind, str(exc), known)[:500], details=details)
            raise api_error(502, ErrorCode.NETWORK_APPLY_UNCERTAIN, host=host.name, backup_id=backup_id) from exc
        # From here on the relay is OFF on the firewall (and its process stopped): whatever goes wrong with the deletion must say so, never just "rejected".
        switched_off = True
        details["switched_off"] = True
    try:
        if kind in SINGLETON_KINDS:
            result = await opnsense_client.write_settings_item(host, kind, send)
        else:
            result = await opnsense_client.write_network_item(host, kind, action, uuid, send)
    except OpnsenseAPIError as exc:
        reason = redact_secrets(redact_message(kind, str(exc), known), secrets)
        if switched_off:
            # "partial": not an undoable status (a "restore" would add the relay a second time while it still exists); the relay is off and still there, the person
            # deletes it again (it is off now, so the second try needs no first step) or switches it on.
            await audit_service.persist(**audit, status="partial", message=RELAY_OFF_NOT_DELETED_NOTE, details={**details, "reason": reason[:300]})
            raise api_error(502, ErrorCode.NETWORK_RELAY_OFF_NOT_DELETED, host=host.name, backup_id=backup_id, reason=reason[:300]) from exc
        await audit_service.persist(**audit, status="rejected", message=reason[:500], details=details)
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=reason[:300]) from exc
    new_uuid = uuid or (result.get("uuid") if isinstance(result, dict) else None)
    if kind in LOADING_KINDS:
        # The slow part (the apply downloads the lists: minutes) runs OUTSIDE the policy lock: the backup, the write and the audit entry are done and
        # committed here, the lock that every management change of every firewall waits for is given back, and only the lease of THIS firewall is held
        # until the end (a second change of it is refused, the other firewalls go on).
        await db.commit()
    # A description is not wired into anything, so there is nothing to re-apply for it.
    cosmetic = kind == "vip" and action == "set" and {c["field"] for c in plan["changes"]} <= {"descr"}
    carp_live = kind == "vip" and action != "del" and expected.get("mode") == "carp" and not cosmetic
    try:
        if not cosmetic:
            await opnsense_client.reconfigure_network(host, kind)
        live_ok = True
        if carp_live:
            live_ok = await _carp_vip_active(host, str(expected.get("vhid")))
            if not live_ok:  # one more apply usually brings it back up
                await opnsense_client.reconfigure_network(host, kind)
                live_ok = await _carp_vip_active(host, str(expected.get("vhid")))
    except OpnsenseAPIError as exc:
        # Written but not (provably) applied: say so instead of reporting success.
        await audit_service.persist(**audit, status="apply_uncertain", message=redact_secrets(redact_message(kind, str(exc), known), secrets)[:500], details=details)
        if switched_off:      # the relay was switched off first (and that was applied): the person must know it is off even if the deletion is unclear
            raise api_error(502, ErrorCode.NETWORK_RELAY_OFF_APPLY_UNCERTAIN, host=host.name, backup_id=backup_id) from exc
        raise api_error(502, ErrorCode.NETWORK_APPLY_UNCERTAIN, host=host.name, backup_id=backup_id) from exc

    release_guard_throttle(host)      # H-2: a counter-change right after this one must be able to read the lease table again
    verified, mismatches = await _verify(host, kind, action, new_uuid, expected)
    if not live_ok:
        verified = False
        mismatches = [*mismatches, "carp_vip_inactive"]
    await wait_until_running(host, kind)      # an apply that downloads can restart Unbound: it gets time to come back before it is called stopped (dns_dnsbl)
    if kind in RUNNING_CHECK_KINDS and await unbound_running(host) is False:
        # An access list or a setting can stop Unbound from starting with the new configuration: the read-back alone would call that a success.
        verified = False
        mismatches = [*mismatches, "unbound_not_running"]
    # A blocklist policy is applied by a download: the lists load while Unbound already runs. "Verified" would claim more than was read back (only the
    # configuration), so the result says "applied, lists loading" (P2-18).
    stopped = None if cosmetic else await network_kinds_dhcp.service_down(host, kind)
    if stopped:
        verified = False
        mismatches = [*mismatches, f"{stopped}_not_running"]      # P2-14 (M2/L7): the apply went through, the DHCP service did not come back
    loading = verified and kind in LOADING_KINDS      # after the check above: "applied, lists loading" is never said of a service that is stopped
    if action == "add" and new_uuid:
        details = {**details, "result_uuid": new_uuid}      # P2-21: the history must know which object an add made, or it cannot be taken back
    health_ok = None
    if kind == "tunable" and not plan["reboot_needed"]:
        # 1.47 B-5: the one place where this flow takes a change back by itself: a runtime tunable after which the API shows damage (tunable_health)
        health = await tunable_health.check(host)
        if not health.ok:
            await _revert_unhealthy(host, kind, action, uuid, new_uuid, plan, send, audit, details, backup_id, health.reason)
        health_ok = True
        _keep_after_backup(host, health.backup)
        details = {**details, "health": "ok"}
    event_id = await audit_service.persist(**audit, status="applied" if verified else "unverified",
                                           message="applied_loading" if loading else None if verified else ", ".join(mismatches)[:500], details=details)
    # P2-12 (E8): one look at what Unbound answers now. Extra information about a change that is done: it never touches `verified`, never raises.
    live_check = await dns_e8_service.live_check(host, kind, action, expected)
    return {"status": "applied_loading" if loading else "applied", "uuid": new_uuid, "verified": verified, "mismatches": mismatches, "backup_id": backup_id,
            "live_check": live_check.model_dump() if live_check else None, "event_id": event_id,
            "health": "ok" if health_ok else None, "reboot_needed": bool(plan["reboot_needed"])}


def _keep_after_backup(host: OpnsenseHost, data: bytes | None) -> None:
    """The config.xml that proved the firewall healthy is kept as the backup AFTER the change (the settings matrix and the baselines read the newest copy). Never fails the change."""
    if not data:
        return
    try:
        backup_store.save_snapshot(host.id, data)
    except Exception:  # noqa: BLE001 - a full disk must not turn a good change into an error
        logger.warning("Could not keep the backup after the change of %s", host.name)


@guarded_change_gate.taking_back
async def _revert_unhealthy(host: OpnsenseHost, kind: str, action: str, uuid: str | None, new_uuid: str | None, plan: dict, send: dict, audit: dict, details: dict,
                            backup_id: str, reason: str) -> None:
    """The API of the firewall shows damage after a runtime tunable was applied (``tunable_health``): write the old state back, apply, look again. ALWAYS raises: 502
    ``TUNABLE_REVERTED_UNHEALTHY`` when the firewall is healthy again, 502 ``TUNABLE_REVERT_FAILED`` (with the way back through the console) when not."""
    name = (plan["_fields"].get("tunable") or plan["_before"].get("tunable") or "")[:120]
    counter_action, counter_uuid, counter_fields = tunable_health.counter_of(action, uuid, new_uuid, plan["_before"], send)
    again = tunable_health.Health(False, None, "not_tried")
    try:
        await opnsense_client.write_network_item(host, kind, counter_action, counter_uuid, counter_fields)
        await opnsense_client.reconfigure_network(host, kind)
        again = await tunable_health.check(host)
    except OpnsenseAPIError as exc:
        again = tunable_health.Health(False, None, type(exc).__name__)
    if again.ok:
        _keep_after_backup(host, again.backup)
        await audit_service.persist(**audit, status="reverted_unhealthy", message=None, details={**details, "health": reason, "backup_id": backup_id})
        raise api_error(502, ErrorCode.TUNABLE_REVERTED_UNHEALTHY, host=host.name, name=name, backup_id=backup_id)
    await audit_service.persist(**audit, status="revert_failed", message=None, details={**details, "health": reason, "revert": again.reason, "backup_id": backup_id})
    old = tunable_health.console_way_back(name, plan["_before"], action)["old"]
    raise api_error(502, ErrorCode.TUNABLE_REVERT_FAILED, host=host.name, name=name, old=old, backup_id=backup_id, action=action)


def _options(value: dict) -> list[dict]:
    return [{"value": k, "label": str(o.get("value", k)) if isinstance(o, dict) else str(k), "selected": bool(isinstance(o, dict) and o.get("selected"))}
            for k, o in value.items()]


async def template(host: OpnsenseHost, kind: str) -> dict:
    """The firewall's own blank form for this kind: field defaults and, for select fields, the choices it
    accepts right now (e.g. only the gateways it considers valid for a route)."""
    if kind in SINGLETON_KINDS:
        node = explode_deep(await opnsense_client.get_settings_item(host, kind, FIELDS[kind]))
    else:
        node = _explode(await opnsense_client.get_network_item(host, kind, None))
    out: dict[str, dict] = {}
    for key in sorted(FIELDS[kind]):
        if key not in node:
            continue
        value = node[key]
        if isinstance(value, dict) and value and all(isinstance(o, dict) and "selected" in o for o in value.values()):
            options = _options(value)
            # Free-text list fields (IPs, MACs, DNS servers) arrive in this shape too; the form decides how to show them.
            out[key] = {"value": ",".join(o["value"] for o in options if o["selected"] and o["value"] != ""), "options": options}
        elif key in SECRET_FIELDS.get(kind, set()):
            out[key] = {"value": "", "options": None}
        elif isinstance(value, list) and not value:
            out[key] = {"value": "", "options": []}      # a select without any choice yet (no own Kea option, no dnsmasq tag, no subnet): empty, never "[]" (LBC-3)
        else:
            out[key] = {"value": "" if value is None or isinstance(value, dict) else str(value), "options": None}
    return out


async def item(host: OpnsenseHost, kind: str, uuid: str) -> dict[str, str]:
    """One object as the firewall holds it right now, reduced to the fields that may be sent (no secrets). A settings object has no uuid: the
    one the route names is ignored."""
    if kind in SINGLETON_KINDS:
        return {k: v for k, v in flatten(kind, await opnsense_client.get_settings_item(host, kind, FIELDS[kind])).items() if k in FIELDS[kind]}
    node = await opnsense_client.get_network_item(host, kind, uuid)
    if not node or not any(v not in ("", None) for v in node.values() if not isinstance(v, dict)):
        raise api_error(404, ErrorCode.NETWORK_ITEM_NOT_FOUND)
    ensure_forward_type(kind, node)
    return {k: v for k, v in flatten(kind, node).items() if k in network_kinds_dhcp.kept_fields(kind, FIELDS[kind])}
