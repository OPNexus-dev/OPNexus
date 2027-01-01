"""Guarded Change alpha: creating operations (with the firewall write lock), validation, acknowledgement, rollouts."""
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.config import settings
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.guarded_change import GuardedChangeOperation, GuardedChangeProfile, GuardedChangeRollout
from app.services import rule_family, secure_files
from app.services.guarded_change import gate, vip_secrets

PROBE_KINDS = ("tcp", "dns", "icmp", "udp")     # icmp/udp: B5.7, plugin 0.1.28
UDP_MODES = ("gc_echo", "any")
EXPECTS = ("answered", "drop", "reject", "blocked")
TCP_MODES = ("connect", "http", "gc_echo")
CHANGED_RULE = "$CHANGED"           # expect_rule placeholder: the uuid of the rule this operation adds/changes
RULE_FIELD = re.compile(r"^[a-z_]{1,40}$")
IFACE = re.compile(r"^[a-z][a-z0-9_.]{1,30}$")
MIN_WINDOW, MAX_WINDOW = 120, 1800
BASIC_WINDOW = 180                  # default window of basic protection


@dataclass(frozen=True)
class BasicProtection:
    """Basic protection: what stands where the test profile stands for an operation "with tests". There is no test
    perspective, only the window: the firewall rolls back by itself unless a person keeps the change (or, in a rollout on
    several firewalls that asked for it, after the access check)."""
    host_id: uuid.UUID
    window_seconds: int = BASIC_WINDOW
    auto_keep: bool = False
    id: None = None


def now() -> datetime:
    return datetime.now(timezone.utc)


def basic_window(value) -> int:
    if value in (None, ""):
        return BASIC_WINDOW
    try:
        window = int(value)
    except (TypeError, ValueError):
        raise bad(f"Frist {MIN_WINDOW} bis {MAX_WINDOW} s") from None
    if not MIN_WINDOW <= window <= MAX_WINDOW:
        raise bad(f"Frist {MIN_WINDOW} bis {MAX_WINDOW} s")
    return window


def frozen_profile(profile) -> dict:
    """The copy of the test profile (or of basic protection) an operation carries for its whole life."""
    if isinstance(profile, BasicProtection):
        return {"level": "basic", "name": "", "window_seconds": profile.window_seconds,
                **({"auto_keep": True} if profile.auto_keep else {})}
    return {"name": profile.name, "source_iface": profile.source_iface, "test_ip": profile.test_ip,
            "probes": profile.probes, "window_seconds": profile.window_seconds}


def keep_request(op) -> dict | None:
    """The person who pressed "keep" on a basic-protection operation (from the operation's own events), else None."""
    return next((e for e in reversed(op.events or []) if e.get("event") == "keep_requested"), None)


async def step_profile(db, step: dict):
    """What a stored rollout step runs with: its test profile, or basic protection. None: the profile is gone."""
    if step.get("level") == "basic":
        return BasicProtection(uuid.UUID(step["host_id"]), int(step.get("window_seconds") or BASIC_WINDOW),
                               bool(step.get("auto_keep")))
    return await db.get(GuardedChangeProfile, uuid.UUID(step["profile_id"]))


def bad(detail: str):
    return api_error(422, ErrorCode.GUARDED_CHANGE_INVALID, detail=detail)


# ------------------------------------------------------------------ token (never stored)

def _key() -> bytes:
    path = Path(settings.opnsense_secret_dir) / "guarded-change-token.key"
    if not path.exists():
        secure_files.write_private(path, base64.b64encode(secrets.token_bytes(32)).decode())
    return base64.b64decode(path.read_text().strip())


def token_for(op_id: uuid.UUID) -> str:
    """The confirmation token of exactly this operation: HMAC(instance key, op_id). Not in the database; an old or
    foreign token can never confirm another operation (the firewall compares against this op's own hash)."""
    mac = hmac.new(_key(), f"guarded_change:{op_id}".encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode().rstrip("=")


def token_sha256(op_id: uuid.UUID) -> str:
    return hashlib.sha256(token_for(op_id).encode()).hexdigest()


# ------------------------------------------------------------------ validation

def validate_probes(probes, family: int | None = None) -> list[dict]:
    if not isinstance(probes, list) or not 1 <= len(probes) <= 12:
        raise bad("1 bis 12 Prüfungen sind nötig")
    out, ids = [], set()
    positive = False
    for i, p in enumerate(probes):
        if not isinstance(p, dict):
            raise bad(f"Prüfung {i + 1}: ungültig")
        pid = str(p.get("id") or f"p{i + 1}")
        if not re.match(r"^[A-Za-z0-9_-]{1,40}$", pid) or pid in ids:
            raise bad(f"Prüfung {i + 1}: ungültige oder doppelte ID")
        ids.add(pid)
        kind = p.get("kind")
        if kind not in PROBE_KINDS:
            raise bad(f"{pid}: Art muss tcp, udp, icmp oder dns sein")
        try:
            dst = ipaddress.ip_address(str(p.get("dst", "")))
        except ValueError:
            raise bad(f"{pid}: Ziel ist keine IP-Adresse") from None
        if family is not None and dst.version != family:          # B5.8: probes speak the family of the test client
            raise bad(f"{pid}: Ziel muss IPv{family} sein wie die Test-IP")
        exp = p.get("expect")
        if exp not in EXPECTS:
            raise bad(f"{pid}: Erwartung muss eine von {', '.join(EXPECTS)} sein")
        before = p.get("expect_before") or None
        if before is not None and before not in EXPECTS:
            raise bad(f"{pid}: Ausgangserwartung ungültig")
        q = {"id": pid, "kind": kind, "dst": str(dst), "expect": exp, "expect_before": before,
             "timeout": float(p.get("timeout") or 3.0)}
        if not 1.0 <= q["timeout"] <= 10.0:
            raise bad(f"{pid}: Zeitlimit 1 bis 10 s")
        if kind == "tcp":
            port = int(p.get("port") or 0)
            if not 1 <= port <= 65535:
                raise bad(f"{pid}: Port fehlt")
            mode = p.get("mode") or "connect"
            if mode not in TCP_MODES:
                raise bad(f"{pid}: TCP-Modus ungültig")
            q.update(port=port, mode=mode)
        elif kind == "udp":
            port = int(p.get("port") or 0)
            if not 1 <= port <= 65535:
                raise bad(f"{pid}: Port fehlt")
            mode = p.get("mode") or "gc_echo"
            if mode not in UDP_MODES:
                raise bad(f"{pid}: UDP-Modus ungültig (gc_echo oder any)")
            q.update(port=port, mode=mode)
        elif kind == "icmp":
            if p.get("port"):
                raise bad(f"{pid}: ICMP hat keinen Port")
        else:
            name = str(p.get("name") or "")
            if not re.match(r"^[A-Za-z0-9.-]{1,200}$", name):
                raise bad(f"{pid}: DNS-Name fehlt oder ist ungültig")
            q.update(name=name, dns_tcp=bool(p.get("dns_tcp")), qtype="A")
        rule = p.get("expect_rule") or None
        if rule is not None and rule != CHANGED_RULE and not re.match(r"^[0-9a-f-]{36}$", str(rule)):
            raise bad(f"{pid}: erwartete Regel muss eine Regel-UUID oder {CHANGED_RULE} sein")
        q["expect_rule"] = rule
        positive |= exp == "answered"
        out.append(q)
    if not positive:
        raise bad("Mindestens eine Prüfung muss eine Antwort erwarten (Positivkontrolle): sonst wäre jede "
                  "Sperre nur ein Zeitlimit")
    return out


def validate_profile(data: dict) -> dict:
    iface = str(data.get("source_iface") or "")
    if not IFACE.match(iface):
        raise bad("Quellschnittstelle (Gerätename, z. B. vtnet1_vlan10) fehlt")
    try:
        tip = ipaddress.ip_address(str(data.get("test_ip") or ""))
    except ValueError:
        raise bad("Test-IP ist keine IP-Adresse") from None

    window = int(data.get("window_seconds") or 300)
    if not MIN_WINDOW <= window <= MAX_WINDOW:
        raise bad(f"Frist {MIN_WINDOW} bis {MAX_WINDOW} s")
    return {"name": str(data.get("name") or "")[:120] or f"{iface} {tip}", "source_iface": iface, "test_ip": str(tip),
            "probes": validate_probes(data.get("probes"), tip.version), "window_seconds": window}


ALIAS_NAME = re.compile(r"^[A-Za-z0-9_]{1,31}$")


def validate_alias_change(change: dict) -> dict:
    """Beta 1.4 (plugin 0.1.16): the CONTENT of one existing host/network alias (IPv4 addresses/networks)."""
    import ipaddress
    if change.get("op") != "set":
        raise bad("Alias: nur op = set (neuer Inhalt eines bestehenden Alias)")
    name = str(change.get("name") or "")
    if not ALIAS_NAME.match(name):
        raise bad("Alias-Name fehlt oder ist ungültig")
    content = change.get("content")
    if isinstance(content, str):
        content = [x for x in re.split(r"[\s,]+", content) if x]
    if not isinstance(content, list) or not 1 <= len(content) <= 512:
        raise bad("Alias-Inhalt: 1 bis 512 Einträge")
    out = []
    for x in content:
        try:
            n = ipaddress.ip_network(str(x).strip(), strict=False)
        except ValueError:
            raise bad(f"Alias-Inhalt: {str(x)[:64]!r} ist keine IPv4-Adresse und kein IPv4-Netz") from None
        if n.version != 4:
            raise bad(f"Alias-Inhalt: {str(x)[:64]!r} ist nicht IPv4")
        out.append(str(n.network_address) if n.prefixlen == 32 else n.with_prefixlen)
    return {"type": "alias", "op": "set", "name": name, "content": sorted(set(out))}


ROUTE_FIELDS = ("network", "gateway", "descr", "enabled")


def validate_route_change(change: dict) -> dict:
    """Beta 2.1 (plugin 0.1.19): one static route, add / set / delete (network with mask, gateway by name); IPv6 since
    plugin 0.1.42 (the gateway must have the network's address family - the firewall checks that)."""
    import ipaddress
    op = change.get("op")
    if op not in ("add", "set", "delete"):
        raise bad("Route: op = add, set oder delete")
    out = {"type": "route", "op": op}
    if op in ("set", "delete"):
        if not re.match(r"^[0-9a-f-]{36}$", str(change.get("uuid") or "")):
            raise bad(f"{op} braucht die UUID der bestehenden Route")
        out["uuid"] = str(change["uuid"])
    route = change.get("route") or {}
    if op == "delete":
        if route:
            raise bad("delete nimmt keine Routenfelder")
        out["route"] = {}
        return out
    if not isinstance(route, dict) or not route:
        raise bad("Routenfelder fehlen")
    clean = {}
    for k, v in route.items():
        if k not in ROUTE_FIELDS:
            raise bad(f"Feld {k!r} ist nicht erlaubt (erlaubt: {', '.join(ROUTE_FIELDS)})")
        clean[k] = str(v)[:255]
    if op == "add" and not {"network", "gateway"} <= set(clean):
        raise bad("Neue Route braucht network und gateway")
    if "network" in clean:
        try:
            n = ipaddress.ip_network(clean["network"], strict=True)
        except ValueError:
            raise bad(f"Netz {clean['network']!r}: IPv4- oder IPv6-Netz mit Maske nötig (ohne Host-Bits)") from None
        if n.prefixlen == 0:
            raise bad("Netz: nicht die Default-Route")
    if "enabled" in clean and clean["enabled"] not in ("0", "1"):
        raise bad("enabled: 0 oder 1")
    out["route"] = clean
    return out


GW_SET_FIELDS = ("gateway", "descr", "disabled", "defaultgw", "priority", "monitor_disable", "monitor")
GW_ADD_FIELDS = GW_SET_FIELDS + ("name", "interface", "ipprotocol")


def validate_gateway_change(change: dict) -> dict:
    """B5.4 (plugin 0.1.27): one static gateway, add / set / delete (IPv6 since plugin 0.1.42). The firewall predicts the
    default route and the routes via the gateway before anything is written and proves them in the routing table
    afterwards."""
    import ipaddress
    op = change.get("op")
    if op not in ("add", "set", "delete"):
        raise bad("Gateway: op = add, set oder delete")
    out = {"type": "gateway", "op": op}
    if op in ("set", "delete"):
        if not re.match(r"^[0-9a-f-]{36}$", str(change.get("uuid") or "")):
            raise bad(f"{op} braucht die UUID des bestehenden Gateways")
        out["uuid"] = str(change["uuid"])
    gw = change.get("gateway") or {}
    if op == "delete":
        if gw:
            raise bad("delete nimmt keine Gateway-Felder")
        out["gateway"] = {}
        return out
    if not isinstance(gw, dict) or not gw:
        raise bad("Gateway-Felder fehlen")
    allowed = GW_ADD_FIELDS if op == "add" else GW_SET_FIELDS
    clean = {}
    for k, v in gw.items():
        if k not in allowed:
            raise bad(f"Feld {k!r} ist nicht erlaubt (erlaubt: {', '.join(allowed)})")
        clean[k] = str(v)[:255]
    if op == "add" and not {"name", "interface", "gateway"} <= set(clean):
        raise bad("Neues Gateway braucht name, interface und gateway")
    if "name" in clean and not re.match(r"^[A-Za-z0-9_]{1,32}$", clean["name"]):
        raise bad("Gateway-Name: Buchstaben, Ziffern, Unterstrich (höchstens 32)")
    if "ipprotocol" in clean and clean["ipprotocol"] not in ("inet", "inet6"):
        raise bad("ipprotocol: inet oder inet6")
    versions = set()
    for k in ("gateway", "monitor"):
        if clean.get(k):
            try:
                versions.add(ipaddress.ip_address(clean[k]).version)
            except ValueError:
                raise bad(f"{k}: IP-Adresse nötig") from None
    want = {"inet": 4, "inet6": 6}.get(clean.get("ipprotocol", ""))
    if len(versions) > 1 or (want and versions and versions != {want}):
        raise bad("Gateway und Monitor-Adresse müssen zur Adressfamilie (ipprotocol) passen")
    for k in ("disabled", "defaultgw", "monitor_disable"):
        if k in clean and clean[k] not in ("0", "1"):
            raise bad(f"{k}: 0 oder 1")
    if "priority" in clean and not (clean["priority"].isdigit() and int(clean["priority"]) <= 255):
        raise bad("priority: 0 bis 255")
    out["gateway"] = clean
    return out


VIP_ADD_FIELDS = ("mode", "interface", "subnet", "subnet_bits", "vhid", "advbase", "advskew", "descr", "password")
VIP_SET_FIELDS = ("subnet", "subnet_bits", "advbase", "advskew", "descr")


def validate_vip_change(change: dict) -> dict:
    """B5.5 (plugin 0.1.29): one virtual IP (IP alias or CARP). Mode, interface and VHID of an existing VIP are never changed
    (delete + add: the lesson of the VHID-130 incident). The CARP password is write-only: it goes to the firewall, which keeps
    it out of every answer; OPNexus never shows it (redacted in views)."""
    import ipaddress
    op = change.get("op")
    if op not in ("add", "set", "delete"):
        raise bad("Virtuelle IP: op = add, set oder delete")
    out = {"type": "vip", "op": op}
    if op in ("set", "delete"):
        if not re.match(r"^[0-9a-f-]{36}$", str(change.get("uuid") or "")):
            raise bad(f"{op} braucht die UUID der bestehenden virtuellen IP")
        out["uuid"] = str(change["uuid"])
    if change.get("carp_partner"):
        try:
            out["carp_partner"] = str(ipaddress.IPv4Address(str(change["carp_partner"])))
        except ValueError:
            raise bad("carp_partner: IPv4-Adresse nötig") from None
    vip = change.get("vip") or {}
    if op == "delete":
        if vip:
            raise bad("delete nimmt keine Felder")
        out["vip"] = {}
        return out
    if not isinstance(vip, dict) or not vip:
        raise bad("Felder der virtuellen IP fehlen")
    allowed = VIP_ADD_FIELDS if op == "add" else VIP_SET_FIELDS
    clean = {}
    if vip.get("password") == vip_secrets.PLACEHOLDER:
        raise bad(f"CARP-Passwort: nicht der Platzhalter {vip_secrets.PLACEHOLDER}")
    for k, v in vip.items():
        if k not in allowed:
            raise bad(f"Feld {k!r} ist nicht erlaubt (erlaubt: {', '.join(allowed)}; Modus, Schnittstelle und VHID einer "
                      "bestehenden virtuellen IP: löschen und neu anlegen)")
        clean[k] = str(v)[:255]
    if op == "add":
        if clean.get("mode") not in ("ipalias", "carp"):
            raise bad("Modus: ipalias oder carp")
        if not re.match(r"^(wan|lan|opt[0-9]{1,3})$", clean.get("interface", "")):
            raise bad("Schnittstelle: wan, lan oder optN")
        if not {"subnet", "subnet_bits"} <= set(clean):
            raise bad("Neue virtuelle IP braucht subnet und subnet_bits")
        if clean["mode"] == "carp" and not (clean.get("vhid", "").isdigit() and 1 <= int(clean["vhid"]) <= 255):
            raise bad("CARP braucht eine VHID 1 bis 255")
        if clean["mode"] == "ipalias" and any(k in clean for k in ("vhid", "advbase", "advskew", "password")):
            raise bad("Ein IP-Alias hat keine VHID, advbase, advskew oder Passwort")
    if "subnet" in clean:
        try:
            if ipaddress.ip_address(clean["subnet"]).version != 4:
                raise ValueError
        except ValueError:
            raise bad("subnet: IPv4-Adresse nötig") from None
    for k, lo, hi in (("subnet_bits", 8, 32), ("advbase", 1, 254), ("advskew", 0, 254)):
        if k in clean and not (clean[k].isdigit() and lo <= int(clean[k]) <= hi):
            raise bad(f"{k}: {lo} bis {hi}")
    out["vip"] = clean
    return out


def validate_vlan_change(change: dict) -> dict:
    """Night 2026-12-08 (plugin 0.1.34): a NEW VLAN network - device <parent>_vlan<tag>, assigned as the next optN with a
    static IPv4 address; the rollback removes it completely. Plugin 0.1.43: "delete" of an existing VLAN network (the
    rollback re-creates assignment and VLAN exactly)."""
    import ipaddress
    if change.get("op") == "delete":
        if set(change) - {"type", "op", "interface"}:
            raise bad("VLAN-Netz löschen: nur interface (optN)")
        ifn = str(change.get("interface") or "")
        if not re.match(r"^opt[0-9]{1,3}$", ifn):
            raise bad("VLAN-Netz löschen: interface = OPNsense-Name des VLAN-Netzes (optN)")
        return {"type": "vlan_interface", "op": "delete", "interface": ifn}
    if change.get("op") != "add":
        raise bad("VLAN-Netz: op = add (neues Netz) oder delete")
    extra = set(change) - {"type", "op", "parent", "tag", "ipaddr", "subnet", "descr"}
    if extra:
        raise bad(f"VLAN-Netz: nur parent, tag, ipaddr, subnet, descr (nicht {sorted(extra)})")
    parent = str(change.get("parent") or "")
    if not re.match(r"^(vtnet|em|igb|ix|ixl|igc|re|bge|vmx|mlxen|cxl|ice)\d+$", parent):
        raise bad("parent: physisches Gerät (z. B. vtnet1, igb0)")
    tag = str(change.get("tag") or "")
    if not (tag.isdigit() and 1 <= int(tag) <= 4094):
        raise bad("tag: 1 bis 4094")
    try:
        a = ipaddress.ip_address(str(change.get("ipaddr") or ""))
        p = int(str(change.get("subnet") or ""))
    except ValueError:
        raise bad("ipaddr: IPv4-Adresse, subnet: Präfixlänge") from None
    if a.version != 4 or not 16 <= p <= 30:
        raise bad("IPv4 mit Präfixlänge 16 bis 30")
    n = ipaddress.ip_network(f"{a}/{p}", strict=False)
    if a in (n.network_address, n.broadcast_address):
        raise bad(f"{a}/{p} ist keine nutzbare Host-Adresse")
    return {"type": "vlan_interface", "op": "add", "parent": parent, "tag": str(int(tag)), "ipaddr": str(a), "subnet": str(p),
            "descr": str(change.get("descr") or "")[:60]}


def redact_change(change: dict) -> dict:
    """What views show of a change: the CARP password only as "set" (also inside a change set)."""
    if not isinstance(change, dict):
        return change
    out = dict(change)
    if isinstance(out.get("vip"), dict) and "password" in out["vip"]:
        out["vip"] = {**out["vip"], "password": vip_secrets.PLACEHOLDER}
    if isinstance(out.get("parts"), list):
        out["parts"] = [redact_change(p) for p in out["parts"]]
    return out


WG_FIELDS = ("enabled", "name", "pubkey", "tunneladdress", "serveraddress", "serverport", "keepalive", "instance")
WG_KEY = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")


def validate_wireguard_change(change: dict) -> dict:
    """Beta 2.2 (plugin 0.1.21): one WireGuard peer on one instance, add / set / delete. Tunnel addresses are IPv4
    networks with mask (not /0), the endpoint a literal IPv4 address; pre-shared keys are never sent."""
    import ipaddress
    op = change.get("op")
    if op not in ("add", "set", "delete"):
        raise bad("WireGuard-Peer: op = add, set oder delete")
    out = {"type": "wireguard_peer", "op": op}
    if op in ("set", "delete"):
        if not re.match(r"^[0-9a-f-]{36}$", str(change.get("uuid") or "")):
            raise bad(f"{op} braucht die UUID des bestehenden Peers")
        out["uuid"] = str(change["uuid"])
    peer = change.get("peer") or {}
    if op == "delete":
        if peer:
            raise bad("delete nimmt keine Peer-Felder")
        out["peer"] = {}
        return out
    if not isinstance(peer, dict) or not peer:
        raise bad("Peer-Felder fehlen")
    clean = {}
    for k, v in peer.items():
        if k not in WG_FIELDS:
            raise bad(f"Feld {k!r} ist nicht erlaubt (erlaubt: {', '.join(WG_FIELDS)}; vorinstallierte Schlüssel nie)")
        clean[k] = str(v).strip()[:512]
    if op == "add" and not {"name", "pubkey", "tunneladdress", "instance"} <= set(clean):
        raise bad("Neuer Peer braucht name, pubkey, tunneladdress und instance")
    if op == "set" and "instance" in clean:
        raise bad("Einen Peer in eine andere Instanz verschieben gehört nicht zum Umfang")
    if "instance" in clean and not re.match(r"^[0-9a-f-]{36}$", clean["instance"]):
        raise bad("instance: UUID der WireGuard-Instanz")
    if "name" in clean and not re.match(r"^[A-Za-z0-9_.-]{1,64}$", clean["name"]):
        raise bad("Name: 1-64 Buchstaben, Ziffern, '.', '_' oder '-'")
    if "pubkey" in clean and not WG_KEY.match(clean["pubkey"]):
        raise bad("Öffentlicher Schlüssel ist kein WireGuard-Schlüssel")
    if "tunneladdress" in clean:
        nets = [x.strip() for x in clean["tunneladdress"].split(",") if x.strip()]
        if not nets:
            raise bad("Tunneladressen fehlen")
        for x in nets:
            try:
                n = ipaddress.ip_network(x, strict=False)
            except ValueError:
                raise bad(f"Tunneladresse {x[:64]!r}: IPv4-Netz mit Maske nötig") from None
            if "/" not in x or n.version != 4 or n.prefixlen == 0:
                raise bad(f"Tunneladresse {x[:64]!r}: IPv4 mit Maske, nicht 0.0.0.0/0")
        clean["tunneladdress"] = ",".join(nets)
    if clean.get("serveraddress"):
        try:
            if ipaddress.ip_address(clean["serveraddress"]).version != 4:
                raise ValueError
        except ValueError:
            raise bad("Endpunkt: eine IPv4-Adresse (kein Hostname)") from None
    for k in ("serverport", "keepalive"):
        if clean.get(k) and (not clean[k].isdigit() or not 1 <= int(clean[k]) <= 65535):
            raise bad(f"{k}: Zahl 1-65535")
    if "enabled" in clean and clean["enabled"] not in ("0", "1"):
        raise bad("enabled: 0 oder 1")
    out["peer"] = clean
    return out


def validate_interface_ip_change(change: dict) -> dict:
    """Beta 2.3 (plugin 0.1.24): the static IPv4 address of ONE assigned interface (wan, lan, optN); plugin 0.1.43:
    "remove" takes the address away."""
    import ipaddress
    if change.get("op") not in ("set", "remove"):
        raise bad("Schnittstellen-Adresse: op = set oder remove")
    ifn = str(change.get("interface") or "")
    if not re.match(r"^(wan|lan|opt[0-9]{1,3})$", ifn):
        raise bad("Schnittstelle: OPNsense-Name (wan, lan, optN)")
    if change["op"] == "remove":
        if set(change) - {"type", "op", "interface"}:
            raise bad("Adresse entfernen: nur interface")
        return {"type": "interface_ip", "op": "remove", "interface": ifn}
    extra = set(change) - {"type", "op", "interface", "ipaddr", "subnet"}
    if extra:
        raise bad(f"Felder {sorted(extra)} sind nicht erlaubt (nur interface, ipaddr, subnet)")
    try:
        a = ipaddress.ip_address(str(change.get("ipaddr") or ""))
        p = int(str(change.get("subnet") or ""))
    except ValueError:
        raise bad("ipaddr: IPv4-Adresse, subnet: Präfixlänge") from None
    if a.version != 4 or not 8 <= p <= 30:
        raise bad("IPv4 mit Präfixlänge 8 bis 30")
    n = ipaddress.ip_network(f"{a}/{p}", strict=False)
    if a in (n.network_address, n.broadcast_address):
        raise bad(f"{a}/{p} ist keine nutzbare Host-Adresse")
    return {"type": "interface_ip", "op": "set", "interface": ifn, "ipaddr": str(a), "subnet": str(p)}


# every change type besides the filter rule; a change set is handled above them (it is no part of a set)
TYPE_VALIDATORS = {"alias": validate_alias_change, "route": validate_route_change, "wireguard_peer": validate_wireguard_change,
                   "interface_ip": validate_interface_ip_change, "gateway": validate_gateway_change, "vip": validate_vip_change,
                   "vlan_interface": validate_vlan_change}


# Guarded Change makes a change safer, never allowed: on top of guarded_change.operate the caller needs the deploy right of the
# area the change belongs to - the same right the normal (unguarded) way would ask for (review B6R-08)
AREA_RIGHT = {"rule": "policy.deploy", "alias": "policy.deploy", "route": "hosts.operate", "gateway": "hosts.operate",
              "interface_ip": "hosts.operate", "vlan_interface": "hosts.operate", "vip": "hosts.operate",
              "wireguard_peer": "vpn.deploy"}


def parts_of(change: dict) -> list[dict]:
    """The single changes of a (validated) change: the parts of a change set, else the change itself."""
    return change.get("parts") or [] if change.get("type") == "changeset" else [change]


BETA_TYPES = ("rule", "alias", "route")       # the normal beta; change sets made only of these too


def experimental_types(change: dict) -> list[str]:
    return sorted({p.get("type") or "rule" for p in parts_of(change)} - set(BETA_TYPES))


async def require_experimental(db, changes: list[dict], *, linked: bool = False) -> None:
    """The reviewer's safety default for 1.48: everything outside BETA_TYPES, and every linked rollout, starts only while
    the "experimental" switch is on (governance, default off). Checked where an operation is created - so for the API, an
    approved request and a later rollout step alike. Running operations are never affected."""
    found = sorted({t for c in changes for t in experimental_types(c)}) + (["linked"] if linked else [])
    if not found:
        return
    from app.models.governance import GovernanceSettings
    if await db.scalar(select(GovernanceSettings.guarded_change_experimental_enabled).limit(1)):
        return
    raise api_error(403, ErrorCode.GUARDED_CHANGE_EXPERIMENTAL_OFF, types=", ".join(found))


async def step_refusal(db, ro: GuardedChangeRollout, step: dict, host_id: uuid.UUID) -> str | None:
    """Review L7: a later step of a sequential rollout starts long after the person asked. Their account must still hold the
    rights, and the four-eyes duty must not have come to apply meanwhile."""
    from app.models.user import AdminUser
    from app.services import approval_policy, permission_service
    user = await db.scalar(select(AdminUser).where(AdminUser.username == ro.created_by))
    if user is None:
        return f"das Konto „{ro.created_by}“, das den Rollout gestartet hat, gibt es nicht mehr"
    held = await permission_service.role_permissions(db, user.role)
    needed = ["guarded_change.operate"] + [AREA_RIGHT.get(p.get("type") or "rule", "?") for p in parts_of(step.get("change") or {})]
    if step.get("source"):
        needed.append("policy.deploy")
    missing = sorted({n for n in needed if n not in held})
    if missing:
        return f"dem Konto „{ro.created_by}“ fehlt jetzt das Recht {', '.join(missing)}"
    settings_ = await approval_policy.read_settings(db)
    if approval_policy.is_on(settings_) and not (settings_.applies_to == "non_approvers" and approval_policy.holds_decide(held)):
        host = await db.get(OpnsenseHost, host_id)
        if host is not None and await approval_policy.required_hosts(db, [host], settings_):
            return f"für {host.name} gilt jetzt das Vier-Augen-Prinzip: starte den Schritt einzeln"
    return None


def validate_change(change: dict) -> dict:
    """Beta 2.4: an optional "management_path": "ack" (the operator acknowledges that the change concerns the path
    OPNexus uses to reach the firewall) is kept next to the validated change; the engine hands it to the firewall."""
    if isinstance(change, dict) and "management_path" in change:
        mp = change.get("management_path")
        if mp not in ("ack", None, False):
            raise bad("management_path: nur \"ack\"")
        out = _validate_top({k: v for k, v in change.items() if k != "management_path"})
        if mp == "ack":
            out["management_path"] = "ack"
        return out
    return _validate_top(change)


def _validate_top(change: dict) -> dict:
    if isinstance(change, dict) and change.get("type") == "changeset":
        return validate_changeset_change(change)
    return _validate_change(change)


SET_MAX_PARTS = 6           # plugin 0.1.26 gc_type_changeset.MAX_PARTS


def _object_key(c: dict) -> tuple:
    """Which object a validated change touches (two parts of a set must not touch the same one)."""
    t = c.get("type") or "rule"
    if t == "alias":
        return t, c["name"]
    if t == "interface_ip":
        return t, c["interface"]
    if t == "gateway" and c["op"] == "add":
        return t, "name:" + c["gateway"]["name"]
    if t == "vlan_interface":
        return t, f"{c['parent']}:{c['tag']}"
    if t == "vip" and c["op"] == "add":
        return t, "address:" + c["vip"]["subnet"]
    return t, c.get("uuid") or "new:" + repr(sorted((k, repr(v)) for k, v in c.items()))


def validate_changeset_change(change: dict) -> dict:
    """B5.3 (plugin 0.1.26): several changes in ONE operation - one window, one test run, one confirmation; the firewall
    writes them in order and rolls them back in reverse. Every part is validated like a single change."""
    parts = change.get("parts")
    if change.get("op") != "apply" or not isinstance(parts, list) or not 2 <= len(parts) <= SET_MAX_PARTS:
        raise bad(f"Änderungspaket: op = apply und 2 bis {SET_MAX_PARTS} Teile")
    out, seen = [], {}
    for i, p in enumerate(parts, start=1):
        if not isinstance(p, dict) or not p:
            raise bad(f"Teil {i}: keine Änderung")
        if p.get("type") == "changeset":
            raise bad("Ein Änderungspaket kann kein Änderungspaket enthalten")
        if "management_path" in p:
            raise bad(f"Teil {i}: die Bestätigung des Verwaltungswegs gilt für das ganze Paket, nicht für einen Teil")
        try:
            c = _validate_change(p)
        except HTTPException as exc:
            params = exc.detail.get("params") if isinstance(exc.detail, dict) else None
            raise bad(f"Teil {i}: {(params or {}).get('detail') or exc.detail}") from exc
        key = _object_key(c)
        if key in seen:
            raise bad(f"Teil {seen[key]} und Teil {i} ändern dasselbe Objekt")
        seen[key] = i
        out.append(c)
    if sum(1 for c in out if c.get("type") == "interface_ip") > 1:
        raise bad("Änderungspaket: höchstens eine Schnittstellen-Adresse pro Paket")
    return {"type": "changeset", "op": "apply", "parts": out}


def _validate_change(change: dict) -> dict:
    """One change. The type is missing or "rule" (a filter rule), or one of TYPE_VALIDATORS - EVERY other type is refused
    (review H1, 2026-12-27: an unknown type fell through to the rule branch, and the rights and the managed-rule check,
    which looked at the raw type, did not apply to it)."""
    kind = change.get("type") if isinstance(change, dict) else None
    if kind is not None and kind != "rule":
        validator = TYPE_VALIDATORS.get(kind) if isinstance(kind, str) else None
        if validator is None:
            raise bad(f"Unbekannte Änderungsart {str(kind)[:40]!r}")
        return validator(change)
    if not isinstance(change, dict) or change.get("op") not in ("add", "set", "delete"):
        raise bad("Genau eine Änderung: op = add (neue Regel), set (bestehende Regel ändern) oder delete (Regel löschen)")
    if change["op"] == "delete":
        # Beta 1.3 (plugin 0.1.15): one existing rule is deleted; the firewall restores it (same uuid) if unconfirmed
        if change.get("rule"):
            raise bad("delete nimmt keine Regelfelder")
        if not re.match(r"^[0-9a-f-]{36}$", str(change.get("uuid") or "")):
            raise bad("delete braucht die UUID der bestehenden Regel")
        return {"op": "delete", "uuid": str(change["uuid"]), "rule": {}}
    rule = change.get("rule")
    if not isinstance(rule, dict) or not rule:
        raise bad("Regelfelder fehlen")
    clean = {}
    for k, v in rule.items():
        if not RULE_FIELD.match(str(k)) or k in ("uuid", "audit"):
            raise bad(f"Feld {k!r} ist nicht erlaubt")
        if not isinstance(v, (str, int)):
            raise bad(f"Feld {k}: Wert muss Text sein")
        clean[k] = str(v)[:4096 if k == "categories" else 1024]      # 100 category UUIDs fit (the plugin's limit)
    out = {"op": change["op"], "rule": clean}
    if change["op"] == "set":
        if not re.match(r"^[0-9a-f-]{36}$", str(change.get("uuid") or "")):
            raise bad("set braucht die UUID der bestehenden Regel")
        out["uuid"] = str(change["uuid"])
    if clean.get("ipprotocol") == "inet46":
        from app.services.guarded_change.rule_link import HYBRID_TEXT
        raise bad(HYBRID_TEXT)
    if clean.get("ipprotocol", "inet") not in ("inet", "inet6"):        # B5.8: one family per rule (IPv6: IPv6 test client)
        raise bad("ipprotocol: inet oder inet6 (eine Adressfamilie pro Regel)")
    # IPV6-ICMP outside IPv6 stops the firewall's ruleset from loading. Judged here when the change itself shows the resulting rule
    # (a new rule, or both fields named); a `set` that names one of them is judged with the firewall's rule (ensure_icmp6_family)
    family = clean.get("ipprotocol") or ("inet" if change["op"] == "add" else "")
    if clean.get("enabled") != "0" and family and rule_family.icmp6_conflict(family, clean.get("protocol")):
        raise bad(rule_family.ICMP6_TEXT)
    # plugin 0.1.41: outbound, both directions, floating (no interface = every interface, several = comma list)
    if clean.get("direction", "in") not in ("in", "out", "any"):
        raise bad("direction: in, out oder any")
    if "interface" in clean and not re.match(r"^((wan|lan|opt[0-9]{1,3})(,(wan|lan|opt[0-9]{1,3})){0,31})?$", clean["interface"]):
        raise bad("interface: eine Schnittstelle (wan, lan, optN), mehrere durch Komma getrennt oder leer (floating auf allen)")
    return out


async def ensure_icmp6_family(host: OpnsenseHost, change: dict) -> None:
    """A rule ``set`` names only what it changes: one that switches the IP version away from IPv6, sets IPV6-ICMP without naming the IP version,
    or switches a rule on without naming both, is judged with the rule as it is on the firewall. Reads only then. ``change`` is the validated change."""
    parts = change["parts"] if change.get("type") == "changeset" else [change]
    open_parts = []
    for part in parts:
        rule = part.get("rule") or {}
        if (part.get("type") or "rule") != "rule" or part.get("op") != "set" or rule.get("enabled") == "0":
            continue
        family, protocol = rule.get("ipprotocol"), rule.get("protocol")
        switched_on = rule.get("enabled") is not None and (not family or protocol is None)      # the stored rule becomes active as it is
        if switched_on or (family and family != "inet6" and protocol is None) or (not family and rule_family.is_icmp6(protocol)):
            open_parts.append(part)
    if not open_parts:
        return
    from app.services import opnsense_client as client
    try:
        data = await client.search_rules(host, all_rows=True)
    except client.OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(exc)[:300]) from exc
    rows = {str(r.get("uuid") or ""): r for r in (data or {}).get("rows") or [] if isinstance(r, dict)}
    for part in open_parts:
        current = rows.get(part["uuid"])
        if current is None:
            continue                # the firewall refuses a set of a rule it does not have
        merged = {**current, **part["rule"]}
        if rule_family.icmp6_conflict(merged.get("ipprotocol"), merged.get("protocol")):
            raise bad(rule_family.ICMP6_TEXT)


# ------------------------------------------------------------------ busy firewall

async def busy_reasons(db, host: OpnsenseHost) -> list[str]:
    """Open OPNexus work on this firewall (or its cluster) that could write during the window: unconfirmed deploys
    with auto-revert, maintenance, restores, rule cleanups, unconfirmed order changes, CARP maintenance windows."""
    from app.models.carp_maintenance_window import CarpMaintenanceWindow
    from app.models.fleet_job import FleetJob, FleetJobItem
    from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
    from app.services import host_maintenance_service as hm, setting_rollout_service
    from app.services.deploy_flow import unsettled
    from app.services.rule_order_service import has_open_change
    fleet = await hm.peers(db, host)
    reasons = await hm._shared_change_blockers(db, fleet)
    ids = [h.id for h in fleet]
    # hierarchy rules have their own auto-revert but are not in the maintenance list of deployment tables
    open_text = "Offene Bestätigung oder fehlgeschlagener Rollback im Host/Cluster."
    if open_text not in reasons and await db.scalar(select(PolicyHierarchyRuleDeployment.id).where(
            PolicyHierarchyRuleDeployment.host_id.in_(ids), unsettled(PolicyHierarchyRuleDeployment)).limit(1)):
        reasons.append(open_text)
    if await has_open_change(db, ids):
        reasons.append("Eine unbestätigte Änderung der Regelreihenfolge ist offen.")
    if await db.scalar(select(CarpMaintenanceWindow.id).where(CarpMaintenanceWindow.host_id.in_(ids),
                                                              CarpMaintenanceWindow.status == "active").limit(1)):
        reasons.append("Ein CARP-Wartungsfenster mit automatischer Rücknahme ist offen.")
    # review R5: a wave of a settings roll-out writes, waits for its decision and takes itself back without one
    if await db.scalar(select(FleetJobItem.id).join(FleetJob, FleetJob.id == FleetJobItem.job_id).where(
            FleetJob.kind == setting_rollout_service.KIND, FleetJobItem.host_id.in_(ids),
            FleetJobItem.status.in_(("running", "pending_confirm"))).limit(1)):
        reasons.append("Eine unbestätigte Änderung an Einstellungen ist offen.")
    return reasons


# ------------------------------------------------------------------ create / ack

def event(op: GuardedChangeOperation, what: str, **detail) -> None:
    op.events = list(op.events or []) + [{"t": now().isoformat(), "event": what, **detail}]


async def approval_basis(db, host, body: dict) -> list:
    """What an approval of a Guarded Change start binds (B5.2): the profile's test content and the validated change. A profile edited
    after the request (other probes, other window, other test IP) or another change makes the approval stale. Basic protection
    binds its level, its window and the change."""
    if body.get("level") == "basic":
        return ["basic", basic_window(body.get("window_seconds")), validate_change(body.get("change") or {})]
    try:
        prof = await db.get(GuardedChangeProfile, uuid.UUID(str(body.get("profile_id"))))
    except ValueError:
        prof = None
    if prof is None or prof.host_id != host.id:
        return ["no profile of this firewall", str(body.get("profile_id"))]
    return [str(prof.id), prof.source_iface, prof.test_ip, prof.window_seconds, prof.probes, validate_change(body.get("change") or {})]


async def approval_preview(db, host, body: dict) -> dict:
    """What a request shows (never read for the decision)."""
    if body.get("level") == "basic":
        return {"host": host.name, "level": "basic", "profile": None, "window_seconds": basic_window(body.get("window_seconds")),
                "probes": [], "change": redact_change(body.get("change"))}
    try:
        prof = await db.get(GuardedChangeProfile, uuid.UUID(str(body.get("profile_id"))))
    except ValueError:
        prof = None
    return {"host": host.name, "profile": prof.name if prof else None, "window_seconds": prof.window_seconds if prof else None,
            "probes": [p.get("id") for p in (prof.probes or [])] if prof else [], "change": redact_change(body.get("change"))}


def _mine(existing: GuardedChangeOperation, host_id, actor: str) -> GuardedChangeOperation:
    # review B6R-13: a key is unique in the whole database - a repeat returns the operation only to the same caller
    # on the same firewall, never somebody else's operation as if it had just started
    if existing.host_id != host_id or (existing.created_by or "") != (actor or "")[:150]:
        raise bad("request_key wurde schon für einen anderen Vorgang verwendet")
    return existing


async def _by_key(db, request_key: str | None) -> GuardedChangeOperation | None:
    if not request_key:
        return None
    return await db.scalar(select(GuardedChangeOperation).where(GuardedChangeOperation.request_key == request_key))


async def _claim_firewall(db, host: OpnsenseHost) -> None:
    """Refuse when the firewall is locked or busy. The caller owns the slot (``claim_slots``)."""
    holding = await gate.holder(db, host.id)
    if holding is not None:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_LOCKED, **gate.lock_params(holding))
    reasons = await busy_reasons(db, host)
    if reasons:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_HOST_BUSY, reasons=reasons)


def _add_operation(db, *, host: OpnsenseHost, profile: GuardedChangeProfile | BasicProtection, change: dict, actor: str, request_key: str | None,
                   rollout: GuardedChangeRollout | None, step: int | None, source: dict | None) -> GuardedChangeOperation:
    """Put one operation into the transaction (not committed)."""
    op = GuardedChangeOperation(
        id=uuid.uuid4(), request_key=request_key, host_id=host.id, host_name=host.name, profile_id=profile.id,
        profile=frozen_profile(profile),
        change=redact_change(change), window_seconds=profile.window_seconds, state="queued", change_state="not_applied",
        holds_lock=True, events=[], created_by=actor, rollout_id=rollout.id if rollout else None, rollout_step=step)
    vip_secrets.save(op.id, change)          # review M5: the CARP password waits in the secret store until the guard is armed
    from app.services import audit_service
    # the request's audit operation: the engine files the outcome under it, so the change report shows start and result as ONE row
    audit_id = (audit_service.context.get() or {}).get("id")
    event(op, "created", actor=actor, lock="write lock of the firewall taken", **({"audit_id": audit_id} if audit_id else {}),
          **({"source": source} if source else {}))
    db.add(op)
    return op


operation_listeners: list = []      # callables without arguments: the engine loop of this process


def notify_engine() -> None:
    """A new operation was committed (or a step ended): the engine does not wait for its next TICK."""
    for listener in operation_listeners:
        listener()


class NotNow(Exception):
    """A firewall is not free this instant and the caller does not wait (the engine loop): try again later."""


async def claim_slots(db, host_ids, *, wait: bool = True) -> None:
    """The global write lock, then the exclusive slot of every firewall in ``host_ids`` (in sorted order), with no write
    under way there: no gateway request, no GUI-gateway write, no self-test. All held until the caller's commit/rollback.

    Never waits for a firewall while holding the global write lock (review F2): a start that waited there held up the
    automatic reverts of every other firewall. So what belongs to one firewall is waited for with NOTHING locked, then
    everything is taken and looked at once more, without waiting. ``wait=False`` (the engine loop) never waits at all -
    not for a firewall either - and raises ``NotNow``; its caller already holds the global lock (``try_policy_lock``).

    With ``wait`` the session must have nothing uncommitted of the caller's: it is committed to give the locks up again."""
    from app.services.policy_service import policy_lock
    hosts = sorted(set(host_ids))
    waited = 0.0
    while True:
        blocked = await _write_under_way(db, hosts)
        if blocked is None:
            if wait:
                await db.commit()             # no row lock of the clean-up above is held while waiting for the global lock
                await policy_lock(db)         # before the firewalls' slots: the same order as every push (no deadlock)
            for host_id in hosts:
                if not await gate.try_take_exclusive(db, host_id):
                    blocked = 0               # a write of the gate is under way
                    break
            else:
                blocked = await _write_under_way(db, hosts)      # a GUI write may have registered before we had the slot
            if blocked is None:
                return
        if not wait:
            raise NotNow()
        await db.commit()                     # give everything up (nothing of the caller's is pending)
        if waited >= GUI_WRITE_WAIT:
            reason = (f"{blocked} Schreibzugriff(e) über den GUI-Zugang sind noch unterwegs zur Firewall" if blocked
                      else "Ein anderer Schreibzugriff oder ein Selbsttest läuft auf der Firewall")
            raise api_error(409, ErrorCode.GUARDED_CHANGE_HOST_BUSY, reasons=[reason])
        await asyncio.sleep(0.2)
        waited += 0.2


async def _write_under_way(db, host_ids) -> int | None:
    """None: nothing. A number: GUI-gateway writes still in flight (0: a self-test is running)."""
    n = await gui_writes(db, host_ids)
    if n:
        return n
    for host_id in host_ids:
        if await gate.selftest_running(db, host_id):
            return 0
    return None


async def _source_still_current(db, host_id: uuid.UUID, source: dict | None, change: dict) -> None:
    """Review R3: "deploy guarded" (and "remove guarded") is judged before ``claim_slots``, which waits with nothing locked; a
    later rollout step starts long after. So under the slot the rule, the firewall's variables and the deployment are read
    once more and the change is built again: a rule deployed or edited meanwhile is refused, never written a second time."""
    if not source or source.get("kind") != "rule":
        return
    from app.models.rule import FirewallRule
    from app.models.rule_deployment import RuleDeployment
    from app.services.guarded_change import rule_link
    rule_id = uuid.UUID(source["rule_id"])
    rule = await db.get(FirewallRule, rule_id, populate_existing=True)
    host = await db.get(OpnsenseHost, host_id, populate_existing=True)
    changed = api_error(409, ErrorCode.GUARDED_CHANGE_INVALID, detail="Die Regel wurde seit dem Öffnen geändert. Bitte neu laden und erneut starten.")
    if rule is None or host is None:
        raise changed
    (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id, RuleDeployment.host_id == host_id)
                      .execution_options(populate_existing=True))).all()
    if source.get("action") == "remove":
        built = await rule_link.change_for_removal(db, rule, host)
    else:
        built = await rule_link.change_for_rule(db, rule, host, str((change.get("rule") or {}).get("sequence") or "") or None)
    if built["unsupported"]:          # a rule that was changed to IPv4+IPv6 while a rollout waited stops here
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID,
                        detail=rule_link.HYBRID_REMOVE_TEXT if source.get("action") == "remove" else rule_link.HYBRID_TEXT)
    if built["normal_deploy_open"]:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID,
                        detail="Für diese Regel läuft auf dieser Firewall noch ein normales Deployment (Bestätigung oder Rücknahme offen)")
    asked = {k: v for k, v in change.items() if k != "management_path"}
    fresh = built["change"]
    # another kind of write or another target ("add" has become "set" once the rule is deployed): changed, whatever else holds
    if fresh is None or (fresh.get("op"), fresh.get("uuid")) != (asked.get("op"), asked.get("uuid")):
        raise changed
    try:
        same = validate_change(fresh) == asked
    except HTTPException:                   # what was valid when it was asked for no longer is: the rule changed
        raise changed from None
    if not same:
        raise changed
    if source.get("action") != "remove":          # targets, interface and aliases as they are NOW (a later rollout step starts long after)
        await rule_link.ensure_may_deploy(db, rule, host)


async def create_operation(db, *, profile: GuardedChangeProfile | BasicProtection, change: dict, actor: str, request_key: str | None = None,
                           rollout: GuardedChangeRollout | None = None, step: int | None = None, source: dict | None = None,
                           wait: bool = True) -> GuardedChangeOperation:
    """Idempotent by request_key. Takes the firewall's write lock in the same transaction (``claim_slots``).

    Takes the global write lock first: a deploy, delete or rollback that is under way - over several requests to this
    firewall, or on several firewalls at once - finishes before the firewall is judged busy or free. The gate alone would
    only wait for the ONE request in flight and could start between a push's write and its apply.
    ``wait=False``: the engine loop (see ``claim_slots``); raises ``NotNow``."""
    existing = await _by_key(db, request_key)
    if existing is not None:
        return _mine(existing, profile.host_id, actor)
    host = await db.get(OpnsenseHost, profile.host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    change = validate_change(change)
    await require_experimental(db, [change])
    await ensure_icmp6_family(host, change)
    await claim_slots(db, [host.id], wait=wait)
    # concurrent identical requests: the first one committed while this one waited for the lock -> same operation
    existing = await _by_key(db, request_key)
    if existing is not None:
        await db.commit()
        return _mine(existing, profile.host_id, actor)
    await _claim_firewall(db, host)
    await _source_still_current(db, host.id, source, change)
    op = _add_operation(db, host=host, profile=profile, change=change, actor=actor, request_key=request_key,
                        rollout=rollout, step=step, source=source)
    op_id = op.id
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        vip_secrets.delete(op_id)
        existing = await _by_key(db, request_key)
        if existing is not None:
            return _mine(existing, profile.host_id, actor)
        raise api_error(409, ErrorCode.GUARDED_CHANGE_LOCKED)
    await db.refresh(op)
    notify_engine()
    return op


RESOLVABLE_OUTCOMES = ("conflict", "failed")
UNREACHABLE_BEFORE_RELEASE = 600     # seconds without an answer before a lock may be released without proof


def _need_note(note: str) -> str:
    if not note or len(note.strip()) < 10:
        raise bad("Bitte beschreiben, was geprüft bzw. getan wurde (mindestens 10 Zeichen)")
    return note.strip()[:2000]


GUI_WRITE_WAIT = 60          # seconds a new operation waits for GUI-gateway writes that are still on their way


async def gui_writes(db, host_ids) -> int:
    """r6: how many GUI-gateway writes the write check allowed are still in flight to these firewalls (expired ones are
    dropped here). Under the exclusive slot no new one can register."""
    from sqlalchemy import delete, func
    from app.models.guarded_change import GuardedChangeGuiWrite
    await db.execute(delete(GuardedChangeGuiWrite).where(GuardedChangeGuiWrite.expires_at < now()))
    return await db.scalar(select(func.count()).select_from(GuardedChangeGuiWrite).where(GuardedChangeGuiWrite.host_id.in_(host_ids)))


async def _audit_alert(alert, action: str, status: str, note: str, **details) -> None:
    from app.services import audit_service
    await audit_service.persist(kind="guarded_change", action=f"alert_{action}", status=status, entity_id=str(alert.id),
                                entity_name=f"Guarded-Change-Alarm {alert.alert}"[:255],
                                host_id=str(alert.host_id) if alert.host_id else None, host_name=alert.host_name,
                                message=note[:1000], details={"alert": alert.alert, "fw_alert_id": alert.fw_alert_id,
                                                              "op_id": str(alert.op_id) if alert.op_id else None,
                                                              "phase": alert.phase, "blocks": alert.blocks, **details})


async def _audit(op: GuardedChangeOperation, action: str, status: str, note: str, **details) -> None:
    """Explicit audit entry with the person's note (the request middleware records method and path only)."""
    from app.services import audit_service
    await audit_service.persist(kind="guarded_change", action=action, status=status, entity_id=str(op.id),
                                entity_name=f"Guarded Change {op.host_name}"[:255],
                                host_id=str(op.host_id) if op.host_id else None, host_name=op.host_name,
                                message=note[:1000], details={"state": op.state, "outcome": op.outcome,
                                                              "change_state": op.change_state, "holds_lock": op.holds_lock,
                                                              "resolution": op.resolution, **details})


async def acknowledge(db, op: GuardedChangeOperation, actor: str, note: str) -> GuardedChangeOperation:
    """Kenntnisnahme: a person has seen the conflict / failure / overdue rollback. Records who and what - and changes
    NOTHING else: the write lock stays, the outcome and the change state stay (a note is no proof of anything)."""
    note = _need_note(note)
    if not op.holds_lock:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID, detail="Dieser Vorgang hält keine Sperre")
    from app.services.guarded_change import engine
    await engine.firewall_ack(db, op, actor, note)
    op.acknowledged_by, op.acknowledged_at, op.ack_note = actor, now(), note
    event(op, "acknowledged", actor=actor, note=note[:500], lock_released=False)
    await db.commit()
    await _audit(op, "acknowledge", "saved", note, lock_released=False)
    return op


async def resolve(db, op: GuardedChangeOperation, actor: str, note: str) -> dict:
    """Manuelle Auflösung, nachgewiesen: a person says it was resolved by hand; the FIREWALL verifies it (no unconfirmed
    Guarded Change value left in the configuration, pf reloaded and consistent, states of the unconfirmed rule killed). Only
    a verified resolution releases the write lock. A refused verification changes nothing."""
    note = _need_note(note)
    # plugin 0.1.46: a failed rollback stays open on the firewall and is retried for ever - a person who restored the
    # values by hand ends it here the same way (the firewall verifies first)
    retrying = op.holds_lock and op.state != "done" and op.fw_state == "rollback_failed"
    if not retrying and (not op.holds_lock or op.state != "done" or op.outcome not in RESOLVABLE_OUTCOMES):
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID,
                        detail="Nur ein abgeschlossener Vorgang mit Konflikt oder Fehlschlag, der die Sperre hält, wird aufgelöst")
    from app.services.guarded_change import engine
    result = await engine.firewall_resolve(db, op, actor, note)
    if not result.get("verified"):
        event(op, "resolution_refused", actor=actor, reason=result.get("reason"), note=note[:300])
        await db.commit()
        await _audit(op, "resolve", "rejected", note, reason=str(result.get("reason"))[:300])
        return {"verified": False, "reason": result.get("reason"), "operation": op}
    if retrying:
        engine.finish(op, "failed", "manually_resolved", "Rückbau auf der Firewall fehlgeschlagen; von Hand aufgelöst "
                      "und von der Firewall geprüft.", release=True)
    op.resolution, op.resolved_by, op.resolved_at, op.resolution_note = "verified", actor, now(), note
    op.resolution_detail = {k: v for k, v in result.items() if k != "operation"}
    op.change_state = "manually_resolved"
    op.holds_lock = False
    event(op, "resolution_verified", actor=actor, note=note[:300], lock_released=True)
    await db.commit()
    await _audit(op, "resolve", "accepted", note, lock_released=True)
    if retrying:
        vip_secrets.delete(op.id)
        await engine.advance_rollout(db, op)            # a rollout step ended: the rollout learns it
    return {"verified": True, "operation": op}


async def release_unverified(db, op: GuardedChangeOperation, actor: str, note: str) -> GuardedChangeOperation:
    """Freigabe ohne Nachweis (admin only, session only, note required, audited). Two steps, never a silent unlock
    (r5, review F2/F15/F16):

    1. The firewall has not answered for >= 10 minutes: the operation leaves the active processing and becomes
       "released". The WRITE LOCK STAYS (no OPNexus write, no new Guarded Change operation on this firewall) and the alarm
       stays. OPNexus sends no confirm (an old confirmation cannot close it: the firewall refuses confirm after the
       deadline, and the engine never sends one in this state) and keeps reading the firewall's journal: when the
       firewall answers again, its final state is recorded and the lock is released only if that state is a proven
       rollback (or "conflict"/"failed" go to the normal verified resolution).
    2. Only if the firewall answers again and does NOT know the operation (journal lost, e.g. reinstalled) and reports
       NO open Guarded Change operation, a second release ends it: lock released, recorded as unverified.
    """
    note = _need_note(note)
    if not op.holds_lock:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID, detail="Dieser Vorgang hält keine Sperre")
    from app.services.guarded_change import engine, fwapi
    from app.services import opnsense_client as client
    if op.state in engine.ACTIVE and op.state != "released":
        unreachable = op.unreachable_since is not None and \
            (now() - op.unreachable_since).total_seconds() >= UNREACHABLE_BEFORE_RELEASE
        if not unreachable:
            await _audit(op, "release_unverified", "rejected", note, reason="firewall not unreachable for 10 minutes")
            raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID,
                            detail="Freigabe ohne Nachweis nur, wenn die Firewall seit mindestens 10 Minuten nicht antwortet. "
                                   "Sonst: Vorgang abschließen lassen bzw. von Hand auflösen und prüfen lassen.")
        op.resolution, op.resolved_by, op.resolved_at, op.resolution_note = "released_unverified", actor, now(), note
        op.resolution_detail = {"released_from_state": op.state, "unreachable_since": op.unreachable_since.isoformat(),
                                "write_lock": "kept until the firewall journal is final"}
        op.resume_state, op.state = op.state, "released"
        op.message = ("Ohne Nachweis freigegeben: Firewall antwortet nicht. Schreibsperre und Alarm bleiben, bis die "
                      "Firewall wieder antwortet und ihr Journal abgeglichen ist.")
        event(op, "released_without_proof", actor=actor, note=note[:300], lock_released=False, step=1)
        await db.commit()
        await _audit(op, "release_unverified", "saved", note, step=1, lock_released=False)
        return op
    if op.state in ("released", "done"):
        host = await db.get(OpnsenseHost, op.host_id) if op.host_id else None
        check = {"reachable": False}
        if host is not None:
            try:
                st = await fwapi.status(host, str(op.id))
                info = await fwapi.info(host)
                check = {"reachable": True, "status_code": st.get("code") if st.get("status") != "ok" else "known",
                         "open_operations": [o.get("op_id") for o in (info.get("open_operations") or [])]}
            except client.OpnsenseAPIError as exc:
                check = {"reachable": False, "error": str(exc)[:200]}
        ok = check.get("reachable") and check.get("status_code") == "unknown_operation" and not check.get("open_operations")
        if not ok:
            await _audit(op, "release_unverified", "rejected", note, step=2, firewall_check=check)
            raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID,
                            detail="Endgültige Freigabe nur, wenn die Firewall wieder antwortet, den Vorgang nicht kennt "
                                   "und keinen offenen Guarded-Change-Vorgang meldet. Kennt sie ihn, wird ihr Journal "
                                   "automatisch abgeglichen (oder: von Hand auflösen und prüfen lassen).")
        op.resolution, op.resolved_by, op.resolved_at = "released_unverified", actor, now()
        op.resolution_note = ((op.resolution_note + " | ") if op.resolution_note else "") + note
        op.resolution_detail = {**(op.resolution_detail or {}), "final_release_firewall_check": check}
        op.holds_lock = False
        op.change_state = "unknown"
        if op.state != "done":
            op.state, op.outcome, op.finished_at = "done", op.outcome or "failed", now()
        event(op, "released_without_proof", actor=actor, note=note[:300], lock_released=True, step=2, firewall_check=check)
        await db.commit()
        await _audit(op, "release_unverified", "accepted", note, step=2, lock_released=True, firewall_check=check)
        return op
    raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID, detail=f"Freigabe ohne Nachweis in Zustand {op.state} nicht möglich")


async def request_abort(db, op: GuardedChangeOperation, actor: str) -> GuardedChangeOperation:
    if op.state == "done":
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID, detail="Vorgang ist bereits abgeschlossen")
    if op.change_state == "not_applied" and op.state in ("queued", "preflight", "pretest", "pretest_wait"):
        op.state, op.outcome, op.holds_lock, op.finished_at = "done", "refused", False, now()
        op.message = "Vor der Änderung abgebrochen; nichts wurde geändert."
        op.change = redact_change(op.change)
        event(op, "cancelled_before_change", actor=actor)
    else:
        op.intended_outcome = "rolled_back"
        op.resume_state, op.state = op.state, "aborting"
        event(op, "abort_requested", actor=actor)
    await db.commit()
    if op.state == "done":
        vip_secrets.delete(op.id)
    return op


async def request_keep(db, op: GuardedChangeOperation, actor: str) -> GuardedChangeOperation:
    """"Keep" on a basic-protection operation: a person says the change stays. Nothing is confirmed here - the engine
    first proves that OPNexus still reaches the firewall over a NEW connection and only then confirms. Idempotent."""
    if op.level != "basic":
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID,
                        detail="Dieser Vorgang läuft mit Tests und bestätigt sich selbst")
    if keep_request(op) is not None and (op.state in ("confirming", "reconciling")
                                         or (op.state == "done" and op.outcome == "confirmed")):
        return op
    if op.state != "awaiting_keep":
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID,
                        detail="Behalten geht nur, solange die Firewall auf deine Antwort wartet")
    if op.deadline_at is not None and now() >= op.deadline_at:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID,
                        detail="Die Frist ist abgelaufen: die Firewall nimmt die Änderung selbst zurück")
    event(op, "keep_requested", actor=actor)
    event(op, "phase", **{"from": "awaiting_keep", "to": "confirming"})
    op.resume_state, op.state = "awaiting_keep", "confirming"
    await db.commit()
    notify_engine()
    await _audit(op, "keep", "accepted", "Behalten gedrückt")
    return op


async def create_rollout(db, *, name: str, steps: list[dict], actor: str, request_key: str | None,
                         mode: str = "sequential", auto_keep: bool = False) -> GuardedChangeRollout:
    """sequential: one firewall after the other (a failed step stops the rest). B5.5 linked: all firewalls start at
    once, each in its own window with its own rollback guard; they are confirmed only together (after every post-test
    passed and, for CARP, exactly one node is MASTER per VHID) - one failure rolls them all back.

    A sequential step may run with basic protection (level "basic", host_id, window_seconds) instead of a test profile.
    auto_keep (rollouts on two or more firewalls only, never a single change): after the access check such a step is kept
    without a click."""
    if mode not in ("sequential", "linked"):
        raise bad("mode: sequential oder linked")
    if not isinstance(steps, list) or not 1 <= len(steps) <= 20:
        raise bad("1 bis 20 Schritte")
    if mode == "linked" and not 2 <= len(steps) <= 4:
        raise bad("Ein verbundener Vorgang hat 2 bis 4 Firewalls")
    clean = []
    for i, s in enumerate(steps):
        if s.get("level") == "basic":
            if mode == "linked":
                raise bad("Verbundene Vorgänge brauchen Tests: beide Firewalls werden nur gemeinsam bestätigt")
            if s.get("profile_id"):
                raise bad(f"Schritt {i + 1}: Basisschutz hat kein Prüfprofil")
            try:
                host_id = uuid.UUID(str(s.get("host_id")))
            except ValueError:
                raise bad(f"Schritt {i + 1}: Firewall unbekannt") from None
            if await db.get(OpnsenseHost, host_id) is None:
                raise bad(f"Schritt {i + 1}: Firewall unbekannt")
            step_ = {"level": "basic", "host_id": str(host_id), "window_seconds": basic_window(s.get("window_seconds")),
                     **({"auto_keep": True} if auto_keep else {}), "change": validate_change(s.get("change") or {})}
        else:
            try:
                prof = await db.get(GuardedChangeProfile, uuid.UUID(str(s.get("profile_id"))))
            except ValueError:
                prof = None
            if prof is None:
                raise bad(f"Schritt {i + 1}: Profil unbekannt")
            step_ = {"profile_id": str(prof.id), "host_id": str(prof.host_id), "change": validate_change(s.get("change") or {})}
        src = s.get("source")
        if isinstance(src, dict) and src.get("kind") == "rule":     # set by the router after checking the rule (deploy guarded)
            step_["source"] = {"kind": "rule", "rule_id": str(src.get("rule_id")), "name": str(src.get("name") or "")[:120]}
            if src.get("action") == "remove":              # "remove guarded" (and "delete guarded": the rule goes after the last one)
                step_["source"]["action"] = "remove"
                if src.get("delete_rule"):
                    step_["source"]["delete_rule"] = True
            if src.get("categories") is not None:          # the central ids the confirmation records (rule_link.record_deployment)
                step_["source"]["categories"] = str(src["categories"])
            if src.get("comment"):                         # the comment of the deploy waits with the step until it starts
                step_["source"]["comment"] = str(src["comment"])[:500]
        clean.append(step_)
    if auto_keep and (len({c["host_id"] for c in clean}) < 2 or not any(c.get("level") == "basic" for c in clean)):
        raise bad("Ohne „Behalten“ geht nur ein Sammellauf mit Basisschutz auf mindestens zwei Firewalls")
    if mode == "linked" and len({c["host_id"] for c in clean}) != len(clean):
        raise bad("Ein verbundener Vorgang braucht verschiedene Firewalls (je eine pro Schritt)")

    async def repeated() -> GuardedChangeRollout | None:
        first = await _by_key(db, f"{request_key}:0" if request_key else None)
        if first is None or first.rollout_id is None:
            return None
        ro = await db.get(GuardedChangeRollout, first.rollout_id)
        if ro is None:
            return None
        if (ro.created_by or "") != (actor or "")[:150]:
            raise bad("request_key wurde schon für einen anderen Vorgang verwendet")
        return ro

    if (found := await repeated()) is not None:
        return found
    await require_experimental(db, [c["change"] for c in clean], linked=mode == "linked")     # all steps, before the first
    for step_ in clean:
        await ensure_icmp6_family(await db.get(OpnsenseHost, uuid.UUID(step_["host_id"])), step_["change"])
    if auto_keep:
        # review R2: here, not in the dialog only - every caller (API tokens too) comes through this. All basic steps, before
        # the first one starts: the access check proves OPNexus' own way in, never the administrator's.
        from app.services.guarded_change import start_notes
        for step_ in (c for c in clean if c.get("level") == "basic"):
            host = await db.get(OpnsenseHost, uuid.UUID(step_["host_id"]))
            if await start_notes.auto_keep_refused(db, host, step_["change"]):
                raise api_error(422, ErrorCode.GUARDED_CHANGE_AUTO_KEEP_MANAGEMENT, host=host.name)
    # review H2 (2026-12-27): every operation a rollout starts NOW is created in ONE transaction, after all their write
    # slots are taken (in a fixed order). A partner that is locked or busy therefore refuses the whole call and nothing
    # is left behind - before, firewall 1 was committed alone, then ran and confirmed although the API answered 409.
    starting = clean if mode == "linked" else clean[:1]
    await claim_slots(db, [uuid.UUID(c["host_id"]) for c in starting])
    if (found := await repeated()) is not None:
        await db.commit()
        return found
    ro = GuardedChangeRollout(id=uuid.uuid4(), name=name[:120], current=0, status="running", created_by=actor, mode=mode,
                           steps=[{**c, "change": redact_change(c["change"])} for c in clean])
    for i in range(len(starting), len(clean)):       # review M5: a later step's CARP password waits outside the database
        vip_secrets.save(f"rollout-{ro.id}-{i}", clean[i]["change"])
    db.add(ro)
    await db.flush()
    rollout_id, added = ro.id, []
    try:
        for i, step_ in enumerate(starting):
            prof = await step_profile(db, step_)
            host = await db.get(OpnsenseHost, prof.host_id)
            if host is None:
                raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
            await _claim_firewall(db, host)
            await _source_still_current(db, host.id, step_.get("source"), step_["change"])
            added.append(_add_operation(db, host=host, profile=prof, change=step_["change"], actor=actor, rollout=ro, step=i,
                           request_key=f"{request_key}:{i}" if request_key else f"rollout:{ro.id}:{i}",
                           source=step_.get("source")).id)
    except BaseException:
        for ref in added:
            vip_secrets.delete(ref)
        vip_secrets.delete_rollout(rollout_id, len(clean))
        raise

    def forget_passwords() -> None:
        for ref in added:
            vip_secrets.delete(ref)
        vip_secrets.delete_rollout(rollout_id, len(clean))
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        forget_passwords()
        if (found := await repeated()) is not None:
            return found
        raise api_error(409, ErrorCode.GUARDED_CHANGE_LOCKED)
    await db.refresh(ro)
    notify_engine()
    return ro


def instance_id() -> str:
    return f"{os.uname().nodename}:{os.getpid()}"
