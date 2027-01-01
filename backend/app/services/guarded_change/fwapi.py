"""Calls to the os-guarded-change-alpha plugin (OPNsense API /api/guardedchange/service/*), authenticated with the host's key.

Every answer is {"status": "ok"|"refused"|"failed", ...}. A refusal the plugin answered is returned as data; a lost
or broken answer raises OpnsenseAmbiguousError (outcome unknown -> the engine reconciles) or OpnsenseAPIError.
"""
from typing import Any

import httpx

from app.models.host import OpnsenseHost
from app.services import opnsense_client as client

BASE = "/guardedchange/service"
SUPPORTED_API = 1
CONNECT_TIMEOUT = 5.0       # review M3: an unreachable firewall is known after seconds, however long the call itself may take


def _timeout(seconds: float) -> httpx.Timeout:
    return httpx.Timeout(seconds, connect=min(CONNECT_TIMEOUT, seconds))


async def _get(host: OpnsenseHost, action: str, params: dict | None = None, timeout: float = 60.0) -> dict[str, Any]:
    data = await client._request(host, "GET", f"{BASE}/{action}", params=params or {}, timeout=_timeout(timeout))
    if not isinstance(data, dict):
        raise client.OpnsenseAPIError(f"Guarded Change {action}: keine auswertbare Antwort")
    return data


async def _post(host: OpnsenseHost, action: str, body: dict, timeout: float) -> dict[str, Any]:
    data = await client._request(host, "POST", f"{BASE}/{action}", json=body, timeout=_timeout(timeout))
    if not isinstance(data, dict):
        raise client.OpnsenseAmbiguousError(f"Guarded Change {action}: keine auswertbare Antwort")
    return data


async def info(host, timeout: float = 60.0):
    return await _get(host, "info", timeout=timeout)


async def selftest(host, iface: str):
    """Beta 1.6 (plugin >= 0.1.18): self-test of an untested OPNsense version (adds and removes TEST-NET rules)."""
    return await _post(host, "selftest", {"iface": iface}, 300.0)


async def mgmt_probe(host, op_id: str):
    """Beta 2.4 (plugin >= 0.1.23): the firewall finds the pf state of THIS request's connection and tells whether it
    was created after the change (recorded in its journal; required before confirming a management-path change)."""
    return await _post(host, "mgmtprobe", {"op_id": op_id}, 60.0)


async def testip_suggest(host, iface: str, avoid: list[str], family: str = "inet"):
    """Plugin >= 0.1.25: free addresses of the source network for the test client (the firewall probes by ARP);
    0.1.35: family "inet6" - from the interface's IPv6 prefix (NDP/ping6)."""
    return await _post(host, "testip", {"iface": iface, "avoid": avoid, "family": family}, 90.0)


async def preview(host, change: dict, iface: str, test_ip: str | None):
    """B5.6 (plugin >= 0.1.30): impact preview of a change - read-only on the firewall."""
    return await _post(host, "preview", {"change": change, "iface": iface, "test_ip": test_ip}, 60.0)


async def objects(host):
    """Beta 2.2 (plugin >= 0.1.21): WireGuard instances and peers (public keys only), read-only."""
    return await _get(host, "objects")


async def preflight(host, iface: str, test_ip: str):
    return await _post(host, "preflight", {"iface": iface, "test_ip": test_ip}, 90.0)


async def preflight_basic(host):
    """Plugin >= 0.1.49: can the firewall protect a change without a test perspective (basic protection)?"""
    return await _post(host, "preflight", {"level": "basic"}, 90.0)


def basic_supported(cap: dict) -> bool:
    return "basic" in (cap.get("levels") or [])


async def probe_start(host, spec: dict):
    return await _post(host, "probestart", spec, 60.0)


async def probe_result(host, job_id: str, wait: int = 0):
    """wait: the plugin (0.1.46+) holds the call up to that many seconds while the run goes on; older ones ignore it."""
    return await _get(host, "proberesult", {"job_id": job_id, **({"wait": wait} if wait else {})})


async def arm(host, spec: dict):
    return await _post(host, "arm", spec, 120.0)


async def apply(host, op_id: str, token: str, timeout: float = 180.0):
    return await _post(host, "apply", {"op_id": op_id, "token": token}, timeout)


async def confirm(host, op_id: str, token: str, ruleset_fp: str):
    return await _post(host, "confirm", {"op_id": op_id, "token": token, "ruleset_fingerprint": ruleset_fp}, 120.0)


async def abort(host, op_id: str, token: str, reason: str):
    return await _post(host, "abort", {"op_id": op_id, "token": token, "reason": reason[:200]}, 400.0)


async def ack(host, op_id: str, token: str, note: str):
    return await _post(host, "ack", {"op_id": op_id, "token": token, "note": note[:500]}, 60.0)


async def resolve(host, op_id: str, token: str, note: str):
    return await _post(host, "resolve", {"op_id": op_id, "token": token, "note": note[:500]}, 180.0)


async def status(host, op_id: str):
    return await _get(host, "status", {"op_id": op_id})


async def alerts(host, after_seq: int, stream: str | None, timeout: float = 60.0):
    """r6: the firewall's sequenced alarm stream after `after_seq` (by number, never by time)."""
    params = {"after_seq": str(int(after_seq))}
    if stream:
        params["stream"] = stream
    return await _get(host, "alerts", params, timeout=timeout)


async def verify(host, op_id: str | None):
    """r6: read-only verification of the protection state (one operation, or the firewall when op_id is None)."""
    return await _get(host, "verify", {"op_id": op_id} if op_id else {}, timeout=150.0)


def capability_problems(cap: dict) -> list[str]:
    """What makes a firewall unusable for Guarded Change, from its own `info` answer."""
    problems = []
    if cap.get("status") != "ok":
        problems.append(f"Plugin antwortet nicht korrekt: {cap.get('code') or cap.get('detail') or cap}")
        return problems
    if cap.get("api_version") != SUPPORTED_API:
        problems.append(f"Plugin-API-Version {cap.get('api_version')} wird von diesem OPNexus nicht unterstützt "
                        f"(erwartet {SUPPORTED_API})")
    if not cap.get("supported"):
        problems += [str(r) for r in cap.get("reasons") or ["Firewall meldet: nicht unterstützt"]]
    if _version(cap.get("plugin_version")) < MIN_PLUGIN:
        problems.append(f"Plugin {cap.get('plugin_version')} ist zu alt: OPNexus braucht mindestens "
                        f"{'.'.join(map(str, MIN_PLUGIN))} (Plugin aktualisieren)")
    return problems


def scope_problems(cap: dict, change: dict, profile: dict) -> list[str]:
    """Does the plugin on this firewall do what the operation asks for (change type and operation, probe kinds, address
    family)? From the scope of its own `info` answer, so an older plugin is refused before the pre-test with a clear
    reason instead of at arming. A field the plugin does not send is not checked (the plugin still refuses on its own)."""
    scope = cap.get("scope") or {}
    ver = cap.get("plugin_version")
    problems = []
    # review M9: the self-test checks filter rule forms only - it admits an untested OPNsense for single rule changes, for nothing
    # else. The plugin then reports no other change type: that is not an old plugin, so no "update the plugin" below.
    rules_only = cap.get("support") == "selftest"
    if rules_only and (change.get("type") or "rule") != "rule":
        problems.append(f"OPNsense {cap.get('opnsense_version') or '?'} ist auf dieser Firewall nur für Regeln freigegeben (per "
                        "Selbsttest): Aliase, Routen, Änderungspakete und andere Änderungsarten gehen erst, wenn das Plugin "
                        "diese Version als getestet führt")
    types = scope.get("change_types")
    if isinstance(types, dict):
        parts = change.get("parts") if change.get("type") == "changeset" else []
        for c in [change] + [p for p in parts or [] if isinstance(p, dict)]:
            name = c.get("type") or "rule"
            known = types.get(name)
            if known is None:
                if not rules_only:
                    problems.append(f"Plugin {ver} kennt die Änderungsart {name} nicht (Plugin aktualisieren)")
            elif c.get("op") and isinstance(known.get("ops"), list) and c["op"] not in known["ops"]:
                problems.append(f"Plugin {ver} kann bei der Änderungsart {name} kein {c['op']} (Plugin aktualisieren)")
    # plugin 0.1.41: outbound / both directions and floating rules (an older plugin refuses them at arming anyway)
    dirs, floating = scope.get("rule_directions") or ["in"], bool(scope.get("rule_floating"))
    rule_parts = [change] if (change.get("type") or "rule") == "rule" else \
        [p for p in (change.get("parts") or []) if isinstance(p, dict) and (p.get("type") or "rule") == "rule"] \
        if change.get("type") == "changeset" else []
    for c in rule_parts:
        r = c.get("rule") or {}
        if r.get("direction") and r["direction"] not in dirs:
            problems.append(f"Plugin {ver} kann keine Regeln mit Richtung {r['direction']} (Plugin aktualisieren)")
        if "interface" in r and (r["interface"] == "" or "," in r["interface"]) and not floating:
            problems.append(f"Plugin {ver} kann keine Floating-Regeln (Plugin aktualisieren)")
    # plugin 0.1.42: IPv6 routes and gateways
    import ipaddress
    v6_types = scope.get("ipv6_types") or []
    for c in [change] + ([p for p in (change.get("parts") or []) if isinstance(p, dict)] if change.get("type") == "changeset" else []):
        t = c.get("type")
        obj = (c.get("route") if t == "route" else c.get("gateway") if t == "gateway" else None) or {}
        addr = obj.get("network") if t == "route" else obj.get("gateway")
        try:
            v6 = t in ("route", "gateway") and (obj.get("ipprotocol") == "inet6" or (bool(addr) and
                                                ipaddress.ip_network(str(addr), strict=False).version == 6))
        except ValueError:
            v6 = False
        if v6 and t not in v6_types:
            problems.append(f"Plugin {ver} kann keine IPv6-Routen (Plugin aktualisieren)" if t == "route" else
                            f"Plugin {ver} kann keine IPv6-Gateways (Plugin aktualisieren)")
    kinds = scope.get("probe_kinds")
    if isinstance(kinds, list):
        for p in profile.get("probes") or []:
            kind = p.get("kind")
            ok = (any(k in kinds for k in ("dns_udp", "dns_tcp")) if kind == "dns" else kind in kinds)
            if kind and not ok:
                problems.append(f"Plugin {ver} kann Proben der Art {kind} nicht (Plugin aktualisieren)")
    family = scope.get("family")
    if isinstance(family, list) and ":" in str(profile.get("test_ip") or "") and "inet6" not in family:
        problems.append(f"Plugin {ver} kann noch nicht mit IPv6 testen (Plugin aktualisieren)")
    return list(dict.fromkeys(problems))


MIN_PLUGIN = (0, 1, 58)    # 0.1.58: a rollback left connections open that the restored rules block. Nothing older was ever
                           # published. Only the start of an operation asks for it (engine.s_queued): one that is already
                           # open on an older plugin can still be confirmed or rolled back.
                           # 0.1.54: OPNsense 26.7.11p3 is a tested version, the test IP suggestion leaves no ARP entry; 0.1.53: a confirmed new route, gateway or virtual IP keeps no marker; 0.1.52: the IPv6 isolation and cleanup checks see what they claim to; 0.1.51: a late probe answer no longer reaches the source LAN; 0.1.50: the renamed plugin (API /api/guardedchange); since 0.1.48, review 1.48: the rollback never gives up, CARP password never lost silently; 0.1.46 judged on captures
                           # that had ended early; 0.1.48 gives its disk reserve back at shutdown, needs no php.ini and
                           # waits for nothing without a limit (boot hang analysis)


def _version(v) -> tuple:
    try:
        return tuple(int(x) for x in str(v or "0").split("."))
    except ValueError:
        return (0,)
