"""Forget ONE Kea DHCPv4 lease (1.46 K6; plan 1.44.1 section 4, package K6).

What OPNsense does (opnsense/core 26.7.10, `Kea/Api/LeasesController::delLeaseAction($ips)` of `Leases4Controller`, `scripts/kea/del_kea_leases.py`): the
call `POST /api/kea/leases4/delLease/{ips}` sends `lease4-del {"ip-address": ...}` to the control socket of Kea for every address of the comma separated list
and answers `{"status": "ok"}`, or an error that names the addresses Kea refused. The same privilege that lists the leases ("Services: DHCP: Kea(v4)",
`api/kea/leases4/*`) deletes them. OPNexus passes exactly one address.

What it means: the DHCP server forgets the lease. The device does not notice: it keeps using its address until it asks to renew, and Kea may then give the
address to another device. It cannot be taken back: no lease table is stored (the rules of ``dhcp_leases``: nothing of a lease is kept), so there is no old
value to restore and no way back in the history. The preview says so and the confirmation is always asked for (a risk that is always there).

The flow is the one of every change (``ha_sync_restart_service`` is the pattern): ``plan`` reads and returns a token, ``execute`` reads again, refuses a changed
state, needs the confirmation, writes one audit entry, deletes and reads the table again to see that the lease is gone. No configuration backup: a lease is
not part of the configuration.

Privacy: the preview and the answer carry no MAC address, no client id and no host name (the token holds a hash of the MAC address, so a lease that another device
took over in the meantime is a "changed" state), and the audit entry holds the subnet, the interface, the kind and the codes of the risks, and neither the
address nor anything of the device (the plan: "only subnet and time"). Needs `hosts.operate` and, because it works on lease data, `hosts.leases` (router).

A Kea pair (hot-standby): measured live (1.46, Kea 3.0.5) the HA hook does NOT pass ``lease4-del`` on to the partner. The partner keeps the lease and gives it back
at its next sync (every restart or re-join of this node), although the call answers "applied". So the preview makes the pair a risk that has to be confirmed (it
names the partner), and after the deletion the lease table of the partner is read (the caller has ``hosts.leases`` by route): a lease that is still there is
``unverified`` with the mismatch ``partner_still_has`` (and the partner, so that the person can forget it there with a second, own call); a partner that cannot
be read, or whose Kea does not run (an empty table then proves nothing: the lease is still in its file), is ``partner_not_checked``. A partner that holds the same
address for ANOTHER device (another MAC address) is ``partner_other_device``: the forgotten lease is gone there, but the address is not free in the pair, which is what
"forget" is usually meant to achieve, so it is not ``verified`` either (nothing to forget there: the second call is not offered).

The own access: a lease for the address OPNexus reaches this firewall by, or for the address of another firewall OPNexus manages, is a risk (the same codes
as the DHCP guard of a change: ``dhcp_opnexus_address``, ``dhcp_managed_host``); an address of OPNexus that cannot be told is a warning.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json

from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.schemas.dhcp import NetLease
from app.services import audit_service, dhcp_leases, dhcp_service, kea_ha_guard, network_kinds_dhcp as kinds, opnsense_client
from app.services.deploy_lease import resource_lease
from app.services.host_maintenance_service import ensure_no_maintenance
from app.services.network_kinds_core import network as _network
from app.services.network_kinds_core import risk
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError

AUDIT_KIND = "dhcp"
AUDIT_ACTION = "lease.delete"
HA_RISKS = ("kea_lease_delete_ha", "kea_lease_delete_ha_unknown")      # the pair: the partner is named / not known to OPNexus
NOT_RUNNING = ("stopped", "disabled")                                  # the states of ``kea/service/status`` in which the lease table says nothing


def delete_lease(host: OpnsenseHost):
    """One such change at a time per firewall, never waiting (the same lease as every network change of this firewall)."""
    return resource_lease("network", host.id, ErrorCode.NETWORK_CHANGE_RUNNING)


async def _active_leases(host: OpnsenseHost) -> tuple[list[NetLease], bool] | None:
    """(the active Kea leases, whether the list is complete); None when the firewall did not answer."""
    rows = await dhcp_leases._read("kea", host, dhcp_leases.MAX_ROWS)
    if rows is None:
        return None
    leases, _inactive, _skipped = dhcp_leases.normalise_counted("kea", rows[:dhcp_leases.MAX_ROWS])
    return leases, len(rows) <= dhcp_leases.MAX_ROWS


async def _subnet_of(host: OpnsenseHost, address) -> str:
    """The Kea subnet (as text) that holds the address, "" when none is known or the list cannot be read."""
    try:
        answer = await opnsense_client.search_kea_subnets(host)
    except OpnsenseAPIError:
        return ""
    for row in answer.get("rows", []) if isinstance(answer, dict) else []:
        network = _network(str(row.get("subnet") or "")) if isinstance(row, dict) else None
        if network is not None and network.version == address.version and address in network:
            return str(network)
    return ""


def _token(host: OpnsenseHost, address: str, lease: NetLease | None) -> str:
    # the MAC address enters as a hash: another device on the same address is a changed state, and nothing readable is kept in the token's input
    device = hashlib.sha256(f"{host.id}|{lease.mac}|{lease.interface}".encode()).hexdigest() if lease else None
    state = {"host": str(host.id), "url": host.base_url, "address": address, "device": device, "kind": lease.kind if lease else None}
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


async def _single_partner(db: AsyncSession, host: OpnsenseHost) -> OpnsenseHost | None:
    """The one other enabled node of the cluster (a hot-standby pair has exactly two); None when there is none or more than one (then nobody is named)."""
    partners = await kea_ha_guard.partners(db, host)
    return partners[0] if len(partners) == 1 else None


async def plan(db: AsyncSession, host: OpnsenseHost, address: str, *, fresh: bool = False, expect_token: str | None = None) -> dict:
    return (await _plan(db, host, address, fresh=fresh, expect_token=expect_token))[0]


async def _not_running(host: OpnsenseHost) -> bool:
    """Whether the Kea service of this firewall is stopped or switched off (F-D2: the table of a stopped Kea is empty, which is no answer to "is there a lease").
    Read only when the lease was not found or the table not readable; a state that cannot be read (no right, no answer) is "no verdict"."""
    return await kea_ha_guard.kea_state(host) in NOT_RUNNING


async def _plan(db: AsyncSession, host: OpnsenseHost, address: str, *, fresh: bool = False, expect_token: str | None = None) -> tuple[dict, NetLease | None]:
    """The preview and the lease it is about (the lease is not part of the answer: its MAC address stays inside). ``fresh`` (only the execute step): the reads that are cached or throttled for a preview are made anyway.
    ``expect_token`` (the execute step, P12 N4): the token depends on the lease alone, so it is compared as soon as the lease is read and a changed state is
    refused before the subnet list, the own address, the managed hosts and the HA settings are read."""
    ip = ipaddress.IPv4Address(address)
    risks: list[dict] = []
    warnings: list[dict] = []
    blocks: list[dict] = []
    lease: NetLease | None = None
    services = await dhcp_service.detect(host, fresh=fresh)
    if services.kea.installed is False:
        blocks.append(risk("kea_lease_no_kea"))
    else:
        read = await _active_leases(host)
        if read is not None:
            lease = next((entry for entry in read[0] if entry.address == str(ip)), None)
        if lease is None:
            if await _not_running(host):
                blocks.append(risk("kea_lease_not_running"))
            else:
                blocks.append(risk("kea_lease_unreadable" if read is None else "kea_lease_not_found"))
    if expect_token is not None and _token(host, str(ip), lease) != expect_token:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    subnet = ""
    if lease is not None:
        subnet = await _subnet_of(host, ip)
        risks.append(risk("kea_lease_delete"))
        if lease.kind == "static":
            warnings.append(risk("kea_lease_static"))
        own = await kinds._own_address(host, retry=fresh)
        if own is None:
            warnings.append(risk("dhcp_opnexus_address_unknown"))
        elif own == ip:
            risks.append(risk("dhcp_opnexus_address", address=str(ip)))
        for name, addresses in await kinds._managed_hosts(db, host):
            if ip in addresses:
                risks.append(risk("dhcp_managed_host", host=name, address=str(ip)))
        try:
            if await kea_ha_guard.ha_enabled(host):
                # a risk, not a hint: the partner keeps the lease and gives it back (module doc). The partner is named from the cluster (a database read, nothing is asked of it).
                partner = await _single_partner(db, host)
                risks.append(risk("kea_lease_delete_ha", partner=partner.name) if partner else risk("kea_lease_delete_ha_unknown"))
        except OpnsenseAPIError:
            pass      # a restricted API user may not read the Kea settings: no verdict
    return {
        "token": _token(host, str(ip), lease), "host_id": str(host.id), "host_name": host.name, "address": str(ip),
        "interface": lease.interface if lease else "", "subnet": subnet, "kind": lease.kind if lease else "",
        "risks": risks, "warnings": warnings, "blocks": blocks, "requires_acknowledgement": bool(risks), "can_execute": not blocks,
    }, lease


async def preview(db: AsyncSession, host: OpnsenseHost, address: str) -> dict:
    return await plan(db, host, address)


async def execute(db: AsyncSession, host: OpnsenseHost, address: str, token: str, acknowledged: bool, *, acknowledged_risks: list[str] | None = None) -> dict:
    async with delete_lease(host):
        return await _execute(db, host, address, token, acknowledged, acknowledged_risks)


async def _execute(db: AsyncSession, host: OpnsenseHost, address: str, token: str, acknowledged: bool, acknowledged_risks: list[str] | None) -> dict:
    await ensure_no_maintenance(db, [host])
    try:
        current, lease = await _plan(db, host, address, fresh=True, expect_token=token)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc
    if current["token"] != token:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    if current["blocks"]:
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons=", ".join(b["code"] for b in current["blocks"]))
    if acknowledged_risks is not None:
        seen, now = sorted(set(acknowledged_risks)), sorted({r["code"] for r in current["risks"]})
        if seen != now:
            raise api_error(409, ErrorCode.NETWORK_ACK_STALE, seen=", ".join(seen), now=", ".join(now) or "none")
    if current["requires_acknowledgement"] and not acknowledged:
        raise api_error(409, ErrorCode.NETWORK_ACK_REQUIRED, reasons=", ".join(r["code"] for r in current["risks"]))

    audit = {"kind": AUDIT_KIND, "action": AUDIT_ACTION, "entity_id": None, "entity_name": current["subnet"] or "-", "host_id": str(host.id), "host_name": host.name}
    details: dict = {"service": "kea", "subnet": current["subnet"], "interface": current["interface"], "lease_kind": current["kind"],
                     "risks": [r["code"] for r in current["risks"]], "warnings": [w["code"] for w in current["warnings"]], "acknowledged": acknowledged, "undoable": False}
    if acknowledged_risks is not None:
        details["acknowledged_risks"] = sorted(set(acknowledged_risks))
    await audit_service.persist(**audit, status="started", message=None, details=details)

    reason: str | None = None
    try:
        await opnsense_client.kea_delete_lease4(host, current["address"])
    except OpnsenseAmbiguousError as exc:
        # A 5xx (a refusal of Kea is one: the controller throws a UserException) or a timeout after the request was sent: the table says what happened.
        reason = str(exc)[:500]
    except OpnsenseAPIError as exc:
        await audit_service.persist(**audit, status="rejected", message=str(exc)[:500], details=details)
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)[:300]) from exc

    gone = await _is_gone(host, current["address"])
    if reason is not None and gone is None:
        await audit_service.persist(**audit, status="apply_uncertain", message=reason, details=details)
        raise api_error(502, ErrorCode.NETWORK_APPLY_UNCERTAIN, host=host.name, backup_id="-")
    if reason is not None and gone is False:
        await audit_service.persist(**audit, status="rejected", message=reason, details=details)
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=reason[:300])
    mismatches = [] if gone else ["still_present" if gone is False else "unreadable"]
    partner: dict | None = None
    if any(r["code"] in HA_RISKS for r in current["risks"]):
        partner, partner_mismatch = await _check_partner(db, host, current["address"], lease)
        mismatches += [partner_mismatch] if partner_mismatch else []
        details["partner"] = partner["host_name"] if partner else None      # the name of a firewall, nothing of the lease
        details["partner_state"] = partner["state"] if partner else "not_checked"
    verified = not mismatches
    await audit_service.persist(**audit, status="applied" if verified else "unverified", message=None if verified else ", ".join(mismatches), details=details)
    return {"status": "applied" if verified else "unverified", "address": current["address"], "verified": verified, "mismatches": mismatches, "partner": partner}


async def _check_partner(db: AsyncSession, host: OpnsenseHost, address: str, lease: NetLease | None) -> tuple[dict | None, str | None]:
    """(the partner as ``{host_id, host_name, state}``, the mismatch code) after the deletion on a Kea pair. ``state``: ``still_has`` (the partner holds a lease of the
    same device on this address: it will give it back), ``other_device`` (it holds the address for another device), ``clear`` (its table is readable, its Kea runs and the lease is not in it), ``not_checked`` (not
    readable, cut off, or its Kea does not run: an empty table then proves nothing). The partner is None when OPNexus knows none (or more than one)."""
    partner = await _single_partner(db, host)
    if partner is None:
        return None, "partner_not_checked"
    state = "not_checked"
    try:
        read = await _active_leases(partner)
        if read is not None:
            theirs = next((entry for entry in read[0] if entry.address == address), None)
            if theirs is not None:
                # the same device (the MAC address, when both rows have one): another device on this address of the partner is not the lease that was forgotten
                # (it is not "clear" either: the address is not free in the pair)
                same = not (lease and lease.mac and theirs.mac) or lease.mac.lower() == theirs.mac.lower()
                state = "still_has" if same else "other_device"
            elif read[1] and await kea_ha_guard.kea_state(partner) == "running":
                state = "clear"
    except OpnsenseAPIError:
        pass
    mismatch = {"still_has": "partner_still_has", "not_checked": "partner_not_checked", "other_device": "partner_other_device"}.get(state)
    return {"host_id": str(partner.id), "host_name": partner.name, "state": state}, mismatch


async def _is_gone(host: OpnsenseHost, address: str) -> bool | None:
    """True when the lease is not in the active table any more, False when it still is, None when the table cannot be read (or is cut off and does not show it)."""
    read = await _active_leases(host)
    if read is None:
        return None
    leases, complete = read
    if any(entry.address == address for entry in leases):
        return False
    return True if complete else None
