"""The test that a firewall answers DNS (1.46 S3-2): a read, the building block the later write paths of the DNS core switches stand on.

The firewall is made to ask ITS OWN DNS service about a name that belongs to the firewall (its own host name and domain, or a local entry it holds), once per
address: the loopback and up to three of its interface addresses (those whose network is told to use the firewall as DNS come first). That is the lookup
the DNS page already offers (`diagnostics/dns_diagnostics/set`, `drill <name> @<server>` on port 53, source: opnsense/core 26.7.10
`Diagnostics/Api/DnsDiagnosticsController.php`, `scripts/system/query_dns.py`); the result is "answered" when the firewall reports no error text for it. Clients
use port 53, so that is what is asked; a service on another port cannot be tested this way (nothing is claimed about it).

Decision E4 (coordinator): only names that belong to the firewall, never a public reference name, so that nothing about the test leaves the firewall's own
network (no query goes to a third party; an answer from the firewall's own data needs no upstream). A way to configure a name is left for later.

It does NOT go through the shared probe slots of `diagnostics_service` (a busy diagnosis page must not turn this test into "not checked") and writes one audit
entry per press, not one per address. The route limits it (one test per firewall and account every 10 seconds). Nothing is written to the firewall.
"""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.schemas.dns_core import CoreInterface, CoreProbe, CoreProbeTarget, DnsCoreUsage
from app.services import audit_service, diagnostics_service, dns_core_guard, dns_inventory, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseDiagnosticRejected, OpnsenseForbiddenError

LOOPBACK = "127.0.0.1"
MAX_TARGETS = 4
DEADLINE_SECONDS = 45          # for the whole test; one query that is still running then counts as "not checked"


def _address_of(text: str) -> str:
    return text.split("/")[0]


def pick_targets(usage: DnsCoreUsage) -> list[tuple[str, str]]:
    """(address, interface label) to ask, the loopback first, then at most three interface addresses: interfaces whose clients are told to use the firewall first,
    then those that answer on 53, a fixed address before a dynamic one, IPv4 before IPv6 (the address the clients of a network are given is IPv4 in most setups)."""
    def rank(row: CoreInterface) -> tuple:
        told = any(g.target == "firewall" and g.active is not False for g in row.gives)
        return (not told, not row.answers, row.identifier)

    targets: list[tuple[str, str]] = [(LOOPBACK, "")]
    for row in sorted(usage.interfaces, key=rank):
        usable = sorted((a for a in row.addresses if a.kind != "dynamic" or not any(b.kind != "dynamic" for b in row.addresses)),
                        key=lambda a: (":" in a.address, a.kind == "vip", a.address))
        if usable:
            targets.append((_address_of(usable[0].address), row.label or row.identifier))
        if len(targets) >= MAX_TARGETS:
            break
    return targets


def pick_name(usage: DnsCoreUsage, dns_overrides: list[tuple[str, str]]) -> tuple[str, str]:
    """(name, where it comes from): the firewall's own host name with its domain (from the newest backup), else the first switched-on local entry of Unbound
    that the name check accepts. ("", "none") when the firewall has none that is known."""
    own = usage.firewall_self
    candidates = ([(f"{own.hostname}.{own.domain}", "own")] if own.hostname and own.domain else []) + [(name, "override") for name, _ in dns_overrides]
    for name, source in candidates:
        try:
            return diagnostics_service.clean_target(name.strip(".").lower(), "name"), source
        except HTTPException:
            continue
    return "", "none"


def parse_answer(data: dict) -> tuple[bool, bool, str]:
    """(answered, has_record, message) of the answer of `dns_diagnostics/set`: an error text (the stderr of `drill`) means no answer; otherwise any record of the
    types it asked for means the firewall answered with data. The answer has no response code, so an empty answer is "answered, no record"."""
    response = data.get("response") if isinstance(data, dict) else None
    response = response if isinstance(response, dict) else {}
    if response.get("error_message"):
        return False, False, str(response["error_message"])[:300]
    has_record = any(isinstance(rec, dict) and rec.get("answers") for rec in response.values())
    return True, has_record, ""


async def _ask(host: OpnsenseHost, name: str, server: str) -> tuple[CoreProbeTarget, bool]:
    """One query. The second value is True when the firewall refused the right to run it (the whole test is then not possible)."""
    started = time.monotonic()
    try:
        data = await opnsense_client.diagnostic_set(host, "/diagnostics/dns_diagnostics/set", "dns", {"hostname": name, "server": server})
    except OpnsenseForbiddenError:
        return CoreProbeTarget(address=server, result="not_checked", message="forbidden"), True
    except OpnsenseDiagnosticRejected as exc:
        return CoreProbeTarget(address=server, result="not_checked", message="rejected: " + ", ".join(exc.validations)[:200]), False
    except OpnsenseAPIError:
        return CoreProbeTarget(address=server, result="not_checked", message="unreachable"), False
    millis = int((time.monotonic() - started) * 1000)
    answered, has_record, message = parse_answer(data)
    return CoreProbeTarget(address=server, result="answered" if answered else "no_answer", has_record=has_record if answered else None,
                           milliseconds=millis, message=message), False


async def probe(db: AsyncSession, host: OpnsenseHost) -> CoreProbe:
    """Run the test. Raises OpnsenseAPIError when the firewall's settings cannot be read at all (the route reports it like every other read)."""
    usage = await dns_core_guard.usage(db, host)
    inventory = await dns_inventory.get(db, host)
    overrides = [(dns_inventory.fqdn(o.hostname, o.domain), o.rr) for o in inventory.overrides if o.enabled and o.hostname and o.rr in ("A", "AAAA")]
    name, source = pick_name(usage, overrides)
    result = CoreProbe(host_id=host.id, host_name=host.name, name=name, name_source=source, performed_at=datetime.now(timezone.utc))
    if not name:
        result.reason = "no_name"
        await _audit(host, result, "no name")
        return result
    deadline = time.monotonic() + DEADLINE_SECONDS
    for address, label in pick_targets(usage):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            target, forbidden = CoreProbeTarget(address=address, result="not_checked", message="deadline"), False
        else:
            try:
                target, forbidden = await asyncio.wait_for(_ask(host, name, address), remaining)
            except asyncio.TimeoutError:
                target, forbidden = CoreProbeTarget(address=address, result="not_checked", message="deadline"), False
        target.label = label
        result.targets.append(target)
        if forbidden:                   # the API user may not run the lookup: asking the other addresses would only repeat the refusal
            result.reason = "forbidden"
            break
    await _audit(host, result, "forbidden" if result.reason == "forbidden" else None)
    return result


async def _audit(host: OpnsenseHost, result: CoreProbe, message: str | None) -> None:
    ok = result.reason is None
    await audit_service.persist(
        kind="diagnostic", action="diag.dns_core_probe", status="ok" if ok else "failed", entity_name=result.name or host.name, host_id=str(host.id),
        host_name=host.name, message=message,
        details={"name": result.name, "targets": [{"address": t.address, "result": t.result, "ms": t.milliseconds} for t in result.targets]})
