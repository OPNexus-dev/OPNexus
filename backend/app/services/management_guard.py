"""Would this change cut OPNexus (or an admin) off the firewall? One check for every write path (R11, R12).

The automatic revert of a change runs in OPNexus and needs the way OPNexus -> firewall API. A change that blocks that
way makes the revert fail too (``revert_failed``). So the preview asks, per target host and read-only, the same
question the rule analysis answers for a packet: for the packets OPNexus (its own address as the firewall sees it)
and every configured management source send to the firewall's management ports, what is the verdict BEFORE and
AFTER this change is in place? ``pass`` before and a block after = the change would lock that path.

This module is the shared part. A path (rule, alias, NAT, ...) only describes its change as a ``Scenario``: the
firewall's picture before and after. It does not write anything and it never decides about the way back: a rollback,
a confirm or an undo does not call this (docs/DESIGN-MANAGEMENT-GUARD.md, rule 3).

A before/after comparison of the whole rule list (the draft sits where it would land, like the overlap check), not
"does the change match": a default-deny block at the end of the list does not warn when an earlier rule still lets
the management packet through. A host that cannot be read is ``unavailable`` and never blocks anything here; an
answer that is only "unknown" (no source known, order of the list in doubt, interface unresolved) is reported as
``unknown`` so the interface can ask for an explicit acknowledgement.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass
from typing import Awaitable, Callable
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import audit_service, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError
from app.services.rule_analysis import context as ctx_mod, coverage, protection
from app.services.rule_analysis.engine import UNKNOWN, Query, Verdicts, guess_iface
from app.services.rule_analysis.model import NormRule
from app.services.rule_analysis.normalize import normalize

logger = logging.getLogger(__name__)

# Both bounds only protect the server: reaching one never reads as "none" (the answer becomes "unknown").
MAX_QUERIES = 2000         # per host: sources x destination addresses x ports x interfaces
MAX_DESTINATIONS = 64      # the address in base_url first, then every interface address, then the virtual IPs (no link-local)
YIELD_AFTER = 0.05         # seconds of judging between two chances for other requests to run
BLOCKING = ("block", "reject", "redirect")        # a redirect takes the packet away from the firewall just as much


@dataclass
class Scenario:
    """The firewall's picture before and after one change."""
    before: ctx_mod.Context
    after: ctx_mod.Context
    # The change can only add permission (a new pass rule): nothing to lose, the check stops with "none".
    cannot_block: bool = False
    # Called with the normalised "after" rules, e.g. to mark a draft as not loaded (its position is not "sure").
    adjust: Callable[[list[NormRule]], None] | None = None
    # What the verdict needs could not be read from the firewall (NAT list): "nothing to lose" would be a guess, so the answer is "unknown".
    unreadable: bool = False
    # Another way to get the verdict of a packet on one side (NAT: "pass" or "redirect"); the filter rules are the default.
    verdict: Callable[[ctx_mod.Context, Query, str], tuple[str | None, str]] | None = None


class Finding(dict):
    """One finding. ``path`` = (source address, destination address): it tells apart two findings that look the same to the reader. An
    attribute, not a key: management sources are admin-only, so it is in no answer of the API and in no audit entry."""
    path: tuple | None = None


class HostAnswer(dict):
    """The answer for one host. ``sure``: the keys (``finding_key``) of ALL sure findings; ``findings`` is only what is shown (8)."""
    sure: frozenset = frozenset()


def finding_key(finding: dict) -> tuple:
    """What makes two findings the same one, for comparing them (never shown, never written)."""
    return (*(finding.get(k) for k in _FINDING_FIELDS), getattr(finding, "path", None))


def sure_keys(host: dict) -> set[tuple]:
    return set(getattr(host, "sure", ())) | {finding_key(f) for f in host.get("findings", []) if f.get("sure") and getattr(f, "path", None) is None}


def new_result(host: OpnsenseHost) -> dict:
    return {"host_id": str(host.id), "host_name": host.name, "status": "ok", "risk": "none",
            "opnexus_address_known": None, "findings": []}


def skipped(host: OpnsenseHost) -> dict:
    """The change cannot be built for this host (a site variable has no value there): nothing to check, nothing is pushed."""
    return {**new_result(host), "status": "skipped"}


def combine(results: list[dict]) -> dict:
    """The answer for a list of hosts: the worst risk wins."""
    risk = "blocks" if any(r["risk"] == "blocks" for r in results) else (
        "unknown" if any(r["risk"] == "unknown" for r in results) else "none")
    return {"hosts": results, "risk": risk}


def merge(first: dict, second: dict) -> dict:
    """Two questions about one host as one answer: the worst of both."""
    out = HostAnswer(first)
    out["risk"] = max(first["risk"], second["risk"], key=("none", "unknown", "blocks").index)
    seen = {finding_key(f) for f in first["findings"]}
    extra = [f for f in second["findings"] if finding_key(f) not in seen]
    out["findings"] = sorted([*first["findings"], *extra], key=lambda f: not f.get("sure"))[:8]
    out.sure = frozenset(sure_keys(first) | sure_keys(second))
    return out


# ── Refusing, and remembering an acknowledgement (R12, R12b-2) ───────────────────────────────────────────────

ACK_KEY = "management_ack"      # key in the audit context: picked up by the deployment audit entries and by the request entry
REFUSED_KEY = "management_refused"      # key in the audit context: ``path_keys`` of the last refusal (a blueprint run compares them with what it acknowledged)
_FINDING_FIELDS = ("who", "port", "interface", "verdict", "reason")   # not "network": the audit log is readable with audit.read, management sources are admin-only


def risky_hosts(guard: dict, *, strict: bool = False, unavailable_is_risky: bool = False) -> list[dict]:
    """The hosts the answer is about: those with a sure finding; ``strict`` (VPN: there is no way back; the rule expiry job: no person is
    there to look) also those that are only doubtful. ``unavailable_is_risky`` (only the rule expiry job) also counts a host that could not
    be read at all (``unavailable``): the normal check, VPN included, lets such a host pass because a person is there to decide."""
    def risky(host: dict) -> bool:
        if unavailable_is_risky and host.get("status") == "unavailable":
            return True
        return host["risk"] != "none" if strict else host["risk"] == "blocks"
    return [h for h in guard.get("hosts", []) if risky(h)]


def acknowledged_findings(guard: dict, *, strict: bool = False, unavailable_is_risky: bool = False) -> list[dict]:
    """What a person acknowledged: the findings that made the check refuse, per host (only the facts, never an address or a network)."""
    out = []
    for host in risky_hosts(guard, strict=strict, unavailable_is_risky=unavailable_is_risky):
        for finding in host.get("findings", []):
            if strict or finding.get("sure"):
                out.append({"host": host["host_name"], **{k: finding[k] for k in _FINDING_FIELDS if finding.get(k) is not None}})
    return out


def path_keys(guard: dict, *, strict: bool = False, unavailable_is_risky: bool = False) -> list[list]:
    """The findings a refusal is about, each as [host, who, port, interface, source, destination]: ALL sure ones, not only the shown 8.
    Holds management addresses: never for an answer of the API or an audit entry."""
    keys = []
    for host in risky_hosts(guard, strict=strict, unavailable_is_risky=unavailable_is_risky):
        found = sure_keys(host) | ({finding_key(f) for f in host.get("findings", [])} if strict else set())
        for who, port, interface, _verdict_, _reason, path in found:
            keys.append([host["host_name"], who, port, interface, *(path or (None, None))])
    return keys


def clear_ack() -> None:
    """The write that carried an acknowledgement is done: later audit entries of the same request (the next rule of a bulk run) must not."""
    ctx = audit_service.context.get()
    if ctx is not None:
        ctx.pop(ACK_KEY, None)


def enforce(guard: dict, acknowledged: bool, *, strict: bool = False, unavailable_is_risky: bool = False) -> list[dict]:
    """Refuse (409 MANAGEMENT_PATH_AT_RISK) unless acknowledged. A sure finding that is acknowledged goes into the audit context
    (``details.management_ack`` of the entries this request writes); no finding, no key. Returns the acknowledged findings."""
    risky = risky_hosts(guard, strict=strict, unavailable_is_risky=unavailable_is_risky)
    if risky and not acknowledged:
        ctx = audit_service.context.get()
        if ctx is not None:
            ctx[REFUSED_KEY] = path_keys(guard, strict=strict, unavailable_is_risky=unavailable_is_risky)
        raise api_error(409, ErrorCode.MANAGEMENT_PATH_AT_RISK, hosts=", ".join(h["host_name"] for h in risky))
    clear_ack()
    findings = acknowledged_findings(guard, strict=strict, unavailable_is_risky=unavailable_is_risky) if risky else []
    ctx = audit_service.context.get()
    if findings and ctx is not None:
        ctx[ACK_KEY] = findings
    return findings


async def checked(check: Callable[[], Awaitable[dict]], acknowledged: bool, *, strict: bool = False, unavailable_is_risky: bool = False) -> list[dict]:
    """Ask ``check`` (an awaitable returning the combined answer) and ``enforce`` it. Also with the acknowledgement already given
    the question is asked (to see whether it WOULD have refused: that is what the audit entry records), but then the check must never
    be the reason a write fails: whatever goes wrong in it, the person had said yes."""
    try:
        guard = await check()
        return enforce(guard, acknowledged, strict=strict, unavailable_is_risky=unavailable_is_risky)
    except Exception:  # noqa: BLE001 - enforce() raises its refusal only without the acknowledgement; there it must pass on
        if not acknowledged:
            raise
        # An answer that is malformed (a field missing) is no finding either.
        logger.info("Management check for the audit entry not possible", exc_info=True)
        clear_ack()
        return []


def _representative(net: ipaddress.IPv4Network | ipaddress.IPv6Network):
    """One address of a management network (the first usable one); a single address is itself."""
    if net.num_addresses <= 2:
        return net.network_address
    return net.network_address + 1


def _interfaces(src, ctx: ctx_mod.Context) -> list[str]:
    guessed = guess_iface(src, ctx)
    return [guessed] if guessed else protection._interfaces(ctx)  # noqa: SLF001 - same list the cleanup tries


def _verdict(rules: Verdicts, q: Query, iface: str) -> tuple[str | None, str]:
    action, confidence, _ = rules.leg(q, "in", iface)
    return action, confidence


async def _sources(db: AsyncSession, host: OpnsenseHost) -> tuple[list[tuple[str, object]], bool]:
    """[(who, address)] to test: OPNexus's own address on this firewall plus the configured management sources.
    The bool says whether OPNexus's own address is known."""
    from app.services.rule_cleanup_service import _limits
    found: list[tuple[str, object]] = []
    own_known = False
    try:
        own = await opnsense_client.own_source_address(host)
    except OpnsenseAPIError:
        own = None
    if own:
        try:
            found.append(("opnexus", ipaddress.ip_address(own)))
            own_known = True
        except ValueError:
            pass
    limits = await _limits(db)
    for net in protection.parse_sources(limits.sources):
        addr = _representative(net)
        if not any(a == addr for _, a in found):
            found.append(("admin", addr))
    return found, own_known


def _ports(host: OpnsenseHost, ctx: ctx_mod.Context, extra) -> tuple[list, list[int], bool]:
    """(addresses, ports, cut) the management traffic goes to; ``cut``: not every address fits the bound. A link-local address is no way
    in from a management network and must not take a place; the address of ``base_url`` is tested whatever it is."""
    targets, ports = protection.management_targets(host.base_url, ctx, extra)
    try:
        own = ipaddress.ip_address((urlsplit(host.base_url or "").hostname or "").strip("[]"))
    except ValueError:
        own = None
    vips = {a for i in ctx.interfaces.values() for a in i.vips}
    targets = sorted((a for a in targets if a == own or not a.is_link_local), key=lambda a: (a != own, a in vips))
    return targets[:MAX_DESTINATIONS], ports, len(targets) > MAX_DESTINATIONS


async def assess(db: AsyncSession, host: OpnsenseHost, build: Callable[[ctx_mod.Context], Scenario], *, fresh: bool = False,
                 context: ctx_mod.Context | None = None) -> dict:
    """Check one change on one host. ``build`` gets the firewall's current picture and returns the Scenario.
    ``fresh``: read the firewall again instead of using the one-minute copy (the check that guards a real push). ``context``: judge this
    picture instead of reading one (1.48: what the firewall looked like before a bulk write)."""
    result = HostAnswer(new_result(host))
    try:
        ctx = context if context is not None else await ctx_mod.load_context(host, use_cache=not fresh)
        sources, own_known = await _sources(db, host)
        from app.services.rule_cleanup_service import _limits
        extra_ports = (await _limits(db)).ports
        scenario = build(ctx)
        before, before_notes = normalize(scenario.before)
        await asyncio.sleep(0)       # a large rule set takes a while each
        after, after_notes = normalize(scenario.after)
        if scenario.adjust is not None:
            scenario.adjust(after)
        doubtful = coverage.order_doubtful(after_notes) or coverage.order_doubtful(before_notes)
    except Exception as exc:  # noqa: BLE001 - a hint must never fail the preview
        logger.info("Management check on %s not possible: %s", host.name, exc)
        return {**result, "status": "unavailable"}

    result["opnexus_address_known"] = own_known
    if scenario.cannot_block:
        return result
    if scenario.unreadable:
        result["risk"] = "unknown"
        result["findings"].append({"who": "none", "reason": "unreadable_firewall_data"})
        return result
    if not sources:
        result["risk"] = "unknown"
        result["findings"].append({"who": "none", "reason": "no_source"})
        return result

    targets, ports, cut = _ports(host, ctx, extra_ports)
    queries, unknown = 0, cut
    old, new = Verdicts(before, scenario.before), Verdicts(after, scenario.after)
    loop = asyncio.get_running_loop()
    paused = loop.time()
    ingress: dict = {}
    for who, src in sources:
        for dst in (d for d in targets if d.version == src.version):
            for port in ports:
                q = Query(src=src, dst=dst, proto="6", proto_label="tcp", dport=port, direction="in", egress="none")
                for iface in (ingress.get(src) or ingress.setdefault(src, _interfaces(src, ctx))):
                    queries += 1
                    if queries > MAX_QUERIES:
                        unknown = True
                        break
                    if loop.time() - paused > YIELD_AFTER:
                        await asyncio.sleep(0)
                        paused = loop.time()
                    # Each side is read with its own picture of the firewall: an alias change differs in the aliases, not only in the rules.
                    was, _ = scenario.verdict(scenario.before, q, iface) if scenario.verdict is not None else _verdict(old, q, iface)
                    if was != "pass":
                        continue        # nothing to lose on this path
                    now, conf = scenario.verdict(scenario.after, q, iface) if scenario.verdict is not None else _verdict(new, q, iface)
                    if now in BLOCKING:
                        sure = conf != UNKNOWN and not doubtful
                        found = Finding(who=who, port=port, interface=iface, verdict=now, sure=sure)
                        found.path = (str(src), str(dst))
                        result["findings"].append(found)
                    elif now != "pass":
                        unknown = True
    if any(f.get("sure") for f in result["findings"]):
        result["risk"] = "blocks"
    elif result["findings"] or unknown or doubtful:
        result["risk"] = "unknown"
    if not own_known and result["risk"] == "none":
        # The path the revert needs is the one thing we could not test.
        result["risk"] = "unknown"
        result["findings"].append({"who": "opnexus", "reason": "own_address_unknown"})
    result.sure = frozenset(finding_key(f) for f in result["findings"] if f.get("sure"))
    result["findings"] = sorted(result["findings"], key=lambda f: not f.get("sure"))[:8]     # shortened for display only, the sure ones first
    return result


async def carrying_rules(db: AsyncSession, host: OpnsenseHost, *, fresh: bool = False) -> list[dict]:
    """Which rules let the management traffic in today (read only): for the packets OPNexus and the management sources send to the
    firewall's management ports, the rule that decides a "pass" (the anti-lockout rule on a fresh LAN, the access rule an admin made by
    hand on the WAN). The set-up preview shows them next to the finding, so a person sees what the way in stands on. A firewall that
    cannot be read gives an empty list; never an error."""
    found: dict[str, dict] = {}
    try:
        ctx = await ctx_mod.load_context(host, use_cache=not fresh)
        sources, _ = await _sources(db, host)
        from app.services.rule_cleanup_service import _limits
        targets, ports, _ = _ports(host, ctx, (await _limits(db)).ports)
        rules = Verdicts(normalize(ctx)[0], ctx)
        loop = asyncio.get_running_loop()
        paused = loop.time()
        for who, src in sources:
            for dst in (d for d in targets if d.version == src.version):
                for port in ports:
                    q = Query(src=src, dst=dst, proto="6", proto_label="tcp", dport=port, direction="in", egress="none")
                    for iface in _interfaces(src, ctx):
                        if loop.time() - paused > YIELD_AFTER:
                            await asyncio.sleep(0)
                            paused = loop.time()
                        action, _, decisive = rules.leg(q, "in", iface)
                        if action == "pass" and decisive is not None:
                            entry = found.setdefault(decisive.uuid, {
                                "uuid": decisive.uuid, "description": decisive.description, "automatic": bool(decisive.automatic),
                                "who": [], "interfaces": []})
                            if who not in entry["who"]:
                                entry["who"].append(who)
                            if iface not in entry["interfaces"]:
                                entry["interfaces"].append(iface)
    except Exception as exc:  # noqa: BLE001 - an explanation must never fail the preview
        logger.info("Carrying rules of %s not readable: %s", host.name, exc)
        return []
    return list(found.values())[:8]
