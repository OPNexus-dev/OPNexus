"""Block an IP address or network on all firewalls (1.48, N2).

One alias (``OPNexus_Blocklist``) and two block rules (IPv4, IPv6) in front of the WAN rules are set up once; after that a block is only
an entry here and one alias rollout. Nothing in this module writes to a firewall on its own:

* a new or removed entry changes the DRAFT of the alias; the person rolls it out through the normal alias preview, deploy and
  confirmation (approval duty, capacity and management-path checks included);
* the one automatic write is the expiry job (``run_expiry``), which takes entries whose time is over off the firewalls. It writes to
  each firewall what was rolled out THERE minus expired entries (``alias_deploy_service.lift_on_host``), so it releases nothing a person
  has not rolled out, and it writes back nothing somebody removed on the firewall itself. Every firewall is handled on its own: one that
  fails is tried again every 15 minutes and, after three tries, reported (notification "blocklist_expiry"); the others keep what was lifted.
"""
import asyncio
import ipaddress
import logging
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings as app_settings
from app.errors import ErrorCode, api_error
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.blocklist import BlocklistEntry, BlocklistSettings
from app.models.host import OpnsenseHost
from app.models.overlay import OverlaySettings
from app.models.policy import AliasRevision
from app.models.rule import FirewallRule
from app.services import audit_service, checked_deploy, opnsense_client
from app.services.alias_deploy_service import content_lines, lift_on_host, without_lines
from app.services.alias_policy_service import revision
from app.services.deploy_flow import is_held_back, is_unsettled
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import effective_hosts, policy_lock
from app.services.rule_analysis import context as analysis_context
from app.services.rule_analysis.normalize import normalize
from app.services.rule_analysis.resolve import iface_match
from app.services.rule_deploy_service import _build_payload as rule_payload

logger = logging.getLogger(__name__)

ALIAS_NAME = "OPNexus_Blocklist"
RULE_DESCRIPTIONS = {"inet": "OPNexus block list (IPv4)", "inet6": "OPNexus block list (IPv6)"}
DEFAULT_HOURS = 24
MAX_HOURS = 24 * 366
MAX_ENTRIES = 500
MAX_CONTENT = 8000                     # the limit of an alias' content (schemas/alias.py)
MIN_PREFIX = {4: 8, 6: 16}             # a wider block is a mistake, not an emergency
RETRY_AFTER = timedelta(minutes=15)    # after a failed automatic removal
NOTIFY_AFTER = 3                       # failed tries on one firewall before a person is told
VERIFY_WAIT_SECONDS = 5.0
ACTOR = "system:blocklist-expiry"
REVISION_CHANGED = "Sperrliste geändert"                       # German source text, translated by frontend/lib/i18n/serverMessages.ts
REVISION_EXPIRED = "Sperrliste: abgelaufene Einträge entfernt"
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_ULA = ipaddress.ip_network("fc00::/7")
_PRIVATE4 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── Addresses ────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def normalise(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """An IP address or network as a network object; refused: anything else, IPv6 zones, IPv4 written as IPv6, too wide a prefix."""
    value = str(text or "").strip()
    try:
        if "%" in value:
            raise ValueError(value)
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise api_error(422, ErrorCode.BLOCKLIST_ADDRESS_INVALID) from None
    if network.version == 6 and network.network_address.ipv4_mapped is not None:
        raise api_error(422, ErrorCode.BLOCKLIST_ADDRESS_INVALID)
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise api_error(422, ErrorCode.BLOCKLIST_ADDRESS_TOO_WIDE, min4=MIN_PREFIX[4], min6=MIN_PREFIX[6])
    return network


def as_text(network) -> str:
    return str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)


def _hits(network, other) -> bool:
    """``network`` contains or is contained in ``other`` (an address, a network or a text of either)."""
    try:
        other_net = ipaddress.ip_network(str(other).split("%")[0], strict=False)
    except ValueError:
        return False
    return other_net.version == network.version and network.overlaps(other_net)


def _is_private(network) -> bool:
    if network.version == 4:
        return any(network.overlaps(p) for p in (*_PRIVATE4, _CGNAT))
    return network.overlaps(_ULA)


async def _resolve(name: str) -> list[str]:
    if not name:
        return []
    try:
        info = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(name, None), timeout=3)
    except (OSError, asyncio.TimeoutError, UnicodeError):
        return []
    return sorted({str(item[4][0]) for item in info})


async def _host_view(host: OpnsenseHost) -> dict:
    """What the protection check needs of one firewall: the address it sees OPNexus at, its own addresses and connected networks."""
    view = {"own": None, "addresses": await _resolve(urlsplit(host.base_url).hostname or ""), "networks": [], "readable": True}
    try:
        view["own"] = await opnsense_client.own_source_address(host)
    except OpnsenseAPIError:
        pass
    try:
        ctx = await analysis_context.load_context(host, use_cache=False)
    except Exception:  # noqa: BLE001 - an unreadable firewall is a warning, not a crash
        view["readable"] = False
        return view
    view["addresses"] += [str(a) for a in ctx.self_addrs if not a.is_loopback]
    view["networks"] = [str(n) for info in ctx.interfaces.values() for n in info.nets]
    return view


def _refuse(network, what: str, host: str = ""):
    raise api_error(409, ErrorCode.BLOCKLIST_ADDRESS_PROTECTED, address=as_text(network), what=what, host=host)


async def check_address(db: AsyncSession, network, targets: list[OpnsenseHost], requester: str | None) -> list[dict]:
    """Refuses an address that would lock out OPNexus, the standby, the management network, the person or a firewall itself; returns
    the warnings a person has to accept (private range, a network the firewall is connected to, a firewall that could not say)."""
    if network.is_multicast or network.is_loopback or network.is_link_local or network.is_unspecified:
        _refuse(network, "local")
    if requester and _hits(network, requester):
        _refuse(network, "you")
    for value in await _resolve(app_settings.ha_peer_ip.strip()):
        if _hits(network, value):
            _refuse(network, "standby")
    overlay = await db.scalar(select(OverlaySettings).limit(1))
    if overlay is not None and overlay.enabled and _hits(network, overlay.subnet):
        _refuse(network, "overlay")
    from app.routers.governance import get_settings
    for value in (await get_settings(db)).cleanup_management_sources or []:
        if _hits(network, value):
            _refuse(network, "management")

    warnings = [{"code": "private"}] if _is_private(network) else []
    views = await asyncio.gather(*(_host_view(host) for host in targets))
    for host, view in zip(targets, views):
        if view["own"] and _hits(network, view["own"]):
            _refuse(network, "opnexus", host.name)
        if any(_hits(network, value) for value in view["addresses"]):
            _refuse(network, "firewall", host.name)
        if not view["readable"]:
            warnings.append({"code": "unreadable", "host": host.name})
            continue
        if any(_hits(network, value) for value in view["networks"]):
            warnings.append({"code": "connected", "host": host.name})
        if view["own"] is None:
            warnings.append({"code": "source_unknown", "host": host.name})
    return warnings


# ── The set-up ───────────────────────────────────────────────────────────────────────────────────────────────────────────────


async def get_settings_row(db: AsyncSession) -> BlocklistSettings | None:
    return await db.get(BlocklistSettings, 1)


async def require_settings(db: AsyncSession) -> BlocklistSettings:
    row = await get_settings_row(db)
    if row is None:
        raise api_error(409, ErrorCode.BLOCKLIST_NOT_SET_UP)
    return row


async def managed_alias_id(db: AsyncSession) -> uuid.UUID | None:
    """The alias whose content belongs to the block list: nothing else may change or delete it."""
    return await db.scalar(select(BlocklistSettings.alias_id).where(BlocklistSettings.id == 1))


async def entries(db: AsyncSession) -> list[BlocklistEntry]:
    return list((await db.scalars(select(BlocklistEntry).order_by(BlocklistEntry.created_at, BlocklistEntry.address))).all())


def _content(rows) -> str:
    return "\n".join(row.address for row in rows)


async def _write_draft(db: AsyncSession, alias: FirewallAlias, note: str) -> None:
    await db.flush()
    if not await db.scalar(select(AliasRevision.id).where(AliasRevision.alias_id == alias.id).limit(1)):
        revision(db, alias, "Vor erster Bearbeitung")
    alias.content = _content(await entries(db))
    alias.updated_at = _now()
    revision(db, alias, note)


async def add(db: AsyncSession, *, address: str, reason: str, hours: int | None, acknowledge: bool, requester: str | None,
              actor: str) -> BlocklistEntry:
    """One new entry in the database and in the alias draft. Rolling it out is the person's next step. The caller commits."""
    await policy_lock(db)
    row = await require_settings(db)
    alias = await checked_deploy.load_alias(db, row.alias_id)
    if any(is_unsettled(d) for d in alias.deployments):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN)
    network = normalise(address)
    text = as_text(network)
    warnings = await check_address(db, network, [h for h in effective_hosts(alias) if h.enabled], requester)
    if warnings and not acknowledge:
        raise api_error(409, ErrorCode.BLOCKLIST_ACKNOWLEDGE_REQUIRED)
    current = await entries(db)
    if any(e.address == text for e in current):
        raise api_error(409, ErrorCode.BLOCKLIST_ALREADY_LISTED, address=text)
    if len(current) >= MAX_ENTRIES or len(_content(current)) + len(text) + 1 > MAX_CONTENT:
        raise api_error(409, ErrorCode.BLOCKLIST_FULL, max=MAX_ENTRIES)
    entry = BlocklistEntry(address=text, reason=reason, created_by=actor, expires_at=_now() + timedelta(hours=hours) if hours else None)
    db.add(entry)
    row.expired = [a for a in row.expired or [] if a != text]
    await _write_draft(db, alias, REVISION_CHANGED)
    db.add(audit_service.make_event(kind="blocklist", action="block", status="success", entity_id=str(entry.id or alias.id), entity_name=text,
                                    details={"reason": reason, "hours": hours, "warnings": [w["code"] for w in warnings]}))
    return entry


async def remove(db: AsyncSession, entry_id: uuid.UUID) -> None:
    await policy_lock(db)
    row = await require_settings(db)
    alias = await checked_deploy.load_alias(db, row.alias_id)
    entry = await db.get(BlocklistEntry, entry_id)
    if entry is None:
        raise api_error(404, ErrorCode.BLOCKLIST_ENTRY_NOT_FOUND)
    if any(is_unsettled(d) for d in alias.deployments):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN)
    address = entry.address
    await db.delete(entry)
    await _write_draft(db, alias, REVISION_CHANGED)
    db.add(audit_service.make_event(kind="blocklist", action="unblock", status="success", entity_id=str(entry_id), entity_name=address, details={}))


# ── What is on the firewalls ─────────────────────────────────────────────────────────────────────────────────────────────────


def addresses_of(deployment: AliasDeployment) -> set[str]:
    return set(content_lines(deployment.last_payload))


def is_live(deployment: AliasDeployment) -> bool:
    """The last write of this deployment is on the firewall: confirmed or still inside its confirmation window."""
    return deployment.status in ("success", "pending")


# ── Rules evaluated before the block ─────────────────────────────────────────────────────────────────────────────────────────


async def shadowing(rule: FirewallRule, host: OpnsenseHost) -> dict:
    """Pass rules of one firewall that are evaluated before the block rule: a blocked source they allow still gets through
    (OPNsense evaluates floating and interface-group rules before interface rules, verified live on 26.7)."""
    result = {"host_id": str(host.id), "host_name": host.name, "rules": [], "readable": True, "rolled_out": False}
    deployment = next((d for d in rule.deployments if d.host_id == host.id and d.opnsense_rule_uuid and d.status in ("success", "pending")), None)
    result["rolled_out"] = deployment is not None
    try:
        ctx = await analysis_context.load_context(host)
        interface = rule_payload(rule, host)["interface"]
        ordered, _ = normalize(ctx)
    except Exception:  # noqa: BLE001 - a hint only
        result["readable"] = False
        return result
    block = str(deployment.opnsense_rule_uuid).lower() if deployment else None
    for live in ordered:
        if block and live.uuid.lower() == block:
            break
        if not live.enabled or live.action != "pass" or live.automatic or live.direction == "out":
            continue
        if not block and live.section not in ("system", "floating", "group"):
            continue
        if iface_match(live.interfaces, live.if_not, interface, ctx).value is False:
            continue
        result["rules"].append({"description": live.description, "section": live.section,
                                "source": ("!" if live.src.negated else "") + (live.src.raw or "any")})
        if len(result["rules"]) >= 20:
            break
    return result


# ── Ending connections that are already open ─────────────────────────────────────────────────────────────────────────────────


async def end_connections(db: AsyncSession, address: str) -> list[dict]:
    """pf keeps a connection that was open before the block (verified live). On the person's request, per firewall that holds the block:
    remove the states from or to the address (``diagnostics/firewall/kill_states``). Only for an address that is on the list."""
    row = await require_settings(db)
    if not await db.scalar(select(BlocklistEntry.id).where(BlocklistEntry.address == address)):
        raise api_error(404, ErrorCode.BLOCKLIST_ENTRY_NOT_FOUND)
    alias = await checked_deploy.load_alias(db, row.alias_id)
    hosts = [d.host for d in alias.deployments if d.host is not None and d.host.enabled and is_live(d) and address in addresses_of(d)]
    if not hosts:
        raise api_error(409, ErrorCode.BLOCKLIST_NOT_ROLLED_OUT, address=address)

    async def one(host: OpnsenseHost) -> dict:
        out = {"host_id": str(host.id), "host_name": host.name, "dropped": None, "error": None}
        try:
            out["dropped"] = await opnsense_client.kill_states(host, address)
        except OpnsenseAPIError as exc:
            out["error"] = str(exc)[:300]
        return out

    results = list(await asyncio.gather(*(one(h) for h in hosts)))
    db.add(audit_service.make_event(
        kind="blocklist", action="end_connections", status="error" if any(r["error"] for r in results) else "success",
        entity_id=str(row.alias_id), entity_name=address,
        details={"hosts": {r["host_name"]: r["dropped"] if r["error"] is None else r["error"] for r in results}}))
    return results


# ── Expiry ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _unproven(deployment: AliasDeployment) -> bool:
    """A record whose way back is what it holds: a lift (``lift_on_host`` writes it so), or a change a person confirmed while an address
    was expired (``confirmed_by_hand``). Nobody has seen it on the firewall - the backend can stop between the record of a write and the
    write (review R1, D1). Proof: the revert sweeper wrote it ("reverted"), or the job read it back and cleared the way back."""
    return (deployment.status != "reverted" and deployment.previous_payload is not None
            and deployment.previous_payload == deployment.last_payload)


def may_hold(deployment: AliasDeployment, expired: set[str]) -> set[str]:
    """The expired addresses this firewall may still block, by what OPNexus knows."""
    if deployment.status == "reverted" and not deployment.opnsense_alias_uuid:
        return set()                                       # the alias was gone from the firewall when it was taken back
    # An open window, a failed way back or an unproven record: nothing is known about the firewall, and a forgotten address would
    # stay there for good. Without a way back the row is a first roll-out: there was nothing on the firewall before it.
    if deployment.previous_payload is not None and (_settling(deployment) or deployment.status == "revert_failed" or _unproven(deployment)):
        return set(expired)
    return addresses_of(deployment) & expired


async def confirmed_by_hand(db: AsyncSession, alias: FirewallAlias, deployments: list[AliasDeployment]) -> None:
    """"Confirm" is a person's word, not the firewall's (review D1). While an address is expired, a confirmed change of the block list
    stays unproven: the job writes it again, reads it back and only then forgets the address. The caller commits."""
    row = await get_settings_row(db)
    if row is None or row.alias_id != alias.id or not row.expired:
        return
    for deployment in deployments:
        if deployment.previous_payload is not None:
            deployment.previous_payload = deployment.last_payload


def _settling(deployment: AliasDeployment) -> bool:
    """An open confirmation window: it is confirmed or reverted without the expiry job."""
    return deployment.status == "pending" or (deployment.status == "error" and deployment.revert_deadline is not None)


def _needs_person(deployment: AliasDeployment) -> bool:
    """The job must not write this one: a rollout of a person could not be taken back, or there is nothing to address."""
    return (not deployment.opnsense_alias_uuid or is_held_back(deployment) or not isinstance(deployment.last_payload, dict)
            or (deployment.status == "revert_failed" and not _unproven(deployment)))


async def _expire_entries(db: AsyncSession) -> list[str]:
    await policy_lock(db)
    row = await get_settings_row(db)
    if row is None:
        await db.rollback()
        return []
    due = list((await db.scalars(select(BlocklistEntry).where(BlocklistEntry.expires_at <= _now()))).all())
    if not due:
        await db.rollback()
        return []
    # also while a rollout is open: its rows carry their own payloads, and an expired entry must not wait for a person
    alias = await checked_deploy.load_alias(db, row.alias_id)
    addresses = [e.address for e in due]
    for entry in due:
        await db.delete(entry)
    row.expired = sorted(set(row.expired or []) | set(addresses))
    await _write_draft(db, alias, REVISION_EXPIRED)
    db.add(audit_service.make_event(kind="blocklist", action="expired", status="success", entity_id=str(alias.id), entity_name=ALIAS_NAME,
                                    details={"addresses": addresses}))
    await db.commit()
    return addresses


def _paused(entry: dict | None) -> bool:
    return bool(entry) and datetime.fromisoformat(entry["retry_after"]) > _now()


def _failed(failures: dict, host_id: uuid.UUID, reason: str) -> None:
    before = failures.get(str(host_id)) or {}
    failures[str(host_id)] = {"count": int(before.get("count", 0)) + 1, "since": before.get("since") or _now().isoformat(),
                              "retry_after": (_now() + RETRY_AFTER).isoformat(), "reason": reason[:300]}


async def _locked_view(db: AsyncSession) -> tuple[BlocklistSettings | None, FirewallAlias | None]:
    """The settings and the alias with its deployments, read now, under the write lock."""
    db.expunge_all()
    await policy_lock(db)
    row = await get_settings_row(db)
    if row is None:
        return None, None
    return row, await checked_deploy.load_alias(db, row.alias_id)


def _settle(row: BlocklistSettings, alias: FirewallAlias, failures: dict) -> None:
    """Forget the addresses no firewall blocks any more, and the failures of firewalls that are done."""
    expired = set(row.expired or []) - set(content_lines({"content": alias.content}))
    held = {str(d.host_id): may_hold(d, expired) for d in alias.deployments}
    row.expired = sorted(set().union(*held.values())) if held else []
    row.failures = {host_id: entry for host_id, entry in failures.items() if held.get(host_id)}


def _canon(line: str) -> str:
    """One entry in one spelling: a firewall may write the same address differently."""
    try:
        return as_text(ipaddress.ip_network(line, strict=False))
    except ValueError:
        return line


async def _firewall_alias(host: OpnsenseHost) -> set[str] | None:
    """The entries of the block list alias as this firewall holds them; None: the alias is not there."""
    data = await opnsense_client.search_aliases(host)
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise OpnsenseAPIError(f"{host.name}: die Aliasliste ist nicht lesbar")
    live = next((r for r in rows if str(r.get("name") or "") == ALIAS_NAME), None)
    if live is None:
        return None
    if live.get("content") is None:      # not the same as empty: the lift would take every block off (R6 writes only what is there)
        raise OpnsenseAPIError(f"{host.name}: die Aliasliste ist nicht lesbar")
    return {_canon(v.strip()) for v in str(live["content"]).replace(",", "\n").split("\n") if v.strip()}


async def _lift_one(db: AsyncSession, host: OpnsenseHost) -> tuple[bool, str | None]:
    """Lift the expired addresses on one firewall: ``(lifted, why not)``; (False, None): not to be written this round."""
    await _firewall_alias(host)                             # before the lock: nobody waits for a firewall that does not answer
    row, alias = await _locked_view(db)
    d = next((d for d in alias.deployments if d.host_id == host.id), None) if alias is not None else None
    if d is None or d.host is None or not d.host.enabled or _settling(d) or _needs_person(d) or not may_hold(d, set(row.expired)):
        await db.rollback()
        return False, None
    gone = set(row.expired) - set(content_lines({"content": alias.content}))
    before = {name: getattr(d, name) for name in ("status", "message", "last_payload", "previous_payload", "revert_deadline", "deployed_at")}
    payload = without_lines(d.last_payload, gone)
    # Read again under the lock, where no rollout of OPNexus can change it any more: what somebody took off the alias on the firewall
    # itself is not written back (review R6: this job runs unattended and may only lift).
    there = await _firewall_alias(host)
    by_hand = [] if there is None else [line for line in content_lines(payload) if _canon(line) not in there]
    payload = without_lines(payload, set(by_hand))
    pushed = None if there is None else await lift_on_host(db, alias, d, d.host, payload)
    if pushed is None:                                      # the alias is not there: it blocks nothing
        d.last_payload = d.previous_payload = payload
        d.status, d.message, d.revert_deadline = "reverted", None, None
        d.opnsense_alias_uuid = None
        await db.commit()
        return True, None
    deployment, applied = pushed
    reason = None if applied else str(deployment.message)
    await db.rollback()
    if reason is None:
        if VERIFY_WAIT_SECONDS > 0:
            await asyncio.sleep(VERIFY_WAIT_SECONDS)
        try:
            held = await _firewall_alias(host)
            if held is None or held & {_canon(a) for a in gone} or not {_canon(a) for a in content_lines(payload)} <= held:
                reason = "Die Firewall zeigt nach dem Schreiben nicht den erwarteten Inhalt"
        except OpnsenseAPIError as exc:
            reason = str(exc)
    row, alias = await _locked_view(db)
    d = next((d for d in alias.deployments if d.host_id == host.id), None) if alias is not None else None
    if by_hand and reason is None and alias is not None:
        db.add(audit_service.make_event(kind="blocklist", action="expired", status="success", entity_id=str(alias.id), entity_name=ALIAS_NAME,
                                        details={"host": host.name, "removed_on_firewall": by_hand}))
    if d is not None and d.last_payload in (payload, before["last_payload"]):
        if reason is None and d.status in ("pending", "success"):    # "success": somebody pressed "Confirm" in the meantime
            d.status, d.message, d.revert_deadline = "success", None, None
            d.previous_payload = None           # read back: proven, and there is nothing to go back to
        elif reason is not None:
            # Not proven lifted: the record says again what the firewall may still hold, with nothing armed - nothing
            # here ever needs taking back, the job just tries again.
            for name, value in before.items():
                setattr(d, name, value)
            d._skip_audit = True
    await db.commit()
    return reason is None, reason


async def _push_expired(db: AsyncSession) -> list[str]:
    """Take expired entries off the firewalls, each on its own: written, read back and confirmed (or tried again later)."""
    row, alias = await _locked_view(db)
    if row is None or not (row.expired or row.failures):
        await db.rollback()
        return []
    expired, failures, due, stuck = set(row.expired or []), dict(row.failures or {}), [], []
    for d in alias.deployments:
        if d.host is None or not d.host.enabled or not may_hold(d, expired) or _paused(failures.get(str(d.host_id))):
            continue
        if _settling(d):
            if d.revert_deadline and d.revert_deadline < _now() - RETRY_AFTER:        # the revert does not get to it either
                _failed(failures, d.host_id, "Eine unbestätigte Änderung an der Sperrliste ist auf dieser Firewall noch offen")
                stuck.append(d.host.name)
        elif _needs_person(d):
            _failed(failures, d.host_id, d.message or "Rollback fehlgeschlagen")
            stuck.append(d.host.name)
        else:
            due.append(d.host)
    _settle(row, alias, failures)
    alias_id = alias.id
    await db.commit()

    done, broken = [], {}
    for host in due:
        try:
            lifted, reason = await _lift_one(db, host)
        except Exception as exc:  # noqa: BLE001 - whatever it was: this firewall is tried again, the others go on
            logger.warning("Block list: removing expired entries from %s failed", host.name, exc_info=True)
            lifted, reason = False, str(getattr(exc, "detail", "") or exc) or type(exc).__name__
        await db.rollback()
        if lifted:
            done.append(host)
        elif reason is not None:
            broken[host.id] = (host.name, reason)

    row, alias = await _locked_view(db)
    if row is None:
        await db.rollback()
        return []
    failures = dict(row.failures or {})
    for host in done:
        failures.pop(str(host.id), None)
    for host_id, (_name, reason) in broken.items():
        _failed(failures, host_id, reason)
    _settle(row, alias, failures)
    names = stuck + [name for name, _reason in broken.values()]
    if names:
        db.add(audit_service.make_event(kind="blocklist", action="expiry_failed", status="error", entity_id=str(alias_id),
                                        entity_name=ALIAS_NAME, details={"hosts": sorted(names)}))
    await db.commit()
    return sorted(h.name for h in done)


async def run_expiry(db: AsyncSession) -> dict:
    """One round of the job (leader only, see main.py): expired entries leave the list, then the firewalls."""
    token = audit_service.context.set({"actor": ACTOR, "id": str(uuid.uuid4()), "action": "deploy", "comment": REVISION_EXPIRED})
    try:
        removed = await _expire_entries(db)
        pushed = await _push_expired(db)
    finally:
        audit_service.context.reset(token)
    return {key: value for key, value in (("expired", removed), ("hosts", pushed)) if value}
