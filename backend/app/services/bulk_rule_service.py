"""Several filter rules as ONE operation (1.48): the bulk rollout and the bulk delete.

The bulk rollout used to be N single deploys, each with every check and an apply of its own. Now every rule is first checked like a
single deploy (``checked_deploy.prepare_checked``: approval, preview token, open deployment, equality, aliases, categories), a rule
that is refused drops out and the others go on. The management-path guard (R12) then judges the SUM of the changes per firewall,
because they become live together with one apply. After that the rules are pushed by ``rule_deploy_service.deploy_rules``: per
firewall one after the other, one apply, the firewalls at the same time.

Refusing is stricter than one rule at a time: a sure finding on a firewall drops every chosen rule that goes to it. An
acknowledgement counts for the sum when every rule of that firewall carries one, or when every finding of the sum is a finding of
an acknowledged rule on its own (the dialog shows a single rule's finding next to that rule, the combined one for all).

The bulk delete works the same way: checks per rule, the guard asked about all removals together, then per firewall every delete
and ONE apply. A deployment row is removed only after the firewall confirmed the delete and the apply."""
from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.services import audit_service, checked_deploy, deploy_flow, management_guard, opnsense_client, rule_deploy_service, variables_service, write_lock
from app.services import rule_management_guard_service as guard_service
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import policy_lock
from app.services.rule_analysis import context as analysis_context

logger = logging.getLogger(__name__)

HELD_BACK_DELETE = ("Nicht ausgeführt: Ohne die fehlgeschlagenen Löschungen könnte dies den Verwaltungsweg zur Firewall unterbrechen. "
                    "Die Regeln bleiben auf der Firewall, wie sie waren.")
HELD_BACK = ("Nicht angewendet: Ohne die fehlgeschlagenen Änderungen könnte dies den Verwaltungsweg zur Firewall unterbrechen. "
             "Die geschriebenen Regeln wurden zurückgenommen.")


@dataclass
class Outcome:
    """One rule of a bulk operation. ``status``: "pushed" (look at its deployments), "failed" or "skipped"."""
    rule_id: uuid.UUID
    status: str
    error: dict | None = None
    hosts: list | None = None


def error_of(exc: BaseException) -> dict:
    if isinstance(exc, HTTPException):
        return exc.detail if isinstance(exc.detail, dict) else {"code": ErrorCode.UPSTREAM_REJECTED.value, "params": {"reason": str(exc.detail)}}
    return {"code": ErrorCode.UPSTREAM_REJECTED.value, "params": {"reason": str(exc)}}


UNEXPECTED = {"code": ErrorCode.BULK_DEPLOY_UNEXPECTED.value, "params": {}}


def _facts(finding: dict) -> tuple:
    """A finding as the audit entry shows it (without the source and destination): only to say which rule it belongs to."""
    return tuple(finding.get(k) for k in ("who", "port", "interface", "verdict", "reason"))


def _sure(guard: dict, host_id: str) -> set[tuple]:
    """The sure findings of one host, told apart by source and destination too (one rule's acknowledgement never covers another's path)."""
    return {key for h in guard.get("hosts", []) if h["host_id"] == host_id for key in management_guard.sure_keys(h)}


def _accepted(guard: dict) -> set[tuple]:
    """What the guard of the whole operation found and somebody acknowledged: (firewall, finding)."""
    return {(h["host_name"], key) for h in management_guard.risky_hosts(guard) for key in management_guard.sure_keys(h)}


async def _refused_hosts(db: AsyncSession, guard: dict, pairs: list[tuple[Any, list]], acknowledged: set, single) -> dict[str, str]:
    """{host id: name} of the firewalls whose combined finding nobody acknowledged. ``single(rule, host)`` judges one rule alone."""
    refused: dict[str, str] = {}
    for found in management_guard.risky_hosts(guard):
        on_host = [(rule, next(h for h in hosts if str(h.id) == found["host_id"])) for rule, hosts in pairs
                   if any(str(h.id) == found["host_id"] for h in hosts)]
        if all(rule.id in acknowledged for rule, _ in on_host):
            continue
        covered: set[tuple] = set()
        for rule, host in on_host:
            if rule.id in acknowledged:
                covered |= _sure(await single(rule, host), found["host_id"])
        if not _sure(guard, found["host_id"]) <= covered:
            refused[found["host_id"]] = found["host_name"]
    return refused


def _refusal(names) -> dict:
    return error_of(api_error(409, ErrorCode.MANAGEMENT_PATH_AT_RISK, hosts=", ".join(sorted(names))))


async def _attributed(guard: dict, pairs: list[tuple[Any, list]], single) -> list[dict]:
    """The acknowledged findings of the sum, each marked with the rules that have it on their own (none has it: the combination, on all)."""
    findings = management_guard.acknowledged_findings(guard)
    if not findings:
        return []
    own: dict[tuple, list] = {}
    for rule, hosts in pairs:
        for host in hosts:
            if not any(f["host"] == host.name for f in findings):
                continue
            for found in management_guard.acknowledged_findings(await single(rule, host)):
                own.setdefault((found["host"], _facts(found)), []).append(str(rule.id))
    out = []
    for finding in findings:
        rules = own.get((finding["host"], _facts(finding)))
        out.extend([{**finding, "object_id": rule_id} for rule_id in rules] if rules else [finding])
    return out


async def _contexts(pairs: list[tuple[Any, list]]) -> dict:
    """What each firewall looks like now (before any write); a firewall that cannot be read is left out, like the guard does."""
    out = {}
    for host in {h.id: h for _, hosts in pairs for h in hosts}.values():
        try:
            out[host.id] = await analysis_context.load_context(host, use_cache=False)
        except Exception:  # noqa: BLE001 - the guard answered "unavailable" for it, the write reports its own error
            logger.info("No picture of %s before the bulk write", host.name, exc_info=True)
    return out


@write_lock.watched
async def deploy(db: AsyncSession, items: list, prepare: Callable[[Any], Awaitable[checked_deploy.Prepared]]) -> list[Outcome]:
    """``items``: BulkDeployItem, without duplicates. ``prepare(item)`` runs the checks of one rule (the route brings the R18 gate
    and the comment). Commits; returns the outcomes in the order of the items."""
    with opnsense_client.operation_reads(True):
        return await _deploy(db, items, prepare)


async def _deploy(db: AsyncSession, items: list, prepare) -> list[Outcome]:
    from app.services.host_maintenance_service import ensure_no_maintenance

    outcomes: dict[uuid.UUID, Outcome] = {}
    ready: dict[uuid.UUID, checked_deploy.Prepared] = {}
    acknowledged = {item.rule_id for item in items if item.acknowledge_management_risk}
    stopped = False
    await policy_lock(db)
    for item in items:
        if stopped:
            outcomes[item.rule_id] = Outcome(item.rule_id, "skipped")
            continue
        try:
            async with db.begin_nested():       # one rule's failed check must not spoil the transaction of the others
                checked = await prepare(item)
                rule = checked.entity
                checked.pushed = variables_service.applicable_hosts(rule_deploy_service._build_payload, rule, checked.pushed)  # noqa: SLF001
                await ensure_no_maintenance(db, checked.pushed)
                variables_service.ensure_resolvable(rule_deploy_service._build_payload, rule, checked.pushed)  # noqa: SLF001
            ready[item.rule_id] = checked
        except (HTTPException, OpnsenseAPIError) as exc:
            outcomes[item.rule_id] = Outcome(item.rule_id, "failed", error_of(exc))
        except Exception:
            logger.exception("bulk deploy: unexpected error on rule %s, stopping", item.rule_id)
            stopped = True
            outcomes[item.rule_id] = Outcome(item.rule_id, "failed", UNEXPECTED)

    # R12: the sum of the changes. A dropped rule changes the sum on its other firewalls, so ask again until nothing drops.
    guard: dict = {"hosts": [], "risk": "none"}
    while ready:
        pairs = [(p.entity, p.pushed) for p in ready.values()]
        guard = await guard_service.check_rules(db, pairs, fresh=True)

        async def single(rule, host):
            return await guard_service.check_rule(db, rule, [host], fresh=True)

        refused = await _refused_hosts(db, guard, pairs, acknowledged, single)
        if not refused:
            break
        for rule_id, checked in list(ready.items()):
            names = [refused[str(h.id)] for h in checked.pushed if str(h.id) in refused]
            if names:
                outcomes[rule_id] = Outcome(rule_id, "failed", _refusal(names))
                del ready[rule_id]

    if ready:
        async def alone(rule, host):
            return await guard_service.check_rule(db, rule, [host], fresh=True)

        await _push(db, ready, guard, await _attributed(guard, [(p.entity, p.pushed) for p in ready.values()], alone), outcomes)
    return [outcomes[item.rule_id] for item in items]


async def _push(db: AsyncSession, ready: dict, guard: dict, findings: list[dict], outcomes: dict) -> None:
    pairs = [(p.entity, p.pushed) for p in ready.values()]
    contexts = await _contexts(pairs)
    accepted = _accepted(guard)

    async def recheck(host, written, lost):
        if host.id not in contexts:
            return None
        for jobs in ([*written], [*written, *lost]) if lost else ([*written],):
            answer = await guard_service.check_rules(db, [(job.tag, [host]) for job in jobs], fresh=True, contexts=contexts)
            for found in management_guard.risky_hosts(answer):
                if any((found["host_name"], key) not in accepted for key in _sure(answer, found["host_id"])):
                    return HELD_BACK
        return None

    async def before_write(hosts):
        """The sum once more, under the lock: another push may have got in since the check (1.48 review E4)."""
        wanted = {h.id for h in hosts}
        answer = await guard_service.check_rules(db, [(rule, [h for h in on if h.id in wanted]) for rule, on in pairs], fresh=True)
        new = [found["host_name"] for found in management_guard.risky_hosts(answer)
               if any((found["host_name"], key) not in accepted for key in _sure(answer, found["host_id"]))]
        if new:
            raise api_error(409, ErrorCode.MANAGEMENT_PATH_AT_RISK, hosts=", ".join(sorted(new)))

    audit = audit_service.context.get()
    if audit is not None and findings:
        audit[management_guard.ACK_KEY] = findings      # goes into the audit entries of the push (R12b-2)
    try:
        with opnsense_client.operation_reads(False), deploy_flow.guard_before_write(before_write, checked_deploy.guard_reads):
            await rule_deploy_service.deploy_rules(db, pairs, recheck=recheck)
    except HTTPException as exc:                        # refused under the lock (maintenance, management path): nothing was written
        await db.rollback()
        for rule_id in ready:
            outcomes[rule_id] = Outcome(rule_id, "failed", error_of(exc))
        return
    except Exception:
        logger.exception("bulk deploy: unexpected error while pushing")
        await db.rollback()
        for rule_id in ready:
            outcomes[rule_id] = Outcome(rule_id, "failed", UNEXPECTED)
        return
    finally:
        management_guard.clear_ack()
    for rule_id, checked in ready.items():
        outcomes[rule_id] = Outcome(rule_id, "pushed", hosts=checked.pushed)


async def delete(db: AsyncSession, items: list, check: Callable[[uuid.UUID], Awaitable[Any]], *, keep_on_firewalls: bool = False) -> list[Outcome]:
    """``items``: BulkDeleteItem, without duplicates. ``check(rule_id)`` loads one rule and runs the checks of the single delete but the
    guard (the route brings them). Outcome "deleted": the central rule is gone. "failed": it is still there, with the rows of the firewalls
    that did not confirm. Commits."""
    batches = [items] if deploy_flow.parallel_limit() > 1 else [[item] for item in items]      # 1: rule after rule, as single deletes
    outcomes: dict[uuid.UUID, Outcome] = {}
    await db.commit()
    await db.pin()      # the lock is given up and taken again between the batches: not through the pool
    for batch in batches:
        await db.commit()
        # The session lock for the whole batch: the delete commits in between (``remove_rules``), and nobody may get in there.
        async with write_lock.held(db):
            with opnsense_client.operation_reads(True):
                await _delete(db, batch, check, keep_on_firewalls, outcomes)
    return [outcomes[item.rule_id] for item in items]


async def _delete(db: AsyncSession, items: list, check, keep: bool, outcomes: dict) -> None:
    from app.services.host_maintenance_service import ensure_no_open_cleanup, ensure_nothing_held_back

    await policy_lock(db)
    rules: dict[uuid.UUID, Any] = {}
    acknowledged = {item.rule_id for item in items if item.acknowledge_management_risk}
    for item in items:
        try:
            async with db.begin_nested():
                rule = await check(item.rule_id)
                if not keep:
                    await ensure_no_open_cleanup(db, _removal_hosts(rule))
                    await ensure_nothing_held_back(db, _removal_hosts(rule))
            rules[item.rule_id] = rule
        except (HTTPException, OpnsenseAPIError) as exc:
            outcomes[item.rule_id] = Outcome(item.rule_id, "failed", error_of(exc))

    if keep:
        for rule_id, rule in rules.items():
            kept = sorted(d.host.name for d in rule.deployments if d.host is not None and d.opnsense_rule_uuid)
            await audit_service.persist(kind="rule", action="delete", status="ok", entity_id=str(rule.id), entity_name=rule.description,
                                        details={"kept_on_firewalls": kept})
            await db.delete(rule)
            outcomes[rule_id] = Outcome(rule_id, "deleted")
        await db.commit()
        return

    # R12: all removals together (two rules that cover for each other pass one by one and still cut the way in).
    hosts = {h.id: h for rule in rules.values() for h in _removal_hosts(rule)}
    await asyncio.gather(*(analysis_context.load_context(h, use_cache=False) for h in hosts.values()), return_exceptions=True)
    guard: dict = {"hosts": [], "risk": "none"}
    while rules:
        pairs = [(rule, _removal_hosts(rule)) for rule in rules.values()]
        answers = []
        for host in {h.id: h for _, on in pairs for h in on}.values():
            answer = await guard_service.check_removals(db, [r for r, on in pairs if any(h.id == host.id for h in on)], host, fresh=True)
            answers.extend(answer["hosts"])
        guard = management_guard.combine(answers)

        async def single(rule, host):
            return await guard_service.check_removal(db, rule, [host], fresh=True)

        refused = await _refused_hosts(db, guard, pairs, acknowledged, single)
        if not refused:
            break
        for rule_id, rule in list(rules.items()):
            names = [refused[str(h.id)] for h in _removal_hosts(rule) if str(h.id) in refused]
            if names:
                outcomes[rule_id] = Outcome(rule_id, "failed", _refusal(names))
                del rules[rule_id]
    if not rules:
        return

    pairs = [(rule, _removal_hosts(rule)) for rule in rules.values()]
    contexts = await _contexts(pairs)

    async def alone(rule, host):
        return await guard_service.check_removal(db, rule, [host], fresh=True)

    findings = await _attributed(guard, pairs, alone)
    accepted = _accepted(guard)

    async def recheck(host, done, lost):
        """Not every delete of the firewall went through: may the others become live without them?"""
        if host.id not in contexts:
            return None
        for changes in ([*done], [*done, *lost]) if lost else ([*done],):
            gone = [rule for rule in rules.values() if any(c.tag.rule_id == rule.id for c in changes)]
            answer = await guard_service.check_removals(db, gone, host, fresh=True, contexts=contexts)
            for found in management_guard.risky_hosts(answer):
                if any((found["host_name"], key) not in accepted for key in _sure(answer, found["host_id"])):
                    return HELD_BACK_DELETE
        return None

    audit = audit_service.context.get()
    if audit is not None and findings:
        audit[management_guard.ACK_KEY] = findings
    try:
        failures = await rule_deploy_service.remove_rules(db, list(rules.values()), recheck=recheck)
        for rule_id, rule in rules.items():
            if rule_id in failures:
                outcomes[rule_id] = Outcome(rule_id, "failed", error_of(OpnsenseAPIError(
                    "Regel konnte nicht von allen Hosts entfernt werden: " + ", ".join(failures[rule_id]))))
                continue
            await db.refresh(rule, attribute_names=["deployments"])
            await db.delete(rule)
            outcomes[rule_id] = Outcome(rule_id, "deleted")
        await db.commit()
    finally:
        management_guard.clear_ack()


def _removal_hosts(rule) -> list:
    return [d.host for d in rule.deployments if d.host is not None and d.opnsense_rule_uuid]
