"""1.48 L1 + L2: a rule or alias rollout writes to several firewalls at once, and reads each list once beforehand.

The safety properties are those of ``services/deploy_flow.py`` (PLAN 2.4): the intent is committed before the first write (S1), the UUID before the
apply (S2), a failed apply keeps the revert armed (S3), a refusing firewall stops nobody (S4), no other write and no automatic revert works on
the firewalls meanwhile (S5), and the checks run before the first write (S6). ``deploy_parallel_firewalls`` = 1 is the old, sequential way."""
import asyncio
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import event, select, text

from app.config import settings
from app.database import SessionLocal, engine, side_engine
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.audit import AuditEvent
from app.models.host_operation import HostOperation
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.models.rule_hit import RuleHit
from app.services import checked_deploy, deploy_flow, opnsense_client, write_lock
from app.services.alias_deploy_service import deploy_alias, sweep_expired_alias_deployments
from app.services.policy_service import policy_lock
from app.services.rule_deploy_service import deploy_rule, sweep_expired_deployments
from tests import test_aliases, test_rules


class Kind:
    def __init__(self, name, url, model, dep, fk, uuid_attr, add, setter, delete, apply, payload, load, deploy, sweep):
        self.name, self.url, self.model, self.dep, self.fk, self.uuid_attr = name, url, model, dep, fk, uuid_attr
        self.add, self.setter, self.delete, self.apply = add, setter, delete, apply
        self.payload, self.load, self.deploy, self.sweep = payload, load, deploy, sweep


RULE = Kind("rule", "/api/rules", FirewallRule, RuleDeployment, "rule_id", "opnsense_rule_uuid",
            "/firewall/filter/addRule", "/firewall/filter/setRule/", "/firewall/filter/delRule/", "/firewall/filter/apply",
            lambda ids: test_rules._rule_payload(ids), checked_deploy.load_rule, deploy_rule, sweep_expired_deployments)
ALIAS = Kind("alias", "/api/aliases", FirewallAlias, AliasDeployment, "alias_id", "opnsense_alias_uuid",
             "/firewall/alias/addItem", "/firewall/alias/setItem/", "/firewall/alias/delItem/", "/firewall/alias/reconfigure",
             lambda ids: test_aliases._alias_payload(ids), checked_deploy.load_alias, deploy_alias, sweep_expired_alias_deployments)
KINDS = [pytest.param(RULE, id="rule"), pytest.param(ALIAS, id="alias")]


class Fleet:
    """Fake firewalls. ``hooks[(host, action)]`` (action add | set | del | apply | read) is awaited before the answer and may return a
    response or raise; ``calls`` keeps every request as (host, method, path)."""

    def __init__(self, respx_mock, kind, names):
        self.kind, self.names, self.calls, self.hooks, self.counter = kind, list(names), [], {}, 0
        self.foreign_checks: list = []
        for name in names:
            respx_mock.route(url__startswith=f"https://{name}.test/").mock(side_effect=self._answer)

    def base(self, name):
        return f"https://{name}.test"

    def action(self, path):
        for action, marker in (("add", self.kind.add), ("set", self.kind.setter), ("del", self.kind.delete), ("apply", self.kind.apply)):
            if marker in path:
                return action
        return "read"

    async def _answer(self, request):
        host, path = request.url.host.split(".")[0], request.url.path
        if path.endswith("/guardedchange/service/info"):
            # Asked before a write whether another OPNexus installation guards this firewall (guarded_change/remote_lock.py): not one of the reads of
            # a push, counted on its own. These firewalls have no Guarded Change plugin.
            self.foreign_checks.append(host)
            return httpx.Response(404, json={})
        self.calls.append((host, request.method, path))
        action = self.action(path)
        hook = self.hooks.get((host, action))
        if hook is not None:
            answered = await hook(request)
            if answered is not None:
                return answered
        if action == "add":
            self.counter += 1
            return httpx.Response(200, json={"result": "saved", "uuid": f"{host}-uuid-{self.counter}"})
        if action == "apply":
            return httpx.Response(200, json={"status": "ok"})
        if action == "del":
            return httpx.Response(200, json={"result": "deleted"})
        if request.method == "POST":
            return httpx.Response(200, json={"result": "saved", "status": "ok"})
        return httpx.Response(200, json={"rows": [], "total": 0})

    def writes(self, host=None):
        return [(h, self.action(p)) for h, m, p in self.calls if m == "POST" and self.action(p) != "read" and (host is None or h == host)]


async def refuses(request):
    return httpx.Response(200, json={"result": "failed", "validations": {"x": "no"}})


async def lost(request):
    raise httpx.ReadTimeout("no answer", request=request)


def gate(expected: int):
    """A hook that answers only when ``expected`` requests are inside it at the same time (or release() is called)."""
    arrived, open_ = [], asyncio.Event()

    async def hook(request):
        arrived.append(request.url.host)
        if len(arrived) >= expected:
            hook.all_in.set()
        await open_.wait()

    hook.all_in, hook.arrived, hook.release = asyncio.Event(), arrived, open_.set
    return hook


def limit(monkeypatch, value):
    monkeypatch.setattr(settings, "deploy_parallel_firewalls", value)


async def setup(client, respx_mock, kind, count=3, prefix="fw"):
    names = [f"{prefix}{i + 1}" for i in range(count)]
    fleet = Fleet(respx_mock, kind, names)
    ids = [(await test_rules._create_host(client, n, fleet.base(n)))["id"] for n in names]
    resp = await client.post(kind.url, json=kind.payload(ids))
    assert resp.status_code == 201, resp.text
    return fleet, ids, uuid.UUID(resp.json()["id"])


async def rows(kind, object_id):
    """{host name: deployment row} of the object, read in a session of its own (= what is committed)."""
    from app.models.host import OpnsenseHost
    async with SessionLocal() as db:
        found = (await db.execute(select(OpnsenseHost.name, kind.dep).join(kind.dep, kind.dep.host_id == OpnsenseHost.id)
                                  .where(getattr(kind.dep, kind.fk) == object_id))).all()
    return {name: dep for name, dep in found}


async def change(kind, object_id):
    async with SessionLocal() as db:
        entity = await db.get(kind.model, object_id)
        if kind is RULE:
            entity.destination_port = "2222"
        else:
            entity.content = "192.0.2.77"
        await db.commit()


async def backdate(kind, object_id=None):
    async with SessionLocal() as db:
        for dep in (await db.scalars(select(kind.dep))).all():
            if dep.revert_deadline is not None and (object_id is None or getattr(dep, kind.fk) == object_id):
                dep.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()


async def lock_is_free():
    async with engine.connect() as conn:
        got = await conn.scalar(text("SELECT pg_try_advisory_xact_lock(728194031)"))
        await conn.rollback()
    return bool(got)


async def start_service(kind, object_id):
    """The push as a task of its own with its own session, as a request has it: (task, session)."""
    db = SessionLocal()
    entity = await kind.load(db, object_id)
    hosts = list(entity.targets)
    return asyncio.create_task(kind.deploy(db, entity, hosts)), db


# ── it really is at once, and 1 is one after the other ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("kind", KINDS)
async def test_the_firewalls_are_written_at_the_same_time(client, respx_mock, monkeypatch, kind):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)
    together = gate(3)
    for name in fleet.names:
        fleet.hooks[(name, "add")] = together
    request = asyncio.create_task(client.post(f"{kind.url}/{object_id}/deploy"))
    await asyncio.wait_for(together.all_in.wait(), 10)          # sequential writes would never get here
    together.release()
    assert (await request).status_code == 200
    assert {r.status for r in (await rows(kind, object_id)).values()} == {"pending"}


@pytest.mark.parametrize("value,expected", [(1, 1), (2, 2)])
async def test_the_setting_limits_the_firewalls_in_work(client, respx_mock, monkeypatch, value, expected):
    limit(monkeypatch, value)
    fleet, _ids, object_id = await setup(client, respx_mock, RULE, count=4)
    now, high = [0], [0]

    async def slow(request):
        now[0] += 1
        high[0] = max(high[0], now[0])
        await asyncio.sleep(0.2)
        now[0] -= 1

    for name in fleet.names:
        fleet.hooks[(name, "add")] = slow
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    assert high[0] == expected
    assert len(fleet.writes()) == 8


# ── S1 and S2: what is committed at the moment of a write ──────────────────────────────────────────────────────────────

async def _watch(fleet, kind, object_id, violations, *, new):
    def hook(name, action):
        async def check(request):
            state = await rows(kind, object_id)
            if set(state) != set(fleet.names):
                violations.append((name, action, "no intent for every firewall", sorted(state)))
                return
            row = state[name]
            if action in ("add", "set"):
                expected = "revert_failed" if new else "pending"
                if row.status != expected or (new and getattr(row, kind.uuid_attr)) or (not new and row.revert_deadline is None):
                    violations.append((name, action, "intent not committed", row.status))
            elif getattr(row, kind.uuid_attr) is None or row.status != "pending" or row.revert_deadline is None:
                violations.append((name, action, "UUID not committed before apply", row.status))
        return check

    for name in fleet.names:
        for action in ("add", "set", "apply"):
            fleet.hooks[(name, action)] = hook(name, action)


@pytest.mark.parametrize("kind", KINDS)
async def test_intent_is_committed_before_the_first_write_and_the_uuid_before_the_apply(client, respx_mock, kind):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)
    violations: list = []
    await _watch(fleet, kind, object_id, violations, new=True)
    assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
    assert violations == []
    assert sorted(a for _h, a in fleet.writes()) == ["add"] * 3 + ["apply"] * 3

    await client.post(f"{kind.url}/{object_id}/confirm")
    await change(kind, object_id)
    fleet.calls.clear()
    await _watch(fleet, kind, object_id, violations, new=False)
    assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
    assert violations == []
    assert sorted(a for _h, a in fleet.writes()) == ["apply"] * 3 + ["set"] * 3


# ── mixed outcomes, the same with 1 and with 8 ─────────────────────────────────────────────────────────────────────────

async def _mixed(client, respx_mock, monkeypatch, kind, value, prefix, redeploy):
    """Five firewalls: 1 fine, 2 refuses the write, 3 loses the reply to the write, 4 loses the reply to the apply, 5 fine."""
    limit(monkeypatch, value)
    fleet, _ids, object_id = await setup(client, respx_mock, kind, count=5, prefix=prefix)
    if redeploy:
        assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
        assert (await client.post(f"{kind.url}/{object_id}/confirm")).status_code == 200
        await change(kind, object_id)
        fleet.calls.clear()
    write = "set" if redeploy else "add"
    for n, action, hook in ((2, write, refuses), (3, write, lost), (4, "apply", lost)):
        fleet.hooks[(f"{prefix}{n}", action)] = hook
    resp = await client.post(f"{kind.url}/{object_id}/deploy")
    assert resp.status_code == 200, resp.text
    out = {}
    for name, row in (await rows(kind, object_id)).items():
        n = name[len(prefix):]
        out[n] = (row.status, bool(getattr(row, kind.uuid_attr)), row.revert_deadline is not None, row.previous_payload,
                  row.last_payload, (row.message or "").replace(prefix, "fw").split(" /api")[0][:40])
    writes = {n: [a for _h, a in fleet.writes(f"{prefix}{n}")] for n in "12345"}
    async with SessionLocal() as db:
        audit = sorted((e.host_name[len(prefix):], e.kind, e.action, e.status, bool((e.details or {}).get("created")))
                       for e in (await db.scalars(select(AuditEvent).where(AuditEvent.entity_id == str(object_id),
                                                                           AuditEvent.host_name.is_not(None)))).all())
    return out, writes, audit


@pytest.mark.parametrize("redeploy", [False, True], ids=["first", "again"])
@pytest.mark.parametrize("kind", KINDS)
async def test_mixed_outcomes_are_the_same_with_one_and_with_eight(client, respx_mock, monkeypatch, kind, redeploy):
    one = await _mixed(client, respx_mock, monkeypatch, kind, 1, "zx", redeploy)
    if kind is ALIAS:
        async with SessionLocal() as db:                       # the second run needs the alias name again
            (await db.scalars(select(FirewallAlias))).one().name = "used_by_the_first_run"
            await db.commit()
    eight = await _mixed(client, respx_mock, monkeypatch, kind, 8, "zq", redeploy)
    for n in "12345":
        assert eight[0][n] == one[0][n], n
    assert eight[1] == one[1]
    assert eight[2] == one[2]
    state = eight[0]
    assert state["1"][:3] == ("pending", True, True)
    assert state["5"][:3] == ("pending", True, True)
    assert state["4"][:3] == ("error", True, True)            # S3: written, apply unknown, the revert stays armed
    if redeploy:
        assert state["2"][:3] == ("error", True, False)        # refused: what was there is back
        assert state["3"][:3] == ("error", True, True)
    else:
        assert state["2"][:3] == ("error", False, False)
        assert state["3"][:3] == ("revert_failed", False, False)
    assert eight[1]["2"] == [("set" if redeploy else "add")]   # nothing applied after a refusal


# ── crash and abort at every step ──────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("kind", KINDS)
async def test_a_failure_after_the_intent_writes_nothing_and_leaves_every_firewall_on_record(client, respx_mock, monkeypatch, kind):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)

    def broken(db):
        raise RuntimeError("no lock connection")

    monkeypatch.setattr(write_lock, "held", broken)
    task, db = await start_service(kind, object_id)
    async with db:
        with pytest.raises(RuntimeError):
            await task
    assert fleet.writes() == []
    state = await rows(kind, object_id)
    assert set(state) == set(fleet.names)
    assert {r.status for r in state.values()} == {"revert_failed"}
    assert await lock_is_free()


@pytest.mark.parametrize("kind", KINDS)
async def test_if_the_uuid_cannot_be_recorded_nothing_is_applied(client, respx_mock, monkeypatch, kind):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)

    def broken(*args, **kwargs):
        raise RuntimeError("database gone")

    monkeypatch.setattr(deploy_flow, "_record_written", broken)
    task, db = await start_service(kind, object_id)
    async with db:
        with pytest.raises(RuntimeError):
            await asyncio.wait_for(task, 20)
    assert not [w for w in fleet.writes() if w[1] == "apply"]
    state = await rows(kind, object_id)
    assert set(state) == set(fleet.names)                      # every possibly changed firewall is known
    assert {r.status for r in state.values()} == {"revert_failed"}
    assert await lock_is_free()


@pytest.mark.parametrize("kind", KINDS)
async def test_abort_while_writing(client, respx_mock, kind):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)
    stuck = gate(3)
    for name in fleet.names:
        fleet.hooks[(name, "add")] = stuck
    task, db = await start_service(kind, object_id)
    async with db:
        await asyncio.wait_for(stuck.all_in.wait(), 10)
        assert not await lock_is_free()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 20)
    state = await rows(kind, object_id)
    assert set(state) == set(fleet.names)
    assert {(r.status, getattr(r, kind.uuid_attr)) for r in state.values()} == {("revert_failed", None)}
    assert not [w for w in fleet.writes() if w[1] == "apply"]
    assert await lock_is_free()


@pytest.mark.parametrize("kind", KINDS)
async def test_abort_while_applying_and_the_sweeper_cleans_up(client, respx_mock, kind):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)
    stuck = gate(3)
    for name in fleet.names:
        fleet.hooks[(name, "apply")] = stuck
    task, db = await start_service(kind, object_id)
    async with db:
        await asyncio.wait_for(stuck.all_in.wait(), 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 20)
    state = await rows(kind, object_id)
    assert {r.status for r in state.values()} == {"pending"}
    assert all(getattr(r, kind.uuid_attr) and r.revert_deadline for r in state.values())
    assert await lock_is_free()

    fleet.hooks.clear()
    fleet.calls.clear()
    await backdate(kind)
    async with SessionLocal() as sweeper:
        await kind.sweep(sweeper)
    assert await rows(kind, object_id) == {}
    assert sorted(h for h, a in fleet.writes() if a == "del") == fleet.names


async def test_a_bug_on_one_firewall_does_not_stop_the_others(client, respx_mock, monkeypatch):
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    real = opnsense_client.add_rule

    async def add(host, payload):
        if host.name == "fw2":
            raise KeyError("bug")
        await asyncio.sleep(0.2)
        return await real(host, payload)

    monkeypatch.setattr(opnsense_client, "add_rule", add)
    task, db = await start_service(RULE, object_id)
    async with db:
        with pytest.raises(KeyError):
            await asyncio.wait_for(task, 20)
    state = await rows(RULE, object_id)
    assert {n: r.status for n, r in state.items()} == {"fw1": "pending", "fw2": "revert_failed", "fw3": "pending"}
    assert await lock_is_free()


# ── S5: nobody else works on the firewalls meanwhile ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("phase", ["add", "apply"])
@pytest.mark.parametrize("kind", KINDS)
async def test_the_sweeper_a_second_deploy_and_a_confirm_wait_for_a_running_push(client, respx_mock, kind, phase):
    fleet, ids, old = await setup(client, respx_mock, kind)
    assert (await client.post(f"{kind.url}/{old}/deploy")).status_code == 200
    await backdate(kind, old)                                   # due for the automatic revert
    payload = kind.payload(ids)
    payload.update({"description": "second"} if kind is RULE else {"name": "second_alias"})
    first = uuid.UUID((await client.post(kind.url, json={**payload, **({"description": "first"} if kind is RULE else {"name": "first_alias"})})).json()["id"])
    second = uuid.UUID((await client.post(kind.url, json=payload)).json()["id"])
    fleet.calls.clear()

    stuck = gate(3)
    for name in fleet.names:
        fleet.hooks[(name, phase)] = stuck
    running = asyncio.create_task(client.post(f"{kind.url}/{first}/deploy"))
    await asyncio.wait_for(stuck.all_in.wait(), 10)
    for name in fleet.names:
        del fleet.hooks[(name, phase)]                          # only the running push stays in there
    before = len(fleet.writes())

    async def sweep():
        async with SessionLocal() as db:
            return await kind.sweep(db)

    others = [asyncio.create_task(sweep()), asyncio.create_task(client.post(f"{kind.url}/{second}/deploy")),
              asyncio.create_task(client.post(f"{kind.url}/{first}/confirm"))]
    await asyncio.sleep(1.5)
    assert [t.done() for t in others] == [False, False, False]
    assert len(fleet.writes()) == before                        # not one request of theirs reached a firewall

    stuck.release()
    assert (await running).status_code == 200
    swept, second_answer, confirm_answer = await asyncio.wait_for(asyncio.gather(*others), 30)
    assert second_answer.status_code == 200 and confirm_answer.status_code == 200
    assert len(swept) == 3 and await rows(kind, old) == {}      # it then worked on the current state
    assert {r.status for r in (await rows(kind, first)).values()} == {"success"}
    assert {r.status for r in (await rows(kind, second)).values()} == {"pending"}


async def test_no_transaction_lock_is_asked_for_while_the_push_holds_the_session_lock(client, respx_mock):
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    seen: list[str] = []

    def record(conn, cursor, statement, *args):
        if "advisory_xact_lock" in statement and fleet.writes():
            seen.append(statement)

    for watched in (engine, side_engine):      # the coordinator works on the lock's own connection, not on the pool
        event.listen(watched.sync_engine, "before_cursor_execute", record)
    try:
        task, db = await start_service(RULE, object_id)
        async with db:
            await asyncio.wait_for(task, 20)
    finally:
        for watched in (engine, side_engine):
            event.remove(watched.sync_engine, "before_cursor_execute", record)
    assert fleet.writes() and seen == []


async def test_policy_lock_of_the_holder_returns_and_of_anybody_else_waits():
    async with SessionLocal() as holder, write_lock.held(holder):
        async with SessionLocal() as db:
            await asyncio.wait_for(policy_lock(db), 3)          # the holder must not wait for itself

        async def other():
            async with SessionLocal() as db:
                await policy_lock(db)

        waiting = asyncio.create_task(other())                  # a task started from here does NOT inherit the exemption
        await asyncio.sleep(0.5)
        assert not waiting.done()
    await asyncio.wait_for(waiting, 5)
    assert await lock_is_free()


# ── what happens in the gap between the intent commit and the session lock ─────────────────────────────────────────────

def _in_the_gap(monkeypatch, action):
    real = write_lock.held
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def held(db):
        await action()
        async with real(db):
            yield

    monkeypatch.setattr(write_lock, "held", held)


@pytest.mark.parametrize("kind", KINDS)
async def test_a_row_removed_in_the_gap_is_not_written(client, respx_mock, monkeypatch, kind):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)

    async def remove_fw2():
        row = (await rows(kind, object_id))["fw2"]
        async with SessionLocal() as db:
            await db.delete(await db.get(kind.dep, row.id))
            await db.commit()

    _in_the_gap(monkeypatch, remove_fw2)
    assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
    assert fleet.writes("fw2") == []
    assert sorted(await rows(kind, object_id)) == ["fw1", "fw3"]


@pytest.mark.parametrize("kind", KINDS)
async def test_a_confirmation_in_the_gap_does_not_leave_a_row_that_claims_an_unsent_change(client, respx_mock, monkeypatch, kind):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)
    assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
    assert (await client.post(f"{kind.url}/{object_id}/confirm")).status_code == 200
    confirmed = {n: r.last_payload for n, r in (await rows(kind, object_id)).items()}
    await change(kind, object_id)
    fleet.calls.clear()

    async def confirm_fw2():
        row = (await rows(kind, object_id))["fw2"]
        async with SessionLocal() as db:
            dep = await db.get(kind.dep, row.id)
            dep.status, dep.revert_deadline = "success", None
            await db.commit()

    _in_the_gap(monkeypatch, confirm_fw2)
    assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
    state = await rows(kind, object_id)
    assert fleet.writes("fw2") == []
    assert state["fw2"].status == "error" and state["fw2"].last_payload == confirmed["fw2"] and state["fw2"].revert_deadline is None
    assert state["fw1"].status == state["fw3"].status == "pending"


async def test_maintenance_that_starts_in_the_gap_stops_the_push_and_takes_the_intent_back(client, respx_mock, monkeypatch):
    fleet, ids, object_id = await setup(client, respx_mock, RULE)

    async def reboot():
        async with SessionLocal() as db:
            db.add(HostOperation(host_id=uuid.UUID(ids[1]), host_name="fw2", actor="someone", action="reboot", status="submitted",
                                 expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="f" * 64, snapshot={}))
            await db.commit()

    _in_the_gap(monkeypatch, reboot)
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 409
    assert fleet.writes() == [] and await rows(RULE, object_id) == {}
    assert await lock_is_free()


# ── step 6, the pool, and the reads before the write ───────────────────────────────────────────────────────────────────

async def test_the_confirmation_windows_start_when_the_slowest_firewall_is_done(client, respx_mock):
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    finished = []

    async def slow(request):
        await asyncio.sleep(1.5)
        finished.append(datetime.now(timezone.utc))

    fleet.hooks[("fw3", "apply")] = slow
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    deadlines = {r.revert_deadline for r in (await rows(RULE, object_id)).values()}
    assert len(deadlines) == 1
    assert deadlines.pop() >= finished[0] + timedelta(seconds=settings.deploy_confirm_window_seconds)


async def test_eight_workers_with_a_nearly_exhausted_pool(client, respx_mock):
    """Each worker's counter probe opens a session of its own (pool 5 + 10). With most of the pool taken by others the push still finishes,
    records everything, samples every firewall and gives every connection back."""
    fleet, _ids, object_id = await setup(client, respx_mock, RULE, count=8)

    async def counters(request):
        if "ruleStats" in request.url.path or "rule_stats" in request.url.path:
            return httpx.Response(200, json={"status": "ok", "stats": {}})
        if request.url.path.endswith("searchRule"):
            return httpx.Response(200, json={"rows": [{"uuid": "auto", "is_automatic": True}, {"uuid": f"r-{request.url.host}", "enabled": "1"}]})

    for name in fleet.names:
        fleet.hooks[(name, "read")] = counters
    others = [await engine.connect() for _ in range(11)]
    try:
        task, db = await start_service(RULE, object_id)
        async with db:
            await asyncio.wait_for(task, 25)
    finally:
        for conn in others:
            await conn.close()
    state = await rows(RULE, object_id)
    assert len(state) == 8 and {r.status for r in state.values()} == {"pending"}
    async with SessionLocal() as db:
        assert len({h.host_id for h in (await db.scalars(select(RuleHit))).all()}) == 8
    assert engine.pool.checkedout() == 0


@pytest.mark.parametrize("kind", KINDS)
async def test_every_list_is_read_once_per_firewall_before_the_first_write(client, respx_mock, monkeypatch, kind):
    async def no_probe(host):       # the counter probe runs beside the write (B11) and is not one of the checks
        return None

    monkeypatch.setattr(opnsense_client, "_before_reload", no_probe)

    async def count(value, prefix):
        limit(monkeypatch, value)
        fleet = Fleet(respx_mock, kind, [f"{prefix}1", f"{prefix}2", f"{prefix}3"])
        ids = [(await test_rules._create_host(client, n, fleet.base(n)))["id"] for n in fleet.names]
        payload = kind.payload(ids)
        if kind is RULE:
            payload.update({"source_net": "some_alias", "destination_net": "other_alias"})
        else:
            payload.update({"name": f"reads_{prefix}"})
        object_id = (await client.post(kind.url, json=payload)).json()["id"]
        fleet.calls.clear()
        assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
        first_write = next(i for i, (_h, m, p) in enumerate(fleet.calls) if m == "POST" and fleet.action(p) != "read")
        per_read: dict = {}
        for host, method, path in fleet.calls[:first_write]:
            per_read[(host[len(prefix):], path)] = per_read.get((host[len(prefix):], path), 0) + 1
        # The address detection of the management check ("which address does the firewall see us come from") is a connection of its own that happens
        # to start with the same call as the state count of the capacity check: it is not the same read and cannot be shared.
        if kind is ALIAS:
            for key in [k for k in per_read if k[1].endswith("/pf_states")]:
                per_read[key] -= 1
        return per_read

    shared = await count(8, "p")
    # Alone, the management check's second look under the lock is skipped (``write_lock``): every list once.
    assert shared and max(shared.values()) == 1, json.dumps({f"{h} {p}": n for (h, p), n in shared.items() if n > 1})
    separate = await count(1, "s")
    assert max(separate.values()) > 1                           # the test would see a repeated read
    assert set(shared) <= set(separate)                         # nothing is read that the checks did not read before


@pytest.mark.parametrize("value", [1, 8])
async def test_what_is_read_after_the_push_comes_from_the_firewall(client, respx_mock, monkeypatch, value):
    """The hierarchy order is checked after the push: it must not see the rule list that was read before the write."""
    from app.services import policy_hierarchy_deploy_service

    limit(monkeypatch, value)
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    asked: list = []

    async def reads_again(db, host, interfaces=None):
        before = len(fleet.calls)
        await opnsense_client.search_rules(host, all_rows=True)
        asked.append(len(fleet.calls) - before)

    monkeypatch.setattr(policy_hierarchy_deploy_service, "reassert_after_managed_change", reads_again)
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    assert asked == [1, 1, 1]


async def test_a_shared_read_is_forgotten_after_a_write_and_after_a_failure(client, respx_mock):
    fleet = Fleet(respx_mock, RULE, ["m1"])
    created = await test_rules._create_host(client, "m1", fleet.base("m1"))
    from app.models.host import OpnsenseHost
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(created["id"]))
    fleet.calls.clear()
    with opnsense_client.operation_reads():
        await asyncio.gather(opnsense_client.search_aliases(host), opnsense_client.search_all_aliases(host))
        assert len(fleet.calls) == 1
        await opnsense_client.add_rule(host, {"description": "x"})
        await opnsense_client.search_aliases(host)
        assert len(fleet.calls) == 3
        fleet.hooks[("m1", "read")] = lost
        with pytest.raises(opnsense_client.OpnsenseAPIError):
            await opnsense_client.get_rule_template(host)
        fleet.hooks.clear()
        await opnsense_client.get_rule_template(host)
        assert len(fleet.calls) == 5
    await opnsense_client.search_aliases(host)
    assert len(fleet.calls) == 6                                # outside an operation everything is read again
