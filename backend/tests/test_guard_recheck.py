"""1.48: the second management-path check before the first write is skipped only when nobody else acted since the first one.

"Else" = took the write lock, or sent a request that may change a firewall (also without the lock, also one that was already under
way). Otherwise it is asked again, for all firewalls at once (``services/write_lock.py``)."""
import asyncio
import contextvars

import httpx
import pytest

from app.database import AppSession, SessionLocal
from app.models.host import OpnsenseHost
from app.services import opnsense_client, rule_management_guard_service, write_lock
from app.services.policy_service import policy_lock
from tests.test_deploy_parallel import RULE, Fleet, limit, setup
from tests.test_rules import _create_host

PARALLEL = [pytest.param(8, id="parallel"), pytest.param(1, id="sequential")]


def asked(monkeypatch, name="check_rule") -> list:
    """The firewalls of every management check of the deploy, one entry per question."""
    calls, real = [], getattr(rule_management_guard_service, name)

    async def counted(*args, **kwargs):
        calls.append(args[2] if name == "check_rule" else args[1])
        return await real(*args, **kwargs)

    monkeypatch.setattr(rule_management_guard_service, name, counted)
    return calls


def meanwhile(monkeypatch, other) -> list:
    """``other()`` runs as somebody else's work when the deploy has given the lock up for its intent and is about to take it back."""
    done, real = [], AppSession.pin

    async def pin(session):
        if not done:
            done.append(True)
            await asyncio.get_running_loop().create_task(other(), context=contextvars.Context())
        return await real(session)

    monkeypatch.setattr(AppSession, "pin", pin)
    return done


async def takes_the_lock():
    async with SessionLocal() as db:
        await policy_lock(db)
        await db.commit()


async def takes_the_lock_like_a_background_loop():
    with write_lock.quiet():
        await takes_the_lock()


async def apply_on(host_id):
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, host_id)
    await opnsense_client.apply(host)


async def deploy(client, kind, object_id):
    token = (await client.get(f"{kind.url}/{object_id}/preview")).json()["token"]
    return await client.post(f"{kind.url}/{object_id}/deploy", json={"preview_token": token})


async def _done(response, fleet, count=2):
    assert response.status_code == 200, response.text
    assert [a for _h, a in fleet.writes() if a == "add"] == ["add"] * count


@pytest.mark.parametrize("value", PARALLEL)
async def test_no_second_reading_when_alone(client, respx_mock, monkeypatch, value):
    limit(monkeypatch, value)
    fleet, _ids, rule = await setup(client, respx_mock, RULE, count=2)
    calls = asked(monkeypatch)
    await _done(await deploy(client, RULE, rule), fleet)
    assert len(calls) == 1


@pytest.mark.parametrize("value", PARALLEL)
async def test_a_second_reading_when_somebody_else_took_the_lock_in_between(client, respx_mock, monkeypatch, value):
    limit(monkeypatch, value)
    fleet, _ids, rule = await setup(client, respx_mock, RULE, count=2)
    calls = asked(monkeypatch)
    happened = meanwhile(monkeypatch, takes_the_lock)
    await _done(await deploy(client, RULE, rule), fleet)
    assert happened and len(calls) == (2 if value > 1 else 3)          # sequential: once per firewall from then on


@pytest.mark.parametrize("value", PARALLEL)
async def test_the_idle_background_loops_do_not_cost_a_second_reading(client, respx_mock, monkeypatch, value):
    limit(monkeypatch, value)
    fleet, _ids, rule = await setup(client, respx_mock, RULE, count=2)
    calls = asked(monkeypatch)
    happened = meanwhile(monkeypatch, takes_the_lock_like_a_background_loop)
    await _done(await deploy(client, RULE, rule), fleet)
    assert happened and len(calls) == 1


async def test_a_write_without_the_lock_in_between_costs_a_second_reading(client, respx_mock, monkeypatch):
    limit(monkeypatch, 8)
    fleet, ids, rule = await setup(client, respx_mock, RULE, count=2)
    calls = asked(monkeypatch)
    happened = meanwhile(monkeypatch, lambda: apply_on(ids[0]))
    await _done(await deploy(client, RULE, rule), fleet)
    assert happened and len(calls) == 2


async def test_a_write_that_was_already_under_way_and_ends_in_between_costs_a_second_reading(client, respx_mock, monkeypatch):
    limit(monkeypatch, 8)
    fleet, _ids, rule = await setup(client, respx_mock, RULE, count=2)
    elsewhere = Fleet(respx_mock, RULE, ["other"])
    other = (await _create_host(client, "other", elsewhere.base("other")))["id"]
    arrived, answer = asyncio.Event(), asyncio.Event()

    async def held(request):
        arrived.set()
        await answer.wait()

    elsewhere.hooks[("other", "apply")] = held
    under_way = asyncio.create_task(apply_on(other), context=contextvars.Context())
    await asyncio.wait_for(arrived.wait(), 5)

    async def ends():
        answer.set()
        await under_way

    calls = asked(monkeypatch)
    meanwhile(monkeypatch, ends)
    await _done(await deploy(client, RULE, rule), fleet)
    assert len(calls) == 2


async def test_a_second_reading_reads_all_firewalls_at_once(client, respx_mock, monkeypatch):
    limit(monkeypatch, 8)
    fleet, _ids, rule = await setup(client, respx_mock, RULE, count=3)
    second, reading, together = [], set(), asyncio.Event()

    def read(name):
        async def hook(request):
            if second and not together.is_set():
                reading.add(name)
                if len(reading) == 3:
                    together.set()
                try:
                    await asyncio.wait_for(together.wait(), 2)          # one after the other would never get three in here
                except TimeoutError:
                    pass
        return hook

    for name in fleet.names:
        fleet.hooks[(name, "read")] = read(name)

    async def other():
        await takes_the_lock()
        second.append(True)

    meanwhile(monkeypatch, other)
    await _done(await deploy(client, RULE, rule), fleet, count=3)
    assert together.is_set()


async def test_a_bulk_rollout_that_is_alone_asks_once(client, respx_mock, monkeypatch):
    limit(monkeypatch, 8)
    fleet, _ids, rule = await setup(client, respx_mock, RULE, count=2)
    token = (await client.get(f"/api/rules/{rule}/preview")).json()["token"]
    calls = asked(monkeypatch, "check_rules")
    response = await client.post("/api/rules/bulk/deploy", json={"items": [{"rule_id": str(rule), "preview_token": token}]})
    await _done(response, fleet)
    assert len(calls) == 1


async def test_a_sequence_that_cannot_be_read_counts_as_somebody_else(monkeypatch):
    async with write_lock.watching():
        assert await write_lock.nobody_else_wrote()
        real = write_lock._next

        async def broken():
            raise RuntimeError("no database")

        monkeypatch.setattr(write_lock, "_next", broken)
        await write_lock.record_write()
        monkeypatch.setattr(write_lock, "_next", real)
        assert not await write_lock.nobody_else_wrote()
    assert not await write_lock.nobody_else_wrote()          # no watch: never "alone"
