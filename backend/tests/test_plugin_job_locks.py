"""1.47 B-4: who may write a firewall while a plugin job does, and who may not.

The job holds its firewall (and the cluster of it) through the open HostOperation of its step, through the one-live-job-per-firewall rule and through the
advisory locks of the runner. Other work in the cluster blocks the job; the job blocks other work."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.database import SessionLocal
from app.models.fleet_job import FleetJob
from app.models.host import OpnsenseHost
from app.models.host_operation import HostOperation
from app.models.rollout import RolloutRun, RolloutRunHost
from app.services import fleet_job_runner as runner, host_maintenance_service as maintenance
from tests.plugin_job_support import FakeFirewall, draft, fresh_caches, job, make_host, run_until_idle, start, tick  # noqa: F401

A, B = "https://198.51.100.41", "https://198.51.100.42"


async def _open_operation(host_id: str, status="unknown", action="update") -> None:
    now = datetime.now(timezone.utc)
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
        db.add(HostOperation(host_id=host.id, host_name=host.name, actor="someone", action=action, status=status, started_at=now, expires_at=now, fingerprint="", snapshot={}))
        await db.commit()


@pytest.mark.asyncio
async def test_an_open_maintenance_action_of_the_partner_blocks_the_step_and_nothing_is_sent(client, respx_mock):
    a = FakeFirewall(respx_mock, A, available=["os-x"], role="BACKUP")
    b = FakeFirewall(respx_mock, B, available=["os-x"], role="MASTER")
    host_a, host_b = await make_host(client, "fw-a", A, "pair"), await make_host(client, "fw-b", B, "pair")
    created = await draft(client, "plugin_install", "os-x", [host_a])
    assert (await start(client, created["id"])).status_code == 200
    await _open_operation(host_b)                                    # an update of the partner is unclear: the pair is locked
    await run_until_idle()
    item = (await job(client, created["id"]))["items"][0]
    assert item["status"] == "blocked" and item["code"] == "plugin_host_busy" and item["params"]["what"] == "maintenance"
    assert a.writes == [] and b.writes == []


@pytest.mark.asyncio
async def test_the_preview_names_the_open_work_as_a_block_and_the_start_is_refused(client, respx_mock):
    FakeFirewall(respx_mock, A, available=["os-x"])
    host_a = await make_host(client, "fw-a", A)
    created = await draft(client, "plugin_install", "os-x", [host_a])
    await _open_operation(host_a)
    preview = (await client.get(f"/api/plugin-jobs/{created['id']}/preview")).json()
    assert [b["code"] for b in preview["blocks"]] == ["plugin_host_busy"] and preview["can_execute"] is False
    response = await start(client, created["id"])
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_an_active_firmware_rollout_in_the_cluster_blocks_the_step(client, respx_mock):
    a = FakeFirewall(respx_mock, A, available=["os-x"])
    host_a = await make_host(client, "fw-a", A)
    created = await draft(client, "plugin_install", "os-x", [host_a])
    assert (await start(client, created["id"])).status_code == 200
    async with SessionLocal() as db:
        run = RolloutRun(plan_name="p", action="update", status="wave_running", started_by="x", trigger="manual")
        db.add(run)
        await db.flush()
        db.add(RolloutRunHost(run_id=run.id, wave_index=0, host_id=uuid.UUID(host_a), host_name="fw-a", status="running"))
        await db.commit()
    await run_until_idle()
    item = (await job(client, created["id"]))["items"][0]
    assert item["status"] == "blocked" and item["params"]["what"] == "rollout" and a.writes == []


@pytest.mark.asyncio
async def test_a_second_job_on_the_same_firewall_is_refused_at_the_start(client, respx_mock):
    FakeFirewall(respx_mock, A, available=["os-x", "os-y"])
    host_a = await make_host(client, "fw-a", A)
    first = await draft(client, "plugin_install", "os-x", [host_a])
    second = await draft(client, "plugin_install", "os-y", [host_a])
    assert (await start(client, first["id"])).status_code == 200
    response = await start(client, second["id"])
    assert response.status_code == 409
    again = (await job(client, second["id"]))
    assert again["status"] == "draft"


@pytest.mark.asyncio
async def test_while_the_step_is_under_way_the_update_center_and_every_deploy_in_the_cluster_are_blocked(client, respx_mock):
    FakeFirewall(respx_mock, A, available=["os-x"], role="BACKUP")
    FakeFirewall(respx_mock, B, available=["os-x"], role="MASTER")
    host_a, host_b = await make_host(client, "fw-a", A, "pair"), await make_host(client, "fw-b", B, "pair")
    created = await draft(client, "plugin_install", "os-x", [host_a])
    assert (await start(client, created["id"])).status_code == 200
    for _ in range(6):
        await tick()
        if (await job(client, created["id"]))["items"][0]["phase"] == "sent":
            break
    async with SessionLocal() as db:
        a, b = await db.get(OpnsenseHost, uuid.UUID(host_a)), await db.get(OpnsenseHost, uuid.UUID(host_b))
        for host in (a, b):                                          # the partner too: the pair is one unit
            with pytest.raises(HTTPException) as caught:
                await maintenance.ensure_no_maintenance(db, [host])
            assert caught.value.status_code == 409
            blockers = await maintenance._shared_change_blockers(db, await maintenance.peers(db, host))
            assert any("Plugin-Installation auf fw-a" in text for text in blockers)


@pytest.mark.asyncio
async def test_the_firewall_of_a_running_step_cannot_be_deleted(client, respx_mock):
    FakeFirewall(respx_mock, A, available=["os-x"])
    host_a = await make_host(client, "fw-a", A)
    created = await draft(client, "plugin_install", "os-x", [host_a])
    assert (await start(client, created["id"])).status_code == 200
    for _ in range(6):
        await tick()
        if (await job(client, created["id"]))["items"][0]["phase"] == "sent":
            break
    response = await client.delete(f"/api/hosts/{host_a}", params={"confirm_name": "fw-a"})
    assert response.status_code == 409 and response.json()["detail"]["code"] == "PLUGIN_JOB_HOST_BUSY"
    await run_until_idle()
    assert (await client.delete(f"/api/hosts/{host_a}", params={"confirm_name": "fw-a"})).status_code in (200, 204)


@pytest.mark.asyncio
async def test_two_rounds_at_once_never_step_one_job_twice(client, respx_mock):
    import asyncio
    a = FakeFirewall(respx_mock, A, available=["os-x"])
    host_a = await make_host(client, "fw-a", A)
    created = await draft(client, "plugin_install", "os-x", [host_a])
    assert (await start(client, created["id"])).status_code == 200
    for _ in range(8):
        await asyncio.gather(tick(), tick(), tick())
    assert a.writes == ["install/os-x"]
    assert (await job(client, created["id"]))["items"][0]["status"] in ("done", "running", "verifying")


@pytest.mark.asyncio
async def test_a_held_step_lock_means_the_round_does_nothing_for_that_job(client, respx_mock):
    from app.services.deploy_lease import resource_lease
    a = FakeFirewall(respx_mock, A, available=["os-x"])
    host_a = await make_host(client, "fw-a", A)
    created = await draft(client, "plugin_install", "os-x", [host_a])
    assert (await start(client, created["id"])).status_code == 200
    before = len(a.calls)                                            # the start itself looked at the firewall (the fresh preview)
    async with resource_lease("fleet-job", uuid.UUID(created["id"])):
        await tick(3)
    assert a.calls[before:] == [] and a.writes == []
    async with resource_lease("fleet", uuid.UUID(host_a)):
        await tick(3)
    assert a.calls[before:] == [] and a.writes == []
    await run_until_idle()
    assert a.writes == ["install/os-x"]
