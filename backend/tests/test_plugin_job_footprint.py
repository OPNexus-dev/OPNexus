"""1.47 B-4: the places every new kind of work has to show up in (alarm, dashboard, search, audit, operation labels, jobs list)."""
import pytest

from app.services import fleet_job_runner as runner, host_maintenance_service as maintenance, notification_delivery, notification_i18n, notification_service
from app.schemas.notification import ProblemType
from tests.plugin_job_support import FakeFirewall, draft, fresh_caches, job, make_host, run_until_idle, start  # noqa: F401
from typing import get_args

A = "https://198.51.100.81"


async def _failed_job(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, available=["os-x"], effect="fails")
    host = await make_host(client, "fw-a", A)
    created = await draft(client, "plugin_install", "os-x", [host])
    assert (await start(client, created["id"])).status_code == 200
    await run_until_idle()
    return created["id"], host, fw


def test_the_new_problem_type_is_known_everywhere_it_has_to_be():
    assert "fleet_job_attention" in get_args(ProblemType)
    assert any(name == "fleet_job_attention" and flag == "maintenance_unknown_enabled" for name, flag, _ in notification_service._CHECKS)
    assert notification_delivery._LABELS["fleet_job_attention"] and notification_i18n.LABELS_EN["fleet_job_attention"]


def test_the_operations_of_the_plugin_jobs_have_names_for_the_update_center():
    for action in ("plugin_install", "plugin_remove", "plugin_lock", "plugin_unlock"):
        assert maintenance.OPERATION_LABELS[action].startswith("Plugin-")


@pytest.mark.asyncio
async def test_a_paused_job_raises_the_alarm_until_it_goes_on(client, respx_mock):
    from app.database import SessionLocal
    from app.services import notification_checks
    job_id, _, _ = await _failed_job(client, respx_mock)
    async with SessionLocal() as db:
        problems = await notification_checks.check_fleet_jobs(db)
    assert list(problems) == [job_id]
    assert problems[job_id]["host_names"] == ["fw-a"] and problems[job_id]["reason"] == "item_failed" and problems[job_id]["action"] == "plugin_install"
    assert (await client.post(f"/api/plugin-jobs/{job_id}/cancel")).status_code == 200
    await run_until_idle()
    async with SessionLocal() as db:
        assert await notification_checks.check_fleet_jobs(db) == {}


@pytest.mark.asyncio
async def test_the_dashboard_lists_the_paused_job_as_an_open_action(client, respx_mock):
    job_id, host, _ = await _failed_job(client, respx_mock)
    actions = (await client.get("/api/dashboard")).json()["pending_actions"]
    mine = [a for a in actions if a["kind"] == "fleet_job"]
    assert len(mine) == 1 and mine[0]["entity_name"] == "os-x" and mine[0]["host_name"] == "fw-a" and mine[0]["link"] == f"/plugins?tab=jobs&job={job_id}"


@pytest.mark.asyncio
async def test_the_dashboard_hides_it_from_a_role_without_the_maintenance_read_right(client, respx_mock):
    from app.database import SessionLocal
    from app.routers import dashboard
    await _failed_job(client, respx_mock)
    async with SessionLocal() as db:
        assert [a for a in await dashboard.collect_pending_actions(db, frozenset({"hosts.read"})) if a.kind == "fleet_job"] == []
        assert len([a for a in await dashboard.collect_pending_actions(db, frozenset({"maintenance.read"})) if a.kind == "fleet_job"]) == 1


@pytest.mark.asyncio
async def test_the_search_finds_a_job_by_the_plugin_name(client, respx_mock):
    job_id, _, _ = await _failed_job(client, respx_mock)
    hits = [h for h in (await client.get("/api/search", params={"q": "os-x"})).json() if h["category"] == "plugin-jobs"]
    assert len(hits) == 1 and hits[0]["id"] == job_id and hits[0]["title"] == "os-x" and hits[0]["href"].startswith("/plugins?tab=jobs")
    only = (await client.get("/api/search", params={"q": "os-x", "categories": "hosts"})).json()
    assert [h for h in only if h["category"] == "plugin-jobs"] == []


@pytest.mark.asyncio
async def test_the_audit_has_its_own_kind_and_names_the_plugin_and_the_firewall(client, respx_mock):
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models.audit import AuditEvent
    job_id, _, _ = await _failed_job(client, respx_mock)
    async with SessionLocal() as db:
        rows = list((await db.scalars(select(AuditEvent).where(AuditEvent.kind == "plugin_job"))).all())
    assert {"create", "start", "item", "pause"} <= {r.action for r in rows}
    item = next(r for r in rows if r.action == "item" and r.status == "failed")
    assert item.host_name == "fw-a" and item.entity_name == "os-x" and item.details["job_id"] == job_id and item.details["code"] == "core_outdated"


@pytest.mark.asyncio
async def test_cancel_resume_undo_and_delete_follow_the_state_of_the_job(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, available=["os-x"])
    host = await make_host(client, "fw-a", A)
    created = await draft(client, "plugin_install", "os-x", [host])
    jid = created["id"]
    assert (await client.post(f"/api/plugin-jobs/{jid}/resume")).status_code == 409           # a draft cannot be resumed
    assert (await client.post(f"/api/plugin-jobs/{jid}/undo")).status_code == 409             # nothing done yet
    assert (await start(client, jid)).status_code == 200
    assert (await client.delete(f"/api/plugin-jobs/{jid}")).status_code == 409                # only a draft can be deleted
    await run_until_idle()
    assert (await job(client, jid))["status"] == "done" and fw.installed("os-x")
    undo = await client.post(f"/api/plugin-jobs/{jid}/undo")
    assert undo.status_code == 201 and undo.json()["kind"] == "plugin_remove" and undo.json()["status"] == "draft" and undo.json()["undo_of"] == jid
    assert (await client.delete(f"/api/plugin-jobs/{undo.json()['id']}")).status_code == 204
    listing = (await client.get("/api/plugin-jobs")).json()["jobs"]
    assert [j["id"] for j in listing] == [jid]


@pytest.mark.asyncio
async def test_a_paused_job_is_resumed_after_the_cause_is_gone(client, respx_mock):
    job_id, host, fw = await _failed_job(client, respx_mock)
    view = await job(client, job_id)
    assert view["status"] == "paused" and view["items"][0]["status"] == "failed"
    # the operation of the failed step is closed ("cancelled"): the item may be queued again; the firewall works this time
    fw.effect = "works"
    resumed = await client.post(f"/api/plugin-jobs/{job_id}/resume")
    assert resumed.status_code == 200 and resumed.json()["status"] == "running"
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "done" and view["items"][0]["attempts"] == 1 and fw.installed("os-x")


@pytest.mark.asyncio
async def test_an_unclear_step_cannot_be_resumed_until_the_operation_is_closed(client, respx_mock):
    from tests.plugin_job_support import backdate, tick
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models.host_operation import HostOperation
    fw = FakeFirewall(respx_mock, A, available=["os-x"])
    host = await make_host(client, "fw-a", A)
    created = await draft(client, "plugin_install", "os-x", [host])
    assert (await start(client, created["id"])).status_code == 200
    for _ in range(8):
        await tick()
        if (await job(client, created["id"]))["items"][0]["phase"] == "verify":
            break
    fw.info_down = True
    await backdate(created["id"], phase_since_minutes=20)
    await tick(3)
    assert (await job(client, created["id"]))["items"][0]["status"] == "unclear"
    refused = await client.post(f"/api/plugin-jobs/{created['id']}/resume")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "PLUGIN_JOB_OPERATION_OPEN"
    async with SessionLocal() as db:
        op = (await db.scalars(select(HostOperation))).one()
        op.status = "cancelled"
        await db.commit()
    assert (await client.post(f"/api/plugin-jobs/{created['id']}/resume")).status_code == 200
