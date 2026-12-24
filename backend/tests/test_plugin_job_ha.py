"""1.47 B-4: pairs. BACKUP before MASTER, the pair stays together, a failure on the BACKUP keeps the MASTER untouched, an unknown role waits."""
from datetime import datetime, timedelta, timezone

import pytest

from tests.plugin_job_support import FakeFirewall, backdate, draft, fresh_caches, job, make_host, run_until_idle, start, tick  # noqa: F401

A, B = "https://198.51.100.43", "https://198.51.100.44"


def _post_hosts(respx_mock) -> list[str]:
    return [call.request.url.host for call in respx_mock.calls if call.request.method == "POST"]


async def _pair(client, respx_mock, a_role="BACKUP", b_role="MASTER", **fw):
    a = FakeFirewall(respx_mock, A, role=a_role, **fw)
    b = FakeFirewall(respx_mock, B, role=b_role, **fw)
    return a, b, await make_host(client, "fw-a", A, "pair"), await make_host(client, "fw-b", B, "pair")


@pytest.mark.asyncio
async def test_the_backup_is_written_first_whatever_order_the_person_named_them_in(client, respx_mock):
    a, b, host_a, host_b = await _pair(client, respx_mock, available=["os-x"])
    created = await draft(client, "plugin_install", "os-x", [host_b, host_a])
    names = [(i["host_name"], i["wave"]) for i in created["items"]]
    assert names == [("fw-a", 0), ("fw-b", 0)]                      # BACKUP first, one wave: a pair is never split
    assert (await start(client, created["id"])).status_code == 200
    await run_until_idle()
    assert (await job(client, created["id"]))["status"] == "done"
    assert _post_hosts(respx_mock) == ["198.51.100.43", "198.51.100.44"]


@pytest.mark.asyncio
async def test_the_roles_decide_not_the_names(client, respx_mock):
    a, b, host_a, host_b = await _pair(client, respx_mock, a_role="MASTER", b_role="BACKUP", available=["os-x"])
    created = await draft(client, "plugin_install", "os-x", [host_a, host_b])
    assert [i["host_name"] for i in created["items"]] == ["fw-b", "fw-a"]


@pytest.mark.asyncio
async def test_a_failure_on_the_backup_leaves_the_master_untouched(client, respx_mock):
    a, b, host_a, host_b = await _pair(client, respx_mock, available=["os-x"])
    a.effect = "fails"
    created = await draft(client, "plugin_install", "os-x", [host_a, host_b])
    assert (await start(client, created["id"])).status_code == 200
    await run_until_idle()
    view = await job(client, created["id"])
    assert view["status"] == "paused" and [i["status"] for i in view["items"]] == ["failed", "queued"]
    assert b.writes == [] and a.writes == ["install/os-x"]


@pytest.mark.asyncio
async def test_a_master_that_is_seen_before_its_backup_is_done_waits(client, respx_mock):
    """The order of the items is the plan; at the step the roles are read again: a MASTER whose partner item is still open waits for it."""
    a, b, host_a, host_b = await _pair(client, respx_mock, a_role="MASTER", b_role="BACKUP", available=["os-x"])
    created = await draft(client, "plugin_install", "os-x", [host_a, host_b])
    assert [i["host_name"] for i in created["items"]] == ["fw-b", "fw-a"]
    assert (await start(client, created["id"])).status_code == 200
    a.role, b.role = "BACKUP", "MASTER"                            # the pair switched roles after the plan: fw-b (first in line) is the MASTER now
    await tick(3)
    item = (await job(client, created["id"]))["items"][0]
    assert item["status"] == "waiting" and item["code"] is None and b.writes == []


@pytest.mark.asyncio
async def test_an_unknown_role_in_a_pair_waits_and_after_the_patience_blocks(client, respx_mock):
    a, b, host_a, host_b = await _pair(client, respx_mock, a_role=None, b_role=None, available=["os-x"])
    created = await draft(client, "plugin_install", "os-x", [host_a, host_b])
    assert (await start(client, created["id"])).status_code == 200
    await tick(3)
    view = await job(client, created["id"])
    assert view["items"][0]["status"] == "waiting" and a.writes == [] and b.writes == []
    await backdate(created["id"], result={"wait_since": (datetime.now(timezone.utc) - timedelta(minutes=11)).isoformat()})
    await tick(2)
    item = (await job(client, created["id"]))["items"][0]
    assert item["status"] == "blocked" and item["code"] == "role_unknown"


@pytest.mark.asyncio
async def test_one_node_of_a_pair_alone_is_allowed_with_the_warning_that_the_pair_will_differ(client, respx_mock):
    a, b, host_a, host_b = await _pair(client, respx_mock, available=["os-x"])
    preview = (await client.post("/api/plugin-jobs/preview", json={"kind": "plugin_install", "plugin": "os-x", "host_ids": [host_a]})).json()
    codes = [w["code"] for w in preview["warnings"]]
    assert "plugin_pair_will_differ" in codes and preview["can_execute"] is True
    warning = next(w for w in preview["warnings"] if w["code"] == "plugin_pair_will_differ")
    assert warning["params"] == {"host": "fw-a", "cluster": "pair", "partner": "fw-b"}


@pytest.mark.asyncio
async def test_both_nodes_in_the_plan_say_the_order_and_do_not_say_differ(client, respx_mock):
    a, b, host_a, host_b = await _pair(client, respx_mock, available=["os-x"])
    preview = (await client.post("/api/plugin-jobs/preview", json={"kind": "plugin_install", "plugin": "os-x", "host_ids": [host_a, host_b]})).json()
    ha = [w for w in preview["warnings"] if w["code"] == "plugin_ha_order"]
    assert len(ha) == 1 and ha[0]["params"] == {"cluster": "pair", "backup": "fw-a", "master": "fw-b"}
    assert not [w for w in preview["warnings"] if w["code"] == "plugin_pair_will_differ"]


@pytest.mark.asyncio
async def test_a_job_on_the_master_asks_for_the_acknowledgement_of_that(client, respx_mock):
    a, b, host_a, host_b = await _pair(client, respx_mock, available=["os-x"])
    preview = (await client.post("/api/plugin-jobs/preview", json={"kind": "plugin_install", "plugin": "os-x", "host_ids": [host_a, host_b]})).json()
    assert preview["acknowledge"] == ["plugin_on_master"] and [r["params"]["host"] for r in preview["risks"]] == ["fw-b"]
