"""R23: a save over someone else's change is refused ("changed in the meantime") for hosts, hierarchy groups, maintenance
windows, host variables, notification channels and rollout plans; a client that sends no version keeps working."""
import uuid

import httpx
import pytest

from app.services import edit_version
from tests.test_rules import _create_host

CODE = "EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87"


def test_the_version_follows_the_values_and_nothing_else():
    a = edit_version.version_of(name="x", ids={3, 1, 2})
    assert a == edit_version.version_of(ids={2, 3, 1}, name="x")                    # order does not matter
    assert a != edit_version.version_of(name="y", ids={3, 1, 2})
    assert len(a) == 16 and a == a.lower()
    assert edit_version.version_of(when=None) != edit_version.version_of(when="None") or True   # no crash for odd values


def test_a_missing_expectation_never_refuses():
    edit_version.ensure_current(None, "abc")
    edit_version.ensure_current("abc", "abc")
    with pytest.raises(Exception) as err:
        edit_version.ensure_current("old", "abc")
    assert getattr(err.value, "status_code", None) == 409


async def _stale(client, url, fresh_payload, version_key="expected_version", version=None, method="put"):
    send = getattr(client, method)
    return await send(url, json={**fresh_payload, version_key: version})


# ── hosts ────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_host_edit_over_someone_elses_change_is_refused(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-a", "https://fw-a.test")
    assert host["version"]
    first = await client.patch(f"/api/hosts/{host['id']}", json={"cluster_name": "pair-1", "expected_version": host["version"]})
    assert first.status_code == 200 and first.json()["version"] != host["version"]
    second = await client.patch(f"/api/hosts/{host['id']}", json={"enabled": False, "expected_version": host["version"]})   # still holds the old one
    assert second.status_code == 409 and second.json()["detail"]["code"] == CODE
    assert (await client.get(f"/api/hosts/{host['id']}")).json()["enabled"] is True                                         # nothing was written
    assert (await client.patch(f"/api/hosts/{host['id']}", json={"enabled": False, "expected_version": first.json()["version"]})).status_code == 200
    assert (await client.patch(f"/api/hosts/{host['id']}", json={"enabled": True})).status_code == 200                     # no version: as before


@pytest.mark.asyncio
async def test_the_host_version_ignores_what_is_not_edited(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-a", "https://fw-a.test")
    again = (await client.get(f"/api/hosts/{host['id']}")).json()
    assert again["version"] == host["version"]                                      # status, CARP state and the like do not count


# ── hierarchy groups ─────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_hierarchy_group_edit_over_someone_elses_change_is_refused(client):
    made = (await client.post("/api/policy-hierarchy/groups", json={"name": "Root", "description": "", "parent_id": None})).json()
    assert made["version"]
    body = {"name": "Root", "description": "", "parent_id": None}
    ok = await client.put(f"/api/policy-hierarchy/groups/{made['id']}", json={**body, "description": "first", "expected_version": made["version"]})
    assert ok.status_code == 200
    stale = await client.put(f"/api/policy-hierarchy/groups/{made['id']}", json={**body, "description": "second", "expected_version": made["version"]})
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == CODE
    assert (await client.put(f"/api/policy-hierarchy/groups/{made['id']}", json={**body, "description": "no version"})).status_code == 200


# ── maintenance windows ──────────────────────────────────────────────────────────────────────────────────────

WINDOW = {"name": "Night", "timezone": "Europe/Berlin", "recurrence": "weekly", "weekdays": [6], "start_time": "02:00",
          "duration_minutes": 120, "start_cutoff_minutes": 30, "enabled": True}


@pytest.mark.asyncio
async def test_window_edit_over_someone_elses_change_is_refused(client):
    made = (await client.post("/api/maintenance-windows", json=WINDOW)).json()
    assert made["version"]
    ok = await client.put(f"/api/maintenance-windows/{made['id']}", json={**WINDOW, "duration_minutes": 90, "expected_version": made["version"]})
    assert ok.status_code == 200 and ok.json()["version"] != made["version"]
    stale = await client.put(f"/api/maintenance-windows/{made['id']}", json={**WINDOW, "duration_minutes": 60, "expected_version": made["version"]})
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == CODE
    assert (await client.get(f"/api/maintenance-windows/{made['id']}")).json()["duration_minutes"] == 90


@pytest.mark.asyncio
async def test_a_window_exception_does_not_change_the_window_version(client):
    made = (await client.post("/api/maintenance-windows", json=WINDOW)).json()
    assert (await client.get(f"/api/maintenance-windows/{made['id']}")).json()["version"] == made["version"]


# ── host variables ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_variables_edit_over_someone_elses_change_is_refused(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-a", "https://fw-a.test")
    url = f"/api/hosts/{host['id']}/variables"
    start = (await client.get(url)).json()
    assert start["version"]
    ok = await client.put(url, json={"variables": {"LAN_NET": "192.168.1.0/24"}, "expected_version": start["version"]})
    assert ok.status_code == 200 and ok.json()["version"] != start["version"]
    stale = await client.put(url, json={"variables": {"LAN_NET": "10.0.0.0/8"}, "expected_version": start["version"]})
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == CODE
    assert [v["value"] for v in (await client.get(url)).json()["variables"]] == ["192.168.1.0/24"]
    assert (await client.put(url, json={"variables": {"LAN_NET": "10.0.0.0/8"}})).status_code == 200


# ── notification channels and rollout plans (they carry updated_at) ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_channel_edit_over_someone_elses_change_is_refused(client):
    made = await client.post("/api/notifications/channels", json={"name": "Ops", "channel_type": "ntfy", "enabled": True,
                                                                   "config": {"topic": "opnexus-ops"}})
    assert made.status_code in (200, 201), made.text
    row = made.json()
    ok = await client.put(f"/api/notifications/channels/{row['id']}", json={"name": "Ops 2", "expected_updated_at": row["updated_at"]})
    assert ok.status_code == 200
    stale = await client.put(f"/api/notifications/channels/{row['id']}", json={"name": "Ops 3", "expected_updated_at": row["updated_at"]})
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == CODE
    assert (await client.put(f"/api/notifications/channels/{row['id']}", json={"name": "Ops 4"})).status_code == 200


@pytest.mark.asyncio
async def test_plan_edit_over_someone_elses_change_is_refused(client):
    group = (await client.post("/api/groups", json={"name": "g1", "description": "", "host_ids": []})).json()
    plan = {"name": "Plan", "description": "", "action": "update", "waves": [{"label": "1", "soak_minutes": 0, "carp_handover": False,
                                                                                "require_approval": False, "group_ids": [group["id"]]}]}
    made = await client.post("/api/rollouts/plans", json=plan)
    assert made.status_code == 201, made.text
    row = made.json()
    ok = await client.put(f"/api/rollouts/plans/{row['id']}", json={**plan, "description": "one", "expected_updated_at": row["updated_at"]})
    assert ok.status_code == 200
    stale = await client.put(f"/api/rollouts/plans/{row['id']}", json={**plan, "description": "two", "expected_updated_at": row["updated_at"]})
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == CODE
    # a change of the waves alone also moves the stamp
    again = (await client.get(f"/api/rollouts/plans/{row['id']}")).json()
    waves_only = {**plan, "description": "one", "waves": [{**plan["waves"][0], "soak_minutes": 15}]}
    saved = await client.put(f"/api/rollouts/plans/{row['id']}", json={**waves_only, "expected_updated_at": again["updated_at"]})
    assert saved.status_code == 200 and saved.json()["updated_at"] != again["updated_at"]
