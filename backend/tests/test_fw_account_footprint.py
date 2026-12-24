"""Firewall accounts and groups (1.47, B-2a): the places every central object has to be known: host delete, device groups (guard and impact), the dashboard, the search, the
audit trail. Pattern: test_category_footprint.py. The names are personal data: dashboard entries and search hits need `hosts.accounts`."""
import uuid

import pytest

from tests.fw_account_support import deploy, mk_account, mk_group, setup
from tests.helpers import delete_host
from tests.test_dhcp_leases import _account


async def _role_client(client, permission_names):
    role = f"acct-{uuid.uuid4().hex[:8]}"
    assert (await client.post("/api/roles", json={"name": role, "permissions": permission_names})).status_code == 201
    return await _account(client, f"user-{uuid.uuid4().hex[:6]}", role)


@pytest.mark.asyncio
async def test_a_firewall_with_deployed_accounts_or_groups_cannot_be_deleted_until_they_are_released(client, respx_mock):
    host, _replica = await setup(client, respx_mock)
    group = await mk_group(client, [host["id"]])
    account = await mk_account(client, [host["id"]], group_ids=[group["id"]])
    assert (await deploy(client, "fw-groups", group["id"])).status_code == 200
    assert (await client.post(f"/api/fw-groups/{group['id']}/confirm")).status_code == 200
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200
    assert (await client.post(f"/api/fw-accounts/{account['id']}/confirm")).status_code == 200
    resp = await delete_host(client, host["id"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "HOST_HAT_NOCH_FIREWALL_KONTEN"
    for kind, obj in (("fw-accounts", account), ("fw-groups", group)):
        assert (await client.post(f"/api/{kind}/{obj['id']}/deployments/{host['id']}/release")).status_code == 204
    assert (await delete_host(client, host["id"])).status_code == 204


@pytest.mark.asyncio
async def test_a_device_group_that_accounts_still_target_cannot_be_deleted_and_the_impact_names_them(client, respx_mock):
    host, _replica = await setup(client, respx_mock)
    device_group = (await client.post("/api/groups", json={"name": "People hosts", "description": "", "host_ids": [host["id"]]})).json()
    account = await mk_account(client, [], target_group_ids=[device_group["id"]])
    assert account["effective_host_ids"] == [host["id"]]
    resp = await client.delete(f"/api/groups/{device_group['id']}")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "GRUPPE_WIRD_NOCH_VON_FIREWALL_KONTEN_VERWENDET"
    impact = (await client.post(f"/api/groups/{device_group['id']}/preview", json={"name": "People hosts", "description": "", "host_ids": []})).json()
    assert [(row["kind"], row["description"]) for row in impact["fw_accounts"]] == [("fw_account", "jdoe")]


@pytest.mark.asyncio
async def test_the_dashboard_lists_an_open_account_change_only_for_those_who_may_see_the_names(client, respx_mock):
    host, _replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200            # the confirmation window is open: a pending action
    pending = (await client.get("/api/dashboard")).json()["pending_actions"]
    entry = next(item for item in pending if item["kind"] == "fw_account")
    assert entry["entity_name"] == "jdoe" and entry["link"] == f"/accounts/{account['id']}" and entry["host_name"] == host["name"]

    reader = await _role_client(client, ["hosts.read"])
    try:
        body = await reader.get("/api/dashboard")
        assert body.status_code == 200 and "jdoe" not in body.text and not [i for i in body.json()["pending_actions"] if i["kind"] == "fw_account"]
    finally:
        await reader.aclose()
    holder = await _role_client(client, ["hosts.read", "hosts.accounts"])
    try:
        assert any(i["kind"] == "fw_account" for i in (await holder.get("/api/dashboard")).json()["pending_actions"])
    finally:
        await holder.aclose()


@pytest.mark.asyncio
async def test_the_search_finds_account_and_group_names_only_for_holders_of_hosts_accounts(client, respx_mock):
    host, _replica = await setup(client, respx_mock)
    group = await mk_group(client, [host["id"]], name="night-shift")
    account = await mk_account(client, [host["id"]], username="nightowl", full_name="Nora Night", comment="Private comment mark")
    hits = (await client.get("/api/search", params={"q": "night"})).json()
    accounts = [h for h in hits if h["category"] == "accounts"]
    assert {(h["title"], h["href"]) for h in accounts} == {("nightowl", f"/accounts/{account['id']}"), ("night-shift", "/accounts/groups")}, hits
    assert "Private comment mark" not in str(hits) and group["id"] in {h["id"] for h in accounts}

    reader = await _role_client(client, ["hosts.read"])
    try:
        response = await reader.get("/api/search", params={"q": "night"})
        assert response.status_code == 200 and "nightowl" not in response.text and "night-shift" not in response.text
    finally:
        await reader.aclose()
    holder = await _role_client(client, ["hosts.read", "hosts.accounts"])
    try:
        assert [h["title"] for h in (await holder.get("/api/search", params={"q": "nightowl"})).json() if h["category"] == "accounts"] == ["nightowl"]
    finally:
        await holder.aclose()


@pytest.mark.asyncio
async def test_the_audit_trail_knows_the_account_kind_and_names_the_account(client, respx_mock):
    host, _replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200
    events = (await client.get("/api/audit", params={"kind": "fw_account"})).json()
    items = events["items"] if isinstance(events, dict) else events
    assert items and all(e["kind"] == "fw_account" for e in items)
    assert {e["entity_name"] for e in items} - {None} == {"jdoe"}                  # the entry of the request itself carries the id only, like every other kind
