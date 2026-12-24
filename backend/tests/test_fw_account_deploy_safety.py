"""The guard in the real rollout (1.47, B-2a): a change that would lock OPNexus or the last human administrator out of a firewall is refused BEFORE anything is
written, a confirmation re-reads the firewall, and a firewall that changed since the check is seen again right before the write."""
import pytest
from httpx import AsyncClient

from app.database import SessionLocal
from app.services import fw_account_wire as wire
from app.services.fw_account_deploy_service import sweep_expired_fw_account_deployments
from tests.fw_account_replica import MGMT
from tests.fw_account_support import account_body, deploy, expire_pending, mk_account, mk_group, setup


@pytest.mark.asyncio
async def test_taking_the_rights_from_the_management_account_is_blocked_and_nothing_is_written(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]], username=MGMT, privileges=["page-dashboard-all"])
    check = (await client.get(f"/api/fw-accounts/{account['id']}/target-check")).json()["hosts"][0]
    assert "accounts_mgmt_privileges_reduced" in [b["code"] for b in check["blocks"]] and check["status"] == "blocked"
    resp = await deploy(client, "fw-accounts", account["id"], risks=["accounts_will_take_over"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_BLOCKED"
    assert replica.writes() == []


@pytest.mark.asyncio
async def test_a_block_on_one_target_stops_the_rollout_to_all_of_them(client: AsyncClient, respx_mock):
    one, r1 = await setup(client, respx_mock, "fw1", "https://fw1.test")
    two, r2 = await setup(client, respx_mock, "fw2", "https://fw2.test", with_management=False)         # on fw2 OPNexus cannot be identified
    account = await mk_account(client, [one["id"], two["id"]])
    resp = await deploy(client, "fw-accounts", account["id"])
    assert resp.status_code == 409 and resp.json()["detail"]["params"]["hosts"] == ["fw2"]
    assert "accounts_mgmt_unidentified" in resp.json()["detail"]["params"]["codes"]
    assert r1.writes() == [] and r2.writes() == []


@pytest.mark.asyncio
async def test_disabling_or_deleting_the_management_account_and_the_root_account_is_blocked(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    disabled = await mk_account(client, [host["id"]], username=MGMT, privileges=["page-system-usermanager", "page-firewall-rules", "page-system-firmware"], disabled=True)
    check = (await client.get(f"/api/fw-accounts/{disabled['id']}/target-check")).json()["hosts"][0]
    assert "accounts_mgmt_disable" in [b["code"] for b in check["blocks"]]
    root = await mk_account(client, [host["id"]], username="root", ensure="absent")
    check = (await client.get(f"/api/fw-accounts/{root['id']}/target-check")).json()["hosts"][0]
    assert {b["code"] for b in check["blocks"]} & {"accounts_root_protected", "accounts_system_account"}
    assert replica.writes() == []


@pytest.mark.asyncio
async def test_a_protected_name_is_treated_like_the_management_account(client: AsyncClient, respx_mock, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "fw_accounts_protected", "kai")
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]], username="kai", ensure="absent")
    check = (await client.get(f"/api/fw-accounts/{account['id']}/target-check")).json()["hosts"][0]
    assert "accounts_mgmt_delete" in [b["code"] for b in check["blocks"]]
    # the deploy answers what the check says (it used to say "nothing to deploy" because the account is not deployed: live test C, finding 8)
    resp = await deploy(client, "fw-accounts", account["id"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_BLOCKED" and "accounts_mgmt_delete" in resp.json()["detail"]["params"]["codes"]
    assert replica.writes() == []


@pytest.mark.asyncio
async def test_a_firewall_that_changed_since_the_check_is_seen_again_right_before_the_write(client: AsyncClient, respx_mock):
    """The check says fine; then the group the account needs disappears from the firewall; the fresh reading before the write blocks it."""
    host, replica = await setup(client, respx_mock)
    group = await mk_group(client, [host["id"]])
    await deploy(client, "fw-groups", group["id"])
    await client.post(f"/api/fw-groups/{group['id']}/confirm")
    account = await mk_account(client, [host["id"]], group_ids=[group["id"]])
    assert (await client.get(f"/api/fw-accounts/{account['id']}/target-check")).json()["hosts"][0]["blocks"] == []
    del replica.groups["ops"]
    resp = await deploy(client, "fw-accounts", account["id"])
    assert resp.status_code == 409 and "accounts_group_not_on_host" in resp.json()["detail"]["params"]["codes"]
    assert "jdoe" not in replica.users


@pytest.mark.asyncio
async def test_a_confirmation_that_would_leave_the_firewall_without_its_management_rights_does_not_confirm_and_the_sweeper_takes_it_back(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    await deploy(client, "fw-accounts", account["id"])
    replica.users[MGMT]["priv"] = "page-dashboard-all"                         # something else removed the management rights meanwhile
    resp = await client.post(f"/api/fw-accounts/{account['id']}/confirm")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_CONFIRM_CHECK_FAILED"
    assert "management_rights" in resp.json()["detail"]["params"]["reasons"]["fw1"]
    assert (await client.get(f"/api/fw-accounts/{account['id']}")).json()["deployments"][0]["status"] == "pending"       # still open: the sweeper decides
    await expire_pending()
    async with SessionLocal() as db:
        await sweep_expired_fw_account_deployments(db)
    assert "jdoe" not in replica.users


@pytest.mark.asyncio
async def test_a_refusal_of_the_firewall_leaves_no_open_change(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    await deploy(client, "fw-accounts", account["id"])
    await client.post(f"/api/fw-accounts/{account['id']}/confirm")
    current = (await client.get(f"/api/fw-accounts/{account['id']}")).json()
    await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(hosts=[host["id"]], full_name="X"), "expected_updated_at": current["updated_at"]})
    replica.fail_set = True
    resp = await deploy(client, "fw-accounts", account["id"])
    assert resp.status_code == 200
    dep = resp.json()["deployments"][0]
    assert dep["status"] == "error" and dep["revert_deadline"] is None
    assert replica.users["jdoe"]["descr"] == "John Doe"


@pytest.mark.asyncio
async def test_the_secret_free_actions_scramble_the_password_remove_the_otp_and_revoke_a_key_but_never_the_key_of_opnexus(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    replica.add_user("lee", priv=["page-dashboard-all"], apikeys="LEEKEY1|hash", otp_seed="SEED")
    assert (await client.post("/api/fw-accounts/adopt", json={"host_id": host["id"], "kind": "user", "name": "lee"})).status_code == 201
    lee = [a for a in (await client.get("/api/fw-accounts")).json() if a["username"] == "lee"][0]
    assert lee["deployments"][0]["otp_state"] == "set"
    scramble = await client.post(f"/api/fw-accounts/{lee['id']}/scramble-password", json={"host_ids": [host["id"]]})
    assert scramble.status_code == 200 and scramble.json() == {"hosts": ["fw1"]}
    assert replica.users["lee"]["password"] == "HASH-OF-SCRAMBLED"
    sent = [b for m, p, b in replica.calls if m == "POST" and "/auth/user/set/" in p][-1]
    assert sent == {"user": {"name": "lee", "scrambled_password": "1"}}
    otp = await client.post(f"/api/fw-accounts/{lee['id']}/otp/remove", json={"host_ids": [host["id"]]})
    assert otp.status_code == 200 and replica.users["lee"]["otp_seed"] == ""
    keys = (await client.get(f"/api/fw-accounts/{lee['id']}/hosts/{host['id']}/api-keys")).json()
    assert [k["key_hint"] for k in keys["keys"]] == ["LEEKEY1"[-6:]] and "key" not in keys["keys"][0] and "secret" not in str(keys)
    assert "id" not in keys["keys"][0] and "LEEKEY1" not in str(keys) and "TEVFS0VZMQ" not in str(keys)            # the list never shows the whole public half (finding 4)
    revoked = await client.post(f"/api/fw-accounts/{lee['id']}/hosts/{host['id']}/api-keys/revoke", json={"key_ref": keys["keys"][0]["ref"]})
    assert revoked.status_code == 200 and replica.users["lee"]["apikeys"] == ""
    # the key OPNexus works with belongs to the management account: its own account is not tracked here, so adopt it and try
    mgmt_key = [k for k in replica.api_key_rows() if k["username"] == MGMT][0]
    refused = await client.post(f"/api/fw-accounts/{lee['id']}/hosts/{host['id']}/api-keys/revoke", json={"key_ref": wire.key_ref(host["id"], MGMT, mgmt_key["id"])})
    assert refused.status_code == 404                                                                    # not a key of this account
    assert any(u == MGMT for u in replica.users)


@pytest.mark.asyncio
async def test_an_action_on_a_firewall_without_the_account_is_refused(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    resp = await client.post(f"/api/fw-accounts/{account['id']}/scramble-password", json={"host_ids": [host["id"]]})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_NOT_DEPLOYED"
    assert replica.writes() == []
