"""Firewall accounts and groups as central objects (1.47, B-2a): create, edit, the rules of names, the preview, the target check, the rollout, the confirmation, the
take-over of an account that exists, the way back, a delete, the adopt. Everything against the replica of a firewall (tests/fw_account_replica.py)."""
import json

import pytest
from httpx import AsyncClient

from app.services import fw_account_wire as wire
from app.services.fw_account_deploy_service import sweep_expired_fw_account_deployments, sweep_expired_fw_group_deployments
from app.database import SessionLocal
from tests.fw_account_marks import ED25519_KEY
from tests.fw_account_replica import MGMT
from tests.fw_account_support import account_body, deploy, expire_pending, group_body, mk_account, mk_group, preview_token, setup


# ── the central objects ───────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_create_group_and_account_and_list_them(client: AsyncClient, respx_mock):
    host, _ = await setup(client, respx_mock)
    group = await mk_group(client, [host["id"]])
    account = await mk_account(client, [host["id"]], group_ids=[group["id"]], privileges=["page-firewall-rules"], ssh_keys=[ED25519_KEY])
    assert group["workflow_state"] == "draft" and group["member_count"] == 0
    assert account["group_ids"] == [group["id"]] and account["workflow_state"] == "draft"
    key = account["ssh_keys"][0]
    assert key["type"] == "ed25519" and key["fingerprint"].startswith("SHA256:") and "AAAAC3" not in json.dumps(key)       # the fingerprint, never the key text
    assert [a["username"] for a in (await client.get("/api/fw-accounts")).json()] == ["jdoe"]
    assert (await client.get("/api/fw-groups")).json()[0]["member_count"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("over,field", [
    ({"username": "has space"}, "username"), ({"username": "x" * 33}, "username"), ({"username": "a/b"}, "username"), ({"email": "not-an-address"}, "email"),
    ({"shell": "bash"}, "shell"), ({"privileges": ["bad priv!"]}, "privileges"),
])
async def test_the_rules_of_names_and_values_refuse_with_a_code_and_never_echo_the_value(client: AsyncClient, respx_mock, over, field):
    host, _ = await setup(client, respx_mock)
    resp = await client.post("/api/fw-accounts", json=account_body(hosts=[host["id"]], **over))
    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "ACCOUNTS_INPUT_INVALID" and detail["params"] == {"field": field}


@pytest.mark.asyncio
async def test_names_are_unique_whatever_the_case(client: AsyncClient, respx_mock):
    host, _ = await setup(client, respx_mock)
    await mk_account(client, [host["id"]])
    again = await client.post("/api/fw-accounts", json=account_body(username="JDoe", hosts=[host["id"]]))
    assert again.status_code == 409 and again.json()["detail"]["code"] == "ACCOUNTS_NAME_EXISTS"
    await mk_group(client, [host["id"]])
    again = await client.post("/api/fw-groups", json=group_body(name="OPS", hosts=[host["id"]]))
    assert again.status_code == 409 and again.json()["detail"]["code"] == "ACCOUNTS_GROUP_NAME_EXISTS"


@pytest.mark.asyncio
async def test_a_private_key_is_refused_with_its_own_code_and_stored_nowhere(client: AsyncClient, respx_mock):
    host, _ = await setup(client, respx_mock)
    pasted = "-----BEGIN OPENSSH PRIVATE KEY-----\nPRIVATE-KEY-MARK-b2\n-----END OPENSSH PRIVATE KEY-----"
    resp = await client.post("/api/fw-accounts", json=account_body(hosts=[host["id"]], ssh_keys=[pasted]))
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "ACCOUNTS_SSH_PRIVATE_KEY_REJECTED"
    assert "PRIVATE-KEY-MARK-b2" not in resp.text
    bad = await client.post("/api/fw-accounts", json=account_body(hosts=[host["id"]], ssh_keys=["ssh-ed25519 !!!notbase64"]))
    assert bad.status_code == 422 and bad.json()["detail"]["code"] == "ACCOUNTS_SSH_KEY_INVALID"
    assert (await client.get("/api/fw-accounts")).json() == []


@pytest.mark.asyncio
async def test_edit_keeps_revisions_refuses_a_stale_editor_and_a_rename_of_a_deployed_account(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    edit = account_body(hosts=[host["id"]], full_name="Jane Doe")
    ok = await client.put(f"/api/fw-accounts/{account['id']}", json={**edit, "expected_updated_at": account["updated_at"]})
    assert ok.status_code == 200 and ok.json()["full_name"] == "Jane Doe"
    history = (await client.get(f"/api/fw-accounts/{account['id']}/revisions")).json()
    assert len(history) == 2 and {h["snapshot"]["full_name"] for h in history} == {"John Doe", "Jane Doe"}
    stale = await client.put(f"/api/fw-accounts/{account['id']}", json={**edit, "expected_updated_at": account["updated_at"]})
    assert stale.status_code == 409
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200
    await client.post(f"/api/fw-accounts/{account['id']}/confirm")
    now = (await client.get(f"/api/fw-accounts/{account['id']}")).json()
    rename = await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(username="other", hosts=[host["id"]]), "expected_updated_at": now["updated_at"]})
    assert rename.status_code == 422 and rename.json()["detail"]["params"] == {"field": "username"}


@pytest.mark.asyncio
async def test_a_group_in_use_cannot_be_deleted_and_an_object_on_a_firewall_neither(client: AsyncClient, respx_mock):
    host, _ = await setup(client, respx_mock)
    group = await mk_group(client, [host["id"]])
    await mk_account(client, [host["id"]], group_ids=[group["id"]])
    resp = await client.delete(f"/api/fw-groups/{group['id']}")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_GROUP_IN_USE" and resp.json()["detail"]["params"]["count"] == 1
    await mk_account(client, [host["id"]], username="second", group_ids=[group["id"]])
    resp = await client.delete(f"/api/fw-groups/{group['id']}")
    assert resp.json()["detail"]["params"]["count"] == 2                                  # the real number, not "1" (live test C, finding 9)
    ensure = await client.post(f"/api/fw-groups/{group['id']}/ensure", json={"wanted": "absent"})
    assert ensure.status_code == 409 and ensure.json()["detail"]["params"]["count"] == 2


# ── the rollout ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_group_then_account_roll_out_with_the_memberships_of_this_firewall(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    group = await mk_group(client, [host["id"]])
    account = await mk_account(client, [host["id"]], group_ids=[group["id"]], privileges=["page-firewall-rules"], ssh_keys=[ED25519_KEY], disabled=False)
    blocked = await client.get(f"/api/fw-accounts/{account['id']}/target-check")
    assert [b["code"] for b in blocked.json()["hosts"][0]["blocks"]] == ["accounts_group_not_on_host"]          # the group is not there yet
    refused = await deploy(client, "fw-accounts", account["id"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ACCOUNTS_BLOCKED"
    assert replica.writes() == []                                                                                  # nothing was written
    assert (await deploy(client, "fw-groups", group["id"])).status_code == 200
    assert (await client.post(f"/api/fw-groups/{group['id']}/confirm")).json()["deployments"][0]["status"] == "success"
    done = await deploy(client, "fw-accounts", account["id"])
    assert done.status_code == 200, done.text
    dep = done.json()["deployments"][0]
    assert dep["status"] == "pending" and dep["password_state"] == "scrambled" and dep["revert_deadline"]
    user = replica.users["jdoe"]
    assert replica.memberships_of(user) == ["ops"] and user["priv"] == "page-firewall-rules" and ED25519_KEY in user["%authorizedkeys"]
    add = [b for m, p, b in replica.calls if m == "POST" and p.endswith("/auth/user/add")][0]
    assert set(add["user"]) <= wire.SENT_USER | {"scrambled_password"} and add["user"]["scrambled_password"] == "1" and "password" not in add["user"]
    confirmed = await client.post(f"/api/fw-accounts/{account['id']}/confirm")
    assert confirmed.status_code == 200 and confirmed.json()["deployments"][0]["status"] == "success" and confirmed.json()["workflow_state"] == "synced"


@pytest.mark.asyncio
async def test_a_deploy_needs_the_token_of_the_preview_it_was_shown(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    none = await client.post(f"/api/fw-accounts/{account['id']}/deploy", json={})
    assert none.status_code == 422 and none.json()["detail"]["params"] == {"field": "preview_token"}
    wrong = await client.post(f"/api/fw-accounts/{account['id']}/deploy", json={"preview_token": "0" * 64})
    assert wrong.status_code == 409
    token = await preview_token(client, "fw-accounts", account["id"])
    edited = await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(hosts=[host["id"]], full_name="Changed"), "expected_updated_at": account["updated_at"]})
    assert edited.status_code == 200
    stale = await client.post(f"/api/fw-accounts/{account['id']}/deploy", json={"preview_token": token})
    assert stale.status_code == 409                                                                        # the draft changed since the preview
    assert replica.writes() == []


@pytest.mark.asyncio
async def test_a_same_named_account_is_taken_over_only_after_the_risk_is_acknowledged_and_the_way_back_restores_it(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    replica.add_user("sam", priv=["page-dashboard-all"], descr="Original name")
    account = await mk_account(client, [host["id"]], username="sam", full_name="Changed name", privileges=["page-firewall-rules"])
    check = (await client.get(f"/api/fw-accounts/{account['id']}/target-check")).json()["hosts"][0]
    assert check["takes_over"] and "accounts_will_take_over" in [r["code"] for r in check["risks"]]
    refused = await deploy(client, "fw-accounts", account["id"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ACCOUNTS_RISKS_NOT_ACKNOWLEDGED"
    assert replica.writes() == []
    assert (await deploy(client, "fw-accounts", account["id"], risks=["accounts_will_take_over"])).status_code == 200
    assert replica.users["sam"]["descr"] == "Changed name" and replica.users["sam"]["priv"] == "page-firewall-rules"
    await expire_pending()
    async with SessionLocal() as db:
        await sweep_expired_fw_account_deployments(db)
    assert replica.users["sam"]["descr"] == "Original name" and replica.users["sam"]["priv"] == "page-dashboard-all"       # restored, not deleted
    assert "sam" in replica.users


@pytest.mark.asyncio
async def test_an_unconfirmed_new_account_is_taken_back_by_the_sweeper(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200
    assert "jdoe" in replica.users
    await expire_pending()
    async with SessionLocal() as db:
        reverted = await sweep_expired_fw_account_deployments(db)
    assert len(reverted) == 1 and "jdoe" not in replica.users
    state = (await client.get(f"/api/fw-accounts/{account['id']}")).json()
    assert state["deployments"] == [] and state["workflow_state"] == "draft"          # a new account that was never confirmed leaves no trace on the firewall, nor a deployment row


@pytest.mark.asyncio
async def test_a_change_of_an_existing_account_sends_only_its_own_fields_and_is_confirmed_after_a_fresh_reading(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    await deploy(client, "fw-accounts", account["id"])
    await client.post(f"/api/fw-accounts/{account['id']}/confirm")
    current = (await client.get(f"/api/fw-accounts/{account['id']}")).json()
    edit = {**account_body(hosts=[host["id"]], full_name="John Q. Doe", disabled=True), "expected_updated_at": current["updated_at"]}
    assert (await client.put(f"/api/fw-accounts/{account['id']}", json=edit)).status_code == 200
    assert (await deploy(client, "fw-accounts", account["id"], risks=["accounts_disables"])).status_code == 200
    set_calls = [b for m, p, b in replica.calls if m == "POST" and "/auth/user/set/" in p]
    assert set_calls and all(set(c["user"]) <= wire.SENT_USER for c in set_calls) and "scrambled_password" not in set_calls[-1]["user"]
    assert replica.users["jdoe"]["disabled"] == "1"
    done = await client.post(f"/api/fw-accounts/{account['id']}/confirm")
    assert done.status_code == 200 and done.json()["deployments"][0]["status"] == "success"


@pytest.mark.asyncio
async def test_deleting_is_a_rollout_with_a_window_and_a_way_back_that_creates_the_account_without_a_password(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    await deploy(client, "fw-accounts", account["id"])
    await client.post(f"/api/fw-accounts/{account['id']}/confirm")
    assert (await client.delete(f"/api/fw-accounts/{account['id']}")).status_code == 409                    # still on a firewall
    current = (await client.get(f"/api/fw-accounts/{account['id']}")).json()
    gone = await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(hosts=[host["id"]], ensure="absent"), "expected_updated_at": current["updated_at"]})
    assert gone.status_code == 200
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 409                       # the risk of a deletion is to be acknowledged
    assert (await deploy(client, "fw-accounts", account["id"], risks=["accounts_deletes_lossy"])).status_code == 200
    assert "jdoe" not in replica.users
    await expire_pending()
    async with SessionLocal() as db:
        await sweep_expired_fw_account_deployments(db)
    assert "jdoe" in replica.users                                                                         # taken back
    back = (await client.get(f"/api/fw-accounts/{account['id']}")).json()["deployments"][0]
    assert back["password_state"] == "reset_required"
    add = [b for m, p, b in replica.calls if m == "POST" and p.endswith("/auth/user/add")][-1]
    assert add["user"]["scrambled_password"] == "1" and "password" not in add["user"]


@pytest.mark.asyncio
async def test_a_wave_deploys_only_the_chosen_firewalls_and_refuses_one_that_is_no_target(client: AsyncClient, respx_mock):
    one, r1 = await setup(client, respx_mock, "fw1", "https://fw1.test")
    two, r2 = await setup(client, respx_mock, "fw2", "https://fw2.test")
    account = await mk_account(client, [one["id"], two["id"]])
    bad = await client.get(f"/api/fw-accounts/{account['id']}/target-check", params={"host_ids": ["00000000-0000-0000-0000-000000000009"]})
    assert bad.status_code == 422 and bad.json()["detail"]["code"] == "ACCOUNTS_WAVE_HOSTS_INVALID"
    assert (await deploy(client, "fw-accounts", account["id"], host_ids=[one["id"]])).status_code == 200
    assert "jdoe" in r1.users and "jdoe" not in r2.users and r2.writes() == []
    # the token of the whole preview does not fit the wave
    other = await client.post(f"/api/fw-accounts/{account['id']}/deploy", json={"preview_token": await preview_token(client, "fw-accounts", account["id"]), "host_ids": [two["id"]]})
    assert other.status_code == 409


@pytest.mark.asyncio
async def test_old_firewalls_and_missing_rights_are_blocks_not_errors(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock, version_ok=False)
    account = await mk_account(client, [host["id"]])
    check = (await client.get(f"/api/fw-accounts/{account['id']}/target-check")).json()["hosts"][0]
    assert check["status"] == "blocked" and [b["code"] for b in check["blocks"]] == ["accounts_unsupported"]
    replica.unsupported, replica.forbidden = False, True
    check = (await client.get(f"/api/fw-accounts/{account['id']}/target-check")).json()["hosts"][0]
    assert [b["code"] for b in check["blocks"]] == ["accounts_forbidden"]
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 409


# ── the live view, the take-over, the fleet ──────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_live_view_is_reduced_and_marked_in_the_audit_without_names(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    resp = await client.get(f"/api/hosts/{host['id']}/accounts/live")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    names = {u["name"] for u in body["users"]}
    assert {"root", "kai", MGMT} <= names and body["management_account"] == MGMT
    assert all("password" not in u and "otp_seed" not in u and "apikeys" not in u for u in body["users"])
    audit = (await client.get("/api/audit", params={"kind": "fw_account"})).json()
    text = json.dumps(audit)
    assert "live.view" in text and "kai" not in text and MGMT not in text


@pytest.mark.asyncio
async def test_unmanaged_lists_what_can_and_cannot_be_taken_over_and_adopt_creates_records_only(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    replica.add_group("devs", priv=["page-dashboard-all"])
    listing = (await client.get("/api/fw-accounts/unmanaged", params={"host_id": host["id"]})).json()
    users = {u["name"]: u for u in listing["users"]}
    assert users["root"]["reasons"] == ["system_account"] and users[MGMT]["reasons"] == ["management_account"] and users["kai"]["adoptable"]
    assert {g["name"]: g["reasons"] for g in listing["groups"]}["admins"] == ["system_group"]
    before = len(replica.writes())
    group = await client.post("/api/fw-accounts/adopt", json={"host_id": host["id"], "kind": "group", "name": "devs"})
    assert group.status_code == 201 and group.json()["linked"] is False
    refused = await client.post("/api/fw-accounts/adopt", json={"host_id": host["id"], "kind": "user", "name": "root"})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "OBJECT_NOT_ADOPTABLE"
    result = (await client.post("/api/fw-accounts/adopt-all", json={"host_id": host["id"]})).json()
    assert [a["kind"] for a in result["adopted"]] == ["account"] and {s["reasons"][0] for s in result["skipped"]} == {"system_account", "management_account", "system_group"}
    assert len(replica.writes()) == before                                                                 # nothing was written to the firewall
    kai = [a for a in (await client.get("/api/fw-accounts")).json() if a["username"] == "kai"][0]
    assert kai["adopted_from_host_id"] == host["id"] and kai["deployments"][0]["status"] == "success" and kai["ssh_keys_managed"] is False
    again = (await client.get("/api/fw-accounts/unmanaged", params={"host_id": host["id"]})).json()
    assert "kai" not in {u["name"] for u in again["users"]}
    # RV30 (audit 7): a second adopt of what is managed already (a second click, a second tab) is a named 409, not a 500 from the unique constraint
    for kind, name in (("group", "devs"), ("user", "kai")):
        twice = await client.post("/api/fw-accounts/adopt", json={"host_id": host["id"], "kind": kind, "name": name})
        assert twice.status_code == 409 and twice.json()["detail"]["code"] == "ADOPT_ALREADY_MANAGED" and twice.json()["detail"]["params"]["name"] == name


@pytest.mark.asyncio
async def test_adopting_an_account_with_full_access_or_keys_needs_review_before_it_goes_elsewhere(client: AsyncClient, respx_mock):
    one, r1 = await setup(client, respx_mock, "fw1", "https://fw1.test")
    two, r2 = await setup(client, respx_mock, "fw2", "https://fw2.test")
    r1.add_user("pat", priv=["page-all"])
    assert (await client.post("/api/fw-accounts/adopt", json={"host_id": one["id"], "kind": "user", "name": "pat"})).status_code == 201
    pat = [a for a in (await client.get("/api/fw-accounts")).json() if a["username"] == "pat"][0]
    assert pat["needs_review"] is True
    current = pat
    edit = {**account_body(username="pat", hosts=[one["id"], two["id"]], privileges=["page-all"]), "expected_updated_at": current["updated_at"]}
    assert (await client.put(f"/api/fw-accounts/{pat['id']}", json=edit)).status_code == 200
    check = (await client.get(f"/api/fw-accounts/{pat['id']}/target-check", params={"host_ids": [two["id"]]})).json()["hosts"][0]
    assert "accounts_adopted_unreviewed" in [r["code"] for r in check["risks"]]


@pytest.mark.asyncio
async def test_the_fleet_shows_every_firewall_and_names_nobody_in_the_audit(client: AsyncClient, respx_mock):
    one, _ = await setup(client, respx_mock, "fw1", "https://fw1.test")
    two, r2 = await setup(client, respx_mock, "fw2", "https://fw2.test", forbidden=True)
    fleet = (await client.get("/api/fw-accounts/fleet")).json()
    assert {h["name"]: h["status"] for h in fleet["hosts"]} == {"fw1": "ok", "fw2": "forbidden"}
    by_name = {a["name"]: a for a in fleet["accounts"]}
    assert set(by_name["kai"]["hosts"]) == {one["id"]} and by_name["kai"]["hosts"][one["id"]]["full_access"] is False and by_name["root"]["hosts"][one["id"]]["system"] is True


@pytest.mark.asyncio
async def test_a_read_only_role_sees_the_accounts_but_not_the_email_address_or_the_note(client: AsyncClient, respx_mock):
    """live test E, finding 5: hosts.accounts is a reading right; the e-mail address and the note of a person need accounts.write."""
    from tests.test_api_tokens import _login
    host, replica = await setup(client, respx_mock)
    replica.add_user("lee", priv=["page-dashboard-all"], email="lee@example.com", comment="on call, phone 0000")
    account = await mk_account(client, [host["id"]], email="john@example.com", comment="the note")
    assert (await client.post("/api/users", json={"username": "ro-accounts", "password": "readonly-password-1", "role": "read_only"})).status_code == 201
    reader = await _login("ro-accounts", "readonly-password-1")
    try:
        live = await reader.get(f"/api/hosts/{host['id']}/accounts/live")
        assert live.status_code == 200 and live.json()["personal_hidden"] is True
        lee = next(u for u in live.json()["users"] if u["name"] == "lee")
        assert lee["email"] == "" and lee["comment"] == "" and lee["priv"] == ["page-dashboard-all"]               # who they are stays, the people behind them do not
        one = (await reader.get(f"/api/fw-accounts/{account['id']}")).json()
        assert one["email"] == "" and one["comment"] == "" and one["username"] == "jdoe" and one["personal_hidden"] is True
        assert all(a["email"] == "" for a in (await reader.get("/api/fw-accounts")).json())
        assert "john@example.com" not in (await reader.get(f"/api/fw-accounts/{account['id']}/revisions")).text
    finally:
        await reader.aclose()
    full = (await client.get(f"/api/hosts/{host['id']}/accounts/live")).json()                                      # an administrator sees everything
    assert full["personal_hidden"] is False and next(u for u in full["users"] if u["name"] == "lee")["email"] == "lee@example.com"
    assert (await client.get(f"/api/fw-accounts/{account['id']}")).json()["email"] == "john@example.com"


def test_group_ids_of_a_membership_change_are_named_by_the_groups_of_that_firewall():
    """RV39: the rollout review shows the group name, not the gid of the firewall (an id the firewall does not list stays as it is)."""
    from app.services.fw_account_deploy_service import _name_groups

    changes = [{"field": "group_memberships", "before": "1999", "after": "1999,2000,2001"}, {"field": "priv", "before": "", "after": "page-all"}, {"field": "descr", "before": "a", "after": "b"}]
    _name_groups(changes, [{"gid": "1999", "name": "admins"}, {"gid": "2000", "name": "ops"}, {"gid": "2002", "name": "broken", "malformed": True}])
    assert changes[0]["names"] == {"1999": "admins", "2000": "ops"}
    assert "names" not in changes[1] and "names" not in changes[2]
