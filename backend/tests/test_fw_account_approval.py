"""Firewall accounts and groups under the four-eyes duty (1.47, B-2a): what an approval of a roll-out, a removal, a password reset, a second-factor removal and the
revoking of an API key covers, who may ask, who may roll out, and that the area `accounts` can be taken out of the duty. The route-by-route matrix is in
test_approval_matrix.py; here the accounts-specific facts."""
import uuid

import pytest

from app.database import SessionLocal
from app.models.fw_account import FwAccountDeployment
from app.services import approval_fingerprints as fp
from app.services import approval_registry as registry
from tests.approval_support import load_object, set_mode
from tests.fw_account_support import account_body, mk_account, mk_group, setup
from tests.test_dhcp_leases import _account
from tests.test_rules import _create_host


async def _fingerprint(key, object_id, *, host=None, payload=None):
    async with SessionLocal() as db:
        route = registry.BY_KEY[key]
        obj = await load_object(key, object_id, db)
        return await fp.compute(route, db, obj, host=host, payload=payload)


async def _role_client(client, permission_names):
    role = f"acct-{uuid.uuid4().hex[:8]}"
    assert (await client.post("/api/roles", json={"name": role, "permissions": permission_names})).status_code == 201
    return await _account(client, f"user-{uuid.uuid4().hex[:6]}", role)


@pytest.mark.asyncio
async def test_the_fingerprint_of_a_roll_out_covers_the_draft_and_the_wave(client, respx_mock):
    first, _ = await setup(client, respx_mock)
    second = await _create_host(client, "fw2", "https://fw2.test")
    account = await mk_account(client, [first["id"], second["id"]])
    whole = await _fingerprint("fw_accounts.deploy", account["id"], payload={"preview_token": "0" * 64})
    assert whole == await _fingerprint("fw_accounts.deploy", account["id"], payload={"preview_token": "1" * 64})       # the token of the call is not part of it
    one = await _fingerprint("fw_accounts.deploy", account["id"], payload={"host_ids": [first["id"]]})
    other = await _fingerprint("fw_accounts.deploy", account["id"], payload={"host_ids": [second["id"]]})
    assert len({whole, one, other}) == 3                                       # another wave is another approval
    edited = await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(hosts=[first["id"], second["id"]]), "full_name": "Jane Doe",
                                                                          "expected_updated_at": account["updated_at"]})
    assert edited.status_code == 200, edited.text
    assert await _fingerprint("fw_accounts.deploy", account["id"], payload={}) != whole       # another draft is another approval


@pytest.mark.asyncio
async def test_the_fingerprint_of_a_key_revoke_names_the_key_and_the_firewall(client, respx_mock):
    host, _ = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    async with SessionLocal() as db:
        db.add(FwAccountDeployment(fw_account_id=uuid.UUID(account["id"]), host_id=uuid.UUID(host["id"]), status="success", opnsense_fw_account_uuid="u-1"))
        await db.commit()
    async with SessionLocal() as db:
        from app.models.host import OpnsenseHost
        host_row = await db.get(OpnsenseHost, uuid.UUID(host["id"]))
        a = await fp.compute(registry.BY_KEY["fw_accounts.key_revoke"], db, await load_object("fw_accounts.key_revoke", account["id"], db, host["id"]), host=host_row,
                             payload={"key_ref": "key-a"})
        b = await fp.compute(registry.BY_KEY["fw_accounts.key_revoke"], db, await load_object("fw_accounts.key_revoke", account["id"], db, host["id"]), host=host_row,
                             payload={"key_ref": "key-b"})
    assert a != b and len(a) == 64


@pytest.mark.asyncio
async def test_an_operator_may_prepare_drafts_but_not_roll_out_and_a_reader_may_not_even_prepare(client, respx_mock):
    host, _ = await setup(client, respx_mock)
    group = await mk_group(client, [host["id"]])
    account = await mk_account(client, [host["id"]])
    operator = await _role_client(client, ["hosts.read", "hosts.accounts", "accounts.write"])
    try:
        created = await operator.post("/api/fw-accounts", json=account_body(username="mia", hosts=[host["id"]]))
        assert created.status_code == 201, created.text
        for url, body in ((f"/api/fw-accounts/{account['id']}/deploy", {}), (f"/api/fw-groups/{group['id']}/deploy", {}),
                          (f"/api/fw-accounts/{account['id']}/scramble-password", {"host_ids": [host["id"]]}),
                          (f"/api/fw-accounts/{account['id']}/otp/remove", {"host_ids": [host["id"]]})):
            denied = await operator.post(url, json=body)
            assert denied.status_code == 403 and denied.json()["detail"]["params"]["permission"] == "accounts.deploy", (url, denied.text)
    finally:
        await operator.aclose()
    reader = await _role_client(client, ["hosts.read", "hosts.accounts"])
    try:
        denied = await reader.post("/api/fw-accounts", json=account_body(username="zed", hosts=[host["id"]]))
        assert denied.status_code == 403 and denied.json()["detail"]["params"]["permission"] == "accounts.write"
    finally:
        await reader.aclose()


@pytest.mark.asyncio
async def test_the_duty_stops_a_roll_out_until_approved_and_the_area_can_be_taken_out(client, respx_mock):
    host, replica = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    token = (await client.get(f"/api/fw-accounts/{account['id']}/preview")).json()["token"]
    await set_mode("all")
    before = len(replica.calls)
    refused = await client.post(f"/api/fw-accounts/{account['id']}/deploy", json={"preview_token": token})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "APPROVAL_REQUIRED"
    assert refused.json()["detail"]["params"]["approval_area"] == "accounts" and len(replica.calls) == before          # nothing was asked of the firewall
    await set_mode("all", exempt_areas=["accounts"])
    allowed = await client.post(f"/api/fw-accounts/{account['id']}/deploy", json={"preview_token": token})
    assert allowed.status_code == 200, allowed.text


@pytest.mark.asyncio
async def test_drafts_and_the_way_back_are_free_under_the_duty(client, respx_mock):
    host, _ = await setup(client, respx_mock)
    await set_mode("all")
    account = await mk_account(client, [host["id"]])                                                # a draft writes no firewall
    edited = await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(hosts=[host["id"]]), "full_name": "Jane Doe", "expected_updated_at": account["updated_at"]})
    assert edited.status_code == 200, edited.text
    assert (await client.delete(f"/api/fw-accounts/{account['id']}")).status_code == 204


@pytest.mark.asyncio
async def test_a_deviation_recorded_after_the_request_changes_the_fingerprint_so_the_approval_does_not_cover_the_new_write(client, respx_mock):
    """The preview token (part of the fingerprint) holds ``drift_fields``: a firewall that turns from "unchanged" to "update" because a reading found a hand change
    after the request was filed is a different approval."""
    from tests.fw_account_support import rolled_out
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    before = await _fingerprint("fw_accounts.deploy", account["id"], payload={})
    replica.users["jdoe"]["comment"] = "hand change"
    assert (await client.get(f"/api/fw-accounts/{account['id']}/target-check")).status_code == 200      # the reading records the deviation
    after = await _fingerprint("fw_accounts.deploy", account["id"], payload={})
    assert before != after
