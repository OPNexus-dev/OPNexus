"""Firewall accounts and the HA sync (1.47, B-2a): the item "Users and Groups" copies the accounts WITH their password hashes to the partner. A firewall that only
receives it is never written (the next sync would undo it), the sender warns that the partner gets the account too, and a roll-out that reaches both nodes of a pair is
allowed. Each node is its own replica (tests/fw_account_replica.py); the sync settings are the fixtures of the HA sync tests."""
import pytest

from tests.fw_account_replica import Replica
from tests.fw_account_support import deploy, mk_account
from tests.test_ha_sync_service import _add, _hasync, _source, _to

SENDER, RECEIVER = "https://192.0.2.71", "https://192.0.2.72"


async def _pair(client, respx_mock, *, users_synced=True, unreadable=False):
    """Two nodes of one pair, the first syncs to the second (users and groups ticked or not)."""
    sender_id = await _add(client, respx_mock, "fw-send", SENDER)
    receiver_id = await _add(client, respx_mock, "fw-recv", RECEIVER)
    sender, receiver = Replica(respx_mock, SENDER, api_key="k"), Replica(respx_mock, RECEIVER, api_key="k")
    status = 403 if unreadable else 200
    _hasync(respx_mock, SENDER, _to(_source(users=users_synced, rules=True), RECEIVER), status=status)
    _hasync(respx_mock, RECEIVER, {"hasync": {"synchronizetoip": "", "syncitems": {}}}, status=status)
    return sender_id, receiver_id, sender, receiver


async def _check(client, account_id, **params):
    resp = await client.get(f"/api/fw-accounts/{account_id}/target-check", params=params or None)
    assert resp.status_code == 200, resp.text
    return {c["host_name"]: c for c in resp.json()["hosts"]}


@pytest.mark.asyncio
async def test_a_firewall_that_only_receives_the_accounts_is_blocked_and_nothing_is_written(client, respx_mock):
    _sender_id, receiver_id, _sender, receiver = await _pair(client, respx_mock)
    account = await mk_account(client, [receiver_id])
    checks = await _check(client, account["id"])
    assert [b["code"] for b in checks["fw-recv"]["blocks"]] == ["accounts_ha_sync_receiver"]
    assert checks["fw-recv"]["blocks"][0]["params"]["source"] == "fw-send"
    refused = await deploy(client, "fw-accounts", account["id"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ACCOUNTS_BLOCKED"
    assert receiver.writes() == []


@pytest.mark.asyncio
async def test_the_sender_warns_that_the_partner_gets_the_account_too(client, respx_mock):
    sender_id, _receiver_id, sender, _receiver = await _pair(client, respx_mock)
    account = await mk_account(client, [sender_id])
    check = (await _check(client, account["id"]))["fw-send"]
    assert check["blocks"] == []
    warning = next(w for w in check["warnings"] if w["code"] == "accounts_sync_copies_to_partner")
    assert warning["params"]["receivers"] == "fw-recv"
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200
    assert "jdoe" in sender.users


@pytest.mark.asyncio
async def test_a_roll_out_that_names_both_nodes_does_not_block_the_receiver_and_does_not_warn_about_the_copy(client, respx_mock):
    sender_id, receiver_id, _sender, _receiver = await _pair(client, respx_mock)
    account = await mk_account(client, [sender_id, receiver_id])
    checks = await _check(client, account["id"])
    assert checks["fw-recv"]["blocks"] == []
    assert "accounts_sync_copies_to_partner" not in [w["code"] for w in checks["fw-send"]["warnings"]]


@pytest.mark.asyncio
async def test_a_wave_with_only_the_receiver_is_blocked_even_when_the_account_also_targets_the_sender(client, respx_mock):
    """Live test C2: the receiver is judged against the hosts of THIS roll-out (the wave), not against all targets of the account."""
    sender_id, receiver_id, _sender, receiver = await _pair(client, respx_mock)
    account = await mk_account(client, [sender_id, receiver_id])
    refused = await deploy(client, "fw-accounts", account["id"], host_ids=[receiver_id])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ACCOUNTS_BLOCKED"
    assert receiver.writes() == []


@pytest.mark.asyncio
async def test_without_users_in_the_sync_nothing_special_is_said(client, respx_mock):
    sender_id, receiver_id, _sender, _receiver = await _pair(client, respx_mock, users_synced=False)
    account = await mk_account(client, [sender_id, receiver_id])
    checks = await _check(client, account["id"])
    for check in checks.values():
        assert check["blocks"] == [] and not [w for w in check["warnings"] if w["code"].startswith("accounts_sync") or w["code"].startswith("accounts_ha_sync")]


@pytest.mark.asyncio
async def test_unreadable_sync_settings_are_a_warning_not_a_guess(client, respx_mock):
    _sender_id, receiver_id, _sender, _receiver = await _pair(client, respx_mock, unreadable=True)
    account = await mk_account(client, [receiver_id])
    check = (await _check(client, account["id"]))["fw-recv"]
    assert "accounts_ha_sync_unclear" in [w["code"] for w in check["warnings"]] and check["blocks"] == []
