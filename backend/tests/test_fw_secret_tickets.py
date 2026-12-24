"""The four-eyes duty and the secret actions of firewall accounts (1.47, B-2c): a password, an OTP seed and an API key are never an approved call (the answer would go to
the approver, or the secret would have to be stored). A person who may not roll out freely asks for a TICKET; an approver approves the request; the ticket belongs to the
person who asked, is valid for an hour, covers one action on the firewalls it names and is used up once. It holds no secret.

The person here has a role that holds ``accounts.deploy`` but not ``approvals.decide``: the case the duty is about (the built-in operator role never holds it)."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text, update

from app.database import SessionLocal
from app.models.approval import ApprovalRequest
from app.models.audit import AuditEvent
from app.models.fw_account import FwSecretTicket
from tests.approval_support import set_mode
from tests.fw_account_marks import TYPED_PW_MARK
from tests.fw_account_secret_support import ask_ticket, deployer_client, new_key, new_otp, secret_writes, set_password, tickets_of
from tests.fw_account_support import deploy, rolled_out
from tests.test_dhcp_leases import PW as PW_OWN


@pytest.fixture(autouse=True)
async def _duty_off_again():
    yield
    await set_mode("off")


async def _approved_ticket(client, person, account, action, hosts) -> dict:
    """The person asks, the admin approves: the ticket exists afterwards."""
    asked = await ask_ticket(person, account, action, hosts)
    assert asked.status_code == 201, asked.text
    done = await client.post(f"/api/approvals/{asked.json()['id']}/approve", json={"comment": "ok"})
    assert done.status_code == 200, done.text
    assert done.json()["request"]["status"] == "executed"
    return asked.json()


@pytest.mark.asyncio
async def test_while_the_duty_is_off_no_ticket_is_needed(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    person = await deployer_client(client)
    try:
        assert (await set_password(person, account, hosts)).status_code == 200
        assert (await new_otp(person, account, hosts)).status_code == 200
        assert (await new_key(person, account, hosts[0])).status_code == 200
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_under_the_duty_a_person_who_may_not_roll_out_freely_needs_a_ticket_and_nothing_is_written(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        for resp in (await set_password(person, account, hosts), await new_otp(person, account, hosts), await new_key(person, account, hosts[0])):
            assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET", resp.text
    finally:
        await person.aclose()
    assert secret_writes(replica) == [] and replica.new_keys == []


@pytest.mark.asyncio
async def test_asking_for_the_ticket_is_a_normal_request_that_an_approver_decides(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        direct = await person.post(f"/api/fw-accounts/{account['id']}/secret-tickets", json={"action": "password", "host_ids": [hosts[0]["id"]]})
        assert direct.status_code == 409 and direct.json()["detail"]["code"] == "APPROVAL_REQUIRED" and direct.json()["detail"]["params"]["can_request"] is True
        assert direct.json()["detail"]["params"]["route_key"] == "fw_accounts.secret_ticket" and direct.json()["detail"]["params"]["approval_area"] == "accounts"
        asked = await ask_ticket(person, account, "password", hosts)
        assert asked.status_code == 201, asked.text
        assert asked.json()["route_key"] == "fw_accounts.secret_ticket" and asked.json()["status"] == "open"
        assert await tickets_of(person, account) == []                                   # nothing yet: a request is not a ticket
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_the_ticket_belongs_to_the_person_who_asked_and_not_to_the_approver(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        await _approved_ticket(client, person, account, "password", hosts)
        mine = await tickets_of(person, account)
        assert len(mine) == 1 and mine[0]["action"] == "password" and mine[0]["host_ids"] == [hosts[0]["id"]]
        assert await tickets_of(client, account) == []                                    # the admin who approved holds none
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_with_the_ticket_the_person_sets_the_password_and_the_ticket_is_used_up(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        await _approved_ticket(client, person, account, "password", hosts)
        resp = await set_password(person, account, hosts)
        assert resp.status_code == 200, resp.text
        assert len(secret_writes(replica)) == 1
        assert await tickets_of(person, account) == []
        again = await set_password(person, account, hosts)
        assert again.status_code == 409 and again.json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET"
        assert len(secret_writes(replica)) == 1
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_a_ticket_covers_its_own_action_only(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        await _approved_ticket(client, person, account, "otp", hosts)
        for resp in (await set_password(person, account, hosts), await new_key(person, account, hosts[0])):
            assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET"
        assert len(await tickets_of(person, account)) == 1                                # still there
        assert (await new_otp(person, account, hosts)).status_code == 200
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_a_ticket_covers_the_firewalls_it_names_only(client, respx_mock):
    hosts, (first, second), account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    await set_mode("all")
    person = await deployer_client(client)
    try:
        await _approved_ticket(client, person, account, "password", hosts[:1])
        wider = await set_password(person, account, hosts)
        assert wider.status_code == 409 and wider.json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET"
        assert secret_writes(first) == [] and secret_writes(second) == []
        assert (await set_password(person, account, hosts[:1])).status_code == 200
        assert len(secret_writes(first)) == 1 and secret_writes(second) == []
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_a_ticket_for_two_firewalls_covers_one_of_them(client, respx_mock):
    hosts, (first, second), account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    await set_mode("all")
    person = await deployer_client(client)
    try:
        await _approved_ticket(client, person, account, "password", hosts)
        assert (await set_password(person, account, hosts[1:])).status_code == 200
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_an_old_ticket_is_no_ticket(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        made = await _approved_ticket(client, person, account, "password", hosts)
        async with SessionLocal() as db:
            await db.execute(update(FwSecretTicket).values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
            await db.commit()
        resp = await set_password(person, account, hosts)
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET" and secret_writes(replica) == []
        assert await tickets_of(person, account) == [] and made
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_the_ticket_of_somebody_else_is_of_no_use(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all")
    owner, other = await deployer_client(client), await deployer_client(client)
    try:
        await _approved_ticket(client, owner, account, "password", hosts)
        resp = await set_password(other, account, hosts)
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET" and secret_writes(replica) == []
        assert await tickets_of(other, account) == []                                     # and cannot see it
    finally:
        await owner.aclose()
        await other.aclose()


@pytest.mark.asyncio
async def test_a_ticket_that_led_to_nothing_can_be_used_again(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        await _approved_ticket(client, person, account, "password", hosts)
        replica.fail_set = True
        assert (await set_password(person, account, hosts)).status_code == 502          # no firewall took it
        assert len(await tickets_of(person, account)) == 1
        replica.fail_set = False
        assert (await set_password(person, account, hosts)).status_code == 200
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_a_refusal_before_anything_is_written_keeps_the_ticket(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        await _approved_ticket(client, person, account, "password", hosts)
        assert (await set_password(person, account, hosts, password="short")).status_code == 422
        assert len(await tickets_of(person, account)) == 1
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_an_approver_the_settings_free_needs_no_ticket(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all", applies_to="non_approvers")
    assert (await set_password(client, account, hosts)).status_code == 200                # the admin holds approvals.decide
    person = await deployer_client(client)
    try:
        assert (await set_password(person, account, hosts)).status_code == 409           # the person does not
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_an_approver_who_is_not_freed_needs_a_ticket_like_everybody(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all", allow_self_approval=True)
    refused = await set_password(client, account, hosts)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET"
    asked = await ask_ticket(client, account, "password", hosts)
    assert asked.status_code == 201, asked.text
    assert (await client.post(f"/api/approvals/{asked.json()['id']}/approve", json={})).status_code == 200
    assert (await set_password(client, account, hosts)).status_code == 200 and len(secret_writes(replica)) == 1


@pytest.mark.asyncio
async def test_an_area_that_is_not_under_the_duty_needs_no_ticket(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all", exempt_areas=["accounts"])
    person = await deployer_client(client)
    try:
        assert (await set_password(person, account, hosts)).status_code == 200
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_only_the_firewalls_that_need_an_approval_decide_whether_a_ticket_is_needed(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    await set_mode("selected", host_ids=[hosts[1]["id"]])
    person = await deployer_client(client)
    try:
        assert (await set_password(person, account, hosts[:1])).status_code == 200       # fw1 is free
        assert (await set_password(person, account, hosts)).status_code == 409           # fw2 is not, and the call reaches it
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_what_the_approver_sees_and_what_is_stored_has_no_secret_only_the_action_and_the_firewalls(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        asked = await ask_ticket(person, account, "api_key", hosts)
        assert asked.status_code == 201, asked.text
        shown = (await client.get(f"/api/approvals/{asked.json()['id']}")).json()
        async with SessionLocal() as db:
            row = await db.get(ApprovalRequest, uuid.UUID(asked.json()["id"]))
        assert row.call_body == {"action": "api_key", "host_ids": [hosts[0]["id"]]} and row.call_path.endswith("/secret-tickets")
        assert TYPED_PW_MARK not in str(shown) and "secret" not in str(row.call_body).replace("secret_ticket", "")
        assert shown["summary"] == {"code": "approvals.summary.fw_accounts.secret_ticket", "params": {"name": "jdoe", "action": "secret_ticket", "object": "api_key"}}
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_the_ticket_table_has_no_room_for_a_secret():
    from app.database import Base
    columns = {c.name for c in Base.metadata.tables["fw_secret_tickets"].columns}
    assert columns == {"id", "account_id", "action", "host_ids", "owner_id", "approval_id", "created_at", "expires_at", "used_at"}


@pytest.mark.asyncio
async def test_a_ticket_for_a_firewall_the_account_is_not_on_is_refused(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    other = await client.post("/api/hosts", json={"name": "fw9", "base_url": "https://fw9.test", "api_key": "k", "api_secret": "s", "verify_tls": False})
    assert other.status_code == 201, other.text
    resp = await client.post(f"/api/fw-accounts/{account['id']}/secret-tickets", json={"action": "password", "host_ids": [other.json()["id"]]})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_NOT_DEPLOYED"
    bad = await client.post(f"/api/fw-accounts/{account['id']}/secret-tickets", json={"action": "everything", "host_ids": [hosts[0]["id"]]})
    assert bad.status_code == 422


@pytest.mark.asyncio
async def test_the_ticket_goes_away_with_its_account(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    person = await deployer_client(client)
    try:
        await set_mode("all")
        await _approved_ticket(client, person, account, "password", hosts)
        async with SessionLocal() as db:
            assert (await db.scalar(select(text("count(*)")).select_from(FwSecretTicket))) == 1
            await db.execute(text("DELETE FROM fw_accounts WHERE id = :a"), {"a": account["id"]})
            await db.commit()
            assert (await db.scalar(select(text("count(*)")).select_from(FwSecretTicket))) == 0
    finally:
        await person.aclose()


# ── Review round: a ticket exists only from a verified approval ─────────────────────────────────────────────────────────────────────────────

async def _ticket_rows(account) -> list:
    async with SessionLocal() as db:
        return list((await db.scalars(select(FwSecretTicket).where(FwSecretTicket.account_id == uuid.UUID(account["id"])))).all())


@pytest.mark.asyncio
async def test_nobody_is_issued_a_ticket_who_needs_none(client, respx_mock):
    """M1: with the duty off, or for a caller the settings free, the route is refused: no row that nobody approved is ever made."""
    hosts, _, account = await rolled_out(client, respx_mock)
    body = {"action": "password", "host_ids": [hosts[0]["id"]]}
    off = await client.post(f"/api/fw-accounts/{account['id']}/secret-tickets", json=body)
    assert off.status_code == 409 and off.json()["detail"]["code"] == "ACCOUNTS_SECRET_TICKET_NOT_NEEDED", off.text
    await set_mode("all", applies_to="non_approvers")
    freed = await client.post(f"/api/fw-accounts/{account['id']}/secret-tickets", json=body)           # the admin holds approvals.decide: freed
    assert freed.status_code == 409 and freed.json()["detail"]["code"] == "ACCOUNTS_SECRET_TICKET_NOT_NEEDED"
    assert await _ticket_rows(account) == []


@pytest.mark.asyncio
async def test_a_ticket_that_nobody_approved_is_never_accepted_after_the_duty_is_switched_on(client, respx_mock):
    """M1: a row without an approval (made by hand, or by an older build) opens nothing."""
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    person = await deployer_client(client)
    try:
        who = (await person.get("/api/auth/me")).json()["username"]
        async with SessionLocal() as db:
            owner = await db.scalar(text("SELECT id FROM admin_users WHERE username = :u"), {"u": who})
            db.add(FwSecretTicket(account_id=uuid.UUID(account["id"]), action="password", host_ids=[hosts[0]["id"]], owner_id=owner, approval_id=None,
                                  created_at=datetime.now(timezone.utc), expires_at=datetime.now(timezone.utc) + timedelta(minutes=30)))
            await db.commit()
        await set_mode("all")
        resp = await set_password(person, account, hosts)
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET"
        assert secret_writes(replica) == []
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_an_approval_whose_requester_is_gone_issues_no_ticket_to_anybody(client, respx_mock):
    """L3: with a verified claim but nobody to give the ticket to, it is refused: never handed to the approver or the caller."""
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        asked = await ask_ticket(person, account, "password", hosts)
        assert asked.status_code == 201, asked.text
        async with SessionLocal() as db:
            await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(asked.json()["id"])).values(requested_by_id=None))
            await db.commit()
        await client.post(f"/api/approvals/{asked.json()['id']}/approve", json={"comment": "ok"})
        assert await _ticket_rows(account) == []
        assert await tickets_of(client, account) == [] and await tickets_of(person, account) == []
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_a_ticket_has_the_approval_it_came_from(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        asked = await _approved_ticket(client, person, account, "otp", hosts)
        (row,) = await _ticket_rows(account)
        assert row.approval_id is not None and str(row.approval_id) == asked["id"]
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_a_password_that_does_not_fit_costs_no_ticket(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        await _approved_ticket(client, person, account, "password", hosts)
        import json as _json
        raw = _json.dumps({"current_password": PW_OWN, "host_ids": [hosts[0]["id"]], "password": "\ud800" + "x" * 20})        # ensure_ascii: the lone surrogate goes as an escape
        bad = await person.post(f"/api/fw-accounts/{account['id']}/password", content=raw, headers={"content-type": "application/json"})
        assert bad.status_code == 422
        assert len(await tickets_of(person, account)) == 1                                  # still there
        assert (await set_password(person, account, hosts)).status_code == 200
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_a_key_answer_that_was_lost_keeps_the_ticket_used(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        await _approved_ticket(client, person, account, "api_key", hosts)
        replica.key_answer = "garbage"
        assert (await new_key(person, account, hosts[0])).status_code == 502
        assert await tickets_of(person, account) == []                                      # the key may exist: the permission is spent
    finally:
        await person.aclose()


# ── U1: a firewall that only receives its accounts by the HA sync is refused BEFORE a second person is asked ──────────────────────────────────

async def _sender_receiver(client, respx_mock):
    from tests.fw_account_support import deploy, mk_account, trust_tls
    from tests.test_ha_sync_service import _add, _hasync, _source, _to
    from tests.fw_account_replica import Replica
    sender_id = await _add(client, respx_mock, "fw-send", "https://192.0.2.71")
    receiver_id = await _add(client, respx_mock, "fw-recv", "https://192.0.2.72")
    sender, receiver = Replica(respx_mock, "https://192.0.2.71", api_key="k"), Replica(respx_mock, "https://192.0.2.72", api_key="k")
    _hasync(respx_mock, "https://192.0.2.71", _to(_source(users=True, rules=True), "https://192.0.2.72"))
    _hasync(respx_mock, "https://192.0.2.72", {"hasync": {"synchronizetoip": "", "syncitems": {}}})
    await trust_tls(sender_id, receiver_id)
    account = await mk_account(client, [sender_id, receiver_id])
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200
    assert (await client.post(f"/api/fw-accounts/{account['id']}/confirm")).status_code == 200
    return sender_id, receiver_id, account, receiver


@pytest.mark.asyncio
async def test_the_receiver_is_refused_with_its_own_reason_before_any_ticket_is_asked_for(client, respx_mock):
    sender_id, receiver_id, account, receiver = await _sender_receiver(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        for resp in (await set_password(person, account, [{"id": receiver_id}]), await new_otp(person, account, [{"id": receiver_id}]), await new_key(person, account, {"id": receiver_id})):
            assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_SECRET_ON_RECEIVER", resp.text      # not ACCOUNTS_SECRET_NEEDS_TICKET
            assert resp.json()["detail"]["params"]["source"] == "fw-send"
        # the sender itself still asks for a ticket (the duty is on)
        needs = await set_password(person, account, [{"id": sender_id}])
        assert needs.status_code == 409 and needs.json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET"
        # and nobody can even ask for a permission for the receiver: no request is filed
        asked = await ask_ticket(person, account, "password", [{"id": receiver_id}])
        assert asked.status_code == 409 and asked.json()["detail"]["code"] == "ACCOUNTS_SECRET_ON_RECEIVER", asked.text
    finally:
        await person.aclose()
    async with SessionLocal() as db:
        assert (await db.scalars(select(ApprovalRequest).where(ApprovalRequest.route_key == "fw_accounts.secret_ticket"))).all() == []
    assert secret_writes(receiver) == [] and receiver.new_keys == []


@pytest.mark.asyncio
async def test_scramble_remove_otp_and_revoke_key_on_the_receiver_are_refused_before_the_approval_question(client, respx_mock):
    """R1-2 (1.47 live re-test): like Set password / API key, the offboarding actions on a receiver answer ACCOUNTS_SECRET_ON_RECEIVER, not APPROVAL_REQUIRED,
    and no approval request can be filed for them."""
    sender_id, receiver_id, account, receiver = await _sender_receiver(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    base = f"/api/fw-accounts/{account['id']}"
    try:
        calls = [("POST", f"{base}/scramble-password", {"host_ids": [receiver_id]}, "scramble"),
                 ("POST", f"{base}/otp/remove", {"host_ids": [receiver_id]}, "otp_remove"),
                 ("POST", f"{base}/hosts/{receiver_id}/api-keys/revoke", {"key_ref": "x" * 20}, "key_revoke")]
        for method, path, body, action in calls:
            resp = await person.post(path, json=body)
            assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_SECRET_ON_RECEIVER", (path, resp.text)      # not APPROVAL_REQUIRED
            assert resp.json()["detail"]["params"] == {"host": "fw-recv", "source": "fw-send", "action": action}
            asked = await person.post("/api/approvals", json={"call": {"method": method, "path": path, "body": body}, "comment": "please"})
            assert asked.status_code == 409 and asked.json()["detail"]["code"] == "ACCOUNTS_SECRET_ON_RECEIVER", (path, asked.text)
        # the sender (and a pair written together) still asks for the approval
        needs = await person.post(f"{base}/scramble-password", json={"host_ids": [sender_id]})
        assert needs.status_code == 409 and needs.json()["detail"]["code"] == "APPROVAL_REQUIRED", needs.text
        both = await person.post(f"{base}/otp/remove", json={"host_ids": [sender_id, receiver_id]})
        assert both.status_code == 409 and both.json()["detail"]["code"] == "APPROVAL_REQUIRED", both.text
    finally:
        await person.aclose()
    async with SessionLocal() as db:
        assert (await db.scalars(select(ApprovalRequest))).all() == []
    assert secret_writes(receiver) == [] and receiver.new_keys == []


# ── U1: a call that waits for a second person is not a "rejected" call in the audit trail ────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_rollout_held_for_approval_is_recorded_as_waiting_not_as_rejected(client, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        held = await deploy(person, "fw-accounts", account["id"])
        assert held.status_code == 409 and held.json()["detail"]["code"] == "APPROVAL_REQUIRED", held.text
    finally:
        await person.aclose()
    async with SessionLocal() as db:
        steps = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "fw_account", AuditEvent.action == "deploy").order_by(AuditEvent.created_at))).all()
    assert [s.status for s in steps][-1] == "awaiting_approval" and "rejected" not in [s.status for s in steps]
    listed = (await client.get("/api/audit", params={"group": "operation"})).json()["items"]
    mine = next(o for o in listed if o["kind"] == "fw_account" and o["action"] == "deploy" and o["result"] in ("awaiting_approval", "rejected"))
    assert mine["result"] == "awaiting_approval"


# ── R1-3 / R1-5 (1.47 live re-test): audit wording of the secret-action tickets ────────────────────────────────────────────────────────────────

async def _audit_rows(**where):
    async with SessionLocal() as db:
        clauses = [getattr(AuditEvent, k) == v for k, v in where.items()]
        return (await db.scalars(select(AuditEvent).where(*clauses).order_by(AuditEvent.created_at))).all()


@pytest.mark.asyncio
async def test_opening_the_request_dialog_writes_no_permission_granted_row(client, respx_mock):
    """The interface calls the ticket route to learn that it needs an approval (409 APPROVAL_REQUIRED): a check, not a grant. No audit row for it."""
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        for _ in range(3):                                                          # the dialog was opened three times
            call = await person.post(f"/api/fw-accounts/{account['id']}/secret-tickets", json={"action": "password", "host_ids": [h["id"] for h in hosts]})
            assert call.status_code == 409 and call.json()["detail"]["code"] == "APPROVAL_REQUIRED"
        assert await _audit_rows(kind="fw_account", action="secret-tickets") == []
        assert await _audit_rows(kind="approval", action="required") == []          # S-D4: the neutral "Approval required - Refused" row of the gate is not written for the check either
        # the filed request is "Approval requested" (not a "create"), and the approved ticket is the one row that says "permission granted"
        asked = await ask_ticket(person, account, "password", hosts)
        assert asked.status_code == 201
        filed = await _audit_rows(kind="approval", action="approval_requested")
        assert [r.status for r in filed] == ["requested", "accepted"]
        assert await _audit_rows(kind="approval", action="required") == []          # sending the request writes exactly the "Approval requested" rows, nothing else
        assert await _audit_rows(kind="approval", action="create") == []
        assert (await client.post(f"/api/approvals/{asked.json()['id']}/approve", json={"comment": "ok"})).status_code == 200
        granted = await _audit_rows(kind="fw_account", action="secret-tickets")
        assert [r.status for r in granted] == ["requested", "accepted"]
        listed = (await client.get("/api/audit", params={"group": "operation"})).json()["items"]
        assert any(o["kind"] == "approval" and o["action"] == "approval_requested" for o in listed)
    finally:
        await person.aclose()


@pytest.mark.asyncio
async def test_a_secret_action_turned_away_by_a_rule_is_refused_not_rejected(client, respx_mock):
    """No ticket yet, or an HA receiver: nobody rejected anything, the entry says "refused"."""
    sender_id, receiver_id, account, _receiver = await _sender_receiver(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        assert (await set_password(person, account, [{"id": sender_id}])).json()["detail"]["code"] == "ACCOUNTS_SECRET_NEEDS_TICKET"
        assert (await set_password(person, account, [{"id": receiver_id}])).json()["detail"]["code"] == "ACCOUNTS_SECRET_ON_RECEIVER"
        assert (await new_otp(person, account, [{"id": receiver_id}])).json()["detail"]["code"] == "ACCOUNTS_SECRET_ON_RECEIVER"
        assert (await new_key(person, account, {"id": receiver_id})).json()["detail"]["code"] == "ACCOUNTS_SECRET_ON_RECEIVER"
    finally:
        await person.aclose()
    for action in ("password", "new", "api-keys"):
        rows = await _audit_rows(kind="fw_account", action=action)
        statuses = [r.status for r in rows if r.actor.startswith("deployer-")]
        assert statuses and "rejected" not in statuses and statuses.count("refused") >= 1, (action, statuses)


@pytest.mark.asyncio
async def test_other_gated_routes_still_write_the_approval_required_row(client, respx_mock):
    """Only the question of the secret-ticket route is quiet: a rollout that is turned away for want of an approval is still an event of the audit trail."""
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_mode("all")
    person = await deployer_client(client)
    try:
        held = await deploy(person, "fw-accounts", account["id"])
        assert held.status_code == 409 and held.json()["detail"]["code"] == "APPROVAL_REQUIRED"
    finally:
        await person.aclose()
    rows = await _audit_rows(kind="approval", action="required")
    assert [r.status for r in rows] == ["refused"] and rows[0].details["route_key"] == "fw_accounts.deploy"
