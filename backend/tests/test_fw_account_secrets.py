"""No secret anywhere (1.47, B-2a): the replica firewall answers with a password hash, API key hashes, an OTP seed, a seed URI and a field a later OPNsense adds;
none of those markers may appear in any table, the audit trail, a log line or an answer. The schema has no column for a secret; a payload holds only what is sent."""
import json
import logging

import pytest
from httpx import AsyncClient

from app.database import Base
from app.services import fw_account_wire as wire
from app.services.fw_account_deploy_service import _build_payload
from tests.fw_account_marks import ALL_MARKS, ED25519_KEY, TYPED_PW_MARK
from tests.fw_account_support import deploy, dump_database, mk_account, mk_group, setup

SECRET_WORDS = ("password", "passwd", "secret", "hash", "otp_seed", "otp_uri", "apikey", "api_key", "token", "private")
ALLOWED = {"password_state", "password_set_at", "password_set_by"}          # the STATE of a password (never its value): who set it and when


def test_no_column_of_the_account_tables_can_hold_a_secret():
    tables = [t for t in Base.metadata.sorted_tables if t.name.startswith("fw_account") or t.name.startswith("fw_group")]
    assert len(tables) == 11
    bad = sorted(f"{t.name}.{c.name}" for t in tables for c in t.columns if any(w in c.name for w in SECRET_WORDS) and c.name not in ALLOWED)
    assert bad == []


def test_the_payload_of_an_account_holds_only_fields_that_may_be_sent():
    from app.models.fw_account import FwAccount
    account = FwAccount(username="jdoe", full_name="x", email="", comment="", disabled=False, expires=None, shell="", privileges=["page-all"], admin_group=False,
                        memberships_managed=True, ssh_keys_managed=True, ssh_keys=[ED25519_KEY], ensure="present")
    account.member_of = []
    assert set(_build_payload(account)) <= wire.SENT_USER


@pytest.mark.asyncio
async def test_no_marker_reaches_a_table_the_audit_trail_a_log_or_an_answer(client: AsyncClient, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    host, replica = await setup(client, respx_mock)
    replica.add_user("lee", priv=["page-dashboard-all"], apikeys="LEEKEY1|hash", otp_seed="SEED")
    answers = []

    async def keep(resp):
        answers.append(resp.text)
        return resp

    await keep(await client.get(f"/api/hosts/{host['id']}/accounts/live"))
    await keep(await client.get(f"/api/hosts/{host['id']}/accounts/privileges"))
    await keep(await client.get("/api/fw-accounts/unmanaged", params={"host_id": host["id"]}))
    await keep(await client.get("/api/fw-accounts/fleet"))
    await keep(await client.post("/api/fw-accounts/adopt-all", json={"host_id": host["id"]}))
    group = await mk_group(client, [host["id"]])
    account = await mk_account(client, [host["id"]], group_ids=[group["id"]], ssh_keys=[ED25519_KEY])
    await keep(await client.get(f"/api/fw-accounts/{account['id']}/target-check"))
    await keep(await deploy(client, "fw-groups", group["id"]))
    await client.post(f"/api/fw-groups/{group['id']}/confirm")
    await keep(await deploy(client, "fw-accounts", account["id"]))
    await keep(await client.post(f"/api/fw-accounts/{account['id']}/confirm"))
    lee = [a for a in (await client.get("/api/fw-accounts")).json() if a["username"] == "lee"][0]
    await keep(await client.get(f"/api/fw-accounts/{lee['id']}/hosts/{host['id']}/api-keys"))
    await keep(await client.post(f"/api/fw-accounts/{lee['id']}/otp/remove", json={"host_ids": [host["id"]]}))
    await keep(await client.post(f"/api/fw-accounts/{lee['id']}/scramble-password", json={"host_ids": [host["id"]]}))
    await keep(await client.get("/api/fw-accounts"))
    await keep(await client.get(f"/api/fw-accounts/{account['id']}/revisions"))
    audit = await client.get("/api/audit", params={"limit": 200})
    sinks = {"database": await dump_database(), "answers": "\n".join(answers), "audit": audit.text, "log": caplog.text}
    for name, text in sinks.items():
        for mark in ALL_MARKS:
            assert mark not in text, f"{mark} found in {name}"
        assert "HASH-OF-SCRAMBLED" not in text, name
    assert "LEEKEY1" not in sinks["database"] and "SEED" not in sinks["database"].replace("OTP-SEED", "")
    # the public key IS stored (it is no secret), the key hashes and the seed are not
    assert wire.parse_public_key(ED25519_KEY)["fingerprint"] in "".join(answers) and json.loads(sinks["audit"]) is not None


# ── the actions that carry a secret (1.47, B-2b/B-2c) ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_no_secret_of_the_secret_actions_reaches_a_table_the_audit_trail_a_log_or_an_answer_of_another_route(client: AsyncClient, respx_mock, caplog):
    """A password typed, a seed made, a key and its secret answered once, a firewall that repeats what it was sent, a ticket asked for and approved: afterwards the values
    are in NO table (also not the approval requests), no audit entry, no log line and no answer of any other route. Each is allowed in the answer of its own route only."""
    from tests.approval_support import set_mode
    from tests.fw_account_secret_support import PW, ask_ticket, deployer_client, new_key, new_otp, own, set_password
    from tests.fw_account_support import rolled_out
    caplog.set_level(logging.DEBUG)
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    own_secrets = {"answered": [], "own_passwords": [own(client), PW]}

    replica.echo = "validation"
    assert (await set_password(client, account, hosts)).status_code == 502                       # the firewall repeats the password in its refusal
    replica.echo = "500"
    lost = await new_otp(client, account, hosts)                                                 # ... and the seed: an answer that may mean "done" is no refusal, the seed is handed out once
    assert lost.status_code == 200 and lost.json()["hosts"][0]["status"] == "uncertain"
    own_secrets["answered"] += [lost.json()["seed"], lost.json()["uri"]]
    replica.echo = None
    assert (await set_password(client, account, hosts)).status_code == 200
    otp = (await new_otp(client, account, hosts)).json()
    keys = [(await new_key(client, account, hosts[0])).json() for _ in range(2)]
    own_secrets["answered"] += [otp["seed"], otp["uri"], *[k["secret"] for k in keys], *[k["key"] for k in keys]]

    await set_mode("all")                                                                        # the duty: the same actions through a ticket
    person = await deployer_client(client)
    try:
        asked = await ask_ticket(person, account, "password", hosts)
        assert (await client.post(f"/api/approvals/{asked.json()['id']}/approve", json={})).status_code == 200
        assert (await set_password(person, account, hosts)).status_code == 200
        await client.get("/api/approvals")
    finally:
        await person.aclose()
        await set_mode("off")

    answers = []
    for url in (f"/api/fw-accounts/{account['id']}", "/api/fw-accounts", f"/api/fw-accounts/{account['id']}/revisions", f"/api/fw-accounts/{account['id']}/target-check",
                f"/api/fw-accounts/{account['id']}/hosts/{hosts[0]['id']}/api-keys", f"/api/fw-accounts/{account['id']}/secret-tickets", "/api/fw-accounts/fleet",
                f"/api/hosts/{hosts[0]['id']}/accounts/live", "/api/approvals", "/api/audit?limit=500"):
        answers.append((await client.get(url)).text)
    sinks = {"database": await dump_database(), "answers": "\n".join(answers), "log": caplog.text}
    secrets_ = [TYPED_PW_MARK, *own_secrets["answered"], *own_secrets["own_passwords"], replica.users["jdoe"]["otp_seed"]]
    for name, text in sinks.items():
        for secret in secrets_:
            assert secret not in text, f"a secret was found in {name}"
        for mark in ALL_MARKS:
            assert mark not in text, f"{mark} found in {name}"
    assert len(replica.new_keys) == 2 and replica.users["jdoe"]["otp_seed"] == otp["seed"]       # and they DID reach the firewall


def test_a_secret_is_never_a_field_of_a_payload_of_the_audit_or_the_deployments():
    from app.models.fw_account import FwSecretTicket
    assert not {c.name for c in FwSecretTicket.__table__.columns} & {"password", "secret", "seed", "otp_seed", "api_key", "key"}
    assert not {"password", "otp_seed", "scrambled_password", "apikeys"} & wire.SENT_USER
