"""The actions on a firewall account that carry a secret (1.47, B-2b): set a password, set up a second factor (OTP), create an API key. Against the replica of a
firewall (tests/fw_account_replica.py), which "hashes" a password it is sent and repeats a secret in a refusal when the test asks it to (the worst a firewall can do).

What these tests hold on to: who may (``accounts.deploy`` only, never a token, the person's own password asked again), what is checked before a firewall is touched (a
verified connection, the guard, the HA sync, the account must be there), what is answered (once, ``no-store``), and that the typed value goes to the firewall and nowhere else
(the marker search over every sink is in test_fw_account_secrets.py)."""
import logging
import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.main import app
from app.services import fw_account_wire as wire
from tests.fw_account_marks import APIKEY_SECRET_MARK, TYPED_PW, TYPED_PW_MARK
from tests.fw_account_replica import MGMT, Replica
from tests.fw_account_secret_support import new_key, new_otp, password_body, secret_writes, set_password
from tests.fw_account_support import mk_account, rolled_out, setup, trust_tls
from tests.test_dhcp_leases import _account
from tests.test_ha_sync_service import _add, _hasync, _source, _to

OWN_PASSWORD = settings.admin_password


async def deployments(client, account) -> dict:
    body = (await client.get(f"/api/fw-accounts/{account['id']}")).json()
    return {d["host_name"]: d for d in body["deployments"]}


# ── set a password ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_password_is_set_on_the_firewall_and_the_answer_holds_no_password(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    resp = await set_password(client, account, hosts)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"hosts": [{"host_id": hosts[0]["id"], "host_name": "fw1", "status": "ok"}]}
    assert replica.passwords["jdoe"] == TYPED_PW
    assert TYPED_PW_MARK not in resp.text and "password" not in resp.text.replace('"hosts"', "")
    assert resp.headers["cache-control"] == "no-store" and resp.headers["pragma"] == "no-cache"


@pytest.mark.asyncio
async def test_only_the_name_and_the_password_are_sent_and_the_rest_of_the_account_stays(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock, privileges=["page-firewall-rules"])
    assert (await set_password(client, account, hosts)).status_code == 200
    (call,) = secret_writes(replica)
    assert call[2] == {"user": {"name": "jdoe", "password": TYPED_PW}}                    # nothing else: no priv, no memberships, no keys, no scrambled_password
    assert replica.users["jdoe"]["priv"] == "page-firewall-rules"


@pytest.mark.asyncio
async def test_the_state_of_the_password_is_set_and_says_who_and_when_never_what(client: AsyncClient, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    assert (await deployments(client, account))["fw1"]["password_state"] == "scrambled"
    assert (await set_password(client, account, hosts)).status_code == 200
    dep = (await deployments(client, account))["fw1"]
    assert dep["password_state"] == "set" and dep["password_set_by"] == settings.admin_username and dep["password_set_at"]


@pytest.mark.asyncio
async def test_one_password_goes_to_every_chosen_firewall(client: AsyncClient, respx_mock):
    hosts, (first, second), account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    resp = await set_password(client, account, hosts)
    assert resp.status_code == 200 and [h["status"] for h in resp.json()["hosts"]] == ["ok", "ok"]
    assert first.passwords["jdoe"] == second.passwords["jdoe"] == TYPED_PW


@pytest.mark.asyncio
async def test_a_firewall_that_refuses_is_reported_and_the_other_one_has_the_password(client: AsyncClient, respx_mock):
    hosts, (first, second), account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    second.fail_set = True
    resp = await set_password(client, account, hosts)
    assert resp.status_code == 200, resp.text
    by_name = {h["host_name"]: h for h in resp.json()["hosts"]}
    assert by_name["fw1"]["status"] == "ok" and by_name["fw2"]["status"] == "failed" and by_name["fw2"]["reason"] == "refused"
    assert (await deployments(client, account))["fw1"]["password_state"] == "set" and (await deployments(client, account))["fw2"]["password_state"] == "scrambled"


@pytest.mark.asyncio
@pytest.mark.parametrize("echo", ["validation", "400", "500"])
async def test_a_firewall_that_repeats_the_password_in_its_refusal_is_not_repeated_by_opnexus(client: AsyncClient, respx_mock, caplog, echo):
    caplog.set_level(logging.DEBUG)
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.echo = echo
    resp = await set_password(client, account, hosts)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "ACCOUNTS_SECRET_FAILED"
    assert TYPED_PW_MARK not in resp.text and TYPED_PW_MARK not in caplog.text
    assert (await deployments(client, account))["fw1"]["password_state"] == "scrambled"


@pytest.mark.asyncio
@pytest.mark.parametrize("password,reason", [("Ab1!xyz", "short"), ("x" * 80, "long"), ("has a\ttab in it ok", "control"), ("my-jdoe-password-1", "name")])
async def test_a_password_that_breaks_a_rule_is_refused_before_anything_is_sent_and_is_not_echoed(client: AsyncClient, respx_mock, password, reason):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    before = len(replica.calls)
    resp = await set_password(client, account, hosts, password=password)
    assert resp.status_code == 422 and resp.json()["detail"] == {"code": "ACCOUNTS_PASSWORD_INVALID", "params": {"reason": reason}}
    assert password not in resp.text and len(replica.calls) == before


@pytest.mark.asyncio
async def test_a_validation_error_of_the_request_does_not_echo_the_password(client: AsyncClient, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    resp = await client.post(f"/api/fw-accounts/{account['id']}/password", json={"current_password": OWN_PASSWORD, "host_ids": [], "password": TYPED_PW})
    assert resp.status_code == 422 and TYPED_PW_MARK not in resp.text and OWN_PASSWORD not in resp.text


@pytest.mark.asyncio
async def test_the_password_of_the_management_account_may_be_set_the_api_key_is_not_touched(client: AsyncClient, respx_mock):
    hosts, (replica,), _ = await rolled_out(client, respx_mock)
    own = await mk_account(client, [hosts[0]["id"]], username=MGMT, privileges=["page-system-usermanager", "page-firewall-rules", "page-system-firmware"])
    from tests.fw_account_support import deploy
    assert (await deploy(client, "fw-accounts", own["id"], risks=["accounts_will_take_over"])).status_code == 200
    assert (await client.post(f"/api/fw-accounts/{own['id']}/confirm")).status_code == 200
    resp = await set_password(client, own, hosts)
    assert resp.status_code == 200, resp.text
    assert replica.api_key and replica.users[MGMT]["password"] == "HASH-OF-SET-PASSWORD"


# ── who may, and what is asked first ──────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_persons_own_password_is_asked_again_and_a_wrong_one_writes_nothing(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    resp = await set_password(client, account, hosts, current_password="not-my-password-at-all")
    assert resp.status_code == 401 and resp.json()["detail"]["code"] == "AKTUELLES_PASSWORT_IST_FALSCH"
    resp = await set_password(client, account, hosts, current_password="")
    assert resp.status_code == 401
    assert secret_writes(replica) == []


@pytest.mark.asyncio
async def test_guessing_the_persons_password_through_this_route_is_limited(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    codes = [(await set_password(client, account, hosts, current_password=f"guess-number-{n}-xx")).status_code for n in range(15)]
    assert 429 in codes
    assert (await set_password(client, account, hosts)).status_code == 429               # even the right one has to wait
    assert secret_writes(replica) == []


@pytest.mark.asyncio
async def test_no_token_may_run_a_secret_action_whatever_its_scope(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    for scope in ("read", "deploy", "admin"):
        made = await client.post("/api/tokens", json={"name": f"t-{scope}", "scope": scope, "current_password": OWN_PASSWORD})
        assert made.status_code == 201, made.text
        api = AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"Authorization": f"Bearer {made.json()['token']}"})
        try:
            for url, body in ((f"/api/fw-accounts/{account['id']}/password", password_body(hosts)),
                              (f"/api/fw-accounts/{account['id']}/otp/new", {"current_password": OWN_PASSWORD, "host_ids": [hosts[0]["id"]]}),
                              (f"/api/fw-accounts/{account['id']}/hosts/{hosts[0]['id']}/api-keys", {"current_password": OWN_PASSWORD})):
                denied = await api.post(url, json=body)
                assert denied.status_code == 403 and denied.json()["detail"]["code"] == "API_TOKEN_SCOPE_FORBIDDEN", (scope, url, denied.text)
        finally:
            await api.aclose()
    assert replica.writes() == [w for w in replica.writes() if w[1].startswith(("/auth/user/add", "/auth/group", "/auth/user/set"))]
    assert secret_writes(replica) == [] and replica.new_keys == []


async def _role_client(client, permission_names):
    role = f"sec-{uuid.uuid4().hex[:8]}"
    assert (await client.post("/api/roles", json={"name": role, "permissions": permission_names})).status_code == 201
    return await _account(client, f"user-{uuid.uuid4().hex[:6]}", role)


@pytest.mark.asyncio
async def test_without_accounts_deploy_there_is_no_secret_action_not_even_for_an_operator_who_may_prepare(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    operator = await _role_client(client, ["hosts.read", "hosts.accounts", "accounts.write"])
    try:
        for url, body in ((f"/api/fw-accounts/{account['id']}/password", password_body(hosts)),
                          (f"/api/fw-accounts/{account['id']}/otp/new", {"host_ids": [hosts[0]["id"]]}),
                          (f"/api/fw-accounts/{account['id']}/hosts/{hosts[0]['id']}/api-keys", {})):
            denied = await operator.post(url, json=body)
            assert denied.status_code == 403 and denied.json()["detail"]["params"]["permission"] == "accounts.deploy", (url, denied.text)
    finally:
        await operator.aclose()
    assert secret_writes(replica) == [] and replica.new_keys == []


@pytest.mark.asyncio
async def test_the_builtin_operator_role_never_holds_accounts_deploy():
    from app import permissions
    assert "accounts.deploy" not in permissions.builtin_permissions("operator", operators_may_deploy=True)


# ── what is checked before a firewall is touched ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_firewall_whose_certificate_is_not_checked_gets_no_secret_and_nothing_is_written(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock, trust=False)
    for resp in (await set_password(client, account, hosts), await new_otp(client, account, hosts), await new_key(client, account, hosts[0])):
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_BLOCKED", resp.text
        assert resp.json()["detail"]["params"]["codes"] == ["accounts_secret_needs_verified_tls"]
    assert secret_writes(replica) == [] and replica.new_keys == []


async def _set_tls(host_id: str, **values) -> None:
    from sqlalchemy import update
    from app.database import SessionLocal
    from app.models.host import OpnsenseHost
    async with SessionLocal() as db:
        await db.execute(update(OpnsenseHost).where(OpnsenseHost.id == uuid.UUID(host_id)).values(**values))
        await db.commit()


@pytest.mark.asyncio
async def test_a_pin_without_verification_is_not_a_checked_connection(client: AsyncClient, respx_mock):
    """H1: the client ignores a pin when ``verify_tls`` is off (``verify_argument`` answers False), so a stored pin alone must not unlock a secret."""
    from tests.fw_account_secret_support import self_signed_pem
    hosts, (replica,), account = await rolled_out(client, respx_mock, trust=False)
    await _set_tls(hosts[0]["id"], verify_tls=False, tls_ca_pem=self_signed_pem())
    for resp in (await set_password(client, account, hosts), await new_otp(client, account, hosts), await new_key(client, account, hosts[0])):
        assert resp.status_code == 409 and resp.json()["detail"]["params"]["codes"] == ["accounts_secret_needs_verified_tls"], resp.text
    assert secret_writes(replica) == [] and replica.new_keys == []


@pytest.mark.asyncio
async def test_a_pin_with_verification_on_counts_as_checked(client: AsyncClient, respx_mock):
    from tests.fw_account_secret_support import self_signed_pem
    hosts, (replica,), account = await rolled_out(client, respx_mock, trust=False)
    await _set_tls(hosts[0]["id"], verify_tls=True, tls_ca_pem=self_signed_pem())
    assert (await set_password(client, account, hosts)).status_code == 200


@pytest.mark.asyncio
async def test_a_pin_that_cannot_be_loaded_is_not_a_checked_connection(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock, trust=False)
    await _set_tls(hosts[0]["id"], verify_tls=True, tls_ca_pem="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
    resp = await set_password(client, account, hosts)
    assert resp.status_code == 409 and resp.json()["detail"]["params"]["codes"] == ["accounts_secret_needs_verified_tls"]
    assert secret_writes(replica) == []


@pytest.mark.asyncio
async def test_turning_the_verification_off_takes_the_pin_away_with_it(client: AsyncClient, respx_mock):
    """H1: a pin that does nothing must not stay behind looking like protection (the list showed a green shield for it)."""
    from tests.fw_account_secret_support import self_signed_pem
    host, _ = await setup(client, respx_mock)
    await _set_tls(host["id"], verify_tls=True, tls_ca_pem=self_signed_pem())
    assert (await client.get(f"/api/hosts/{host['id']}")).json()["tls_pinned"] is True
    resp = await client.patch(f"/api/hosts/{host['id']}", json={"verify_tls": False})
    assert resp.status_code == 200, resp.text
    shown = (await client.get(f"/api/hosts/{host['id']}")).json()
    assert shown["verify_tls"] is False and shown["tls_pinned"] is False and shown["tls_fingerprint"] is None


@pytest.mark.asyncio
async def test_a_host_that_is_left_as_stored_with_a_pin_and_no_verification_does_not_show_as_pinned(client: AsyncClient, respx_mock):
    from tests.fw_account_secret_support import self_signed_pem
    host, _ = await setup(client, respx_mock)
    await _set_tls(host["id"], verify_tls=False, tls_ca_pem=self_signed_pem())             # a row from before the fix
    assert (await client.get(f"/api/hosts/{host['id']}")).json()["tls_pinned"] is False


@pytest.mark.asyncio
async def test_a_secret_action_for_an_account_that_is_not_on_the_firewall_is_refused(client: AsyncClient, respx_mock):
    host, replica = await setup(client, respx_mock)
    await trust_tls(host["id"])
    draft = await mk_account(client, [host["id"]])
    for resp in (await set_password(client, draft, [host]), await new_otp(client, draft, [host]), await new_key(client, draft, host)):
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_NOT_DEPLOYED"
    assert secret_writes(replica) == []


@pytest.mark.asyncio
async def test_a_firewall_the_account_is_not_on_is_refused(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    other, _ = await setup(client, respx_mock, "fw9", "https://fw9.test")
    await trust_tls(other["id"])
    for resp in (await set_password(client, account, [other]), await new_otp(client, account, [other]), await new_key(client, account, other)):
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_NOT_DEPLOYED"


@pytest.mark.asyncio
async def test_an_account_that_was_removed_from_the_firewall_by_hand_is_not_written(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    del replica.users["jdoe"]
    resp = await set_password(client, account, hosts)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ACCOUNTS_NOT_DEPLOYED"
    assert secret_writes(replica) == []


@pytest.mark.asyncio
async def test_a_firewall_that_only_receives_its_accounts_by_the_ha_sync_is_not_written(client: AsyncClient, respx_mock):
    sender_id = await _add(client, respx_mock, "fw-send", "https://192.0.2.71")
    receiver_id = await _add(client, respx_mock, "fw-recv", "https://192.0.2.72")
    sender, receiver = Replica(respx_mock, "https://192.0.2.71", api_key="k"), Replica(respx_mock, "https://192.0.2.72", api_key="k")
    _hasync(respx_mock, "https://192.0.2.71", _to(_source(users=True, rules=True), "https://192.0.2.72"))
    _hasync(respx_mock, "https://192.0.2.72", {"hasync": {"synchronizetoip": "", "syncitems": {}}})
    await trust_tls(sender_id, receiver_id)
    from tests.fw_account_support import deploy
    account = await mk_account(client, [sender_id, receiver_id])
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200
    assert (await client.post(f"/api/fw-accounts/{account['id']}/confirm")).status_code == 200
    # the receiver alone: the sender is not among the chosen firewalls, so the next sync would undo it
    refused = await set_password(client, account, [receiver_id])
    # U1: the refusal names the real reason (the receiver is written by the sync of its source), not "it would cut off access"
    assert refused.status_code == 409 and refused.json()["detail"] == {"code": "ACCOUNTS_SECRET_ON_RECEIVER", "params": {"host": "fw-recv", "source": "fw-send", "action": "password"}}
    otp = await new_otp(client, account, [{"id": receiver_id}])
    assert otp.status_code == 409 and otp.json()["detail"]["code"] == "ACCOUNTS_SECRET_ON_RECEIVER" and otp.json()["detail"]["params"]["action"] == "otp"
    key = await new_key(client, account, {"id": receiver_id})
    assert key.status_code == 409 and key.json()["detail"] == {"code": "ACCOUNTS_SECRET_ON_RECEIVER", "params": {"host": "fw-recv", "source": "fw-send", "action": "api_key"}}
    assert secret_writes(receiver) == [] and receiver.new_keys == []
    # sender and receiver together: one password for both is fine; a key is made on the sender only
    both = await set_password(client, account, [sender_id, receiver_id])
    assert both.status_code == 200 and sender.passwords["jdoe"] == receiver.passwords["jdoe"]
    assert (await new_key(client, account, {"id": sender_id})).status_code == 200


# ── set up a second factor ────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_one_seed_goes_to_every_chosen_firewall_and_is_answered_once_with_the_uri(client: AsyncClient, respx_mock):
    hosts, (first, second), account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    resp = await new_otp(client, account, hosts, issuer="Acme Corp")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert wire.valid_otp_seed(body["seed"]) and first.users["jdoe"]["otp_seed"] == second.users["jdoe"]["otp_seed"] == body["seed"]
    assert body["uri"] == wire.otp_uri("jdoe", body["seed"], "Acme Corp")
    assert [h["status"] for h in body["hosts"]] == ["ok", "ok"] and resp.headers["cache-control"] == "no-store"
    assert {d["otp_state"] for d in (await deployments(client, account)).values()} == {"set"}


@pytest.mark.asyncio
async def test_each_new_seed_is_a_new_seed_and_replaces_the_old_one(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    first = (await new_otp(client, account, hosts)).json()["seed"]
    second = (await new_otp(client, account, hosts)).json()["seed"]
    assert first != second and replica.users["jdoe"]["otp_seed"] == second


@pytest.mark.asyncio
async def test_only_the_name_and_the_seed_are_sent(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    seed = (await new_otp(client, account, hosts)).json()["seed"]
    (call,) = secret_writes(replica)
    assert call[2] == {"user": {"name": "jdoe", "otp_seed": seed}}


@pytest.mark.asyncio
async def test_when_no_firewall_has_the_seed_none_is_answered(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.fail_set = True
    resp = await new_otp(client, account, hosts)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "ACCOUNTS_SECRET_FAILED" and "seed" not in resp.text
    assert (await deployments(client, account))["fw1"]["otp_state"] != "set"


@pytest.mark.asyncio
async def test_a_partly_failed_run_answers_with_the_seed_and_names_the_firewall_that_does_not_have_it(client: AsyncClient, respx_mock):
    hosts, (first, second), account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    second.fail_set = True
    resp = await new_otp(client, account, hosts)
    assert resp.status_code == 200 and {h["host_name"]: h["status"] for h in resp.json()["hosts"]} == {"fw1": "ok", "fw2": "failed"}
    assert first.users["jdoe"]["otp_seed"] == resp.json()["seed"]


@pytest.mark.asyncio
async def test_a_seed_refused_text_is_not_echoed(client: AsyncClient, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.echo = "400"
    resp = await new_otp(client, account, hosts)
    assert resp.status_code == 502
    sent = secret_writes(replica)[0][2]["user"]["otp_seed"]
    assert sent not in resp.text and sent not in caplog.text


@pytest.mark.asyncio
async def test_an_issuer_that_does_not_fit_is_refused(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    resp = await new_otp(client, account, hosts, issuer="a&b=c")
    assert resp.status_code == 422 and resp.json()["detail"]["params"] == {"field": "issuer"} and secret_writes(replica) == []


# ── create an API key ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_key_is_made_and_key_and_secret_are_answered_once(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    resp = await new_key(client, account, hosts[0])
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body) == {"host_id", "host_name", "key", "secret", "key_hint"}
    assert body["key"] == replica.new_keys[0][1] and body["secret"].startswith(APIKEY_SECRET_MARK) and body["key_hint"] == body["key"][-6:]
    assert resp.headers["cache-control"] == "no-store" and resp.headers["pragma"] == "no-cache"


@pytest.mark.asyncio
async def test_the_list_of_keys_shows_the_new_key_by_its_hint_and_never_the_secret(client: AsyncClient, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    made = (await new_key(client, account, hosts[0])).json()
    listing = await client.get(f"/api/fw-accounts/{account['id']}/hosts/{hosts[0]['id']}/api-keys")
    assert listing.status_code == 200 and [k["key_hint"] for k in listing.json()["keys"]] == [made["key_hint"]]
    assert made["secret"] not in listing.text and made["key"] not in listing.text


@pytest.mark.asyncio
async def test_a_key_that_is_not_made_answers_nothing_and_says_so(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.key_fails = True
    resp = await new_key(client, account, hosts[0])
    assert resp.status_code == 502 and resp.json()["detail"] == {"code": "ACCOUNTS_SECRET_FAILED", "params": {"host": "fw1", "ambiguous": False}}


@pytest.mark.asyncio
async def test_the_name_goes_to_the_firewall_in_the_path_encoded(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock, account="j.doe-1")
    assert (await new_key(client, account, hosts[0])).status_code == 200
    assert [c for c in replica.calls if c[1].startswith("/auth/user/addApiKey/")][0][1] == "/auth/user/addApiKey/j.doe-1"


@pytest.mark.asyncio
async def test_two_keys_are_two_keys(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    first, second = (await new_key(client, account, hosts[0])).json(), (await new_key(client, account, hosts[0])).json()
    assert first["key"] != second["key"] and first["secret"] != second["secret"] and len(replica.new_keys) == 2


# ── the audit trail says who, where and when - never what ─────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_audit_trail_names_the_action_the_firewall_and_the_person_but_no_value(client: AsyncClient, respx_mock):
    hosts, _, account = await rolled_out(client, respx_mock)
    await set_password(client, account, hosts)
    otp = (await new_otp(client, account, hosts)).json()
    made = (await new_key(client, account, hosts[0])).json()
    events = (await client.get("/api/audit", params={"limit": 200})).json()
    items = events["items"] if isinstance(events, dict) else events
    mine = {e["action"]: e for e in items if e["kind"] == "fw_account" and e["action"] in ("password_set", "otp_set", "api_key_created")}
    assert set(mine) == {"password_set", "otp_set", "api_key_created"}
    assert all(e["host_name"] == "fw1" and e["status"] == "ok" and e["entity_name"] == "jdoe" for e in mine.values())
    assert mine["api_key_created"]["details"]["key_hint"] == made["key_hint"]
    text = str(items)
    for value in (TYPED_PW_MARK, otp["seed"], made["secret"], made["key"], otp["uri"]):
        assert value not in text


# ── Review round: ambiguous outcomes, the unknown HA role, text that is no text ─────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("answer", ["garbage", "empty", "short", "shape"])
async def test_an_api_key_answer_that_cannot_be_used_is_ambiguous_and_costs_the_ticket(client: AsyncClient, respx_mock, answer):
    """L1: the firewall may have made the key whose secret nobody saw: that is neither "refused" nor a reason to give the permission back."""
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.key_answer = answer
    resp = await new_key(client, account, hosts[0])
    assert resp.status_code == 502 and resp.json()["detail"] == {"code": "ACCOUNTS_SECRET_FAILED", "params": {"host": "fw1", "ambiguous": True}}, resp.text
    assert APIKEY_SECRET_MARK not in resp.text
    audit = (await client.get("/api/audit", params={"limit": 50})).text
    assert '"ambiguous"' in audit


@pytest.mark.asyncio
async def test_a_plain_refusal_of_the_key_stays_a_refusal(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.key_fails = True
    assert (await new_key(client, account, hosts[0])).json()["detail"]["params"]["ambiguous"] is False


@pytest.mark.asyncio
async def test_a_seed_that_may_have_been_written_is_still_answered_once_and_the_host_is_uncertain(client: AsyncClient, respx_mock):
    """M2: a lost answer, a server error: the seed may be on the firewall and nobody else has it."""
    hosts, (first, second), account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    second.set_ambiguous = True
    resp = await new_otp(client, account, hosts)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert {h["host_name"]: h["status"] for h in body["hosts"]} == {"fw1": "ok", "fw2": "uncertain"} and body["seed"] and body["uri"].startswith("otpauth://")
    assert first.users["jdoe"]["otp_seed"] == body["seed"]
    assert (await deployments(client, account))["fw2"]["otp_state"] != "set"          # what OPNexus does not know it does not claim


@pytest.mark.asyncio
async def test_when_the_only_firewall_is_uncertain_the_seed_is_still_answered(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.set_ambiguous = True
    resp = await new_otp(client, account, hosts)
    assert resp.status_code == 200 and resp.json()["hosts"][0]["status"] == "uncertain" and resp.json()["seed"]


@pytest.mark.asyncio
async def test_a_password_that_may_have_been_written_is_reported_failed_with_the_reason_ambiguous(client: AsyncClient, respx_mock):
    hosts, (first, second), account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    second.set_ambiguous = True
    resp = await set_password(client, account, hosts)
    assert resp.status_code == 200
    assert {h["host_name"]: (h["status"], h.get("reason")) for h in resp.json()["hosts"]} == {"fw1": ("ok", None), "fw2": ("failed", "ambiguous")}


@pytest.mark.asyncio
async def test_an_unexpected_error_after_the_write_does_not_lose_the_seed(client: AsyncClient, respx_mock, monkeypatch):
    """M2: the write went out; whatever breaks afterwards (here the book-keeping), the person is owed the seed."""
    from app.services import fw_account_secret_service as svc

    async def broken(*a, **k):
        raise RuntimeError("database is gone")
    monkeypatch.setattr(svc, "_save_state", broken)
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    resp = await new_otp(client, account, hosts)
    assert resp.status_code == 200, resp.text
    assert resp.json()["hosts"][0]["status"] == "uncertain" and resp.json()["seed"] == replica.users["jdoe"]["otp_seed"]


@pytest.mark.asyncio
async def test_an_error_in_the_write_itself_is_uncertain_not_a_500(client: AsyncClient, respx_mock, monkeypatch):
    from app.services import opnsense_client

    async def broken(*a, **k):
        raise RuntimeError("something nobody planned for")
    monkeypatch.setattr(opnsense_client, "set_fw_user_otp_seed", broken)
    hosts, _, account = await rolled_out(client, respx_mock)
    resp = await new_otp(client, account, hosts)
    assert resp.status_code == 200 and resp.json()["hosts"][0]["status"] == "uncertain"


async def _unknown_role_pair(client, respx_mock):
    """Two firewalls of one cluster whose HA sync cannot be read: the role of fw-u1 is "unknown"."""
    first = await _add(client, respx_mock, "fw-u1", "https://192.0.2.81")
    await _add(client, respx_mock, "fw-u2", "https://192.0.2.82")
    Replica(respx_mock, "https://192.0.2.81", api_key="k")
    _hasync(respx_mock, "https://192.0.2.81", {"hasync": {"synchronizetoip": "", "syncitems": {}}})
    _hasync(respx_mock, "https://192.0.2.82", {}, status=500)
    await trust_tls(first)
    from tests.fw_account_support import deploy
    account = await mk_account(client, [first])
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200
    assert (await client.post(f"/api/fw-accounts/{account['id']}/confirm")).status_code == 200
    return first, account


@pytest.mark.asyncio
async def test_an_api_key_is_never_made_where_the_role_of_the_ha_sync_is_unknown(client: AsyncClient, respx_mock):
    """L2: a key made on a receiver is lost at the next sync: unknown is treated like a receiver, and no acknowledgement helps."""
    first, account = await _unknown_role_pair(client, respx_mock)
    resp = await new_key(client, account, {"id": first})
    assert resp.status_code == 409 and resp.json()["detail"]["params"]["codes"] == ["accounts_apikey_ha_unclear"], resp.text
    again = await new_key(client, account, {"id": first}, acknowledged_risks=["accounts_secret_ha_unclear"])
    assert again.status_code == 409 and again.json()["detail"]["params"]["codes"] == ["accounts_apikey_ha_unclear"]


@pytest.mark.asyncio
async def test_a_password_or_seed_where_the_role_is_unknown_needs_the_person_to_say_so(client: AsyncClient, respx_mock):
    first, account = await _unknown_role_pair(client, respx_mock)
    for make in (set_password, new_otp):
        refused = await make(client, account, [{"id": first}])
        assert refused.status_code == 409 and refused.json()["detail"] == {"code": "ACCOUNTS_RISKS_NOT_ACKNOWLEDGED", "params": {"risks": ["accounts_secret_ha_unclear"]}}
    replica_calls = [c for c in respx_mock.calls if "/auth/user/set/" in str(c.request.url) and b"password" in c.request.content]
    assert replica_calls == []                                                          # nothing was written before the acknowledgement
    ok = await set_password(client, account, [{"id": first}], acknowledged_risks=["accounts_secret_ha_unclear"])
    assert ok.status_code == 200, ok.text
    assert (await new_otp(client, account, [{"id": first}], acknowledged_risks=["accounts_secret_ha_unclear"])).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("password", ["\ud800" + "x" * 20, "ok-password-" + "\udfff" + "x" * 20])
async def test_a_password_that_is_no_utf8_is_refused_before_anything_is_used_or_sent(client: AsyncClient, respx_mock, password):
    """L4: a lone surrogate cannot be written as UTF-8: refused as ``encoding`` up front (no 500 after the ticket was used)."""
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    body = password_body(hosts, password="x")
    body["password"] = password
    import json as _json
    resp = await client.post(f"/api/fw-accounts/{account['id']}/password", content=_json.dumps(body), headers={"content-type": "application/json"})
    assert resp.status_code == 422, resp.text
    assert secret_writes(replica) == []


def test_the_check_of_a_password_refuses_what_is_no_utf8_with_the_reason_encoding():
    with pytest.raises(wire.PasswordProblem) as problem:
        wire.check_password("\ud800" + "x" * 20, "jdoe")
    assert problem.value.reason == "encoding"
