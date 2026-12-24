"""The border of the firewall accounts (1.47, B-2a, S1): what a firewall's answer becomes on the way in. No database, no network."""
import base64
import json
import struct

import pytest

from app.services import fw_account_wire as wire
from app.services.redaction import redact_data, redact_text
from tests.fw_account_marks import (ALL_MARKS, APIKEY_HASH_MARK, ED25519_KEY, FUTURE_MARK, HASH_MARK, OTP_SEED_MARK, OTP_URI_MARK, PW_MARK, user_row)


def _everything(value) -> str:
    return json.dumps(value, default=str)


def test_a_reduced_user_has_no_marker_anywhere():
    out = wire.reduce_user(user_row())
    for mark in ALL_MARKS:
        assert mark not in _everything(out), mark


def test_a_reduced_user_has_exactly_the_allow_listed_keys_plus_the_derived_facts():
    out = wire.reduce_user(user_row())
    assert set(out) == set(wire.READ_USER) | {"authorizedkeys", "password_present", "api_key_count", "otp_present"}


def test_a_field_a_later_version_adds_is_dropped():
    out = wire.reduce_user(user_row(brand_new_field=FUTURE_MARK, passkey="x"))
    assert "brand_new_field" not in out and "passkey" not in out and FUTURE_MARK not in _everything(out)


def test_the_secrets_become_facts():
    out = wire.reduce_user(user_row())
    assert out["password_present"] is True and out["api_key_count"] == 2 and out["otp_present"] is True
    bare = wire.reduce_user(user_row(password="", apikeys="", otp_seed=""))
    assert bare["password_present"] is False and bare["api_key_count"] == 0 and bare["otp_present"] is False


def test_what_the_search_does_not_tell_stays_unknown_not_false():
    row = user_row()
    del row["otp_seed"], row["apikeys"], row["password"]
    out = wire.reduce_user(row)
    assert out["otp_present"] is None and out["api_key_count"] is None and out["password_present"] is None


def test_the_fields_of_a_search_row_and_of_a_get_form_give_the_same_user():
    search = wire.reduce_user(user_row())
    form = {k: v for k, v in user_row().items()}
    form["priv"] = {"page-dashboard-all": {"value": "Dashboard", "selected": 1}, "page-firewall-rules": {"value": "Rules", "selected": 1}, "page-all": {"value": "All", "selected": 0}}
    form["group_memberships"] = {"1999": {"value": "admins", "selected": 1}, "2000": {"value": "ops", "selected": "1"}, "2001": {"value": "x", "selected": 0}}
    form["shell"] = {"": {"value": "Default", "selected": 0}, "/bin/sh": {"value": "sh", "selected": 1}}
    assert wire.reduce_user(form) == search


def test_page_all_makes_a_user_an_admin_even_when_the_row_does_not_say_so():
    assert wire.reduce_user(user_row(priv="page-all"))["is_admin"] is True
    assert wire.reduce_user(user_row(priv="page-dashboard-all"))["is_admin"] is False


def test_the_public_keys_are_kept_as_clear_text_lines_and_a_bad_line_is_dropped():
    out = wire.reduce_user(user_row(**{"%authorizedkeys": ED25519_KEY + "\nthis is not a key\nssh-rsa AAAA bad"}))
    assert out["authorizedkeys"] == [ED25519_KEY]


def test_the_keys_come_from_the_base64_field_when_the_clear_text_is_missing():
    row = user_row(authorizedkeys=base64.b64encode(ED25519_KEY.encode()).decode())
    del row["%authorizedkeys"]
    assert wire.reduce_user(row)["authorizedkeys"] == [ED25519_KEY]


@pytest.mark.parametrize("bad", [{"name": "x" * 400}, {"descr": "y" * 2000}, {"priv": ["a"] * 500}, {"uuid": "z" * 100}, {"comment": {"a": 1}}])
def test_a_value_of_the_wrong_type_or_length_makes_the_row_malformed_not_the_list(bad):
    out = wire.reduce_user(user_row(**bad))
    assert out.get("malformed") is True and set(out) <= {"uuid", "name", "malformed"}
    for mark in ALL_MARKS:
        assert mark not in _everything(out)


def test_a_row_that_is_no_object_is_malformed():
    assert wire.reduce_user("x")["malformed"] is True and wire.reduce_group(None)["malformed"] is True


def test_a_group_is_reduced_and_its_members_stay_ids():
    out = wire.reduce_group({"uuid": "g1", "gid": "2000", "name": "ops", "scope": "user", "description": "Operations", "priv": "page-all,page-system-usermanager",
                             "member": "0,2000,2001", "source_networks": "192.0.2.0/24,2001:db8::/32", "webauthn_credential": FUTURE_MARK})
    assert out == {"uuid": "g1", "gid": "2000", "name": "ops", "scope": "user", "description": "Operations", "priv": ["page-all", "page-system-usermanager"],
                   "member": ["0", "2000", "2001"], "source_networks": ["192.0.2.0/24", "2001:db8::/32"]}


def test_a_right_keeps_id_name_authority_and_not_who_holds_it():
    out = wire.reduce_priv({"id": "page-all", "name": "All pages", "match": "*", "users": ["jdoe", "svc"], "groups": ["admins"], "authority": "unrestricted"})
    assert out == {"id": "page-all", "name": "All pages", "authority": "unrestricted"}
    assert wire.reduce_priv({"id": "x", "name": "n", "authority": ["limited"]})["authority"] == "limited"
    assert wire.reduce_priv({"id": "x", "name": "n", "authority": "weird"})["authority"] == ""
    assert wire.reduce_priv({"name": "n"}) is None


def test_an_api_key_row_keeps_the_last_six_characters_and_knows_the_own_key_without_passing_it_on():
    row = {"username": "svc-opnexus", "key": "OWNKEYabcdefghij123456", "id": base64.b64encode(b"OWNKEYabcdefghij123456").decode(), "created": "1700000000", "descr": ""}
    out = wire.reduce_api_key(row, "OWNKEYabcdefghij123456")
    assert out["is_management"] is True and out["key_hint"] == "123456" and out["username"] == "svc-opnexus"
    assert "OWNKEYabcdefghij123456" not in _everything({k: v for k, v in out.items() if k != "id"})
    assert wire.reduce_api_key(row, "another-key")["is_management"] is False
    assert wire.reduce_api_key(row, None)["is_management"] is False
    assert wire.reduce_api_key({"username": "x"}, "k") is None


def test_the_key_id_is_the_base64_of_the_key():
    assert base64.b64decode(wire.key_id_of("abc+/=")) == b"abc+/="


# ── SSH keys ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _blob(kind: bytes, *fields: bytes) -> str:
    out = struct.pack(">I", len(kind)) + kind
    for field in fields:
        out += struct.pack(">I", len(field)) + field
    return base64.b64encode(out).decode()


def test_an_ed25519_key_gets_a_fingerprint_like_ssh_keygen_prints_it():
    parsed = wire.parse_public_key(ED25519_KEY)
    assert parsed["type"] == "ed25519" and parsed["comment"] == "jdoe@laptop.test" and parsed["fingerprint"].startswith("SHA256:")
    assert "=" not in parsed["fingerprint"]


def test_a_small_rsa_key_is_refused_and_a_large_one_accepted():
    small = "ssh-rsa " + _blob(b"ssh-rsa", b"\x01\x00\x01", (1 << 2047 | 1).to_bytes(256, "big"))
    large = "ssh-rsa " + _blob(b"ssh-rsa", b"\x01\x00\x01", (1 << 3071 | 1).to_bytes(384, "big"))
    with pytest.raises(wire.Malformed):
        wire.parse_public_key(small)
    assert wire.parse_public_key(large)["type"] == "rsa"


@pytest.mark.parametrize("line", ["", "ssh-dss AAAA x", "ssh-ed25519", "ssh-ed25519 !!!notbase64", "ssh-ed25519 AAAA", 'command="x" ' + ED25519_KEY,
                                  "ssh-ed25519 " + _blob(b"ssh-rsa", b"x")])
def test_a_line_that_is_no_plain_public_key_is_refused(line):
    with pytest.raises(wire.Malformed):
        wire.parse_public_key(line)


def test_a_pasted_private_key_is_recognised():
    assert wire.contains_private_key("-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n-----END OPENSSH PRIVATE KEY-----")
    assert wire.contains_private_key("  -----BEGIN RSA PRIVATE KEY-----")
    assert wire.contains_private_key("PuTTY-User-Key-File-3: ssh-ed25519")
    assert not wire.contains_private_key(ED25519_KEY)


# ── The way out ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("secret_field", ["password", "scrambled_password", "otp_seed", "apikeys", "uid", "scope", "landing_page", "dashboard", "otp_uri"])
def test_a_payload_never_holds_a_secret_or_a_system_field(secret_field):
    with pytest.raises(AssertionError):
        wire.only_sent({"name": "jdoe", secret_field: "x"}, wire.SENT_USER)


def test_the_allow_lists_of_what_is_sent_hold_no_secret_name():
    for name in wire.SENT_USER | wire.SENT_GROUP:
        assert not any(bad in name for bad in ("pass", "otp", "seed", "secret", "apikey")), name


def test_names_and_values_are_checked_by_rule_not_by_hope():
    assert wire.valid_username("j.doe-1_a") and not wire.valid_username("j doe") and not wire.valid_username("") and not wire.valid_username("x" * 33)
    assert wire.valid_groupname("ops") and not wire.valid_groupname("admins") and not wire.valid_groupname("a/b")
    assert wire.valid_email("") and wire.valid_email("a@example.test") and not wire.valid_email("a@b") and not wire.valid_email("a b@example.test")
    assert wire.valid_shell("") and wire.valid_shell("/bin/sh") and not wire.valid_shell("sh") and not wire.valid_shell("/bin/sh; id")
    assert wire.valid_network("192.0.2.0/24") and wire.valid_network("2001:db8::/32") and not wire.valid_network("a b")


def test_expires_travels_as_month_day_year_and_comes_back():
    from datetime import date
    assert wire.expires_to_wire(date(2027, 3, 9)) == "03/09/2027" and wire.expires_to_wire(None) == ""
    assert wire.expires_from_wire("03/09/2027") == date(2027, 3, 9) and wire.expires_from_wire("2027-03-09") == date(2027, 3, 9)
    assert wire.expires_from_wire("garbage") is None
    assert wire.is_expired("01/01/2020", date(2026, 12, 19)) and not wire.is_expired("", date(2026, 12, 19)) and not wire.is_expired("01/01/2030", date(2026, 12, 19))


def test_no_shell_counts_as_no_login():
    assert wire.is_nologin("") and wire.is_nologin("/usr/sbin/nologin") and not wire.is_nologin("/bin/sh")


# ── The redaction of an answer's text (1.47, B-2) ──────────────────────────────────────────────────────────────────────────────

def test_an_otp_seed_in_an_error_body_is_redacted():
    assert OTP_SEED_MARK not in redact_text(json.dumps({"user": {"otp_seed": OTP_SEED_MARK}}))
    assert OTP_URI_MARK not in redact_text(json.dumps({"otp_uri": OTP_URI_MARK, "name": "jdoe"}))
    assert "[redacted]" in redact_text('{"otp_seed":"X-SEED-123456"}')
    assert "X-SEED-123456" not in redact_text("failed: otp_seed=X-SEED-123456 for jdoe")


def test_a_validation_of_the_seed_does_not_tell_the_value_and_a_normal_field_is_still_readable():
    out = redact_data({"result": "failed", "validations": {"user.otp_seed": "bad value X-SEED-123456", "user.expires": "Invalid expiration date format"}})
    assert "X-SEED-123456" not in out and "Invalid expiration date format" in out


def test_a_known_secret_the_call_sent_is_taken_out_of_the_answer():
    assert PW_MARK not in redact_text(f"password policy: {PW_MARK} is too short", PW_MARK)
    assert PW_MARK not in redact_data({"validations": {"user.password": f"{PW_MARK} too short"}}, PW_MARK)


def test_words_that_only_contain_otp_are_not_redacted():
    assert redact_text('{"footprint": "small"}') == '{"footprint": "small"}'


# ── The log line of the firewall request ──────────────────────────────────────────────────────────────────────────────────────

def test_the_account_segment_of_a_firewall_url_never_reaches_the_log():
    import logging
    from app import log_filters
    record = logging.LogRecord("httpx", logging.INFO, "x", 1, 'HTTP Request: %s %s "%s %d %s"', ("POST", "https://fw.test/api/auth/user/addApiKey/jdoe", "HTTP/1.1", 200, "OK"), None)
    assert log_filters.AccountPathFilter().filter(record) is True
    assert "jdoe" not in record.getMessage() and "addApiKey/***" in record.getMessage()
    other = logging.LogRecord("httpx", logging.INFO, "x", 1, 'HTTP Request: %s %s', ("GET", "https://fw.test/api/auth/user/delApiKey/QUJDREVGRw%3D%3D"), None)
    log_filters.AccountPathFilter().filter(other)
    assert "QUJD" not in other.getMessage() and other.getMessage().endswith("delApiKey/***")
    plain = logging.LogRecord("httpx", logging.INFO, "x", 1, "HTTP Request: %s %s", ("GET", "https://fw.test/api/firewall/npt/searchRule"), None)
    log_filters.AccountPathFilter().filter(plain)
    assert plain.getMessage().endswith("/api/firewall/npt/searchRule")


def test_the_httpx_filter_is_installed_once():
    import logging
    from app import log_filters
    import app.main  # noqa: F401
    mine = lambda: [f for f in logging.getLogger("httpx").filters if isinstance(f, log_filters.AccountPathFilter)]  # noqa: E731
    assert len(mine()) == 1
    log_filters.install()
    assert len(mine()) == 1


# ── live test C (1.47): revoking an API key ──────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_revoke_sends_the_key_id_with_equals_and_plus_unencoded_and_does_not_accept_not_found(monkeypatch):
    from app.services import opnsense_client
    sent = []

    async def fake(host, method, path, **kw):
        sent.append(path)
        return {"result": "not found"} if len(sent) == 2 else {"result": "deleted"}

    monkeypatch.setattr(opnsense_client, "_request", fake)
    await opnsense_client.del_fw_api_key(object(), "QUJD+REVG/Rw==")
    assert sent[0].startswith("/auth/user/delApiKey/") and "%3D" not in sent[0] and sent[0].endswith("QUJD+REVG%2FRw==")
    with pytest.raises(opnsense_client.OpnsenseAPIError):
        await opnsense_client.del_fw_api_key(object(), "QUJDREVGRw==")


def test_a_rolled_back_deployment_counts_as_a_change():
    from datetime import datetime, timedelta, timezone
    from types import SimpleNamespace
    from app.services import fw_account_service as svc
    now = datetime.now(timezone.utc)
    obj = SimpleNamespace(ensure="present", updated_at=now - timedelta(minutes=5))
    dep = SimpleNamespace(status="success", ensure="present", deployed_at=now)
    assert svc._changed(obj, dep) is False
    dep.status = "reverted"
    assert svc._changed(obj, dep) is True
