"""The secrets that go TO a firewall (1.47, B-2b): the rules of a password, the OTP seed and its URI, the new API key as OPNexus holds it for one answer. No database,
no network. The shapes of the firewall's answers are fixtures read live on OPNsense 26.7.10 (values invented)."""
import base64
import copy
import json
import pathlib
import pickle
from urllib.parse import parse_qs, urlparse

import pytest

from app.services import fw_account_wire as wire

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "opnsense_26_7_accounts"


def load(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text())


# ── the password ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_a_good_password_passes():
    wire.check_password("correct horse battery", "jdoe")
    wire.check_password("ä" * 36, "jdoe")                      # 36 characters, 72 bytes: exactly the limit of bcrypt


@pytest.mark.parametrize("password,reason", [
    ("short-one", "short"), ("a" * 11, "short"), ("", "short"),
    ("ä" * 37, "long"), ("x" * 73, "long"),
    ("with a tab\tinside it", "control"), ("new\nline in it here", "control"), ("nul\x00 in it here", "control"),
    ("my jdoe password ok", "name"), ("MY-JDOE-PASSWORD", "name"),
    ("variable {{NAME}} text", "placeholder"),
])
def test_a_password_that_breaks_a_rule_is_refused_with_a_reason_and_never_with_its_text(password, reason):
    with pytest.raises(wire.PasswordProblem) as raised:
        wire.check_password(password, "jdoe")
    assert raised.value.reason == reason
    assert password.strip() == "" or password not in str(raised.value)


def test_a_short_account_name_is_not_searched_for_in_the_password():
    wire.check_password("ab-and-a-long-password", "ab")        # a two letter name is in everything


# ── the OTP seed ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_a_new_seed_is_32_base32_characters_and_never_the_same_twice():
    seeds = {wire.new_otp_seed() for _ in range(50)}
    assert len(seeds) == 50
    for seed in seeds:
        assert len(seed) == 32 and wire.valid_otp_seed(seed) and "=" not in seed
        assert len(base64.b32decode(seed)) == wire.OTP_SEED_BYTES


@pytest.mark.parametrize("text", ["", "abc", "lowercase0123456789abcdefghij", "not base32 !!", "A" * 65, "A" * 15, 5, None])
def test_what_is_no_seed_is_refused(text):
    assert wire.valid_otp_seed(text) is False


def test_the_uri_names_the_seed_the_issuer_and_the_account_in_the_form_an_authenticator_reads():
    uri = wire.otp_uri("jdoe", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
    parsed = urlparse(uri)
    assert parsed.scheme == "otpauth" and parsed.netloc == "totp" and parsed.path == "/OPNsense:jdoe"
    query = parse_qs(parsed.query)
    assert query["secret"] == ["JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"] and query["issuer"] == ["OPNsense"] and query["digits"] == ["6"] and query["period"] == ["30"]


def test_an_issuer_and_a_name_with_special_characters_are_encoded_and_cannot_add_a_parameter():
    uri = wire.otp_uri("a b&secret=evil", "JBSWY3DPEHPK3PXP", "Acme Corp & Co")
    query = parse_qs(urlparse(uri).query)
    assert query["secret"] == ["JBSWY3DPEHPK3PXP"] and query["issuer"] == ["Acme Corp & Co"]
    assert uri.count("secret=") == 1 and " " not in uri


@pytest.mark.parametrize("issuer,ok", [("OPNsense", True), ("Acme Corp", True), ("fw-01.example.org", True), ("", False), ("a&b=c", False), ("x" * 65, False), ("-no", False)])
def test_the_issuer_has_rules(issuer, ok):
    assert wire.valid_issuer(issuer) is ok


# ── the new API key ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_answer_of_the_firewall_becomes_a_key_and_a_secret_held_for_one_answer():
    made = wire.parse_new_api_key(load("auth_user_addApiKey"))
    assert made.key.startswith("KEYb2b0") and made.secret.startswith("SECRETb2b0") and made.hint == made.key[-6:]


def test_no_text_of_the_key_object_shows_a_value_and_it_cannot_be_pickled_or_copied_into_a_dump():
    made = wire.parse_new_api_key(load("auth_user_addApiKey"))
    for text in (repr(made), str(made), f"{made}", f"{made!r}", "%s" % made):
        assert made.secret not in text and made.key not in text and made.hint in text
    with pytest.raises(TypeError):
        pickle.dumps(made)
    with pytest.raises(TypeError):
        copy.deepcopy(made)
    assert not hasattr(made, "__dict__")


@pytest.mark.parametrize("answer", [
    None, [], "ok", {}, {"result": "failed"}, {"result": "ok"}, {"result": "ok", "key": "k" * 30}, {"result": "ok", "key": "k" * 30, "secret": 5},
    {"result": "ok", "key": "short", "secret": "s" * 30}, {"result": "ok", "key": "k" * 600, "secret": "s" * 30}, load("auth_user_addApiKey_unknown_user"),
])
def test_an_answer_that_is_no_new_key_is_refused_without_a_value(answer):
    with pytest.raises(wire.Malformed) as raised:
        wire.parse_new_api_key(answer)
    assert "SECRET" not in str(raised.value)


def test_the_live_answers_are_what_the_replica_and_the_reduction_assume():
    assert load("auth_user_set_saved") == {"result": "saved"}
    user = wire.reduce_user({**load("auth_user_get_with_otp")["user"], "uuid": "u-1"})
    assert user["otp_present"] is True
    assert "ABCDEFGH" not in json.dumps(user) and "otpauth" not in json.dumps(user)           # the seed and its URI are read in clear and gone after the reduction
