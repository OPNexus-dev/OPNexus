"""Hiding secrets in texts from a firewall (error answers, logs) takes time in proportion to the length of the text, and hides exactly what it hid
before (1.48). The patterns used up to 1.47 are kept here as the reference for "hides the same". All values are made up."""
import json
import random
import re
import time

import uuid

import httpx
import pytest

from app.models.host import OpnsenseHost
from app.services import firewall_errors, firmware_log_service, opnsense_client, plugin_job_log, redaction

R = "[redacted]"
LIMIT = 0.5          # CPU seconds for one call; CPU time, so a busy test host does not matter


def _fast(function, *args):
    start = time.process_time()
    result = function(*args)
    took = time.process_time() - start
    assert took < LIMIT, f"{function.__name__} took {took:.2f}s"
    return result


# ── time ─────────────────────────────────────────────────────────────────────────────────────────────────────
# Each test starts with a short text, so that a slow pattern fails after seconds and not after hours.

@pytest.mark.parametrize("piece", ["key-", "key.", "pass", "secret_", "token-", "a"])
def test_a_long_word(piece):
    for n in (500, 2_000, 100_000):
        text = piece * n
        assert _fast(redaction.scrub_text, text) == text


def test_a_long_word_in_an_error_answer():
    for n in (500, 2_000):
        _fast(redaction.redact_text, "key-" * n)
        _fast(redaction.redact_text, json.dumps({"errorMessage": "key-" * n}))
        _fast(redaction.scrub, {"errorMessage": "key-" * n, "validations": {"rule.descr": "key-" * n}})


def test_a_long_name_has_no_length_limit():
    for n in (100, 500, 100_000):
        for name in ("a" * n + "password", "password" + "a" * n, "x-" * (n // 2) + "token" + ".y" * (n // 2)):
            assert _fast(redaction.scrub_text, f"{name}=hunter2x end") == f"{name}={R} end"
            assert "hunter2x" not in _fast(redaction.redact_text, f"{name}: hunter2x")


def test_many_pairs_and_open_quotes():
    assert _fast(redaction.scrub_text, "key=v " * 50_000) == f"key={R} " * 50_000
    _fast(redaction.scrub_text, "key " * 100_000)
    _fast(redaction.scrub_text, "key" + " " * 400_000 + "x")
    _fast(redaction.scrub_text, "key=" + " " * 400_000)
    _fast(redaction.scrub_text, 'key="' + "a " * 200_000)


def test_a_long_field_name_over_a_long_list():
    for length, entries in ((4_000, 4_000), (100_000, 20_000)):
        _fast(redaction.scrub, {"x" * length: ["a"] * entries, "validations": {"y" * length: ["b"] * entries}})


@pytest.mark.parametrize("piece", ["a", "key-", "a.", "?"])
def test_a_long_line_of_a_firmware_log(piece):
    for size in (40_000, 400_000):
        _fast(firmware_log_service.prepare, piece * (size // len(piece)))


def test_an_address_followed_by_a_long_run_of_punctuation():
    for size in (400_000, 4_000_000):
        text, count = _fast(firmware_log_service.sanitize, "see http://mirror.example.test/a" + "." * size)
        assert count == 0 and text.endswith("..")


def test_a_long_line_of_a_plugin_log():
    for size in (40_000, 400_000):
        _fast(plugin_job_log.excerpt, "a" * size)


def test_a_long_run_of_blanks_in_a_refusal():
    for size in (40_000, 400_000):
        assert _fast(firewall_errors.readable, {"errorMessage": "in" + " " * size + "use"}) == "in use"


# ── what is hidden ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text,expected", [
    ("password=hunter2x", f"password={R}"),
    ("user.password : hunter2x, next", f"user.password : {R}, next"),
    ('{broken "api_key": "ab cd", "n": 1', f'{{broken "api_key": {R}, "n": 1'),
    ("psk='pre shared value' mode=tunnel", f"psk={R} mode=tunnel"),
    ('token="open quote and more', f"token={R} quote and more"),
    ("https://h.example.test/x?api_key=abc123&page=2", f"https://h.example.test/x?api_key={R}&page=2"),
    ("url=password=hunter2x", f"url=password={R}"),                        # the pair inside the value of a harmless name
    ("a=b;secret=hunter2x;c=d", f"a=b;secret={R};c=d"),
    ("X-Auth-Token: hunter2x\r\nAccept: */*", f"X-Auth-Token: {R}\r\nAccept: */*"),
    ("privatekey=\n  hunter2x", f"privatekey=\n  {R}"),                    # the value on the next line
    ("-.secret=hunter2x", f"-.secret={R}"),
    ("password-=hunter2x", "password-=hunter2x"),                          # a name that ends in "-" or "." was never read as one
    ("otp_seed=hunter2x ocp=1", f"otp_seed={R} ocp=1"),
    ('x"password=hunter2x', f'x"password={R}'),
    ('key="a"password=hunter2x', f"key={R}password={R}"),
    ("-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\nkey=1", f"{R}\nkey={R}"),
    ("half -----BEGIN PRIVATE KEY-----\nMIIE cut off", f"half {R}"),
])
def test_hand_written_cases(text, expected):
    assert redaction.scrub_text(text) == expected


_PAIR_BEFORE = re.compile(r"(?i)\b([\w.\-]*(?:pass|secret|psk|token|private|api_?key|key|otp_|seed)[\w.\-]*)\b([\"']?\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)")
_URL_BEFORE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s\"'<>]+")
_PLUGIN_URL_BEFORE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://\S+")
_QUERY_BEFORE = re.compile(r"\?[^\s#]*=")
_MODEL_REF_BEFORE = re.compile(r"\s*\{[A-Za-z][\w.]*\.[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}\}")
_PIECES = ["pass", "Password", "key", "_key", "api_key", "apiKEY", "token", "secret", "psk", "private", "seed", "otp_", "otp", "name", "url", "x", "1", "é", "ſ", "\u212a",
           "-", ".", "_", "+", "=", "=", "=", ":", ":", " ", " ", '"', '"', "'", ",", ";", "&", "\n", "\t", "\xa0", "?", "#", "@", "/", "://", "http", "{", "}",
           ".11111111-2222-3333-4444-555555555555}", "{Filter.rules", "-----BEGIN KEY-----", "-----END KEY-----", R]


def _samples(count: int = 20_000):
    rng = random.Random(148)
    for _ in range(count):
        yield "".join(rng.choice(_PIECES) for _ in range(rng.randint(1, 24)))


def test_pairs_are_hidden_exactly_as_before():
    for text in _samples():
        before = _PAIR_BEFORE.sub(lambda m: f"{m.group(1)}{m.group(2)}{R}", redaction._PEM.sub(R, text))
        assert redaction.scrub_text(text) == before, repr(text)


def test_the_other_patterns_find_exactly_what_they_found_before():
    for text in _samples():
        for old, new in ((_URL_BEFORE, firmware_log_service._URL), (_PLUGIN_URL_BEFORE, plugin_job_log._URL)):
            assert [m.span(2) for m in new.finditer(text)] == [m.span() for m in old.finditer(text)], repr(text)
        assert bool(firmware_log_service._LEFTOVER[1].search(text)) == bool(_QUERY_BEFORE.search(text)), repr(text)
        assert firewall_errors._MODEL_REF.sub("", text) == _MODEL_REF_BEFORE.sub("", text), repr(text)


def test_what_stands_before_an_address_stays():
    assert firmware_log_service.sanitize("1.2-http://u:pw@h.example.test/x?a=b).")[0] == f"1.2-http://{R}@h.example.test/x?{R})."
    assert plugin_job_log.excerpt("12.http://h.example.test/x done") == ["12.<url> done"]


def test_many_rules_in_a_refusal_to_delete_a_category():
    for n in (20_000, 40_000):
        lines = "".join(f"Filter - rule {i}\n" for i in range(n))
        names = _fast(firewall_errors.in_use_rule_names, {"errorTitle": "in use by:", "errorMessage": lines + lines})
        assert len(names) == n and names[:2] == ["rule 0", "rule 1"]


# ── answers that are not shown at all ────────────────────────────────────────────────────────────────────────

@pytest.fixture
def host(monkeypatch):
    monkeypatch.setattr(opnsense_client.opnsense_secret_store, "read_secret", lambda host_id: "made-up-secret")
    return OpnsenseHost(id=uuid.uuid4(), name="fw-a", base_url="https://fw.example.test", api_key="made-up-key", verify_tls=False)


async def _refused(host, respx_mock, status: int, text: str) -> opnsense_client.OpnsenseAPIError:
    respx_mock.get("https://fw.example.test/api/x").mock(return_value=httpx.Response(status, text=text))
    with pytest.raises(opnsense_client.OpnsenseAPIError) as caught:
        await opnsense_client._request(host, "GET", "/x")
    return caught.value


@pytest.mark.asyncio
@pytest.mark.parametrize("status,kind", [(400, opnsense_client.OpnsenseAPIError), (403, opnsense_client.OpnsenseForbiddenError), (500, opnsense_client.OpnsenseAmbiguousError)])
async def test_a_very_large_error_answer_is_neither_read_into_the_message_nor_kept(host, respx_mock, status, kind):
    text = json.dumps({"errorMessage": "password=hunter2x " + "x" * redaction.MAX_ANSWER})
    error = await _refused(host, respx_mock, status, text)
    assert type(error) is kind and error.status == status
    assert str(error) == f"{status} /x: Die Antwort der Firewall ist zu groß oder zu tief verschachtelt, um sie anzuzeigen ({len(text)} Zeichen)"
    assert error.body is None and error.readable is None


@pytest.mark.asyncio
async def test_an_error_answer_up_to_the_limit_is_shown_as_before(host, respx_mock):
    text = json.dumps({"errorMessage": "not allowed", "password": "hunter2x", "pad": "x" * (redaction.MAX_ANSWER - 100)})
    assert len(text) <= redaction.MAX_ANSWER
    error = await _refused(host, respx_mock, 400, text)
    assert "not allowed" in str(error) and "hunter2x" not in str(error)
    assert error.body["password"] == R and error.readable == "not allowed"


def _nested(depth: int, leaf: str = '"password=hunter2x"', opening: str = '{"a":', closing: str = "}") -> str:
    return opening * depth + leaf + closing * depth


@pytest.mark.asyncio
@pytest.mark.parametrize("text", [_nested(100_000, opening="[", closing="]"), _nested(20_000), _nested(900)], ids=["lists", "objects", "900"])
async def test_a_deeply_nested_answer_is_an_api_error(host, respx_mock, text):
    error = await _refused(host, respx_mock, 400, text)
    assert "hunter2x" not in str(error) + repr(error.body) + str(error.readable)


@pytest.mark.asyncio
async def test_a_deeply_nested_successful_answer_is_an_api_error_too(host, respx_mock):
    respx_mock.get("https://fw.example.test/api/x").mock(return_value=httpx.Response(200, text=_nested(100_000, opening="[", closing="]")))
    with pytest.raises(opnsense_client.OpnsenseAPIError):
        await opnsense_client._request(host, "GET", "/x")


def test_the_helpers_take_deeply_nested_data():
    for text in (_nested(100_000, opening="[", closing="]"), _nested(20_000), _nested(900)):
        for out in (redaction.redact_text(text), firewall_errors.readable(text)):
            assert "hunter2x" not in out
    deep: dict = {"password": "hunter2x"}
    for _ in range(100_000):
        deep = {"a": deep}
    for out in (redaction.redact_data(deep), firewall_errors.readable(deep), json.dumps(redaction.scrub(deep))):
        assert "hunter2x" not in out


def test_an_ordinary_depth_is_kept():
    data = json.loads(_nested(40, leaf='"kept"'))
    assert redaction.scrub(data) == data
