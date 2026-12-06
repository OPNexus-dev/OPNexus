"""R19-S: does the alias still fit into the firewall's pf tables? Counting, verdict, unreadable firewalls, the CARP pair, the refusal
on rollout, the cache and the capacity card. The response shapes are the real ones of OPNsense 26.7.10 (tests/fixtures/capacity/)."""
import json
import pathlib
import time
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select

from app import runtime_settings
from app.config import settings
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import capacity_check as cc, opnsense_client
from tests.test_rules import _create_host

FIX = pathlib.Path(__file__).parent / "fixtures" / "capacity"


def load(name: str) -> dict:
    return json.loads((FIX / name).read_text())


FW1, FW2 = "https://fw-cap1.test", "https://fw-cap2.test"
LIMIT = 10_000_000
BASE_TABLES = {"__lan_network": 1, "__lo0_network": 2, "__wan_network": 1, "__wireguard_network": 0, "bogons": 2994, "bogonsv6": 0}


@pytest.fixture(autouse=True)
def _fresh():
    cc.clear_cache()
    opnsense_client._last_write.clear()
    opnsense_client._acl_variant.clear()
    yield
    cc.clear_cache()
    opnsense_client._last_write.clear()
    opnsense_client._acl_variant.clear()


@pytest.fixture(autouse=True)
def _vip_status(respx_mock):
    """Creating a host asks the firewall for its CARP state."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


def table_size(extra: dict | None = None, limit: int = LIMIT, base: dict | None = None) -> dict:
    """The answer of get_table_size for a firewall whose tables are ``base`` + ``extra`` (the shape of the fixtures)."""
    tables = {**(base if base is not None else BASE_TABLES), **(extra or {})}
    body = load("get_table_size_fw1.json")
    body["size"], body["used"] = limit, sum(tables.values())
    body["details"] = {name: {**body["details"]["bogons"], "count": count} for name, count in tables.items()}
    return body


def alias_row(name: str, type_: str, content: str = "", enabled: str = "1") -> dict:
    return {**load("search_item_fw1.json")["rows"][0], "uuid": f"uuid-{name}", "name": name, "type": type_, "content": content,
            "enabled": enabled, "description": ""}


def rows_of(*aliases: dict) -> dict[str, dict]:
    return {a["name"]: a for a in [*load("search_item_fw1.json")["rows"], *aliases]}


def capacity(extra: dict | None = None, limit: int = LIMIT, base: dict | None = None) -> cc.Capacity:
    return cc._parse_tables(table_size(extra, limit, base))


HOST = SimpleNamespace(id=uuid.uuid4(), name="fw-unit")


def payload(name="new_alias", type_="host", content="", enabled="1") -> dict:
    return {"name": name, "type": type_, "content": content, "enabled": enabled, "description": ""}


def assess(content="", *, type_="host", name="new_alias", cap=None, rows=None, enabled="1", **kw) -> dict:
    return cc.assess(HOST, name, payload(name, type_, content, enabled), cap or capacity(), rows_of() if rows is None else rows, **kw)


# ── 1. Counting ──────────────────────────────────────────────────────────────────────────────────────────────

def test_literals_count_as_unique_strings():
    # 10.0.0.1 and 10.0.0.1/32 are two lines in the firewall's file; a repeated line is one; "!" entries count.
    result = assess("10.0.0.1\n10.0.0.1/32\n10.0.0.1\n!10.0.0.9")
    assert result["status"] == "ok" and result["risk"] == "none"
    assert result["used"] == 2998 and result["after_min"] == 2998 + 3 == result["after_estimate"]


def test_commas_split_like_newlines():
    assert assess("10.0.0.1, 10.0.0.2,10.0.0.3")["after_min"] == 2998 + 3


def test_a_disabled_alias_is_an_empty_table():
    result = assess("10.0.0.1\n10.0.0.2", enabled="0")
    assert result["after_min"] == result["after_estimate"] == 2998


def test_a_port_alias_is_no_table():
    result = assess("80\n443", type_="port")
    assert result["status"] == "not_applicable" and result["risk"] == "none"


def test_a_changed_alias_counts_only_the_difference():
    cap = capacity({"web": 5})
    rows = rows_of(alias_row("web", "host", "10.0.0.1\n10.0.0.2\n10.0.0.3\n10.0.0.4\n10.0.0.5"))
    result = assess("10.0.0.1\n10.0.0.2", name="web", cap=cap, rows=rows)
    assert result["used"] == 2998 + 5 and result["after_min"] == 2998 + 2


def test_a_renamed_alias_leaves_its_old_table():
    cap = capacity({"old_name": 5})
    result = assess("10.0.0.1", name="new_name", cap=cap, rows=rows_of(alias_row("old_name", "host", "1.1.1.1")), previous_name="old_name")
    assert result["after_min"] == 2998 + 1


def test_an_address_range_is_estimated_not_sure():
    result = assess("10.0.0.0-10.0.0.255")
    assert result["after_min"] == 2998                       # what the firewall makes of a range is not proven
    assert result["after_estimate"] == 2999                  # 10.0.0.0/24
    assert result["findings"][0]["reason"] == "range"


# ── 2. Nesting ───────────────────────────────────────────────────────────────────────────────────────────────

def test_a_nested_alias_grows_every_table_that_contains_it():
    # "web" is in two groups: three tables grow. One of the groups is not managed by OPNexus (it only exists on the firewall).
    cap = capacity({"web": 1, "g_one": 1, "g_two": 3, "other": 2})
    rows = rows_of(alias_row("web", "host", "10.0.0.1"), alias_row("other", "host", "10.9.9.1\n10.9.9.2"),
                   alias_row("g_one", "networkgroup", "web"), alias_row("g_two", "networkgroup", "web\nother"))
    result = assess("10.0.0.1\n10.0.0.2\n10.0.0.3", name="web", cap=cap, rows=rows)
    # web 1 -> 3, g_one 1 -> 3, g_two 3 -> 5
    assert result["after_min"] == result["after_estimate"] == 2998 + 7 + 6
    assert {f["table"] for f in result["findings"]} == {"web", "g_one", "g_two"}
    assert {f["reason"] for f in result["findings"] if f["table"] != "web"} == {"nested_in"}


def test_nesting_goes_through_several_levels():
    cap = capacity({"a": 1, "b": 1, "c": 1})
    rows = rows_of(alias_row("a", "host", "10.0.0.1"), alias_row("b", "networkgroup", "a"), alias_row("c", "networkgroup", "b"))
    result = assess("10.0.0.1\n10.0.0.2\n10.0.0.3", name="a", cap=cap, rows=rows)
    assert result["after_min"] == 2998 + 3 + 9 - 3                         # a, b and c each hold 3 now instead of 1
    assert {f["table"] for f in result["findings"]} == {"a", "b", "c"}


def test_an_alias_that_nests_another_counts_the_nested_content():
    cap = capacity({"member": 4})
    rows = rows_of(alias_row("member", "host", "10.1.1.1\n10.1.1.2\n10.1.1.3\n10.1.1.4"))
    result = assess("member\n10.0.0.1", type_="networkgroup", name="group", cap=cap, rows=rows)
    assert result["after_min"] == result["after_estimate"] == 2998 + 4 + 5          # the member table stays, the new group holds 4 + 1


def test_a_group_that_shares_entries_counts_them_once_per_table():
    rows = rows_of(alias_row("a", "host", "10.0.0.1\n10.0.0.2"))
    result = assess("a\n10.0.0.2\n10.0.0.3", type_="networkgroup", name="g", cap=capacity({"a": 2}), rows=rows)
    assert result["after_min"] == 2998 + 2 + 3                             # a stays (2), the group holds 10.0.0.1, 10.0.0.2, 10.0.0.3


def test_a_cycle_is_unclear_not_an_endless_loop():
    cap = capacity({"a": 1, "b": 1})
    rows = rows_of(alias_row("a", "networkgroup", "b"), alias_row("b", "networkgroup", "a"))
    result = assess("b\n10.0.0.1", type_="networkgroup", name="a", cap=cap, rows=rows)
    assert result["status"] == "ok" and result["after_estimate"] is None
    assert any(f["reason"] == "unresolvable_nested" for f in result["findings"])


def test_a_chain_deeper_than_ten_is_unclear():
    chain = [alias_row(f"n{i}", "networkgroup", f"n{i + 1}") for i in range(12)] + [alias_row("n12", "host", "10.0.0.1")]
    result = assess("n0", type_="networkgroup", name="top", cap=capacity(), rows=rows_of(*chain))
    assert result["after_estimate"] is None and result["findings"][0]["reason"] == "unresolvable_nested"


# ── 3. Unclear parts ─────────────────────────────────────────────────────────────────────────────────────────

def test_a_host_name_is_one_estimated_entry_not_a_sure_one():
    result = assess("10.0.0.1\nexample.org")
    assert result["after_min"] == 2998 + 1 and result["after_estimate"] == 2998 + 2
    assert result["findings"][0]["reason"] == "fqdn"


def test_a_new_asn_alias_has_no_estimate():
    result = assess("AS64500", type_="asn")
    assert result["after_min"] == 2998 and result["after_estimate"] is None
    assert result["findings"][0]["reason"] == "dynamic_type"


def test_an_unchanged_asn_alias_keeps_todays_number():
    cap = capacity({"asn_alias": 1200})
    rows = rows_of(alias_row("asn_alias", "asn", "AS64500"))
    result = assess("AS64500", type_="asn", name="asn_alias", cap=cap, rows=rows)
    assert result["after_min"] == 2998 and result["after_estimate"] == 2998 + 1200


def test_a_changed_asn_alias_has_no_estimate():
    cap = capacity({"asn_alias": 1200})
    rows = rows_of(alias_row("asn_alias", "asn", "AS64500"))
    assert assess("AS64501", type_="asn", name="asn_alias", cap=cap, rows=rows)["after_estimate"] is None


def test_a_nested_url_table_counts_with_todays_number_as_the_estimate():
    cap = capacity({"blocklist": 100_000})
    rows = rows_of(alias_row("blocklist", "urltable", "https://lists.example/block.txt"))
    result = assess("blocklist\n10.0.0.1", type_="networkgroup", name="g", cap=cap, rows=rows)
    # the group is new: its table holds the list's entries again (a nested alias is loaded into every table that contains it)
    assert result["after_min"] == 2998 + 100_000 + 1                       # sure: the literal only
    assert result["after_estimate"] == 2998 + 100_000 + 100_001            # estimated: plus today's size of the list


def test_a_name_nobody_knows_is_unclear_without_estimate():
    result = assess("not_yet_there", type_="networkgroup", name="g")
    assert result["after_estimate"] is None and result["findings"][0]["reason"] == "unresolvable_nested"


def test_unreadable_alias_list_keeps_the_sure_part():
    result = cc.assess(HOST, "g", payload("g", "networkgroup", "member\n10.0.0.1"), capacity(), None)
    assert result["status"] == "ok" and result["after_min"] == 2998 + 1 and result["after_estimate"] is None
    assert result["findings"][0]["reason"] == "aliases_unreadable"


# ── 4. The verdict ───────────────────────────────────────────────────────────────────────────────────────────

def test_exceeds_only_above_the_limit_never_at_it():
    assert cc.verdict(1000, 1001, 1001, False, warn=80) == "exceeds"
    assert cc.verdict(1000, 1000, 1000, False, warn=80) == "tight"        # exactly full still loads
    assert cc.verdict(1000, 999, 999, False, warn=80) == "tight"


def test_exceeds_uses_the_sure_number_not_the_estimate():
    assert cc.verdict(1000, 900, 1500, True, warn=80) == "tight"          # an estimate above the limit is no proof
    assert cc.verdict(1000, 1001, 5, True, warn=80) == "exceeds"


def test_tight_starts_at_the_warning_share():
    assert cc.verdict(1000, 790, 799, False, warn=80) == "none"
    assert cc.verdict(1000, 790, 800, False, warn=80) == "tight"
    assert cc.verdict(1000, 400, 500, False, warn=50) == "tight"
    assert cc.verdict(1000, 400, 499, False, warn=50) == "none"


def test_unknown_only_when_unclear_and_the_sure_part_is_already_high():
    assert cc.verdict(1000, 800, None, True, warn=80) == "unknown"
    assert cc.verdict(1000, 799, None, True, warn=80) == "none"           # unclear with plenty of room stays quiet
    assert cc.verdict(1000, 800, None, False, warn=80) == "none"          # nothing unclear, no estimate: no reason to speak


def test_the_warning_share_comes_from_the_setting(monkeypatch):
    monkeypatch.setattr(settings, "capacity_warn_percent", 60)
    cap = capacity(limit=1000, base={"x": 590})
    assert assess("10.0.0.1\n10.0.0.2\n10.0.0.3\n10.0.0.4\n10.0.0.5\n10.0.0.6\n10.0.0.7\n10.0.0.8\n10.0.0.9\n10.0.0.10", cap=cap)["risk"] == "tight"
    monkeypatch.setattr(settings, "capacity_warn_percent", 99)
    assert assess("10.0.0.1\n10.0.0.2\n10.0.0.3\n10.0.0.4\n10.0.0.5\n10.0.0.6\n10.0.0.7\n10.0.0.8\n10.0.0.9\n10.0.0.10", cap=cap)["risk"] == "none"


def test_the_default_warning_share_is_eighty_percent():
    assert cc.warn_percent() == 80
    spec = runtime_settings.BY_KEY["capacity_warn_percent"]
    assert (spec.group, spec.minimum, spec.maximum) == ("operation", 50, 99)
    with pytest.raises(runtime_settings.SettingError):
        runtime_settings.validate(spec, 49)
    with pytest.raises(runtime_settings.SettingError):
        runtime_settings.validate(spec, 100)


def test_assess_gives_a_sure_overflow_on_a_full_firewall():
    cap = capacity(limit=3000)                                            # 2998 used of 3000
    result = assess("10.0.0.1\n10.0.0.2\n10.0.0.3", cap=cap)
    assert result["risk"] == "exceeds" and result["after_min"] == 3001 and result["limit"] == 3000
    assert assess("10.0.0.1\n10.0.0.2", cap=cap)["risk"] == "tight"       # exactly 3000 of 3000 loads


def test_a_tight_firewall_names_the_numbers():
    cap = capacity(limit=3100)
    result = assess("10.0.0.1\n10.0.0.2", cap=cap)
    assert result["risk"] == "tight" and (result["used"], result["after_min"], result["limit"]) == (2998, 3000, 3100)
    assert result["states"] is None and result["warn_percent"] == 80


# ── 5. A firewall that cannot be read ────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("body,reason", [
    (load("get_table_size_broken.json"), "limit_zero"),
    ({"result": "failed"}, "unreadable"),
    ({"status": "ok", "size": "x", "used": 5}, "unreadable"),
    ([], "unreadable"),
])
def test_unreadable_answers(body, reason):
    with pytest.raises(cc.Unavailable) as exc:
        cc._parse_tables(body)
    assert exc.value.reason == reason


def test_the_real_answers_are_read():
    fw1, fw2 = cc._parse_tables(load("get_table_size_fw1.json")), cc._parse_tables(load("get_table_size_fw2.json"))
    assert (fw1.limit, fw1.used, fw1.tables["bogons"], fw1.tables["bogonsv6"]) == (10_000_000, 2998, 2994, 0)
    assert (fw2.used, fw2.tables["bogonsv6"]) == (161_899, 158_901)
    assert cc._parse_states(load("pf_states.json")) == {"current": 89, "limit": 814_100}      # strings in the answer
    assert cc._parse_states(load("pf_states_failed.json")) is None


def _mock_capacity(respx_mock, base, tables=None, states="ok", aliases=None):
    respx_mock.get(f"{base}/api/firewall/alias/get_table_size").mock(
        return_value=httpx.Response(200, json=tables if tables is not None else load("get_table_size_fw1.json")))
    respx_mock.get(f"{base}/api/diagnostics/firewall/pf_states").mock(
        return_value=httpx.Response(200, json=load("pf_states.json" if states == "ok" else "pf_states_failed.json")))
    respx_mock.get(f"{base}/api/firewall/alias/searchItem").mock(
        return_value=httpx.Response(200, json=aliases if aliases is not None else load("search_item_fw1.json")))
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


async def _host(client, name="fw-cap1", base=FW1):
    return await _create_host(client, name, base)


async def _model_host(host_json):
    from app.models.host import OpnsenseHost
    async with SessionLocal() as db:
        return await db.get(OpnsenseHost, uuid.UUID(host_json["id"]))


@pytest.mark.asyncio
@pytest.mark.parametrize("failure,reason", [
    (httpx.Response(403, json={"status": 403}), "forbidden"),
    (httpx.ReadTimeout("slow"), "timeout"),
    (httpx.RemoteProtocolError("peer closed connection without sending complete message body"), "unreadable"),
    (httpx.ConnectError("down"), "unreadable"),
    (httpx.Response(500, json={}), "unreadable"),
])
async def test_an_unreadable_firewall_is_unavailable_never_a_blocker(client, respx_mock, failure, reason):
    host = await _model_host(await _host(client))
    respx_mock.get(url__regex=rf"{FW1}/api/firewall/alias/(get_table_size|getTableSize)").mock(
        side_effect=failure if isinstance(failure, Exception) else None, return_value=failure if not isinstance(failure, Exception) else None)
    respx_mock.get(f"{FW1}/api/diagnostics/firewall/pf_states").mock(return_value=httpx.Response(200, json=load("pf_states.json")))
    with pytest.raises(cc.Unavailable) as exc:
        await cc.read_capacity(host, fresh=True)
    assert exc.value.reason == reason


@pytest.mark.asyncio
@pytest.mark.parametrize("answer,reason", [(load("get_table_size_broken.json"), "limit_zero"), ({"result": "failed"}, "unreadable")])
async def test_check_host_reports_unavailable_with_the_reason(client, respx_mock, answer, reason):
    host_json = await _host(client)
    _mock_capacity(respx_mock, FW1, tables=answer)
    created = await client.post("/api/aliases", json={"name": "probe", "type": "host", "content": "10.0.0.1", "target_host_ids": [host_json["id"]]})
    check = (await client.get(f"/api/aliases/{created.json()['id']}/capacity-check")).json()
    assert check["risk"] == "none"
    assert check["hosts"][0]["status"] == "unavailable" and check["hosts"][0]["reason"] == reason


@pytest.mark.asyncio
async def test_the_camel_case_spelling_is_tried_when_the_firewall_refuses_the_first(client, respx_mock):
    host = await _model_host(await _host(client))
    respx_mock.get(f"{FW1}/api/firewall/alias/get_table_size").mock(return_value=httpx.Response(403, json={}))
    respx_mock.get(f"{FW1}/api/firewall/alias/getTableSize").mock(return_value=httpx.Response(200, json=load("get_table_size_fw1.json")))
    respx_mock.get(f"{FW1}/api/diagnostics/firewall/pf_states").mock(return_value=httpx.Response(200, json=load("pf_states_failed.json")))
    result = await cc.read_capacity(host, fresh=True)
    assert result.limit == LIMIT and result.states is None              # unreadable states change nothing else


@pytest.mark.asyncio
async def test_states_that_cannot_be_read_do_not_make_the_firewall_unreadable(client, respx_mock):
    """The states are only shown ("Lobby: Dashboard" may be missing on the API key): the table numbers still decide."""
    host = await _model_host(await _host(client))
    respx_mock.get(f"{FW1}/api/firewall/alias/get_table_size").mock(return_value=httpx.Response(200, json=load("get_table_size_fw1.json")))
    respx_mock.get(f"{FW1}/api/diagnostics/firewall/pf_states").mock(return_value=httpx.Response(403, json={}))
    result = await cc.read_capacity(host, fresh=True)
    assert result.limit == LIMIT and result.used == 2998 and result.states is None


# ── 6. Per node: a CARP pair reports the tight node only ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_each_node_is_judged_on_its_own_numbers(client, respx_mock):
    h1, h2 = await _host(client, "fw-cap1", FW1), await _host(client, "fw-cap2", FW2)
    # node 2 carries 158 901 bogonsv6 entries more; its limit is smaller (a small machine)
    _mock_capacity(respx_mock, FW1, tables=table_size(limit=170_000))
    _mock_capacity(respx_mock, FW2, tables=table_size({"bogonsv6": 158_901}, limit=170_000))
    created = await client.post("/api/aliases", json={"name": "probe", "type": "host", "content": "\n".join(f"10.8.{i // 250}.{i % 250 + 1}" for i in range(500)),
                                                      "target_host_ids": [h1["id"], h2["id"]]})
    check = (await client.get(f"/api/aliases/{created.json()['id']}/capacity-check")).json()
    by_name = {h["host_name"]: h for h in check["hosts"]}
    assert by_name["fw-cap1"]["risk"] == "none" and by_name["fw-cap1"]["after_min"] == 2998 + 500
    assert by_name["fw-cap2"]["risk"] == "tight" and by_name["fw-cap2"]["after_min"] == 161_899 + 500
    assert check["risk"] == "tight"


# ── 7. The rollout ───────────────────────────────────────────────────────────────────────────────────────────

def _reads(respx_mock, name="get_table_size"):
    return [c for c in respx_mock.calls if c.request.url.path.endswith(f"/{name}")]


def _writes(respx_mock):
    return [c for c in respx_mock.calls if c.request.method != "GET"]


def _mock_alias_push(respx_mock, base):
    respx_mock.post(f"{base}/api/firewall/alias/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "alias-uuid-1"}))
    respx_mock.post(f"{base}/api/firewall/alias/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))


async def _alias(client, host_ids, content, name="probe", type_="host"):
    created = await client.post("/api/aliases", json={"name": name, "type": type_, "content": content, "target_host_ids": host_ids})
    assert created.status_code == 201, created.text
    return created.json()["id"]


async def _audit(action):
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "alias", AuditEvent.action == action))).all()
    return [e for e in rows if e.details and e.details.get("path")]


@pytest.mark.asyncio
async def test_a_sure_overflow_refuses_the_rollout_and_writes_nothing(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1, tables=table_size(limit=3000))
    _mock_alias_push(respx_mock, FW1)
    alias_id = await _alias(client, [host["id"]], "10.0.0.1\n10.0.0.2\n10.0.0.3")
    refused = await client.post(f"/api/aliases/{alias_id}/deploy")
    assert refused.status_code == 409
    detail = refused.json()["detail"]
    assert detail["code"] == "CAPACITY_EXCEEDED"
    assert detail["params"] == {"host": "fw-cap1", "limit": 3000, "after": 3001}
    assert _writes(respx_mock) == []                                       # not one POST reached the firewall
    # no way around it: the acknowledgement of the management check does not help
    token = (await client.get(f"/api/aliases/{alias_id}/preview")).json()["token"]
    again = await client.post(f"/api/aliases/{alias_id}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert again.status_code == 409 and again.json()["detail"]["code"] == "CAPACITY_EXCEEDED"
    assert _writes(respx_mock) == []
    # the numbers are in the audit entry of the refused request
    entries = [e for e in await _audit("deploy") if e.status == "rejected"]
    assert entries and entries[0].details["capacity"] == [{"host_name": "fw-cap1", "risk": "exceeds", "limit": 3000, "used": 2998,
                                                          "after_min": 3001, "after_estimate": 3001}]


@pytest.mark.asyncio
async def test_exactly_full_still_goes_through(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1, tables=table_size(limit=3000))
    _mock_alias_push(respx_mock, FW1)
    alias_id = await _alias(client, [host["id"]], "10.0.0.1\n10.0.0.2")
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200


@pytest.mark.asyncio
async def test_a_tight_firewall_only_gets_a_hint_and_the_rollout_goes_through(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1, tables=table_size(limit=3100))
    _mock_alias_push(respx_mock, FW1)
    alias_id = await _alias(client, [host["id"]], "10.0.0.1")
    check = (await client.get(f"/api/aliases/{alias_id}/capacity-check")).json()
    assert check["risk"] == "tight" and check["hosts"][0]["limit"] == 3100
    done = await client.post(f"/api/aliases/{alias_id}/deploy")
    assert done.status_code == 200 and done.json()["deployments"][0]["status"] == "pending"
    entries = [e for e in await _audit("deploy") if e.status == "accepted"]
    assert entries and entries[0].details["capacity"][0]["risk"] == "tight"


@pytest.mark.asyncio
async def test_an_unreadable_firewall_does_not_stop_the_rollout(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1, tables={"result": "failed"})
    _mock_alias_push(respx_mock, FW1)
    alias_id = await _alias(client, [host["id"]], "10.0.0.1")
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200


@pytest.mark.asyncio
async def test_quiet_when_there_is_plenty_of_room(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1)
    _mock_alias_push(respx_mock, FW1)
    alias_id = await _alias(client, [host["id"]], "10.0.0.1")
    check = (await client.get(f"/api/aliases/{alias_id}/capacity-check")).json()
    assert check["risk"] == "none" and check["hosts"][0]["status"] == "ok"
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    assert [e for e in await _audit("deploy") if e.details and "capacity" in e.details] == []


@pytest.mark.asyncio
async def test_a_port_alias_is_not_checked(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1, tables=table_size(limit=3000))
    _mock_alias_push(respx_mock, FW1)
    alias_id = await _alias(client, [host["id"]], "80\n443", type_="port", name="web_ports")
    check = (await client.get(f"/api/aliases/{alias_id}/capacity-check")).json()
    assert check["hosts"][0]["status"] == "not_applicable"
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200


@pytest.mark.asyncio
async def test_a_missing_site_variable_is_skipped(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1)
    alias_id = await _alias(client, [host["id"]], "{{NOT_SET}}")
    check = (await client.get(f"/api/aliases/{alias_id}/capacity-check")).json()
    assert check["hosts"][0]["status"] == "skipped" and check["risk"] == "none"


@pytest.mark.asyncio
async def test_one_overflowing_node_refuses_the_whole_rollout(client, respx_mock):
    h1, h2 = await _host(client, "fw-cap1", FW1), await _host(client, "fw-cap2", FW2)
    _mock_capacity(respx_mock, FW1)
    _mock_capacity(respx_mock, FW2, tables=table_size({"bogonsv6": 158_901}, limit=161_900))
    _mock_alias_push(respx_mock, FW1)
    _mock_alias_push(respx_mock, FW2)
    alias_id = await _alias(client, [h1["id"], h2["id"]], "10.0.0.1\n10.0.0.2")
    refused = await client.post(f"/api/aliases/{alias_id}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["params"]["host"] == "fw-cap2"
    assert _writes(respx_mock) == []


# ── 8. The cache ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_preview_may_use_the_cache_the_rollout_reads_afresh(client, respx_mock):
    host_json = await _host(client)
    _mock_capacity(respx_mock, FW1)
    alias_id = await _alias(client, [host_json["id"]], "10.0.0.1")
    await client.get(f"/api/aliases/{alias_id}/capacity-check")
    await client.get(f"/api/aliases/{alias_id}/capacity-check")
    assert len(_reads(respx_mock)) == 1                                           # the second preview used the copy
    _mock_alias_push(respx_mock, FW1)
    await client.post(f"/api/aliases/{alias_id}/deploy")
    assert len(_reads(respx_mock)) == 2                                           # the rollout asked the firewall again


@pytest.mark.asyncio
async def test_a_write_to_the_firewall_drops_the_copy(client, respx_mock):
    host_json = await _host(client)
    host = await _model_host(host_json)
    _mock_capacity(respx_mock, FW1)
    await cc.read_capacity(host)
    await cc.read_capacity(host)
    assert len(_reads(respx_mock)) == 1
    time.sleep(0.01)
    opnsense_client._last_write[str(host.id)] = time.monotonic()           # a write ended after the copy was read
    await cc.read_capacity(host)
    assert len(_reads(respx_mock)) == 2


@pytest.mark.asyncio
async def test_the_copy_is_dropped_after_a_minute(client, respx_mock, monkeypatch):
    host = await _model_host(await _host(client))
    _mock_capacity(respx_mock, FW1)
    await cc.read_capacity(host)
    monkeypatch.setattr(cc, "CACHE_SECONDS", -1)
    await cc.read_capacity(host)
    assert len(_reads(respx_mock)) == 2


# ── 9. Permissions and the capacity card ─────────────────────────────────────────────────────────────────────

def test_the_new_routes_are_in_the_permission_table():
    from app import route_permissions
    table = {(m, p): perm for m, p, perm, _ in route_permissions.ROUTES}
    assert table[("GET", "/api/aliases/{alias_id}/capacity-check")] == "policy.read"
    assert table[("GET", "/api/hosts/{host_id}/capacity")] == "hosts.read"


@pytest.mark.asyncio
async def test_the_capacity_card_shows_the_numbers_of_the_firewall(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1, tables=table_size({"bogonsv6": 158_901, "big": 7, "mid": 5, "small": 3, "tiny": 1}))
    card = (await client.get(f"/api/hosts/{host['id']}/capacity")).json()
    assert card["status"] == "ok"
    assert card["tables"] == {"used": 2998 + 158_901 + 16, "limit": LIMIT, "percent": 1.6}
    assert card["states"] == {"current": 89, "limit": 814_100}
    assert [t["name"] for t in card["largest"]] == ["bogonsv6", "bogons", "big", "mid", "small"]
    assert card["largest"][0] == {"name": "bogonsv6", "count": 158_901}
    assert [m for m in respx_mock.calls if m.request.method != "GET"] == []


@pytest.mark.asyncio
async def test_the_capacity_card_without_readable_states(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1, states="failed")
    card = (await client.get(f"/api/hosts/{host['id']}/capacity")).json()
    assert card["status"] == "ok" and card["states"] is None and card["tables"]["limit"] == LIMIT


@pytest.mark.asyncio
async def test_the_capacity_card_of_an_unreadable_firewall(client, respx_mock):
    host = await _host(client)
    _mock_capacity(respx_mock, FW1, tables=load("get_table_size_broken.json"))
    card = await client.get(f"/api/hosts/{host['id']}/capacity")
    assert card.status_code == 200 and card.json() == {"status": "unavailable", "reason": "limit_zero"}


@pytest.mark.asyncio
async def test_the_capacity_card_of_an_unknown_host(client):
    assert (await client.get(f"/api/hosts/{uuid.uuid4()}/capacity")).status_code == 404
