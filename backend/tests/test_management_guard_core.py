"""R12 core: the cached picture of a firewall dies with a write to it, the check that guards a real push reads again,
and the bulk dialog can ask about all selected rules together (GET /api/rules/bulk/management-check)."""
import uuid

import httpx
import pytest

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import opnsense_client
from app.services.rule_analysis import context as ctx_mod
from tests.test_deploy_parallel import limit
from tests.test_rule_analysis_api import FW, _mock_fw
from tests.test_rule_usage_overlap import _rule
from tests.test_rules import _create_host

ADMIN_PC = "10.20.30.50"
OTHER = "https://198.51.100.210"


@pytest.fixture(autouse=True)
def _fresh_cache():
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()
    yield
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()


def _own(monkeypatch, address=ADMIN_PC):
    async def seen_from(host):
        return address
    monkeypatch.setattr(opnsense_client, "own_source_address", seen_from)


def _searches(respx_mock) -> int:
    return sum(1 for c in respx_mock.calls if c.request.url.path.endswith("/firewall/filter/searchRule"))


async def _host_model(client, base=FW, name="fw-a"):
    created = await _create_host(client, name, base)
    async with SessionLocal() as db:
        return created, await db.get(OpnsenseHost, uuid.UUID(created["id"]))


def _write(respx_mock, path="/api/firewall/filter/apply", response=None):
    return respx_mock.post(f"{FW}{path}").mock(return_value=response or httpx.Response(200, json={"status": "ok"}))


# ── The cached picture ───────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_picture_is_reused_until_something_is_written_to_the_firewall(client, respx_mock):
    _mock_fw(respx_mock)
    _write(respx_mock)
    _, host = await _host_model(client)
    await ctx_mod.load_context(host)
    await ctx_mod.load_context(host)
    assert _searches(respx_mock) == 1                       # the second read came from the copy
    await opnsense_client._request(host, "POST", "/firewall/filter/apply")
    await ctx_mod.load_context(host)
    assert _searches(respx_mock) == 2                       # the write made the copy stale


@pytest.mark.asyncio
async def test_a_write_that_failed_or_got_no_reply_also_discards_the_picture(client, respx_mock):
    """The firewall may have executed it although the answer was an error or never came."""
    _mock_fw(respx_mock)
    _, host = await _host_model(client)
    for answer in (httpx.Response(500, text="boom"), httpx.ReadTimeout("slow")):
        ctx_mod.clear_cache()
        before = _searches(respx_mock)
        await ctx_mod.load_context(host)
        respx_mock.post(f"{FW}/api/firewall/filter/apply").mock(side_effect=[answer])
        with pytest.raises(opnsense_client.OpnsenseAPIError):
            await opnsense_client._request(host, "POST", "/firewall/filter/apply")
        await ctx_mod.load_context(host)
        assert _searches(respx_mock) - before == 2


@pytest.mark.asyncio
async def test_reads_that_happen_to_be_posts_do_not_discard_the_picture(client, respx_mock):
    refs = _mock_fw(respx_mock)
    _, host = await _host_model(client)
    await ctx_mod.load_context(host)
    await opnsense_client._request(host, "POST", "/firewall/alias_util/findReferences", json={"ip": "10.0.0.1"})
    assert refs.call_count == 1
    await ctx_mod.load_context(host)
    assert _searches(respx_mock) == 1


@pytest.mark.asyncio
async def test_diagnostics_do_not_discard_the_picture(client, respx_mock):
    """Ping, traceroute and the like are POSTs, but they change nothing on the firewall."""
    _mock_fw(respx_mock)
    respx_mock.post(f"{FW}/api/diagnostics/ping/start/job1").mock(return_value=httpx.Response(200, json={"job_id": "job1"}))
    _, host = await _host_model(client)
    await ctx_mod.load_context(host)
    await opnsense_client._request(host, "POST", "/diagnostics/ping/start/job1")
    await ctx_mod.load_context(host)
    assert _searches(respx_mock) == 1


@pytest.mark.asyncio
async def test_a_write_to_one_firewall_leaves_the_others_alone(client, respx_mock):
    _mock_fw(respx_mock)
    _mock_fw(respx_mock, OTHER)
    respx_mock.post(f"{OTHER}/api/firewall/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _, a = await _host_model(client, FW, "fw-a")
    _, b = await _host_model(client, OTHER, "fw-b")
    await ctx_mod.load_context(a)
    await ctx_mod.load_context(b)
    await opnsense_client._request(b, "POST", "/firewall/filter/apply")
    await ctx_mod.load_context(a)
    assert _searches(respx_mock) == 2                       # a: copy reused; b was read once more only when asked
    await ctx_mod.load_context(b)
    assert _searches(respx_mock) == 3


@pytest.mark.asyncio
async def test_a_copy_that_was_being_read_while_a_write_ended_is_not_reused(client, respx_mock):
    _mock_fw(respx_mock)
    _, host = await _host_model(client)
    ctx = await ctx_mod.load_context(host)
    opnsense_client._last_write[str(host.id)] = ctx.started_at + 0.001      # a write ended after the reading began
    await ctx_mod.load_context(host)
    assert _searches(respx_mock) == 2


# ── The check that guards a push ─────────────────────────────────────────────────────────────────────────────

async def _two_pass_rules(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch)
    respx_mock.post(f"{FW}/api/firewall/filter/addRule").mock(
        side_effect=[httpx.Response(200, json={"result": "saved", "uuid": u}) for u in ("u-1", "u-2")])
    _write(respx_mock)
    host = await _create_host(client, "fw-a", FW)
    rules = [await _rule(client, [host["id"]], f"pass {n}", action="pass", destination_port=str(2000 + n)) for n in (1, 2)]
    items = []
    for rule in rules:
        items.append({"rule_id": rule["id"], "preview_token": (await client.get(f"/api/rules/{rule['id']}/preview")).json()["token"]})
    return host, rules, items


@pytest.mark.asyncio
async def test_a_bulk_deploy_is_judged_on_a_fresh_reading_of_the_firewall(client, respx_mock, monkeypatch):
    host, rules, items = await _two_pass_rules(client, respx_mock, monkeypatch)
    ctx_mod.clear_cache()
    for rule in rules:
        assert (await client.get(f"/api/rules/{rule['id']}/management-check")).status_code == 200      # warms the copy
    before, read_before_the_write = _searches(respx_mock), []
    add = respx_mock.post(f"{FW}/api/firewall/filter/addRule")
    add.mock(side_effect=lambda r: read_before_the_write.append(_searches(respx_mock)) or httpx.Response(200, json={"result": "saved", "uuid": f"u-{len(read_before_the_write)}"}))
    resp = await client.post("/api/rules/bulk/deploy", json={"items": items})
    assert resp.status_code == 200 and resp.json()["deployed"] == 2, resp.text
    assert read_before_the_write[0] > before                 # read again for the check, the copy was not enough


@pytest.mark.asyncio
async def test_rule_after_rule_every_rule_is_checked_against_a_fresh_reading(client, respx_mock, monkeypatch):
    limit(monkeypatch, 1)
    _host, _rules, items = await _two_pass_rules(client, respx_mock, monkeypatch)
    ctx_mod.clear_cache()
    before = _searches(respx_mock)
    resp = await client.post("/api/rules/bulk/deploy", json={"items": items})
    assert resp.status_code == 200 and resp.json()["deployed"] == 2, resp.text
    assert _searches(respx_mock) - before >= 2               # one reading per rule, not one for both


@pytest.mark.asyncio
async def test_a_warm_copy_is_not_enough_for_the_check_before_a_push(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch)
    respx_mock.post(f"{FW}/api/firewall/filter/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "u-1"}))
    _write(respx_mock)
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, [host["id"]], "pass", action="pass", destination_port="2001")
    assert (await client.get(f"/api/rules/{rule['id']}/management-check")).status_code == 200   # warms the copy
    warm = _searches(respx_mock)
    assert (await client.get(f"/api/rules/{rule['id']}/management-check")).status_code == 200
    assert _searches(respx_mock) == warm                    # the hint next to the preview may use the copy
    token = (await client.get(f"/api/rules/{rule['id']}/preview")).json()["token"]
    assert (await client.post(f"/api/rules/{rule['id']}/deploy", json={"preview_token": token})).status_code == 200
    assert _searches(respx_mock) > warm                     # the deploy read the firewall again


# ── All selected rules together (bulk dialog) ────────────────────────────────────────────────────────────────

async def _bulk_check(client, ids, **kw):
    return await client.get("/api/rules/bulk/management-check", params=[("rule_id", i) for i in ids], **kw)


@pytest.mark.asyncio
async def test_one_rule_in_the_bulk_check_gives_the_answer_of_the_single_check(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    risky = await _rule(client, [host["id"]], "block all", protocol="any", source_net="any", destination_port="", placement="top")
    safe = await _rule(client, [host["id"]], "pass", action="pass", destination_port="2001")
    for rule in (risky, safe):
        single = (await client.get(f"/api/rules/{rule['id']}/management-check")).json()
        bulk = (await _bulk_check(client, [rule["id"]])).json()
        assert bulk["risk"] == single["risk"]
        assert [h["risk"] for h in bulk["hosts"]] == [h["risk"] for h in single["hosts"]]


@pytest.mark.asyncio
async def test_a_risky_rule_among_harmless_ones_makes_the_whole_selection_risky(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    safe = await _rule(client, [host["id"]], "pass", action="pass", destination_port="2001")
    risky = await _rule(client, [host["id"]], "block all", protocol="any", source_net="any", destination_port="", placement="top")
    assert (await _bulk_check(client, [safe["id"]])).json()["risk"] == "none"
    body = (await _bulk_check(client, [safe["id"], risky["id"]])).json()
    assert body["risk"] == "blocks" and [h["host_name"] for h in body["hosts"]] == ["fw-a"]     # one answer per firewall, not per rule


@pytest.mark.asyncio
async def test_the_bulk_check_answers_per_firewall_and_leaves_out_firewalls_no_rule_targets(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _mock_fw(respx_mock, OTHER)
    _own(monkeypatch)
    a = await _create_host(client, "fw-a", FW)
    await _create_host(client, "fw-b", OTHER)
    rule = await _rule(client, [a["id"]], "pass", action="pass", destination_port="2001")
    body = (await _bulk_check(client, [rule["id"]])).json()
    assert [h["host_name"] for h in body["hosts"]] == ["fw-a"]


@pytest.mark.asyncio
async def test_the_bulk_check_asks_once_for_a_repeated_rule_and_writes_nothing(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, [host["id"]], "pass", action="pass", destination_port="2001")
    resp = await _bulk_check(client, [rule["id"], rule["id"]])
    assert resp.status_code == 200 and len(resp.json()["hosts"]) == 1
    assert all(c.request.method == "GET" or c.request.url.path.endswith("findReferences") for c in respx_mock.calls)


@pytest.mark.asyncio
async def test_the_bulk_check_validates_its_input_and_is_not_taken_for_a_rule_id(client, respx_mock, monkeypatch, anon_client):
    _mock_fw(respx_mock)
    assert (await client.get("/api/rules/bulk/management-check")).status_code == 422                       # nothing selected
    assert (await _bulk_check(client, [str(uuid.uuid4()) for _ in range(51)])).status_code == 422          # more than a bulk run takes
    assert (await _bulk_check(client, ["not-a-uuid"])).status_code == 422
    assert (await _bulk_check(client, [str(uuid.uuid4())])).status_code == 404                              # unknown rule
    assert (await anon_client.get("/api/rules/bulk/management-check", params={"rule_id": str(uuid.uuid4())})).status_code == 401


@pytest.mark.asyncio
async def test_a_read_only_account_may_use_the_bulk_check(client, respx_mock, monkeypatch):
    from httpx import ASGITransport, AsyncClient
    from app.main import app
    _mock_fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, [host["id"]], "pass", action="pass", destination_port="2001")
    pw = "bulk-check-reader-1"
    assert (await client.post("/api/users", json={"username": "bulk-reader", "password": pw, "role": "read_only"})).status_code == 201
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as reader:
        assert (await reader.post("/api/auth/login", json={"username": "bulk-reader", "password": pw})).status_code == 200
        assert (await _bulk_check(reader, [rule["id"]])).status_code == 200
