"""1.47 A-13: what a settings roll-out does on each firewall (the table of docs/PLAN-1.47-DESIGN-B5.md 3.6), the desired value, the live cells of a matrix row."""
import pytest

from app.models.host import OpnsenseHost
from app.services import setting_rollout_service as svc
from tests.setting_rollout_support import ICMP, TARGET, TARGET_KEY, add_own, draft, fleet, preview, spec, tunable_spec
from tests.system_support import FakeSystem  # noqa: F401


def cell(**args) -> svc.Cell:
    return svc.Cell(OpnsenseHost(name="fw-x"), "ok", **args)


# ── the table, as a function ───────────────────────────────────────────────────────────────────────────────────
def test_tunable_apply_with_the_own_row_already_holding_the_value_is_none():
    assert svc.plan_action("tunable", "apply", {"tunable": ICMP, "value": "250"}, cell(uuid="u1", before={"tunable": ICMP, "value": "250", "descr": ""}))[0] == "none"


def test_tunable_apply_with_another_value_in_the_own_row_is_a_set():
    action, row, send = svc.plan_action("tunable", "apply", {"tunable": ICMP, "value": "250"}, cell(uuid="u1", before={"tunable": ICMP, "value": "200", "descr": ""}))
    assert (action, row) == ("set", "u1") and send == {"tunable": ICMP, "value": "250"}


def test_tunable_apply_without_an_own_row_and_the_value_is_the_built_in_one_is_none():
    assert svc.plan_action("tunable", "apply", {"tunable": ICMP, "value": "200"}, cell(default="200"))[0] == "none"


@pytest.mark.parametrize("default", ["200", None])
def test_tunable_apply_without_an_own_row_and_another_or_unknown_default_is_an_add(default):
    action, row, send = svc.plan_action("tunable", "apply", {"tunable": ICMP, "value": "250"}, cell(default=default))
    assert (action, row) == ("add", None) and send["value"] == "250"


def test_tunable_remove_deletes_the_own_row_and_leaves_a_firewall_without_one_alone():
    assert svc.plan_action("tunable", "remove", {}, cell(uuid="u1", before={"value": "1"}))[:2] == ("del", "u1")
    assert svc.plan_action("tunable", "remove", {}, cell(default="200"))[0] == "none"


def test_syslog_apply_equal_set_add_and_remove():
    row = {**TARGET, "enabled": "1"}
    assert svc.plan_action("syslog_destination", "apply", TARGET, cell(uuid="d1", before=row))[0] == "none"
    assert svc.plan_action("syslog_destination", "apply", {**TARGET, "description": "other"}, cell(uuid="d1", before=row))[:2] == ("set", "d1")
    assert svc.plan_action("syslog_destination", "apply", TARGET, cell())[:2] == ("add", None)
    assert svc.plan_action("syslog_destination", "remove", {}, cell(uuid="d1", before=row))[:2] == ("del", "d1")
    assert svc.plan_action("syslog_destination", "remove", {}, cell())[0] == "none"


def test_an_empty_log_target_port_counts_as_514():
    assert svc.plan_action("syslog_destination", "apply", {**TARGET, "port": ""}, cell(uuid="d1", before=TARGET))[0] == "none"


# ── the live cells ─────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_a_matrix_row_shows_own_row_default_and_type_per_firewall(client, respx_mock):
    (a, sys_a, _), (b, _, _) = await fleet(client, respx_mock, 2)
    add_own(sys_a, ICMP, "250", "mine")
    response = await client.get("/api/setting-rollouts/rows", params={"kind": "tunable", "key": ICMP, "host_ids": f"{a},{b}"})
    assert response.status_code == 200, response.text
    rows = {r["host_name"]: r for r in response.json()["rows"]}
    assert rows["fw-1"]["present"] is True and rows["fw-1"]["fields"]["value"] == "250" and rows["fw-1"]["type"] == "w"
    assert rows["fw-2"]["present"] is False and rows["fw-2"]["default"] == "200" and rows["fw-2"]["fields"] == {}


@pytest.mark.asyncio
async def test_the_preview_computes_the_action_live_for_every_firewall(client, respx_mock):
    fw = await fleet(client, respx_mock, 3)
    add_own(fw[0][1], ICMP, "250")      # fw-1 holds it already
    add_own(fw[1][1], ICMP, "100")      # fw-2: another value
    plan = (await preview(client, tunable_spec([f[0] for f in fw]))).json()
    actions = {r["host_name"]: r["action"] for r in plan["rows"]}
    assert actions == {"fw-2": "set", "fw-3": "add"} and plan["skipped_unchanged"] == ["fw-1"]
    assert plan["can_execute"] is True and plan["mode"] == "apply"
    assert {r["host_name"]: r["type"] for r in plan["rows"]} == {"fw-2": "w", "fw-3": "w"}


@pytest.mark.asyncio
async def test_a_reference_firewall_gives_the_desired_fields(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    fw[0][1].dests["d-ref"] = {"enabled": "1", "transport": "udp4", "program": "", "level": "", "facility": "", "hostname": "192.0.2.10", "port": "514", "rfc5424": "0", "description": "central"}
    body = spec("syslog_destination", TARGET_KEY, "apply", [fw[1][0]], reference=fw[0][0])
    plan = (await preview(client, body)).json()
    (row,) = plan["rows"]
    assert row["action"] == "add" and row["send"]["hostname"] == "192.0.2.10" and row["send"]["description"] == "central" and plan["source"]["type"] == "reference"


@pytest.mark.asyncio
async def test_a_reference_without_the_row_is_refused_for_a_log_target_but_a_tunable_gives_its_built_in_value(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    missing = await preview(client, spec("syslog_destination", TARGET_KEY, "apply", [fw[1][0]], reference=fw[0][0]))
    assert missing.status_code == 422 and missing.json()["detail"]["code"] == "SETTING_REFERENCE_MISSING"
    ok = await preview(client, spec("tunable", ICMP, "apply", [fw[1][0]], reference=fw[0][0]))
    assert ok.status_code == 200 and ok.json()["can_execute"] is False and ok.json()["rows"][0]["action"] == "none"      # the built-in value is the value fw-2 already has


@pytest.mark.asyncio
async def test_a_typed_value_is_checked_like_the_single_form(client, respx_mock):
    fw = await fleet(client, respx_mock, 1)
    for bad in (spec("tunable", ICMP, "apply", [fw[0][0]], {"tunable": ICMP, "value": ""}),
                spec("tunable", ICMP, "apply", [fw[0][0]], {"tunable": "other.name", "value": "1"}),            # the key does not name the row
                spec("syslog_destination", TARGET_KEY, "apply", [fw[0][0]], {**TARGET, "port": "99999"}),
                spec("tunable", ICMP, "apply", [fw[0][0]], {"tunable": ICMP, "value": "1", "bogus": "x"})):
        response = await preview(client, bad)
        assert response.status_code == 422, bad


@pytest.mark.asyncio
async def test_the_draft_leaves_out_firewalls_where_nothing_changes_and_freezes_the_rest(client, respx_mock):
    fw = await fleet(client, respx_mock, 3)
    add_own(fw[0][1], ICMP, "250")
    created = await draft(client, tunable_spec([f[0] for f in fw]))
    assert created["status"] == "draft" and [i["host_name"] for i in created["items"]] == ["fw-2", "fw-3"] and created["skipped_unchanged"] == ["fw-1"]
    assert {i["action"] for i in created["items"]} == {"add"} and created["options"]["canary_host_id"] == fw[1][0]
    assert all(f[1].item_writes == [] for f in fw)                 # a draft writes nothing


@pytest.mark.asyncio
async def test_a_draft_where_nothing_changes_is_refused(client, respx_mock):
    fw = await fleet(client, respx_mock, 1)
    response = await client.post("/api/setting-rollouts", json=tunable_spec([fw[0][0]], value="200"))
    assert response.status_code == 409 and "nothing_to_change" in response.json()["detail"]["params"]["reasons"]


@pytest.mark.asyncio
async def test_a_firewall_without_the_api_is_a_block(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    fw[1][1].tunables_api = False
    plan = (await preview(client, tunable_spec([f[0] for f in fw]))).json()
    assert plan["can_execute"] is False and any(b["code"] == "tunable_api_missing" and b["host"] == "fw-2" for b in plan["blocks"])
    refused = await client.post("/api/setting-rollouts", json=tunable_spec([f[0] for f in fw]))
    assert refused.status_code == 409


@pytest.mark.asyncio
async def test_a_blocked_name_is_blocked_for_the_whole_roll_out(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    body = spec("tunable", "net.inet.ip.forwarding", "apply", [f[0] for f in fw], {"tunable": "net.inet.ip.forwarding", "value": "0"})
    plan = (await preview(client, body)).json()
    assert plan["can_execute"] is False and {b["code"] for b in plan["blocks"]} == {"tunable_blocked"}


@pytest.mark.asyncio
async def test_two_log_targets_with_the_same_key_cannot_be_told_apart(client, respx_mock):
    fw = await fleet(client, respx_mock, 1, destinations=[TARGET, TARGET])
    plan = (await preview(client, spec("syslog_destination", TARGET_KEY, "remove", [fw[0][0]]))).json()
    assert plan["can_execute"] is False and any(b["code"] == "syslog_key_ambiguous" for b in plan["blocks"])
