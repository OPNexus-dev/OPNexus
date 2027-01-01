"""1.47 A-12 (S13, S14): fixing a deviation from the baseline - the plan (what can be fixed and why the rest cannot), the preview, the fix and its confirmation.

The world is that of test_baseline_reassert (a firewall with one deployed object that somebody changed by hand, a stateful fake firewall) plus the two files the
comparison needs: the baseline (the object as OPNexus rolled it out) and the newest backup (the object with the hand change). Rule of the plan: doubt means
"not fixable", with a reason; every reason has a test where only that one condition is missing. Checks that make the write safe have tests that fail when the
check is switched off (see the mutation run in the package report)."""
import uuid

import pytest
from sqlalchemy import select, update

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.services import backup_store, baseline_fix_service as fix, baseline_map, baseline_service, rule_management_guard_service
from tests.test_baseline_map import _el, _payload, _xml
from tests.test_baseline_reassert import (BLOCKS, REMOTE, TABLE, _deployment, _flat, _guard_quiet, _world)  # noqa: F401 (the autouse fixture)


def _nest(flat: dict) -> dict:
    out: dict = {}
    for key, value in flat.items():
        node = out
        *path, last = key.split(".")
        for part in path:
            node = node.setdefault(part, {})
        node[last] = value
    return out


def _element(kind: str, ident: str = REMOTE, **changes) -> str:
    """The XML element of the object as the firewall keeps it; ``changes`` are dotted keys of the payload (a hand change) or fields outside it."""
    flat = {k: ("" if v is None else v) for k, v in _flat({k: v for k, v in _payload(kind).items() if k != "placement"}).items()}
    flat.update(changes)
    tag = "alias" if kind == "alias" else "rule"
    return f'<{tag} uuid="{ident}">' + "".join(_el(k, v) for k, v in _nest(flat).items()) + "<sequence>7</sequence></" + tag + ">"


def _files(kind: str, **changes) -> tuple[bytes, bytes]:
    return _xml(**{kind: [_element(kind)]}), _xml(**{kind: [_element(kind, **changes)]})


async def _fix_world(client, respx_mock, kind="alias", *, hand=True, changes=None, name="fw1"):
    """The deployed object, the baseline (as rolled out) and the newest backup (with the hand change)."""
    fw, object_id, host_id, payload = await _world(client, respx_mock, kind, hand=hand, name=name)
    field, hand_value = TABLE[kind][7], TABLE[kind][8]
    base, newest = _files(kind, **(changes if changes is not None else ({field: hand_value} if hand else {})))
    baseline_snap = backup_store.save_snapshot(host_id, base)
    async with SessionLocal() as db:
        await baseline_service.set_baseline(db, await db.get(OpnsenseHost, host_id), baseline_snap, "alice")
    backup_store.save_snapshot(host_id, newest)
    return fw, object_id, host_id, payload


async def _plan(client, host_id):
    resp = await client.get(f"/api/hosts/{host_id}/baseline/fix-plan")
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _preview(client, host_id, ids):
    return await client.post(f"/api/hosts/{host_id}/baseline/fix/preview", json={"action_ids": ids})


async def _fix(client, host_id, ids, token, **kw):
    return await client.post(f"/api/hosts/{host_id}/baseline/fix", json={"action_ids": ids, "preview_token": token, **kw})


async def _ready(client, host_id):
    """(action id, preview) of the only action of the plan."""
    plan = await _plan(client, host_id)
    assert len(plan["actions"]) == 1, plan
    action_id = plan["actions"][0]["id"]
    preview = await _preview(client, host_id, [action_id])
    assert preview.status_code == 200, preview.text
    return action_id, preview.json()


# ── S13: the plan ─────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(TABLE))
async def test_a_hand_changed_object_of_opnexus_is_fixable_for_each_of_the_six_kinds(client, respx_mock, kind):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, kind)
    plan = await _plan(client, host_id)
    assert [a["kind"] for a in plan["actions"]] == [kind] and plan["other"] == 0
    action = plan["actions"][0]
    assert action["object_id"] == str(object_id) and action["title"]
    entries = [e for e in plan["entries"] if e["action_id"] == action["id"]]
    assert entries and all(e["way"] == "reassert" and e["reason"] is None and e["change"] == "changed" for e in entries)
    assert sorted(action["entry_ids"]) == sorted(e["id"] for e in entries)
    assert fw.writes() == [] and not any(m == "GET" for m, _p in fw.calls)                # the plan asks no firewall


@pytest.mark.asyncio
async def test_the_plan_names_no_value_and_no_identifier_of_the_firewall(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    text = (await client.get(f"/api/hosts/{host_id}/baseline/fix-plan")).text
    assert TABLE["alias"][8] not in text and REMOTE not in text and "203.0.113" not in text
    assert "deployment_id" not in text and "ident" not in text


@pytest.mark.asyncio
async def test_a_firewall_without_a_deviation_has_nothing_to_fix(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias", hand=False)
    plan = await _plan(client, host_id)
    assert plan["actions"] == [] and plan["entries"] == []


@pytest.mark.asyncio
async def test_without_a_baseline_the_plan_answers_404(client, respx_mock):
    fw, object_id, host_id, _ = await _world(client, respx_mock, "alias")
    resp = await client.get(f"/api/hosts/{host_id}/baseline/fix-plan")
    assert resp.status_code == 404 and resp.json()["detail"]["code"] == "BASELINE_NOT_FOUND"


async def _reasons(client, host_id) -> set[str | None]:
    return {e["reason"] for e in (await _plan(client, host_id))["entries"]}


@pytest.mark.asyncio
async def test_an_object_that_opnexus_never_rolled_out_is_not_fixable(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    async with SessionLocal() as db:
        await db.execute(AliasDeployment.__table__.delete())
        await db.commit()
    plan = await _plan(client, host_id)
    assert plan["actions"] == [] and await _reasons(client, host_id) == {"unmanaged_object"}


@pytest.mark.asyncio
async def test_a_deployment_of_another_firewall_does_not_make_the_object_fixable_here(client, respx_mock):
    from tests.test_rules import _create_host
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    from tests.test_baseline_reassert import Firewall
    Firewall(respx_mock, "https://fw-other.test", "alias", [])                  # adding a firewall asks it for its CARP state
    other = await _create_host(client, "fw-other", "https://fw-other.test")
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).values(host_id=uuid.UUID(other["id"])))
        await db.commit()
    assert (await _plan(client, host_id))["actions"] == [] and await _reasons(client, host_id) == {"unmanaged_object"}


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["pending", "error", "revert_failed"])
async def test_a_deployment_that_is_not_settled_is_not_fixable(client, respx_mock, status):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).values(status=status))
        await db.commit()
    assert (await _plan(client, host_id))["actions"] == [] and await _reasons(client, host_id) == {"deployment_busy"}


@pytest.mark.asyncio
async def test_a_deployment_the_firewall_took_back_names_its_own_reason_and_the_way(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).values(status="reverted"))
        await db.commit()
    assert (await _plan(client, host_id))["actions"] == [] and await _reasons(client, host_id) == {"deployment_reverted"}


@pytest.mark.asyncio
async def test_an_object_that_opnexus_sends_differently_from_the_baseline_is_not_fixable_central_wins(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    async with SessionLocal() as db:
        row = (await db.scalars(select(AliasDeployment))).one()
        row.last_payload = {**row.last_payload, "content": "203.0.113.250"}
        await db.commit()
    assert (await _plan(client, host_id))["actions"] == [] and await _reasons(client, host_id) == {"central_differs"}


@pytest.mark.asyncio
async def test_a_hand_change_of_a_field_opnexus_does_not_send_is_not_fixable(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias", hand=False, changes={"sequence": 9})
    plan = await _plan(client, host_id)
    assert plan["actions"] == [] and await _reasons(client, host_id) == {"field_not_managed"}


@pytest.mark.asyncio
async def test_one_hand_change_in_a_field_opnexus_sends_and_one_in_a_field_it_does_not_leave_the_object_alone(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias", changes={"content": "203.0.113.99", "sequence": 9})
    plan = await _plan(client, host_id)
    assert plan["actions"] == [] and await _reasons(client, host_id) == {"field_not_managed", "object_partly_fixable"}
    assert {e["way"] for e in plan["entries"]} == {"none"}                      # half a repair is no repair: the whole object stays as it is


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["rule", "port_forward", "one_to_one"])
async def test_the_change_stamp_of_a_hand_edit_is_no_entry_and_the_fix_offers_only_the_real_field(client, respx_mock, kind):
    """RV3-V8: the firewall writes who and when into updated / created of the saved item; the comparison drops it, so the plan has one row for the hand-changed field only."""
    field, hand_value = TABLE[kind][7], TABLE[kind][8]
    stamp = {"updated.username": "root", "updated.time": "1797815999.9", "updated.description": "/ui made changes"}
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, kind, changes={field: hand_value, **stamp})
    plan = await _plan(client, host_id)
    assert [a["kind"] for a in plan["actions"]] == [kind]
    assert plan["entries"] and not any("updated" in e["path"] or "created" in e["path"] for e in plan["entries"])
    assert len(plan["entries"]) == 1 and plan["entries"][0]["path"].endswith(field)


@pytest.mark.asyncio
async def test_an_object_that_is_gone_from_the_firewall_is_not_fixable(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    backup_store.save_snapshot(host_id, _xml(alias=[]))
    plan = await _plan(client, host_id)
    assert plan["actions"] == [] and "managed_missing_live" in await _reasons(client, host_id)


@pytest.mark.asyncio
async def test_an_entry_outside_the_six_kinds_is_counted_and_never_fixable(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    changed = _xml(alias=[_element("alias")]).replace(b"<hostname>fw-a</hostname>", b"<hostname>fw-renamed</hostname>")
    backup_store.save_snapshot(host_id, changed)
    plan = await _plan(client, host_id)
    assert plan["other"] >= 1 and all(e["kind"] == "alias" for e in plan["entries"])


@pytest.mark.asyncio
async def test_the_plan_needs_the_right_to_read_backups(client, respx_mock):
    from tests.test_api_tokens import _bearer, _make
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    token = (await _make(client, scope="read", name="t-read"))["token"]
    async with _bearer(token) as bearer:
        assert (await bearer.get(f"/api/hosts/{host_id}/baseline/fix-plan")).status_code == 200
        assert (await bearer.post(f"/api/hosts/{host_id}/baseline/fix/preview", json={"action_ids": ["0" * 16]})).status_code == 403


# ── S14: the preview ──────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_preview_shows_what_the_firewall_has_and_what_would_be_written(client, respx_mock):
    fw, object_id, host_id, payload = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    item = preview["actions"][0]
    assert item["id"] == action_id and item["risks"] == [] and item["blocks"] == [] and preview["can_execute"] and not preview["needs_acknowledge"]
    assert [(f["field"], f["live"], f["desired"]) for f in item["fields"]] == [("content", "203.0.113.99", "203.0.113.7\n203.0.113.8")]
    assert len(preview["token"]) == 64 and fw.writes() == []                              # a preview writes nothing


@pytest.mark.asyncio
async def test_the_preview_token_depends_on_what_the_firewall_has(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, first = await _ready(client, host_id)
    fw.rows[0]["content"] = "203.0.113.55"                                                 # changed again by hand since the preview
    second = (await _preview(client, host_id, [action_id])).json()
    assert first["token"] != second["token"]


@pytest.mark.asyncio
async def test_a_preview_without_a_difference_is_blocked_and_nothing_is_to_be_written(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, _ = await _ready(client, host_id)
    fw.rows[0]["content"] = "203.0.113.7\n203.0.113.8"                                     # somebody already put it back
    preview = (await _preview(client, host_id, [action_id])).json()
    assert preview["can_execute"] is False and [b["code"] for b in preview["actions"][0]["blocks"]] == ["BASELINE_FIX_NOTHING_TO_CHANGE"]


@pytest.mark.asyncio
async def test_the_preview_refuses_nothing_selected_unknown_ids_and_too_many(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    assert (await _preview(client, host_id, [])).status_code == 422
    unknown = await _preview(client, host_id, ["f" * 16])
    assert unknown.status_code == 409 and unknown.json()["detail"]["code"] == "BASELINE_FIX_ACTION_GONE"          # a stale id has its own code (live test C, finding 6)
    many = await _preview(client, host_id, [f"{n:016x}" for n in range(fix.MAX_ACTIONS + 1)])
    assert many.status_code == 422 and many.json()["detail"]["code"] == "BASELINE_FIX_TOO_MANY"


@pytest.mark.asyncio
async def test_a_live_object_that_opnexus_cannot_describe_is_a_block_in_the_preview(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "rule")
    action_id, _ = await _ready(client, host_id)
    fw.rows[0]["interface"] = "lan,opt1"
    preview = (await _preview(client, host_id, [action_id])).json()
    assert [b["code"] for b in preview["actions"][0]["blocks"]] == ["BASELINE_FIX_LIVE_NOT_TRANSLATABLE"] and not preview["can_execute"]


@pytest.mark.asyncio
async def test_a_management_path_risk_is_shown_as_a_risk_that_needs_the_acknowledgement(client, respx_mock, monkeypatch):
    async def blocks(*a, **k):
        return BLOCKS
    monkeypatch.setattr(rule_management_guard_service, "check_rule", blocks)
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "rule")
    action_id, preview = await _ready(client, host_id)
    assert preview["needs_acknowledge"] is True and preview["can_execute"] is True
    assert [r["code"] for r in preview["actions"][0]["risks"]] == ["MANAGEMENT_PATH_AT_RISK"] and fw.writes() == []


# ── S14: the fix ──────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(TABLE))
async def test_the_fix_writes_the_rolled_out_state_back_and_waits_for_the_confirmation(client, respx_mock, kind):
    fw, object_id, host_id, payload = await _fix_world(client, respx_mock, kind)
    action_id, preview = await _ready(client, host_id)
    resp = await _fix(client, host_id, [action_id], preview["token"])
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "ok" and body["needs_confirmation"] is True and body["failed"] is None and body["revert_deadline"]
    assert [(r["kind"], r["status"], r["written"]) for r in body["results"]] == [(kind, "pending", True)]
    assert len(fw.writes()) == 1
    row = await _deployment(kind, object_id)
    assert row.status == "pending" and row.revert_deadline is not None and TABLE[kind][8] in _flat(row.previous_payload).values()
    assert baseline_map.clean_payload(row.last_payload) == baseline_map.clean_payload(payload)


@pytest.mark.asyncio
async def test_the_fix_is_audited_without_a_value(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    body = (await _fix(client, host_id, [action_id], preview["token"])).json()
    async with SessionLocal() as db:
        event = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "baseline.fix"))).one()
    assert event.entity_id == body["fix_id"] and event.host_id == str(host_id) and event.status == "ok"
    assert event.details["actions"] == [{"kind": "alias", "deployment_id": body["results"][0]["deployment_id"], "status": "pending", "written": True,
                                         "deployed_at": body["results"][0]["deployed_at"]}]
    assert TABLE["alias"][8] not in str(event.details) and "203.0.113" not in str(event.details)


@pytest.mark.asyncio
async def test_a_token_of_an_older_state_is_refused_and_nothing_is_written(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    fw.rows[0]["content"] = "203.0.113.55"                                                  # the firewall changed after the preview
    resp = await _fix(client, host_id, [action_id], preview["token"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "BASELINE_FIX_PREVIEW_STALE" and fw.writes() == []
    wrong = await _fix(client, host_id, [action_id], "0" * 64)
    assert wrong.status_code == 409 and wrong.json()["detail"]["code"] == "BASELINE_FIX_PREVIEW_STALE" and fw.writes() == []


@pytest.mark.asyncio
async def test_a_token_of_another_selection_is_refused(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    resp = await _fix(client, host_id, [action_id, "f" * 16], preview["token"])
    assert resp.status_code == 409 and fw.writes() == []


@pytest.mark.asyncio
async def test_a_block_in_the_preview_refuses_the_whole_call(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, _ = await _ready(client, host_id)
    fw.rows[0]["content"] = "203.0.113.7\n203.0.113.8"
    token = (await _preview(client, host_id, [action_id])).json()["token"]
    resp = await _fix(client, host_id, [action_id], token)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "BASELINE_FIX_BLOCKED" and fw.writes() == []
    assert resp.json()["detail"]["params"]["reasons"]                       # which block it is: the codes of the preview (live test C, finding 6)


@pytest.mark.asyncio
async def test_a_management_risk_needs_the_acknowledgement_and_is_checked_before_any_write(client, respx_mock, monkeypatch):
    async def blocks(*a, **k):
        return BLOCKS
    monkeypatch.setattr(rule_management_guard_service, "check_rule", blocks)
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "rule")
    action_id, preview = await _ready(client, host_id)
    refused = await _fix(client, host_id, [action_id], preview["token"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and fw.writes() == []
    done = await _fix(client, host_id, [action_id], preview["token"], acknowledge_management_risk=True)
    assert done.status_code == 200 and len(fw.writes()) == 1


@pytest.mark.asyncio
async def test_the_fix_needs_the_right_backups_baseline_as_well(client, respx_mock, monkeypatch):
    from app.routers import baseline_fix as router
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    real = router.permissions.has
    monkeypatch.setattr(router.permissions, "has", lambda request, name: False if name == "backups.baseline" else real(request, name))
    resp = await _fix(client, host_id, [action_id], preview["token"])
    assert resp.status_code == 403 and resp.json()["detail"]["code"] == "PERMISSION_MISSING" and resp.json()["detail"]["params"]["permission"] == "backups.baseline"
    assert fw.writes() == []


@pytest.mark.asyncio
async def test_an_edit_in_opnexus_after_the_preview_stops_the_fix(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    async with SessionLocal() as db:
        (await db.get(FirewallAlias, object_id)).content = "203.0.113.200"
        await db.commit()
    resp = await _fix(client, host_id, [action_id], preview["token"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] in ("BASELINE_FIX_BLOCKED", "BASELINE_FIX_PREVIEW_STALE", "BASELINE_FIX_CENTRAL_CHANGED", "BASELINE_FIX_NOT_FIXABLE")
    assert fw.writes() == []
    again = (await _preview(client, host_id, [action_id])).json()                  # a new preview names the reason: the central object is not what was rolled out
    assert again["can_execute"] is False and [b["code"] for b in again["actions"][0]["blocks"]] == ["BASELINE_FIX_CENTRAL_CHANGED"]


@pytest.mark.asyncio
async def test_a_risk_anywhere_in_the_series_stops_the_call_before_the_first_write_unless_it_is_acknowledged(client, respx_mock, monkeypatch):
    """The refusal comes from the preview of the whole selection, not from the write of the object that is at risk: what is before it in the series is not written either."""
    from app.services import checked_deploy
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    asked = []
    real = checked_deploy.reassert_checked

    async def spy(*args, **kwargs):
        asked.append(kwargs.get("acknowledge"))
        return await real(*args, **kwargs)

    async def risky(db, host, ids, plan_=None):
        return {"token": preview["token"], "needs_acknowledge": True, "can_execute": True,
                "actions": [{"id": action_id, "risks": [{"code": "MANAGEMENT_PATH_AT_RISK", "params": {}}], "blocks": []}]}
    monkeypatch.setattr(checked_deploy, "reassert_checked", spy)
    monkeypatch.setattr(fix, "preview", risky)
    resp = await _fix(client, host_id, [action_id], preview["token"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert asked == [] and fw.writes() == []


@pytest.mark.asyncio
async def test_a_series_that_fails_after_the_first_object_keeps_the_first_and_says_so(client, respx_mock, monkeypatch):
    """Two objects chosen; the write of the second is refused. The first stays pending under its own window; the answer and the audit entry say "partial"."""
    from app.errors import ErrorCode, api_error
    from app.services import checked_deploy
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    real = checked_deploy.reassert_checked
    real_plan = fix.plan
    calls = {"n": 0}

    async def second_fails(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise api_error(409, ErrorCode.BASELINE_FIX_NOT_TARGET, host="fw1")
        return await real(*args, **kwargs)

    async def fake_plan(db, host):
        found = await real_plan(db, host)
        twin = {**found["actions"][0], "id": "e" * 16}
        return {**found, "actions": [*found["actions"], twin]}

    monkeypatch.setattr(checked_deploy, "reassert_checked", second_fails)
    monkeypatch.setattr(fix, "plan", fake_plan)

    async def one_preview(db, host, ids, plan_=None):
        return {"token": "t" * 64, "actions": [], "needs_acknowledge": False, "can_execute": True}
    monkeypatch.setattr(fix, "preview", one_preview)
    resp = await _fix(client, host_id, [action_id, "e" * 16], "t" * 64)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "partial" and len(body["results"]) == 1 and body["failed"]["code"] == "BASELINE_FIX_NOT_TARGET" and body["needs_confirmation"] is True
    async with SessionLocal() as db:
        event = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "baseline.fix"))).one()
    assert event.status == "partial" and event.details["failed"] == "BASELINE_FIX_NOT_TARGET" and len(event.details["actions"]) == 1
    assert len(fw.writes()) == 1


@pytest.mark.asyncio
async def test_a_first_object_that_fails_ends_the_call_with_its_error_and_writes_nothing(client, respx_mock, monkeypatch):
    from app.errors import ErrorCode, api_error
    from app.services import checked_deploy
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)

    async def refuse(*args, **kwargs):
        raise api_error(409, ErrorCode.BASELINE_FIX_NOT_TARGET, host="fw1")
    monkeypatch.setattr(checked_deploy, "reassert_checked", refuse)
    async def same_preview(db, host, ids, plan_=None):
        return {"token": preview["token"], "actions": [], "needs_acknowledge": False, "can_execute": True}
    monkeypatch.setattr(fix, "preview", same_preview)
    resp = await _fix(client, host_id, [action_id], preview["token"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "BASELINE_FIX_NOT_TARGET" and fw.writes() == []
    async with SessionLocal() as db:
        assert (await db.scalars(select(AuditEvent).where(AuditEvent.action == "baseline.fix"))).all() == []


@pytest.mark.asyncio
async def test_a_write_the_firewall_side_refuses_before_any_call_is_an_error_and_not_a_written_object(client, respx_mock, monkeypatch):
    """1.47 review L4: the answer said ``written`` and the settled deployment became ``error``; now the call ends with its own error and the deployment is untouched."""
    from app.services import category_wire
    from app.services.opnsense_client import OpnsenseAPIError
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)

    async def missing(*args, **kwargs):
        raise OpnsenseAPIError("Kategorie x ist auf fw1 nicht vorhanden. Nichts geschrieben")
    monkeypatch.setattr(category_wire, "wire_payload", missing)
    resp = await _fix(client, host_id, [action_id], preview["token"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "BASELINE_FIX_WRITE_REFUSED" and fw.writes() == []
    row = await _deployment("alias", object_id)
    assert row.status == "success" and row.revert_deadline is None


# ── S14: the confirmation ─────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_confirmation_keeps_what_the_fix_wrote(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    fix_id = (await _fix(client, host_id, [action_id], preview["token"])).json()["fix_id"]
    resp = await client.post(f"/api/hosts/{host_id}/baseline/fix/{fix_id}/confirm")
    assert resp.status_code == 200 and resp.json() == {"fix_id": fix_id, "confirmed": 1}
    row = await _deployment("alias", object_id)
    assert row.status == "success" and row.revert_deadline is None
    again = await client.post(f"/api/hosts/{host_id}/baseline/fix/{fix_id}/confirm")
    assert again.json()["confirmed"] == 0                                                   # nothing pending any more


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["alias", "rule"])
async def test_the_plan_names_what_waits_for_a_confirmation_and_the_fix_that_wrote_it(client, respx_mock, kind):
    """U3a: after "Fix now" the baseline page said nothing about the open confirmation; the plan now lists it (kind, name, end of the window, the fix) and not more."""
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, kind)
    assert (await _plan(client, host_id))["pending"] == []
    action_id, preview = await _ready(client, host_id)
    fix_id = (await _fix(client, host_id, [action_id], preview["token"])).json()["fix_id"]
    pending = (await _plan(client, host_id))["pending"]
    assert [(p["kind"], p["fix_id"]) for p in pending] == [(kind, fix_id)] and pending[0]["title"] and pending[0]["deadline"] and pending[0]["object_id"]
    assert "opnsense" not in str(pending).lower() and REMOTE not in str(pending)                    # no identifier of the firewall
    assert (await client.post(f"/api/hosts/{host_id}/baseline/fix/{fix_id}/confirm")).json()["confirmed"] == 1
    assert (await _plan(client, host_id))["pending"] == []


@pytest.mark.asyncio
async def test_calls_to_paths_without_a_route_leave_no_audit_row_and_refused_rows_never_hide_the_real_fix(client, respx_mock):
    """Late review L4: a path that matches no route used to be audited under the kind and action of a fix (kind=backup, action=baseline.fix, status requested/rejected),
    and ``pending`` read the 50 newest rows of that kind without a status filter, so a signed-in account could push the confirmation link of a real fix out of the window."""
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    fix_id = (await _fix(client, host_id, [action_id], preview["token"])).json()["fix_id"]

    async def rows():
        async with SessionLocal() as db:
            return len((await db.scalars(select(AuditEvent).where(AuditEvent.action == "baseline.fix", AuditEvent.host_id == str(host_id)))).all())
    before = await rows()
    for _ in range(3):
        assert (await client.post(f"/api/hosts/{host_id}/baseline/baseline.fix")).status_code in (404, 405)
    assert await rows() == before                                              # nothing was written for them
    async with SessionLocal() as db:                                           # rows of the old kind (from before the fix) and anything refused must not count
        db.add_all([AuditEvent(correlation_id=str(uuid.uuid4()), kind="backup", action="baseline.fix", status="rejected", host_id=str(host_id), actor="spam", entity_id=str(uuid.uuid4()), details={}) for _ in range(60)])
        await db.commit()
    pending = (await _plan(client, host_id))["pending"]
    assert [(p["kind"], p["fix_id"]) for p in pending] == [("alias", fix_id)]
    assert (await client.post(f"/api/hosts/{host_id}/baseline/fix/{fix_id}/confirm")).json()["confirmed"] == 1


@pytest.mark.asyncio
async def test_an_ordinary_pending_roll_out_is_listed_without_a_fix(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    from datetime import datetime, timedelta, timezone
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).values(status="pending", revert_deadline=datetime.now(timezone.utc) + timedelta(minutes=5)))
        await db.commit()
    pending = (await _plan(client, host_id))["pending"]
    assert [(p["kind"], p["fix_id"]) for p in pending] == [("alias", None)]
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).values(revert_deadline=datetime.now(timezone.utc) - timedelta(seconds=5)))
        await db.commit()
    assert (await _plan(client, host_id))["pending"] == []                                          # a window that ended is the revert's business


@pytest.mark.asyncio
async def test_the_confirmation_of_an_unknown_fix_or_of_another_firewall_is_404(client, respx_mock):
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    fix_id = (await _fix(client, host_id, [action_id], preview["token"])).json()["fix_id"]
    other = await _world(client, respx_mock, "alias", name="fw2")
    missing = await client.post(f"/api/hosts/{host_id}/baseline/fix/{uuid.uuid4()}/confirm")
    foreign = await client.post(f"/api/hosts/{other[2]}/baseline/fix/{fix_id}/confirm")
    assert missing.status_code == foreign.status_code == 404 and foreign.json()["detail"]["code"] == "BASELINE_FIX_NOT_FOUND"
    assert (await _deployment("alias", object_id)).status == "pending"


@pytest.mark.asyncio
async def test_a_window_that_has_ended_is_not_confirmed_any_more(client, respx_mock):
    from datetime import datetime, timedelta, timezone
    fw, object_id, host_id, _ = await _fix_world(client, respx_mock, "alias")
    action_id, preview = await _ready(client, host_id)
    fix_id = (await _fix(client, host_id, [action_id], preview["token"])).json()["fix_id"]
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).values(revert_deadline=datetime.now(timezone.utc) - timedelta(seconds=5)))
        await db.commit()
    resp = await client.post(f"/api/hosts/{host_id}/baseline/fix/{fix_id}/confirm")
    assert resp.json()["confirmed"] == 0 and (await _deployment("alias", object_id)).status == "pending"
