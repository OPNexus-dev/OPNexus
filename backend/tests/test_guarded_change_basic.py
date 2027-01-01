"""Guarded Change, basic protection (plugin >= 0.1.49): no test profile, the firewall rolls back by itself unless a
person keeps the change. State machine, the "keep" call, rollouts, the confirmation bar and the protection check."""
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.guarded_change import GuardedChangeOperation, GuardedChangeRollout
from app.services.guarded_change import engine, service
from tests.approval_flow_support import ask_ok, code_of, login, make_user, row_of
from tests.approval_support import set_mode
from tests.test_guarded_change import ADD, FakePlugin, make_host, make_profile

PROBE_FP = "d" * 64


class BasicPlugin(FakePlugin):
    """The firewall with plugin 0.1.58: levels, a preflight without a test perspective, a management probe that carries
    the ruleset fingerprint, and a confirm that insists on such a probe."""

    def __init__(self, respx_mock, host="fw1", levels=("full", "basic")):
        self.levels, self.blockers, self.probe_after = levels, [], True
        self.probes_seen = 0
        super().__init__(respx_mock, host=host)

    def info(self, req):
        answer = super().info(req)
        data = json.loads(answer.content)
        if self.levels is not None:
            data["levels"] = list(self.levels)
        if getattr(self, "support", None):
            data["support"] = self.support
        return httpx.Response(200, json=data)

    def preflight(self, req):
        if json.loads(req.content).get("level") != "basic":
            return super().preflight(req)
        return self._r("preflight:basic", {"status": "ok", "level": "basic", "iface": None, "test_ip": None,
                                           "supported": not self.blockers, "blockers": [{"code": c} for c in self.blockers],
                                           "warnings": [], "coverage_fingerprint": "b" * 64})

    def mgmtprobe(self, req):
        op = self.ops.get(json.loads(req.content).get("op_id"), {})
        self.probes_seen += 1
        probe = {"ok": True, "peer": "198.18.201.1:40112", "state": {"age_s": 1}, "created_after_apply": self.probe_after,
                 "ruleset_fp": PROBE_FP}
        if op:
            op["management_probe"] = probe
        return self._r("mgmtprobe", {"status": "ok", "probe": probe})

    def confirm(self, req):
        body = json.loads(req.content)
        op = self.ops[body["op_id"]]
        if op.get("level") != "basic":
            return super().confirm(req)
        if hashlib.sha256(body["token"].encode()).hexdigest() != op["token_sha256"]:
            return self._r("confirm", {"status": "refused", "code": "token_mismatch"})
        if op["state"] == "applied":
            if (op.get("management_probe") or {}).get("created_after_apply") is not True:
                return self._r("confirm", {"status": "refused", "code": "management_path_unproven"})
            if body["ruleset_fingerprint"] != self.fp_now:
                return self._r("confirm", {"status": "refused", "code": "ruleset_changed"})
            op.update(state="confirmed")
        return self._r("confirm", self.view(op["op_id"]))

    fp_now = PROBE_FP

    def arm(self, req):
        spec = json.loads(req.content)
        answer = super().arm(req)
        self.ops[spec["op_id"]]["level"] = spec.get("level", "full")
        return answer

    def expire(self, op_id):
        """The dead-man on the firewall: the window is over, it rolls back by itself."""
        self.ops[str(op_id)].update(state="rolled_back", rollback_reason="deadline")


async def start_basic(host, change=ADD, window=180, key=None):
    async with SessionLocal() as db:
        return await service.create_operation(db, profile=service.BasicProtection(host.id, window), change=change,
                                              actor="tester", request_key=key)


async def row(op_id) -> GuardedChangeOperation:
    async with SessionLocal() as db:
        return await db.get(GuardedChangeOperation, uuid.UUID(str(op_id)))


async def drive(op_id, until=("done",), limit=40):
    for _ in range(limit):
        await engine.process(uuid.UUID(str(op_id)))
        op = await row(op_id)
        if op.state in until:
            return op
    return op


async def waiting(respx_mock, **kw):
    fw = BasicPlugin(respx_mock, **kw)
    host = await make_host()
    op = await drive((await start_basic(host)).id, until=("awaiting_keep", "done"))
    assert op.state == "awaiting_keep", (op.state, op.message)
    return fw, host, op


def names(fw):
    return [c.split(":")[0] for c in fw.calls]


async def keep(op_id, actor="tester"):
    async with SessionLocal() as db:
        op = await db.get(GuardedChangeOperation, uuid.UUID(str(op_id)), with_for_update=True)
        return await service.request_keep(db, op, actor)


# ------------------------------------------------------------------ one firewall

async def test_basic_waits_for_keep_and_never_tests_or_confirms_by_itself(respx_mock):
    fw, _host, op = await waiting(respx_mock)
    assert op.level == "basic" and op.profile == {"level": "basic", "name": "", "window_seconds": 180} and op.profile_id is None
    assert fw.last_arm_spec["level"] == "basic" and "iface" not in fw.last_arm_spec and "test_ip" not in fw.last_arm_spec
    assert fw.last_arm_spec["window_s"] == 180 and fw.last_arm_spec["coverage_fingerprint"] == "b" * 64
    for _ in range(5):
        await engine.process(op.id)
    op = await row(op.id)
    assert op.state == "awaiting_keep" and op.change_state == "active_unconfirmed" and op.holds_lock
    assert not {"probestart", "proberesult", "confirm", "mgmtprobe", "abort"} & set(names(fw))


async def test_keep_proves_the_access_and_confirms_with_the_fingerprint_of_that_probe(respx_mock):
    fw, _host, op = await waiting(respx_mock)
    await keep(op.id, "admin")
    await keep(op.id, "admin")                                  # a second click changes nothing
    op = await drive(op.id)
    assert (op.outcome, op.change_state, op.holds_lock) == ("confirmed", "confirmed", False)
    assert op.message == "Übernommen. Zugang geprüft." and service.keep_request(op)["actor"] == "admin"
    assert names(fw).count("confirm") == 1 and names(fw).index("mgmtprobe") < names(fw).index("confirm")
    assert [e for e in op.events if e["event"] == "keep_requested"].__len__() == 1


async def test_without_keep_the_firewall_takes_the_change_back_and_that_is_no_failure(respx_mock):
    fw, _host, op = await waiting(respx_mock)
    fw.expire(op.id)
    op = await drive(op.id)
    assert (op.outcome, op.change_state, op.holds_lock) == ("rolled_back", "rolled_back", False)
    assert op.message == "Nicht „Behalten“ gedrückt: die Firewall hat die Änderung selbst zurückgenommen."
    assert "confirm" not in names(fw)


async def test_undo_takes_the_change_back(respx_mock):
    fw, _host, op = await waiting(respx_mock)
    async with SessionLocal() as db:
        await service.request_abort(db, await db.get(GuardedChangeOperation, op.id, with_for_update=True), "tester")
    op = await drive(op.id)
    assert (op.outcome, op.change_state) == ("rolled_back", "rolled_back")
    assert op.message == "Gestoppt und zurückgenommen. Deine Firewall läuft wie vorher."
    assert "confirm" not in names(fw)


async def test_a_restarted_backend_goes_on_waiting(respx_mock):
    fw, _host, op = await waiting(respx_mock)
    async with SessionLocal() as db:
        fresh = await db.get(GuardedChangeOperation, op.id)
        fresh.lease_owner, fresh.lease_until = "gone:1", service.now() - timedelta(seconds=1)
        await db.commit()
    await engine.process(op.id)
    op = await row(op.id)
    assert op.state == "awaiting_keep" and any(e["event"] == "lease_taken_over" for e in op.events)
    await keep(op.id)
    assert (await drive(op.id)).outcome == "confirmed"


async def test_a_lost_confirm_answer_is_read_back_not_guessed(respx_mock):
    fw, _host, op = await waiting(respx_mock)
    fw.timeout_on = {"confirm"}
    await keep(op.id)
    op = await drive(op.id)
    assert op.outcome == "confirmed" and op.message == "Übernommen. Zugang geprüft." and names(fw).count("confirm") == 1


async def test_an_unreachable_firewall_is_waited_for_and_keep_is_not_taken_meanwhile(respx_mock):
    fw, _host, op = await waiting(respx_mock)
    fw.down = True
    await engine.process(op.id)
    op = await row(op.id)
    assert op.state == "reconciling" and op.holds_lock
    with pytest.raises(Exception) as refused:
        await keep(op.id)
    assert getattr(refused.value, "status_code", None) == 409
    fw.down = False
    op = await drive(op.id, until=("awaiting_keep", "done"))
    assert op.state == "awaiting_keep"


async def test_no_confirmation_before_the_probe_shows_a_new_connection(respx_mock):
    fw, _host, op = await waiting(respx_mock)
    fw.probe_after = False
    await keep(op.id)
    for _ in range(4):
        await engine.process(op.id)
    op = await row(op.id)
    assert op.state == "confirming" and "confirm" not in names(fw)
    assert [e["event"] for e in op.events].count("management_check") == 1        # one entry, not one per attempt
    fw.probe_after = True
    assert (await drive(op.id)).outcome == "confirmed"


async def test_a_changed_ruleset_is_probed_again_and_never_confirmed_blind(respx_mock):
    fw, _host, op = await waiting(respx_mock)
    fw.fp_now = "e" * 64
    await keep(op.id)
    await engine.process(op.id)
    op = await row(op.id)
    assert op.state == "confirming" and any(e["event"] == "confirm_refused" for e in op.events)
    fw.expire(op.id)                                            # it never matched: the firewall ends it
    fw.fp_now = PROBE_FP
    op = await drive(op.id)
    assert op.outcome == "rolled_back" and op.message.startswith("Der Zugang ließ sich nach der Änderung nicht nachweisen")


async def test_keep_is_refused_after_the_deadline_and_for_a_run_with_tests(respx_mock):
    _fw, host, op = await waiting(respx_mock)
    async with SessionLocal() as db:
        fresh = await db.get(GuardedChangeOperation, op.id)
        fresh.deadline_at = service.now() - timedelta(seconds=1)
        await db.commit()
    with pytest.raises(Exception) as late:
        await keep(op.id)
    assert late.value.status_code == 409
    full = GuardedChangeOperation(state="awaiting_keep", profile={"name": "p"}, events=[])
    with pytest.raises(Exception) as wrong:
        async with SessionLocal() as db:
            await service.request_keep(db, full, "tester")
    assert wrong.value.status_code == 409


@pytest.mark.parametrize("levels", [("full",), None])
async def test_a_plugin_without_basic_protection_is_refused_and_nothing_is_armed(respx_mock, levels):
    fw = BasicPlugin(respx_mock, levels=levels)
    op = await drive((await start_basic(await make_host())).id)
    assert (op.outcome, op.change_state, op.holds_lock) == ("refused", "not_applied", False)
    assert "Basisschutz" in op.message and "arm" not in names(fw) and "probestart" not in names(fw)


@pytest.mark.parametrize("end", ["keep", "undo", "expire"])
async def test_an_open_change_on_a_plugin_that_became_too_old_still_ends(respx_mock, end):
    """OPNexus was updated while the window was open: the minimum version is asked for at the start only."""
    fw, _host, op = await waiting(respx_mock)
    fw.plugin_version = "0.1.54"
    if end == "keep":
        await keep(op.id)
    elif end == "undo":
        async with SessionLocal() as db:
            await service.request_abort(db, await db.get(GuardedChangeOperation, op.id, with_for_update=True), "tester")
    else:
        fw.expire(op.id)
    op = await drive(op.id)
    want = "confirmed" if end == "keep" else "rolled_back"
    assert (op.outcome, op.change_state, op.holds_lock) == (want, want, False)


async def test_a_new_change_on_an_old_plugin_is_refused_with_what_to_do(client, respx_mock):
    fw, host = BasicPlugin(respx_mock), await make_host()
    fw.plugin_version = "0.1.57"
    op = await drive((await start_basic(host)).id)
    assert (op.outcome, op.change_state, op.holds_lock) == ("refused", "not_applied", False) and "arm" not in names(fw)
    assert "Plugin 0.1.57 ist zu alt: OPNexus braucht mindestens 0.1.58 (Plugin aktualisieren)" in op.message
    r = (await client.get(f"/api/guarded-change/hosts/{host.id}/protection")).json()
    assert r["plugin"] == "too_old" and "0.1.58" in r["detail"]


async def test_a_disabled_packet_filter_says_so(respx_mock):
    fw = BasicPlugin(respx_mock)
    fw.blockers = ["pf_disabled"]
    op = await drive((await start_basic(await make_host())).id)
    assert op.outcome == "refused" and op.message == "Der Paketfilter ist ausgeschaltet. Nichts wurde geändert."
    assert "arm" not in names(fw)


async def test_a_connection_the_firewall_cannot_see_changes_nothing(respx_mock):
    fw = BasicPlugin(respx_mock)
    fw.arm_refusal = {"status": "refused", "code": "management_unprovable", "detail": "no state"}
    op = await drive((await start_basic(await make_host())).id)
    assert (op.outcome, op.change_state) == ("refused", "not_applied")
    assert op.message == "Die Firewall sieht die Verbindung von OPNexus nicht. Nichts wurde geändert."
    assert "apply" not in names(fw)


async def test_the_window_has_limits(respx_mock):
    assert service.basic_window(None) == 180 and service.basic_window("600") == 600
    for bad in (60, 119, 1801, "x"):
        with pytest.raises(Exception):
            service.basic_window(bad)


# ------------------------------------------------------------------ rollouts

async def two_firewalls(respx_mock):
    a, b = BasicPlugin(respx_mock), BasicPlugin(respx_mock, host="fw2")
    return a, b, await make_host("fw1"), await make_host("fw2")


def basic_step(host):
    return {"level": "basic", "host_id": str(host.id), "change": ADD}


async def step_op(rollout_id, step=0):
    async with SessionLocal() as db:
        return await db.scalar(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == rollout_id,
                                                                    GuardedChangeOperation.rollout_step == step))


async def test_a_rollout_without_auto_keep_waits_for_a_person_on_every_firewall(respx_mock):
    _a, b, h1, h2 = await two_firewalls(respx_mock)
    async with SessionLocal() as db:
        ro = await service.create_rollout(db, name="two", actor="admin", request_key=None,
                                          steps=[basic_step(h1), basic_step(h2)])
    first = await step_op(ro.id)
    assert (await drive(first.id, until=("awaiting_keep", "done"))).state == "awaiting_keep"
    await engine.advance_finished_steps()
    assert await step_op(ro.id, 1) is None and "arm" not in names(b)
    await keep(first.id)
    assert (await drive(first.id)).outcome == "confirmed"
    await engine.advance_finished_steps()


async def test_auto_keep_confirms_after_the_access_check_and_says_only_that(respx_mock):
    _a, _b, h1, h2 = await two_firewalls(respx_mock)
    async with SessionLocal() as db:
        ro = await service.create_rollout(db, name="two", actor="admin", request_key=None, auto_keep=True,
                                          steps=[basic_step(h1), basic_step(h2)])
    first = await drive((await step_op(ro.id)).id)
    assert first.outcome == "confirmed" and first.message == "Übernommen. Nur Zugang geprüft."
    second = await step_op(ro.id, 1)
    assert second is not None and second.level == "basic" and second.profile["auto_keep"] is True
    assert (await drive(second.id)).outcome == "confirmed"
    async with SessionLocal() as db:
        assert (await db.get(GuardedChangeRollout, ro.id)).status == "completed"


async def test_auto_keep_is_never_for_a_single_firewall_and_linked_runs_need_tests(respx_mock):
    _a, _b, h1, h2 = await two_firewalls(respx_mock)
    async with SessionLocal() as db:
        with pytest.raises(Exception) as one:
            await service.create_rollout(db, name="one", actor="admin", request_key=None, auto_keep=True, steps=[basic_step(h1)])
        with pytest.raises(Exception) as linked:
            await service.create_rollout(db, name="pair", actor="admin", request_key=None, mode="linked",
                                         steps=[basic_step(h1), basic_step(h2)])
    assert one.value.status_code == 422 and linked.value.status_code == 422


# ------------------------------------------------------------------ API, bar, approval, protection

def path(host):
    return f"/api/guarded-change/hosts/{host.id}/operations"


async def test_api_start_keep_and_the_confirmation_bar(client, respx_mock):
    fw = BasicPlugin(respx_mock)
    host = await make_host()
    r = await client.post(path(host), json={"level": "basic", "change": ADD, "request_key": "k1"})
    assert r.status_code == 200, r.text
    op_id = r.json()["id"]
    assert r.json()["level"] == "basic" and r.json()["window_seconds"] == 180 and r.json()["profile_id"] is None
    await drive(op_id, until=("awaiting_keep",))
    bar = (await client.get("/api/pending-confirmations")).json()["items"]
    item = next(i for i in bar if i["id"] == op_id)
    assert item["kind"] == "guarded_change_keep" and item["hosts"] == ["fw1"]
    assert item["confirm_path"] == f"/guarded-change/operations/{op_id}/keep"
    assert item["revert_path"] == f"/guarded-change/operations/{op_id}/abort" and item["link"] == f"/guarded-change/history/{op_id}"
    r = await client.post(f"/api{item['confirm_path']}")
    assert r.status_code == 200 and r.json()["keep_requested_by"], r.text
    running = next(i for i in (await client.get("/api/pending-confirmations")).json()["items"] if i["id"] == op_id)
    assert running["kind"] == "guarded_change" and running["confirm_path"] is None and running["revert_path"] is None
    await drive(op_id)
    assert not [i for i in (await client.get("/api/pending-confirmations")).json()["items"] if i["id"] == op_id]
    assert fw.probes_seen == 1


async def test_api_refuses_mixed_or_incomplete_starts(client, respx_mock):
    BasicPlugin(respx_mock)
    host = await make_host()
    prof = await make_profile(host)
    for body in ({"level": "basic", "profile_id": str(prof.id), "change": ADD}, {"change": ADD},
                 {"level": "basic", "window_seconds": 30, "change": ADD}, {"level": "none", "change": ADD}):
        r = await client.post(path(host), json=body)
        assert r.status_code == 422, (body, r.text)
    async with SessionLocal() as db:
        assert not (await db.scalars(select(GuardedChangeOperation))).all()


async def test_api_rollout_takes_basic_steps(client, respx_mock):
    _a, _b, h1, h2 = await two_firewalls(respx_mock)
    r = await client.post("/api/guarded-change/rollouts", json={"steps": [basic_step(h1), basic_step(h2)], "auto_keep": True})
    assert r.status_code == 200, r.text
    assert [s["level"] for s in r.json()["steps"]] == ["basic", "basic"] and all(s["auto_keep"] for s in r.json()["steps"])


async def test_with_the_four_eyes_duty_a_basic_start_stays_basic(client, respx_mock):
    BasicPlugin(respx_mock)
    host = await make_host()
    await make_user(client, "scbasic", "operator")
    op_client = await login("scbasic")
    await set_mode("all")
    call = {"method": "POST", "path": path(host), "body": {"level": "basic", "window_seconds": 240, "change": ADD}}
    r = await op_client.post(call["path"], json=call["body"])
    assert r.status_code == 409 and code_of(r) == "APPROVAL_REQUIRED", r.text
    made = await ask_ok(op_client, call)
    stored = (await row_of(made["id"])).call_body
    assert stored["level"] == "basic" and stored["window_seconds"] == 240 and "profile_id" not in stored
    done = await client.post(f"/api/approvals/{made['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed", done.text
    async with SessionLocal() as db:
        ops = (await db.scalars(select(GuardedChangeOperation))).all()
    assert len(ops) == 1 and ops[0].level == "basic" and ops[0].window_seconds == 240


async def test_protection_says_what_this_firewall_can_do(client, respx_mock):
    fw = BasicPlugin(respx_mock)
    host = await make_host()
    url = f"/api/guarded-change/hosts/{host.id}/protection"
    r = (await client.get(url)).json()
    assert r["plugin"] == "ready" and r["basic"] == {"possible": True, "blockers": []}
    assert r["full"] == {"possible": False, "blockers": ["no_profile"]} and r["locked"] is False
    assert r["rules_only"] is False
    await make_profile(host)
    async with SessionLocal() as db:
        from app.models.guarded_change import GuardedChangeProfile
        (await db.scalars(select(GuardedChangeProfile))).one().is_default = True
        await db.commit()
    r = (await client.get(url)).json()
    assert r["full"]["possible"] is True and r["default_profile_id"]
    fw.levels = ("full",)
    assert (await client.get(url)).json()["basic"] == {"possible": False, "blockers": ["plugin_old"]}
    fw.support = "selftest"              # an OPNsense version the self-test admitted: the pages offer rules only there
    assert (await client.get(url)).json()["rules_only"] is True


@pytest.mark.parametrize("status,state", [(404, "not_installed"), (403, "no_right"), (500, "unreachable")])
async def test_protection_tells_a_missing_plugin_from_a_missing_right(client, respx_mock, status, state):
    host = await make_host()
    respx_mock.get("https://fw1.test/api/guardedchange/service/info").mock(
        return_value=httpx.Response(status, json={"errorMessage": "x"}))
    r = await client.get(f"/api/guarded-change/hosts/{host.id}/protection")
    assert r.status_code == 200 and r.json()["plugin"] == state and r.json()["basic"]["possible"] is False, r.text
