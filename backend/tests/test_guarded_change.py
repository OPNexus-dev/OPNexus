"""Guarded Change alpha: write lock (gate), operation state machine against a stateful fake of the firewall plugin,
idempotency, reconciliation after lost answers, restarts (lease), conflicts, acknowledgement and rollouts."""
import asyncio
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.rule_deployment import RuleDeployment
from app.models.guarded_change import GuardedChangeOperation, GuardedChangeProfile, GuardedChangeRollout
from app.services import opnsense_client as client
from app.services import opnsense_secret_store
from app.services.guarded_change import engine, gate, service

BASE = "https://fw1.test/api/guardedchange/service"
PROBES = [{"id": "ok", "kind": "tcp", "dst": "198.18.110.61", "port": 18081, "expect": "answered"},
          {"id": "blocked", "kind": "tcp", "dst": "198.18.110.61", "port": 18085, "expect": "drop", "expect_rule": "$CHANGED"}]
ADD = {"op": "add", "rule": {"action": "block", "interface": "lan", "destination_port": "18085", "protocol": "TCP"}}


class FakePlugin:
    """The firewall side: one journal per op_id, idempotent arm/apply, token check, fingerprint check."""

    def __init__(self, respx_mock, host="fw1"):
        self.ops, self.calls = {}, []
        self.supported, self.pre_overall, self.post_overall = True, "passed", "passed"
        self.abort_result, self.timeout_on, self.down = "rolled_back", set(), False
        self.fp = "f" * 64
        self.jobs, self.plugin_version = {}, "0.1.58"
        b = f"https://{host}.test/api/guardedchange/service"
        respx_mock.get(f"{b}/info").mock(side_effect=self.info)
        respx_mock.post(f"{b}/preflight").mock(side_effect=self.preflight)
        respx_mock.post(f"{b}/probestart").mock(side_effect=self.probestart)
        respx_mock.get(url__regex=rf"{b}/proberesult.*").mock(side_effect=self.proberesult)
        self.resolve_verified = False
        self.effect_ok, self.effect_in_answer = True, True          # r6: the firewall's effect proof
        self.rule = {"enabled": "1", "action": "block", "interface": "lan", "protocol": "TCP", "source_net": "198.18.102.0/24",
                     "destination_net": "198.18.110.61", "destination_port": "18085"}
        self.stream, self.alert_rows, self.alerts_down, self.oldest = "a" * 32, [], False, None
        self.verify_result = {"verified": True, "problems": []}
        for a in ("arm", "apply", "confirm", "abort", "ack", "resolve"):
            respx_mock.post(f"{b}/{a}").mock(side_effect=getattr(self, a))
        respx_mock.get(url__regex=rf"{b}/status.*").mock(side_effect=self.status)
        respx_mock.get(url__regex=rf"{b}/alerts.*").mock(side_effect=self.alerts)
        respx_mock.get(url__regex=rf"{b}/verify.*").mock(side_effect=self.verify)
        self.mgmt_probe, self.mgmt_after = False, True              # Beta 2.4: plugin >= 0.1.23 behaviour
        self.scope = None                                           # plugin 0.1.38: what it really does (None: not sent)
        respx_mock.post(f"{b}/mgmtprobe").mock(side_effect=self.mgmtprobe)

    def _r(self, name, data):
        self.calls.append(name)
        if self.down:
            raise httpx.ConnectError("down")
        if name in self.timeout_on:
            self.timeout_on.discard(name)
            raise httpx.ReadTimeout("lost reply")
        return httpx.Response(200, json=data)

    def info(self, req):
        return self._r("info", {"status": "ok", "api_version": 1, "supported": self.supported,
                                "reasons": [] if self.supported else ["OPNsense 26.1 is not a tested version"],
                                "plugin_version": self.plugin_version, "opnsense_version": "26.7.10", "management_probe": self.mgmt_probe,
                                **({"scope": self.scope} if self.scope is not None else {}),
                                "open_operations": [{"op_id": k} for k, v in self.ops.items() if v["state"] in
                                                    ("armed", "applying", "applied", "rollback_blocked", "rollback_failed")]})

    def mgmtprobe(self, req):
        b = json.loads(req.content)
        op = self.ops.get(b.get("op_id"), {})
        probe = {"ok": True, "peer": "198.18.201.1:40112", "state": {"age_s": 1},
                 "created_after_apply": self.mgmt_after if op.get("state") == "applied" else None}
        if op:
            op["management_probe"] = probe
        return self._r("mgmtprobe", {"status": "ok", "probe": probe, "management_path": op.get("management_path")})

    def preflight(self, req):
        return self._r("preflight", {"status": "ok", "supported": True, "blockers": [], "warnings": [],
                                     "coverage_fingerprint": "c" * 64, "ruleset_fingerprint": self.fp})

    def probestart(self, req):
        spec = json.loads(req.content)
        jid = f"{len(self.jobs):012x}"
        self.jobs[jid] = spec
        return self._r("probestart:" + spec["phase"], {"status": "ok", "job_id": jid})

    def proberesult(self, req):
        jid = req.url.params["job_id"]
        spec = self.jobs[jid]
        overall = self.pre_overall if spec["phase"] == "pre" else self.post_overall
        return self._r("proberesult", {"status": "ok", "state": "done", "result": {
            "overall": overall, "probes": [{"id": p["id"], "verdict": "PASS", "expect": p["expect"],
                                             "expect_rule": p.get("expect_rule"),
                                             **({"result": self.pre_result[p["id"]], "dst": p["dst"], "port": p.get("port")}
                                                if spec["phase"] == "pre" and p["id"] in getattr(self, "pre_result", {}) else {})}
                                            for p in spec["probes"]],
            "ruleset_fingerprint_end": self.fp}})

    def view(self, op_id):
        return {"status": "ok", "operation": dict(self.ops[op_id])}

    def arm(self, req):
        spec = json.loads(req.content)
        op = self.ops.get(spec["op_id"])
        if op is None:
            op = self.ops[spec["op_id"]] = {"op_id": spec["op_id"], "state": "armed", "token_sha256": spec["token_sha256"],
                                            "deadline_ts": datetime.now(timezone.utc).timestamp() + spec["window_s"],
                                            "readiness": {"ready": True, "problems": []}, "arm_count": 0}
        op["arm_count"] += 1
        self.last_arm_spec = spec
        if spec.get("management_path") == "ack":                     # Beta 2.4 (plugin 0.1.23)
            op["management_path"] = {"ack": True, "affected": ["lab"]}
        if getattr(self, "arm_refusal", None):
            return self._r("arm", self.arm_refusal)
        return self._r("arm", self.view(spec["op_id"]))

    def apply(self, req):
        b = json.loads(req.content)
        op = self.ops[b["op_id"]]
        if hashlib.sha256(b.get("token", "").encode()).hexdigest() != op["token_sha256"]:   # 0.1.6: token required
            return self._r("apply", {"status": "refused", "code": "token_mismatch"})
        if op["state"] == "armed":
            op.update(state="applied", uuid="11111111-2222-3333-4444-555555555555", pf_visible=True, post=dict(self.rule))
            op["applies"] = op.get("applies", 0) + 1
            if not self.effect_ok:                   # 0.1.7: the firewall rolls back by itself and refuses
                op.update(state="rolled_back", rollback_reason="effect_not_proven", finished_at=datetime.now(timezone.utc).timestamp())
                return self._r("apply", {"status": "refused", "code": "effect_not_proven", "detail": "rule not in the loaded ruleset",
                                         "proof": getattr(self, "refusal_proof", None) or {"ok": False, "reason": "rule not in the loaded ruleset"},
                                         "state": "rolled_back"})
            if self.effect_in_answer:
                op["effect_proof"] = {"ok": True, "saved": {"ok": True}, "active": {"ok": True, "checked": "compared"}}
        return self._r("apply", self.view(op["op_id"]))

    def alerts(self, req):
        if self.alerts_down:
            raise httpx.ConnectError("down")
        after = int(req.url.params.get("after_seq") or 0)
        stream = req.url.params.get("stream")
        reset = bool(stream) and stream != self.stream
        after = 0 if reset else after
        rows = [r for r in self.alert_rows if r["seq"] > after]
        last = max((r["seq"] for r in self.alert_rows), default=0)
        oldest = self.oldest if self.oldest is not None else (min((r["seq"] for r in self.alert_rows), default=None))
        return httpx.Response(200, json={"status": "ok", "stream": self.stream, "reset": reset, "oldest_seq": oldest,
                                         "last_seq": last, "alerts": rows[:3], "unsequenced": [], "more": len(rows) > 3})

    def add_alert(self, name, op_id=None, t=None):
        seq = max((r["seq"] for r in self.alert_rows), default=0) + 1
        self.alert_rows.append({"seq": seq, "stream": self.stream, "id": f"{self.stream}:{seq}", "alert": name,
                                "op_id": op_id, "t": t if t is not None else datetime.now(timezone.utc).timestamp()})
        return seq

    def verify(self, req):
        self.calls.append("verify")
        last = max((r["seq"] for r in self.alert_rows), default=0)
        return httpx.Response(200, json={"status": "ok", "alerts_last_seq": last, "alerts_stream": self.stream,
                                         "checked_at": datetime.now(timezone.utc).timestamp(), **self.verify_result})

    def confirm(self, req):
        b = json.loads(req.content)
        op = self.ops[b["op_id"]]
        if hashlib.sha256(b["token"].encode()).hexdigest() != op["token_sha256"]:
            return self._r("confirm", {"status": "refused", "code": "token_mismatch"})
        if b["ruleset_fingerprint"] != self.fp:
            return self._r("confirm", {"status": "refused", "code": "ruleset_changed"})
        if op["state"] == "applied" and op.get("management_path") and \
                (op.get("management_probe") or {}).get("created_after_apply") is not True:
            return self._r("confirm", {"status": "refused", "code": "management_path_unproven"})
        if op["state"] == "applied":
            op.update(state="confirmed", finished_at=datetime.now(timezone.utc).timestamp())
        return self._r("confirm", self.view(op["op_id"]))

    def abort(self, req):
        b = json.loads(req.content)
        op = self.ops[b["op_id"]]
        if hashlib.sha256(b["token"].encode()).hexdigest() != op["token_sha256"]:
            return self._r("abort", {"status": "refused", "code": "token_mismatch"})
        if op["state"] in ("applied", "applying"):
            op.update(state=self.abort_result, rollback_reason="aborted", finished_at=datetime.now(timezone.utc).timestamp())
            if self.abort_result == "conflict":
                op["comparison"] = {"change_active_in_config": "PARTIAL / foreign values in the changed fields"}
                op["manual_action"] = "decide by hand"
        elif op["state"] == "armed":
            op["state"] = "expired_unapplied"
        return self._r("abort", self.view(op["op_id"]))

    def ack(self, req):
        return self._r("ack", {"status": "ok", "operation": {}})

    def resolve(self, req):
        b = json.loads(req.content)
        op = self.ops[b["op_id"]]
        if not self.resolve_verified:
            return self._r("resolve", {"status": "ok", "verified": False,
                                       "reason": "Guarded Change's unconfirmed values are still in the configuration",
                                       "operation": dict(op)})
        op["resolution"] = {"verified_at": 1}
        return self._r("resolve", {"status": "ok", "verified": True, "operation": dict(op)})

    def status(self, req):
        op_id = req.url.params["op_id"]
        if op_id not in self.ops:
            return self._r("status", {"status": "refused", "code": "unknown_operation"})
        return self._r("status", self.view(op_id))


async def make_host(name="fw1"):
    async with SessionLocal() as db:
        host = OpnsenseHost(name=name, base_url=f"https://{name}.test", api_key="k")
        db.add(host)
        await db.commit()
        await db.refresh(host)
    opnsense_secret_store.save_secret(host.id, "s")
    return host


async def make_profile(host, probes=PROBES):
    async with SessionLocal() as db:
        data = service.validate_profile({"source_iface": "vtnet1_vlan10", "test_ip": "198.18.102.199", "probes": probes,
                                         "window_seconds": 300})
        p = GuardedChangeProfile(id=uuid.uuid4(), host_id=host.id, created_by="t", **data)
        db.add(p)
        await db.commit()
        await db.refresh(p)
        return p


async def start(profile, change=ADD, key=None):
    async with SessionLocal() as db:
        return await service.create_operation(db, profile=profile, change=change, actor="tester", request_key=key)


async def run(op_id, limit=40):
    for _ in range(limit):
        await engine.process(op_id)
        async with SessionLocal() as db:
            op = await db.get(GuardedChangeOperation, op_id)
            if op.state == "done":
                return op
    return op


# ------------------------------------------------------------------ gate

async def test_write_refused_before_sending_while_locked(respx_mock):
    host = await make_host()
    FakePlugin(respx_mock)
    sent = respx_mock.post("https://fw1.test/api/firewall/filter/addRule").mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "x"}))
    reads = respx_mock.get(url__regex=r".*/firewall/filter/searchRule.*").mock(return_value=httpx.Response(200, json={"rows": []}))
    op = await start(await make_profile(host))
    with pytest.raises(client.GuardedChangeLockedError) as exc:
        await client.add_rule(host, {"action": "pass"})
    assert str(op.id) in str(exc.value) and not sent.called
    await client.search_rules(host)                       # reads are never blocked
    assert reads.called
    await client._request(host, "GET", "/guardedchange/service/info")   # the plugin itself is not gated
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        o.holds_lock = False
        await db.commit()
    await client.add_rule(host, {"action": "pass"})
    assert sent.called


async def test_inflight_write_delays_the_start_and_later_writes_see_the_lock(respx_mock):
    host = await make_host()
    profile = await make_profile(host)
    async with gate.write_slot(host.id) as holding:
        assert holding is None
        task = asyncio.create_task(start(profile))
        await asyncio.sleep(0.5)
        assert not task.done()                             # waits for the write that is already on its way
    op = await asyncio.wait_for(task, 10)
    async with gate.write_slot(host.id) as holding:
        assert holding is not None and holding.id == op.id


async def test_one_lock_per_firewall_and_request_key_is_idempotent(respx_mock):
    host = await make_host()
    profile = await make_profile(host)
    a = await start(profile, key="k-1")
    again = await start(profile, key="k-1")
    assert again.id == a.id
    with pytest.raises(Exception) as exc:
        await start(profile, key="k-2")
    assert exc.value.detail["code"] == "GUARDED_CHANGE_LOCKED"


async def test_concurrent_identical_requests_get_the_same_operation(respx_mock):
    host = await make_host()
    profile = await make_profile(host)
    ops = await asyncio.gather(*(start(profile, key="same-key") for _ in range(5)))
    assert len({o.id for o in ops}) == 1


async def test_busy_firewall_is_refused(respx_mock):
    host = await make_host()
    profile = await make_profile(host)
    from app.models.rule import FirewallRule
    async with SessionLocal() as db:
        rid = uuid.uuid4()
        rule = FirewallRule(id=rid, config_key=f"rule-{rid.hex[:12]}", description="r", action="pass", interface="lan",
                            direction="in")
        db.add(rule)
        await db.flush()
        db.add(RuleDeployment(rule_id=rule.id, host_id=host.id, status="pending",
                              revert_deadline=datetime.now(timezone.utc) + timedelta(minutes=3)))
        await db.commit()
    with pytest.raises(Exception) as exc:
        await start(profile)
    assert exc.value.detail["code"] == "GUARDED_CHANGE_HOST_BUSY"


# ------------------------------------------------------------------ engine

async def test_happy_path_confirms_once_and_releases_the_lock(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert (op.outcome, op.change_state, op.holds_lock) == ("confirmed", "confirmed", False)
    assert fw.calls.count("arm") == 1 and fw.calls.count("apply") == 1 and fw.calls.count("confirm") == 1
    assert fw.calls.index("arm") < fw.calls.index("apply") < fw.calls.index("probestart:post") < fw.calls.index("confirm")
    post = fw.jobs["000000000001"]
    assert post["probes"][1]["expect_rule"] == "11111111-2222-3333-4444-555555555555"   # $CHANGED resolved
    pre = fw.jobs["000000000000"]
    assert pre["probes"][0]["expect"] == "observe" and "expect_rule" not in pre["probes"][1]
    assert [e for e in op.events if e["event"] == "management_check" and e["ok"]]


@pytest.mark.parametrize("overall, outcome", [("failed", "failed"), ("inconclusive", "inconclusive")])
async def test_failed_or_inconclusive_post_tests_roll_back_and_never_confirm(respx_mock, overall, outcome):
    fw = FakePlugin(respx_mock)
    fw.post_overall = overall
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert (op.outcome, op.change_state, op.holds_lock) == (outcome, "rolled_back", False)
    assert "confirm" not in fw.calls and "abort" in fw.calls


async def test_inconclusive_baseline_changes_nothing(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.pre_overall = "inconclusive"
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert (op.outcome, op.change_state, op.holds_lock) == ("inconclusive", "not_applied", False)
    assert "arm" not in fw.calls


async def test_unsupported_firewall_is_refused_without_arming(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.supported = False
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome == "refused" and not op.holds_lock and "arm" not in fw.calls


async def test_a_plugin_that_cannot_do_the_request_is_refused_before_the_pretest(respx_mock):
    """0.1.38 scope check: an older plugin (no udp probes, rule type without delete) is refused with the reason, before
    any probe ran and without arming."""
    fw = FakePlugin(respx_mock)
    fw.scope = {"family": ["inet"], "probe_kinds": ["dns_udp", "dns_tcp", "tcp"],
                "change_types": {"rule": {"ops": ["add", "set"], "version": 1}}}
    host = await make_host()
    probes = PROBES + [{"id": "u1", "kind": "udp", "dst": "198.18.110.61", "port": 18082, "expect": "answered"}]
    op = await run((await start(await make_profile(host, probes))).id)
    assert op.outcome == "refused" and op.change_state == "not_applied" and not op.holds_lock
    assert "Proben der Art udp" in op.message and not any(c.startswith("probestart") for c in fw.calls)
    assert "arm" not in fw.calls
    fw.scope["probe_kinds"].append("udp")
    op = await run((await start(await make_profile(host), change={"op": "delete", "uuid": str(uuid.uuid4())})).id)
    assert op.outcome == "refused" and "kein delete" in op.message and "arm" not in fw.calls


async def test_a_plugin_that_says_it_can_do_the_request_runs_it(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.scope = {"family": ["inet", "inet6"], "probe_kinds": ["dns_udp", "dns_tcp", "tcp", "icmp", "udp"],
                "change_types": {"rule": {"ops": ["add", "set", "delete"], "version": 1}}}
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome == "confirmed"


async def test_lost_apply_reply_is_reconciled_not_repeated(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.timeout_on = {"apply"}                              # the firewall applied, the answer got lost
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome == "confirmed"
    assert sum(o.get("applies", 0) for o in fw.ops.values()) == 1
    assert any(e["event"] == "reconciled" for e in op.events)


async def test_lost_confirm_reply_is_reconciled(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.timeout_on = {"confirm"}
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome == "confirmed" and any(e["event"] == "reconciled" for e in op.events)


async def test_unreachable_after_apply_keeps_the_lock_and_never_assumes_success(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    for _ in range(12):
        await engine.process(op.id)
        async with SessionLocal() as db:
            if (await db.get(GuardedChangeOperation, op.id)).state == "posttest":
                break
    fw.down = True
    for _ in range(3):
        await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state == "reconciling" and o.holds_lock and o.outcome is None
    # the firewall rebooted inside the window and rolled back at boot
    fw.down = False
    fw.ops[str(op.id)].update(state="rolled_back", rollback_reason="reboot")
    o = await run(op.id)
    assert (o.outcome, o.change_state, o.holds_lock) == ("rolled_back", "rolled_back", False)
    assert "Neustart" in o.message
    assert fw.calls.count("apply") == 1                    # never re-applied


async def test_a_note_alone_never_marks_a_conflict_as_done(respx_mock):
    from app.services import notification_checks
    fw = FakePlugin(respx_mock)
    fw.post_overall, fw.abort_result = "failed", "conflict"
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert (op.outcome, op.change_state, op.holds_lock) == ("conflict", "conflict_active", True)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        with pytest.raises(Exception):
            await service.acknowledge(db, o, "admin", "ok")             # a real note is required
        o = await service.acknowledge(db, o, "admin", "Konflikt gesehen, kümmere mich darum")
        # Kenntnisnahme: recorded - and NOTHING else changed
        assert o.acknowledged_by == "admin" and o.holds_lock and o.outcome == "conflict"
        assert o.change_state == "conflict_active" and o.resolution is None
        assert str(o.id) in await notification_checks.check_guarded_change_attention(db)   # still alarmed
    assert "ack" in fw.calls


async def test_resolution_is_verified_by_the_firewall_not_believed(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.post_overall, fw.abort_result = "failed", "conflict"
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        r = await service.resolve(db, o, "admin", "Regel von Hand korrigiert, bitte prüfen")
        assert r["verified"] is False and o.holds_lock and o.resolution is None     # unconfirmed values still active
        assert "Unbestätigte" in r["reason"]
        fw.resolve_verified = True
        r = await service.resolve(db, o, "admin", "Regel jetzt wirklich auf den Ausgangszustand gesetzt")
        assert r["verified"] is True and o.resolution == "verified" and not o.holds_lock
        assert o.change_state == "manually_resolved" and o.outcome == "conflict"   # history stays: it WAS a conflict
    assert fw.calls.count("resolve") == 2


async def _to_reconciling_unreachable(fw, host):
    op = await start(await make_profile(host))
    for _ in range(12):
        await engine.process(op.id)
        async with SessionLocal() as db:
            if (await db.get(GuardedChangeOperation, op.id)).state == "posttest":
                break
    fw.down = True
    for _ in range(3):
        await engine.process(op.id)
    return op


async def test_release_without_proof_keeps_lock_and_alarm_and_reconciles_after_reconnect(respx_mock):
    """r5 review F2: the five conditions of a release without proof, end to end against the fake firewall."""
    from app.services import notification_checks
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _to_reconciling_unreachable(fw, host)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state == "reconciling" and o.holds_lock
        with pytest.raises(Exception):                                 # not yet 10 minutes unreachable
            await service.release_unverified(db, o, "admin", "Firewall antwortet nicht mehr")
        o.unreachable_since = datetime.now(timezone.utc) - timedelta(minutes=11)
        await db.commit()
        o = await service.release_unverified(db, o, "admin", "Firewall seit 11 Minuten weg, ohne Nachweis freigegeben")
        # (3) no new changes until clarified: the lock stays, OPNexus writes and a new operation are refused
        assert o.state == "released" and o.holds_lock and o.resolution == "released_unverified"
        assert (await gate.holder(db, host.id)).id == o.id
        # (1) results/alarms stay traceable
        assert str(o.id) in await notification_checks.check_guarded_change_attention(db)
        assert any(e["event"] == "released_without_proof" and e["lock_released"] is False for e in o.events)
    with pytest.raises(Exception):
        await start(await make_profile(host), change=ADD, key="after-release")
    for _ in range(3):                                                  # still unreachable: stays released
        await engine.process(op.id)
    async with SessionLocal() as db:
        assert (await db.get(GuardedChangeOperation, op.id)).state == "released"
    # (2) reconnect: the firewall's journal is read and decides; (4) no confirm is ever sent after the release
    confirms = fw.calls.count("confirm")
    fw.down = False
    fw.ops[str(op.id)].update(state="rolled_back", rollback_reason="deadline")
    o = await run(op.id)
    assert (o.state, o.outcome, o.change_state, o.holds_lock) == ("done", "rolled_back", "rolled_back", False)
    assert o.resolution == "released_unverified" and o.resolution_detail["reconciled_firewall_state"] == "rolled_back"
    assert any(e["event"] == "reconciled_after_release" for e in o.events)
    assert fw.calls.count("confirm") == confirms and fw.calls.count("apply") == 1


async def test_release_without_proof_reconciled_to_a_conflict_keeps_the_lock_and_alarm(respx_mock):
    from app.services import notification_checks
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _to_reconciling_unreachable(fw, host)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        o.unreachable_since = datetime.now(timezone.utc) - timedelta(minutes=11)
        await db.commit()
        await service.release_unverified(db, o, "admin", "Firewall seit 11 Minuten weg, ohne Nachweis freigegeben")
    fw.down = False
    fw.ops[str(op.id)].update(state="conflict", comparison={"change_active_in_config": "PARTIAL"})
    o = await run(op.id)
    assert (o.outcome, o.holds_lock) == ("conflict", True)
    async with SessionLocal() as db:
        assert str(o.id) in await notification_checks.check_guarded_change_attention(db)
        with pytest.raises(Exception):                 # the firewall knows the operation: no second release
            await service.release_unverified(db, await db.get(GuardedChangeOperation, op.id), "admin", "nochmal freigeben bitte")


async def test_final_release_only_when_the_firewall_answers_and_knows_no_open_operation(respx_mock):
    """F16: journal lost on the firewall (reinstalled): the second release step ends it, checked live."""
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _to_reconciling_unreachable(fw, host)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        o.unreachable_since = datetime.now(timezone.utc) - timedelta(minutes=11)
        await db.commit()
        await service.release_unverified(db, o, "admin", "Firewall seit 11 Minuten weg, ohne Nachweis freigegeben")
    with pytest.raises(Exception):                     # still unreachable: step 2 refused
        async with SessionLocal() as db:
            await service.release_unverified(db, await db.get(GuardedChangeOperation, op.id), "admin", "endgültig freigeben")
    fw.down = False
    journal = fw.ops.pop(str(op.id))                   # firewall reinstalled: journal gone
    await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state == "released" and o.fw_state == "unknown_operation" and o.holds_lock
        fw.ops["other"] = dict(journal, op_id="other", state="applied")   # but another operation is open there
        with pytest.raises(Exception):
            await service.release_unverified(db, o, "admin", "endgültig freigeben, Firewall neu")
        del fw.ops["other"]
        o = await service.release_unverified(db, o, "admin", "endgültig freigeben, Firewall neu installiert")
        assert (o.state, o.holds_lock, o.change_state) == ("done", False, "unknown")
        assert o.resolution_detail["final_release_firewall_check"]["status_code"] == "unknown_operation"


async def test_overdue_is_its_own_alarmed_state_until_the_firewall_proves_the_rollback(respx_mock):
    from app.services import notification_checks
    fw = FakePlugin(respx_mock)
    fw.post_overall, fw.abort_result = "failed", "rollback_blocked"
    host = await make_host()
    op = await start(await make_profile(host))
    for _ in range(14):
        await engine.process(op.id)
        async with SessionLocal() as db:
            o = await db.get(GuardedChangeOperation, op.id)
            if o.state == "aborting":
                o.deadline_at = datetime.now(timezone.utc) - timedelta(seconds=40)   # the window is long over
                await db.commit()
    for _ in range(3):
        await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state == "overdue" and o.overdue_since is not None and o.holds_lock and o.outcome is None
        assert notification_checks and str(o.id) in await notification_checks.check_guarded_change_attention(db)
    fw.ops[str(op.id)].update(state="rolled_back", rollback_reason="deadline")
    o = await run(op.id)
    assert (o.outcome, o.change_state, o.holds_lock) == ("rolled_back", "rolled_back", False)
    assert o.overdue_since is not None and "Frist überschritten" in o.message


async def test_lease_of_a_live_owner_is_respected_and_an_expired_one_taken_over(respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        o.lease_owner, o.lease_until = "other-process", datetime.now(timezone.utc) + timedelta(seconds=60)
        await db.commit()
    await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state == "queued"                          # untouched
        o.lease_until = datetime.now(timezone.utc) - timedelta(seconds=1)   # that process died
        await db.commit()
    o = await run(op.id)
    assert o.outcome == "confirmed" and any(e["event"] == "lease_taken_over" for e in o.events)


async def test_tokens_are_per_operation():
    a, b = uuid.uuid4(), uuid.uuid4()
    assert service.token_for(a) != service.token_for(b)
    assert service.token_for(a) == service.token_for(a)
    assert hashlib.sha256(service.token_for(a).encode()).hexdigest() == service.token_sha256(a)


async def test_ruleset_change_after_post_tests_triggers_one_retest(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    orig = fw.confirm
    state = {"n": 0}

    def confirm_once_changed(req):
        state["n"] += 1
        if state["n"] == 1:
            fw.calls.append("confirm")
            return httpx.Response(200, json={"status": "refused", "code": "ruleset_changed"})
        return orig(req)
    respx_mock.post(f"{BASE}/confirm").mock(side_effect=confirm_once_changed)
    o = await run(op.id)
    assert o.outcome == "confirmed" and o.retests == 1 and fw.calls.count("probestart:post") == 2


async def test_rollout_stops_at_the_first_step_that_is_not_confirmed(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.post_overall = "failed"
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    FakePlugin(respx_mock, host="fw2")
    p1, p2 = await make_profile(h1), await make_profile(h2)
    async with SessionLocal() as db:
        ro = await service.create_rollout(db, name="two", actor="admin", request_key=None, steps=[
            {"profile_id": str(p1.id), "change": ADD}, {"profile_id": str(p2.id), "change": ADD}])
    async with SessionLocal() as db:
        op1 = await db.scalar(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == ro.id))
    await run(op1.id)
    await engine.tick()
    async with SessionLocal() as db:
        r = await db.get(GuardedChangeRollout, ro.id)
        ops = (await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == ro.id))).all()
    assert r.status == "stopped" and len(ops) == 1 and "gestoppt" in r.stop_reason


def test_profile_needs_a_positive_control():
    with pytest.raises(Exception):
        service.validate_probes([{"id": "b", "kind": "tcp", "dst": "10.0.0.1", "port": 1, "expect": "drop"}])
    with pytest.raises(Exception):    # B5.8: an IPv6 destination only in an IPv6 profile (family of the test IP)
        service.validate_probes([{"id": "v6", "kind": "tcp", "dst": "2001:db8::1", "port": 1, "expect": "answered"}], 4)


async def test_api_routes(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    r = await client.post("/api/guarded-change/profiles", json={"host_id": str(host.id), "source_iface": "vtnet1_vlan10",
                                                            "test_ip": "198.18.102.199", "probes": PROBES})
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": pid, "change": ADD, "request_key": "abc"})
    assert r.status_code == 200, r.text
    op_id = r.json()["id"]
    r2 = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": pid, "change": ADD, "request_key": "abc"})
    assert r2.json()["id"] == op_id
    locks = (await client.get("/api/guarded-change/locks")).json()
    assert locks and locks[0]["op_id"] == op_id
    await run(uuid.UUID(op_id))
    detail = (await client.get(f"/api/guarded-change/operations/{op_id}")).json()
    assert detail["outcome"] == "confirmed" and detail["outcome_label"] == "bestätigt"
    assert (await client.get("/api/guarded-change/locks")).json() == []


async def test_lock_refusal_is_visible_through_other_routers(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    respx_mock.get(url__regex=r".*/core/service/search.*").mock(return_value=httpx.Response(200, json={"rows": [
        {"id": "cron", "name": "cron", "locked": 0, "running": 1}]}))
    restart = respx_mock.post(url__regex=r".*/core/service/restart/cron.*").mock(return_value=httpx.Response(200, json={"result": "ok"}))
    await start(await make_profile(host))
    r = await client.post(f"/api/hosts/{host.id}/services/cron/restart")
    assert r.status_code == 423 and r.json()["detail"]["code"] == "GUARDED_CHANGE_LOCKED"
    assert not restart.called


async def test_gui_gateway_write_check(client, respx_mock):
    from app.routers.gui_access import WriteCheckRequest, internal_write_check
    from app.models.gui_access import GuiSession
    FakePlugin(respx_mock)
    host = await make_host()
    async with SessionLocal() as db:
        from app.models.user import AdminUser
        user = await db.scalar(select(AdminUser))
        gs = GuiSession(user_id=user.id, host_id=host.id, slot=1, session_hash="a" * 64,
                        started_at=datetime.now(timezone.utc), last_checked_at=datetime.now(timezone.utc))
        db.add(gs)
        await db.commit()
        gs_id = gs.id
    await start(await make_profile(host))
    async with SessionLocal() as db:
        deny = await internal_write_check(WriteCheckRequest(gui_session_id=gs_id, session_hash="a" * 64, method="POST",
                                                            path="/api/firewall/filter/setRule/x"), db)
        read = await internal_write_check(WriteCheckRequest(gui_session_id=gs_id, session_hash="a" * 64, method="POST",
                                                            path="/api/firewall/filter/searchRule"), db)
    assert deny["allowed"] is False and deny["reason"] == "guarded_change_locked" and read["allowed"] is True


GUARDED_CHANGE_ROUTES = [  # (method, path template, needs: read|write|deploy, session_only)
    ("GET", "/api/guarded-change/hosts/{h}/capability", "read", False),
    ("POST", "/api/guarded-change/hosts/{h}/preflight", "write", False),
    ("POST", "/api/guarded-change/hosts/{h}/testip-suggest", "write", False),
    ("POST", "/api/guarded-change/hosts/{h}/preview", "write", False),      # B5.6
    ("POST", "/api/guarded-change/hosts/{h}/start-notes", "write", False),
    ("POST", "/api/guarded-change/hosts/{h}/selftest", "admin", True),     # Beta 1.6
    ("GET", "/api/guarded-change/hosts/{h}/rules", "read", False),
    ("GET", "/api/guarded-change/hosts/{h}/wireguard", "read", False),   # Beta 2.2
    ("GET", "/api/guarded-change/hosts/{h}/interfaces", "read", False),  # plugin 0.1.39
    ("GET", "/api/guarded-change/hosts/{h}/protection", "read", False),  # basic protection / with tests
    ("GET", "/api/guarded-change/hosts/{h}/rules/{r}/change", "read", False),  # deploy guarded
    ("GET", "/api/guarded-change/hosts/{h}/rules/{r}/removal-change", "read", False),  # remove guarded
    ("GET", "/api/guarded-change/profiles", "read", False),
    ("POST", "/api/guarded-change/profiles", "write", False),
    ("PUT", "/api/guarded-change/profiles/{x}", "write", False),
    ("DELETE", "/api/guarded-change/profiles/{x}", "write", False),
    ("GET", "/api/guarded-change/operations", "read", False),
    ("POST", "/api/guarded-change/hosts/{h}/operations", "deploy", False),
    ("GET", "/api/guarded-change/operations/{x}", "read", False),
    ("POST", "/api/guarded-change/operations/{x}/abort", "deploy", False),
    ("POST", "/api/guarded-change/operations/{x}/keep", "deploy", True),
    ("POST", "/api/guarded-change/operations/{x}/acknowledge", "deploy", True),
    ("POST", "/api/guarded-change/operations/{x}/resolve", "deploy", True),
    ("POST", "/api/guarded-change/operations/{x}/release-unverified", "admin", True),
    ("GET", "/api/guarded-change/locks", "read", False),
    ("GET", "/api/guarded-change/alerts", "read", False),
    ("POST", "/api/guarded-change/alerts/{x}/acknowledge", "deploy", True),
    ("POST", "/api/guarded-change/alerts/{x}/verify", "deploy", True),
    ("GET", "/api/guarded-change/rollouts", "read", False),
    ("POST", "/api/guarded-change/rollouts", "deploy", False),
]


def test_the_list_covers_every_guarded_change_route():
    from app.route_permissions import ROUTES
    table = {(m, p) for m, p, _, _ in ROUTES if p.startswith("/api/guarded-change")}
    norm = {(m, p.replace("{h}", "{host_id}").replace("{r}", "{rule_id}").replace("{x}", "{op_id}" if "operations" in p else "{alert_id}" if "alerts" in p
                                                        else "{profile_id}")) for m, p, _, _ in GUARDED_CHANGE_ROUTES}
    assert table == norm


async def test_unauthorized_access_to_every_guarded_change_route(client, anon_client):
    from httpx import ASGITransport, AsyncClient
    from app.main import app
    host = await make_host()
    some = str(uuid.uuid4())
    body = {"note": "x" * 12, "source_iface": "vtnet1_vlan10", "test_ip": "198.18.102.199"}

    def url(p):
        return p.replace("{h}", str(host.id)).replace("{x}", some).replace("{r}", some)

    async def as_user(role, username):
        r = await client.post("/api/users", json={"username": username, "password": "user-password-1234", "role": role})
        assert r.status_code in (200, 201), r.text
        ac = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
        assert (await ac.post("/api/auth/login", json={"username": username, "password": "user-password-1234"})).status_code == 200
        return ac

    async def token(scope):
        r = await client.post("/api/tokens", json={"name": f"t-{scope}", "scope": scope, "current_password": "test-admin-password-123"})
        assert r.status_code == 201, r.text
        return AsyncClient(transport=ASGITransport(app=app), base_url="http://test",
                           headers={"Authorization": f"Bearer {r.json()['token']}"})

    viewer = await as_user("read_only", "gc-viewer")
    operator = await as_user("operator", "gc-operator")
    read_tok, deploy_tok = await token("read"), await token("deploy")
    assert (await client.put("/api/settings/governance", json={"operators_may_deploy": False})).status_code == 200
    try:
        for method, path, need, session_only in GUARDED_CHANGE_ROUTES:
            u = url(path)
            kw = {} if method in ("GET", "DELETE") else {"json": body}
            r = await anon_client.request(method, u, **kw)
            assert r.status_code == 401, (method, path, "anonymous", r.status_code)
            r = await viewer.request(method, u, **kw)
            assert (r.status_code == 403) == (need != "read"), (method, path, "read_only", r.status_code)
            r = await operator.request(method, u, **kw)
            assert (r.status_code == 403) == (need in ("deploy", "admin")), (method, path, "operator without deploy", r.status_code)
            r = await read_tok.request(method, u, **kw)
            assert (r.status_code == 403) == (need != "read"), (method, path, "read token", r.status_code)
            r = await deploy_tok.request(method, u, **kw)
            assert (r.status_code == 403) == session_only, (method, path, "deploy token", r.status_code)
        # the gateway-internal write check needs the gateway's shared secret
        r = await anon_client.post("/internal/gui/write-check", json={"gui_session_id": some, "session_hash": "a" * 64,
                                                                      "method": "POST", "path": "/x"})
        assert r.status_code in (401, 404)
    finally:
        await client.put("/api/settings/governance", json={"operators_may_deploy": True})
        for c in (viewer, operator, read_tok, deploy_tok):
            await c.aclose()
