"""Guarded Change B5.4 (plugin 0.1.27): one IPv4 gateway as a change type (backend side)."""
import json
import pytest

from tests.test_guarded_change import FakePlugin, make_host, make_profile, run, start

U = "eac4f923-ffd5-47ff-9975-383ead0f5e08"


def test_a_gateway_change_is_validated_and_normalised():
    from app.services.guarded_change.service import validate_change
    assert validate_change({"type": "gateway", "op": "set", "uuid": U, "gateway": {"gateway": "198.18.110.62", "defaultgw": 1}}) == \
        {"type": "gateway", "op": "set", "uuid": U, "gateway": {"gateway": "198.18.110.62", "defaultgw": "1"}}
    assert validate_change({"type": "gateway", "op": "delete", "uuid": U}) == {"type": "gateway", "op": "delete", "uuid": U, "gateway": {}}
    v = validate_change({"type": "gateway", "op": "add", "gateway": {"name": "LAB2_GW", "interface": "wan", "gateway": "198.18.110.62"}})
    assert v["gateway"]["name"] == "LAB2_GW"
    v6 = validate_change({"type": "gateway", "op": "add", "gateway": {"name": "LAB_GW6", "interface": "opt2", "gateway": "2001:db8:5c:30::2",
                                                                       "ipprotocol": "inet6"}})     # plugin 0.1.42
    assert v6["gateway"]["ipprotocol"] == "inet6"
    assert validate_change({"type": "gateway", "op": "set", "uuid": U, "gateway": {"gateway": "2001:db8:5c:30::3"}})["gateway"] == \
        {"gateway": "2001:db8:5c:30::3"}


@pytest.mark.parametrize("bad, words", [
    ({"type": "gateway", "op": "move", "uuid": U, "gateway": {}}, "op = add, set oder delete"),
    ({"type": "gateway", "op": "set", "uuid": "x", "gateway": {"gateway": "198.18.110.62"}}, "UUID"),
    ({"type": "gateway", "op": "set", "uuid": U, "gateway": {"ipprotocol": "inet6"}}, "nicht erlaubt"),
    ({"type": "gateway", "op": "set", "uuid": U, "gateway": {"name": "X"}}, "nicht erlaubt"),           # renaming breaks routes
    ({"type": "gateway", "op": "set", "uuid": U, "gateway": {"gateway": "gw.example"}}, "IP-Adresse"),
    ({"type": "gateway", "op": "add", "gateway": {"name": "G6", "interface": "opt2", "gateway": "10.0.0.1", "ipprotocol": "inet6"}},
     "Adressfamilie"),
    ({"type": "gateway", "op": "add", "gateway": {"name": "G6", "interface": "opt2", "gateway": "2001:db8:53::2", "monitor": "10.0.0.1"}},
     "Adressfamilie"),
    ({"type": "gateway", "op": "set", "uuid": U, "gateway": {"defaultgw": "ja"}}, "0 oder 1"),
    ({"type": "gateway", "op": "set", "uuid": U, "gateway": {"priority": "999"}}, "0 bis 255"),
    ({"type": "gateway", "op": "add", "gateway": {"name": "X_GW", "gateway": "198.18.110.62"}}, "name, interface und gateway"),
    ({"type": "gateway", "op": "add", "gateway": {"name": "bad name", "interface": "wan", "gateway": "198.18.110.62"}}, "Gateway-Name"),
    ({"type": "gateway", "op": "delete", "uuid": U, "gateway": {"gateway": "198.18.110.62"}}, "keine Gateway-Felder"),
])
def test_a_bad_gateway_change_is_refused(bad, words):
    from fastapi import HTTPException
    from app.services.guarded_change.service import validate_change
    with pytest.raises(HTTPException) as e:
        validate_change(bad)
    assert words in e.value.detail["params"]["detail"], e.value.detail


@pytest.mark.usefixtures("gc_experimental")
async def test_a_gateway_change_runs_end_to_end_without_rule_binding(respx_mock):
    from app.services.guarded_change import engine
    fw = FakePlugin(respx_mock)
    host = await make_host()
    probes = [{"id": "tcp-r", "kind": "tcp", "dst": "198.51.100.7", "port": 18081, "mode": "gc_echo",
               "expect": "answered", "expect_before": "drop", "expect_rule": "$CHANGED"}]
    op = await run((await start(await make_profile(host, probes=probes),
                                change={"type": "gateway", "op": "set", "uuid": U, "gateway": {"gateway": "198.18.110.61"}})).id)
    assert op.outcome == "confirmed", op.message
    assert fw.last_arm_spec["change"] == {"type": "gateway", "op": "set", "uuid": U, "gateway": {"gateway": "198.18.110.61"}}
    assert all("expect_rule" not in p for p in engine.probe_spec(op, "post")["probes"])
    assert engine.behaviour_probe(op)[1].startswith("Gateway geändert")


async def test_a_gateway_conflict_names_the_gateways_page():
    from app.services.guarded_change import engine

    class Op:
        change = {"type": "gateway", "op": "set", "uuid": U, "gateway": {"gateway": "198.18.110.62"}}
        intended_outcome = None
    captured = {}
    orig = engine.finish
    engine.finish = lambda op, outcome, cs, message, release: captured.update(outcome=outcome, message=message, release=release)
    try:
        await engine.map_final(Op(), {"state": "conflict", "comparison": {"change_active_in_config": "inactive"}}, "")
    finally:
        engine.finish = orig
    assert captured["outcome"] == "conflict" and "System ▸ Gateways" in captured["message"]


def test_a_gateway_and_a_route_make_a_change_set():
    from app.services.guarded_change.service import validate_change
    v = validate_change({"type": "changeset", "op": "apply", "parts": [
        {"type": "gateway", "op": "add", "gateway": {"name": "LAB2_GW", "interface": "wan", "gateway": "198.18.110.62"}},
        {"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}]})
    assert [p["type"] for p in v["parts"]] == ["gateway", "route"]


# ------------------------------------------------------------------ B5.7: ICMP and UDP probes (plugin 0.1.28)

def test_icmp_and_udp_probes_are_validated():
    from app.services.guarded_change.service import validate_probes
    out = validate_probes([{"id": "ok", "kind": "tcp", "dst": "198.18.110.61", "port": 18081, "expect": "answered"},
                           {"id": "ping", "kind": "icmp", "dst": "198.18.110.61", "expect": "drop", "expect_before": "answered"},
                           {"id": "udp", "kind": "udp", "dst": "198.18.110.61", "port": 18083, "expect": "drop"},
                           {"id": "udp-any", "kind": "udp", "dst": "198.18.110.61", "port": 53, "mode": "any", "expect": "answered"}])
    assert out[1]["kind"] == "icmp" and "port" not in out[1]
    assert out[2]["mode"] == "gc_echo" and out[2]["port"] == 18083 and out[3]["mode"] == "any"


@pytest.mark.parametrize("bad, words", [
    ({"id": "p", "kind": "icmp", "dst": "198.18.110.61", "port": 7, "expect": "answered"}, "ICMP hat keinen Port"),
    ({"id": "p", "kind": "udp", "dst": "198.18.110.61", "expect": "answered"}, "Port fehlt"),
    ({"id": "p", "kind": "udp", "dst": "198.18.110.61", "port": 18081, "mode": "http", "expect": "answered"}, "UDP-Modus"),
    ({"id": "p", "kind": "sctp", "dst": "198.18.110.61", "port": 1, "expect": "answered"}, "tcp, udp, icmp oder dns"),
])
def test_bad_icmp_and_udp_probes_are_refused(bad, words):
    from fastapi import HTTPException
    from app.services.guarded_change.service import validate_probes
    with pytest.raises(HTTPException) as e:
        validate_probes([bad])
    assert words in e.value.detail["params"]["detail"]


# ------------------------------------------------------------------ B5.5: virtual IPs (plugin 0.1.29)

def test_a_vip_change_is_validated_and_the_password_is_redacted_in_views():
    from app.services.guarded_change.service import redact_change, validate_change
    v = validate_change({"type": "vip", "op": "add", "carp_partner": "198.18.102.6",
                         "vip": {"mode": "carp", "interface": "lan", "subnet": "198.18.102.56", "subnet_bits": 24, "vhid": 56,
                                 "password": "s3cret"}})
    assert v["vip"]["vhid"] == "56" and v["carp_partner"] == "198.18.102.6"
    assert redact_change(v)["vip"]["password"] == "<set>" and v["vip"]["password"] == "s3cret"
    cs = redact_change({"type": "changeset", "op": "apply", "parts": [v, {"op": "add", "rule": {"action": "pass"}}]})
    assert cs["parts"][0]["vip"]["password"] == "<set>"


@pytest.mark.parametrize("bad, words", [
    ({"type": "vip", "op": "add", "vip": {"mode": "proxyarp", "interface": "lan", "subnet": "198.18.102.56", "subnet_bits": "24"}}, "ipalias oder carp"),
    ({"type": "vip", "op": "add", "vip": {"mode": "carp", "interface": "lan", "subnet": "198.18.102.56", "subnet_bits": "24"}}, "VHID 1 bis 255"),
    ({"type": "vip", "op": "add", "vip": {"mode": "ipalias", "interface": "lan", "subnet": "198.18.102.56", "subnet_bits": "24",
                                          "vhid": "3"}}, "keine VHID"),
    ({"type": "vip", "op": "set", "uuid": U, "vip": {"vhid": "57"}}, "löschen und neu anlegen"),
    ({"type": "vip", "op": "add", "vip": {"mode": "ipalias", "interface": "eth0", "subnet": "198.18.102.56", "subnet_bits": "24"}}, "wan, lan oder optN"),
    ({"type": "vip", "op": "add", "carp_partner": "x", "vip": {"mode": "ipalias", "interface": "lan", "subnet": "198.18.102.56",
                                                              "subnet_bits": "24"}}, "carp_partner"),
])
def test_a_bad_vip_change_is_refused(bad, words):
    from fastapi import HTTPException
    from app.services.guarded_change.service import validate_change
    with pytest.raises(HTTPException) as e:
        validate_change(bad)
    assert words in e.value.detail["params"]["detail"]


# ------------------------------------------------------------------ B5.5: linked operations (both CARP nodes in one window)

async def _run_linked(ro_id, limit=60):
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models.guarded_change import GuardedChangeOperation, GuardedChangeRollout
    from app.services.guarded_change import engine
    for _ in range(limit):
        async with SessionLocal() as db:
            ops = (await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == ro_id)
                                    .order_by(GuardedChangeOperation.rollout_step))).all()
            ids = [o.id for o in ops]
        for i in ids:
            await engine.process(i)
        async with SessionLocal() as db:
            ops = (await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == ro_id)
                                    .order_by(GuardedChangeOperation.rollout_step))).all()
            ro = await db.get(GuardedChangeRollout, ro_id)
            if ops and all(o.state == "done" for o in ops) and ro.status != "running":
                return ro, ops
    return ro, ops


async def _linked(steps):
    from app.database import SessionLocal
    from app.services.guarded_change import service
    async with SessionLocal() as db:
        ro = await service.create_rollout(db, name="pair", steps=steps, actor="tester", request_key=None, mode="linked")
        await db.commit()
        return ro.id


@pytest.mark.usefixtures("gc_experimental")
async def test_a_linked_operation_starts_everywhere_and_confirms_only_together(respx_mock):
    fw1, fw2 = FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    p1, p2 = await make_profile(h1), await make_profile(h2)
    ro_id = await _linked([{"profile_id": str(p1.id), "change": {"op": "add", "rule": {"action": "pass"}}},
                           {"profile_id": str(p2.id), "change": {"op": "add", "rule": {"action": "pass"}}}])
    ro, ops = await _run_linked(ro_id)
    assert ro.status == "completed" and ro.mode == "linked"
    assert [o.outcome for o in ops] == ["confirmed", "confirmed"]
    for o in ops:                                          # nobody confirmed before everybody had passed its post-tests
        names = [e["event"] for e in o.events]
        assert "linked_ready" in names and names.index("posttest_passed") < names.index("linked_ready")
        # live finding CP1: nobody applies before every partner armed (and so checked the segment)
        assert "linked_all_armed" in names and names.index("guard_armed") < names.index("linked_all_armed")


@pytest.mark.usefixtures("gc_experimental")
async def test_a_failed_partner_rolls_the_other_back(respx_mock):
    fw1, fw2 = FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    fw2.post_overall = "failed"
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    p1, p2 = await make_profile(h1), await make_profile(h2)
    ro_id = await _linked([{"profile_id": str(p1.id), "change": {"op": "add", "rule": {"action": "pass"}}},
                           {"profile_id": str(p2.id), "change": {"op": "add", "rule": {"action": "pass"}}}])
    ro, ops = await _run_linked(ro_id)
    assert ro.status == "stopped" and "zurückgebaut" in ro.stop_reason
    assert ops[1].outcome == "failed" and ops[0].outcome != "confirmed" and ops[0].change_state == "rolled_back"
    assert any(e["event"] == "linked_partner_failed" for e in ops[0].events)
    assert "Partner fw2" in ops[0].message


async def test_a_linked_rollout_needs_two_to_four_different_firewalls():
    from fastapi import HTTPException
    from app.database import SessionLocal
    from app.services.guarded_change import service
    h = await make_host("fw1")
    p = await make_profile(h)
    one = {"profile_id": str(p.id), "change": {"op": "add", "rule": {"action": "pass"}}}
    for steps, words in (([one], "2 bis 4"), ([one, one], "verschiedene Firewalls")):
        async with SessionLocal() as db:
            with pytest.raises(HTTPException) as e:
                await service.create_rollout(db, name="x", steps=steps, actor="t", request_key=None, mode="linked")
        assert words in e.value.detail["params"]["detail"]


def test_carp_needs_exactly_one_master_per_vhid():
    from types import SimpleNamespace
    from app.services.guarded_change import engine
    ch = {"type": "vip", "op": "add", "vip": {"mode": "carp", "interface": "opt2", "subnet": "198.18.30.56", "subnet_bits": "24",
                                              "vhid": "56"}}

    def fw(state):
        return {"comparison": {"carp": {"56": {"state": state}}}}
    op = SimpleNamespace(host_name="fw5", change=ch, fw_status=fw("MASTER"))
    assert engine.carp_pair_problem(op, [{"host": "fw6", "change": ch, "fw_status": fw("BACKUP")}]) is None
    assert "nicht genau ein MASTER" in engine.carp_pair_problem(op, [{"host": "fw6", "change": ch, "fw_status": fw("MASTER")}])
    assert "noch nicht von allen" in engine.carp_pair_problem(op, [{"host": "fw6", "change": ch, "fw_status": {}}])
    op.fw_status = fw("INIT")
    assert "nicht genau ein MASTER" in engine.carp_pair_problem(op, [{"host": "fw6", "change": ch, "fw_status": fw("BACKUP")}])
    # a change set with a CARP part counts as well
    cs = {"type": "changeset", "op": "apply", "parts": [ch, {"op": "add", "rule": {"action": "pass"}}]}
    op2 = SimpleNamespace(host_name="fw5", change=cs, fw_status={"comparison": {"parts": [{"carp": {"56": {"state": "MASTER"}}}, {}]}})
    assert engine.carp_pair_problem(op2, [{"host": "fw6", "change": cs, "fw_status": {"comparison": {"parts": [{"carp": {"56": {"state": "BACKUP"}}}]}}}]) is None


# ------------------------------------------------------------------ B5.6: impact preview

async def test_the_preview_asks_the_firewall_and_changes_nothing(client, respx_mock):
    import httpx
    FakePlugin(respx_mock)
    seen = {}

    def preview(req):
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"status": "ok", "preview": {"supported": True, "takes_over": [
            {"name": "rule 'Default allow LAN to any rule' (sequence 1000, lan)", "decision": "pass", "becomes": "block", "extent": "partial"}],
            "live": {"connections": 3, "hosts": 2, "sample": []}, "probes": [{"id": "auto-tcp-18087", "kind": "tcp"}]}})
    respx_mock.post("https://fw1.test/api/guardedchange/service/preview").mock(side_effect=preview)
    host = await make_host()
    prof = await make_profile(host)
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/preview",
                          json={"profile_id": str(prof.id), "change": {"op": "add", "rule": {"action": "block", "destination_port": "18087"}}})
    assert r.status_code == 200, r.text
    assert r.json()["takes_over"][0]["becomes"] == "block" and r.json()["live"]["hosts"] == 2
    assert seen["body"]["iface"] == "vtnet1_vlan10" and seen["body"]["test_ip"] == "198.18.102.199"
    assert seen["body"]["change"] == {"op": "add", "rule": {"action": "block", "destination_port": "18087"}}
    from app.database import SessionLocal
    from app.models.guarded_change import GuardedChangeOperation
    from sqlalchemy import select
    async with SessionLocal() as db:
        assert (await db.scalars(select(GuardedChangeOperation))).all() == []              # nothing started


async def test_the_preview_refuses_a_profile_of_another_firewall_and_a_bad_change(client, respx_mock):
    FakePlugin(respx_mock)
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    p2 = await make_profile(h2)
    r = await client.post(f"/api/guarded-change/hosts/{h1.id}/preview", json={"profile_id": str(p2.id), "change": {"op": "add", "rule": {"action": "pass"}}})
    assert r.status_code == 404
    p1 = await make_profile(h1)
    r = await client.post(f"/api/guarded-change/hosts/{h1.id}/preview", json={"profile_id": str(p1.id), "change": {"op": "explode"}})
    assert r.status_code == 422


# ------------------------------------------------------------------ B5.8: IPv6 test client (plugin 0.1.31, beta)

def test_an_ipv6_profile_has_ipv6_probes_and_an_ipv6_rule_is_allowed():
    from app.services.guarded_change.service import validate_change, validate_profile
    p = validate_profile({"source_iface": "vtnet1_vlan10", "test_ip": "2001:db8:5c:10::195", "window_seconds": 300,
                          "probes": [{"id": "ok6", "kind": "tcp", "dst": "2001:db8:5c:30::2", "port": 443, "expect": "answered"},
                                     {"id": "ping6", "kind": "icmp", "dst": "2001:db8:5c:30::2", "expect": "drop"}]})
    assert p["test_ip"] == "2001:db8:5c:10::195" and p["probes"][1]["dst"] == "2001:db8:5c:30::2"
    assert validate_change({"op": "add", "rule": {"ipprotocol": "inet6", "protocol": "IPV6-ICMP", "action": "block"}})["rule"]["ipprotocol"] == "inet6"


def test_probes_must_speak_the_family_of_the_test_client():
    from fastapi import HTTPException
    from app.services.guarded_change.service import validate_profile
    with pytest.raises(HTTPException) as e:
        validate_profile({"source_iface": "vtnet1_vlan10", "test_ip": "2001:db8:5c:10::195", "window_seconds": 300,
                          "probes": [{"id": "ok", "kind": "tcp", "dst": "198.18.110.61", "port": 18081, "expect": "answered"}]})
    assert "IPv6 sein wie die Test-IP" in e.value.detail["params"]["detail"]


CARP_CH = {"type": "vip", "op": "add", "vip": {"mode": "carp", "interface": "opt2", "subnet": "198.18.30.56", "subnet_bits": "24",
                                               "vhid": "56", "password": "x"}}


def _carp_view(fw, states):
    """The fake firewall reports a live CARP state for VHID 56 in the comparison of an applied operation - only in its
    STATUS answers (like status_view: computed live per status call; arm/apply answers do not count)."""
    import sys
    orig = fw.view

    def view(op_id):
        v = orig(op_id)
        if sys._getframe(1).f_code.co_name == "status" and v["operation"].get("state") == "applied":
            st = states() if callable(states) else states
            v["operation"] = dict(v["operation"], comparison={"carp": {"56": {"state": st}}})
        return v
    fw.view = view


@pytest.mark.usefixtures("gc_experimental")
async def test_a_transient_backup_does_not_let_a_split_brain_through(respx_mock, monkeypatch):
    """Found live (CP3, 2026-12-08): the second node was still in its start-up BACKUP when the first looked; it turned
    MASTER seconds later. One look is not enough: both nodes are read live and one MASTER must HOLD for the dwell time."""
    from app.services.guarded_change import engine
    monkeypatch.setattr(engine, "LINKED_MIN_LEFT", 100000)        # give up at the first problem (no 4-minute wait here)
    fw1, fw2 = FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    seen = {"n": 0}

    def fw2_state():
        seen["n"] += 1
        return "BACKUP" if seen["n"] <= 2 else "MASTER"            # start-up BACKUP, then split brain
    _carp_view(fw1, "MASTER")
    _carp_view(fw2, fw2_state)
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    p1, p2 = await make_profile(h1), await make_profile(h2)
    ro_id = await _linked([{"profile_id": str(p1.id), "change": dict(CARP_CH, vip=dict(CARP_CH["vip"], advskew="0"))},
                           {"profile_id": str(p2.id), "change": dict(CARP_CH, vip=dict(CARP_CH["vip"], advskew="100"))}])
    ro, ops = await _run_linked(ro_id)
    assert all(o.outcome != "confirmed" for o in ops), [(o.host_name, o.outcome, o.message) for o in ops]
    assert ro.status == "stopped"
    events = [e for o in ops for e in o.events]
    assert any(e["event"] == "linked_carp_ok" for e in events)                       # it looked fine once ...
    assert any(e["event"] in ("linked_waiting", "linked_gave_up") and "nicht genau ein MASTER" in e.get("reason", "") for e in events)


@pytest.mark.usefixtures("gc_experimental")
async def test_a_stable_master_and_backup_are_confirmed_after_the_dwell(respx_mock, monkeypatch):
    from app.services.guarded_change import engine
    monkeypatch.setattr(engine, "_carp_dwell", lambda changes: 0)
    fw1, fw2 = FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    _carp_view(fw1, "MASTER")
    _carp_view(fw2, "BACKUP")
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    p1, p2 = await make_profile(h1), await make_profile(h2)
    ro_id = await _linked([{"profile_id": str(p1.id), "change": CARP_CH}, {"profile_id": str(p2.id), "change": CARP_CH}])
    ro, ops = await _run_linked(ro_id)
    assert ro.status == "completed" and [o.outcome for o in ops] == ["confirmed", "confirmed"]
    assert all(any(e["event"] == "linked_carp_ok" for e in o.events) for o in ops)


def test_the_carp_dwell_covers_two_master_down_intervals():
    from app.services.guarded_change import engine
    assert engine._carp_dwell([CARP_CH]) == 8
    assert engine._carp_dwell([dict(CARP_CH, vip=dict(CARP_CH["vip"], advbase="2"))]) == 14
    assert engine._carp_dwell([{"op": "add", "rule": {}}]) == 8


def test_a_split_brain_names_a_missing_carp_pass_rule():
    from types import SimpleNamespace
    from app.services.guarded_change import engine
    fw = lambda st, rule: {"comparison": {"carp": {"56": {"state": st}}, "carp_pass_rule": rule}}
    op = SimpleNamespace(host_name="fw5", change=CARP_CH, fw_status=fw("MASTER", False))
    msg = engine.carp_pair_problem(op, [{"host": "fw6", "change": CARP_CH, "fw_status": fw("MASTER", True)}])
    assert "nicht genau ein MASTER" in msg and "auf fw5 lässt das Regelwerk keine CARP-Ankündigungen herein" in msg


async def test_a_partner_that_fails_while_this_one_confirms_stops_the_confirmation(respx_mock, monkeypatch):
    """Review B5.5: the partner check runs again right before the confirmation call."""
    from app.database import SessionLocal
    from app.models.guarded_change import GuardedChangeOperation
    from app.services.guarded_change import engine
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    for _ in range(40):
        await engine.process(op.id)
        async with SessionLocal() as db:
            cur = await db.get(GuardedChangeOperation, op.id)
        if cur.state == "confirming":
            break
    assert cur.state == "confirming"

    async def failed_partner(o):
        return [{"id": "x", "host": "fw2", "host_id": None, "state": "done", "outcome": "failed", "fw_status": {}, "change": {}}]
    monkeypatch.setattr(engine, "linked_siblings", failed_partner)
    await engine.process(op.id)
    async with SessionLocal() as db:
        cur = await db.get(GuardedChangeOperation, op.id)
    assert cur.state in ("aborting", "done") and cur.outcome != "confirmed"
    assert any(e["event"] == "linked_partner_failed" and e.get("phase") == "before confirm" for e in cur.events)
    assert "confirm" not in [c.split(":")[0] for c in fw.calls]


# ------------------------------------------------------------------ new VLAN network (plugin 0.1.34)

def test_a_vlan_network_change_is_validated():
    from fastapi import HTTPException
    from app.services.guarded_change.service import validate_change
    v = validate_change({"type": "vlan_interface", "op": "add", "parent": "vtnet1", "tag": 40, "ipaddr": "198.18.40.1", "subnet": 24})
    assert v == {"type": "vlan_interface", "op": "add", "parent": "vtnet1", "tag": "40", "ipaddr": "198.18.40.1", "subnet": "24", "descr": ""}
    for bad in ({"type": "vlan_interface", "op": "delete"}, {"type": "vlan_interface", "op": "add", "parent": "vtnet1_vlan10", "tag": "4",
                 "ipaddr": "198.18.40.1", "subnet": "24"}, {"type": "vlan_interface", "op": "add", "parent": "vtnet1", "tag": "5000",
                 "ipaddr": "198.18.40.1", "subnet": "24"}, {"type": "vlan_interface", "op": "add", "parent": "vtnet1", "tag": "40",
                 "ipaddr": "198.18.40.0", "subnet": "24"}):
        with pytest.raises(HTTPException):
            validate_change(bad)
