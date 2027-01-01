"""Guarded Change B5.3 (plugin 0.1.26): change sets - several changes in ONE operation (backend side)."""
import json

import pytest

from tests.test_guarded_change import FakePlugin, make_host, make_profile, run, start

U1, U2 = "11111111-2222-3333-4444-555555555555", "22222222-3333-4444-5555-666666666666"
ALIAS = {"type": "alias", "op": "set", "name": "GC_SET", "content": "198.18.110.61"}
RULE_ADD = {"op": "add", "rule": {"action": "pass", "interface": "lan", "protocol": "TCP", "destination_net": "198.18.110.61",
                                  "destination_port": "18085"}}
ROUTE_ADD = {"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}


def cs(*parts, **extra):
    return {"type": "changeset", "op": "apply", "parts": list(parts), **extra}


def test_a_set_is_validated_part_by_part_and_normalised():
    from app.services.guarded_change.service import validate_change
    v = validate_change(cs(ALIAS, RULE_ADD))
    assert v["type"] == "changeset" and v["op"] == "apply" and len(v["parts"]) == 2
    assert v["parts"][0] == {"type": "alias", "op": "set", "name": "GC_SET", "content": ["198.18.110.61"]}
    assert v["parts"][1]["op"] == "add" and v["parts"][1]["rule"]["destination_port"] == "18085"
    # the acknowledgement of the management path belongs to the set
    assert validate_change(cs(ROUTE_ADD, RULE_ADD, management_path="ack"))["management_path"] == "ack"


@pytest.mark.parametrize("bad, words", [
    (cs(ALIAS), "2 bis 6"),
    (cs(*[dict(ROUTE_ADD, route={"network": f"198.51.{i}.0/24", "gateway": "LAB_GW"}) for i in range(7)]), "2 bis 6"),
    ({"type": "changeset", "op": "run", "parts": [ALIAS, RULE_ADD]}, "op = apply"),
    (cs(ALIAS, cs(RULE_ADD, ROUTE_ADD)), "kein Änderungspaket"),
    (cs(ALIAS, dict(RULE_ADD, management_path="ack")), "ganze Paket"),
    (cs(ALIAS, {"op": "add", "rule": {"ipprotocol": "inet46", "action": "pass"}}), "Teil 2: Guarded Change kann Regeln für IPv4+IPv6"),
    (cs(ALIAS, dict(ALIAS, content="10.0.0.1")), "Teil 1 und Teil 2 ändern dasselbe Objekt"),
    (cs({"op": "set", "uuid": U1, "rule": {"log": "1"}}, {"op": "delete", "uuid": U1}), "dasselbe Objekt"),
    (cs({"type": "interface_ip", "op": "set", "interface": "opt1", "ipaddr": "198.18.30.1", "subnet": "24"},
        {"type": "interface_ip", "op": "set", "interface": "opt2", "ipaddr": "198.18.31.1", "subnet": "24"}), "höchstens eine"),
])
def test_a_bad_set_is_refused_with_the_part_named(bad, words):
    from fastapi import HTTPException
    from app.services.guarded_change.service import validate_change
    with pytest.raises(HTTPException) as e:
        validate_change(bad)
    assert words in e.value.detail["params"]["detail"], e.value.detail


def _with_parts(fw, parts_post):
    """The fake firewall answers for a set like plugin 0.1.26: one journal part per change (uuid/post per part)."""
    orig = fw.apply

    def apply(req):
        r = orig(req)
        op = fw.ops[json.loads(req.content)["op_id"]]
        op.pop("uuid", None)
        op.pop("post", None)
        op["parts"] = [dict(p, state="applied") for p in parts_post]
        return fw._r("apply", fw.view(op["op_id"]))
    fw.apply = apply
    fw.respx_mock.post("https://fw1.test/api/guardedchange/service/apply").mock(side_effect=apply)


async def test_a_set_with_one_rule_binds_the_changed_rule_probe_and_derives_the_behaviour_test(respx_mock):
    from app.services.guarded_change import engine
    fw = FakePlugin(respx_mock)
    fw.respx_mock = respx_mock
    rule_post = {"enabled": "1", "action": "pass", "interface": "lan", "protocol": "TCP", "source_net": "any",
                 "destination_net": "198.18.110.61", "destination_port": "18085"}
    _with_parts(fw, [{"type": "alias"}, {"type": "rule", "uuid": U2, "post": rule_post}])
    host = await make_host()
    op = await run((await start(await make_profile(host), change=cs(ALIAS, RULE_ADD))).id)
    assert op.outcome == "confirmed", op.message
    assert fw.last_arm_spec["change"]["type"] == "changeset" and len(fw.last_arm_spec["change"]["parts"]) == 2
    # the profile's own "$CHANGED" probe is bound to the set's ONE rule
    changed = [p for p in engine.probe_spec(op, "post")["probes"] if p.get("expect_rule")]
    assert changed and all(p["expect_rule"] == U2 for p in changed)
    assert engine.behaviour_probe(op)[1] == "das Prüfprofil enthält einen eigenen Verhaltenstest der Änderung"
    # without such a probe the behaviour test is derived from the set's rule as the firewall saved it
    op.profile = {**op.profile, "probes": [{k: v for k, v in p.items() if k != "expect_rule"} for p in op.profile["probes"]]}
    probe, why = engine.behaviour_probe(op)
    assert probe and probe["expect_rule"] == U2 and probe["port"] == 18085 and probe["expect"] == "passed", why


async def test_a_set_without_exactly_one_rule_tests_with_the_profile_alone(respx_mock):
    from app.services.guarded_change import engine
    fw = FakePlugin(respx_mock)
    fw.respx_mock = respx_mock
    _with_parts(fw, [{"type": "route", "uuid": U1}, {"type": "alias"}])
    host = await make_host()
    probes = [{"id": "tcp-r", "kind": "tcp", "dst": "198.51.100.7", "port": 18081, "mode": "gc_echo",
               "expect": "answered", "expect_before": "drop", "expect_rule": "$CHANGED"}]
    op = await run((await start(await make_profile(host, probes=probes), change=cs(ROUTE_ADD, ALIAS))).id)
    assert op.outcome == "confirmed", op.message
    assert all("expect_rule" not in p for p in engine.probe_spec(op, "post")["probes"])
    assert engine.behaviour_probe(op)[0] is None and engine.behaviour_probe(op)[1].startswith("Änderungspaket ohne genau")


async def test_a_conflict_in_a_set_says_so():
    from app.services.guarded_change import engine

    class Op:
        change = cs(ALIAS, RULE_ADD)
        intended_outcome = None
    captured = {}
    orig = engine.finish
    engine.finish = lambda op, outcome, cs_, message, release: captured.update(outcome=outcome, message=message, release=release)
    try:
        await engine.map_final(Op(), {"state": "conflict", "comparison": {"parts": []}}, "")
    finally:
        engine.finish = orig
    assert captured["outcome"] == "conflict" and captured["release"] is False
    assert "Änderungspakets" in captured["message"] and "alle anderen Teile" in captured["message"]


def test_the_approval_summary_names_a_set():
    from types import SimpleNamespace
    from app.services import approval_registry as registry
    s = registry.summary_of(registry.BY_KEY["guarded_change.start"], SimpleNamespace(name="fw1"), None,
                            {"profile_id": "p", "change": cs(ALIAS, RULE_ADD)})
    assert s["params"]["object"] == "changeset" and s["params"]["change"] == "apply"
