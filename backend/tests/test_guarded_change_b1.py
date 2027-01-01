"""Guarded Change Beta 1 (backend side)."""
import json

import httpx
import pytest

from tests.test_guarded_change import FakePlugin, make_host, make_profile, run, start


async def test_a_shadowed_change_is_refused_with_the_rule_named_and_nothing_applied(respx_mock):
    fw = FakePlugin(respx_mock)
    shadow = {"name": "rule 'Default allow LAN to any rule' (sequence 1, lan)", "position": "earlier", "decision": "pass",
              "quick": True, "line": "pass in quick on vtnet1_vlan10 inet from (vtnet1_vlan10:network) to any",
              "rule": {"kind": "rule", "uuid": "977eb6e3-0ee7-4261-bea8-8b2f8b6f094e", "description": "Default allow LAN to any rule",
                       "sequence": "1", "interface": "lan", "floating": False}}
    orig = fw.arm

    def arm(req):
        fw.calls.append("arm")
        import httpx
        return httpx.Response(200, json={"status": "refused", "code": "change_shadowed", "shadow": shadow,
                                         "detail": "the change would not take effect"})
    fw.arm = arm
    respx_mock.post("https://fw1.test/api/guardedchange/service/arm").mock(side_effect=arm)
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome == "refused" and op.change_state == "not_applied" and not op.holds_lock
    assert "die Regel „Default allow LAN to any rule“ (Sequenz 1, lan)" in op.message and "vorher" in op.message
    assert "apply" not in fw.calls and orig is not None
    ev = next(e for e in op.events if e["event"] == "change_shadowed")
    assert ev["position"] == "earlier" and "Default allow LAN" in ev["rule"]


def test_shadow_text_in_german_for_floating_automatic_and_old_plugins():
    from app.services.guarded_change.engine import shadow_rule_text
    assert shadow_rule_text({"rule": {"kind": "rule", "description": "Allow ALL", "sequence": "111", "interface": "",
                                      "floating": True}}) == "die Regel „Allow ALL“ (Sequenz 111, Floating)"
    assert shadow_rule_text({"rule": {"kind": "automatic_or_legacy", "line": "pass in quick inet all"}}).startswith(
        "eine automatische oder ältere Regel (pass in quick inet all")
    assert shadow_rule_text({"name": "rule 'X' (sequence 1, lan)"}) == "rule 'X' (sequence 1, lan)"


def test_delete_change_is_validated():
    import pytest
    from app.services.guarded_change.service import validate_change
    u = "11111111-2222-3333-4444-555555555555"
    assert validate_change({"op": "delete", "uuid": u}) == {"op": "delete", "uuid": u, "rule": {}}
    for bad in ({"op": "delete"}, {"op": "delete", "uuid": "x"}, {"op": "delete", "uuid": u, "rule": {"action": "pass"}}):
        with pytest.raises(Exception):
            validate_change(bad)


async def test_a_delete_runs_end_to_end_and_the_changed_rule_probe_loses_its_rule_binding(respx_mock):
    from app.services.guarded_change import engine
    fw = FakePlugin(respx_mock)
    host = await make_host()
    probes = [{"id": "tcp-18085", "kind": "tcp", "dst": "198.18.110.61", "port": 18085, "mode": "gc_echo",
               "expect": "answered", "expect_before": "drop", "expect_rule": "$CHANGED"}]
    prof = await make_profile(host, probes=probes)
    op = await run((await start(prof, change={"op": "delete", "uuid": "11111111-2222-3333-4444-555555555555"})).id)
    assert op.outcome == "confirmed", op.message
    post = engine.probe_spec(op, "post")["probes"]
    assert all("expect_rule" not in p for p in post) and not any(p["id"] == "auto-behaviour" for p in post)
    assert engine.behaviour_probe(op)[1].startswith("Regel gelöscht")


def test_alias_change_is_validated_and_normalised():
    import pytest
    from app.services.guarded_change.service import validate_change
    v = validate_change({"type": "alias", "op": "set", "name": "SCALPHA_OK", "content": "198.18.110.61, 10.0.0.7/24\n198.18.110.61/32"})
    assert v == {"type": "alias", "op": "set", "name": "SCALPHA_OK", "content": ["10.0.0.0/24", "198.18.110.61"]}
    for bad in ({"type": "alias", "op": "delete", "name": "X", "content": ["10.0.0.1"]},
                {"type": "alias", "op": "set", "name": "bad-name!", "content": ["10.0.0.1"]},
                {"type": "alias", "op": "set", "name": "X", "content": []},
                {"type": "alias", "op": "set", "name": "X", "content": ["fqdn.example"]},
                {"type": "alias", "op": "set", "name": "X", "content": ["2001:db8::1"]}):
        with pytest.raises(Exception):
            validate_change(bad)


async def test_an_alias_change_runs_end_to_end_without_rule_binding(respx_mock):
    from app.services.guarded_change import engine
    fw = FakePlugin(respx_mock)
    host = await make_host()
    probes = [{"id": "tcp-18085", "kind": "tcp", "dst": "198.18.110.61", "port": 18085, "mode": "gc_echo",
               "expect": "answered", "expect_before": "drop", "expect_rule": "$CHANGED"}]
    prof = await make_profile(host, probes=probes)
    op = await run((await start(prof, change={"type": "alias", "op": "set", "name": "SCALPHA_OK",
                                              "content": ["198.18.110.61"]})).id)
    assert op.outcome == "confirmed", op.message
    assert op.change["type"] == "alias" and op.change["content"] == ["198.18.110.61"]
    post = engine.probe_spec(op, "post")["probes"]
    assert all("expect_rule" not in p for p in post) and engine.behaviour_probe(op)[1].startswith("Alias-Inhalt")


# ------------------------------------------------------------------ Beta 1.5: operations of other installations

def _info(ops):
    import httpx
    return httpx.Response(200, json={"status": "ok", "supported": True, "plugin_version": "0.1.17", "open_operations": ops})


async def _write(host):
    from app.services import opnsense_client as c
    return await c._request(host, "POST", "/core/service/restart/cron")


async def test_a_write_is_refused_while_another_installation_holds_an_operation(respx_mock):
    import httpx
    import pytest
    from app.services import opnsense_client as c
    from app.services.guarded_change import remote_lock
    host = await make_host("fwx")
    remote_lock._cache.clear()
    info = respx_mock.get("https://fwx.test/api/guardedchange/service/info").mock(return_value=_info(
        [{"op_id": "o1", "state": "applied", "deadline_ts": 2000000000, "installation": {"id": "other-inst", "label": "opnexus-test"}}]))
    w = respx_mock.post("https://fwx.test/api/core/service/restart/cron").mock(return_value=httpx.Response(200, json={}))
    with pytest.raises(c.GuardedChangeLockedError) as e:
        await _write(host)
    assert "anderen OPNexus-Installation (opnexus-test" in str(e.value) and not w.called
    assert info.call_count == 1


async def test_own_and_absent_and_unreachable_do_not_block(respx_mock):
    import httpx
    from app.services.guarded_change import remote_lock
    remote_lock._cache.clear()
    mine = await remote_lock.installation_id()
    own = await make_host("fwo")
    respx_mock.get("https://fwo.test/api/guardedchange/service/info").mock(return_value=_info(
        [{"op_id": "o2", "state": "applied", "installation": {"id": mine, "label": "me"}}]))
    respx_mock.post("https://fwo.test/api/core/service/restart/cron").mock(return_value=httpx.Response(200, json={}))
    await _write(own)                                             # own operation: the DB lock decides, not this check
    absent = await make_host("fwa")
    a_info = respx_mock.get("https://fwa.test/api/guardedchange/service/info").mock(return_value=httpx.Response(404, text="not found"))
    respx_mock.post("https://fwa.test/api/core/service/restart/cron").mock(return_value=httpx.Response(200, json={}))
    await _write(absent)
    await _write(absent)
    assert a_info.call_count == 1                                 # remembered: no plugin
    down = await make_host("fwd")
    respx_mock.get("https://fwd.test/api/guardedchange/service/info").mock(side_effect=httpx.ConnectError("down"))
    respx_mock.post("https://fwd.test/api/core/service/restart/cron").mock(return_value=httpx.Response(200, json={}))
    await _write(down)                                            # not answering: fail-open (the firewall guards itself)


async def test_an_operation_without_installation_counts_as_foreign(respx_mock):
    import httpx
    import pytest
    from app.services import opnsense_client as c
    from app.services.guarded_change import remote_lock
    remote_lock._cache.clear()
    host = await make_host("fwn")
    respx_mock.get("https://fwn.test/api/guardedchange/service/info").mock(return_value=_info([{"op_id": "o3", "state": "applied"}]))
    respx_mock.post("https://fwn.test/api/core/service/restart/cron").mock(return_value=httpx.Response(200, json={}))
    with pytest.raises(c.GuardedChangeLockedError) as e:
        await _write(host)
    assert "vor Beta 1.5" in str(e.value)


async def test_the_installation_id_is_stable_and_sent_when_arming(respx_mock):
    import json as _json
    from app.services.guarded_change import remote_lock
    remote_lock._installation = None
    a = await remote_lock.installation_id()
    remote_lock._installation = None
    assert await remote_lock.installation_id() == a
    fw = FakePlugin(respx_mock)
    seen = {}
    orig = fw.arm

    def arm(req):
        seen["spec"] = _json.loads(req.content)
        return orig(req)
    respx_mock.post("https://fw1.test/api/guardedchange/service/arm").mock(side_effect=arm)
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome == "confirmed" and seen["spec"]["installation"]["id"] == a


async def test_an_alias_conflict_says_alias_not_rule():
    from app.services.guarded_change import engine

    class Op:
        change = {"type": "alias", "op": "set", "name": "X", "content": ["10.0.0.1"]}
        fw_status, fw_state, events = None, None, []
        outcome = change_state = message = intended_outcome = None
        holds_lock, state = True, "aborting"
    captured = {}
    orig = engine.finish
    engine.finish = lambda op, outcome, cs, message, release: captured.update(outcome=outcome, cs=cs, message=message, release=release)
    try:
        await engine.map_final(Op(), {"state": "conflict", "comparison": {"change_active_in_config": "inactive"}}, "")
    finally:
        engine.finish = orig
    assert captured["outcome"] == "conflict" and captured["release"] is False
    assert captured["message"].startswith("Konflikt: Der Alias wurde") and "Firewall ▸ Aliase" in captured["message"]


def test_route_change_is_validated():
    import pytest
    from app.services.guarded_change.service import validate_change
    u = "11111111-2222-3333-4444-555555555555"
    assert validate_change({"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}) == \
        {"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}
    assert validate_change({"type": "route", "op": "add", "route": {"network": "2001:db8::/32", "gateway": "G6"}})["route"] == \
        {"network": "2001:db8::/32", "gateway": "G6"}                     # IPv6 since plugin 0.1.42
    assert validate_change({"type": "route", "op": "delete", "uuid": u})["route"] == {}
    assert validate_change({"type": "route", "op": "set", "uuid": u, "route": {"enabled": "0"}})["route"] == {"enabled": "0"}
    for bad in ({"type": "route", "op": "add", "route": {"network": "198.51.100.0/24"}},
                {"type": "route", "op": "add", "route": {"network": "198.51.100.7/24", "gateway": "G"}},
                {"type": "route", "op": "add", "route": {"network": "0.0.0.0/0", "gateway": "G"}},
                {"type": "route", "op": "add", "route": {"network": "::/0", "gateway": "G"}},
                {"type": "route", "op": "add", "route": {"network": "2001:db8::1/32", "gateway": "G"}},
                {"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "G", "x": "1"}},
                {"type": "route", "op": "set", "route": {"enabled": "0"}},
                {"type": "route", "op": "set", "uuid": u, "route": {"enabled": "maybe"}},
                {"type": "route", "op": "delete", "uuid": u, "route": {"enabled": "0"}}):
        with pytest.raises(Exception):
            validate_change(bad)


async def test_a_route_change_runs_end_to_end_without_rule_binding(respx_mock):
    from app.services.guarded_change import engine
    FakePlugin(respx_mock)
    host = await make_host()
    probes = [{"id": "tcp-r", "kind": "tcp", "dst": "198.51.100.7", "port": 18081, "mode": "gc_echo",
               "expect": "answered", "expect_before": "drop", "expect_rule": "$CHANGED"}]
    op = await run((await start(await make_profile(host, probes=probes),
                                change={"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}})).id)
    assert op.outcome == "confirmed", op.message
    assert all("expect_rule" not in p for p in engine.probe_spec(op, "post")["probes"])
    assert engine.behaviour_probe(op)[1].startswith("Route geändert")


BH_KEY = "aIlipy2tqqSj3fvzvhb2lzAKJdtswDxnEO1eEN83VGc="
WG_INST = "35725d05-a56c-4401-97bb-eee1003a8c69"


def test_wireguard_peer_change_is_validated():
    import pytest
    from app.services.guarded_change.service import validate_change
    u = "11111111-2222-3333-4444-555555555555"
    ok = {"name": "BRANCH1", "pubkey": BH_KEY, "tunneladdress": "198.18.206.2/32, 198.18.6.0/24", "instance": WG_INST,
          "serveraddress": "198.18.110.61", "serverport": "51821", "keepalive": "5"}
    assert validate_change({"type": "wireguard_peer", "op": "add", "peer": ok})["peer"]["tunneladdress"] == \
        "198.18.206.2/32,198.18.6.0/24"
    assert validate_change({"type": "wireguard_peer", "op": "delete", "uuid": u}) == \
        {"type": "wireguard_peer", "op": "delete", "uuid": u, "peer": {}}
    assert validate_change({"type": "wireguard_peer", "op": "set", "uuid": u, "peer": {"serverport": "51999"}})["peer"] == \
        {"serverport": "51999"}
    for bad in ({"op": "add", "peer": dict(ok, pubkey="AAAA")},
                {"op": "add", "peer": dict(ok, pubkey=BH_KEY[:-2] + "d=")},          # not a 32-byte key
                {"op": "add", "peer": {k: v for k, v in ok.items() if k != "instance"}},
                {"op": "add", "peer": dict(ok, tunneladdress="0.0.0.0/0")},
                {"op": "add", "peer": dict(ok, tunneladdress="198.18.206.2")},
                {"op": "add", "peer": dict(ok, tunneladdress="2001:db8::/64")},
                {"op": "add", "peer": dict(ok, serveraddress="vpn.example.com")},
                {"op": "add", "peer": dict(ok, keepalive="70000")},
                {"op": "add", "peer": dict(ok, psk="c2VjcmV0")},
                {"op": "set", "uuid": u, "peer": {"instance": WG_INST}},
                {"op": "set", "peer": {"enabled": "0"}},
                {"op": "delete", "uuid": u, "peer": {"enabled": "0"}}):
        with pytest.raises(Exception):
            validate_change(dict(bad, type="wireguard_peer"))


@pytest.mark.usefixtures("gc_experimental")
async def test_a_wireguard_peer_change_runs_end_to_end_without_rule_binding(respx_mock):
    from app.services.guarded_change import engine
    FakePlugin(respx_mock)
    host = await make_host()
    probes = [{"id": "tcp-wg", "kind": "tcp", "dst": "198.18.206.2", "port": 18081, "mode": "gc_echo",
               "expect": "answered", "expect_rule": "$CHANGED"}]
    op = await run((await start(await make_profile(host, probes=probes),
                                change={"type": "wireguard_peer", "op": "add",
                                        "peer": {"name": "BRANCH1", "pubkey": BH_KEY, "tunneladdress": "198.18.206.2/32",
                                                 "instance": WG_INST}})).id)
    assert op.outcome == "confirmed", op.message
    assert all("expect_rule" not in p for p in engine.probe_spec(op, "post")["probes"])
    assert engine.behaviour_probe(op)[1].startswith("WireGuard-Peer geändert")


async def test_a_wireguard_conflict_names_the_wireguard_page():
    from app.services.guarded_change import engine

    class Op:
        change = {"type": "wireguard_peer", "op": "set", "uuid": "u", "peer": {"serverport": "51999"}}
        intended_outcome = None
    captured = {}
    orig = engine.finish
    engine.finish = lambda op, outcome, cs, message, release: captured.update(outcome=outcome, message=message, release=release)
    try:
        await engine.map_final(Op(), {"state": "conflict", "comparison": {"change_active_in_config": "inactive"}}, "")
    finally:
        engine.finish = orig
    assert captured["outcome"] == "conflict" and captured["release"] is False
    assert "WireGuard-Peer" in captured["message"] and "VPN ▸ WireGuard ▸ Peers" in captured["message"]


# ------------------------------------------------------------------ Beta 2.4: management path

ROUTE_ADD = {"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}


def test_the_management_path_acknowledgement_is_kept_next_to_the_change():
    import pytest
    from app.services.guarded_change.service import validate_change
    assert validate_change(dict(ROUTE_ADD, management_path="ack"))["management_path"] == "ack"
    assert "management_path" not in validate_change(dict(ROUTE_ADD, management_path=None))
    assert "management_path" not in validate_change(ROUTE_ADD)
    for bad in ("yes", True, 1):
        with pytest.raises(Exception):
            validate_change(dict(ROUTE_ADD, management_path=bad))


async def test_an_acknowledged_management_path_change_is_confirmed_after_the_probe(respx_mock):
    fake = FakePlugin(respx_mock)
    fake.mgmt_probe = True
    host = await make_host()
    op = await run((await start(await make_profile(host), change=dict(ROUTE_ADD, management_path="ack"))).id)
    assert op.outcome == "confirmed", op.message
    assert fake.last_arm_spec["management_path"] == "ack" and "management_path" not in fake.last_arm_spec["change"]
    checks = [e for e in op.events if e["event"] == "management_check" and e.get("phase") == "before confirm"]
    assert checks and checks[-1]["ok"] and checks[-1]["probe"]["created_after_apply"] is True
    assert fake.calls.index("mgmtprobe") < fake.calls.index("confirm")


async def test_no_confirmation_without_a_connection_created_after_the_change(respx_mock):
    fake = FakePlugin(respx_mock)
    fake.mgmt_probe, fake.mgmt_after = True, False
    host = await make_host()
    op = await run((await start(await make_profile(host), change=dict(ROUTE_ADD, management_path="ack"))).id, limit=12)
    assert op.outcome != "confirmed" and "confirm" not in fake.calls
    assert any(e["event"] == "management_check" and e.get("probe", {}).get("created_after_apply") is False for e in op.events)
    assert op.state in ("reconciling", "confirming")          # keeps trying; the firewall's deadline decides


async def test_a_management_path_change_without_acknowledgement_is_refused_with_a_hint(respx_mock):
    fake = FakePlugin(respx_mock)
    fake.arm_refusal = {"status": "refused", "code": "management_path",
                        "detail": "the change concerns the path OPNexus uses", "problems": ["network covers 198.18.201.1"]}
    host = await make_host()
    op = await run((await start(await make_profile(host), change=ROUTE_ADD)).id)
    assert op.outcome == "refused" and op.change_state == "not_applied" and op.holds_lock is False
    assert "Management-Weg bestätigen" in op.message and "198.18.201.1" in op.message
    assert "apply" not in fake.calls


async def test_an_old_plugin_keeps_the_plain_management_check(respx_mock):
    fake = FakePlugin(respx_mock)                                      # no "management_probe" in info
    host = await make_host()
    op = await run((await start(await make_profile(host), change=ROUTE_ADD)).id)
    assert op.outcome == "confirmed" and "mgmtprobe" not in fake.calls


async def test_apply_waits_no_longer_than_the_window(respx_mock, monkeypatch):
    """Beta 2.4 (MP3): a change that cuts the management path loses the apply answer; OPNexus must not sit in
    'applying' for the full 180 s when the window is shorter."""
    from app.services.guarded_change import engine, fwapi
    FakePlugin(respx_mock)
    seen = []
    real = fwapi.apply

    async def spy(host, op_id, token, timeout=180.0):
        seen.append(timeout)
        return await real(host, op_id, token, timeout)
    monkeypatch.setattr(fwapi, "apply", spy)
    real_left = engine._seconds_left
    monkeypatch.setattr(engine, "_seconds_left", lambda op: 100.0 if op.state == "applying" else real_left(op))
    host = await make_host()
    op = await run((await start(await make_profile(host), change=ROUTE_ADD)).id)
    assert op.outcome == "confirmed" and seen == [115.0]                 # 100 s left + 15 s, not the flat 180 s


# ------------------------------------------------------------------ Beta 2.3: interface address, new management address

IF_SET = {"type": "interface_ip", "op": "set", "interface": "wan", "ipaddr": "198.18.110.72", "subnet": "24"}


def test_interface_ip_change_is_validated():
    import pytest
    from app.services.guarded_change.service import validate_change
    assert validate_change(dict(IF_SET, management_path="ack")) == dict(IF_SET, management_path="ack")
    for bad in (dict(IF_SET, op="add"), dict(IF_SET, interface="vtnet0"), dict(IF_SET, ipaddr="198.18.110.0"),
                dict(IF_SET, ipaddr="198.18.110.255"), dict(IF_SET, subnet="31"), dict(IF_SET, ipaddr="2001:db8::1"),
                dict(IF_SET, gateway="WAN_GW")):
        with pytest.raises(Exception):
            validate_change(bad)


def _mirror(respx_mock, fake, other="fw2"):
    """The same firewall answering at a second address (its new management address)."""
    b = f"https://{other}.test/api/guardedchange/service"
    seen = []

    def via(fn):
        def h(req):
            seen.append(req.url.path.rsplit("/", 1)[-1])
            return fn(req)
        return h
    respx_mock.get(f"{b}/info").mock(side_effect=via(fake.info))
    for a in ("arm", "apply", "confirm", "abort", "ack", "resolve", "probestart", "preflight", "mgmtprobe"):
        respx_mock.post(f"{b}/{a}").mock(side_effect=via(getattr(fake, a)))
    for a in ("status", "proberesult", "alerts", "verify"):
        respx_mock.get(url__regex=rf"{b}/{a}.*").mock(side_effect=via(getattr(fake, a)))
    return seen


@pytest.mark.usefixtures("gc_experimental")
async def test_a_new_management_address_is_used_after_the_apply_and_adopted_after_the_confirmation(respx_mock):
    from app.models.host import OpnsenseHost
    from app.services.guarded_change import engine
    from tests.test_guarded_change import SessionLocal
    fake = FakePlugin(respx_mock)
    fake.mgmt_probe = True
    real_arm = fake.arm

    def arm(req):
        r = real_arm(req)
        op = fake.ops[json.loads(req.content)["op_id"]]
        op["management_address"] = {"old": "fw1.test", "new": "fw2.test", "interface": "wan"}
        return r
    fake.arm = arm
    respx_mock.post("https://fw1.test/api/guardedchange/service/arm").mock(side_effect=arm)
    at_new = _mirror(respx_mock, fake)
    host = await make_host()
    op = await run((await start(await make_profile(host), change=dict(IF_SET, management_path="ack"))).id)
    assert op.outcome == "confirmed", op.message
    assert {"mgmtprobe", "confirm"} <= set(at_new) and "apply" not in at_new        # apply at the OLD address
    async with SessionLocal() as db:
        assert (await db.get(OpnsenseHost, host.id)).base_url == "https://fw2.test"
    assert any(e["event"] == "management_address_switched" for e in op.events)
    assert engine.behaviour_probe(op)[1].startswith("Schnittstellen-Adresse geändert")


@pytest.mark.usefixtures("gc_experimental")
async def test_without_the_confirmation_the_host_keeps_its_address(respx_mock):
    from app.models.host import OpnsenseHost
    from tests.test_guarded_change import SessionLocal
    fake = FakePlugin(respx_mock)
    fake.post_overall = "failed"                                      # post-test fails -> rollback, no confirmation
    real_arm = fake.arm

    def arm(req):
        r = real_arm(req)
        fake.ops[json.loads(req.content)["op_id"]]["management_address"] = {"old": "fw1.test", "new": "fw2.test"}
        return r
    respx_mock.post("https://fw1.test/api/guardedchange/service/arm").mock(side_effect=arm)
    respx_mock.route(host="fw2.test").mock(side_effect=httpx.ConnectError("new address not reachable"))
    host = await make_host()
    op = await run((await start(await make_profile(host), change=dict(IF_SET, management_path="ack"))).id)
    assert op.outcome != "confirmed" and op.change_state == "rolled_back"
    assert any(e["event"] == "management_address_unreachable" for e in op.events)   # fell back to the old address
    async with SessionLocal() as db:
        assert (await db.get(OpnsenseHost, host.id)).base_url == "https://fw1.test"
