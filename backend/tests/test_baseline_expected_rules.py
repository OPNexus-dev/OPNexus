"""1.47 U3a fix: a firewall RULE (and a port forward) rolled out through OPNexus and confirmed is "rolled out by OPNexus" for the baseline comparison, like an alias.

The live finding: a rule created in OPNexus with the protocol the form sends (``tcp``), rolled out and confirmed after the baseline was approved, was still a High
deviation ("1 added") with an alarm and a mail. The firewall writes the protocol as ``TCP`` (config.xml of a real 26.7 firewall: ``<protocol>TCP</protocol>``), the
roll-out stored ``tcp`` as what it sent: the two never compared equal. Port forwards on that firewall are kept in the legacy list ``nat/rule`` (not in
``OPNsense/Firewall/DNat``), so they were never found at all. The elements below are the real ones (addresses replaced by documentation addresses).

The scenarios are the real flow (create, deploy, confirm against a mocked firewall, the next backup, the comparison) with one condition missing at a time."""
import httpx
import pytest
from sqlalchemy import select, update

from app.database import SessionLocal
from app.models.rule_deployment import RuleDeployment
from app.services import backup_store, baseline_map as bm
from tests.test_baseline_compare import cfg
from tests.test_baseline_drift import (_baseline, _cycle, _firewalls_answer, _host, _problems, _run, _snap, _state,  # noqa: F401 (fixtures)
                                       bd, ntfy, only_baseline)

RULE_UUID = "d250d26e-f277-424e-bb0c-96b84f9d5c6a"
PF_UUID = "bfa682a4-7726-4441-a188-19eeeca79323"

# What a real 26.7 firewall keeps for a filter rule: the fields OPNexus sends (the protocol upper-cased by the firewall) and many it keeps for itself.
RULE_XML = """<rule uuid="{uuid}"><enabled>1</enabled><statetype>keep</statetype><state-policy/><sequence>211</sequence><action>pass</action><quick>1</quick>
<interfacenot>0</interfacenot><interface>lan</interface><direction>in</direction><ipprotocol>inet</ipprotocol><protocol>{protocol}</protocol><icmptype/><icmp6type/>
<source_net>198.51.100.0/24</source_net><source_not>0</source_not><source_port/><destination_net>any</destination_net><destination_not>0</destination_not>
<destination_port>{port}</destination_port><divert-to/><gateway/><replyto/><disablereplyto>0</disablereplyto><log>0</log><allowopts>0</allowopts><nosync>0</nosync>
<nopfsync>0</nopfsync><statetimeout/><udp-first/><udp-multiple/><udp-single/><max-src-nodes/><max-src-states/><max-src-conn/><max/><max-src-conn-rate/>
<max-src-conn-rates/><overload/><adaptivestart/><adaptiveend/><prio/><set-prio/><set-prio-low/><tag/><tagged/><tcpflags1/><tcpflags2/><tcpflags_any>0</tcpflags_any>
<categories/><sched/><tos/><shaper1/><shaper2/><description>{descr}</description></rule>"""

# A port forward of the same firewall: the legacy list nat/rule, nested source/destination, bookkeeping nodes created/updated.
PF_XML = """<rule uuid="{uuid}"><sequence>200</sequence><disabled>0</disabled><nordr>0</nordr><interface>wan</interface><ipprotocol>inet</ipprotocol>
<protocol>{protocol}</protocol><source><network>any</network><port/><not>0</not></source><destination><network>wanip</network><port>{port}</port><not>0</not></destination>
<target>192.0.2.10</target><local-port>80</local-port><poolopts/><log>0</log><category/><descr>web in</descr><tag/><tagged/><nosync>0</nosync><natreflection/><pass/>
<associated-rule-id/><created><username>opnx</username><time>1797815515.21</time><description>/api/api.php made changes</description></created>
<updated><username>opnx</username><time>1797815515.21</time><description>/api/api.php made changes</description></updated></rule>"""

NAT_BASE = "<nat><outbound><mode>automatic</mode></outbound></nat>"


def _rule(*, protocol="TCP", port="8443", descr="web in", ident=RULE_UUID) -> str:
    return RULE_XML.format(uuid=ident, protocol=protocol, port=port, descr=descr)


def _pf(*, protocol="tcp", port="8081", ident=PF_UUID) -> str:
    return PF_XML.format(uuid=ident, protocol=protocol, port=port)


def _file(*, rules="", pf="", category="", ts=1700009999.5) -> bytes:
    """The quiet configuration of the tests plus what a real firewall always has: the NAT list (empty) and the category list (empty)."""
    xml = cfg(ts=ts, rules_extra=rules)
    categories = f'<Category version="1.0.0" persisted_at="{ts + 3:.2f}" description="Firewall categories"><categories>{category}</categories></Category>'
    return xml.replace(b"</Firewall>", categories.encode() + b"</Firewall>").replace(b"</opnsense>", f"<nat>{NAT_BASE[5:-6]}{pf}</nat></opnsense>".encode())


async def _rule_roll_out(client, respx_mock, host_id, base_url, **over) -> dict:
    """The OPNexus way, with what the form sends: create the rule (protocol ``tcp``), deploy it, confirm it. Returns what was sent."""
    respx_mock.post(f"{base_url}/api/firewall/filter/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": RULE_UUID}))
    respx_mock.post(f"{base_url}/api/firewall/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    body = {"description": "web in", "interface": "lan", "direction": "in", "protocol": "tcp", "source_net": "198.51.100.0/24", "destination_net": "any",
            "destination_port": "8443", "target_host_ids": [str(host_id)], **over}
    created = await client.post("/api/rules", json=body)
    assert created.status_code == 201, created.text
    rule_id = created.json()["id"]
    assert (await client.post(f"/api/rules/{rule_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/rules/{rule_id}/confirm")).status_code == 200
    async with SessionLocal() as db:
        row = (await db.scalars(select(RuleDeployment).where(RuleDeployment.host_id == host_id))).one()
        assert row.status == "success" and row.opnsense_rule_uuid == RULE_UUID
        return dict(row.last_payload)


async def _setup_nat(client, name):
    """A firewall with a baseline: the quiet configuration with its (empty) legacy NAT list, as a real firewall has it."""
    host_id = await _host(client, name)
    await _baseline(host_id, _snap(host_id, _file(ts=1700000000.0)))
    return host_id


async def _scenario(client, respx_mock, name="fw-r1"):
    host_id = await _setup_nat(client, name)
    return host_id, await _rule_roll_out(client, respx_mock, host_id, f"https://{name}.test")


# ── the translation itself ──────────────────────────────────────────────────────────────────────────────────────

def test_the_spelling_of_the_protocol_is_not_a_difference():
    assert bm.clean_payload({"protocol": "TCP", "action": "pass"}) == bm.clean_payload({"protocol": "tcp", "action": "pass"})
    assert bm.clean_payload({"protocol": "TCP/UDP"}) == {"protocol": "tcp/udp"}


def test_the_real_rule_element_matches_what_the_form_sent():
    sent = {"enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "tcp", "source_net": "198.51.100.0/24",
            "source_port": "", "destination_net": "any", "destination_port": "8443", "description": "web in", "log": "0"}
    row = bm.Objects(_file(rules=_rule())).fields("rule", RULE_UUID)
    assert bm.matches_payload("rule", row, sent) is True
    assert bm.matches_payload("rule", row, {**sent, "destination_port": "443"}) is False          # a different port is a different rule


def test_a_port_forward_in_the_legacy_list_is_found_and_matches_what_was_sent():
    sent = {"disabled": "0", "interface": "wan", "ipprotocol": "inet", "protocol": "tcp", "source": {"network": "any", "port": "", "not": "0"},
            "destination": {"network": "wanip", "port": "8081", "not": "0"}, "target": "192.0.2.10", "local-port": "80", "natreflection": "", "descr": "web in", "pass": ""}
    objects = bm.Objects(_file(pf=_pf()))
    assert objects.uuids("port_forward") == [PF_UUID]
    assert bm.matches_payload("port_forward", objects.fields("port_forward", PF_UUID), sent) is True
    assert bm.locate(f"nat/rule[{PF_UUID}]").kind == "port_forward" and bm.locate(f"nat/rule[{PF_UUID}]/target").rest == "target"
    assert bm.locate("nat/rulex[abcdefgh]") is None and bm.locate("nat/outbound/mode") is None


def test_the_old_mvc_list_of_port_forwards_is_still_read():
    objects = bm.Objects(cfg().replace(b"</opnsense>", f"<OPNsense><Firewall><DNat><rule uuid='{PF_UUID}'><descr>x</descr></rule></DNat></Firewall></OPNsense></opnsense>".encode()))
    assert objects.uuids("port_forward") == [PF_UUID]


# ── the real flow, rule ─────────────────────────────────────────────────────────────────────────────────────────

async def test_a_rule_rolled_out_and_confirmed_through_opnexus_raises_no_alarm(client, respx_mock, only_baseline, ntfy):
    host_id, sent = await _scenario(client, respx_mock)
    assert sent["protocol"] == "tcp"                                                      # the form's spelling, which the firewall turns into TCP
    _snap(host_id, _file(rules=_rule()))
    await _run()
    state = await _state(host_id)
    assert state.state == bd.CLEAN and state.severity is None and state.fingerprint is None and state.generation == 0
    assert [(s["area"], s["expected"], s["added"], s["fp"]) for s in state.sections] == [("rules", 1, 0, None)]
    await _cycle()
    assert await _problems() == [] and len(ntfy.calls) == 0


async def test_the_page_shows_the_rule_as_rolled_out_by_opnexus_with_the_time(client, respx_mock):
    host_id, _ = await _scenario(client, respx_mock)
    _snap(host_id, _file(rules=_rule()))
    body = (await client.get(f"/api/hosts/{host_id}/baseline/diff")).json()
    section = body["sections"]["rules"]
    entry = section["added"][0]
    assert entry["expected"] is True and entry["rolled_out_at"] and section["counts"]["added"] == 0 and body["clean"] is True


async def test_the_same_rule_changed_by_hand_afterwards_is_a_deviation_and_alarms(client, respx_mock, only_baseline, ntfy):
    host_id, _ = await _scenario(client, respx_mock)
    _snap(host_id, _file(rules=_rule(port="22")))
    await _run()
    state = await _state(host_id)
    assert state.state == bd.DRIFT and state.severity == "high"
    await _cycle()
    assert len(ntfy.calls) == 1


async def test_a_rule_made_by_hand_with_the_same_content_but_without_a_deployment_alarms(client, only_baseline, ntfy):
    host_id = await _setup_nat(client, "fw-r2")
    _snap(host_id, _file(rules=_rule()))
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT
    await _cycle()
    assert len(ntfy.calls) == 1


async def test_a_second_rule_made_by_hand_stays_a_deviation_next_to_the_rolled_out_one(client, respx_mock, only_baseline, ntfy):
    host_id, _ = await _scenario(client, respx_mock)
    _snap(host_id, _file(rules=_rule() + _rule(ident="eeeeeeee-1111-4222-8333-444444444444", descr="by hand", port="23")))
    await _run()
    state = await _state(host_id)
    assert state.state == bd.DRIFT and [(s["area"], s["added"], s["expected"]) for s in state.sections] == [("rules", 1, 1)]


async def test_a_rule_whose_roll_out_is_not_confirmed_yet_is_not_expected(client, respx_mock, only_baseline):
    host_id, _ = await _scenario(client, respx_mock)
    async with SessionLocal() as db:
        await db.execute(update(RuleDeployment).values(status="pending", revert_deadline=None))
        await db.commit()
    _snap(host_id, _file(rules=_rule()))
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT


# ── the real flow, port forward ─────────────────────────────────────────────────────────────────────────────────

async def test_a_port_forward_rolled_out_through_opnexus_raises_no_alarm_and_a_hand_change_does(client, respx_mock, only_baseline, ntfy):
    host_id = await _setup_nat(client, "fw-r3")
    base_url = "https://fw-r3.test"
    respx_mock.post(f"{base_url}/api/firewall/d_nat/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": PF_UUID}))
    respx_mock.post(f"{base_url}/api/firewall/d_nat/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    body = {"description": "web in", "interface": "wan", "protocol": "tcp", "destination_net": "wanip", "destination_port": "8081", "target": "192.0.2.10", "local_port": "80",
            "target_host_ids": [str(host_id)]}
    created = await client.post("/api/port-forward", json=body)
    assert created.status_code == 201, created.text
    pf_id = created.json()["id"]
    assert (await client.post(f"/api/port-forward/{pf_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/port-forward/{pf_id}/confirm")).status_code == 200
    _snap(host_id, _file(pf=_pf()))
    await _run()
    state = await _state(host_id)
    assert state.state == bd.CLEAN and [(s["area"], s["expected"], s["added"]) for s in state.sections] == [("nat", 1, 0)]
    await _cycle()
    assert len(ntfy.calls) == 0
    _snap(host_id, _file(pf=_pf(port="9999"), ts=1700019999.5))
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT


# ── fixing a hand change of such a rule (the plan; the write path has its own tests with the six kinds) ──────────────

async def _plan(client, host_id) -> dict:
    resp = await client.get(f"/api/hosts/{host_id}/baseline/fix-plan")
    assert resp.status_code == 200, resp.text
    return resp.json()


async def test_a_rule_taken_into_a_new_baseline_and_changed_by_hand_is_fixable(client, respx_mock):
    host_id, _ = await _scenario(client, respx_mock, "fw-r4")
    from app.models.host import OpnsenseHost
    from app.services import baseline_service
    snap = _snap(host_id, _file(rules=_rule()))
    async with SessionLocal() as db:
        await baseline_service.set_baseline(db, await db.get(OpnsenseHost, host_id), snap, "alice")        # "take it over": the rule is part of the baseline now
    backup_store.save_snapshot(host_id, _file(rules=_rule(descr="web in by hand"), ts=1700019999.5))
    plan = await _plan(client, host_id)
    assert [(a["kind"], a["title"]) for a in plan["actions"]] == [("rule", "web in")]
    assert {(e["way"], e["reason"]) for e in plan["entries"]} == {("reassert", None)}


async def test_a_port_forward_taken_into_a_new_baseline_and_changed_by_hand_is_fixable(client, respx_mock):
    host_id = await _setup_nat(client, "fw-r5")
    base_url = "https://fw-r5.test"
    respx_mock.post(f"{base_url}/api/firewall/d_nat/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": PF_UUID}))
    respx_mock.post(f"{base_url}/api/firewall/d_nat/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    body = {"description": "web in", "interface": "wan", "protocol": "tcp", "destination_net": "wanip", "destination_port": "8081", "target": "192.0.2.10", "local_port": "80",
            "target_host_ids": [str(host_id)]}
    pf_id = (await client.post("/api/port-forward", json=body)).json()["id"]
    await client.post(f"/api/port-forward/{pf_id}/deploy")
    await client.post(f"/api/port-forward/{pf_id}/confirm")
    from app.models.host import OpnsenseHost
    from app.services import baseline_service
    snap = _snap(host_id, _file(pf=_pf()))
    async with SessionLocal() as db:
        await baseline_service.set_baseline(db, await db.get(OpnsenseHost, host_id), snap, "alice")
    backup_store.save_snapshot(host_id, _file(pf=_pf(port="9999"), ts=1700019999.5))
    plan = await _plan(client, host_id)
    assert [(a["kind"], a["title"]) for a in plan["actions"]] == [("port_forward", "web in")]
    assert {(e["way"], e["reason"]) for e in plan["entries"]} == {("reassert", None)}


# ── the other kinds, as a real 26.7 firewall keeps them (1:1 NAT and NPTv6 elements read back from a lab firewall after a roll-out) ────────────────────

REAL = {
    "one_to_one": ("OPNsense/Firewall/Filter/onetoone/rule", "<rule uuid='7a21f613-c2d7-4c78-a3ac-b41ad89f7040'><enabled>1</enabled><log>0</log><sequence>100</sequence>"
                   "<interface>wan</interface><type>binat</type><source_net>192.0.2.10</source_net><source_not>0</source_not><destination_net>any</destination_net>"
                   "<destination_not>0</destination_not><external>198.51.100.10</external><natreflection/><categories/><description>binat web</description></rule>"),
    "npt": ("OPNsense/Firewall/Filter/npt/rule", "<rule uuid='eb2372c6-0e25-4a62-93b0-96112729c5b5'><enabled>1</enabled><log>0</log><sequence>100</sequence><interface>wan</interface>"
            "<source_net>2001:db8:1::/48</source_net><destination_net>2001:db8:2::/48</destination_net><trackif/><categories/><description>v6 map</description></rule>"),
}


@pytest.mark.parametrize("kind", list(REAL))
def test_the_elements_a_real_firewall_keeps_match_what_opnexus_sends(kind):
    from tests.test_baseline_map import OBJECTS
    path, element = REAL[kind]
    *parents, tag = path.split("/")
    xml = "<opnsense>" + "".join(f"<{p}>" for p in parents) + element + "".join(f"</{p}>" for p in reversed(parents)) + "</opnsense>"
    objects = bm.Objects(xml)
    ident = objects.uuids(kind)[0]
    assert bm.matches_payload(kind, objects.fields(kind, ident), bm.SPECS[kind].payload(OBJECTS[kind][0]())) is True


# ── categories (part of the area "rules": one rolled out through OPNexus alarmed like a rule did) ──────────────────────────────────────────────────────

CAT_UUID = "2e704193-0e7a-4c33-83cb-9af69e64b548"


def _category_file(color="ff8800", ts=1700009999.5) -> bytes:
    return _file(ts=ts, category=f'<category uuid="{CAT_UUID}"><name>office</name><auto>0</auto><color>{color}</color></category>')


async def _category_roll_out(client, respx_mock, host_id, base_url):
    respx_mock.get(f"{base_url}/api/firewall/category/search_item").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.post(f"{base_url}/api/firewall/category/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": CAT_UUID}))
    created = await client.post("/api/categories", json={"name": "office", "color": "ff8800", "target_host_ids": [str(host_id)]})
    assert created.status_code == 201, created.text
    category_id = created.json()["id"]
    assert (await client.post(f"/api/categories/{category_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/categories/{category_id}/confirm")).status_code == 200


async def test_a_category_rolled_out_through_opnexus_raises_no_alarm_and_a_hand_change_does(client, respx_mock, only_baseline, ntfy):
    host_id = await _setup_nat(client, "fw-r6")
    await _category_roll_out(client, respx_mock, host_id, "https://fw-r6.test")
    _snap(host_id, _category_file())
    await _run()
    state = await _state(host_id)
    assert state.state == bd.CLEAN and [(s["area"], s["expected"], s["added"]) for s in state.sections] == [("rules", 1, 0)]
    await _cycle()
    assert len(ntfy.calls) == 0
    _snap(host_id, _category_file(color="000000", ts=1700019999.5))
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT


async def test_a_category_by_hand_without_a_roll_out_alarms(client, only_baseline, ntfy):
    host_id = await _setup_nat(client, "fw-r7")
    _snap(host_id, _category_file())
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT


async def test_a_hand_changed_category_is_counted_but_has_no_write_path_in_the_fix_plan(client, respx_mock):
    from app.models.host import OpnsenseHost
    from app.services import baseline_service
    host_id = await _setup_nat(client, "fw-r8")
    await _category_roll_out(client, respx_mock, host_id, "https://fw-r8.test")
    snap = _snap(host_id, _category_file())
    async with SessionLocal() as db:
        await baseline_service.set_baseline(db, await db.get(OpnsenseHost, host_id), snap, "alice")
    backup_store.save_snapshot(host_id, _category_file(color="000000", ts=1700019999.5))
    plan = await _plan(client, host_id)
    assert plan["actions"] == [] and plan["entries"] == [] and plan["other"] >= 1
