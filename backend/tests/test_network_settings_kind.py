"""1.44 Phase 2, P2-05: settings as ONE object per firewall in the network change flow (kinds `kea_settings`, `unbound_settings`, `dnsmasq_settings`),
and Kea on the receiving node of an HA pair is blocked.

The three kinds are registered with an EMPTY whitelist (P2-15 named the four fields of `kea_settings`, tested in test_kea_settings.py; 16/17 follow), so the
tests that need fields give one of them a whitelist for the length of the test (`monkeypatch`, the "test kind" of the plan). Answers: tests/fixtures/opnsense_26_7/ (kea_dhcpv4_get.json is the live answer of a lab Kea).
"""
import json

import httpx
import pytest

from app.services import network_change_service as svc
from app.schemas.dhcp import DhcpServices, DhcpServiceState
from app.services import dhcp_service, isc_source, network_kinds_dhcp, network_kinds_core, opnsense_client
from tests import opnsense_fixtures as fx
from tests.test_network_changes import (  # noqa: F401  (opnexus_seen is an autouse fixture of that module: the DHCP guard asks for it)
    DHCP_CHANGES, MGMT, PAIR, _audit, _backup, _execute, _pair, _preview, _setup, _syncs, _url, opnexus_seen,
)

KEA_FIELDS = {"general.enabled", "general.interfaces", "general.valid_lifetime", "general.fwrules"}
SETTINGS_KINDS = ("kea_settings", "kea_ctrl_agent", "kea_ddns", "unbound_settings", "dnsmasq_settings")
# P2-16/P2-17 named the fields of the two DNS settings kinds (and put them into DNS_KINDS); P2-15 those of Kea (DHCP_KINDS).
FILLED_KINDS = ("unbound_settings", "dnsmasq_settings")      # 1.46 K5/V2a: kea_ctrl_agent and kea_ddns are more Kea settings objects (DHCP_KINDS)


def _kea_answer():
    return fx.load("kea_dhcpv4_get")["dhcpv4"]


class Firewall:
    """A Kea whose settings answer follows what was posted to `set` (only the posted paths change), like the real model."""

    def __init__(self, respx_mock, base=MGMT, *, take_it=True, extra=None):
        self.state = _kea_answer()
        if extra:
            self.state["general"].update(extra)
        self.posted: list[dict] = []
        self.gets = 0
        self.take_it = take_it

        def get(request):
            self.gets += 1
            return httpx.Response(200, json={"dhcpv4": self.state})

        def post(request):
            body = json.loads(request.content)
            self.posted.append(body)
            if self.take_it:
                for section, values in body["dhcpv4"].items():
                    for key, value in values.items():
                        node = self.state[section].get(key)
                        if isinstance(node, dict):       # a select field: tick what was sent
                            wanted = set(str(value).split(","))
                            for name, option in node.items():
                                option["selected"] = 1 if name in wanted else 0
                        else:
                            self.state[section][key] = value
            return httpx.Response(200, json={"result": "saved"})

        self.get = respx_mock.get(f"{base}/api/kea/dhcpv4/get").mock(side_effect=get)
        self.set = respx_mock.post(f"{base}/api/kea/dhcpv4/set").mock(side_effect=post)
        self.reconfigure = respx_mock.post(f"{base}/api/kea/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        self.backup = _backup(respx_mock, base)


@pytest.fixture(autouse=True)
def _no_other_dhcp_service(monkeypatch):
    """Since P2-15 a Kea settings change asks the firewall which DHCP services run (the protection of plan 6.4): here none does but Kea."""
    async def detect(host, *, fresh=False):
        off = DhcpServiceState(installed=False, enabled=False, running=False, interfaces=[])
        return DhcpServices(backend="none", dnsmasq=off, kea=DhcpServiceState(installed=True, enabled=False, running=False, interfaces=[]), isc=off)

    async def live(host, **kw):
        return None, "unavailable"

    monkeypatch.setattr(dhcp_service, "detect", detect)
    monkeypatch.setattr(isc_source, "live", live)


@pytest.fixture
def kea_whitelist(monkeypatch):
    monkeypatch.setitem(svc.FIELDS, "kea_settings", set(KEA_FIELDS))


SET = {"kind": "kea_settings", "action": "set", "fields": {"general.valid_lifetime": "7200"}}


# ── registration ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_settings_kinds_are_registered_as_singletons_and_only_the_not_yet_built_ones_have_an_empty_whitelist():
    assert set(network_kinds_core.SINGLETON_KINDS) == set(SETTINGS_KINDS)
    for kind in SETTINGS_KINDS:
        api = opnsense_client.NETWORK_ITEM_APIS[kind]
        assert api["singleton"] is True and {"root", "get_path", "set_path", "reconfigure"} <= set(api)
        assert svc.FIELDS[kind] != set(), kind        # P2-15 filled the Kea whitelist, P2-16/17 the two DNS ones
        assert kind not in svc.OBJECT_COLUMNS
        assert (kind in svc.DNS_KINDS) is (kind in FILLED_KINDS), "a kind with fields is in the service map (its sync block hangs on that)"
        assert (kind in svc.DHCP_KINDS) is (kind in ("kea_settings", "kea_ctrl_agent", "kea_ddns")), kind
    assert not any(opnsense_client.NETWORK_ITEM_APIS[k].get("singleton") for k in opnsense_client.NETWORK_ITEM_APIS if k not in SETTINGS_KINDS)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", SETTINGS_KINDS)
async def test_a_path_that_is_not_in_the_whitelist_is_refused_for_every_settings_kind(client, respx_mock, kind):
    host_id = await _setup(client, respx_mock, f"fw-s0-{kind}")
    resp = await _preview(client, host_id, kind=kind, action="set", fields={"general.not_a_field": "1"})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID"


# ── only `set`, no uuid ───────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_singleton_kind_allows_only_set(client, respx_mock, kea_whitelist):
    host_id = await _setup(client, respx_mock, "fw-s1")
    fw = Firewall(respx_mock)
    for action in ("add", "del"):
        resp = await _preview(client, host_id, kind="kea_settings", action=action, fields={})
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_ACTION_INVALID", action
        assert resp.json()["detail"]["params"] == {"kind": "kea_settings", "action": action}
    named = await _preview(client, host_id, **SET, uuid="abc")
    assert named.status_code == 422 and named.json()["detail"]["code"] == "NETWORK_ACTION_INVALID"
    ok = await _preview(client, host_id, **SET)
    assert ok.status_code == 200 and ok.json()["uuid"] is None and ok.json()["can_execute"] is True
    assert fw.gets >= 1 and not fw.set.called and not fw.backup.called
    done = await _execute(client, host_id, "0" * 64, kind="kea_settings", action="del", fields={})
    assert done.status_code == 422 and done.json()["detail"]["code"] == "NETWORK_ACTION_INVALID" and not fw.set.called


def test_the_client_has_no_add_or_delete_for_a_settings_object():
    import asyncio

    from types import SimpleNamespace
    host = SimpleNamespace(id="x")
    for coroutine in (opnsense_client.write_network_item(host, "kea_settings", "add", None, {}),
                      opnsense_client.write_network_item(host, "kea_settings", "del", "u", {}),
                      opnsense_client.get_network_item(host, "kea_settings", None),
                      opnsense_client.list_network_item_uuids(host, "kea_settings"),
                      opnsense_client.write_settings_item(host, "vlan", {}),
                      opnsense_client.get_settings_item(host, "vlan", [])):
        with pytest.raises(ValueError):
            asyncio.run(coroutine)


# ── the wire form ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_singleton_partial_subtree_is_posted_nested(client, respx_mock, kea_whitelist):
    host_id = await _setup(client, respx_mock, "fw-s2")
    fw = Firewall(respx_mock)
    change = {"kind": "kea_settings", "action": "set", "fields": {"general.valid_lifetime": "7200", "general.fwrules": "0", "general.interfaces": "lan"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert {(c["field"], c["before"], c["after"]) for c in plan["changes"]} == {
        ("general.valid_lifetime", "4000", "7200"), ("general.fwrules", "1", "0"), ("general.interfaces", "", "lan")}
    assert [r["code"] for r in plan["risks"]] == ["kea_fwrules_off"], "P2-15: switching the firewall rules off has to be confirmed"
    done = await _execute(client, host_id, plan["token"], ack=True, risks=["kea_fwrules_off"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["uuid"] is None, done.text
    assert fw.posted == [{"dhcpv4": {"general": {"valid_lifetime": "7200", "fwrules": "0", "interfaces": "lan"}}}], "only the three named fields, nested; nothing else of the model"
    assert fw.reconfigure.called and fw.backup.called
    audit = await _audit(host_id)
    assert [e.status for e in audit] == ["started", "applied"] and audit[0].action == "kea_settings.set"
    before = audit[0].details["before"]
    assert {k: before[k] for k in ("general.valid_lifetime", "general.fwrules", "general.interfaces")} == {
        "general.valid_lifetime": "4000", "general.fwrules": "1", "general.interfaces": ""}
    assert not any("secret" in k or "password" in k for k in before)


@pytest.mark.asyncio
async def test_a_change_that_changes_nothing_is_not_executable(client, respx_mock, kea_whitelist):
    host_id = await _setup(client, respx_mock, "fw-s2b")
    Firewall(respx_mock)
    plan = (await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.valid_lifetime": "4000"})).json()
    assert plan["changes"] == [] and plan["can_execute"] is False


def test_nest_deep_goes_down_any_number_of_levels_and_keeps_siblings():
    from app.services.opnsense_client import _nest, _nest_deep
    assert _nest_deep({"general.interfaces": "lan", "general.enabled": "1", "advanced.logqueries": "1", "top": "x"}) == {
        "general": {"interfaces": "lan", "enabled": "1"}, "advanced": {"logqueries": "1"}, "top": "x"}
    assert _nest_deep({"a.b.c.d": "1", "a.b.e": "2", "a.f": "3"}) == {"a": {"b": {"c": {"d": "1"}, "e": "2"}, "f": "3"}}
    assert _nest_deep({}) == {}
    assert _nest({"a.b.c": "1"}) == {"a": {"b.c": "1"}}, "the old one-level helper stays what it was (Kea's option block)"


def test_subtree_and_explode_deep():
    from app.services.opnsense_client import _subtree
    node = {"general": {"interfaces": {"lan": {"value": "LAN", "selected": 1}, "wan": {"value": "WAN", "selected": 0}}, "enabled": "1", "secret": "S"},
            "ha": {"this_server_name": "x", "peers": {"k": {"v": 1}}}}
    assert _subtree(node, ["general.enabled", "general.interfaces", "ha.nope", "nope.x"]) == {
        "general": {"enabled": "1", "interfaces": node["general"]["interfaces"]}}
    assert "S" not in json.dumps(_subtree(node, ["general.enabled"]))
    flat = network_kinds_core.explode_deep(node)
    assert flat["general.enabled"] == "1" and flat["general.interfaces"] is node["general"]["interfaces"] and flat["ha.peers.k.v"] == 1
    assert network_kinds_core.flatten("kea_settings", node)["general.interfaces"] == "lan"
    assert "general.interfaces" not in network_kinds_core.flatten("kea_subnet", node), "another kind keeps the old one-level reading"


@pytest.mark.asyncio
async def test_singleton_before_contains_only_whitelisted_paths(client, respx_mock, kea_whitelist):
    """The fixture answer carries more (manual_config, the HA block with this_server_name, lexpire); a secret next to a setting must never be read in."""
    host_id = await _setup(client, respx_mock, "fw-s3")
    Firewall(respx_mock, extra={"ddns_secret": "SECRET-NEXT-TO-A-SETTING"})
    plan_resp = await _preview(client, host_id, **SET)
    assert plan_resp.status_code == 200
    assert "SECRET-NEXT-TO-A-SETTING" not in plan_resp.text and "this_server_name" not in plan_resp.text and "manual_config" not in plan_resp.text
    item = await client.get(f"/api/hosts/{host_id}/network/item/kea_settings/any")
    assert item.status_code == 200 and set(item.json()) == KEA_FIELDS and item.json()["general.interfaces"] == ""
    tpl = (await client.get(f"/api/hosts/{host_id}/network/template/kea_settings")).json()
    assert set(tpl) <= KEA_FIELDS and {o["value"] for o in tpl["general.interfaces"]["options"]} == {"lan", "wan"}
    assert tpl["general.valid_lifetime"] == {"value": "4000", "options": None}
    assert "manual_config" not in json.dumps(tpl)


@pytest.mark.asyncio
async def test_singleton_before_is_not_read_beyond_the_whitelist_even_by_the_token(client, respx_mock, kea_whitelist):
    """A change of something outside the whitelist elsewhere in the answer does not alter the token of the preview."""
    host_id = await _setup(client, respx_mock, "fw-s3b")
    fw = Firewall(respx_mock)
    first = (await _preview(client, host_id, **SET)).json()["token"]
    fw.state["general"]["manual_config"] = "1"
    fw.state["ha"]["this_server_name"] = "other"
    assert (await _preview(client, host_id, **SET)).json()["token"] == first
    fw.state["general"]["fwrules"] = "0"
    assert (await _preview(client, host_id, **SET)).json()["token"] != first


@pytest.mark.asyncio
async def test_singleton_verify_reads_the_settings_again(client, respx_mock, kea_whitelist):
    host_id = await _setup(client, respx_mock, "fw-s4")
    fw = Firewall(respx_mock, take_it=False)
    plan = (await _preview(client, host_id, **SET)).json()
    gets = fw.gets
    done = await _execute(client, host_id, plan["token"], **SET)
    assert done.status_code == 200 and done.json()["verified"] is False and done.json()["mismatches"] == ["general.valid_lifetime"], done.text
    assert fw.gets >= gets + 2, "the execute step reads again (preview) and the check reads once more"
    assert [e.status for e in await _audit(host_id)] == ["started", "unverified"]
    fw.take_it = True            # the firewall takes the value now
    ok = await _execute(client, host_id, plan["token"], **SET)
    assert ok.json()["verified"] is True


@pytest.mark.asyncio
async def test_a_refused_set_is_a_502_with_the_audit_entry(client, respx_mock, kea_whitelist):
    host_id = await _setup(client, respx_mock, "fw-s5")
    fw = Firewall(respx_mock)
    fw.set.mock(return_value=httpx.Response(200, json={"result": "failed"}))   # no "validations": only the result says no
    plan = (await _preview(client, host_id, **SET)).json()
    done = await _execute(client, host_id, plan["token"], **SET)
    assert done.status_code == 502 and done.json()["detail"]["code"] == "UPSTREAM_REJECTED"
    assert [e.status for e in await _audit(host_id)] == ["started", "rejected"] and not fw.reconfigure.called


def test_a_settings_kind_with_fields_is_always_in_a_service_map(monkeypatch):
    """Whoever fills a whitelist (P2-15/16/17) must also put the kind into DHCP_KINDS or DNS_KINDS: the HA-sync block of the service hangs on that map,
    and a Kea settings kind that is not in it would not be blocked on the receiver."""
    assert svc.settings_kinds_without_a_service() == [], "every whitelist that has fields is in its service map (Kea in DHCP_KINDS, the others in DNS_KINDS)"
    monkeypatch.delitem(network_kinds_dhcp.DHCP_KINDS, "kea_settings")
    monkeypatch.setitem(svc.FIELDS, "kea_settings", {"general.enabled"})
    assert svc.settings_kinds_without_a_service() == ["kea_settings"], "a whitelist without the map entry is found"
    monkeypatch.setitem(network_kinds_dhcp.DHCP_KINDS, "kea_settings", "kea")
    assert svc.settings_kinds_without_a_service() == [], "the map entry (the service) is what makes it right"
    monkeypatch.setattr(svc, "DNS_KINDS", svc.DNS_KINDS - {"unbound_settings"})
    assert svc.settings_kinds_without_a_service() == ["unbound_settings"], "the Unbound whitelist without its map entry is found"
    monkeypatch.setattr(svc, "DNS_KINDS", {*svc.DNS_KINDS, "unbound_settings"})
    assert svc.settings_kinds_without_a_service() == []
    monkeypatch.setitem(svc.FIELDS, "vlan", {"tag"})
    assert svc.settings_kinds_without_a_service() == [], "only settings kinds count"


def test_every_whitelist_entry_of_a_settings_kind_is_a_leaf_path():
    for kind in SETTINGS_KINDS:
        found = network_kinds_core.leaf_path_problems(svc.FIELDS[kind])
        if kind == "dnsmasq_settings":
            # P2-16: the scalars of dnsmasq sit directly under the root (no section), only `dhcp.*` is a section; a bare name is a field there, not a section
            found = [p for p in found if not (p.startswith("not a section.field path: ") and "." not in p.rsplit(": ", 1)[1] and p.rsplit(": ", 1)[1] != "dhcp")]
        assert found == [], kind


def test_leaf_path_problems_finds_a_bare_section_a_parent_and_a_strange_path():
    problems = network_kinds_core.leaf_path_problems
    assert problems(["general.enabled", "general.interfaces", "advanced.logqueries", "ha.peers.name"]) == []
    assert problems(["general"]) == ["not a section.field path: general"], "a bare section would send the whole section"
    assert problems(["general.interfaces", "general"]) == ["not a section.field path: general", "general is the parent of general.interfaces"]
    assert problems(["a.b", "a.b.c"]) == ["a.b is the parent of a.b.c"]
    assert problems(["a.b", "a.bc"]) == [], "a longer name that merely starts the same is no parent"
    for bad in ("", ".a", "a.", "a..b", "a b.c", "a.b c", "1a.b", "a.b/c", "a.b\n", "..", "a.b."):
        assert problems([bad]) == [f"not a section.field path: {bad}"], repr(bad)


def test_nest_deep_refuses_paths_that_cannot_be_sent_together():
    from app.services.opnsense_client import _nest_deep
    for fields, named in (({"a.b": "1", "a.b.c": "2"}, "a.b.c"), ({"a.b.c": "2", "a.b": "1"}, "a.b"), ({"a": "1", "a.b": "2"}, "a.b"),
                          ({"a.b": "2", "a": "1"}, "a")):
        with pytest.raises(ValueError) as caught:
            _nest_deep(fields)
        assert str(caught.value) == named, fields


@pytest.mark.asyncio
async def test_two_conflicting_paths_are_refused_before_any_backup_or_audit(client, respx_mock, monkeypatch):
    host_id = await _setup(client, respx_mock, "fw-s7")
    monkeypatch.setitem(svc.FIELDS, "kea_settings", {"general", "general.enabled"})      # a whitelist that would be wrong: the guard must not trust it
    fw = Firewall(respx_mock)
    fields = {"general": "1", "general.enabled": "1"}
    refused = await _preview(client, host_id, kind="kea_settings", action="set", fields=fields)
    assert refused.status_code == 422 and refused.json()["detail"]["code"] == "NETWORK_FIELD_INVALID", refused.text
    assert refused.json()["detail"]["params"]["field"] == "general.enabled"
    executed = await _execute(client, host_id, "0" * 64, kind="kea_settings", action="set", fields=fields)
    assert executed.status_code == 422 and executed.json()["detail"]["code"] == "NETWORK_FIELD_INVALID"
    assert not fw.backup.called and not fw.set.called and not fw.get.called and await _audit(host_id) == []


@pytest.mark.asyncio
async def test_the_client_returns_only_the_whitelisted_paths_of_the_answer(monkeypatch):
    """The reduction happens in the client itself, before anything else sees the answer: a secret next to a setting never leaves it."""
    from types import SimpleNamespace

    async def answer(host, method, path, **kwargs):
        return {"dhcpv4": {"general": {"valid_lifetime": "4000", "ddns_secret": "SECRET-NEXT-TO-A-SETTING"}, "ha": {"this_server_name": "x"}}}
    monkeypatch.setattr(opnsense_client, "_request", answer)
    got = await opnsense_client.get_settings_item(SimpleNamespace(id="x"), "kea_settings", ["general.valid_lifetime"])
    assert got == {"general": {"valid_lifetime": "4000"}}


@pytest.mark.asyncio
async def test_the_settings_kinds_have_no_list_route(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-s6")
    for kind in SETTINGS_KINDS:
        assert (await client.get(f"/api/hosts/{host_id}/network/objects/{kind}")).status_code == 404


# ── P4: Kea on the receiver of the sync ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("kind,service,fields", [c for c in DHCP_CHANGES if c[1] == "kea"])
async def test_kea_change_on_the_sync_receiver_is_blocked(client, respx_mock, kind, service, fields):
    ids = await _pair(client, respx_mock, f"p4{kind}")
    _syncs(respx_mock, PAIR["a"], "kea")
    backup = _backup(respx_mock, PAIR["b"])
    plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
    assert {"code": "kea_ha_sync_target", "params": {"source": f"fw-p4{kind}1"}} in plan["blocks"]
    assert plan["can_execute"] is False and "dhcp_ha_sync_target" not in [w["code"] for w in plan["warnings"]]
    refused = await _execute(client, ids["b"], plan["token"], kind=kind, action="add", fields=fields)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED"
    assert "kea_ha_sync_target" in refused.json()["detail"]["params"]["reasons"] and not backup.called
    assert [e.status for e in await _audit(ids["b"])] == []


@pytest.mark.asyncio
async def test_a_kea_settings_kind_is_blocked_on_the_receiver_too(client, respx_mock, kea_whitelist, monkeypatch):
    """The rule follows the service of the kind (`DHCP_KINDS[kind] == "kea"`), and P2-15 put `kea_settings` into DHCP_KINDS."""
    ids = await _pair(client, respx_mock, "p4s")
    _syncs(respx_mock, PAIR["a"], "kea")
    Firewall(respx_mock, PAIR["a"])
    Firewall(respx_mock, PAIR["b"])
    plan = (await _preview(client, ids["b"], **SET)).json()
    assert [b["code"] for b in plan["blocks"]] == ["kea_ha_sync_target"] and plan["can_execute"] is False
    assert (await _preview(client, ids["a"], **SET)).json()["blocks"] == []


@pytest.mark.asyncio
async def test_the_kea_block_does_not_depend_on_dnsmasq_being_synced(client, respx_mock):
    ids = await _pair(client, respx_mock, "p4d")
    _syncs(respx_mock, PAIR["a"], "dnsforwarder")
    kind, _, fields = next(c for c in DHCP_CHANGES if c[0] == "kea_subnet")
    plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_dnsmasq_change_on_the_receiver_still_only_warns(client, respx_mock):
    ids = await _pair(client, respx_mock, "p4w")
    _syncs(respx_mock, PAIR["a"], "dnsforwarder", "kea")
    respx_mock.get(f"{PAIR['b']}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json=fx.load("dnsmasq_settings_get")))      # the interface list (1.46 live fix F3)
    for kind, service, fields in (c for c in DHCP_CHANGES if c[1] == "dnsmasq"):
        plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
        assert plan["blocks"] == [] and plan["can_execute"] is True, kind
        assert {"code": "dhcp_ha_sync_target", "params": {"service": "dnsmasq", "source": "fw-p4w1"}} in plan["warnings"]


@pytest.mark.asyncio
async def test_an_unreadable_partner_warns_for_kea_and_does_not_block(client, respx_mock):
    ids = await _pair(client, respx_mock, "p4u", a_answer=403)
    kind, _, fields = next(c for c in DHCP_CHANGES if c[0] == "kea_reservation")
    plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert {"code": "kea_ha_sync_unknown", "params": {"hosts": "fw-p4u1"}} in plan["warnings"]
    dnsmasq = next(c for c in DHCP_CHANGES if c[0] == "dhcp_host")
    other = (await _preview(client, ids["b"], kind=dnsmasq[0], action="add", fields=dnsmasq[2])).json()
    assert "kea_ha_sync_unknown" not in [w["code"] for w in other["warnings"]]


@pytest.mark.asyncio
async def test_a_kea_change_on_a_host_without_a_pair_is_not_blocked(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-p4n")
    kind, _, fields = next(c for c in DHCP_CHANGES if c[0] == "kea_subnet")
    plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
    assert plan["blocks"] == [] and "kea_ha_sync_unknown" not in [w["code"] for w in plan["warnings"]]
