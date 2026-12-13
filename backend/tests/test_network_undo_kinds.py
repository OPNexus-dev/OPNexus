"""Undo from the change history for the kinds P2-14, P2-16 and P2-17 added (1.44 Phase 2, P2-21): host aliases, access lists, dnsmasq domain
overrides, own DHCP options, boot entries and tags are taken back one change at a time, the three settings objects by setting the old values back;
what refers to another object is checked first, and every other kind is refused with a reason. The firewall is the stateful mock of
tests/network_batch_support.py (plus a plain answer for the settings objects); every name and address is an example.
"""
import httpx
import pytest


from app.services import network_undo_service as svc
from tests.network_batch_support import FakeFirewall
from tests.test_network import _host, _mock
from tests.test_network_changes import MGMT, _unbound_status, opnexus_seen  # noqa: F401 - the fixture is used implicitly
from tests.test_network_undo import A, B, S, R, _final, _plan_of, _put, _reason, _single, no_throttle  # noqa: F401 - autouse fixture

ALIAS = "dddddddd-0000-4000-8000-000000000001"
OPT = "eeeeeeee-0000-4000-8000-000000000001"
TAG = "ffffffff-0000-4000-8000-000000000001"
ACL = "99999999-0000-4000-8000-000000000001"
DOM = "88888888-0000-4000-8000-000000000001"
BOOT = "77777777-0000-4000-8000-000000000001"


async def _env(client, respx_mock, name):
    host_id = await _host(client, respx_mock, base=MGMT, name=name)
    fw = FakeFirewall(respx_mock, MGMT, extra_kinds=svc.OBJECT_ONLY_KINDS)
    _mock(respx_mock, base=MGMT)
    _unbound_status(respx_mock, MGMT)
    return host_id, fw


def _seed_host(fw):
    fw.seed("dns_host", A, hostname="host-a", domain="example.test", rr="A", server="192.0.2.10", enabled="1")


# ── objects that have a uuid ──────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_deleted_host_alias_comes_back_pointing_at_its_host_override_and_an_added_one_is_deleted(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k01")
    _seed_host(fw)
    gone = await _put(host_id, action="dns_host_alias.del", entity_id=ALIAS,
                      details={"before": {"host": A, "hostname": "www", "domain": "example.test", "enabled": "1", "description": ""}, "after": {}})
    plan = await _plan_of(client, host_id, gone)
    assert plan["items"] == [{"kind": "dns_host_alias", "action": "add", "uuid": None, "fields": {"host": A, "hostname": "www", "domain": "example.test", "enabled": "1"}}]
    fw.seed("dns_host_alias", B, host=A, hostname="made", domain="example.test", enabled="1")
    made = await _put(host_id, action="dns_host_alias.add", entity_id=None,
                      details={"before": {}, "after": {"host": A, "hostname": "made", "domain": "example.test", "enabled": "1"}, "result_uuid": B})
    assert (await _plan_of(client, host_id, made))["items"] == [{"kind": "dns_host_alias", "action": "del", "uuid": B, "fields": {}}]


@pytest.mark.asyncio
async def test_a_host_alias_is_not_brought_back_when_its_host_override_is_gone_or_when_it_exists_again(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k02")
    details = {"before": {"host": A, "hostname": "www", "domain": "example.test"}, "after": {}}
    gone = await _put(host_id, action="dns_host_alias.del", entity_id=ALIAS, details=details)
    assert _reason(await _plan_of(client, host_id, gone, 409)) == {"reason": "parent_gone", "fields": "host"}, "the host override was deleted since"
    _seed_host(fw)
    fw.seed("dns_host_alias", B, host=A, hostname="WWW", domain="example.test", enabled="1")
    assert _reason(await _plan_of(client, host_id, gone, 409))["reason"] == "exists", "the same name under the same host override"
    fw.state["dns_host_alias"][B]["host"] = "11111111-0000-4000-8000-000000000009"
    assert (await _plan_of(client, host_id, gone))["items"][0]["action"] == "add", "the same name under ANOTHER host override is no duplicate"


@pytest.mark.asyncio
async def test_an_access_list_and_a_domain_override_are_set_back_and_a_list_in_another_order_still_counts_as_unchanged(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k03")
    fw.seed("dns_acl", ACL, name="lan", action="allow", networks="192.0.2.0/24,198.51.100.0/24", enabled="1")
    fw.seed("dnsmasq_domain", DOM, domain="corp.example.test", ip="192.0.2.53", port="", srcip="", descr="")
    acl = await _put(host_id, action="dns_acl.set", entity_id=ACL, details={
        "before": {"networks": "198.51.100.0/24,192.0.2.0/24,203.0.113.0/24"}, "after": {"networks": "192.0.2.0/24,198.51.100.0/24"}})
    plan = await _plan_of(client, host_id, acl)
    assert plan["items"] == [{"kind": "dns_acl", "action": "set", "uuid": ACL, "fields": {"networks": "198.51.100.0/24,192.0.2.0/24,203.0.113.0/24"}}]
    fw.state["dns_acl"][ACL]["networks"] = "198.51.100.0/24,192.0.2.0/24"          # the firewall reads the same entries back in its own order
    assert (await _plan_of(client, host_id, acl))["items"][0]["action"] == "set"
    fw.state["dns_acl"][ACL]["networks"] = "198.51.100.0/24"
    assert _reason(await _plan_of(client, host_id, acl, 409)) == {"reason": "changed_since", "fields": "networks"}
    dom = await _put(host_id, action="dnsmasq_domain.add", entity_id=None, details={"before": {}, "after": {"domain": "corp.example.test", "ip": "192.0.2.53"}, "result_uuid": DOM})
    assert (await _plan_of(client, host_id, dom))["items"] == [{"kind": "dnsmasq_domain", "action": "del", "uuid": DOM, "fields": {}}]


@pytest.mark.asyncio
async def test_an_own_dhcp_option_comes_back_only_while_its_description_is_free_and_is_not_deleted_while_something_uses_it(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k04")
    deleted = await _put(host_id, action="kea_option.del", entity_id=OPT, details={
        "before": {"code": "42", "encoding": "string", "data": "ntp.example.test", "description": "ntp"}, "after": {}})
    assert (await _plan_of(client, host_id, deleted))["items"][0]["fields"] == {"code": "42", "encoding": "string", "data": "ntp.example.test", "description": "ntp"}
    fw.seed("kea_option", B, code="43", encoding="string", data="x", description="NTP")
    assert _reason(await _plan_of(client, host_id, deleted, 409))["reason"] == "exists", "the description is the key of an option"
    del fw.state["kea_option"][B]
    added = await _put(host_id, action="kea_option.add", entity_id=None, details={"before": {}, "after": {"code": "42", "description": "ntp"}, "result_uuid": OPT})
    fw.seed("kea_option", OPT, code="42", description="ntp")
    assert (await _plan_of(client, host_id, added))["items"] == [{"kind": "kea_option", "action": "del", "uuid": OPT, "fields": {}}]
    fw.seed("kea_subnet", S, subnet="192.0.2.0/24", pools="192.0.2.100-192.0.2.150", option=OPT)
    assert _reason(await _plan_of(client, host_id, added, 409))["reason"] == "referenced", "a subnet still lists the option"


@pytest.mark.asyncio
async def test_a_subnet_is_not_set_back_to_options_that_are_gone_and_a_tag_reference_is_checked_the_same_way(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k05")
    fw.seed("kea_subnet", S, subnet="192.0.2.0/24", pools="192.0.2.100-192.0.2.150", option="")
    set_back = await _put(host_id, action="kea_subnet.set", entity_id=S, details={"before": {"option": f"{OPT},{B}"}, "after": {"option": ""}})
    fw.state["kea_subnet"][S]["option"] = ""
    fw.seed("kea_option", OPT, code="42", description="ntp")
    assert _reason(await _plan_of(client, host_id, set_back, 409)) == {"reason": "parent_gone", "fields": "option"}, "the second option was deleted since"
    fw.seed("kea_option", B, code="43", description="tftp")
    assert (await _plan_of(client, host_id, set_back))["items"][0]["fields"] == {"option": f"{OPT},{B}"}
    option = await _put(host_id, action="dnsmasq_option.set", entity_id=ACL, details={"before": {"tag": TAG}, "after": {"tag": ""}})
    fw.seed("dnsmasq_option", ACL, type="set", option="3", tag="", value="x")
    assert _reason(await _plan_of(client, host_id, option, 409)) == {"reason": "parent_gone", "fields": "tag"}
    fw.seed("dnsmasq_tag", TAG, tag="office")
    assert (await _plan_of(client, host_id, option))["items"] == [{"kind": "dnsmasq_option", "action": "set", "uuid": ACL, "fields": {"tag": TAG}}]


@pytest.mark.asyncio
async def test_a_tag_is_not_deleted_while_a_boot_entry_uses_it_and_a_deleted_boot_entry_comes_back_with_its_values(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k06")
    fw.seed("dnsmasq_tag", TAG, tag="pxe")
    added = await _put(host_id, action="dnsmasq_tag.add", entity_id=None, details={"before": {}, "after": {"tag": "pxe"}, "result_uuid": TAG})
    assert (await _plan_of(client, host_id, added))["items"][0] == {"kind": "dnsmasq_tag", "action": "del", "uuid": TAG, "fields": {}}
    fw.seed("dnsmasq_boot", BOOT, tag=TAG, filename="pxelinux.0", interface="", servername="", address="", description="")
    assert _reason(await _plan_of(client, host_id, added, 409))["reason"] == "referenced"
    boot = await _put(host_id, action="dnsmasq_boot.del", entity_id=B, details={
        "before": {"tag": TAG, "filename": "boot.ipxe", "description": ""}, "after": {}})
    assert (await _plan_of(client, host_id, boot))["items"][0]["fields"] == {"tag": TAG, "filename": "boot.ipxe"}


@pytest.mark.asyncio
async def test_a_new_kind_goes_through_the_normal_route_and_cannot_be_taken_back_twice(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k07")
    made = await _single(client, host_id, {"kind": "dnsmasq_tag", "action": "add", "fields": {"tag": "office"}})
    entry = await _final(host_id)
    assert entry.details["result_uuid"] == made["uuid"]
    plan = await _plan_of(client, host_id, entry)
    assert plan["items"] == [{"kind": "dnsmasq_tag", "action": "del", "uuid": made["uuid"], "fields": {}}]
    await _single(client, host_id, plan["items"][0], undo_of=entry.id)
    assert fw.state["dnsmasq_tag"] == {}
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "already_undone"


# ── settings objects ──────────────────────────────────────────────────────────────────────────────────────────────────────────

def _settings(respx_mock, value):
    """The firewall's answer for the Unbound settings: the dnssec switch, with a changing value (``value["v"]``)."""
    respx_mock.get(f"{MGMT}/api/unbound/settings/get").mock(side_effect=lambda request: httpx.Response(200, json={"unbound": {"general": {"dnssec": value["v"]}}}))


@pytest.mark.asyncio
async def test_a_settings_change_is_taken_back_by_setting_the_old_value_back_and_only_while_the_value_is_what_the_change_left(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k08")
    value = {"v": "1"}
    _settings(respx_mock, value)
    entry = await _put(host_id, action="unbound_settings.set", entity_id=None, details={"before": {"general.dnssec": "0"}, "after": {"general.dnssec": "1"}})
    plan = await _plan_of(client, host_id, entry)
    assert plan["items"] == [{"kind": "unbound_settings", "action": "set", "uuid": None, "fields": {"general.dnssec": "0"}}]
    value["v"] = "0"
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "already_undone", "the setting already holds the old value"
    value["v"] = "2"
    assert _reason(await _plan_of(client, host_id, entry, 409)) == {"reason": "changed_since", "fields": "general.dnssec"}


@pytest.mark.asyncio
async def test_a_settings_value_that_went_away_and_came_back_is_refused_and_another_settings_object_does_not_count(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k09")
    _settings(respx_mock, {"v": "1"})
    first = await _put(host_id, action="unbound_settings.set", entity_id=None, details={"before": {"general.dnssec": "0"}, "after": {"general.dnssec": "1"}})
    await _put(host_id, action="dnsmasq_settings.set", entity_id=None, details={"before": {"dnssec": "0"}, "after": {"dnssec": "1"}})
    await _put(host_id, action="dns_host.set", entity_id=A, details={"before": {"server": "x"}, "after": {"server": "y"}})
    assert (await _plan_of(client, host_id, first))["items"][0]["fields"] == {"general.dnssec": "0"}, "a change of another object is no later change of this one"
    await _put(host_id, action="unbound_settings.set", entity_id=None, details={"before": {"general.dnssec": "1"}, "after": {"general.dnssec": "0"}})
    await _put(host_id, action="unbound_settings.set", entity_id=None, details={"before": {"general.dnssec": "0"}, "after": {"general.dnssec": "1"}})
    assert _reason(await _plan_of(client, host_id, first, 409)) == {"reason": "changed_since", "fields": "general.dnssec"}


@pytest.mark.asyncio
async def test_the_interface_list_of_kea_is_compared_as_a_set_so_the_order_the_firewall_reads_it_in_does_not_matter(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k12")
    selected = {"opt1": {"value": "OPT1", "selected": 1}, "lan": {"value": "LAN", "selected": 1}}          # the firewall's own order
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/get").mock(return_value=httpx.Response(200, json={"dhcpv4": {"general": {"interfaces": selected}}}))
    entry = await _put(host_id, action="kea_settings.set", entity_id=None, details={"before": {"general.interfaces": "lan"}, "after": {"general.interfaces": "lan,opt1"}})
    assert (await _plan_of(client, host_id, entry))["items"] == [{"kind": "kea_settings", "action": "set", "uuid": None, "fields": {"general.interfaces": "lan"}}]


# ── what is refused ───────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_other_kinds_and_impossible_actions_are_refused_with_a_reason_and_never_crash(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k10")
    for action in ("vlan.set", "vip.add", "gateway_item.del", "unbound_settings.add", "kea_settings.del", "dns_host.zap", "nonsense",
                   "dns_dnsbl.add", "dns_dnsbl.set", "dns_dnsbl.del"):        # P2-18: a blocklist policy (list addresses) is not taken back from the history
        entry = await _put(host_id, action=action, entity_id=A, details={"before": {"x": "1"}, "after": {"x": "2"}})
        assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "wrong_kind", action


@pytest.mark.asyncio
async def test_a_row_of_a_batch_that_is_not_one_of_the_batch_kinds_is_refused_with_its_row(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-k11")
    await _put(host_id, action="dns_host_alias.add", entity_id=ALIAS, details={
        "batch_id": "batch-x", "index": 0, "before": {}, "after": {"host": A, "hostname": "www"}, "result_uuid": ALIAS})
    entry = await _put(host_id, kind="network_batch", action="batch.execute", entity_id="batch-x", details={"writes": 1})
    assert _reason(await _plan_of(client, host_id, entry, 409)) == {"reason": "wrong_kind", "row": 0}
