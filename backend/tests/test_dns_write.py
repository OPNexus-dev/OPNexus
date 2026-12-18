"""1.44 Phase 2, P2-16: DNS write I. Host aliases, access lists (ACL protection), dnsmasq domain overrides and settings, and the precise `hostname_dns` (P25).

Pure tables (ACL specificity, name rules, validation) first, then the change flow against a mocked firewall. Answers: tests/fixtures/opnsense_26_7/
(unbound_search_acl, unbound_search_host_alias, unbound_settings_get, dnsmasq_search_domain, dnsmasq_settings_get). Addresses 192.0.2.x / 198.51.100.x only."""
import copy
import ipaddress
import json
from types import SimpleNamespace

import httpx
import pytest

from app.services import network_change_service as svc
from app.services import network_kinds_dns as dns
from tests import opnsense_fixtures as fx
from tests.test_network import INTERFACES_INFO
from tests.test_network_changes import (  # noqa: F401  (opnexus_seen is an autouse fixture of that module: the own address of OPNexus)
    MGMT, PAIR, _audit, _backup, _body, _execute, _item, _pair, _preview, _setup, _syncs, _url, opnexus_seen,
)

NAMED = "https://fw-write.lab.test"
OVERRIDE = "00000000-0000-4000-8000-000000000701"
ACL_ROW = "00000000-0000-4000-8000-000000000641"


def net(text):
    return ipaddress.ip_network(text)


def rule(network, action, name="r"):
    return dns.AclRule(net(network), action, name)


# ── ACL: the most specific rule decides (plan 6.3) ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("target,default,rules,expected", [
    ("192.0.2.0/24", "deny", [], "deny"),                                                              # nothing matches: the default
    ("192.0.2.0/24", "deny", [rule("192.0.2.0/24", "allow")], "allow"),
    ("192.0.2.0/24", "allow", [rule("192.0.2.0/24", "refuse")], "refuse"),
    ("192.0.2.0/24", "deny", [rule("192.0.0.0/16", "allow"), rule("192.0.2.0/24", "refuse")], "refuse"),   # the smaller network wins over the bigger
    ("192.0.2.0/24", "deny", [rule("192.0.0.0/16", "allow"), rule("198.51.100.0/24", "refuse")], "allow"),
    ("192.0.2.0/24", "allow", [rule("192.0.2.0/24", "allow"), rule("192.0.2.0/24", "deny")], "deny"),     # same size, they disagree: the blocking one counts
    ("192.0.2.0/24", "allow", [rule("192.0.2.0/25", "deny")], "allow"),                                   # a smaller rule does not decide for the whole network
    ("2001:db8::/64", "deny", [rule("192.0.2.0/24", "allow")], "deny"),                                   # the other family says nothing
    ("2001:db8::/64", "deny", [rule("2001:db8::/32", "allow_snoop")], "allow_snoop"),
])
def test_most_specific_acl_wins(target, default, rules, expected):
    assert dns.effective_action(net(target), default, rules) == expected


@pytest.mark.parametrize("target,default,rules,expected", [
    ("192.0.2.0/24", "allow", [], True),
    ("192.0.2.0/24", "deny", [rule("192.0.2.0/24", "allow_snoop")], True),
    ("192.0.2.0/24", "allow", [rule("192.0.2.0/24", "deny_non_local")], False),                           # "non local" blocks the names the clients ask for
    ("192.0.2.0/24", "allow", [rule("192.0.2.0/25", "refuse")], False),                                   # half of the network is cut
    ("192.0.2.0/24", "allow", [rule("192.0.2.0/25", "allow")], True),
    ("192.0.2.0/24", "refuse", [], False),
])
def test_a_network_is_cut_unless_all_of_it_may_still_ask(target, default, rules, expected):
    """Against a firewall that answered everything (default allow, no rules): whether the state (default, rules) takes something away."""
    assert dns.newly_cut(net(target), "allow", [], default, rules) is (not expected)


def test_only_enabled_rules_with_readable_networks_count():
    rows = [{"enabled": "1", "action": "deny", "networks": "192.0.2.0/24, bogus,198.51.100.0/24", "name": "a"},
            {"enabled": "0", "action": "deny", "networks": "203.0.113.0/24", "name": "off"}]
    assert [(str(r.network), r.action) for r in dns.acl_rules(rows)] == [("192.0.2.0/24", "deny"), ("198.51.100.0/24", "deny")]


def _iface(identifier, addresses, v4="Static IPv4", v6=None, device=None, enabled=True):
    return SimpleNamespace(identifier=identifier, device=device or f"dev-{identifier}", enabled=enabled, ipv4_type=v4, ipv6_type=v6,
                           addresses=[SimpleNamespace(address=a) for a in addresses])


def test_connected_networks_skip_what_cannot_be_judged():
    interfaces = [_iface("lan", ["192.0.2.1/24", "192.0.2.2/24"]), _iface("wan", ["198.51.100.7/24"], v4="DHCP"),
                  _iface("opt1", ["203.0.113.1/24", "fe80::1/64", "2001:db8::1/64"], v6="Static IPv6"), _iface(None, ["192.0.2.129/25"]),
                  _iface("lo", ["127.0.0.1/8"], device="lo0"), _iface("lo1", ["192.0.2.200/32"], device="lo1"), _iface("opt2", ["203.0.113.129/25"], enabled=False)]
    found, dynamic = dns.connected_networks(SimpleNamespace(interfaces=interfaces), [])
    assert sorted(map(str, found)) == ["192.0.2.0/24", "2001:db8::/64", "203.0.113.0/24"] and dynamic == ["wan"]
    only, _ = dns.connected_networks(SimpleNamespace(interfaces=interfaces), ["lan"])
    assert [str(n) for n in only] == ["192.0.2.0/24"], "Unbound answers on the listed interfaces only"


# ── what answers the firewall's own name (P25) ───────────────────────────────────────────────────────────────────

NAME = "fw-write.lab.test"


@pytest.mark.parametrize("kind,before,after,hit", [
    ("dns_host", {}, {"hostname": "fw-write", "domain": "lab.test", "rr": "A", "enabled": "1"}, True),
    ("dns_host", {"hostname": "FW-WRITE", "domain": "Lab.Test.", "rr": "A"}, {}, True),                    # a delete: the old side counts, case does not
    ("dns_host", {"hostname": "other", "domain": "lab.test", "rr": "A"}, {"hostname": "other", "domain": "lab.test", "rr": "A", "server": "192.0.2.9"}, False),
    ("dns_host", {}, {"hostname": "fw-write", "domain": "lab.test", "rr": "A", "enabled": "0"}, False),     # switched off: answers nothing
    ("dns_host", {}, {"hostname": "fw-write", "domain": "lab.test", "rr": "MX"}, False),                    # no address record
    ("dns_host", {}, {"hostname": "*", "domain": "lab.test", "rr": "A"}, True),                             # a wildcard of the zone holds the name
    ("dns_host", {}, {"hostname": "*", "domain": "elsewhere.test", "rr": "A"}, False),
    ("dns_host_alias", {}, {"hostname": "fw-write", "domain": "lab.test"}, True),
    ("dns_host_alias", {}, {"hostname": "fw-write", "domain": "other.test"}, False),
    ("dns_forward", {}, {"domain": "", "server": "192.0.2.53"}, True),                                      # no domain = every name
    ("dns_forward", {}, {"domain": "lab.test", "server": "192.0.2.53"}, True),
    ("dns_forward", {}, {"domain": "b.lab.test", "server": "192.0.2.53"}, False),                           # a zone BELOW the name does not hold it
    ("dns_forward", {}, {"domain": "xlab.test", "server": "192.0.2.53"}, False),                            # a label boundary, not a suffix of text
    ("dns_forward", {}, {"domain": "ab.test", "server": "192.0.2.53"}, False),                              # ...also where the text of the zone ends the name ("lab.test")
    ("dns_dot", {"domain": "lab.test", "enabled": "1"}, {"domain": "lab.test", "enabled": "0"}, True),      # switching it off changes the answer: the old side counts
    ("dns_dot", {}, {"domain": "lab.test", "enabled": "0"}, False),
    ("dnsmasq_domain", {}, {"domain": "lab.test", "ip": "192.0.2.53"}, True),
    ("dnsmasq_domain", {}, {"domain": "corp.test", "ip": "192.0.2.53"}, False),
    ("dhcp_host", {}, {"host": "fw-write", "domain": "lab.test"}, True),
    ("dhcp_host", {}, {"host": "fw-write", "domain": ""}, True),                                            # dnsmasq's default domain is not known: the label decides
    ("dhcp_host", {}, {"host": "fw-write", "domain": "other.test"}, False),
    ("dhcp_host", {}, {"host": "printer", "domain": "lab.test"}, False),
    ("dns_acl", {}, {"name": "x", "networks": "192.0.2.0/24"}, False),                                      # unclear kinds have no name rule: they ask in assess
])
def test_hostname_dns_only_when_the_name_is_hit(kind, before, after, hit):
    assert dns.name_hit(kind, before, after, NAME) is hit


def test_assess_asks_for_the_name_only_where_it_matters():
    def run(kind, after, **context):
        risks: list = []
        dns.assess_dns(kind, "add", {}, after, {"base_url_hostname": NAME, **context}, risks, [], [])
        return [r["code"] for r in risks]
    assert run("dns_host", {"hostname": "fw-write", "domain": "lab.test", "rr": "A"}) == ["hostname_dns"]
    assert run("dns_host", {"hostname": "nas", "domain": "lab.test", "rr": "A"}) == []
    assert run("dns_acl", {"action": "allow", "networks": "192.0.2.0/24"}, acl_state={"default": "allow", "rows": [], "active": []}) == ["hostname_dns_unclear"]
    assert run("unbound_settings", {"general.dnssec": "1"}, forward_all=False) == ["hostname_dns_unclear"]
    assert run("dnsmasq_settings", {"strict_order": "1"}, dnsmasq_dns=True) == ["hostname_dns_unclear"]
    assert run("dnsmasq_settings", {"strict_order": "1"}, dnsmasq_dns=None) == ["hostname_dns_unclear"], "dnsmasq's DNS port unknown: the strict side"
    assert run("dnsmasq_settings", {"strict_order": "1"}, dnsmasq_dns=False) == [], "dnsmasq does not answer DNS: nothing to break"
    assert run("dnsmasq_domain", {"domain": "lab.test", "ip": "192.0.2.53"}, dnsmasq_dns=False) == []
    assert run("dnsmasq_domain", {"domain": "lab.test", "ip": "192.0.2.53"}, dnsmasq_dns=True) == ["hostname_dns"]
    assert run("dhcp_host", {"host": "fw-write", "domain": "lab.test"}, dnsmasq_dns=True) == ["hostname_dns"]
    assert run("dhcp_host", {"host": "fw-write", "domain": "lab.test"}, dnsmasq_dns=False) == []
    risks: list = []
    dns.assess_dns("dns_host", "add", {}, {"hostname": "fw-write", "domain": "lab.test", "rr": "A"}, {"base_url_hostname": None}, risks, [], [])
    assert risks == [], "a firewall entered by address never has the risk"


# ── validation ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("kind,sent,field", [
    ("dns_acl", {"action": "permit"}, "action"),
    ("dns_acl", {"networks": "192.0.2.0/24,not-a-net"}, "networks"),
    ("dns_acl", {"networks": ",".join(f"10.{i // 256}.{i % 256}.0/24" for i in range(201))}, "networks"),
    ("dns_acl", {"enabled": "yes"}, "enabled"),
    ("dns_host_alias", {"host": "../x"}, "host"),
    ("dns_host_alias", {"enabled": "2"}, "enabled"),
    ("unbound_settings", {"acls.default_action": "permit"}, "acls.default_action"),
    ("unbound_settings", {"general.dnssec": "on"}, "general.dnssec"),
    ("unbound_settings", {"forwarding.enabled": "2"}, "forwarding.enabled"),
    ("unbound_settings", {"advanced.privateaddress": "10.0.0.0/8,xyz"}, "advanced.privateaddress"),
    ("unbound_settings", {"advanced.insecuredomain": "ok.test,bad/domain"}, "advanced.insecuredomain"),
    ("unbound_settings", {"general.regdhcpdomain": "bad domain"}, "general.regdhcpdomain"),
    ("dnsmasq_settings", {"strict_order": "true"}, "strict_order"),
    ("dnsmasq_settings", {"dhcp.fqdn": "x"}, "dhcp.fqdn"),
    ("dnsmasq_settings", {"dhcp.domain": "no/slash"}, "dhcp.domain"),
])
def test_what_is_sent_is_checked_before_anything_is_read(kind, sent, field):
    with pytest.raises(Exception) as caught:
        dns.validate_dns(kind, sent)
    assert caught.value.status_code == 422 and caught.value.detail["code"] == "NETWORK_FIELD_INVALID" and caught.value.detail["params"]["field"] == field


@pytest.mark.parametrize("kind,sent", [
    ("dns_acl", {"action": "allow_snoop", "networks": "192.0.2.0/24, 2001:db8::/32", "enabled": "1"}),
    ("unbound_settings", {"advanced.privateaddress": "10.0.0.0/8", "advanced.insecuredomain": "a.test,b.test", "acls.default_action": "refuse", "general.regdhcpdomain": ""}),
    ("dnsmasq_settings", {"dhcp.domain": "lab.test", "strict_order": "0"}),
    ("dns_host_alias", {"host": OVERRIDE, "enabled": "0"}),
    ("dns_host", {"enabled": "whatever"}),            # the older kinds are not judged here
])
def test_valid_values_pass(kind, sent):
    dns.validate_dns(kind, sent)


def test_a_list_field_is_verified_by_its_entries_not_their_order():
    assert svc._same_value("dns_acl", "networks", "192.0.2.0/24,198.51.100.0/24", "198.51.100.0/24, 192.0.2.0/24") is True
    assert svc._same_value("dns_acl", "networks", "192.0.2.0/24", "192.0.2.0/24,198.51.100.0/24") is False
    assert svc._same_value("dns_acl", "networks", "192.0.2.0/24,198.51.100.0/24", "192.0.2.0/24,203.0.113.0/24") is False, "the same number of entries is not the same entries"
    assert svc._same_value("dns_acl", "name", "a,b", "b,a") is False, "only the list fields are order blind"


def test_the_whitelists_never_hold_the_core_switches():
    assert not {p for p in svc.FIELDS["unbound_settings"] if p.split(".")[-1] in ("enabled", "port", "active_interface", "outgoing_interface") and p != "forwarding.enabled"}
    assert not {"enable", "port", "dns_port", "interface", "dhcp.no_interface"} & svc.FIELDS["dnsmasq_settings"]
    assert "ipset" in svc.FIELDS["dnsmasq_domain"], "1.46 S2: the alias for a domain's addresses is writable (the core switches stay locked)"


def test_a_whitelist_names_leaf_fields_of_the_firewalls_answer():
    """Every path of a settings whitelist resolves to a plain value or a select in the live answer: a section is never sent as a whole (a path that is the
    parent of another would overwrite its children)."""
    from app.services.network_kinds_core import explode_deep, is_select, leaf_path_problems
    for kind, fixture, root in (("unbound_settings", "unbound_settings_get", "unbound"), ("dnsmasq_settings", "dnsmasq_settings_get", "dnsmasq")):
        paths = svc.FIELDS[kind]
        assert not [p for p in leaf_path_problems(paths) if "not a section.field" not in p], kind      # dnsmasq scalars sit at the root: no dot is fine
        flat = explode_deep(fx.load(fixture)[root])
        for path in paths:
            assert path in flat, f"{kind}: {path} is not a leaf of the firewall's answer"
            assert not isinstance(flat[path], dict) or is_select(flat[path]), f"{kind}: {path} is a section"


def test_the_new_kinds_are_registered_everywhere():
    for kind in ("dns_host_alias", "dns_acl", "dnsmasq_domain", "unbound_settings", "dnsmasq_settings"):
        assert kind in svc.DNS_KINDS and kind in svc.FIELDS and kind in dns.FIELDS
    assert dns.UNBOUND_KINDS.isdisjoint(dns.DNSMASQ_DNS_KINDS)
    assert svc.settings_kinds_without_a_service() == []
    for kind in ("dns_host_alias", "dns_acl", "dnsmasq_domain"):
        assert kind in svc.OBJECT_COLUMNS and "uuid" not in svc.OBJECT_COLUMNS[kind]


# ── mocks of the firewall ────────────────────────────────────────────────────────────────────────────────────────

LAN_INFO = {"total": 3, "rowCount": 3, "current": 1, "rows": [
    {"device": "vtnet0", "identifier": "wan", "description": "WAN", "status": "up", "is_physical": True, "ipv4": [{"ipaddr": "198.51.100.7/24"}], "ipv6": []},
    {"device": "vtnet1", "identifier": "lan", "description": "LAN", "status": "up", "is_physical": True, "ipv4": [{"ipaddr": "192.0.2.1/24"}], "ipv6": []},
    {"device": "vtnet2", "identifier": "opt1", "description": "GUEST", "status": "up", "is_physical": True, "ipv4": [{"ipaddr": "203.0.113.1/24"}], "ipv6": []},
]}
LAN_ASSIGN = {"rows": [{"uuid": i, "identifier": i, "pending_action": "", "type4": "staticv4", "%type4": "Static IPv4", "%type6": "None"} for i in ("wan", "lan", "opt1")]}


def _acl_row(uuid, name, action, networks, enabled="1"):
    return {"uuid": uuid, "enabled": enabled, "name": name, "action": action, "%action": action.title(), "networks": networks, "description": ""}


def unbound_get(*, default="allow", active=(), extra=None):
    """`unbound/settings/get` of the lab with a chosen default action and active interfaces."""
    raw = copy.deepcopy(fx.load("unbound_settings_get"))
    node = raw["unbound"]
    for key, option in node["acls"]["default_action"].items():
        option["selected"] = 1 if key == default else 0
    for key, option in node["general"]["active_interface"].items():
        option["selected"] = 1 if key in active else 0
    for path, value in (extra or {}).items():
        section, field = path.split(".")
        if isinstance(node[section][field], dict) and all(isinstance(o, dict) and "selected" in o for o in node[section][field].values()):
            wanted = {p for p in str(value).split(",") if p}
            for key, option in node[section][field].items():
                option["selected"] = 1 if key in wanted else 0
        else:
            node[section][field] = value
    return raw


class Unbound:
    """The Unbound of one mocked firewall: settings answer, ACL list, and the writes (the settings answer follows what is posted)."""

    def __init__(self, respx_mock, base=MGMT, *, default="allow", active=(), rows=None, extra=None, rows_status=200, forwards=(), dots=()):
        self.state = unbound_get(default=default, active=active, extra=extra)
        self.posted: list[dict] = []
        self.rows = rows if rows is not None else []
        self.reconfigure = respx_mock.post(f"{base}/api/unbound/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        self.backup = _backup(respx_mock, base)

        def get(request):
            return httpx.Response(200, json=self.state)

        def post(request):
            body = json.loads(request.content)
            self.posted.append(body)
            for section, values in body["unbound"].items():
                for key, value in values.items():
                    node = self.state["unbound"][section][key]
                    if isinstance(node, dict) and node and all(isinstance(o, dict) and "selected" in o for o in node.values()):
                        wanted = {p for p in str(value).split(",") if p}
                        for name in wanted - set(node):          # a tokenizer field takes entries it did not list before
                            node[name] = {"value": name, "selected": 0}
                        for name, option in node.items():
                            option["selected"] = 1 if name in wanted else 0
                    else:
                        self.state["unbound"][section][key] = value
            return httpx.Response(200, json={"result": "saved"})

        self.get = respx_mock.get(f"{base}/api/unbound/settings/get").mock(side_effect=get)
        self.set = respx_mock.post(f"{base}/api/unbound/settings/set").mock(side_effect=post)
        # the forward and DoT rows (the DNSSEC rule asks whether one of them takes every name)
        respx_mock.get(f"{base}/api/unbound/settings/search_forward").mock(return_value=httpx.Response(200, json={"rows": list(forwards)}))
        respx_mock.get(f"{base}/api/unbound/settings/search_dot").mock(return_value=httpx.Response(200, json={"rows": list(dots)}))
        if rows_status == 200:
            respx_mock.get(f"{base}/api/unbound/settings/search_acl").mock(return_value=httpx.Response(200, json={"rows": self.rows}))
        else:
            respx_mock.get(f"{base}/api/unbound/settings/search_acl").mock(return_value=httpx.Response(rows_status, json={}))


async def setup(client, respx_mock, tag, base=MGMT, info=LAN_INFO):
    host_id = await _setup(client, respx_mock, f"fw-w-{tag}", base=base, info=info, **{"/interfaces/assignment/searchItem": httpx.Response(200, json=LAN_ASSIGN)})
    return host_id


def codes(items):
    return [i["code"] for i in items]


# ── host aliases ─────────────────────────────────────────────────────────────────────────────────────────────────

ALIAS = {"hostname": "host-b", "domain": "example.test", "host": "d1", "description": "second name"}


def _alias_node(**over):
    return {"enabled": "1", "host": {"d1": {"value": "nas", "selected": 1}, "d2": {"value": "other", "selected": 0}},
            "hostname": "host-b", "domain": "example.test", "description": "second name", **over}


@pytest.mark.asyncio
async def test_alias_add_uses_the_snake_path_with_slash_for_search(client, respx_mock):
    host_id = await setup(client, respx_mock, "al1")
    listing = respx_mock.get(_url("/unbound/settings/search_host_alias/")).mock(return_value=httpx.Response(200, json=fx.load("unbound_search_host_alias")))
    add = respx_mock.post(_url("/unbound/settings/add_host_alias")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "al-new"}))
    reconf = respx_mock.post(_url("/unbound/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/unbound/settings/get_host_alias/al-new", "alias", _alias_node())
    _backup(respx_mock)
    respx_mock.get(_url("/unbound/settings/get_host_override/d1")).mock(return_value=httpx.Response(200, json={"host": {
        "enabled": "1", "hostname": "nas", "domain": "example.test", "server": "192.0.2.5", "rr": {"A": {"value": "A", "selected": 1}}}}))
    lookup = respx_mock.post(url__regex=r".*/diagnostics/dns_diagnostics/set").mock(return_value=httpx.Response(200, json={"result": "ok", "response": {
        "A": {"answers": ["host-b.example.test.\t300\tIN\tA\t192.0.2.5"], "query_time": "1 msec", "server": "127.0.0.1"}}}))
    listed = (await client.get(f"/api/hosts/{host_id}/network/objects/dns_host_alias")).json()
    assert listing.called and listed["available"] is True
    assert listed["columns"] == ["hostname", "domain", "target", "enabled", "description"]
    assert listed["rows"][0]["target"] == "host-a.example.test" and listed["rows"][0]["hostname"] == "host-b" and "host" not in listed["rows"][0]
    change = {"kind": "dns_host_alias", "action": "add", "fields": ALIAS}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["can_execute"] is True and plan["risks"] == [] and plan["requires_acknowledgement"] is False
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["uuid"] == "al-new", done.text
    assert _body(add.calls.last) == {"alias": ALIAS} and reconf.called
    live = done.json()["live_check"]
    assert (live["name"], live["record_type"], live["expected"], live["match"]) == ("host-b.example.test", "A", "192.0.2.5", True)
    assert json.loads(lookup.calls.last.request.content)["dns"]["settings"]["hostname"] == "host-b.example.test"
    assert [e.status for e in await _audit(host_id)] == ["started", "applied"]


@pytest.mark.asyncio
async def test_alias_of_an_override_that_does_not_exist_is_refused_before_a_backup(client, respx_mock):
    host_id = await setup(client, respx_mock, "al2")
    backup = _backup(respx_mock)
    resp = await _preview(client, host_id, kind="dns_host_alias", action="add", fields={**ALIAS, "host": "nope"})
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == "host" and not backup.called
    resp = await _preview(client, host_id, kind="dns_host_alias", action="add", fields={**ALIAS, "host": "d1-a"})      # an alias row is no override
    assert resp.status_code == 422, "the `isAlias` rows of the list are not parents"


@pytest.mark.asyncio
async def test_the_preview_of_an_alias_names_its_parent_override_not_only_the_uuid(client, respx_mock):
    """Live LBC-11: the preview showed `host` as a uuid and no label."""
    host_id = await setup(client, respx_mock, "al4")
    # the default list of the mock holds the override d1 (nas.lan.example) and the alias row d1-a
    plan = (await _preview(client, host_id, kind="dns_host_alias", action="add", fields=ALIAS)).json()
    assert plan["labels"] == {"host": {"d1": "nas.lan.example"}}
    assert [c["after"] for c in plan["changes"] if c["field"] == "host"] == ["d1"]
    # an edit that does not touch the parent shows no label for it
    other = (await _preview(client, host_id, kind="dns_host_alias", action="add", fields={k: v for k, v in ALIAS.items() if k != "host"})).json()
    assert other["labels"] == {}


@pytest.mark.asyncio
async def test_the_preview_of_deleting_an_alias_names_its_parent_too(client, respx_mock):
    """1.46 (H2): the take-back of an alias is a delete; its preview showed the parent override as a bare uuid because the labels were only read for add and set."""
    host_id = await setup(client, respx_mock, "al5")
    _item(respx_mock, "/unbound/settings/get_host_alias/d1-a", "alias", _alias_node())
    plan = (await _preview(client, host_id, kind="dns_host_alias", action="del", uuid="d1-a", fields={})).json()
    assert plan["labels"] == {"host": {"d1": "nas.lan.example"}}
    assert [c["before"] for c in plan["changes"] if c["field"] == "host"] == ["d1"]


@pytest.mark.asyncio
async def test_alias_live_check_is_skipped_for_a_parent_that_is_no_address(client, respx_mock):
    host_id = await setup(client, respx_mock, "al3")
    _backup(respx_mock)
    respx_mock.post(_url("/unbound/settings/add_host_alias")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "al-new"}))
    respx_mock.post(_url("/unbound/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/unbound/settings/get_host_alias/al-new", "alias", _alias_node())
    respx_mock.get(_url("/unbound/settings/get_host_override/d1")).mock(return_value=httpx.Response(200, json={"host": {
        "enabled": "1", "hostname": "nas", "domain": "example.test", "txtdata": "x", "rr": {"TXT": {"value": "TXT", "selected": 1}}}}))
    lookup = respx_mock.post(url__regex=r".*/diagnostics/dns_diagnostics/set").mock(return_value=httpx.Response(200, json={}))
    change = {"kind": "dns_host_alias", "action": "add", "fields": ALIAS}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["live_check"] is None and not lookup.called


def test_the_alias_live_check_asks_for_the_aliases_name_with_the_parents_address():
    from app.services import dns_e8_service as e8
    parent = {"enabled": "1", "hostname": "nas", "domain": "example.test", "rr": "A", "server": "192.0.2.5"}
    alias = {"enabled": "1", "hostname": "host-b", "domain": "example.test", "host": "d1"}
    assert e8.live_check_target("dns_host_alias", "set", alias, parent) == ("host-b.example.test", "A", "192.0.2.5")
    assert e8.live_check_target("dns_host_alias", "del", alias, parent) is None
    assert e8.live_check_target("dns_host_alias", "add", alias, None) is None, "no parent, no check"
    assert e8.live_check_target("dns_host_alias", "add", {**alias, "enabled": "0"}, parent) is None
    assert e8.live_check_target("dns_host_alias", "add", {**alias, "hostname": "*"}, parent) is None
    assert e8.live_check_target("dns_host_alias", "add", alias, {**parent, "enabled": "0"}) is None
    assert e8.live_check_target("dns_host_alias", "add", alias, {**parent, "rr": "MX"}) is None
    assert e8.live_check_target("dns_host_alias", "add", alias, {**parent, "rr": "AAAA", "server": "2001:db8::5"}) == ("host-b.example.test", "AAAA", "2001:db8::5"), "the type of the parent"


@pytest.mark.asyncio
async def test_alias_on_the_unbound_sync_receiver_is_blocked(client, respx_mock):
    ids = await _pair(client, respx_mock, "alr")
    _syncs(respx_mock, PAIR["a"], "dnsresolver")
    plan = (await _preview(client, ids["b"], kind="dns_host_alias", action="add", fields=ALIAS)).json()
    assert codes(plan["blocks"]) == ["dns_ha_sync_target"] and plan["can_execute"] is False and plan["ha_sync"]["role"] == "receiver"


# ── access lists ─────────────────────────────────────────────────────────────────────────────────────────────────

ACL_ADD = {"kind": "dns_acl", "action": "add", "fields": {"name": "guests", "action": "allow", "networks": "203.0.113.0/24", "description": "guest wifi"}}


@pytest.mark.asyncio
async def test_acl_deny_default_without_allow_for_lan_needs_ack(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac1")
    fw = Unbound(respx_mock, default="allow", rows=[_acl_row("a1", "only-lan", "allow", "192.0.2.0/24")])
    change = {"kind": "unbound_settings", "action": "set", "fields": {"acls.default_action": "deny"}}
    plan = (await _preview(client, host_id, **change)).json()
    cut = next(r for r in plan["risks"] if r["code"] == "dns_acl_cuts_networks")
    assert cut["params"]["networks"] == "198.51.100.0/24, 203.0.113.0/24" and cut["params"]["count"] == 2, "the LAN keeps its allow rule; WAN and the guest net are cut"
    assert plan["requires_acknowledgement"] is True and plan["can_execute"] is True
    refused = await _execute(client, host_id, plan["token"], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not fw.set.called and not fw.backup.called
    done = await _execute(client, host_id, plan["token"], ack=True, risks=codes(plan["risks"]), **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted == [{"unbound": {"acls": {"default_action": "deny"}}}]


@pytest.mark.asyncio
async def test_acl_deny_default_with_every_net_allowed_is_harmless(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac2")
    Unbound(respx_mock, default="allow", rows=[_acl_row("a1", "all", "allow", "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24")])
    plan = (await _preview(client, host_id, kind="unbound_settings", action="set", fields={"acls.default_action": "deny"})).json()
    assert "dns_acl_cuts_networks" not in codes(plan["risks"]) and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_acl_that_is_already_cut_is_not_reported_again(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac3")
    Unbound(respx_mock, default="deny", rows=[_acl_row("a1", "lan", "allow", "192.0.2.0/24")])
    plan = (await _preview(client, host_id, kind="unbound_settings", action="set", fields={"acls.default_action": "refuse"})).json()
    assert "dns_acl_cuts_networks" not in codes(plan["risks"]), "deny and refuse both block what was already blocked"


@pytest.mark.asyncio
async def test_acl_changes_that_cut_a_network(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac4")
    Unbound(respx_mock, default="allow", rows=[_acl_row("a1", "wan-block", "deny", "198.51.100.0/24"), _acl_row("a2", "guests", "allow", "203.0.113.0/24")])
    _item(respx_mock, "/unbound/settings/get_acl/a2", "acl", {"enabled": "1", "name": "guests", "action": {"allow": {"value": "Allow", "selected": 1}}, "networks": "203.0.113.0/24", "description": ""})
    # an ACL that denies half of the LAN: add
    plan = (await _preview(client, host_id, kind="dns_acl", action="add", fields={"name": "x", "action": "deny", "networks": "192.0.2.0/25"})).json()
    assert codes(plan["risks"]) == ["dns_acl_cuts_networks"] and plan["risks"][0]["params"]["networks"] == "192.0.2.0/24", "half the net blocked is a cut"
    # the same ACL switched off: nothing cut
    off = (await _preview(client, host_id, kind="dns_acl", action="add", fields={"name": "x", "action": "deny", "networks": "192.0.2.0/24", "enabled": "0"})).json()
    assert off["risks"] == []
    # an allow rule turned into a refuse: that net is cut (the WAN net was cut before and is not listed again)
    turned = (await _preview(client, host_id, kind="dns_acl", action="set", uuid="a2", fields={"action": "refuse"})).json()
    assert codes(turned["risks"]) == ["dns_acl_cuts_networks"] and turned["risks"][0]["params"]["networks"] == "203.0.113.0/24"
    # a deny rule turned into an allow opens a net: no risk
    opened = (await _preview(client, host_id, kind="dns_acl", action="add", fields={"name": "y", "action": "allow", "networks": "198.51.100.0/24"})).json()
    assert opened["risks"] == []


@pytest.mark.asyncio
async def test_acl_delete_of_the_only_allow_under_a_deny_default_cuts(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac5")
    Unbound(respx_mock, default="deny", rows=[_acl_row("a1", "lan", "allow", "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24")])
    _item(respx_mock, "/unbound/settings/get_acl/a1", "acl", {"enabled": "1", "name": "lan", "action": {"allow": {"value": "Allow", "selected": 1}},
                                                               "networks": "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24", "description": ""})
    plan = (await _preview(client, host_id, kind="dns_acl", action="del", uuid="a1", fields={})).json()
    assert codes(plan["risks"]) == ["dns_acl_cuts_networks"] and plan["risks"][0]["params"]["count"] == 3


@pytest.mark.asyncio
async def test_acl_that_blocks_opnexus_on_a_firewall_entered_by_name_is_a_risk(client, respx_mock, opnexus_seen):
    opnexus_seen["address"] = "198.51.100.77"
    host_id = await setup(client, respx_mock, "ac6", base=NAMED)
    Unbound(respx_mock, base=NAMED, default="allow", rows=[])
    change = {"kind": "dns_acl", "action": "add", "fields": {"name": "no-wan", "action": "refuse", "networks": "198.51.100.0/24"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert {"dns_acl_cuts_opnexus", "dns_acl_cuts_networks", "hostname_dns_unclear"} == set(codes(plan["risks"]))
    assert next(r for r in plan["risks"] if r["code"] == "dns_acl_cuts_opnexus")["params"] == {"address": "198.51.100.77"}
    # the same change on a firewall entered by its address: the lookup of the name is not what OPNexus depends on
    by_ip = await setup(client, respx_mock, "ac6b")
    Unbound(respx_mock, default="allow", rows=[])
    plan = (await _preview(client, by_ip, **change)).json()
    assert "dns_acl_cuts_opnexus" not in codes(plan["risks"]) and "hostname_dns_unclear" not in codes(plan["risks"])


def test_the_own_address_is_judged_only_for_a_firewall_entered_by_name_and_only_when_it_is_newly_cut():
    own = ipaddress.ip_address("198.51.100.77")
    state = lambda rows: {"default": "allow", "rows": rows, "active": []}      # noqa: E731
    deny = {"uuid": "a1", "enabled": "1", "name": "no-wan", "action": "deny", "networks": "198.51.100.0/24"}
    fields = {"name": "x", "action": "refuse", "networks": "198.51.100.0/24"}

    def run(name, rows):
        risks: list = []
        dns.assess_dns("dns_acl", "add", {}, fields, {"acl_state": state(rows), "own_address": own, "base_url_hostname": name, "uuid": None, "net": None}, risks, [], [])
        return codes(risks)
    assert "dns_acl_cuts_opnexus" in run(NAME, [])
    assert "dns_acl_cuts_opnexus" not in run(None, []), "a firewall entered by address: the lookup of the name is not what OPNexus depends on"
    assert "dns_acl_cuts_opnexus" not in run(NAME, [deny]), "already cut before: nothing new to confirm"


@pytest.mark.asyncio
async def test_acl_state_that_cannot_be_read_is_judged_on_the_strict_side(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac7")
    Unbound(respx_mock, rows_status=500)
    plan = (await _preview(client, host_id, **ACL_ADD)).json()
    assert codes(plan["risks"]) == ["dns_acl_state_unknown"] and plan["requires_acknowledgement"] is True


@pytest.mark.asyncio
async def test_acl_with_overlapping_rules_that_disagree_warns(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac8")
    Unbound(respx_mock, default="allow", rows=[_acl_row("a1", "wifi-block", "deny", "203.0.113.128/25")])
    plan = (await _preview(client, host_id, **ACL_ADD)).json()
    assert {"code": "dns_acl_order", "params": {"names": "wifi-block"}} in plan["warnings"]
    quiet = (await _preview(client, host_id, kind="dns_acl", action="add", fields={**ACL_ADD["fields"], "networks": "198.51.100.0/25"})).json()
    assert "dns_acl_order" not in codes(quiet["warnings"])
    # the other way round (the new rule lies INSIDE an old one) and rules that agree
    inside = (await _preview(client, host_id, kind="dns_acl", action="add", fields={**ACL_ADD["fields"], "networks": "203.0.113.192/26"})).json()
    assert {"code": "dns_acl_order", "params": {"names": "wifi-block"}} in inside["warnings"]
    agree = (await _preview(client, host_id, kind="dns_acl", action="add", fields={**ACL_ADD["fields"], "action": "deny", "networks": "203.0.113.0/24"})).json()
    assert "dns_acl_order" not in codes(agree["warnings"]), "two blocking rules that overlap do not disagree"


@pytest.mark.asyncio
async def test_acl_interfaces_without_a_fixed_address_are_named_not_judged(client, respx_mock):
    info = copy.deepcopy(LAN_INFO)
    assign = {"rows": [{**LAN_ASSIGN["rows"][0], "%type4": "DHCP"}, *LAN_ASSIGN["rows"][1:]]}
    host_id = await _setup(client, respx_mock, "fw-w-ac9", info=info, **{"/interfaces/assignment/searchItem": httpx.Response(200, json=assign)})
    Unbound(respx_mock, default="allow", rows=[])
    plan = (await _preview(client, host_id, kind="unbound_settings", action="set", fields={"acls.default_action": "deny"})).json()
    assert {"code": "dns_acl_networks_not_evaluated", "params": {"interfaces": "wan"}} in plan["warnings"]
    assert plan["risks"][0]["params"]["networks"] == "192.0.2.0/24, 203.0.113.0/24"


@pytest.mark.asyncio
async def test_acl_execute_writes_the_acl_and_verifies_the_list_in_any_order(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac10")
    Unbound(respx_mock, default="allow", rows=[])
    _backup(respx_mock)
    add = respx_mock.post(_url("/unbound/settings/add_acl")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "acl-new"}))
    respx_mock.get(_url("/unbound/settings/get_acl/acl-new")).mock(return_value=httpx.Response(200, json={"acl": {
        "enabled": "1", "name": "guests", "action": {"allow": {"value": "Allow", "selected": 1}, "deny": {"value": "Deny", "selected": 0}},
        "networks": {"198.51.100.0/24": {"value": "198.51.100.0/24", "selected": 1}, "203.0.113.0/24": {"value": "203.0.113.0/24", "selected": 1}}, "description": "guest wifi"}}))
    fields = {**ACL_ADD["fields"], "networks": "203.0.113.0/24,198.51.100.0/24"}
    change = {"kind": "dns_acl", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["mismatches"] == [], done.text
    assert _body(add.calls.last) == {"acl": fields}


# ── dnsmasq: domain overrides and settings ───────────────────────────────────────────────────────────────────────

def _dnsmasq_get(port="53053", enabled="1"):
    raw = copy.deepcopy(fx.load("dnsmasq_settings_get"))
    raw["dnsmasq"]["port"] = port
    raw["dnsmasq"]["enable"] = enabled
    return raw


@pytest.mark.asyncio
async def test_dnsmasq_domain_write_and_back(client, respx_mock):
    host_id = await setup(client, respx_mock, "dm1")
    settings_read = respx_mock.get(_url("/dnsmasq/settings/get")).mock(return_value=httpx.Response(200, json=_dnsmasq_get()))
    _backup(respx_mock)
    listing = respx_mock.get(_url("/dnsmasq/settings/searchDomain")).mock(return_value=httpx.Response(200, json=fx.load("dnsmasq_search_domain")))
    add = respx_mock.post(_url("/dnsmasq/settings/addDomain")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dom-new"}))
    reconf = respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fields = {"domain": "corp.example.test", "ip": "198.51.100.53", "port": "5353", "descr": "corp"}
    _item(respx_mock, "/dnsmasq/settings/getDomain/dom-new", "domainoverride", {"sequence": "1", **fields, "srcip": "", "ipset": ""})
    listed = (await client.get(f"/api/hosts/{host_id}/network/objects/dnsmasq_domain")).json()
    assert listing.called and listed["rows"][0]["domain"] == "corp.example.test" and listed["columns"] == ["domain", "ip", "port", "srcip", "descr"]
    change = {"kind": "dnsmasq_domain", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["risks"] == [] and plan["blocks"] == [] and {"code": "dns_dnsmasq_restart", "params": {}} in plan["warnings"]
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["live_check"] is None, done.text
    assert _body(add.calls.last) == {"domainoverride": fields} and reconf.called
    assert not settings_read.called, "dnsmasq's port is only asked about when the firewall is entered by name"
    # delete: the same object goes (a counter-change is a change like any other)
    respx_mock.post(_url("/dnsmasq/settings/delDomain/dom-new")).mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    respx_mock.get(_url("/dnsmasq/settings/searchDomain")).mock(return_value=httpx.Response(200, json={"rows": []}))
    gone = {"kind": "dnsmasq_domain", "action": "del", "uuid": "dom-new", "fields": {}}
    plan = (await _preview(client, host_id, **gone)).json()
    assert plan["can_execute"] is True and (await _execute(client, host_id, plan["token"], **gone)).json()["verified"] is True


@pytest.mark.asyncio
async def test_dnsmasq_domain_to_its_own_address_on_port_53_warns_of_a_loop(client, respx_mock):
    host_id = await setup(client, respx_mock, "dm2")
    respx_mock.get(_url("/dnsmasq/settings/get")).mock(return_value=httpx.Response(200, json=_dnsmasq_get()))
    own = {"kind": "dnsmasq_domain", "action": "add", "fields": {"domain": "corp.example.test", "ip": "192.0.2.1"}}
    plan = (await _preview(client, host_id, **own)).json()
    assert {"code": "dns_dnsmasq_domain_loop", "params": {"address": "192.0.2.1"}} in plan["warnings"] and plan["can_execute"] is True
    other_port = (await _preview(client, host_id, **{**own, "fields": {**own["fields"], "port": "5353"}})).json()
    assert "dns_dnsmasq_domain_loop" not in codes(other_port["warnings"])
    elsewhere = (await _preview(client, host_id, **{**own, "fields": {**own["fields"], "ip": "198.51.100.53"}})).json()
    assert "dns_dnsmasq_domain_loop" not in codes(elsewhere["warnings"])


@pytest.mark.asyncio
async def test_dnsmasq_domain_over_unbound_overrides_says_that_unbound_wins(client, respx_mock):
    host_id = await setup(client, respx_mock, "dm3")
    respx_mock.get(_url("/dnsmasq/settings/get")).mock(return_value=httpx.Response(200, json=_dnsmasq_get()))
    plan = (await _preview(client, host_id, kind="dnsmasq_domain", action="add", fields={"domain": "lan.example", "ip": "198.51.100.53"})).json()
    shadow = next(w for w in plan["warnings"] if w["code"] == "dns_dnsmasq_domain_shadowed")
    assert shadow["params"]["count"] == 1 and shadow["params"]["names"] == "nas.lan.example"
    quiet = (await _preview(client, host_id, kind="dnsmasq_domain", action="add", fields={"domain": "other.example", "ip": "198.51.100.53"})).json()
    assert "dns_dnsmasq_domain_shadowed" not in codes(quiet["warnings"])


@pytest.mark.asyncio
async def test_dnsmasq_change_on_the_sync_receiver_only_warns(client, respx_mock):
    ids = await _pair(client, respx_mock, "dmr")
    _syncs(respx_mock, PAIR["a"], "dnsforwarder")
    for base in PAIR.values():
        respx_mock.get(f"{base}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json=_dnsmasq_get()))
    plan = (await _preview(client, ids["b"], kind="dnsmasq_domain", action="add", fields={"domain": "corp.example.test", "ip": "198.51.100.53"})).json()
    assert {"code": "dhcp_ha_sync_target", "params": {"service": "dnsmasq", "source": "fw-dmr1"}} in plan["warnings"]
    assert plan["blocks"] == [] and plan["can_execute"] is True
    # and a change of Unbound is not judged by the dnsmasq item
    _syncs(respx_mock, PAIR["a"], "dnsforwarder")
    unbound = (await _preview(client, ids["b"], kind="dns_host_alias", action="add", fields=ALIAS)).json()
    assert unbound["blocks"] == [] and unbound["ha_sync"]["role"] != "receiver"


@pytest.mark.asyncio
async def test_dnsmasq_settings_partial_subtree_and_no_core_switches(client, respx_mock):
    host_id = await setup(client, respx_mock, "ds1")
    state = _dnsmasq_get()
    posted: list = []

    def post(request):
        body = json.loads(request.content)
        posted.append(body)
        for key, value in body["dnsmasq"].items():
            if isinstance(value, dict):
                state["dnsmasq"][key].update(value)
            else:
                state["dnsmasq"][key] = value
        return httpx.Response(200, json={"result": "saved"})

    respx_mock.get(_url("/dnsmasq/settings/get")).mock(side_effect=lambda request: httpx.Response(200, json=state))
    respx_mock.post(_url("/dnsmasq/settings/set")).mock(side_effect=post)
    reconf = respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _backup(respx_mock)
    change = {"kind": "dnsmasq_settings", "action": "set", "fields": {"domain_needed": "1", "dhcp.fqdn": "0", "regdhcpdomain": "lab.example"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert {c["field"] for c in plan["changes"]} == {"domain_needed", "dhcp.fqdn", "regdhcpdomain"}
    assert plan["risks"] == [] and plan["can_execute"] is True, "dnsmasq answers on 53053: nothing to confirm for a firewall entered by address"
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert posted == [{"dnsmasq": {"domain_needed": "1", "dhcp": {"fqdn": "0"}, "regdhcpdomain": "lab.example"}}] and reconf.called
    for field in ("port", "interface", "enable", "dns_port"):
        refused = await _preview(client, host_id, kind="dnsmasq_settings", action="set", fields={field: "1"})
        assert refused.status_code == 422 and refused.json()["detail"]["params"]["field"] == field, field


@pytest.mark.asyncio
async def test_dnsmasq_settings_on_a_firewall_entered_by_name_asks_only_if_dnsmasq_answers_on_53(client, respx_mock):
    host_id = await setup(client, respx_mock, "ds2", base=NAMED)
    respx_mock.get(f"{NAMED}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json=_dnsmasq_get(port="53")))
    change = {"kind": "dnsmasq_settings", "action": "set", "fields": {"strict_order": "1"}}
    assert codes((await _preview(client, host_id, **change)).json()["risks"]) == ["hostname_dns_unclear"]
    respx_mock.get(f"{NAMED}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json=_dnsmasq_get(port="53053")))
    assert (await _preview(client, host_id, **change)).json()["risks"] == []
    respx_mock.get(f"{NAMED}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json=_dnsmasq_get(port="0", enabled="0")))
    assert (await _preview(client, host_id, **change)).json()["risks"] == []
    respx_mock.get(f"{NAMED}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json=_dnsmasq_get(port="53", enabled="0")))
    assert (await _preview(client, host_id, **change)).json()["risks"] == [], "switched off: it answers nothing, whatever its port"


@pytest.mark.asyncio
async def test_a_dnsmasq_that_cannot_be_read_counts_as_answering_dns(monkeypatch):
    """Unreadable: the strict side (the settings kind itself cannot be previewed then, so the read is tried on its own)."""
    from types import SimpleNamespace
    from app.services.opnsense_client import OpnsenseAPIError
    host = SimpleNamespace(base_url=NAMED)

    async def refused(_host):
        raise OpnsenseAPIError("no")
    monkeypatch.setattr(dns.opnsense_client, "dnsmasq_settings", refused)
    assert await dns._dnsmasq_answers_dns(host) is None
    context = await dns.dns_context(None, host, "dhcp_host", "add", None, {"host": "fw-write", "domain": "lab.test"})
    assert context["dnsmasq_dns"] is None
    risks: list = []
    dns.assess_dns("dhcp_host", "add", {}, {"host": "fw-write", "domain": "lab.test"}, context, risks, [], [])
    assert codes(risks) == ["hostname_dns"], "unreadable counts as answering"


# ── hostname_dns on a firewall entered by name (P25) ─────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_hostname_dns_only_when_the_name_is_hit_end_to_end(client, respx_mock):
    host_id = await setup(client, respx_mock, "hn1", base=NAMED)
    _item(respx_mock, "/unbound/settings/get_host_override/d1", "host", {"hostname": "nas", "domain": "lan.example", "server": "192.0.2.5", "rr": {"A": {"value": "A", "selected": 1}}}, base=NAMED)
    _overrides(respx_mock, [{"uuid": "d1", "hostname": "nas", "domain": "lan.example", "enabled": "1", "rr": "A", "isAlias": False, "_children": []}])
    elsewhere = (await _preview(client, host_id, kind="dns_host", action="set", uuid="d1", fields={"server": "192.0.2.6"})).json()
    assert elsewhere["risks"] == [] and elsewhere["requires_acknowledgement"] is False
    hit = (await _preview(client, host_id, kind="dns_host", action="add", fields={"hostname": "fw-write", "domain": "lab.test", "rr": "A", "server": "192.0.2.6"})).json()
    assert codes(hit["risks"]) == ["hostname_dns"] and hit["risks"][0]["params"] == {"host": NAME}
    zone = (await _preview(client, host_id, kind="dns_forward", action="add", fields={"domain": "lab.test", "server": "192.0.2.53"})).json()
    assert codes(zone["risks"]) == ["hostname_dns"]
    unrelated = (await _preview(client, host_id, kind="dns_forward", action="add", fields={"domain": "corp.test", "server": "192.0.2.53"})).json()
    assert unrelated["risks"] == []


@pytest.mark.asyncio
async def test_hostname_dns_for_dnsmasq_on_port_53(client, respx_mock):
    host_id = await setup(client, respx_mock, "hn2", base=NAMED)
    respx_mock.get(f"{NAMED}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json=_dnsmasq_get(port="53")))
    domain = {"kind": "dnsmasq_domain", "action": "add", "fields": {"domain": "lab.test", "ip": "192.0.2.53"}}
    host = {"kind": "dhcp_host", "action": "add", "fields": {"host": "fw-write", "domain": "lab.test", "ip": "192.0.2.50", "hwaddr": "00:00:5e:00:53:01"}}
    assert codes((await _preview(client, host_id, **domain)).json()["risks"]) == ["hostname_dns"]
    assert "hostname_dns" in codes((await _preview(client, host_id, **host)).json()["risks"])
    respx_mock.get(f"{NAMED}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json=_dnsmasq_get(port="53053")))
    assert (await _preview(client, host_id, **domain)).json()["risks"] == []
    assert "hostname_dns" not in codes((await _preview(client, host_id, **host)).json()["risks"])


@pytest.mark.asyncio
async def test_the_ack_must_match_the_precise_risks(client, respx_mock):
    """Q7-03 with the new code: confirming `hostname_dns` for a change that now shows `hostname_dns_unclear` is stale."""
    host_id = await setup(client, respx_mock, "hn3", base=NAMED)
    Unbound(respx_mock, base=NAMED, default="allow", rows=[_acl_row("a1", "all", "allow", "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24")])
    change = {"kind": "dns_acl", "action": "add", "fields": {"name": "x", "action": "allow", "networks": "203.0.113.0/24"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert codes(plan["risks"]) == ["hostname_dns_unclear"]
    stale = await _execute(client, host_id, plan["token"], ack=True, risks=["hostname_dns"], **change)
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "NETWORK_ACK_STALE"
    respx_mock.post(f"{NAMED}/api/unbound/settings/add_acl").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "acl-new"}))
    respx_mock.get(f"{NAMED}/api/unbound/settings/get_acl/acl-new").mock(return_value=httpx.Response(200, json={"acl": {
        "enabled": "1", "name": "x", "action": "allow", "networks": "203.0.113.0/24", "description": ""}}))
    done = await _execute(client, host_id, plan["token"], ack=True, risks=["hostname_dns_unclear"], **change)
    assert done.status_code == 200, done.text


# ══ Opus review of P2-16/P2-17: H1 (cut of a network that has a blocked device), H2 (alias names), M1, lows ═══════════

LAN = ipaddress.ip_network("192.0.2.0/24")


def _rl(*specs):
    return dns.acl_rules([_acl_row(f"r{i}", f"r{i}", action, nets) for i, (action, nets) in enumerate(specs)])


def test_a_network_is_cut_when_it_goes_from_answered_to_blocked_even_with_a_blocked_device_inside():
    one = _rl(("deny", "192.0.2.50/32"))
    assert dns.newly_cut(LAN, "allow", one, "deny", one) is True, "the default flips: the whole net, one device was blocked before"
    assert dns.newly_cut(LAN, "allow", one, "allow", _rl(("deny", "192.0.2.50/32"), ("refuse", "192.0.2.0/24"))) is True, "refuse for the whole /24"
    assert dns.newly_cut(LAN, "allow", [], "refuse", []) is True
    assert dns.newly_cut(LAN, "allow", one, "allow", one) is False, "nothing changed"


def test_a_network_is_cut_when_the_blocked_parts_inside_it_grow():
    one = _rl(("deny", "192.0.2.50/32"))
    assert dns.newly_cut(LAN, "allow", one, "allow", _rl(("deny", "192.0.2.50/32"), ("deny", "192.0.2.60/32"))) is True, "another device"
    assert dns.newly_cut(LAN, "allow", one, "allow", _rl(("deny", "192.0.2.50/31"))) is True, "the same device, a wider part"
    assert dns.newly_cut(LAN, "allow", [], "allow", one) is True, "the first blocked device"
    assert dns.newly_cut(LAN, "allow", one, "allow", _rl(("deny", "192.0.2.50/32"), ("refuse", "192.0.2.50/32"))) is False, "a part that was blocked already"
    assert dns.newly_cut(LAN, "allow", one, "allow", []) is False, "a part that is lifted"
    assert dns.newly_cut(LAN, "allow", one, "allow", _rl(("allow", "192.0.2.50/32"))) is False


def test_a_network_that_did_not_answer_as_a_whole_before_is_not_cut_again():
    assert dns.newly_cut(LAN, "deny", [], "refuse", []) is False
    assert dns.newly_cut(LAN, "deny", _rl(("allow", "192.0.2.0/25")), "deny", _rl(("allow", "192.0.2.0/25"))) is False, "half of it answered and still does"
    assert dns.newly_cut(LAN, "deny", [], "allow", []) is False


@pytest.mark.asyncio
async def test_a_network_with_one_blocked_device_still_reports_the_cut_of_the_whole_network(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac11")
    Unbound(respx_mock, default="allow", rows=[_acl_row("a1", "one-device", "deny", "192.0.2.50/32")])
    flip = (await _preview(client, host_id, kind="unbound_settings", action="set", fields={"acls.default_action": "deny"})).json()
    assert codes(flip["risks"]) == ["dns_acl_cuts_networks"] and "192.0.2.0/24" in flip["risks"][0]["params"]["networks"]
    whole = (await _preview(client, host_id, kind="dns_acl", action="add", fields={"name": "lan-off", "action": "refuse", "networks": "192.0.2.0/24"})).json()
    assert codes(whole["risks"]) == ["dns_acl_cuts_networks"] and whole["risks"][0]["params"]["networks"] == "192.0.2.0/24"
    more = (await _preview(client, host_id, kind="dns_acl", action="add", fields={"name": "second", "action": "deny", "networks": "192.0.2.60/32"})).json()
    assert codes(more["risks"]) == ["dns_acl_cuts_networks"], "a second blocked device cuts one more client"
    same = (await _preview(client, host_id, kind="dns_acl", action="add", fields={"name": "again", "action": "refuse", "networks": "192.0.2.50/32"})).json()
    assert same["risks"] == [], "the device was blocked already"


@pytest.mark.asyncio
async def test_an_explicit_block_of_loopback_is_judged_but_the_default_action_never_counts_for_it(client, respx_mock):
    host_id = await setup(client, respx_mock, "ac12")
    Unbound(respx_mock, default="allow", rows=[])
    flip = (await _preview(client, host_id, kind="unbound_settings", action="set", fields={"acls.default_action": "deny"})).json()
    assert "127.0.0.0/8" not in flip["risks"][0]["params"]["networks"] and "::1/128" not in flip["risks"][0]["params"]["networks"]
    v4 = (await _preview(client, host_id, kind="dns_acl", action="add", fields={"name": "lo", "action": "deny", "networks": "127.0.0.0/8"})).json()
    assert codes(v4["risks"]) == ["dns_acl_cuts_networks"] and v4["risks"][0]["params"]["networks"] == "127.0.0.0/8"
    v6 = (await _preview(client, host_id, kind="dns_acl", action="add", fields={"name": "lo6", "action": "refuse", "networks": "::1/128"})).json()
    assert codes(v6["risks"]) == ["dns_acl_cuts_networks"] and v6["risks"][0]["params"]["networks"] == "::1/128"
    one = (await _preview(client, host_id, kind="dns_acl", action="add", fields={"name": "lo1", "action": "deny", "networks": "127.0.0.1/32"})).json()
    assert codes(one["risks"]) == ["dns_acl_cuts_networks"], "one loopback address is a part of the loopback network"


# ── H2: the alias names of an override ───────────────────────────────────────────────────────────────────────────

GW = {"uuid": "ov1", "enabled": "1", "hostname": "gw", "domain": "lab.test", "rr": "A", "server": "192.0.2.1", "isAlias": False,
      "_children": [{"uuid": "al1", "enabled": "1", "hostname": "fw-write", "domain": "lab.test", "isAlias": True}]}
NAS = {"uuid": "ov2", "enabled": "1", "hostname": "nas", "domain": "lab.test", "rr": "A", "server": "192.0.2.5", "isAlias": False,
       "_children": [{"uuid": "al2", "enabled": "1", "hostname": "files", "domain": "lab.test", "isAlias": True}]}


def _overrides(respx_mock, rows, base=NAMED):
    respx_mock.get(f"{base}/api/unbound/settings/search_host_override/").mock(return_value=httpx.Response(
        200, json={"rows": rows, "total": len(rows), "rowCount": len(rows), "current": 1}))


def _override_node(respx_mock, uuid, row):
    _item(respx_mock, f"/unbound/settings/get_host_override/{uuid}", "host",
          {"hostname": row["hostname"], "domain": row["domain"], "server": row["server"], "rr": {"A": {"value": "A", "selected": 1}},
           "enabled": row["enabled"]}, base=NAMED)


@pytest.mark.parametrize("alias,parent_before,parent_after,hit", [
    ({"hostname": "fw-write", "domain": "lab.test", "enabled": "1"}, {"rr": "A", "enabled": "1"}, {"rr": "A", "enabled": "1", "server": "192.0.2.9"}, True),
    ({"hostname": "fw-write", "domain": "lab.test", "enabled": "1"}, {"rr": "A", "enabled": "1"}, {}, True),                       # delete: the alias goes with it
    ({"hostname": "fw-write", "domain": "lab.test", "enabled": "1"}, {"rr": "A", "enabled": "1"}, {"rr": "A", "enabled": "0"}, True),   # switched off
    ({"hostname": "fw-write", "domain": "lab.test", "enabled": "1"}, {"rr": "A", "enabled": "1"}, {"rr": "MX", "enabled": "1"}, True),   # the old side answered
    ({"hostname": "fw-write", "domain": "lab.test", "enabled": "1"}, {"rr": "MX", "enabled": "1"}, {"rr": "A", "enabled": "1"}, True),   # the override becomes an address record
    ({"hostname": "fw-write", "domain": "lab.test", "enabled": "0"}, {"rr": "A", "enabled": "1"}, {"rr": "A", "enabled": "1"}, False),   # the alias itself is off
    ({"hostname": "files", "domain": "lab.test", "enabled": "1"}, {"rr": "A", "enabled": "1"}, {"rr": "A", "enabled": "1"}, False),      # another name
    ({"hostname": "fw-write", "domain": "lab.test", "enabled": "1"}, {"rr": "MX", "enabled": "1"}, {"rr": "TXT", "enabled": "1"}, False),   # never an address record
    ({"hostname": "fw-write", "domain": "lab.test", "enabled": "1"}, {"rr": "A", "enabled": "0"}, {"rr": "A", "enabled": "0"}, False),   # the override was off already
])
def test_the_alias_names_of_an_override_count_for_the_name_of_the_firewall(alias, parent_before, parent_after, hit):
    assert dns._alias_hit([alias], parent_before, parent_after, NAME) is hit


def test_aliases_that_cannot_be_read_count_as_hit_and_nothing_to_look_at_does_not():
    assert dns._alias_hit(None, {}, {}, NAME) is True
    assert dns._alias_hit([], {"rr": "A"}, {"rr": "A"}, NAME) is False


@pytest.mark.asyncio
async def test_an_override_whose_alias_is_the_name_of_the_firewall_asks_for_the_confirmation(client, respx_mock):
    host_id = await setup(client, respx_mock, "al1", base=NAMED)
    _overrides(respx_mock, [GW, NAS])
    _override_node(respx_mock, "ov1", GW)
    _override_node(respx_mock, "ov2", NAS)
    change = (await _preview(client, host_id, kind="dns_host", action="set", uuid="ov1", fields={"server": "192.0.2.9"})).json()
    assert codes(change["risks"]) == ["hostname_dns"] and change["risks"][0]["params"] == {"host": NAME}
    off = (await _preview(client, host_id, kind="dns_host", action="set", uuid="ov1", fields={"enabled": "0"})).json()
    assert codes(off["risks"]) == ["hostname_dns"]
    gone = (await _preview(client, host_id, kind="dns_host", action="del", uuid="ov1", fields={})).json()
    assert set(codes(gone["risks"])) == {"hostname_dns"} and "dns_host_aliases_deleted" in codes(gone["warnings"])
    other = (await _preview(client, host_id, kind="dns_host", action="set", uuid="ov2", fields={"server": "192.0.2.6"})).json()
    assert other["risks"] == [], "an override whose aliases are other names"


@pytest.mark.asyncio
async def test_a_list_of_overrides_that_cannot_be_read_is_judged_on_the_strict_side(client, respx_mock):
    host_id = await setup(client, respx_mock, "al2", base=NAMED)
    respx_mock.get(f"{NAMED}/api/unbound/settings/search_host_override/").mock(return_value=httpx.Response(500, json={}))
    _override_node(respx_mock, "ov2", NAS)
    plan = (await _preview(client, host_id, kind="dns_host", action="set", uuid="ov2", fields={"server": "192.0.2.6"})).json()
    assert codes(plan["risks"]) == ["hostname_dns"]


@pytest.mark.asyncio
async def test_the_aliases_are_not_read_for_a_firewall_entered_by_address(client, respx_mock, monkeypatch):
    reads: list = []
    original = dns._aliases_of

    async def spy(host, uuid):
        reads.append(uuid)
        return await original(host, uuid)
    monkeypatch.setattr(dns, "_aliases_of", spy)
    node = {"hostname": "gw", "domain": "lab.test", "server": "192.0.2.1", "rr": {"A": {"value": "A", "selected": 1}}, "enabled": "1"}
    by_ip = await setup(client, respx_mock, "al3")
    respx_mock.get(_url("/unbound/settings/search_host_override/")).mock(return_value=httpx.Response(200, json={"rows": [GW]}))
    _item(respx_mock, "/unbound/settings/get_host_override/ov1", "host", node)
    plan = (await _preview(client, by_ip, kind="dns_host", action="set", uuid="ov1", fields={"server": "192.0.2.9"})).json()
    assert plan["risks"] == [] and reads == []
    named = await setup(client, respx_mock, "al3n", base=NAMED)
    _overrides(respx_mock, [GW])
    _item(respx_mock, "/unbound/settings/get_host_override/ov1", "host", node, base=NAMED)
    plan = (await _preview(client, named, kind="dns_host", action="set", uuid="ov1", fields={"server": "192.0.2.9"})).json()
    assert codes(plan["risks"]) == ["hostname_dns"] and reads == ["ov1"]


def test_a_name_without_a_dot_matches_on_the_host_label():
    assert dns.name_hit("dns_host", {}, {"hostname": "fw", "domain": "lab.test", "rr": "A"}, "fw") is True, "the search domain completes it (strict)"
    assert dns.name_hit("dns_host", {}, {"hostname": "other", "domain": "lab.test", "rr": "A"}, "fw") is False
    assert dns.name_hit("dns_host", {}, {"hostname": "fw", "domain": "lab.test", "rr": "A"}, "fw.other.test") is False, "a dotted name still needs its domain"
    assert dns.name_hit("dns_host_alias", {}, {"hostname": "fw", "domain": "lab.test"}, "fw") is True


# ── M1: an empty dnsmasq port is the default 53 ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("port,enabled,answers", [("", "1", True), ("53", "1", True), ("0", "1", False), ("53053", "1", False), ("", "0", False)])
async def test_dnsmasq_answers_dns_on_the_default_port_when_none_is_set(monkeypatch, port, enabled, answers):
    async def settings(_host):
        return _dnsmasq_get(port=port, enabled=enabled)
    monkeypatch.setattr(dns.opnsense_client, "dnsmasq_settings", settings)
    assert await dns._dnsmasq_answers_dns(SimpleNamespace(base_url=NAMED)) is answers


# ── M3: Unbound must still run after an access list or a setting ─────────────────────────────────────────────────

def _status(respx_mock, status, base=MGMT):
    respx_mock.get(f"{base}/api/unbound/service/status").mock(return_value=httpx.Response(200, json={"status": status}))


def _acl_add_mocks(respx_mock):
    respx_mock.post(_url("/unbound/settings/add_acl")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "acl-new"}))
    respx_mock.get(_url("/unbound/settings/get_acl/acl-new")).mock(return_value=httpx.Response(200, json={"acl": {
        "enabled": "1", "name": "guests", "action": {"allow": {"value": "Allow", "selected": 1}, "deny": {"value": "Deny", "selected": 0}},
        "networks": "203.0.113.0/24", "description": "guest wifi"}}))


@pytest.mark.asyncio
@pytest.mark.parametrize("status,verified,mismatches,audit", [
    ("running", True, [], ["started", "applied"]),
    ("stopped", False, ["unbound_not_running"], ["started", "unverified"]),
])
async def test_after_an_access_list_change_unbound_must_still_run(client, respx_mock, status, verified, mismatches, audit):
    host_id = await setup(client, respx_mock, f"ru1{status}")
    Unbound(respx_mock, default="allow", rows=[])
    _acl_add_mocks(respx_mock)
    plan = (await _preview(client, host_id, **ACL_ADD)).json()
    _status(respx_mock, status)
    done = await _execute(client, host_id, plan["token"], **ACL_ADD)
    assert done.status_code == 200 and done.json()["verified"] is verified and done.json()["mismatches"] == mismatches, done.text
    assert [e.status for e in await _audit(host_id)] == audit


@pytest.mark.asyncio
async def test_a_status_that_cannot_be_read_after_the_change_claims_nothing(client, respx_mock):
    host_id = await setup(client, respx_mock, "ru2")
    Unbound(respx_mock, default="allow", rows=[])
    _acl_add_mocks(respx_mock)
    plan = (await _preview(client, host_id, **ACL_ADD)).json()
    respx_mock.get(f"{MGMT}/api/unbound/service/status").mock(return_value=httpx.Response(200, json={}))
    done = await _execute(client, host_id, plan["token"], **ACL_ADD)
    assert done.status_code == 200 and done.json()["verified"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("answer,expected", [({"status": "running"}, True), ({"status": "Running "}, True), ({"status": "stopped"}, False), ({"status": ""}, None), ({}, None), (["x"], None)])
async def test_unbound_running_reads_the_status_word(monkeypatch, answer, expected):
    async def status(_host):
        return answer
    monkeypatch.setattr(dns.opnsense_client, "unbound_service_status", status)
    assert await dns.unbound_running(SimpleNamespace(base_url=MGMT)) is expected


@pytest.mark.asyncio
async def test_unbound_running_is_none_when_the_call_fails(monkeypatch):
    async def refused(_host):
        raise dns.OpnsenseAPIError("no")
    monkeypatch.setattr(dns.opnsense_client, "unbound_service_status", refused)
    assert await dns.unbound_running(SimpleNamespace(base_url=MGMT)) is None


def test_only_the_access_lists_the_settings_and_the_blocklists_are_asked_whether_unbound_runs():
    assert dns.RUNNING_CHECK_KINDS == {"dns_acl", "unbound_settings", "dns_dnsbl"}


# ── M3: names made of DNS labels ─────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text,ok", [
    ("lab.example.test", True), ("*.example.test", True), ("a-b.test", True), ("_dmarc.test", True), ("A1.Test", True), ("a", True),
    ("a..b", False), ("a*b", False), ("**", False), ("*", False), ("*.*.test", False), ("-a.test", False), ("a-.test", False), (".a", False), ("a.", False),
    ("a" * 64 + ".test", False), ("a" * 63 + ".test", True), (".".join(["abcdefghi"] * 28), False),
])
def test_domain_fields_take_proper_dns_labels_only(text, ok):
    if ok:
        dns.validate_dns("unbound_settings", {"general.regdhcpdomain": text})
    else:
        with pytest.raises(Exception) as caught:
            dns.validate_dns("unbound_settings", {"general.regdhcpdomain": text})
        assert getattr(caught.value, "detail", {}).get("code") == "NETWORK_FIELD_INVALID"


def test_domain_lists_use_the_same_rule():
    dns.validate_dns("unbound_settings", {"advanced.privatedomain": "a.example.test, b.example.test"})
    for bad in ("a..b", "a.test,b*c.test", "ok.test,-bad.test"):
        with pytest.raises(Exception):
            dns.validate_dns("unbound_settings", {"advanced.insecuredomain": bad})


# ── the length of a list field ───────────────────────────────────────────────────────────────────────────────────

def test_a_list_field_may_be_longer_than_one_line_but_not_endless():
    default = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fd00::/8,fe80::/10,100.64.0.0/10,127.0.0.0/8,::1/128,fc00::/7,192.0.0.0/24"
    nets = ",".join(f"10.{i}.0.0/16" for i in range(40))
    assert len(nets) > 255
    assert svc.validate_fields("unbound_settings", {"advanced.privateaddress": nets, "advanced.privatedomain": default[:10]})["advanced.privateaddress"] == nets
    assert svc.validate_fields("dns_acl", {"networks": nets})["networks"] == nets
    for kind, key in (("unbound_settings", "advanced.privateaddress"), ("dns_acl", "networks")):
        with pytest.raises(Exception):
            svc.validate_fields(kind, {key: "x" * (svc.LIST_FIELD_CHARS + 1)})
    with pytest.raises(Exception):
        svc.validate_fields("dns_host", {"description": "x" * 256})


@pytest.mark.asyncio
async def test_other_dns_kinds_are_not_asked_whether_unbound_runs(client, respx_mock):
    host_id = await setup(client, respx_mock, "ru3")
    Unbound(respx_mock)
    fields = {"hostname": "host-a", "domain": "example.test", "rr": "A", "server": "192.0.2.10"}
    respx_mock.post(url__regex=r".*/unbound/settings/(add_host_override|addHostOverride)").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "o1"}))
    _item(respx_mock, "/unbound/settings/get_host_override/o1", "host", {**fields, "rr": {"A": {"value": "A", "selected": 1}}, "enabled": "1"})
    plan = (await _preview(client, host_id, kind="dns_host", action="add", fields=fields)).json()
    _status(respx_mock, "stopped")
    done = await _execute(client, host_id, plan["token"], kind="dns_host", action="add", fields=fields)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text


# ══ G4 fix (A M-1): a network that answered only in part (an "allow island") is cut when the island goes ══════════════

def test_an_allow_island_inside_a_blocked_network_is_cut_when_the_rule_goes():
    island = _rl(("allow", "192.0.2.0/26"))
    assert dns.newly_cut(LAN, "deny", island, "deny", []) is True, "the default blocks; the /26 answered through its rule and does not any more"
    assert dns.newly_cut(LAN, "deny", island, "deny", island) is False, "nothing changed"
    assert dns.newly_cut(LAN, "deny", island, "deny", _rl(("refuse", "192.0.2.0/26"))) is True, "the rule switched to refuse"
    assert dns.newly_cut(LAN, "deny", island, "deny", _rl(("allow", "192.0.2.0/25"))) is False, "a wider island still answers every address the old one did"
    assert dns.newly_cut(LAN, "deny", island, "deny", _rl(("allow", "192.0.2.64/26"))) is True, "the island moved: the old addresses are cut"
    assert dns.newly_cut(LAN, "deny", [], "deny", island) is False, "an island that comes only adds answers"
    assert dns.newly_cut(LAN, "refuse", _rl(("allow_snoop", "192.0.2.0/28")), "refuse", []) is True, "any allowing action counts"


def test_an_allow_island_nested_in_a_blocked_part_of_an_allowed_network_is_cut_when_the_rule_goes():
    nested = _rl(("deny", "192.0.2.0/25"), ("allow", "192.0.2.0/27"))
    only_block = _rl(("deny", "192.0.2.0/25"))
    assert dns.newly_cut(LAN, "allow", nested, "allow", only_block) is True, "the /27 was allowed inside the blocked /25"
    assert dns.newly_cut(LAN, "allow", nested, "allow", nested) is False
    assert dns.newly_cut(LAN, "allow", only_block, "allow", nested) is False


def test_a_cell_that_smaller_rules_cover_completely_decides_nothing():
    halves = _rl(("allow", "192.0.2.0/25"), ("allow", "192.0.2.128/25"))
    assert dns.newly_cut(LAN, "allow", [], "deny", halves) is False, "the two halves answer: the /24 as a whole has no address of its own"
    assert dns.newly_cut(LAN, "allow", [], "deny", _rl(("allow", "192.0.2.0/25"))) is True, "the other half is cut"
    assert dns.newly_cut(ipaddress.ip_network("2001:db8::/64"), "allow", [], "deny", _rl(("allow", "2001:db8::/65"), ("allow", "2001:db8:0:0:8000::/65"))) is False
    assert dns.newly_cut(ipaddress.ip_network("2001:db8::/64"), "allow", [], "deny", _rl(("allow", "2001:db8::/65"))) is True


def test_an_acl_list_with_very_many_pieces_is_judged_on_the_strict_side(monkeypatch):
    monkeypatch.setattr(dns, "MAX_RESIDUAL_PIECES", 3)
    holes = _rl(*[("allow", f"192.0.2.{n * 2}/32") for n in range(8)])
    assert dns.newly_cut(LAN, "allow", [], "deny", holes) is True


@pytest.mark.asyncio
async def test_disabling_or_deleting_an_acl_that_allows_only_part_of_a_network_is_a_risk(client, respx_mock):
    host_id = await setup(client, respx_mock, "g4m1")
    Unbound(respx_mock, default="deny", rows=[_acl_row("a1", "mgmt", "allow", "192.0.2.0/26")])
    _item(respx_mock, "/unbound/settings/get_acl/a1", "acl", {"enabled": "1", "name": "mgmt", "action": {"allow": {"value": "Allow", "selected": 1}},
                                                               "networks": "192.0.2.0/26", "description": ""})
    for fields in ({"enabled": "0"}, {"action": "refuse"}):
        plan = (await _preview(client, host_id, kind="dns_acl", action="set", uuid="a1", fields=fields)).json()
        assert codes(plan["risks"]) == ["dns_acl_cuts_networks"] and plan["risks"][0]["params"]["networks"] == "192.0.2.0/24", fields
        assert plan["requires_acknowledgement"] is True
    gone = (await _preview(client, host_id, kind="dns_acl", action="del", uuid="a1", fields={})).json()
    assert codes(gone["risks"]) == ["dns_acl_cuts_networks"] and gone["risks"][0]["params"]["count"] == 1
    narrower = (await _preview(client, host_id, kind="dns_acl", action="set", uuid="a1", fields={"networks": "192.0.2.0/25"})).json()
    assert "dns_acl_cuts_networks" not in codes(narrower["risks"]), "a wider island cuts nobody"
