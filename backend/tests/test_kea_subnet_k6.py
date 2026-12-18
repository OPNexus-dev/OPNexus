"""1.46 K6: the new fields of a Kea subnet: `interface`, the match of a client option (`match_code`, `match_encoding`, `match_data`), `allocator` and the two
options `option_data.v6_only_preferred` (108) and `option_data.v4_dnr`. Names, types and constraints come from KeaDhcpv4.xml 26.7.10 (see kea_subnet_guard);
the answers are shaped like the live `kea/dhcpv4/getSubnet`. The rest of the flow is tested in test_network_changes.py and test_kea_settings.py."""
import copy
import json

import httpx
import pytest

from app.services import kea_subnet_guard as guard, network_change_service as svc
from tests.test_kea_settings import INFO, SELECT, _codes, _param, world  # noqa: F401
from tests.test_network_changes import MGMT, _audit, _backup, _execute, _preview, _setup, opnexus_seen  # noqa: F401
from tests.test_network_settings_kind import Firewall

CHOICE = lambda value, *rest: {k: {"value": k or "-", "selected": 1 if k == value else 0} for k in (value, *rest)}  # noqa: E731
SUBNET_NODE = {
    "subnet": "192.168.77.0/24", "pools": "192.168.77.100-192.168.77.150", "description": "dmz", "option_data_autocollect": "0", "next_server": "",
    "option_data": {"routers": "192.168.77.254", "domain_name_servers": "", "domain_name": "", "ntp_servers": "", "domain_search": "", "time_servers": "", "classless_static_route": "",
                    "static_routes": "", "tftp_server_name": "", "boot_file_name": "", "v6_only_preferred": "", "v4_dnr": ""},
    "interface": CHOICE("", "opt1", "opt2"), "match_code": CHOICE("", "60"), "match_encoding": CHOICE("", "string", "hex"), "match_data": "",
    "allocator": CHOICE("", "iterative", "random", "flq"), "valid_lifetime": "", "match-client-id": "1", "ping_check": "0", "option": {},
}
ROWS = {"rows": [
    {"uuid": "s1", "subnet": "192.168.77.0/24", "pools": "192.168.77.100-192.168.77.150", "description": "dmz", "option_data_autocollect": "0", "interface": ""},
    {"uuid": "s2", "subnet": "192.168.88.0/24", "pools": "192.168.88.100-192.168.88.150", "description": "guest", "option_data_autocollect": "0", "interface": "opt2"},
]}
MATCH = {"match_code": "60", "match_encoding": "string", "match_data": "MSFT 5.0"}


async def _subnet_firewall(client, respx_mock, name, *, served=("opt1", "opt2"), node=SUBNET_NODE, rows=ROWS):
    host_id = await _setup(client, respx_mock, name, **{"/interfaces/overview/interfacesInfo": httpx.Response(200, json=INFO), "/kea/dhcpv4/searchSubnet": httpx.Response(200, json=rows),
                                                        "/kea/dhcpv4/searchReservation": httpx.Response(200, json={"rows": []})})
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/getSubnet/s1").mock(return_value=httpx.Response(200, json={"subnet4": copy.deepcopy(node)}))
    fw = Firewall(respx_mock, extra={"enabled": "1", "interfaces": SELECT(*served)})
    return host_id, fw


async def _plan(client, host_id, **fields) -> dict:
    resp = await _preview(client, host_id, kind="kea_subnet", action="set", uuid="s1", fields=fields)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _refused(client, host_id, **fields):
    resp = await _preview(client, host_id, kind="kea_subnet", action="set", uuid="s1", fields=fields)
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID", resp.text
    return resp.json()["detail"]["params"]["field"]


def test_the_seven_new_fields_are_part_of_the_whitelist_and_the_ddns_ones_still_are_not():
    assert guard.FIELDS <= svc.FIELDS["kea_subnet"] and len(guard.FIELDS) == 7
    assert not {f for f in svc.FIELDS["kea_subnet"] if "ddns" in f}


# ── values ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("fields,named", [
    ({"allocator": "fastest"}, "allocator"), ({"allocator": "FLQ"}, "allocator"),
    ({"option_data.v6_only_preferred": "299"}, "option_data.v6_only_preferred"), ({"option_data.v6_only_preferred": "abc"}, "option_data.v6_only_preferred"),
    ({"option_data.v6_only_preferred": "-300"}, "option_data.v6_only_preferred"), ({"option_data.v6_only_preferred": "4294967296"}, "option_data.v6_only_preferred"),
    ({"interface": "nope", **MATCH}, "interface"),
    # the constraints of the model: an interface or data needs the option number, an option number needs data, data needs the type
    ({"interface": "opt1"}, "match_code"), ({"match_data": "x", "match_encoding": "string"}, "match_code"),
    ({"match_code": "60", "match_encoding": "string"}, "match_data"), ({"match_code": "60"}, "match_data"),
    ({"match_code": "60", "match_data": "x"}, "match_encoding"),
])
async def test_a_wrong_or_incomplete_value_is_a_422_with_the_field_name_and_nothing_is_written(client, respx_mock, world, fields, named):
    host_id, fw = await _subnet_firewall(client, respx_mock, "fw-s6a")
    assert await _refused(client, host_id, **fields) == named
    assert not fw.set.called and not fw.backup.called and await _audit(host_id) == []


# ── live test A, F1: Kea reads the DNR text when it LOADS its configuration; a wrong one stopped kea-dhcp4 for every subnet ────────────────────────

GOOD_DNR = ["100, dns.example.test., 192.0.2.53", "100,dns.example.test", "200, resolver.example.", "1, a.test., 192.0.2.1 192.0.2.2", "0, a.test.", "65535, a.test",
            "10, dot1.example.org., 10.0.2.3 10.3.4.5, alpn=dot\\,doq | 20, dot2.example.org., 10.0.2.3 10.3.4.5, alpn=dot",       # the examples of Kea's own source
            "100, dot1.example.org., 10.0.3.4 10.1.5.6, alpn=dot\\,doq\\,h2\\,h3 port=8530 dohpath=/q{?dns}", "100, a.test., 192.0.2.1, alpn=dot port=853"]
BAD_DNR = ["1 dns.example.test 192.0.2.53",            # the live failure: blanks instead of commas
           "100", "dns.example.test.", "100,", ",dns.example.test", "abc, dns.example.test.", "-1, dns.example.test.", "65536, dns.example.test.", "1.5, a.test",
           "100, dns example.test., 192.0.2.1", "100, a..test", "100, .a.test", "100, -", "100, " + "a" * 64 + ".test", "100, a.test., ",
           "100, a.test., 2001:db8::1", "100, a.test., 192.0.2.999", "100, a.test., 192.0.2.1/24", "100, a.test., 192.0.2.1, 192.0.2.2", "100, a.test., name",
           "100, a.test., 192.0.2.1, alpn=h2", "100, a.test., 192.0.2.1, alpn=nonsense", "100, a.test., 192.0.2.1, ipv4hint=192.0.2.1", "100, a.test., 192.0.2.1, port=99999",
           "100, a.test., 192.0.2.1, port=853 port=854", "100, a.test., 192.0.2.1, alpn=dot=x", "100, a.test., 192.0.2.1, 5 x 4 y", "100, a.test., 192.0.2.1, alpn=dot, x",
           "100, a.test | 200", "|", " ", '100, a.test."', "100, a.test.\n200, b.test"]


@pytest.mark.parametrize("text", GOOD_DNR)
def test_a_dnr_text_that_kea_can_read_passes(text):
    assert guard.dnr_ok(text), text


@pytest.mark.parametrize("text", BAD_DNR)
def test_a_dnr_text_that_kea_cannot_read_does_not_pass(text):
    assert not guard.dnr_ok(text), text


def test_kea_splits_like_its_own_tokens_function():
    """The port of ``isc::util::str::tokens``: empty tokens dropped, a backslash keeps the next delimiter (or backslash) in the token."""
    assert guard._tokens("a,,b, c", ",") == ["a", "b", " c"]
    assert guard._tokens("alpn=dot\\,doq,x", ",", escape=True) == ["alpn=dot,doq", "x"]
    assert guard._tokens("alpn=dot\\,doq,x", ",") == ["alpn=dot\\", "doq", "x"], "without escaping a backslash is an ordinary character"
    assert guard._tokens("a\\\\,b", ",", escape=True) == ["a\\", "b"] and guard._tokens("a\\x", ",", escape=True) == ["a\\x"]
    assert guard._tokens("a\\", ",", escape=True) == ["a\\"] and guard._tokens(" | ", "|", escape=True) == [" ", " "]


@pytest.mark.asyncio
@pytest.mark.parametrize("text", ["1 dns.example.test 192.0.2.53", "100", "100, a.test., 2001:db8::1", "100, a.test., 192.0.2.1, alpn=h2"])
async def test_a_dnr_text_kea_cannot_read_is_refused_with_the_format_and_an_example_and_nothing_is_written(client, respx_mock, world, text):
    host_id, fw = await _subnet_firewall(client, respx_mock, "fw-s6dnr")
    resp = await _preview(client, host_id, kind="kea_subnet", action="set", uuid="s1", fields={"option_data.v4_dnr": text})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "KEA_DNR_INVALID", resp.text
    assert resp.json()["detail"]["params"] == {"field": "option_data.v4_dnr", "example": "100, dns.example.test., 192.0.2.53"}
    assert not fw.set.called and not fw.backup.called and await _audit(host_id) == []
    # an add is judged the same way, a change that does not touch the field is not stopped for an old text
    added = await _preview(client, host_id, kind="kea_subnet", action="add", fields={"subnet": "192.168.99.0/24", "pools": "192.168.99.10-192.168.99.20", "option_data.v4_dnr": text})
    assert added.status_code == 422 and added.json()["detail"]["code"] == "KEA_DNR_INVALID"


@pytest.mark.asyncio
async def test_an_unrelated_edit_of_a_subnet_that_holds_an_old_wrong_dnr_text_is_not_refused(client, respx_mock, world):
    node = {**SUBNET_NODE, "option_data": {**SUBNET_NODE["option_data"], "v4_dnr": "1 dns.example.test 192.0.2.53"}}
    host_id, _ = await _subnet_firewall(client, respx_mock, "fw-s6dnr2", node=node)
    assert (await _plan(client, host_id, description="renamed"))["can_execute"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("fields,named", [
    ({"valid_lifetime": "4294967296"}, "valid_lifetime"), ({"valid_lifetime": "99999999999"}, "valid_lifetime"), ({"valid_lifetime": "1e3"}, "valid_lifetime"),
    ({"option_data.static_routes": "2001:db8::/48, 2001:db8::1"}, "option_data.static_routes"), ({"option_data.static_routes": "192.0.2.0, 2001:db8::1"}, "option_data.static_routes"),
    ({"option_data.static_routes": "192.0.2.0"}, "option_data.static_routes"), ({"option_data.static_routes": "192.0.2.0/24, 192.0.2.1"}, "option_data.static_routes"),
])
async def test_a_lease_time_beyond_32_bits_and_an_ipv6_static_route_are_refused_because_kea_cannot_load_them(client, respx_mock, world, fields, named):
    host_id, fw = await _subnet_firewall(client, respx_mock, "fw-s6lt")
    assert await _refused(client, host_id, **fields) == named
    assert not fw.set.called


@pytest.mark.parametrize("fields,ok", [({"option_data.static_routes": "192.0.2.0, 192.0.2.1,198.51.100.0,192.0.2.1"}, True), ({"option_data.static_routes": "2001:db8::1, 2001:db8::2"}, False),
                                       ({"option_data.static_routes": ""}, True), ({"hostname": "x"}, True)])
def test_a_reservation_has_the_same_static_route_rule(fields, ok):
    from app.services import network_kinds_dhcp as kinds
    base = {"hw_address": "00:11:22:33:44:55", "ip_address": "192.0.2.5", "subnet": "x"}
    net = type("N", (), {"kea_subnets": []})()
    if ok:
        kinds.validate_kea("kea_reservation", "add", {**base, **fields}, net, None)
    else:
        with pytest.raises(Exception) as caught:
            kinds.validate_kea("kea_reservation", "add", {**base, **fields}, net, None)
        assert caught.value.detail["params"]["field"] == "option_data.static_routes"


@pytest.mark.asyncio
@pytest.mark.parametrize("fields", [
    {"allocator": "iterative"}, {"allocator": "random"}, {"allocator": "flq"}, {"allocator": ""},
    {"option_data.v6_only_preferred": "300"}, {"option_data.v6_only_preferred": "4294967295"}, {"option_data.v6_only_preferred": ""},
    {"option_data.v4_dnr": "100, dns.example.test., 192.0.2.53"}, {"option_data.v4_dnr": ""}, {"valid_lifetime": "7200"}, {"valid_lifetime": "4294967295"},
    {"option_data.static_routes": "192.0.2.0, 192.0.2.1"},
    MATCH, {"interface": "opt1", **MATCH}, {"description": "unrelated edit"},
])
async def test_a_right_value_is_accepted(client, respx_mock, world, fields):
    host_id, _ = await _subnet_firewall(client, respx_mock, "fw-s6b")
    resp = await _preview(client, host_id, kind="kea_subnet", action="set", uuid="s1", fields=fields)
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_an_unrelated_edit_of_a_subnet_that_is_already_odd_is_not_refused(client, respx_mock, world):
    """The firewall holds an interface without a match (an older configuration): a description change must not be stopped for it."""
    node = {**SUBNET_NODE, "interface": CHOICE("opt1", "", "opt2")}
    host_id, _ = await _subnet_firewall(client, respx_mock, "fw-s6c", node=node)
    plan = await _plan(client, host_id, description="renamed")
    assert plan["can_execute"] is True and not {"kea_subnet_interface_not_served", "kea_subnet_match_restricts"} & set(_codes(plan["blocks"]) + _codes(plan["risks"]))


# ── verdicts ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_interface_that_kea_does_not_serve_is_blocked(client, respx_mock, world):
    host_id, fw = await _subnet_firewall(client, respx_mock, "fw-s6d", served=("opt2",))
    fields = {"interface": "opt1", **MATCH}
    plan = await _plan(client, host_id, **fields)
    assert plan["blocks"] == [{"code": "kea_subnet_interface_not_served", "params": {"interface": "opt1"}}] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], ack=True, kind="kea_subnet", action="set", uuid="s1", fields=fields)
    assert refused.status_code == 409 and "kea_subnet_interface_not_served" in refused.json()["detail"]["params"]["reasons"]
    assert not fw.backup.called


@pytest.mark.asyncio
async def test_an_interface_that_kea_serves_is_not_blocked(client, respx_mock, world):
    host_id, _ = await _subnet_firewall(client, respx_mock, "fw-s6d2", served=("opt1",))
    assert (await _plan(client, host_id, interface="opt1", **MATCH))["blocks"] == []


@pytest.mark.asyncio
async def test_an_interface_without_a_network_of_the_subnet_is_a_warning_not_a_block(client, respx_mock, world):
    host_id, _ = await _subnet_firewall(client, respx_mock, "fw-s6e")
    plan = await _plan(client, host_id, interface="opt2", **MATCH)       # the subnet is 192.168.77.0/24, opt2 is 192.168.88.1/24
    assert plan["blocks"] == [] and _param(plan, "warnings", "kea_subnet_interface_net_mismatch") == {"interface": "opt2"}
    fitting = await _plan(client, host_id, interface="opt1", **MATCH)    # opt1 is 192.168.77.1/24
    assert "kea_subnet_interface_net_mismatch" not in _codes(fitting["warnings"])


@pytest.mark.asyncio
async def test_a_second_subnet_on_the_same_interface_is_a_warning_about_the_shared_network(client, respx_mock, world):
    host_id, _ = await _subnet_firewall(client, respx_mock, "fw-s6f")
    plan = await _plan(client, host_id, interface="opt2", **MATCH)       # s2 is bound to opt2 already
    assert _param(plan, "warnings", "kea_subnet_shared_network") == {"interface": "opt2", "count": 1}
    alone = await _plan(client, host_id, interface="opt1", **MATCH)
    assert "kea_subnet_shared_network" not in _codes(alone["warnings"])


@pytest.mark.asyncio
async def test_a_match_is_a_risk_that_names_the_option_and_needs_the_confirmation(client, respx_mock, world):
    host_id, fw = await _subnet_firewall(client, respx_mock, "fw-s6g")
    plan = await _plan(client, host_id, **MATCH)
    assert _param(plan, "risks", "kea_subnet_match_restricts") == {"option": "60"} and plan["requires_acknowledgement"] is True
    change = {"kind": "kea_subnet", "action": "set", "uuid": "s1", "fields": MATCH}
    refused = await _execute(client, host_id, plan["token"], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not fw.backup.called
    assert "kea_subnet_match_restricts" not in _codes((await _plan(client, host_id, description="x"))["risks"])


@pytest.mark.asyncio
async def test_option_108_is_a_risk_with_the_seconds_and_option_dnr_is_none(client, respx_mock, world):
    host_id, _ = await _subnet_firewall(client, respx_mock, "fw-s6h")
    plan = await _plan(client, host_id, **{"option_data.v6_only_preferred": "1800"})
    assert _param(plan, "risks", "kea_v6_only_preferred") == {"seconds": "1800"}
    assert _codes((await _plan(client, host_id, **{"option_data.v4_dnr": "100, dns.example.test."}))["risks"]) == []


@pytest.mark.asyncio
async def test_the_free_lease_queue_is_a_warning_and_the_other_allocators_are_not(client, respx_mock, world):
    host_id, _ = await _subnet_firewall(client, respx_mock, "fw-s6i")
    assert _codes((await _plan(client, host_id, allocator="flq"))["warnings"]).count("kea_allocator_flq") == 1
    for allocator in ("iterative", "random"):
        assert "kea_allocator_flq" not in _codes((await _plan(client, host_id, allocator=allocator))["warnings"])


@pytest.mark.asyncio
async def test_the_fields_are_written_with_the_edit_and_audited(client, respx_mock, world):
    host_id, fw = await _subnet_firewall(client, respx_mock, "fw-s6j")
    node = copy.deepcopy(SUBNET_NODE)                      # the firewall keeps what was posted, so the read-back after the apply confirms it

    def save(request):
        sent = json.loads(request.content)["subnet4"]
        node["allocator"] = CHOICE(sent["allocator"], "iterative", "random", "flq")
        node["option_data"]["v6_only_preferred"] = sent["option_data"]["v6_only_preferred"]
        return httpx.Response(200, json={"result": "saved"})

    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/getSubnet/s1").mock(side_effect=lambda request: httpx.Response(200, json={"subnet4": copy.deepcopy(node)}))
    posted = respx_mock.post(f"{MGMT}/api/kea/dhcpv4/setSubnet/s1").mock(side_effect=save)
    fields = {"allocator": "random", "option_data.v6_only_preferred": "600"}
    change = {"kind": "kea_subnet", "action": "set", "uuid": "s1", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], ack=True, risks=["kea_v6_only_preferred"], **change)
    assert done.status_code == 200, done.text
    body = json.loads(posted.calls.last.request.content)
    assert body["subnet4"]["allocator"] == "random" and body["subnet4"]["option_data"]["v6_only_preferred"] == "600"
    assert any(e.action == "kea_subnet.set" and e.status == "applied" for e in await _audit(host_id))


def test_the_assessment_is_pure():
    def run(action, before, after, ctx=None):
        risks, warnings, blocks = [], [], []
        guard.assess(action, before, after, ctx, risks, warnings, blocks)
        return _codes(risks), _codes(warnings), _codes(blocks)
    assert run("del", {}, {"interface": "opt1", **MATCH}, {"served": []}) == ([], [], [])
    assert run("set", {}, {}) == ([], [], [])
    assert run("set", {}, {"interface": "opt1"}, {"served": None}) == ([], [], []), "no verdict when the served interfaces cannot be read"
    assert run("set", {"interface": "opt1"}, {"interface": "opt1"}, {"served": []}) == ([], [], []), "an interface that was there already is not judged again"
    assert run("add", {}, {"interface": "opt1"}, {"served": ["opt2"]})[2] == ["kea_subnet_interface_not_served"]
