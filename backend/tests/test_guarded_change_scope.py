"""Plugin 0.1.38 scope: OPNexus checks change type/operation, probe kinds and address family against the plugin's own
`info` answer before an operation starts. Fields an older plugin does not send are not checked."""
from app.services.guarded_change.fwapi import scope_problems

SCOPE = {"family": ["inet", "inet6"], "probe_kinds": ["dns_udp", "dns_tcp", "tcp", "icmp", "udp"],
         "change_types": {"rule": {"ops": ["add", "set", "delete"]}, "route": {"ops": ["add", "set", "delete"]},
                          "changeset": {"ops": ["apply"]}}}
PROFILE = {"test_ip": "198.18.102.199", "probes": [{"kind": "tcp"}, {"kind": "dns"}]}


def cap(**scope):
    return {"plugin_version": "0.1.38", "scope": {**SCOPE, **scope}}


def test_everything_known_is_fine():
    assert scope_problems(cap(), {"op": "add", "rule": {}}, PROFILE) == []
    assert scope_problems(cap(), {"type": "changeset", "op": "apply", "parts": [{"op": "add"}, {"type": "route", "op": "set"}]},
                          PROFILE) == []


def test_unknown_type_also_inside_a_change_set():
    p = scope_problems(cap(), {"type": "changeset", "op": "apply", "parts": [{"op": "add"}, {"type": "vlan_interface", "op": "add"}]},
                       PROFILE)
    assert p == ["Plugin 0.1.38 kennt die Änderungsart vlan_interface nicht (Plugin aktualisieren)"]


def test_unknown_operation_of_a_known_type():
    c = cap(change_types={"rule": {"ops": ["add", "set"]}})
    assert scope_problems(c, {"op": "delete", "uuid": "x"}, PROFILE) == ["Plugin 0.1.38 kann bei der Änderungsart rule kein delete (Plugin aktualisieren)"]


def test_probe_kinds_and_dns_mapping():
    c = cap(probe_kinds=["dns_udp", "dns_tcp", "tcp"])
    prof = {"test_ip": "198.18.102.199", "probes": [{"kind": "dns"}, {"kind": "icmp"}, {"kind": "icmp"}, {"kind": "udp"}]}
    assert scope_problems(c, {"op": "add"}, prof) == ["Plugin 0.1.38 kann Proben der Art icmp nicht (Plugin aktualisieren)",
                                                      "Plugin 0.1.38 kann Proben der Art udp nicht (Plugin aktualisieren)"]


def test_ipv6_needs_inet6():
    prof = {"test_ip": "2001:db8:5c:10::199", "probes": [{"kind": "tcp"}]}
    assert scope_problems(cap(family=["inet"]), {"op": "add"}, prof) == ["Plugin 0.1.38 kann noch nicht mit IPv6 testen (Plugin aktualisieren)"]
    assert scope_problems(cap(), {"op": "add"}, prof) == []


def test_an_older_plugin_without_scope_fields_is_not_checked_here():
    assert scope_problems({"plugin_version": "0.1.10"}, {"type": "vip", "op": "add"}, {"test_ip": "fd00::1", "probes": [{"kind": "udp"}]}) == []
    assert scope_problems({"plugin_version": "0.1.12", "scope": {"family": ["inet"]}}, {"type": "vip", "op": "add"},
                          {"test_ip": "198.18.102.1", "probes": [{"kind": "udp"}]}) == []


async def test_source_interfaces_come_from_the_plugin_and_an_older_plugin_says_so(client, respx_mock):
    import httpx
    from tests.test_guarded_change import make_host
    host = await make_host()
    iface = {"name": "lan", "device": "vtnet1_vlan10", "descr": "LAN", "inet": "198.18.102.7/24", "inet6": None, "usable": True, "why": None}
    route = respx_mock.get("https://fw1.test/api/guardedchange/service/objects").mock(
        return_value=httpx.Response(200, json={"status": "ok", "wireguard": {}, "interfaces": [iface]}))
    r = await client.get(f"/api/guarded-change/hosts/{host.id}/interfaces")
    assert r.status_code == 200 and r.json() == {"interfaces": [iface], "supported": True}
    route.mock(return_value=httpx.Response(200, json={"status": "ok", "wireguard": {}}))   # plugin before 0.1.39
    assert (await client.get(f"/api/guarded-change/hosts/{host.id}/interfaces")).json() == {"interfaces": None, "supported": False}
