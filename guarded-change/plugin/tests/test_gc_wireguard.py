"""0.1.21 (Beta 2.2): change type "wireguard_peer" - device view without secrets, scope, routes, catalogue."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_guard as G  # noqa: E402
import gc_type_wireguard as WG  # noqa: E402
import gc_types as T  # noqa: E402

BH = "aIlipy2tqqSj3fvzvhb2lzAKJdtswDxnEO1eEN83VGc="     # real lab keys of test-fw-6 / build host (public halves)
FW = "UM2eTGxhTW/FhHJoESg8DtXCpUyraAz2FatyZf8+qGU="
OTHER = "x" * 43 + "="
INST = "35725d05-a56c-4401-97bb-eee1003a8c69"
PEER = "3374bad7-9546-494e-b84d-d1fd329a05b2"
# real `wg show wg0 <what>` output of test-fw-6 with the lab peer (allowed-ips in wg's order)
WGOUT = {"peers": f"{BH}\n", "allowed-ips": f"{BH}\t198.18.6.0/24 198.18.206.2/32\n",
      "endpoints": f"{BH}\t198.18.110.61:51821\n", "latest-handshakes": f"{BH}\t1796708678\n",
      "persistent-keepalive": f"{BH}\t5\n"}
NETSTAT = """Routing tables

Internet:
Destination        Gateway            Flags         Netif Expire
default            198.18.110.1        UGS          vtnet0
198.18.110.0/24     link#1             U            vtnet0
198.18.206.0/24      link#10            U               wg0
198.18.206.1         link#3             UHS             lo0
198.18.206.2         link#10            UHS             wg0
198.18.6.0/24      link#10            US              wg0
"""
STATES = "all tcp 198.18.110.69:443 <- 198.18.110.34:50000       ESTABLISHED:ESTABLISHED\n"
INSTANCES = {INST: {"name": "SCLAB_WG", "enabled": "1", "device": "wg0", "port": "51820", "tunneladdress": "198.18.206.1/24",
                    "disableroutes": "0", "carp_depend_on": "", "pubkey": FW, "peers": [PEER]}}
PEERS = {PEER: {"enabled": "1", "name": "SCLAB_BH", "pubkey": BH, "tunneladdress": "198.18.206.2/32,198.18.6.0/24",
                "serveraddress": "198.18.110.61", "serverport": "51821", "keepalive": "5", "instance": INST, "psk_set": "0"}}


class _R:
    def __init__(self, out, rc=0):
        self.stdout, self.returncode = out, rc


def _sh(*a, **k):
    if a[0] == "/usr/bin/wg":
        return _R(WGOUT.get(a[3], "") if a[2] == "wg0" else "", 0 if a[2] == "wg0" else 1)
    if a[0] == "/sbin/ifconfig":
        return _R("", 0 if a[1] == "wg0" else 1)
    if "netstat" in a[0]:
        return _R(NETSTAT)
    if "pfctl" in a[0]:
        return _R(STATES)
    return _R("")


@pytest.fixture
def fw(monkeypatch):
    monkeypatch.setattr(WG.C, "sh", _sh)
    monkeypatch.setattr(WG.RT.C, "sh", _sh)
    monkeypatch.setattr(WG.SH, "context", lambda: {"networks": {"vtnet0": "198.18.110.0/24", "vtnet1_vlan10": "198.18.102.0/24",
                                                                "wg0": "198.18.206.0/24"}, "groups": {}, "known_ifaces": set()})
    monkeypatch.setattr(WG, "php", lambda *a: {"get": lambda: {"peer": PEERS.get(a[1])},
                                               "instances": lambda: {"instances": INSTANCES},
                                               "general": lambda: {"enabled": "1"}}[a[0]]())


def test_the_device_view_reads_no_secrets(fw):
    v = WG.wg_show("wg0")
    assert v == {BH: {"allowed_ips": ["198.18.206.2/32", "198.18.6.0/24"], "endpoint": "198.18.110.61:51821",
                      "handshake": 1796708678, "keepalive": "5"}}
    assert WG.wg_show("wg9") is None
    src = open(WG.__file__).read()
    assert '"dump"' not in src.replace('never `dump`', '')       # `wg show dump` prints private and pre-shared keys


def test_device_and_routes_match_the_peer(fw):
    want = WG.expected_device(PEERS[PEER], INSTANCES[INST])
    assert want == {"allowed_ips": ["198.18.206.2/32", "198.18.6.0/24"], "endpoint": "198.18.110.61:51821", "keepalive": "5"}
    assert WG.device_matches("wg0", BH, want)
    assert not WG.device_matches("wg0", BH, dict(want, endpoint="198.18.110.61:51999"))
    assert not WG.device_matches("wg0", BH, None) and WG.device_matches("wg0", OTHER, None)
    assert WG.expected_device(dict(PEERS[PEER], enabled="0"), INSTANCES[INST]) is None
    import ipaddress
    nets = [ipaddress.ip_network("198.18.206.2/32"), ipaddress.ip_network("198.18.6.0/24")]
    assert WG.kernel_routes_match(nets, INSTANCES[INST], True)
    assert not WG.kernel_routes_match(nets, INSTANCES[INST], False)
    assert WG.kernel_routes_match([ipaddress.ip_network("198.18.7.0/24")], INSTANCES[INST], False)
    assert WG.kernel_routes_match(nets, dict(INSTANCES[INST], disableroutes="1"), False)   # routes not WireGuard's job


def test_a_lab_peer_is_in_scope(fw):
    new = {"enabled": "1", "pubkey": OTHER, "tunneladdress": "198.18.206.3/32,198.18.7.0/24", "serveraddress": "", "keepalive": ""}
    WG.WireguardPeerType()._scope(new, INST, INSTANCES, "1", None)


@pytest.mark.parametrize("peer, general, why", [
    ({"pubkey": OTHER, "tunneladdress": "0.0.0.0/0"}, "1", "default route through the tunnel"),
    ({"pubkey": OTHER, "tunneladdress": "198.18.100.0/22"}, "1", "connected network 198.18.102.0/24"),
    ({"pubkey": OTHER, "tunneladdress": "198.18.110.32/28"}, "1", "connected network"),
    ({"pubkey": OTHER, "tunneladdress": "198.18.9.0/24"}, "0", "WireGuard is disabled"),
    ({"pubkey": FW, "tunneladdress": "198.18.9.0/24"}, "1", "instance's own key"),
    ({"pubkey": BH, "tunneladdress": "198.18.9.0/24"}, "1", "already has this public key")])
def test_out_of_scope_peers_are_refused(fw, peer, general, why):
    with pytest.raises(T.Refused) as e:
        WG.WireguardPeerType()._scope(dict(peer, enabled="1"), INST, INSTANCES, general, None)
    assert why in e.value.detail, (peer, e.value.detail)


def test_an_instance_that_carries_the_management_connection_needs_the_acknowledgement(fw, monkeypatch):
    PEERS[PEER]["tunneladdress"] = "198.18.206.2/32,198.18.110.34/32"         # OPNexus reached through this tunnel
    try:
        mgmt = WG.WireguardPeerType()._scope({"enabled": "1", "pubkey": OTHER, "tunneladdress": "198.18.9.0/24"},
                                             INST, INSTANCES, "1", None)
        assert mgmt == ["instance SCLAB_WG carries the active management connection from 198.18.110.34 (peer SCLAB_BH)"]
        with pytest.raises(T.Refused) as e:                         # 0.1.23: without the acknowledgement
            T.management_gate({}, mgmt)
        assert e.value.code == "management_path"
    finally:
        PEERS[PEER]["tunneladdress"] = "198.18.206.2/32,198.18.6.0/24"


def test_missing_or_carp_instances_are_refused(fw):
    for inst, why in ((dict(INSTANCES[INST], enabled="0"), "is disabled"), (dict(INSTANCES[INST], carp_depend_on="x"), "CARP"),
                      (dict(INSTANCES[INST], device="wg7"), "does not exist")):
        with pytest.raises(T.Refused) as e:
            WG.WireguardPeerType()._scope({"enabled": "1", "pubkey": OTHER, "tunneladdress": "198.18.9.0/24"},
                                          INST, {INST: inst}, "1", None)
        assert why in e.value.detail
    with pytest.raises(T.Refused):
        WG.WireguardPeerType()._scope({"enabled": "1", "pubkey": OTHER, "tunneladdress": "198.18.9.0/24"},
                                      "99999999-2222-4333-8444-555555555555", INSTANCES, "1", None)


def test_deleting_a_peer_with_a_preshared_key_is_refused(fw, monkeypatch):
    PEERS[PEER]["psk_set"] = "1"
    try:
        with pytest.raises(T.Refused) as e:
            WG.WireguardPeerType().arm({}, {"op": "delete", "uuid": PEER, "peer": {}}, "vtnet1_vlan10")
        assert "pre-shared key" in e.value.detail
    finally:
        PEERS[PEER]["psk_set"] = "0"


def test_arm_records_what_the_device_must_show(fw):
    d = {}
    out = WG.WireguardPeerType().arm(d, {"op": "set", "uuid": PEER, "peer": {"serverport": "51999"}}, "vtnet1_vlan10")
    e = out["effect_expected"]
    assert e["device"] == "wg0" and e["pubkey"] == BH and e["handshake_required"]
    assert e["device_peer"]["endpoint"] == "198.18.110.61:51999" and e["pre_device_peer"]["endpoint"] == "198.18.110.61:51821"
    assert "pubkey" not in out["instances_at_arm"][INST]
    with pytest.raises(T.Refused) as r:
        WG.WireguardPeerType().arm(d, {"op": "set", "uuid": PEER, "peer": {"name": "renamed"}}, "vtnet1_vlan10")
    assert r.value.code == "no_change"                                        # the name is a label only


SPEC = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "token_sha256": "a" * 64, "window_s": 120, "iface": "vtnet1_vlan10",
        "test_ip": "198.18.102.199", "coverage_fingerprint": "b" * 64}


def test_the_peer_change_is_validated():
    ok = {"name": "BRANCH1", "pubkey": BH, "tunneladdress": "198.18.206.2/32", "instance": INST}
    G.validate_spec(dict(SPEC, change={"type": "wireguard_peer", "op": "add", "peer": ok}))
    G.validate_spec(dict(SPEC, change={"type": "wireguard_peer", "op": "set", "uuid": PEER, "peer": {"serverport": "51999"}}))
    G.validate_spec(dict(SPEC, change={"type": "wireguard_peer", "op": "delete", "uuid": PEER}))
    for bad in ({"op": "add", "peer": dict(ok, pubkey="nope")},
                {"op": "add", "peer": {k: v for k, v in ok.items() if k != "instance"}},
                {"op": "add", "peer": dict(ok, tunneladdress="2001:db8::/64")},
                {"op": "add", "peer": dict(ok, tunneladdress="198.18.206.2")},
                {"op": "add", "peer": dict(ok, serveraddress="vpn.example.com")},
                {"op": "add", "peer": dict(ok, keepalive="0")},
                {"op": "add", "peer": dict(ok, psk="secret")},
                {"op": "set", "uuid": PEER, "peer": {"instance": INST}},
                {"op": "delete", "uuid": PEER, "peer": {"enabled": "0"}}):
        with pytest.raises(T.Refused):
            G.validate_spec(dict(SPEC, change=dict(bad, type="wireguard_peer")))


def test_the_wireguard_type_is_in_the_catalogue():
    assert T.catalogue()["wireguard_peer"] == {"ops": ["add", "set", "delete"], "version": 1}


def test_wireguard_devices_are_captured_by_the_probe():
    import gc_probe as P
    assert not P.SKIP_CAPTURE.match("wg0") and P.SKIP_CAPTURE.match("pflog0")


def test_a_kept_session_is_renewed_once_so_the_handshake_proves_the_new_values(fw, monkeypatch):
    """Acceptance WG2: `wg syncconf` keeps the session of an unchanged key - no handshake would follow a new endpoint.
    after_write renews the session once (runtime only) and then waits for the handshake."""
    calls, hs = [], {"v": 0}
    monkeypatch.setattr(WG.WireguardPeerType, "_apply_and_wait", lambda *a, **k: True)
    monkeypatch.setattr(WG.WireguardPeerType, "_handshake_after", lambda self, d, since, wait: hs["v"])
    monkeypatch.setattr(WG.os.path, "exists", lambda p: p == "/usr/local/etc/wireguard/wg0.conf")

    def sh(*a, **k):
        if a[0] == "/usr/bin/wg" and a[1] in ("set", "syncconf"):
            calls.append(a[1:])
            hs["v"] = 1796711300 if a[1] == "syncconf" else 0
            return _R("")
        return _sh(*a, **k)
    monkeypatch.setattr(WG.C, "sh", sh)
    e = {"device": "wg0", "pubkey": BH, "pre_pubkey": BH, "device_peer": {}, "post_networks": [], "pre_networks": [],
         "handshake_required": True}
    aw = WG.WireguardPeerType().after_write({"effect_expected": e, "write_t": 1796711290}, {})
    assert calls == [("set", "wg0", "peer", BH, "remove"), ("syncconf", "wg0", "/usr/local/etc/wireguard/wg0.conf")]
    assert aw["journal"]["handshake_at"] == 1796711300 and aw["journal"]["session_renewed"]["ok"] is True
    calls.clear(); hs["v"] = 1796711295                                 # a handshake came by itself: nothing renewed
    aw = WG.WireguardPeerType().after_write({"effect_expected": e, "write_t": 1796711290}, {})
    assert calls == [] and aw["journal"]["session_renewed"] is None
    assert WG.renew_session("wg0; rm -rf /", BH)["ok"] is False          # device name is checked
