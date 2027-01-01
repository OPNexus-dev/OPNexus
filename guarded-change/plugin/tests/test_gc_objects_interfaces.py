"""0.1.39: the source-interface choice - assigned interfaces with their live addresses and whether they can be a test source."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import gc_api as A  # noqa: E402
import gc_preflight as PF  # noqa: E402
import gc_types as T  # noqa: E402

LIST = {"status": "ok", "interfaces": [
    {"name": "wan", "device": "vtnet0", "descr": "WAN", "enable": "1"},
    {"name": "lan", "device": "vtnet1_vlan10", "descr": "LAN", "enable": "1"},
    {"name": "opt1", "device": "vtnet1_vlan20", "descr": "", "enable": "0"},
    {"name": "opt2", "device": "vtnet1_vlan30", "descr": "LAB30", "enable": "1"},
    {"name": "opt3", "device": "vtnet2", "descr": "in bridge", "enable": "1"},
    {"name": "opt4", "device": "bad dev; rm", "descr": "", "enable": "1"}]}
INET = {"vtnet0": "198.18.110.69/24", "vtnet1_vlan10": "198.18.102.7/24", "vtnet1_vlan20": "198.18.20.1/24", "vtnet2": "198.18.50.1/24"}


def test_interfaces_carry_live_addresses_and_say_why_one_cannot_be_a_source(monkeypatch):
    monkeypatch.setattr(T, "run_php", lambda script, *a: LIST if (script, a) == ("gc_interfaces.php", ("list",)) else {})
    monkeypatch.setattr(PF, "iface_inet", lambda dev: INET.get(dev))
    monkeypatch.setattr(PF, "iface_inet6", lambda dev: "2001:db8:5c:10::7/64" if dev == "vtnet1_vlan10" else None)
    monkeypatch.setattr(PF, "sh", lambda *c: "bridge0" if c[1:] == ("-g", "bridge") else
                        "\tmember: vtnet2 flags=143<LEARNING>\n" if c[1:] == ("bridge0",) else "")
    got = {i["name"]: i for i in A.interfaces()}
    assert set(got) == {"wan", "lan", "opt1", "opt2", "opt3"}          # a device name that is not one is left out
    assert got["lan"] == {"name": "lan", "device": "vtnet1_vlan10", "descr": "LAN", "inet": "198.18.102.7/24",
                          "inet6": "2001:db8:5c:10::7/64", "usable": True, "why": None}
    assert (got["opt1"]["usable"], got["opt1"]["why"]) == (False, "disabled")
    assert (got["opt2"]["usable"], got["opt2"]["why"]) == (False, "no IPv4 address")
    assert (got["opt3"]["usable"], got["opt3"]["why"]) == (False, "bridge member")
