"""0.1.41: which floating / outbound rules Guarded Change accepts (check_rule_scope on the RESULTING rule)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_type_rule as R  # noqa: E402
import gc_types as T  # noqa: E402

DEVS = {"lan": "vtnet1_vlan10", "wan": "vtnet0", "opt1": "vtnet2"}
BASE = {"enabled": "1", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "TCP",
        "statetype": "keep", "action": "block", "destination_net": "198.18.110.61", "destination_port": "18087"}


@pytest.fixture(autouse=True)
def devs(monkeypatch):
    monkeypatch.setattr(R, "logical_interfaces", lambda: DEVS)


@pytest.mark.parametrize("interface, direction", [
    ("lan", "in"), ("", "in"), ("lan,wan", "in"), ("wan,lan", "in"),        # inbound: includes the source interface
    ("wan", "out"), ("lan", "out"), ("", "out"), ("lan,wan", "out"), ("opt1", "out"),   # outbound: any interface
    ("lan,wan", "any"), ("", "any"), ("wan", "any"),
])
def test_accepted(interface, direction):
    R.check_rule_scope(dict(BASE, interface=interface, direction=direction), "vtnet1_vlan10", "198.18.102.195")


@pytest.mark.parametrize("change, why", [
    ({"interface": "wan", "direction": "in"}, "not the tested source interface"),
    ({"interface": "wan,opt1", "direction": "in"}, "not the tested source interface"),
    ({"interface": "lan,grp_servers", "direction": "in"}, "interface groups are not supported"),
    ({"interface": "lan", "interfacenot": "1"}, "inverted interface"),
    ({"direction": "both"}, "in, out or any"),
    ({"interface": "wan", "direction": "out", "gateway": "WAN_GW"}, "policy routing"),
])
def test_refused(change, why):
    with pytest.raises(T.Refused) as e:
        R.check_rule_scope(dict(BASE, **change), "vtnet1_vlan10", "198.18.102.195")
    assert e.value.code == "change_outside_scope" and why in e.value.detail
