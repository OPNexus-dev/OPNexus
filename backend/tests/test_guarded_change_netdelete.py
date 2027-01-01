"""Plugin 0.1.43: deleting an existing VLAN network and removing an interface address (OPNexus side)."""
import pytest
from fastapi import HTTPException

from app.services.guarded_change.service import validate_change


def test_a_vlan_network_deletion_is_validated():
    assert validate_change({"type": "vlan_interface", "op": "delete", "interface": "opt3"}) == \
        {"type": "vlan_interface", "op": "delete", "interface": "opt3"}
    for bad in ({"type": "vlan_interface", "op": "delete", "interface": "lan"},
                {"type": "vlan_interface", "op": "delete", "interface": "opt3", "tag": "30"},
                {"type": "vlan_interface", "op": "remove", "interface": "opt3"}):
        with pytest.raises(HTTPException):
            validate_change(bad)


def test_an_address_removal_is_validated():
    assert validate_change({"type": "interface_ip", "op": "remove", "interface": "opt2"}) == \
        {"type": "interface_ip", "op": "remove", "interface": "opt2"}
    for bad in ({"type": "interface_ip", "op": "remove", "interface": "opt2", "ipaddr": "198.18.30.1"},
                {"type": "interface_ip", "op": "delete", "interface": "opt2"}):
        with pytest.raises(HTTPException):
            validate_change(bad)


def test_an_older_plugin_is_refused_for_the_new_operations():
    from app.services.guarded_change.fwapi import scope_problems
    old = {"plugin_version": "0.1.42", "scope": {"change_types": {"vlan_interface": {"ops": ["add"]}, "interface_ip": {"ops": ["set"]}}}}
    assert scope_problems(old, {"type": "vlan_interface", "op": "delete", "interface": "opt3"}, {}) == \
        ["Plugin 0.1.42 kann bei der Änderungsart vlan_interface kein delete (Plugin aktualisieren)"]
    assert scope_problems(old, {"type": "interface_ip", "op": "remove", "interface": "opt2"}, {}) == \
        ["Plugin 0.1.42 kann bei der Änderungsart interface_ip kein remove (Plugin aktualisieren)"]
