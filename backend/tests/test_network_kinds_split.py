"""The split of the network change flow (1.44 Phase 2, P2-00): DNS and DHCP kinds live in their own modules, the flow stays in
``network_change_service``. Nothing may change for a caller: same tables, same checks, same ORDER of risks, warnings and blocks.

``test_assess_order_is_unchanged`` and ``test_kind_tables_are_unchanged`` compare against ``fixtures/network_kinds_snapshot.json``,
which was written from the code BEFORE the split. A later package that changes a table or a check on purpose regenerates the file in
the same commit (``REGEN_NETWORK_KINDS_SNAPSHOT=1 pytest tests/test_network_kinds_split.py``) and says why in its message.
"""
import hashlib
import itertools
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.services import network_change_service as svc

SNAPSHOT = Path(__file__).parent / "fixtures" / "network_kinds_snapshot.json"
REGEN = bool(os.environ.get("REGEN_NETWORK_KINDS_SNAPSHOT"))


# ── Inputs of assess(): the same for the old and the new code ─────────────────────────────────────────────────────────

def _net(*, mgmt="vtnet0", unavailable=(), configure=True):
    return SimpleNamespace(
        management_device=mgmt,
        interfaces=[SimpleNamespace(device="vtnet0", identifier="lan"), SimpleNamespace(device="vtnet1", identifier="opt1")],
        unavailable=list(unavailable),
        vlans=[SimpleNamespace(uuid="v1", device="vtnet0"), SimpleNamespace(uuid="v2", device="vtnet9")],
        gateways=[SimpleNamespace(uuid="g1", name="WAN_GW", is_default=True, interface="lan"),
                  SimpleNamespace(uuid="g2", name="OTHER_GW", is_default=False, interface="opt1")],
        can_configure_interfaces=configure,
        kea_subnets=[SimpleNamespace(uuid="s1", subnet="192.0.2.0/24")],
    )


NETS = {"plain": _net(), "no_mgmt": _net(mgmt=None), "unavailable": _net(unavailable=("dns_hosts", "vips", "kea_subnets", "assignments")),
        "locked": _net(configure=False)}

_ROLE = lambda role, source=None, unreadable=(), reason=None: SimpleNamespace(role=role, source_host=source, unreadable=list(unreadable), reason=reason)  # noqa: E731
_A = __import__("ipaddress").ip_address
GUARDS = {
    "none": None,
    "unknown_own": {"own": None, "own_macs": set(), "managed": []},
    "own_hit": {"own": _A("192.0.2.10"), "own_macs": {"00:00:5e:00:53:01"}, "managed": [("fw-other", {_A("192.0.2.77")})]},
    "mac_unknown": {"own": _A("203.0.113.9"), "own_macs": None, "managed": []},
    "managed_hit": {"own": _A("203.0.113.9"), "own_macs": set(), "managed": [("fw-other", {_A("192.0.2.77"), _A("198.51.100.5")})]},
}
CONTEXTS = {
    "empty": {},
    "dns_receiver": {"ha_sync": _ROLE("receiver", "fw-src"), "base_url_hostname": "fw.example.test", "apply_right": True, "alias_count": 2},
    "dns_unknown_noright": {"ha_sync": _ROLE("unknown", None, ["fw-b"]), "apply_right": False, "alias_count": 0, "base_url_hostname": None},
    "dns_source": {"ha_sync": _ROLE("source"), "apply_right": None, "base_url_hostname": "fw.example.test", "alias_count": None},
    "dhcp_receiver": {"dhcp_ha_sync": _ROLE("receiver", "fw-src"), "dhcp_guard": GUARDS["own_hit"]},
    "dhcp_source_unknown_own": {"dhcp_ha_sync": _ROLE("source"), "dhcp_guard": GUARDS["unknown_own"]},
    "dhcp_mac_unknown": {"dhcp_ha_sync": _ROLE("unknown"), "dhcp_guard": GUARDS["mac_unknown"]},
    "dhcp_managed": {"dhcp_ha_sync": _ROLE("none"), "dhcp_guard": GUARDS["managed_hit"]},
    "dhcp_noguard": {"dhcp_ha_sync": None},
    "kea_default_on": {"kea_autocollect_default": "1", "sent": {}, "dhcp_guard": GUARDS["unknown_own"]},
    "kea_sent": {"kea_autocollect_default": "1", "sent": {"option_data.routers": "192.0.2.1", "option_data.ntp_servers": "192.0.2.2"}},
    "iface": {"pending": True, "rules_using": ["rule a", "rule b"]},
}

# (before, after) pairs per kind; the pair shapes are chosen so that every branch of assess() is reached by some pair.
PAIRS = {
    "dhcp_host": [({}, {"ip": "192.0.2.10", "hwaddr": "00:00:5e:00:53:99"}), ({"ip": "192.0.2.77", "hwaddr": "00:00:5e:00:53:01"}, {"ip": "198.51.100.5", "hwaddr": "00:00:5e:00:53:98"}),
                  ({"ip": "192.0.2.50"}, {"ip": "192.0.2.51"})],
    "kea_reservation": [({}, {"ip_address": "192.0.2.10", "hw_address": "00:00:5e:00:53:99"}), ({"ip_address": "192.0.2.77"}, {"ip_address": "198.51.100.5"}),
                        ({"ip_address": "192.0.2.50"}, {"ip_address": "192.0.2.51"})],
    "dhcp_range": [({}, {"start_addr": "192.0.2.5", "end_addr": "192.0.2.20"}), ({"start_addr": "192.0.2.70", "end_addr": "192.0.2.80"}, {"start_addr": "192.0.2.100", "end_addr": "192.0.2.110"}),
                   ({"start_addr": "203.0.113.20"}, {"start_addr": "203.0.113.30", "end_addr": "203.0.113.40"})],
    "kea_subnet": [({}, {"subnet": "192.0.2.0/24", "pools": "192.0.2.5-192.0.2.20\n192.0.2.100-192.0.2.200", "option_data_autocollect": "1"}),
                   ({"pools": "192.0.2.70-192.0.2.80", "option_data_autocollect": "0"}, {"pools": "192.0.2.90-192.0.2.99", "option_data_autocollect": "0"}),
                   ({"option_data_autocollect": "1"}, {"option_data_autocollect": "1", "option_data.routers": "192.0.2.1"})],
    "dns_host": [({}, {"hostname": "a", "domain": "example.test"}), ({"hostname": "b"}, {"hostname": "b", "ttl": "5"})],
    "dns_forward": [({}, {"server": "192.0.2.53"}), ({"server": "192.0.2.53"}, {"server": "198.51.100.53"})],
    "dns_dot": [({}, {"server": "192.0.2.53", "verify": "dns.example.test"})],
    "vip": [({}, {"network": "192.0.2.10", "mode": "carp"}), ({"network": "198.51.100.1", "mode": "ipalias"}, {"network": "198.51.100.2", "mode": "ipalias"}),
            ({"mode": "carp"}, {"mode": "ipalias"})],
    "route": [({}, {"network": "0.0.0.0/0"}), ({"network": "192.0.2.0/24"}, {"network": "198.51.100.0/24"})],
    "gateway": [({}, {"defaultgw": "1"}), ({"defaultgw": "0"}, {"defaultgw": "0"})],
    "lagg": [({}, {"members": "vtnet0,vtnet1"}), ({"members": "vtnet1"}, {"members": "vtnet1"})],
    "bridge": [({}, {"members": "vtnet0"})],
    "interface": [({"lock": "1"}, {}), ({"lock": "0"}, {"descr": "x"})],
}
UUIDS = ["v1", "v2", "g1", "lan", "wan", "abc", "123e4567-e89b-12d3-a456-426614174000", None]
PEERS = [[], ["fw-peer"]]


def _cases():
    """Every kind x action x context x pair x uuid x net x peers that makes a difference; a stable key per case."""
    for kind in sorted(svc.FIELDS):
        pairs = PAIRS.get(kind, [({}, {"descr": "x"}), ({"descr": "a"}, {"descr": "b"})])
        for action, (cname, ctx), (pi, (before, after)), uuid in itertools.product(
                ("add", "set", "del"), CONTEXTS.items(), enumerate(pairs), UUIDS):
            # one net per case, picked deterministically, so the table does not explode
            net_name = list(NETS)[(len(cname) + pi) % len(NETS)]
            if action == "add":
                uuid_ok = uuid is None
            else:
                uuid_ok = uuid is not None
            if not uuid_ok:
                continue
            peers = PEERS[(len(cname) + pi) % 2]
            side_before = {} if action == "add" else dict(before)
            side_after = {} if action == "del" else dict(after)
            yield f"{kind}|{action}|{cname}|{pi}|{uuid}|{net_name}|{len(peers)}", (kind, action, uuid, side_before, side_after, NETS[net_name], peers, ctx)


def _digest(result) -> str:
    return hashlib.sha256(json.dumps(result, sort_keys=False, default=str).encode()).hexdigest()[:12]


def _assess_snapshot() -> dict[str, str]:
    """One digest per kind, action and context, over all pairs, ids, networks and peer lists of that group (in a fixed order)."""
    groups: dict[str, list] = {}
    for key, (kind, action, uuid, before, after, net, peers, ctx) in _cases():
        risks, warnings, blocks = svc.assess(kind, action, uuid, before, after, net, {_A("192.0.2.10"), _A("198.51.100.99")}, peers, dict(ctx))
        groups.setdefault("|".join(key.split("|")[:3]), []).append([key, risks, warnings, blocks])
    return {name: _digest(rows) for name, rows in groups.items()}


def _sets(table):
    return {k: sorted(v) for k, v in sorted(table.items())}


def _tables_snapshot() -> dict:
    return {
        "FIELDS": _sets(svc.FIELDS), "SECRET_FIELDS": _sets(svc.SECRET_FIELDS), "SECTION": dict(sorted(svc.SECTION.items())),
        "OBJECT_COLUMNS": {k: list(v) for k, v in sorted(svc.OBJECT_COLUMNS.items())},
        "DNS_KINDS": sorted(svc.DNS_KINDS), "FORWARD_TYPES": dict(sorted(svc.FORWARD_TYPES.items())),
        "DHCP_KINDS": dict(sorted(svc.DHCP_KINDS.items())), "WIRING_KINDS": sorted(svc.WIRING_KINDS),
        "DHCP_SYNC_ITEMS": dict(sorted(svc.DHCP_SYNC_ITEMS.items())), "KEA_AUTOCOLLECT_FIELDS": list(svc.KEA_AUTOCOLLECT_FIELDS),
        "RESERVATION_FIELDS": {k: list(v) for k, v in sorted(svc.RESERVATION_FIELDS.items())}, "RANGE_KINDS": sorted(svc.RANGE_KINDS),
        "RANGES": {f"{k[0]}.{k[1]}": list(v) for k, v in sorted(svc.RANGES.items())}, "DIGITS_ONLY": sorted(f"{k}.{f}" for k, f in svc.DIGITS_ONLY),
    }


def _load() -> dict:
    return json.loads(SNAPSHOT.read_text(encoding="utf-8"))


def test_regenerate_snapshot():
    """Only with REGEN_NETWORK_KINDS_SNAPSHOT=1: writes the file the two tests below compare with."""
    if not REGEN:
        pytest.skip("regeneration is switched off")
    SNAPSHOT.write_text(json.dumps({"tables": _tables_snapshot(), "assess": _assess_snapshot()}, indent=0, sort_keys=True) + "\n", encoding="utf-8")


@pytest.mark.skipif(REGEN, reason="regenerating")
def test_kind_tables_are_unchanged():
    assert _tables_snapshot() == _load()["tables"]


@pytest.mark.skipif(REGEN, reason="regenerating")
def test_assess_order_is_unchanged():
    """Every case of every kind gives the same risks, warnings and blocks, in the same order, as before the split."""
    expected = _load()["assess"]
    got = _assess_snapshot()
    assert set(got) == set(expected)
    different = [key for key in expected if got[key] != expected[key]]
    assert not different, f"{len(different)} cases differ, first: {different[:3]}"
    assert len(got) > 700, "the case table must stay broad"
