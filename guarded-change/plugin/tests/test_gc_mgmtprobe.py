"""0.1.23 (Beta 2.4): management probe - the pf state of THIS management connection and whether it began after the
change; the management-path acknowledgement in the spec."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_guard as G  # noqa: E402
import gc_mgmtprobe as M  # noqa: E402
import gc_types as T  # noqa: E402

# real `pfctl -ss -vv` lines of test-fw-6 (26.7.10p2) plus one through the overlay
VV = """all tcp 198.18.110.69:443 <- 198.18.110.61:51774       TIME_WAIT:TIME_WAIT
   [660489945 + 80231] wscale 7  [3666957192 + 65792] wscale 7
   age 00:01:34, expires in 23:12:42, 10:14 pkts, 2588:5595 bytes, rule 71, rlabel e370b954-190a-4acc-ba95-ad394c780ebd
   id: 0fc5166b00000000 creatorid: 0edb5704
all tcp 198.18.201.2:443 <- 198.18.201.1:40112       ESTABLISHED:ESTABLISHED
   [1784501650 + 80231] wscale 7  [1238654417 + 65792] wscale 7
   age 00:00:02, expires in 24:00:00, 11:15 pkts, 2598:5651 bytes, rule 88, rlabel 1a2b
   id: 10c5166b00000000 creatorid: 0edb5704
all udp 198.18.110.69:51820 <- 198.18.110.61:51821       MULTIPLE:MULTIPLE
   age 01:02:03, expires in 00:01:00, 5:4 pkts, 600:500 bytes, rule 3
"""


def test_the_verbose_state_list_is_read():
    st = M.parse_verbose(VV)
    assert len(st) == 2                                              # TCP only
    a, b = st
    assert (a["local"], a["lport"], a["peer"], a["pport"], a["age_s"], a["rule"]) == ("198.18.110.69", 443, "198.18.110.61", 51774, 94, 71)
    assert a["rlabel"] == "e370b954-190a-4acc-ba95-ad394c780ebd"
    assert (b["peer"], b["pport"], b["age_s"], b["st"]) == ("198.18.201.1", 40112, 2, "ESTABLISHED:ESTABLISHED")
    assert M.find_state(st, "198.18.201.1", 40112, 443) is b
    assert M.find_state(st, "198.18.201.1", 40113, 443) is None


@pytest.mark.parametrize("age, applied_ago, want", [(2, 10, True), (8, 10, True), (9, 10, True), (10, 10, False),
                                                    (94, 10, False), (0, 0.5, False)])
def test_only_a_state_that_certainly_began_after_the_change_counts(age, applied_ago, want):
    now = 1796720000.0
    assert M.evaluate({"age_s": age}, now - applied_ago, now) is want
    assert M.evaluate(None, now - 10, now) is None and M.evaluate({"age_s": 1}, None, now) is None


def test_the_probe_reads_this_connection(monkeypatch):
    class R:
        stdout = VV
    monkeypatch.setattr(M.C, "sh", lambda *a, **k: R())
    monkeypatch.setattr(M.C, "now", lambda: 1796720000.0)
    r = M.probe("198.18.201.1", 40112, 443, applied_at=1796719990.0)
    assert r["ok"] and r["created_after_apply"] is True and r["state"]["rule"] == 88
    assert M.probe("198.18.201.1", 40112, 443, applied_at=1796719999.5)["created_after_apply"] is False
    assert M.probe("198.18.201.9", 1, 443)["ok"] is False
    assert M.probe("x; rm -rf /", 1, 443)["ok"] is False


SPEC = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "token_sha256": "a" * 64, "window_s": 120, "iface": "vtnet1_vlan10",
        "test_ip": "198.18.102.199", "coverage_fingerprint": "b" * 64,
        "change": {"type": "route", "op": "delete", "uuid": "11111111-2222-4333-8444-555555555555"}}


def test_the_acknowledgement_is_the_only_allowed_value():
    G.validate_spec(dict(SPEC, management_path="ack"))
    G.validate_spec(SPEC)
    for bad in ("yes", True, 1, ""):
        with pytest.raises(T.Refused):
            G.validate_spec(dict(SPEC, management_path=bad))


def test_confirm_requires_the_probe_for_a_management_path_operation():
    src = open(G.__file__).read()
    i = src.index("def cmd_confirm(")
    body = src[i:src.index("\ndef ", i + 10)]
    assert 'raise Refused("management_path_unproven"' in body
    assert body.index("management_path_unproven") < body.index('j.d["state"] = "confirmed"')
