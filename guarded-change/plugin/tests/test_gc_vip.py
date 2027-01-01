"""0.1.29 (B5.5): change type "vip" - IP alias and CARP VIP on one node: wire checks, secrets, sync hold, proof, rollback."""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_type_vip as V  # noqa: E402
import gc_types as T  # noqa: E402

OP = "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10"
LAN = {"enable": "1", "if": "vtnet1_vlan10", "ipaddr": "198.18.102.7", "subnet": "24", "virtual": "0"}
IFCONFIG = """vtnet1_vlan10: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 198.18.102.7 netmask 0xffffff00 broadcast 198.18.102.255
{extra}\tgroups: vlan
"""
# tcpdump -n -l on the lab LAN: test-fw-1 (198.18.102.2) advertises VHID 10
ADVERTS = ("21:58:01.1 IP 198.18.102.2 > 224.0.0.18: VRRPv2, Advertisement, vrid 10, prio 0, authtype none, intvl 1s, length 36\n"
           "21:58:02.1 IP 198.18.102.2 > 224.0.0.18: VRRPv2, Advertisement, vrid 10, prio 0, authtype none, intvl 1s, length 36\n")


class FW:
    def __init__(self, tmp):
        self.vips = {}
        self.dev = {}                      # address -> (bits, vhid)
        self.adverts = ADVERTS
        self.answering = set()             # addresses something answers ping/ARP for
        self.hasync = {"synchronizetoip": "", "items": []}
        self.apply_follows = True
        self.tmp = tmp
        self.pw_seen = []

    def php(self, script, *args):
        cmd = args[0]
        if script == "gc_interfaces.php":
            assert cmd == "get"
            return {"status": "ok", "record": dict(LAN) if args[1] == "lan" else None}
        if cmd == "list":
            return {"status": "ok", "vips": copy.deepcopy(self.vips)}
        if cmd == "get":
            return {"status": "ok", "vip": copy.deepcopy(self.vips.get(args[1]))}
        if cmd == "find":
            return {"status": "ok", "uuids": [u for u, v in self.vips.items() if args[1] in v.get("descr", "")]}
        if cmd == "hasync":
            return {"status": "ok", **self.hasync}
        if cmd == "synchold":
            if self.hasync["synchronizetoip"] != args[1]:
                return {"status": "changed"}
            self.hasync["synchronizetoip"] = args[2]
            return {"status": "ok"}
        if cmd == "add":
            u = "99999999-0000-4000-8000-0000000000aa"
            v = json.loads(args[1])
            if args[2]:
                self.pw_seen.append(open(args[2]).read())
            v.update(password_set="1" if args[2] else "0", noexpand="0", nosync="0", peer="")
            self.vips[u] = v
            return {"status": "ok", "uuid": u, "vip": dict(v)}
        if cmd == "set":
            self.vips[args[1]].update(json.loads(args[2]))
            return {"status": "ok", "uuid": args[1], "vip": dict(self.vips[args[1]])}
        if cmd == "delete":
            if self.vips[args[1]]["mode"] == "carp":          # as gc_vips.php: only CARP has a password to save
                with open(args[3], "w") as f:
                    f.write("old-secret")
            del self.vips[args[1]]
            return {"status": "ok", "deleted": True}
        if cmd == "undo_add":
            cur = self.vips.get(args[1])
            if cur is None:
                return {"status": "ok", "outcome": "absent"}
            if V._sem(cur) != V._sem(json.loads(args[2])):
                return {"status": "ok", "outcome": "conflict"}
            del self.vips[args[1]]
            return {"status": "ok", "outcome": "deleted"}
        if cmd == "restore_deleted":
            self.vips[args[1]] = json.loads(args[2])
            self.pw_seen.append(open(args[3]).read())
            return {"status": "ok", "outcome": "restored"}
        if cmd == "restore":
            body = json.loads(args[2])
            self.vips[args[1]].update({k: v for k, v in body["pre"].items()})
            return {"status": "ok", "outcome": "restored"}
        raise AssertionError((script, args))

    def apply(self):
        if not self.apply_follows:
            return
        self.dev = {v["subnet"]: (v["subnet_bits"], v.get("vhid", "") if v["mode"] == "carp" else "") for v in self.vips.values()}

    def sh(self, *a, **k):
        class R:
            returncode, stderr, stdout = 0, "", ""
        r = R()
        if a[0] == "/sbin/ifconfig":
            extra = ""
            for addr, (bits, vhid) in self.dev.items():
                mask = "0x" + format((0xFFFFFFFF << (32 - int(bits))) & 0xFFFFFFFF, "08x")
                extra += f"\tinet {addr} netmask {mask} broadcast 198.18.102.255" + (f" vhid {vhid}" if vhid else "") + "\n"
                if vhid:
                    extra += f"\tcarp: MASTER vhid {vhid} advbase 1 advskew 0\n"
            r.stdout = IFCONFIG.format(extra=extra)
        elif "tcpdump" in " ".join(a):
            r.stdout = self.adverts
        elif a[0] == "/sbin/ping":
            r.returncode = 0 if a[-1] in self.answering else 2
        elif a[0] == "/usr/sbin/arp":
            r.stdout = ""
        elif "configctl" in a[0]:
            self.apply()
        return r


@pytest.fixture
def fw(monkeypatch, tmp_path):
    f = FW(tmp_path)
    monkeypatch.setattr(T, "run_php", f.php)
    monkeypatch.setattr(C, "sh", f.sh)
    monkeypatch.setattr(C, "JDIR", str(tmp_path))
    monkeypatch.setattr(C, "lab_faults", lambda: {})
    monkeypatch.setattr(C, "ruleset_fingerprint", lambda: "fp")
    monkeypatch.setattr(C, "alert", lambda *a, **k: None)
    monkeypatch.setattr(V.time, "sleep", lambda s: None)
    import gc_type_interface as IFT
    monkeypatch.setattr(IFT, "management_locals", lambda: {})
    return f


class J:
    def __init__(self, d):
        self.d = d

    def event(self, what, **kv):
        self.d.setdefault("events", []).append({"event": what, **kv})


def armed(change, ack=False):
    T.get("vip").validate(change)
    d = {"op_id": OP, "marker": f"[gc:{OP[:8]}]", "change": change, "type": "vip", "attempts": 0, "management_path_ack": ack,
         "deadline_ts": C.now() + 120, "state": "armed", "test_ip": "198.18.102.195"}
    d.update(T.get("vip").arm(d, change, "vtnet1_vlan10"))
    return d


def carp(vhid="56", addr="198.18.102.56", **extra):
    return {"type": "vip", "op": "add", "vip": dict({"mode": "carp", "interface": "lan", "subnet": addr, "subnet_bits": "24",
                                                     "vhid": vhid, "password": "s3cret"}, **extra)}


def write_apply(d):
    t = T.get("vip")
    r = t.write(d)
    assert r["status"] == "ok", r
    d.update(r["journal"], state="applied")
    assert t.after_write(d, r)["journal"]["pf_visible"] is True
    return r


# ------------------------------------------------------------------ shape

def test_the_vip_type_is_registered():
    assert T.catalogue()["vip"] == {"ops": ["add", "set", "delete"], "version": 1}


@pytest.mark.parametrize("bad", [
    {"type": "vip", "op": "add", "vip": {"mode": "proxyarp", "interface": "lan", "subnet": "198.18.102.56", "subnet_bits": "24"}},
    {"type": "vip", "op": "add", "vip": {"mode": "carp", "interface": "lan", "subnet": "198.18.102.56", "subnet_bits": "24"}},  # no vhid
    {"type": "vip", "op": "add", "vip": {"mode": "ipalias", "interface": "lan", "subnet": "198.18.102.56", "subnet_bits": "24", "vhid": "5"}},
    {"type": "vip", "op": "add", "vip": {"mode": "carp", "interface": "lan", "subnet": "2001:db8::1", "subnet_bits": "64", "vhid": "5"}},
    {"type": "vip", "op": "set", "uuid": "11111111-2222-3333-4444-555555555555", "vip": {"vhid": "57"}},     # VHID: delete + add
    {"type": "vip", "op": "set", "uuid": "11111111-2222-3333-4444-555555555555", "vip": {"mode": "ipalias"}},
    {"type": "vip", "op": "add", "carp_partner": "nope", "vip": {"mode": "ipalias", "interface": "lan", "subnet": "198.18.102.56", "subnet_bits": "24"}},
])
def test_malformed_vip_changes_are_refused(bad):
    with pytest.raises(T.Refused):
        T.get("vip").validate(bad)


# ------------------------------------------------------------------ wire checks (VHID-130 lesson)

def test_a_vhid_advertised_by_another_device_is_refused(fw):
    with pytest.raises(T.Refused) as e:
        armed(carp(vhid="10", addr="198.18.102.57"))
    assert "VHID 10 is advertised on the segment by 198.18.102.2" in e.value.detail


def test_the_named_carp_partner_may_advertise_the_vhid(fw):
    d = armed(dict(carp(vhid="10", addr="198.18.102.57"), carp_partner="198.18.102.2"))
    assert d["heard_vhids"] == {"10": ["198.18.102.2"]}


def test_an_address_something_answers_for_is_refused(fw):
    fw.answering.add("198.18.102.56")
    with pytest.raises(T.Refused) as e:
        armed(carp())
    assert "in use on the segment (answers ping)" in e.value.detail


@pytest.mark.parametrize("addr, why", [("198.18.103.5", "not a host address in 198.18.102.0/24"),
                                       ("198.18.102.7", "interface address"), ("198.18.102.195", "test IP")])
def test_out_of_scope_addresses_are_refused(fw, addr, why):
    with pytest.raises(T.Refused) as e:
        armed({"type": "vip", "op": "add", "vip": {"mode": "ipalias", "interface": "lan", "subnet": addr, "subnet_bits": "24"}})
    assert why in e.value.detail


def test_a_vhid_this_firewall_already_uses_on_the_interface_is_refused(fw):
    fw.vips["11111111-2222-3333-4444-555555555555"] = {"mode": "carp", "interface": "lan", "subnet": "198.18.102.60",
                                                       "subnet_bits": "24", "vhid": "56", "descr": ""}
    with pytest.raises(T.Refused) as e:
        armed(carp())
    assert "VHID 56 is already used on lan" in e.value.detail


# ------------------------------------------------------------------ secrets

def test_the_carp_password_never_reaches_the_journal_view(fw):
    d = armed(carp())
    assert "password" not in d["change"]["vip"]
    pwf = d["secrets"]["password_file"]
    assert open(pwf).read() == "s3cret" and oct(os.stat(pwf).st_mode & 0o777) == "0o600"
    view = G.status_view(dict(d, deadline_ts=C.now() + 60, state="armed"))
    assert "secrets" not in view and "s3cret" not in json.dumps(view)
    write_apply(d)
    assert fw.pw_seen == ["s3cret"]


def test_a_carp_vip_without_a_password_gets_a_random_one(fw):
    ch = carp()
    ch["vip"].pop("password")
    d = armed(ch)
    assert len(open(d["secrets"]["password_file"]).read()) >= 20


def test_secrets_are_not_shown_for_the_parts_of_a_change_set():
    view = G.status_view({"op_id": OP, "state": "armed", "deadline_ts": C.now() + 60,
                          "parts": [{"type": "vip", "secrets": {"password_file": "/x"}}, {"type": "rule"}]})
    assert "secrets" not in view["parts"][0]


# ------------------------------------------------------------------ write / proof / rollback

def test_add_carp_proves_the_device_and_rolls_back(fw):
    t = T.get("vip")
    d = armed(carp())
    write_apply(d)
    assert fw.dev["198.18.102.56"] == ("24", "56")
    p = t.effect_proof(d)
    assert p["ok"] is True and p["active"]["carp"]["56"]["state"] == "MASTER"
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "rolled_back" and "198.18.102.56" not in fw.dev and not os.path.exists(d["secrets"]["password_file"])


def test_a_device_that_does_not_follow_is_not_proven(fw):
    fw.apply_follows = False
    t = T.get("vip")
    d = armed(carp())
    r = t.write(d)
    d.update(r["journal"], state="applied")
    assert t.after_write(d, r)["journal"]["pf_visible"] is False
    assert t.effect_proof(d)["ok"] is False


def test_a_foreign_edit_of_the_new_vip_is_a_conflict(fw):
    t = T.get("vip")
    d = armed(carp())
    write_apply(d)
    fw.vips[d["uuid"]]["advskew"] = "200"
    assert t.foreign_change(d)["fields"] == ["advskew"]
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "conflict" and d["uuid"] in fw.vips


def test_a_deleted_carp_vip_comes_back_with_its_old_password(fw):
    u = "11111111-2222-3333-4444-555555555555"
    fw.vips[u] = {"mode": "carp", "interface": "lan", "subnet": "198.18.102.60", "subnet_bits": "24", "vhid": "60", "advbase": "1",
                  "advskew": "0", "descr": "", "noexpand": "0", "nosync": "0", "peer": "", "password_set": "1"}
    fw.apply()
    t = T.get("vip")
    d = armed({"type": "vip", "op": "delete", "uuid": u})
    write_apply(d)
    assert "198.18.102.60" not in fw.dev
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "rolled_back" and fw.pw_seen[-1] == "old-secret" and fw.dev["198.18.102.60"] == ("24", "60")


def test_deleting_an_ip_alias_needs_no_password_file(fw):
    """only CARP has a password: the delete gets no file, and gc_vips.php must not try to write one (fopen('') threw)"""
    u = "11111111-2222-3333-4444-555555555555"
    fw.vips[u] = {"mode": "ipalias", "interface": "lan", "subnet": "198.18.102.61", "subnet_bits": "32", "vhid": "", "advbase": "1",
                  "advskew": "0", "descr": "", "noexpand": "0", "nosync": "0", "peer": "", "password_set": "0"}
    fw.apply()
    d = armed({"type": "vip", "op": "delete", "uuid": u})
    write_apply(d)
    assert "198.18.102.61" not in fw.dev and not (d.get("secrets") or {}).get("password_file")
    php = open(os.path.join(os.path.dirname(V.__file__), "gc_vips.php")).read()
    assert "(string)$node->mode === 'carp' && (($argv[4] ?? '') === '' || !secret_out(" in php


# ------------------------------------------------------------------ HA sync hold (0.1.30: the guard, for every type)

class HA:
    def __init__(self, target, cron=False):
        self.target, self.cron, self.calls = target, cron, []

    def php(self, script, *args):
        assert script == "gc_hasync.php"
        self.calls.append(args)
        if args[0] == "status":
            return {"status": "ok", "synchronizetoip": self.target, "cron": self.cron}
        if self.target != args[1]:
            return {"status": "changed", "synchronizetoip": self.target}
        self.target = args[2]
        return {"status": "ok", "synchronizetoip": self.target}


def test_the_sync_target_is_held_and_put_back(monkeypatch):
    import gc_hasync as HS
    ha = HA("198.18.102.6")
    monkeypatch.setattr(T, "run_php", ha.php)
    d = {"sync_hold": HS.plan()}
    assert d["sync_hold"] == {"held": True, "target": "198.18.102.6", "cron": False}
    assert HS.hold(d) is True and ha.target == "" and d["sync_hold_active"] is True
    assert HS.hold(d) is True and ha.calls.count(("set", "198.18.102.6", "")) == 1        # holding twice writes once
    assert HS.release(d) is True and ha.target == "198.18.102.6" and d["sync_hold_active"] is False
    assert HS.release(d) is True and len(ha.calls) == 3                                   # nothing held: no write


def test_no_sync_target_nothing_is_held(monkeypatch):
    import gc_hasync as HS
    ha = HA("")
    monkeypatch.setattr(T, "run_php", ha.php)
    d = {"sync_hold": HS.plan()}
    assert d["sync_hold"]["held"] is False and HS.hold(d) is True and "sync_hold_active" not in d


def test_a_target_changed_since_arming_refuses_the_hold(monkeypatch):
    import gc_hasync as HS
    ha = HA("198.18.102.6")
    monkeypatch.setattr(T, "run_php", ha.php)
    d = {"sync_hold": HS.plan()}
    ha.target = "198.18.102.9"                                                  # somebody changed it after arming
    assert HS.hold(d) is False and ha.target == "198.18.102.9"


def test_a_target_somebody_set_during_the_window_is_kept(monkeypatch):
    import gc_hasync as HS
    ha = HA("198.18.102.6")
    monkeypatch.setattr(T, "run_php", ha.php)
    d = {"sync_hold": HS.plan()}
    HS.hold(d)
    ha.target = "198.18.102.9"
    assert HS.release(d) is True and ha.target == "198.18.102.9" and "kept" in d["sync_hold_note"]


def test_the_guard_holds_and_releases_the_sync_for_every_type():
    import inspect
    src = inspect.getsource(G)
    assert 'd["sync_hold"] = HS.plan()' in inspect.getsource(G.cmd_arm)
    assert "HS.hold(j.d, j.save)" in inspect.getsource(G.cmd_apply)
    assert "release_sync(j)" in inspect.getsource(G.cmd_confirm) and "release_sync(j)" in inspect.getsource(G._expire_locked)
    assert "sync_not_restored" in inspect.getsource(G.cmd_verify) and "after_confirm" in inspect.getsource(G.cmd_confirm)
    assert src.count("release_sync(j)") >= 4 and "HS.release(j.d)" in inspect.getsource(G.release_sync)


def test_the_preflight_only_warns_about_ha_sync():
    import inspect
    import gc_preflight
    src = inspect.getsource(gc_preflight)
    assert '"ha_config_sync_held"' in src and '"ha_config_sync_configured"' not in src


def test_a_missing_carp_pass_rule_is_detected():
    """Found live (CP1): without a pass rule for CARP on the interface the partner is never heard (both MASTER)."""
    base = ["block drop in log inet all label \"02f4bab031b57d1e30553ce08e0ec131\"",
            "pass in quick on vtnet1_vlan10 inet from (vtnet1_vlan10:network) to any flags S/SA keep state label \"x\""]
    assert V.carp_passes("vtnet1_vlan30", base) is False
    assert V.carp_passes("vtnet1_vlan30", base + ["pass in quick on vtnet1_vlan30 inet proto carp from any to any keep state label \"c\""]) is True
    assert V.carp_passes("vtnet1_vlan30", base + ["pass in quick inet proto carp all keep state label \"f\""]) is True       # floating
    assert V.carp_passes("vtnet1_vlan30", base + ["pass in quick on vtnet1_vlan10 inet proto carp all keep state"]) is False  # other iface


def test_a_carp_vip_must_run_with_its_advbase_and_advskew(monkeypatch):
    """Review B6R-04: changing only advskew passed the proof whatever the kernel ran."""
    out = ("vtnet1_vlan30: flags=1008843<UP> metric 0 mtu 1500\n"
           "\tinet 198.18.30.56 netmask 0xffffff00 broadcast 198.18.30.255 vhid 56\n"
           "\tcarp: MASTER vhid 56 advbase 1 advskew 0\n")

    class R:
        returncode, stderr = 0, ""
        stdout = out
    monkeypatch.setattr(V.C, "sh", lambda *a, **k: R())
    w = V._want({"mode": "carp", "subnet": "198.18.30.56", "subnet_bits": "24", "vhid": "56", "advbase": "1", "advskew": "0"})
    assert V.device_matches("vtnet1_vlan30", w)
    assert not V.device_matches("vtnet1_vlan30", dict(w, advskew="100"))
    assert V.device_matches("vtnet1_vlan30", V._want({"mode": "ipalias", "subnet": "198.18.30.56", "subnet_bits": "24"})) is False
