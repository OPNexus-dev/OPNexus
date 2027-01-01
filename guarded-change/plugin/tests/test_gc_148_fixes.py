"""0.1.46: the findings of the 1.48 review (H3 to H6, M1, M2, M6 to M9, M11, M12) and of the compatibility analysis.

The first block is the reviewer's reproductions turned into tests: each states what must happen and fails on 0.1.45."""
import errno
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_hasync as HS  # noqa: E402
import gc_types as T  # noqa: E402

T.load()
OP = "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10"
OP2 = "1f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10"
TARGET = "198.18.102.6"


class Fake(T.ChangeType):
    name = "fake_148"
    fail = False
    calls = []

    def rollback(self, j, boot=False):
        Fake.calls.append(boot)
        if Fake.fail:
            raise RuntimeError("configd restarting")
        j.d["state"], j.d["finished_at"] = "rolled_back", C.now()

    def changed_since_apply(self, d, c):
        return False

    def current(self, d, object_id=None):
        return {}

    def effect_proof(self, d):
        return {"ok": True, "saved": {"ok": True}, "active": {"ok": True}}

    def resolve_check(self, d):
        return {"verified": True, "resolution": {}, "event": {}}


@pytest.fixture
def env(monkeypatch, tmp_path):
    """A guard on a scratch directory: no firewall, the clock and the free space are ours."""
    t = str(tmp_path)

    def p(obj, name, value):
        monkeypatch.setattr(obj, name, value, raising=False)      # raising=False: the same test runs against 0.1.45

    for d in ("ops", "run", "log"):
        os.makedirs(f"{t}/{d}", exist_ok=True)
    p(C, "JDIR", t)
    p(C, "OPS", f"{t}/ops")
    p(C, "RUNDIR", f"{t}/run")
    p(C, "LOGDIR", f"{t}/log")
    p(C, "LOGFILE", f"{t}/log/guardedchange.log")
    p(C, "ALERTS", f"{t}/ALERTS.jsonl")
    p(C, "BALLAST", f"{t}/ballast")
    p(C, "BALLAST_BYTES", 8192)
    p(C, "CONFIG_XML", f"{t}/config.xml")
    p(C, "RT_CRON", f"{t}/cron")
    p(C, "RT_EARLY", f"{t}/early")
    p(C, "RT_START", f"{t}/start")
    p(C, "RT_STOP", f"{t}/stop")
    p(C, "RT_ROOT", f"{t}/runtime")
    p(G, "GUARD_LOCK", f"{t}/guard.lock")
    p(G, "uptime", lambda: 1000.0)
    open(f"{t}/config.xml", "w").write("<opnsense/>")

    class Env:
        dir = t
        alerts = []
        free = 10 * 1024 ** 3
        clock = 1_000_000.0
        stopped = []

    Env.alerts, Env.stopped = [], []
    Fake.fail, Fake.calls = False, []
    p(C, "now", lambda: Env.clock)
    p(C, "free_bytes", lambda path: Env.free + (0 if os.path.exists(f"{t}/ballast") else 8192))
    p(C, "alert", lambda op, code, **k: Env.alerts.append(code))
    p(C, "log", lambda *a, **k: {})
    p(C, "syslog", lambda *a, **k: None)
    p(C, "lab_faults", lambda: {})
    p(C, "ruleset_fingerprint", lambda: "f" * 64)
    p(C, "table_digests", lambda: {})
    p(C, "firmware_busy", lambda: False)
    p(G, "config_lock_free", lambda: True)
    p(G, "stop_deadmen", lambda op: Env.stopped.append(op))
    p(G, "check_token", lambda *a: None)
    p(G, "status_view", lambda d, note=None: {"state": d["state"], "note": note})
    monkeypatch.setitem(T.TYPES, "fake_148", Fake())
    return Env


def journal(state="applied", op=OP, **kv):
    d = {"op_id": op, "type": "fake_148", "change": {"type": "fake_148", "op": "x"}, "state": state, "attempts": 0,
         "deadline_ts": C.now() - 1, "created": C.now(), "token_sha256": "a" * 64, "effect_proof": {"ok": True},
         "events": []}
    d.update(kv)
    with open(os.path.join(C.OPS, f"{op}.json"), "w") as f:
        json.dump(d, f)
    return d


def full_disk(*a, **k):
    raise OSError(errno.ENOSPC, "No space left on device")


# ------------------------------------------------------------------ R1: disk full (H3)

def test_r1_a_full_disk_does_not_stop_the_rollback(env, monkeypatch):
    journal()
    real = C.write_json_atomic
    monkeypatch.setattr(C, "write_json_atomic", full_disk)
    G.do_expire(OP, "dead-man")                                   # 0.1.45: ENOSPC at the first journal write
    assert Fake.calls, "the change type's rollback was never reached"
    assert G.read(OP)["state"] == "applied" and env.stopped == [], "not journalled: the triggers must stay"
    monkeypatch.setattr(C, "write_json_atomic", real)
    G.do_expire(OP, "sweep")
    assert G.read(OP)["state"] == "rolled_back"


def test_the_ballast_is_given_back_before_anything_is_written(env, monkeypatch):
    journal()
    open(C.BALLAST, "wb").write(b"x" * 8192)
    env.free = 100 * 1024 * 1024                                  # short
    seen = []
    real = C.write_json_atomic
    monkeypatch.setattr(C, "write_json_atomic", lambda *a, **k: (seen.append(os.path.exists(C.BALLAST)), real(*a, **k)))
    G.do_expire(OP, "dead-man")
    assert seen and not any(seen) and G.read(OP)["state"] == "rolled_back"


def test_no_configuration_write_on_a_full_disk_it_waits_like_for_a_lock(env):
    journal()
    env.free = 1024
    G.do_expire(OP, "dead-man")
    d = G.read(OP)
    assert not Fake.calls, "config.xml is written in place: never on a full disk"
    assert d["state"] == "rollback_blocked" and d["attempts"] == 0 and d["blocked_reason"] == "disk_full"
    assert "rollback_blocked_by_disk_full" in env.alerts and env.stopped == []
    env.free = 10 * 1024 ** 3
    G.cmd_sweep()
    assert G.read(OP)["state"] == "rolled_back"


def test_info_reports_an_overdue_operation_without_writing_anything(env):
    journal(deadline_ts=C.now() - 100)
    env.free = 1024
    got = {a["alert"] for a in G.live_alarms()}
    assert got == {"rollback_overdue", "disk_full"}


def test_arming_needs_free_space(env, monkeypatch):
    env.free = 100 * 1024 * 1024
    st = C.disk_status()
    assert any("needs 500 MB" in x for x in st["problems"])
    monkeypatch.setattr(G, "validate_spec", lambda s: None)
    with pytest.raises(T.Refused) as e:
        G.cmd_arm({"op_id": OP, "token_sha256": "a" * 64, "change": {"type": "fake_148"}})
    assert e.value.code == "guard_not_ready" and "MB free" in e.value.detail


def test_the_ballast_is_allocated_incompressible_data_and_removed_when_nothing_is_open(env):
    assert C.ensure_ballast() and os.path.getsize(C.BALLAST) == 8192
    assert len(set(open(C.BALLAST, "rb").read())) > 200
    G.runtime_cleanup()
    assert not os.path.exists(C.BALLAST)


# ------------------------------------------------------------------ R2: three transient failures (H5)

def test_r2_three_failures_do_not_end_the_rollback(env):
    journal()
    Fake.fail = True
    for _ in range(3):
        G.do_expire(OP, "t")
    d = G.read(OP)
    assert d["state"] == "rollback_failed" and "ROLLBACK_EXCEPTION" in env.alerts
    assert [o["op_id"] for o in G.open_ops()] == [OP]
    Fake.fail = False
    n = len(Fake.calls)
    G.do_expire(OP, "boot", boot=True)                            # 0.1.45: state "failed", nothing is ever tried again
    assert len(Fake.calls) == n + 1 and G.read(OP)["state"] == "rolled_back"


def test_after_three_failures_the_retries_back_off_but_never_stop(env):
    journal()
    Fake.fail = True
    for _ in range(3):
        G.do_expire(OP, "t")
    waits = []
    for _ in range(8):
        d = G.read(OP)
        waits.append(round(d["next_retry_ts"] - env.clock))
        n = len(Fake.calls)
        G.cmd_sweep()                                             # too early
        assert len(Fake.calls) == n
        env.clock = d["next_retry_ts"] + 1
        G.cmd_sweep()
        assert len(Fake.calls) == n + 1 and G.read(OP)["state"] == "rollback_failed"
    assert waits == [60, 120, 300, 900, 900, 900, 900, 900]
    Fake.fail = False
    env.clock = G.read(OP)["next_retry_ts"] + 1
    G.cmd_sweep()
    assert G.read(OP)["state"] == "rolled_back"


def test_the_alarm_of_a_failing_rollback_is_not_repeated_every_time(env):
    journal()
    Fake.fail = True
    for _ in range(3):
        G.do_expire(OP, "t")
    n = env.alerts.count("ROLLBACK_EXCEPTION")
    env.clock = G.read(OP)["next_retry_ts"] + 1
    G.cmd_sweep()
    assert env.alerts.count("ROLLBACK_EXCEPTION") == n
    env.clock += 3600
    G.cmd_sweep()
    assert env.alerts.count("ROLLBACK_EXCEPTION") == n + 1


def test_a_person_can_end_the_retries_with_a_verified_resolution(env):
    journal()
    Fake.fail = True
    for _ in range(3):
        G.do_expire(OP, "t")
    assert G.cmd_resolve(OP, "t" * 40, "restored by hand")["verified"]
    d = G.read(OP)
    assert d["state"] == "failed" and d["resolution"]["verified_at"] and not G.open_ops()
    assert env.stopped


def test_a_running_update_does_not_count_as_a_failed_attempt(env, monkeypatch):
    journal()
    Fake.fail = True
    monkeypatch.setattr(C, "firmware_busy", lambda: True)
    for _ in range(5):
        G.do_expire(OP, "t")
    d = G.read(OP)
    assert d["state"] == "rollback_failed" and d["attempts"] == 0 and len(Fake.calls) == 5


def test_a_boot_rollback_that_cannot_be_verified_is_retried(env, monkeypatch):
    journal(state="rolled_back", pf_verification_pending=True)
    monkeypatch.setattr(Fake, "verify_after_boot", lambda self, d: (False, True))
    G.verify_pf_after_boot(G.read(OP), "sweep")
    assert G.read(OP)["state"] == "rollback_failed"


# ------------------------------------------------------------------ R3: HA sync release fails after confirm (M1)

def test_r3_a_failed_sync_release_is_alarmed_and_retried(env, monkeypatch):
    journal(deadline_ts=C.now() + 100, sync_hold={"held": True, "target": TARGET}, sync_hold_active=True)
    real = HS.release

    def locked(d):
        raise T.ConfigLockBusy("lock")
    monkeypatch.setattr(HS, "release", locked)
    out = G.cmd_confirm(OP, "t", "f" * 64)                        # 0.1.45: raises after "confirmed" was saved
    assert out["state"] == "confirmed" and env.alerts.count("ha_sync_target_not_restored") == 1
    G.cmd_sweep()
    assert G.read(OP)["sync_hold_active"] is True and env.alerts.count("ha_sync_target_not_restored") == 1
    assert G.held_syncs() and G.runtime_cleanup() is False, "the runtime guard stays while the target is emptied"

    def ok(d):
        d["sync_hold_active"] = False
        return True
    monkeypatch.setattr(HS, "release", ok)
    G.cmd_sweep()
    assert G.read(OP)["sync_hold_active"] is False and not G.held_syncs()
    monkeypatch.setattr(HS, "release", real)


# ------------------------------------------------------------------ R4: crash between emptying the target and journal (M2)

def test_r4_the_sync_target_survives_a_crash_while_it_is_emptied(env, monkeypatch):
    journal(state="applying", sync_hold={"held": True, "target": TARGET})
    box = {"ip": TARGET}

    class Crash(Exception):
        pass

    def php(script, action, *args):
        if action == "set":
            if box["ip"] != args[0]:
                return {"status": "changed", "synchronizetoip": box["ip"]}
            box["ip"] = args[1]
            if args[1] == "":
                raise Crash()                                     # power loss right after the target was emptied
            return {"status": "ok"}
        raise AssertionError(action)
    monkeypatch.setattr(T, "run_php", php)
    j = G.Journal(OP)
    try:
        with pytest.raises(Crash):
            if "save" in HS.hold.__code__.co_varnames:
                HS.hold(j.d, j.save)
            else:
                HS.hold(j.d)
    finally:
        j.close()
    G.do_expire(OP, "early", boot=True)
    assert box["ip"] == TARGET


def test_an_intent_that_was_never_carried_out_releases_without_a_note(env, monkeypatch):
    monkeypatch.setattr(T, "run_php", lambda *a: {"status": "changed", "synchronizetoip": TARGET})
    d = {"sync_hold": {"held": True, "target": TARGET}, "sync_hold_active": True}
    assert HS.release(d) and d["sync_hold_active"] is False and "sync_hold_note" not in d


# ------------------------------------------------------------------ R5: gateway proof without a predicted default (M8)

def test_r5_a_disappearing_default_is_not_proven_while_the_kernel_keeps_it(env, monkeypatch):
    import gc_type_gateway as GW
    monkeypatch.setattr(GW.RT, "routing_table",
                        lambda: {"0.0.0.0/0": {"gateway": "192.0.2.1", "flags": "UGS", "netif": "em0"}})
    monkeypatch.setattr(GW, "php", lambda *a: {"status": "ok", "gateway": {"name": "g"}})
    gw = GW.GatewayType()
    e = {"default": None, "routes": {}, "pre_default": "192.0.2.1", "family": "inet", "default_not": "192.0.2.1"}
    proof = gw.effect_proof({"uuid": "u", "change": {"op": "set", "gateway": {}}, "effect_expected": e})
    assert not proof["ok"]


def test_the_arm_of_a_gateway_change_records_the_default_that_disappears(env):
    import inspect
    import gc_type_gateway as GW
    src = inspect.getsource(GW.GatewayType.arm)
    assert '"default_not": default_before if default_after is None and default_before else None' in src


# ------------------------------------------------------------------ R6: VLAN resolve with the VLAN still there (M7)

def test_r6_vlan_resolve_refuses_while_the_unconfirmed_vlan_is_configured(env, monkeypatch):
    import gc_type_vlan as V
    typ = T.TYPES["vlan_interface"]
    monkeypatch.setattr(type(typ), "current", lambda self, d, object_id=None: {"tag": "30"})
    monkeypatch.setattr(V, "device", lambda n: {"x": 1})
    res = typ.resolve_check({"op_id": OP, "change": {"op": "add"}, "state": "failed",
                             "effect_expected": {"vlanif": "vlan0.30"}})
    assert not res["verified"]


# ------------------------------------------------------------------ H6: VLAN delete

def test_a_stopped_vlan_delete_is_not_nothing_applied_when_the_device_changed(env, monkeypatch):
    import gc_type_vlan as V
    typ = T.TYPES["vlan_interface"]
    d = {"change": {"op": "delete"}, "effect_expected": {"vlanif": "vlan0.30"}, "pre_device": {"addrs": ["10.0.0.1/24"]}}
    monkeypatch.setattr(V, "device", lambda n: {"addrs": []})
    assert typ.untouched(d) is False
    monkeypatch.setattr(V, "device", lambda n: {"addrs": ["10.0.0.1/24"]})
    assert typ.untouched(d) is True


def test_the_vlan_delete_saves_before_it_takes_the_interface_down():
    """The PHP runs only on a firewall (live proof in FIX-PLUGIN.md); this pins the order."""
    src = open(os.path.join(os.path.dirname(C.__file__), "gc_vlanif.php")).read()
    delete = src[src.index("    case 'delete':"):src.index("    case 'apply_delete':")]
    assert delete.index("$cfg->save();") < delete.index("interface_reset(")
    restore = src[src.index("    case 'restore_deleted':"):]
    assert restore.count("interface_configure(true") == 1
    assert "already_restored" in restore and restore.index("interface_configure(true") < restore.index("done(['status' => 'ok', 'outcome' => $now_i")


# ------------------------------------------------------------------ H4: probe captures

def test_captures_take_only_our_packets_and_only_the_tcp_syn():
    import gc_probe as P
    f = P.egress_filter([{"kind": "tcp", "dst": "192.0.2.10", "port": 443}], False)
    assert f == "(arp and dst host 192.0.2.10) or (tcp and dst host 192.0.2.10 and dst port 443 and tcp[tcpflags] & tcp-syn != 0)"
    f = P.egress_filter([{"kind": "dns", "dst": "192.0.2.53"}, {"kind": "icmp", "dst": "192.0.2.1"}], False)
    assert "udp and dst host 192.0.2.53 and dst port 53" in f and "icmp-echo" in f
    f = P.egress_filter([{"kind": "tcp", "dst": "2001:db8::1", "port": 22}], True)
    assert "ip6[53] & 2 != 0" in f and "arp" not in f


@pytest.mark.parametrize("n", [1, 3, 12, 40])
def test_all_captures_of_a_run_stay_inside_the_budget(n):
    import gc_probe as P
    assert n * P.packet_limit(n) * (P.SNAPLEN + 16) <= P.CAPTURE_BUDGET


def test_old_probe_jobs_and_their_captures_are_removed(env, monkeypatch):
    import gc_probe as P
    jobs = os.path.join(C.RUNDIR, "jobs")
    monkeypatch.setattr(P, "JOBS", jobs)
    os.makedirs(jobs)
    env.clock = os.path.getmtime(jobs) + 3600

    def job(j, age, state="done"):
        for ext in ("spec.json", "state.json", "result.json"):
            path = os.path.join(jobs, f"{j}.{ext}")
            json.dump({"state": state, "pid": os.getpid()}, open(path, "w"))
            os.utime(path, (env.clock - age, env.clock - age))
        os.makedirs(os.path.join(jobs, j), exist_ok=True)
        open(os.path.join(jobs, j, "egress.pcap"), "w").write("x")
        os.utime(os.path.join(jobs, j), (env.clock - age, env.clock - age))

    job("old000000000", 3 * 86400)
    job("recent000000", 60)
    job("running00000", 30, "running")
    P.prune_jobs()
    left = sorted(os.listdir(jobs))
    assert not any(x.startswith("old") for x in left)
    assert "recent000000.result.json" in left and "recent000000" not in left, "the captures go, the result stays"
    assert "running00000" in left, "nothing of a running job is touched"
    for i in range(60):
        job(f"n{i:011d}", 100 + i)
    P.prune_jobs()
    assert len({x.split(".")[0] for x in os.listdir(jobs)
                if x.endswith(".result.json") and not x.startswith("running")}) == P.JOB_KEEP_N


# ------------------------------------------------------------------ M6: CARP password

def test_a_carp_vip_whose_password_is_lost_is_not_restored(env, monkeypatch):
    import gc_type_vip as VT
    calls = []

    def php(*a):
        calls.append(a[0])
        if a[0] == "get":
            return {"status": "ok", "vip": None}
        return {"status": "ok", "outcome": "restored"}
    monkeypatch.setattr(VT, "php", php)
    d = journal(pre={"mode": "carp", "password_set": "1", "subnet": "192.0.2.5"}, uuid="u",
                effect_expected={"address": "192.0.2.5", "device": "em0", "pre_wants": []},
                secrets={"password_file": os.path.join(env.dir, "gone.vippw")})
    d["change"] = {"type": "vip", "op": "delete"}
    monkeypatch.setattr(VT, "apply_and_wait", lambda *a, **k: True)
    monkeypatch.setattr(VT, "device_vips", lambda dev: ({}, {}))

    class J:
        def __init__(self):
            self.d = d

        def event(self, *a, **k):
            pass
    j = J()
    T.TYPES["vip"].rollback(j)
    assert "restore_deleted" not in calls, "without its password both nodes would become MASTER"
    assert j.d["state"] == "failed" and "carp_password_lost_vip_not_restored" in env.alerts


def test_the_password_is_read_back_before_anything_depends_on_it(env, monkeypatch):
    import gc_type_vip as VT
    path = os.path.join(env.dir, "x.vippw")
    VT.write_secret(path, "s3cret")
    assert VT.secret_text(path) == "s3cret"
    monkeypatch.setattr(VT, "secret_text", lambda p: "")
    with pytest.raises(T.Refused):
        VT.write_secret(path, "s3cret")


# ------------------------------------------------------------------ support policy (M9 + compatibility)

@pytest.mark.parametrize("ver,ok", [("26.7.11", True), ("26.7.9", True), ("26.7.12_1", True), ("26.7.11p3", True),
                                    ("26.7.8", False), ("26.7", False), ("26.1.11", False), ("25.7.11", False),
                                    ("27.1", False), ("27.1.b", False), ("", False)])
def test_a_self_test_admits_only_later_patch_releases_of_the_tested_series(ver, ok):
    assert (C.selftest_admissible(ver) is None) is ok


@pytest.fixture
def capable(env, monkeypatch):
    import gc_selftest
    monkeypatch.setattr(C, "opnsense_version", lambda: "26.7.11")
    monkeypatch.setattr(C, "freebsd_version", lambda: "15.1-RELEASE-p1")
    monkeypatch.setattr(C, "guard_readiness_static", lambda: {"problems": []})
    monkeypatch.setattr(gc_selftest, "valid_for", lambda v, f: True)
    monkeypatch.setattr(gc_selftest, "stored", lambda: None)
    real = os.path.exists
    monkeypatch.setattr(C.os.path, "exists", lambda p: True if p.startswith(("/usr", "/boot", "/sbin")) else real(p))
    return env


def test_a_version_admitted_by_self_test_offers_only_rules(capable):
    cap = C.capability()
    assert cap["support"] == "selftest" and set(cap["scope"]["change_types"]) == {"rule"}
    assert G.check_support("rule")
    with pytest.raises(T.Refused):
        G.check_support("vip")


def test_nothing_is_armed_or_applied_while_packages_are_installed(capable, monkeypatch):
    monkeypatch.setattr(C, "firmware_busy", lambda: True)
    with pytest.raises(T.Refused) as e:
        G.check_support("rule")
    assert e.value.code == "firmware_busy"
    journal(state="armed", deadline_ts=C.now() + 200)
    monkeypatch.setattr(G, "readiness", lambda op: {"ready": True, "problems": []})
    with pytest.raises(T.Refused) as e:
        G.cmd_apply(OP, "t")
    assert e.value.code == "firmware_busy"


def test_divert_mode_is_inline_inspection():
    import gc_preflight as PF
    xml = "<IDS><general><enabled>1</enabled><mode>%s</mode><interfaces>lan</interfaces></general></IDS>"
    assert PF.ids_config(xml % "divert")["ips"] and PF.ids_config(xml % "netmap")["ips"]
    assert not PF.ids_config(xml % "pcap")["ips"]


def test_the_self_test_refuses_pending_changes_and_deletes_only_its_own_rules(monkeypatch):
    import gc_selftest as ST
    monkeypatch.setattr(T, "logical_interfaces", lambda: {"lan": "em1"})
    monkeypatch.setattr(C, "opnsense_version", lambda: "26.7.11")
    monkeypatch.setattr(C, "firmware_busy", lambda: False)
    monkeypatch.setattr(T, "pending_unapplied", lambda: ["the filter configuration has unapplied changes"])
    with pytest.raises(T.Refused) as e:
        ST.run("em1")
    assert e.value.code == "pending_changes"
    monkeypatch.setattr(ST, "_php", lambda *a: {"rules": {
        "1": {"description": f"{ST.MARK} icmp"}, "2": {"description": f"block the {ST.MARK} thing"}}})
    assert ST._own_rules() == ["1"]


# ------------------------------------------------------------------ M11: self-changing tables

def test_only_static_alias_tables_count_for_the_fingerprint(env):
    def alias(name, typ, content):
        return f"<alias><name>{name}</name><type>{typ}</type><content>{content}</content></alias>"
    open(C.CONFIG_XML, "w").write("<opnsense><OPNsense><Firewall><Alias><aliases>" + "".join([
        alias("nets", "network", "192.0.2.0/24\n!192.0.2.9"), alias("hosts", "host", "192.0.2.1\nexample.org"),
        alias("geo", "geoip", "DE"), alias("list", "urltable", "https://example.org/x"),
        alias("group", "network", "nets"), alias("mixed", "network", "nets\ngeo"), alias("ports", "port", "443"),
    ]) + "</aliases></Alias></Firewall></OPNsense></opnsense>")
    assert C.static_tables() == {"nets", "group", "ports"}


# ------------------------------------------------------------------ M12: archive and quarantine

def test_old_ended_journals_move_to_the_archive_and_are_still_found(env):
    journal(state="confirmed", finished_at=C.now() - 31 * 86400)
    journal(state="conflict", op=OP2, finished_at=C.now() - 31 * 86400)     # unresolved: stays
    G.archive_journals(G.all_journals())
    assert sorted(x["op_id"] for x in G.all_journals()) == [OP2]
    assert G.read(OP)["state"] == "confirmed"
    assert {x["op_id"] for x in G.all_journals(include_archive=True)} == {OP, OP2}


def test_an_unreadable_journal_is_quarantined_only_on_a_clean_firewall(env, monkeypatch):
    open(os.path.join(C.OPS, f"{OP}.json"), "w").write("{broken")
    problems = ["unreadable journal(s)", "active rule(s) with a marker"]
    monkeypatch.setattr(G, "cmd_verify", lambda op=None: {"problems": list(problems)})
    with pytest.raises(T.Refused):
        G.cmd_quarantine(OP, "note")
    del problems[1]
    G.cmd_quarantine(OP, "note")
    assert not G.all_journals() and os.path.exists(os.path.join(C.OPS, "quarantine", f"{OP}.json"))


# ------------------------------------------------------------------ small ones

def test_no_new_operation_while_a_boot_rollback_is_unverified(env, monkeypatch):
    journal(state="rolled_back", pf_verification_pending=True)
    monkeypatch.setattr(G, "validate_spec", lambda s: None)
    with pytest.raises(T.Refused) as e:
        G.cmd_arm({"op_id": OP2, "token_sha256": "a" * 64, "change": {"type": "fake_148"}})
    assert e.value.code == "operation_open"


def test_a_damaged_runtime_copy_is_rebuilt(env, monkeypatch):
    monkeypatch.setattr(G, "_write_text", lambda *a: None)
    rt = G.runtime_install()
    with open(rt["guard"], "w") as f:
        f.write("")                                              # e.g. a crash left an empty file
    G.runtime_install()
    assert hashlib.sha256(open(rt["guard"], "rb").read()).hexdigest() == hashlib.sha256(open(G.ME, "rb").read()).hexdigest()


def test_the_journal_of_a_long_retry_does_not_grow_without_limit(env):
    journal()
    j = G.Journal(OP)
    for i in range(1000):
        j.event("x", i=i)
    j.close()
    ev = G.read(OP)["events"]
    assert len(ev) == G.MAX_EVENTS and ev[0]["i"] == 0 and ev[-1]["i"] == 999


# ------------------------------------------------------------------ soak finding: the id of an unreadable alarm line

def test_the_id_of_an_unreadable_alarm_line_survives_rotation(env):
    """OPNexus clears an alarm by its id. With the file name in the hash, rotation to .1 gave the same broken line a new
    id: cleared alarms came back as blocking and locked every write to the firewall."""
    with open(C.ALERTS, "w") as f:
        f.write('{"seq": 1, "alert": "x", "t"\n' + "not json at all\n")
    before = [a["id"] for a in C._read_alert_lines()]
    tail = [a["id"] for a in C.alerts_tail()]
    os.replace(C.ALERTS, C.ALERTS + ".1")
    after = [a["id"] for a in C._read_alert_lines()]
    assert len(before) == 2 and len(set(before)) == 2 and before == tail == after
    # the ids of 0.1.45 for lines in the current file stay: an alarm cleared before the upgrade stays cleared
    import hashlib
    assert before[1] == "unreadable:" + hashlib.sha256(b"ALERTS.jsonl\0not json at all").hexdigest()[:24]


def test_the_freed_ballast_is_committed_on_a_full_disk(env, monkeypatch):
    """Lab fw-5 (full ZFS pool): the space of the deleted ballast showed up after 82 s - or at once after `zpool sync`."""
    calls = []

    class Done:
        returncode, stdout, stderr = 0, "", ""
    monkeypatch.setattr(C, "filesystem_of", lambda p: ("zfs", "zroot/ROOT/default"))
    monkeypatch.setattr(C, "run_bounded", lambda cmd, wait_s: calls.append(tuple(cmd)) or True)
    assert C.ensure_ballast() is True
    env.free = 0
    C.release_ballast(wait_s=0)
    assert ("/sbin/zpool", "sync", "zroot") in calls
    calls.clear()
    C.release_ballast(wait_s=0)                     # nothing left to delete, still short: commit again
    assert ("/sbin/zpool", "sync", "zroot") in calls
    calls.clear()
    env.free = 10 * 1024 ** 3
    assert C.release_ballast(wait_s=0) is False and not calls
