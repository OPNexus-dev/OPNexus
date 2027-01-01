"""0.1.49: protection level "basic" (no test profile: the firewall rolls back unless the change is confirmed).

The rollback is the one of level "full"; what differs is what is asked before (protection possible instead of tests
possible) and what a confirmation needs (a management probe on a new connection under the confirmed ruleset)."""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_api as API  # noqa: E402
import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_hasync as HS  # noqa: E402
import gc_mgmtprobe as M  # noqa: E402
import gc_preflight as PF  # noqa: E402
import gc_type_alias as A  # noqa: E402
import gc_type_rule as R  # noqa: E402
import gc_types as T  # noqa: E402

T.load()
PLUGIN = os.path.join(os.path.dirname(__file__), "..")
OP = "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10"
TOKEN = "t" * 43
FP = "f" * 64
PEER = {"addr": "198.51.100.1", "port": 40112, "server_port": 443}
RULESET = 'block drop in log quick all label "x"\npass quick on vtnet0 all flags S/SA keep state label "y"\n'


class Fake(T.ChangeType):
    name = "fake_149"
    events = []

    def validate(self, ch):
        pass

    def arm(self, d, ch, iface):
        Fake.events.append(("arm", iface))
        return {"uuid": "u1"}

    def write(self, d):
        return {"status": "ok", "journal": {}, "object_id": "u1"}

    def after_write(self, d, result):
        Fake.events.append(("after_write", C.now()))
        return {"journal": {"pf_visible": True}, "event": {}, "alert": None}

    def effect_proof(self, d):
        return {"ok": True, "saved": {"ok": True}, "active": {"ok": True}}

    def current(self, d, object_id=None):
        return {}

    def changed_since_apply(self, d, cur):
        return False

    def rollback(self, j, boot=False):
        Fake.events.append(("rollback", boot))
        j.d["state"], j.d["finished_at"] = "rolled_back", C.now()


class Out:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


@pytest.fixture
def env(monkeypatch, tmp_path):
    """The real guard life cycle on a scratch directory; the firewall (pf, PHP, processes) is ours."""
    t = str(tmp_path)

    def p(obj, name, value):
        monkeypatch.setattr(obj, name, value)

    for d in ("ops", "run", "log"):
        os.makedirs(f"{t}/{d}")
    for name, value in (("JDIR", t), ("OPS", f"{t}/ops"), ("RUNDIR", f"{t}/run"), ("LOGDIR", f"{t}/log"),
                        ("LOGFILE", f"{t}/log/guardedchange.log"), ("ALERTS", f"{t}/ALERTS.jsonl"),
                        ("BALLAST", f"{t}/ballast"), ("CONFIG_XML", f"{t}/config.xml"), ("RT_CRON", f"{t}/cron"),
                        ("RT_EARLY", f"{t}/early"), ("RT_START", f"{t}/start"), ("RT_STOP", f"{t}/stop"),
                        ("RT_ROOT", f"{t}/runtime")):
        p(C, name, value)
    p(G, "GUARD_LOCK", f"{t}/guard.lock")
    open(f"{t}/config.xml", "w").write("<opnsense/>")

    class Env:
        clock = 1_000_000.0
        fp = FP
        pf_status = "Status: Enabled for 0 days 01:00:00"
        rules = RULESET
        states = ""
        alerts = []

        def state(self, age):
            self.states = ("all tcp 198.51.100.69:443 <- 198.51.100.1:40112       ESTABLISHED:ESTABLISHED\n"
                           f"   age 00:00:{age:02d}, expires in 24:00:00, 11:15 pkts, 2598:5651 bytes, rule 88\n")

    e = Env()
    e.alerts = []
    Fake.events = []

    def sh(*cmd, **kw):
        if cmd[:2] == ("/sbin/pfctl", "-si"):
            return Out(e.pf_status)
        if cmd == ("/sbin/pfctl", "-P", "-sr"):
            return Out(e.rules)
        if cmd[:2] == ("/sbin/pfctl", "-ss"):
            return Out(e.states)
        if cmd[0] == "/sbin/ifconfig":
            return Out("\tcarp: BACKUP vhid 3 advbase 1 advskew 100\n")
        return Out()

    p(C, "sh", sh)
    p(C, "now", lambda: e.clock)
    p(C, "free_bytes", lambda path: 10 * 1024 ** 3)
    p(C, "alert", lambda op, code, **k: e.alerts.append(code))
    p(C, "log", lambda *a, **k: {})
    p(C, "syslog", lambda *a, **k: None)
    p(C, "lab_faults", lambda: {})
    p(C, "ruleset_fingerprint", lambda: e.fp)
    p(C, "table_digests", lambda: {})
    p(C, "firmware_busy", lambda: False)
    p(C, "disk_status", lambda: {"paths": {}, "problems": []})
    p(C, "ensure_ballast", lambda: None)
    p(G, "check_support", lambda name: {"opnsense_version": "26.7.10p2"})
    p(G, "runtime_install", lambda: {"guard": "x"})
    p(G, "runtime_cleanup", lambda locked=False: True)
    p(G, "start_deadmen", lambda *a, **k: None)
    p(G, "deadman_ready", lambda op: True)
    p(G, "deadman_status", lambda op: {})
    p(G, "stop_deadmen", lambda op: None)
    p(G, "readiness", lambda op: {"ready": True, "problems": []})
    p(G, "config_lock_free", lambda: True)
    p(HS, "plan", lambda: {"held": False, "target": None, "cron": False})
    p(HS, "hold", lambda d, save=None: True)
    p(T, "pending_unapplied", lambda: [])
    monkeypatch.setitem(T.TYPES, "fake_149", Fake())
    return e


def spec(**kw):
    s = {"op_id": OP, "token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest(), "window_s": 180, "level": "basic",
         "coverage_fingerprint": PF.run_basic()["coverage_fingerprint"], "change": {"type": "fake_149", "op": "x"},
         "request_peer": dict(PEER)}
    s.update(kw)
    return s


def refused(fn, *a):
    with pytest.raises(T.Refused) as err:
        fn(*a)
    return err.value


def armed(env, **kw):
    env.state(0)
    return G.cmd_arm(spec(**kw))


def applied(env):
    armed(env)
    env.clock += 2
    G.cmd_apply(OP, TOKEN)
    return G.read(OP)


def probe(env, age, after=10):
    """A management probe `after` seconds after now, on a connection that is `age` seconds old."""
    env.clock += after
    env.state(age)
    return G.cmd_mgmtprobe(OP, PEER["addr"], PEER["port"], PEER["server_port"])["probe"]


# ------------------------------------------------------------------ request shape and preflight

def test_basic_needs_no_interface_and_no_test_ip(env):
    G.validate_spec(spec())
    assert refused(G.validate_spec, spec(level="full")).code == "bad_request"
    assert refused(G.validate_spec, dict(spec(), level=None)).code == "bad_request"       # absent level is full
    assert refused(G.validate_spec, spec(level="none")).detail == "level must be 'full' or 'basic'"
    assert refused(G.validate_spec, spec(coverage_fingerprint="")).code == "bad_request"


def test_the_basic_preflight_refuses_only_what_makes_the_protection_impossible(env):
    r = PF.run_basic()                                       # a CARP BACKUP node: tests impossible, protection not
    assert r["supported"] and r["blockers"] == [] and r["level"] == "basic" and r["iface"] is None
    assert {"carp_backup_vhids": [3]} in r["info"] and r["ruleset_fingerprint"] == FP
    env.pf_status = "Status: Disabled"
    assert [b["code"] for b in PF.run_basic()["blockers"]] == ["pf_disabled"]
    env.pf_status, env.rules = "Status: Enabled", ""
    assert [b["code"] for b in PF.run_basic()["blockers"]] == ["no_ruleset_loaded"]
    env.pf_status = ""                                       # unknown is never "supported"
    assert "check_failed" in [b["code"] for b in PF.run_basic()["blockers"]]


def test_the_basic_fingerprint_is_its_own_and_ignores_what_only_tests_depend_on(env, monkeypatch):
    a = PF.run_basic()["coverage_fingerprint"]
    monkeypatch.setattr(PF, "sh", lambda *c: RULESET if "-sr" in c else "")          # no CARP any more
    assert PF.run_basic()["coverage_fingerprint"] == a
    full = PF.finish({"blockers": [], "warnings": []}, {})["coverage_fingerprint"]
    assert full != a


def test_the_api_routes_the_level_and_says_whether_basic_is_possible(env, monkeypatch):
    monkeypatch.setattr(PF, "run", lambda *a: {"supported": False, "blockers": [{"code": "carp_not_master_on_source_iface"}]})
    full = API.handle("preflight", {"iface": "vtnet1", "test_ip": "198.18.102.199"})
    assert full["supported"] is False and full["basic"] == {"supported": True, "blockers": []}
    basic = API.handle("preflight", {"level": "basic"})
    assert basic["supported"] and basic["level"] == "basic"
    assert refused(API.handle, "preflight", {"level": "other"}).code == "bad_request"


# ------------------------------------------------------------------ arm: the management connection must be provable

def test_arm_basic_records_the_level_and_has_no_test_perspective(env):
    armed(env, iface="vtnet1", test_ip="198.18.102.199")          # sent along: ignored
    d = G.read(OP)
    assert (d["level"], d["iface"], d["test_ip"], d["state"]) == ("basic", None, None, "armed")
    assert d["management_peer"] == "198.51.100.1:40112" and ("arm", None) in Fake.events


@pytest.mark.parametrize("peer", [None, {}, {"addr": "198.51.100.9", "port": 1, "server_port": 443},
                                  {"addr": "198.51.100.1", "port": "x", "server_port": 443}, "198.51.100.1"])
def test_arm_basic_refuses_a_management_connection_it_could_never_prove(env, peer):
    env.state(0)
    e = refused(G.cmd_arm, spec(request_peer=peer))
    assert e.code == "management_unprovable" and "nothing was changed" in e.detail
    assert not os.path.exists(G.jpath(OP)) and Fake.events == []


def test_arm_basic_is_stale_when_protection_is_gone(env):
    s = spec()
    env.pf_status = "Status: Disabled"
    env.state(0)
    assert refused(G.cmd_arm, s).code == "coverage_not_confirmed"


def test_the_controller_overwrites_a_callers_peer():
    php = open(os.path.join(PLUGIN, "src/opnsense/mvc/app/controllers/OPNsense/GuardedChange/Api/ServiceController.php")).read()
    arm = php[php.index("function armAction"):php.index("function applyAction")]
    assert "$body['request_peer'] = [" in arm and "REMOTE_ADDR" in arm and "REMOTE_PORT" in arm
    assert arm.index("$this->body()") < arm.index("$body['request_peer']") < arm.index("relay('arm'")


# ------------------------------------------------------------------ confirm

def test_apply_notes_when_the_change_was_loaded(env):
    d = applied(env)
    assert d["state"] == "applied" and d["loaded_at"] >= d["applied_at"] and d["level"] == "basic"


def test_keep_needs_a_probe_on_a_new_connection_under_the_confirmed_ruleset(env):
    applied(env)
    e = refused(G.cmd_confirm, OP, TOKEN, FP)
    assert e.code == "management_path_unproven" and "no probe" in e.detail
    assert probe(env, age=60)["created_after_apply"] is False                 # an old connection proves nothing
    assert refused(G.cmd_confirm, OP, TOKEN, FP).code == "management_path_unproven"
    p = probe(env, age=1)
    assert p["created_after_apply"] is True and p["ruleset_fp"] == FP
    env.fp = "a" * 64                                                         # reloaded after the probe
    assert "another ruleset" in refused(G.cmd_confirm, OP, TOKEN, env.fp).detail
    assert refused(G.cmd_confirm, OP, TOKEN, FP).code == "ruleset_changed"
    env.fp = FP
    env.clock += G.BASIC_PROBE_MAX_AGE_S + 1
    assert "older than" in refused(G.cmd_confirm, OP, TOKEN, FP).detail
    probe(env, age=0)
    assert G.cmd_confirm(OP, TOKEN, FP)["state"] == "confirmed"


def test_a_connection_opened_while_the_change_was_still_loading_does_not_count(env):
    applied(env)
    G.jupdate(OP, lambda j: j.d.__setitem__("loaded_at", j.d["applied_at"] + 20))     # a slow reload
    env.clock = G.read(OP)["applied_at"] + 25
    env.state(10)                                               # opened after the write, before the reload ended
    r = G.cmd_mgmtprobe(OP, PEER["addr"], PEER["port"], PEER["server_port"])["probe"]
    assert r["created_after_apply"] is False


def test_without_the_load_time_basic_has_no_proof_and_full_keeps_the_write_time(env):
    applied(env)
    G.jupdate(OP, lambda j: j.d.pop("loaded_at"))
    assert probe(env, age=1)["created_after_apply"] is None
    G.jupdate(OP, lambda j: j.d.__setitem__("level", "full"))
    r = probe(env, age=1)
    assert r["created_after_apply"] is True and "ruleset_fp" not in r


def test_full_confirms_without_a_probe_as_before(env):
    applied(env)
    G.jupdate(OP, lambda j: j.d.pop("level"))                    # a journal of 0.1.48
    assert G.cmd_confirm(OP, TOKEN, FP)["state"] == "confirmed"


# ------------------------------------------------------------------ rollback: the same as for full

def test_an_unconfirmed_basic_change_is_rolled_back_at_the_deadline(env):
    applied(env)
    probe(env, age=1)                                            # proven, but nobody clicked
    env.clock = G.read(OP)["deadline_ts"] + 6                    # the cron sweeper takes it 5 s after the deadline
    G.cmd_sweep()
    d = G.read(OP)
    assert d["state"] == "rolled_back" and d["rollback_reason"] == "deadline" and ("rollback", False) in Fake.events
    assert refused(G.cmd_confirm, OP, TOKEN, FP).code == "bad_state"


def test_a_reboot_ends_an_unconfirmed_basic_change_before_the_first_ruleset(env, monkeypatch):
    applied(env)
    monkeypatch.setattr(G, "uptime", lambda: 30.0)
    G.cmd_recover("early")
    assert G.read(OP)["state"] == "rolled_back" and ("rollback", True) in Fake.events


def test_keep_after_the_deadline_is_refused(env):
    applied(env)
    env.clock = G.read(OP)["deadline_ts"] - 5
    probe(env, age=1, after=0)
    env.clock += 10
    assert refused(G.cmd_confirm, OP, TOKEN, FP).code == "deadline_passed"


def test_the_status_names_the_level(env, monkeypatch):
    armed(env)
    assert G.status_view(G.read(OP))["level"] == "basic"
    assert G.status_view({"op_id": OP, "state": "confirmed", "deadline_ts": 0, "type": "fake_149"})["level"] == "full"
    assert API.handle("list", {})["operations"][0]["level"] == "basic"


# ------------------------------------------------------------------ the change types without a test interface

def test_an_inbound_rule_may_sit_on_any_interface(monkeypatch):
    monkeypatch.setattr(R, "logical_interfaces", lambda: {"wan": "vtnet0", "lan": "vtnet1"})
    rule = {"interface": "wan", "direction": "in"}
    R.check_rule_scope(rule, None)
    assert refused(R.check_rule_scope, rule, "vtnet1").code == "change_outside_scope"
    for bad in ({"interface": "nope"}, {"interface": "wan", "gateway": "GW"}, {"interface": "wan", "statetype": "none"},
                {"interface": "wan", "replyto": "x"}, {"interface": "wan", "interfacenot": "1"}):
        assert refused(R.check_rule_scope, bad, None).code == "change_outside_scope", bad


U = "977eb6e3-0ee7-4261-bea8-8b2f8b6f094e"
STATES = """all tcp 10.0.0.1:18085 <- 198.18.102.3:41022       ESTABLISHED:ESTABLISHED
   age 00:00:12, expires in 23:59:50, 8:9 pkts, 2322:4190 bytes, rule 71, rlabel 977eb6e3-0ee7-4261-bea8-8b2f8b6f094e
   id: c000000000000000 creatorid: ab94c466
   origif: vtnet1
all tcp 10.0.0.1:18085 <- 198.18.102.3:41023       ESTABLISHED:ESTABLISHED
   age 00:00:12, expires in 23:59:50, 8:9 pkts, 2322:4190 bytes, rule 71, rlabel 977eb6e3-0ee7-4261-bea8-8b2f8b6f094e
   id: c100000000000000 creatorid: ab94c466
   origif: vtnet2
"""
CTX = {"networks": {}, "groups": {}, "known_ifaces": {"vtnet0", "vtnet1", "vtnet2"}}


def block(on):
    return f'block drop in log quick {on}inet proto tcp from 198.18.102.3 to 10.0.0.1 port = 18085 label "{U}"'


def test_the_rollback_of_a_basic_rule_still_ends_the_window_connections():
    st = R.parse_states(STATES)
    ids = lambda lines: [s["id"] for s in R.states_decided_by(lines, st, 1000.0, None, CTX, 1060.0)]  # noqa: E731
    assert ids([block("on vtnet1 ")]) == ["c000000000000000"]                    # the restored rule's own interface
    assert ids([block("on vtnet2 ")]) == ["c100000000000000"]
    assert ids([block("")]) == ["c000000000000000", "c100000000000000"]          # floating
    assert ids([block("on vtnet1 "), block("on vtnet2 ")]) == ["c000000000000000", "c100000000000000"]
    assert ids([]) == []


def test_the_rollback_of_a_basic_alias_ends_window_connections_on_every_interface():
    st = R.parse_states(STATES)
    hits = A.states_from_changed(st, ["10.0.0.1"], {U}, [], 1000.0, CTX, 1060.0, {})
    assert [s["id"] for s in hits] == ["c000000000000000", "c100000000000000"]
    assert A.states_from_changed(st, ["10.0.0.1"], {U}, [], 5000.0, CTX, 5060.0 - 58, {}) == []    # older than the change


ALIAS_CFG = """<opnsense><OPNsense><Firewall><Alias><aliases>
<alias><name>ON_WAN</name><type>host</type><content>192.0.2.1</content></alias>
<alias><name>FLOAT</name><type>host</type><content>192.0.2.2</content></alias>
<alias><name>NAT</name><type>host</type><content>192.0.2.3</content></alias>
</aliases></Alias><Filter><rules>
<rule uuid="r1"><interface>wan</interface><action>block</action><source_net>ON_WAN</source_net></rule>
<rule uuid="r2"><interface></interface><destination_net>FLOAT</destination_net></rule>
<rule uuid="r3"><interface>lan,wan</interface><destination_net>FLOAT</destination_net></rule>
</rules><snatrules><rule uuid="n1"><source_net>NAT</source_net></rule></snatrules></Filter></Firewall></OPNsense></opnsense>"""


def test_basic_counts_every_filter_rule_and_still_sees_other_uses(tmp_path, monkeypatch):
    (tmp_path / "c.xml").write_text(ALIAS_CFG)
    monkeypatch.setattr(C, "CONFIG_XML", str(tmp_path / "c.xml"))
    monkeypatch.setattr(A, "logical_interfaces", lambda: {"wan": "vtnet0", "lan": "vtnet1"})
    assert A.references("ON_WAN", None) == (["r1"], []) and A.references.actions == {"r1": "block"}
    assert A.references("FLOAT", None) == (["r2", "r3"], [])
    inside, outside = A.references("NAT", None)
    assert inside == [] and len(outside) == 1
    assert A.references("ON_WAN", "vtnet1")[0] == []                              # full: unchanged


# ------------------------------------------------------------------ management connection

def test_an_ipv6_management_connection_is_found():
    states = M.parse_verbose("all tcp 2001:db8:30::2[443] <- 2001:db8:10::195[50000]       ESTABLISHED:ESTABLISHED\n"
                             "   age 00:00:05, expires in 23:59:55, 1:1 pkts, 60:60 bytes, rule 75\n")
    assert states and (states[0]["peer"], states[0]["pport"], states[0]["lport"]) == ("2001:db8:10::195", 50000, 443)
    assert M.find_state(states, "2001:0db8:0010::0195", 50000, 443) is states[0]
    v4 = M.parse_verbose("all tcp 10.0.0.2:443 <- 10.0.0.1:5000       ESTABLISHED:ESTABLISHED\n   age 00:00:01\n")
    assert M.find_state(v4, "::ffff:10.0.0.1", 5000, 443) is v4[0]


# ------------------------------------------------------------------ what the plugin says about itself

def test_info_names_the_levels_and_the_version():
    src = open(os.path.join(PLUGIN, "src/opnsense/scripts/guardedchange/gc_common.py")).read()
    assert '"levels": ["full", "basic"]' in src and C.PLUGIN_VERSION == "0.1.58"
    ver = json.load(open(os.path.join(PLUGIN, "src/opnsense/version/guarded-change-alpha")))
    assert ver["product_version"] == C.PLUGIN_VERSION


def test_opnsense_can_register_the_package():
    """OPNsense's register.php finds a plugin by the file in /usr/local/opnsense/version named like the package without "os-",
    holding the package name as product_id; without that the plugin page calls it "misconfigured"."""
    build = open(os.path.join(PLUGIN, "build.py")).read()
    name = re.search(r'NAME = "([^"]+)"', build).group(1)
    ver = json.load(open(os.path.join(PLUGIN, "src/opnsense/version", name.removeprefix("os-"))))
    assert ver["product_id"] == name
    assert f'"$R" install {name}' in open(os.path.join(PLUGIN, "pkg/post-install")).read()
    assert f'"$R" remove {name}' in open(os.path.join(PLUGIN, "pkg/post-deinstall")).read()


def test_the_package_is_agpl():
    build = open(os.path.join(PLUGIN, "build.py")).read()
    assert '"licenses": ["AGPL-3.0-only"]' in build
    for root, _, names in os.walk(PLUGIN):
        for n in names:
            if n.endswith((".py", ".php", ".xml", ".conf")) and root.split(os.sep)[-1] != "tests":
                assert not re.search(r"(?i)polyform", open(os.path.join(root, n), errors="replace").read()), n


def test_the_privilege_name_says_that_it_writes():
    """The one privilege changes rules, routes, addresses and more without OPNsense's page privileges: its name must say so."""
    acl = open(os.path.join(PLUGIN, "src/opnsense/mvc/app/models/OPNsense/GuardedChange/ACL/ACL.xml")).read()
    block = acl.split("<page-guardedchange-operate>")[1].split("</page-guardedchange-operate>")[0]
    assert "<name>Guarded Change: write access to firewall rules and network settings</name>" in block
