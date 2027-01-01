"""0.1.12: the version gate - exactly the tested OPNsense versions are supported, nothing else."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(C, "freebsd_version", lambda: "15.1-RELEASE-p7")
    monkeypatch.setattr(C.os.path, "exists", lambda p: True)
    monkeypatch.setattr(C, "guard_readiness_static", lambda: {"problems": []})
    return monkeypatch


@pytest.mark.parametrize("ver", ["26.7.10", "26.7.10p2", "26.7.11p3"])
def test_tested_versions_are_supported(env, ver):
    env.setattr(C, "opnsense_version", lambda: ver)
    cap = C.capability()
    assert cap["supported"] and cap["reasons"] == [] and ver in cap["tested_versions"]


@pytest.mark.parametrize("ver", ["26.7.10p1", "26.7.10p3", "26.7.11", "26.7.11p2", "26.7.11p4", "26.7.9", "26.7.10_1", ""])
def test_any_other_version_is_refused_with_a_reason(env, ver):
    env.setattr(C, "opnsense_version", lambda: ver)
    cap = C.capability()
    assert not cap["supported"] and any("not a tested version" in r for r in cap["reasons"])


# ---- 0.1.50: the guard of an earlier pre-release of this plugin


@pytest.mark.parametrize("left", ["scripts/oldname/sc_guard.py", "cron.d/oldname-open-op"])
def test_another_guard_on_the_firewall_is_refused(env, tmp_path, left):
    env.setattr(C, "opnsense_version", lambda: "26.7.10")
    env.setattr(C, "OTHER_GUARD_GLOBS", (f"{tmp_path}/scripts/*/sc_guard.py", f"{tmp_path}/cron.d/*-open-op"))
    env.setattr(C, "RT_CRON", f"{tmp_path}/cron.d/guardedchange-open-op")
    (tmp_path / "cron.d").mkdir()
    (tmp_path / "cron.d" / "guardedchange-open-op").write_text("our own guard of an open operation\n")
    assert C.capability()["supported"]
    (tmp_path / left).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / left).write_text("x")
    cap = C.capability()
    assert not cap["supported"] and any("earlier pre-release" in r and left in r for r in cap["reasons"])


def test_the_capability_names_the_change_types(env):
    env.setattr(C, "opnsense_version", lambda: "26.7.10")
    assert C.capability()["scope"]["change_types"]["rule"]["ops"] == ["add", "set", "delete"]


def test_the_scope_says_what_this_version_really_does(env):
    """0.1.38: OPNexus refuses a request before the pre-test when the scope does not cover it - so the scope must follow
    the code (it said inet / three probe kinds / no HA sync until 0.1.37 although 0.1.28-0.1.35 added them)."""
    import gc_probe as P
    import gc_types as T
    env.setattr(C, "opnsense_version", lambda: "26.7.10")
    scope = C.capability()["scope"]
    kinds = {"dns" if k.startswith("dns_") else k for k in scope["probe_kinds"]}
    for kind in ("tcp", "dns", "icmp", "udp", "sctp"):
        probe = {"id": "p", "kind": kind, "dst": "198.18.110.61", "expect": "answered", **({"port": 53} if kind != "icmp" else {})}
        errs = P.validate({"phase": "pre", "iface": "vtnet1_vlan10", "test_ip": "198.18.102.195", "probes": [probe]})
        accepted = not [e for e in errs if "kind" in e]
        assert (kind in kinds) == accepted, (kind, errs)
    assert kinds == {"tcp", "dns", "icmp", "udp"}
    assert scope["family"] == ["inet", "inet6"] and scope["ha_config_sync"] == "hold"
    assert set(scope["change_types"]) == set(T.load()) and "changeset" in scope["change_types"]
    assert scope["objects_per_operation"] >= 2 and "apply" in scope["change_ops"]


# ---- 0.1.18 (Beta 1.6): self-test admits exactly the version it ran on

@pytest.fixture
def stored(env, tmp_path):
    import gc_selftest as ST
    env.setattr(ST, "RESULT", str(tmp_path / "selftest.json"))

    def put(**kw):
        r = {"opnsense_version": "26.7.11", "freebsd_version": "15.1-RELEASE-p7", "plugin_version": C.PLUGIN_VERSION,
             "passed": True, "forms": 12, "forms_ok": 12, "t": 1.0}
        r.update(kw)
        (tmp_path / "selftest.json").write_text(__import__("json").dumps(r))
    return put


def test_an_untested_version_is_admitted_by_a_passed_selftest_of_that_version(env, stored):
    env.setattr(C, "opnsense_version", lambda: "26.7.11")
    assert not C.capability()["supported"]
    stored()
    cap = C.capability()
    assert cap["supported"] and cap["support"] == "selftest" and cap["selftest"]["forms_ok"] == 12


@pytest.mark.parametrize("kw", [{"passed": False}, {"opnsense_version": "26.7.12"}, {"freebsd_version": "15.2-RELEASE"},
                                {"plugin_version": "0.0.1"}])
def test_a_selftest_counts_only_for_the_exact_version_kernel_and_plugin(env, stored, kw):
    env.setattr(C, "opnsense_version", lambda: "26.7.11")
    stored(**kw)
    assert not C.capability()["supported"]


def test_tested_versions_say_so(env):
    env.setattr(C, "opnsense_version", lambda: "26.7.10")
    assert C.capability()["support"] == "tested"


def test_lab_can_pretend_an_untested_version_only_in_lab_mode(monkeypatch, tmp_path):
    lab = tmp_path / "LAB_MODE"
    monkeypatch.setattr(C, "LAB_MODE", str(lab))
    monkeypatch.setattr(C, "lab_faults", lambda: {"pretend_version": "26.7.99"})
    monkeypatch.setattr(C, "sh", lambda *a, **k: type("R", (), {"stdout": "26.7.10\n"})())
    assert C.opnsense_version() == "26.7.10"           # no LAB_MODE file: the real version
    lab.write_text("")
    assert C.opnsense_version() == "26.7.99"
