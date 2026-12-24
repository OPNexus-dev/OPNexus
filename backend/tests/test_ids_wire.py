"""IDS/IPS wire translation (1.47 B-3, S2): field form found in the answer, never in a version number; file names become uuids per firewall; the diff is
minimal, owned items only; never both `mode` and `ips`. Pure functions, no database. Addresses only from the reserved test ranges."""
from __future__ import annotations

import pytest

from app.services import ids_wire as w


def opt(*pairs, picked=()):
    return {k: {"value": v, "selected": 1 if k in picked else 0} for k, v in pairs}


def general_mode(mode="pcap", **extra):
    base = {"enabled": "1", "mode": opt(("pcap", "PCAP live mode"), ("netmap", "Netmap"), ("divert", "Divert"), picked=(mode,)),
            "interfaces": opt(("em0", "WAN"), ("em1", "LAN"), picked=("em0",)), "promisc": "0", "homenet": "192.0.2.0/24,198.51.100.0/24",
            "MPMAlgo": opt(("ac", "ac"), ("hs", "hs"), picked=("hs",)), "detect": {"Profile": opt(("medium", "Medium"), ("high", "High"), picked=("medium",))},
            "AlertLogrotate": opt(("W0D23", "weekly"), ("D1", "daily"), picked=("W0D23",)), "AlertSaveLogs": "4", "syslog": "0", "syslog_eve": "1", "LogPayload": "0"}
    base.update(extra)
    return {"ids": {"general": base}}


def general_ips(ips="0"):
    g = general_mode()["ids"]["general"]
    del g["mode"]
    g["ips"] = ips
    return {"ids": {"general": g}}


def live(general=None, sets=None, uuids=None, policies=(), user_rules=(), overrides=()):
    rows = [{"filename": f, "enabled": "1" if en else "0", "modified_local": 1700000000 if dl else None} for f, (en, dl) in (sets or {}).items()]
    form = {"policy": {"rulesets": {"": {"value": "none", "selected": 0}, **{u: {"value": f, "selected": 0} for f, u in (uuids or {}).items()}}, "content": opt(("a.x", "a"), ("b.y", "b"))}}
    return w.build_live(general or general_mode(), {"rows": rows}, form, {"rows": list(policies)}, {"rows": list(user_rules)}, {"rows": list(overrides)})


# ── shape ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_shape_is_found_in_the_answer():
    assert w.detect_shape(general_mode()["ids"]["general"]) == "mode"
    assert w.detect_shape(general_ips()["ids"]["general"]) == "ips"
    assert w.detect_shape({"enabled": "1"}) is None
    assert w.detect_shape(None) is None


def test_unknown_form_is_not_parsed():
    assert w.parse_general({"ids": {"general": {"enabled": "1"}}}) is None
    assert w.parse_general({}) is None
    assert w.parse_general(None) is None


def test_mode_form_maps_to_mode_and_engine():
    assert w.parse_general(general_mode("pcap"))["general"]["mode"] == "ids"
    netmap = w.parse_general(general_mode("netmap"))["general"]
    assert (netmap["mode"], netmap["ips_engine"]) == ("ips", "netmap")
    divert = w.parse_general(general_mode("divert"))["general"]
    assert (divert["mode"], divert["ips_engine"]) == ("ips", "divert")


def test_ips_form_maps_to_netmap():
    assert w.parse_general(general_ips("0"))["general"]["mode"] == "ids"
    on = w.parse_general(general_ips("1"))["general"]
    assert (on["mode"], on["ips_engine"]) == ("ips", "netmap")
    assert "divert" not in w.parse_general(general_ips())["choices"]["modes"]


def test_general_is_normalized_and_sorted():
    got = w.parse_general(general_mode())["general"]
    assert got["interfaces"] == ["em0"] and got["homenet"] == ["192.0.2.0/24", "198.51.100.0/24"]
    assert got["mpm_algo"] == "hs" and got["detect_profile"] == "medium"
    assert got["logging"] == {"syslog": False, "syslog_eve": True, "alert_logrotate": "W0D23", "alert_save_logs": 4, "log_payload": False}


def test_homenet_as_option_dict_is_read_too():
    g = general_mode(homenet=opt(("203.0.113.0/24", "x"), ("2001:db8::/32", "y"), picked=("203.0.113.0/24", "2001:db8::/32")))
    assert w.parse_general(g)["general"]["homenet"] == ["2001:db8::/32", "203.0.113.0/24"]


# ── general body ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_body_never_has_both_mode_and_ips():
    for shape in ("mode", "ips"):
        for mode, engine in (("ids", "netmap"), ("ips", "netmap")):
            body = w.general_body({"mode": mode, "ips_engine": engine}, shape)
            assert ("mode" in body) != ("ips" in body)


def test_body_mode_form():
    assert w.general_body({"mode": "ids", "ips_engine": "netmap"}, "mode") == {"mode": "pcap"}
    assert w.general_body({"mode": "ips", "ips_engine": "netmap"}, "mode") == {"mode": "netmap"}
    assert w.general_body({"mode": "ips", "ips_engine": "divert"}, "mode") == {"mode": "divert"}


def test_body_ips_form_and_divert_refused():
    assert w.general_body({"mode": "ips", "ips_engine": "netmap"}, "ips") == {"ips": "1"}
    assert w.general_body({"mode": "ids", "ips_engine": "netmap"}, "ips") == {"ips": "0"}
    with pytest.raises(ValueError):
        w.general_body({"mode": "ips", "ips_engine": "divert"}, "ips")


def test_body_other_fields():
    body = w.general_body({"enabled": True, "promisc": False, "interfaces": ["em0", "em1"], "homenet": ["192.0.2.0/24"], "mpm_algo": "ac", "detect_profile": "high",
                           "logging": {"syslog": True, "log_payload": False, "alert_logrotate": "D1", "alert_save_logs": 7}}, "mode")
    assert body == {"enabled": "1", "promisc": "0", "interfaces": "em0,em1", "homenet": "192.0.2.0/24", "MPMAlgo": "ac", "detect": {"Profile": "high"}, "syslog": "1",
                    "LogPayload": "0", "AlertLogrotate": "D1", "AlertSaveLogs": "7"}


# ── lists ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_rulesets_downloaded_flag():
    got = w.parse_rulesets({"rows": [{"filename": "a.rules", "enabled": "1", "modified_local": 5}, {"filename": "b.rules", "enabled": "0", "modified_local": None}, {"enabled": "1"}]})
    assert got == {"a.rules": {"enabled": True, "downloaded": True}, "b.rules": {"enabled": False, "downloaded": False}}


def test_policy_form_only_switched_on_sets_have_a_uuid():
    lv = live(sets={"a.rules": (True, True)}, uuids={"a.rules": "u-a"})
    assert lv.uuid_by_file == {"a.rules": "u-a"} and lv.file_by_uuid == {"u-a": "a.rules"} and lv.content_options == ["a.x", "b.y"]


def test_policy_rows_translate_uuids_to_files():
    lv = live(sets={"a.rules": (True, True)}, uuids={"a.rules": "u-a"},
              policies=[{"uuid": "p1", "description": "d", "enabled": "1", "prio": "3", "action": "alert,drop", "rulesets": "u-a,u-gone", "content": "b.y,a.x", "new_action": "drop"}])
    p = lv.policies[0]
    assert p["rulesets"] == ["?u-gone", "a.rules"] and p["action"] == ["alert", "drop"] and p["content"] == ["a.x", "b.y"] and p["prio"] == 3 and p["new_action"] == "drop"


def test_overrides_and_user_rules():
    lv = live(user_rules=[{"uuid": "r1", "description": "x", "enabled": "1", "source": "192.0.2.1", "action": "pass", "bypass": "1"}],
              overrides=[{"uuid": "o1", "sid": "2000001", "enabled": "1", "action": "drop"}, {"uuid": "o2", "sid": "2000002", "enabled": "0", "action": "alert"}, {"uuid": "o3", "sid": "x"}])
    assert lv.user_rules[0]["bypass"] is True and lv.user_rules[0]["action"] == "pass"
    assert [(o["sid"], o["action"]) for o in lv.overrides] == [(2000001, "drop"), (2000002, "disable")]


# ── the diff ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def desired(**kw):
    base = {"enabled": True, "mode": "ids", "ips_engine": "netmap", "interfaces": ["em0"], "promisc": False, "homenet": None, "mpm_algo": "", "detect_profile": "", "logging": {},
            "rulesets": [], "policies": [], "user_rules": [], "overrides": []}
    base.update(kw)
    return base


def test_equal_state_is_an_empty_plan():
    lv = live()
    assert w.plan(desired(), lv, {}).empty


def test_unnamed_fields_are_kept():
    lv = live()
    p = w.plan(desired(homenet=None, mpm_algo="", detect_profile="", logging={}), lv, {})
    assert p.general == {} and p.general_changes == []


def test_changed_general_fields_are_listed():
    p = w.plan(desired(mode="ips", interfaces=["em0", "em1"], logging={"syslog": True}), live(), {})
    assert p.general_changes == ["interfaces", "logging", "mode"] and p.general == {"mode": "netmap", "interfaces": "em0,em1", "syslog": "1"}


def test_engine_change_alone_is_a_change_in_ips_mode():
    lv = live(general_mode("netmap"))
    p = w.plan(desired(mode="ips", ips_engine="divert"), lv, {})
    assert p.general == {"mode": "divert"}


def test_rulesets_on_off_and_download():
    lv = live(sets={"a.rules": (True, True), "b.rules": (False, False), "c.rules": (False, True)})
    p = w.plan(desired(rulesets=["b.rules", "c.rules"]), lv, {})
    assert (p.rulesets_on, p.rulesets_off, p.download) == (["b.rules", "c.rules"], ["a.rules"], ["b.rules"])


def test_a_retry_loads_every_wanted_rule_set_again():
    """Live test D2: a file that is already on the firewall may be the broken one of the roll-out that was taken back."""
    lv = live(sets={"a.rules": (True, True), "b.rules": (False, True)})
    assert w.plan(desired(rulesets=["a.rules", "b.rules"]), lv, {}).download == []
    assert w.plan(desired(rulesets=["a.rules", "b.rules"]), lv, {}, force_download=True).download == ["a.rules", "b.rules"]


def test_unknown_ruleset_is_not_planned_for_download():
    p = w.plan(desired(rulesets=["zz.rules"]), live(sets={}), {})
    assert p.rulesets_on == ["zz.rules"] and p.download == []


def pol(key="k1", **kw):
    return {"key": key, "description": "d", "enabled": True, "prio": 1, "action": ["drop"], "rulesets": ["a.rules"], "content": [], "new_action": "alert", **kw}


def test_policy_add_set_delete_only_owned():
    row = {"uuid": "p1", "description": "d", "enabled": "1", "prio": "1", "action": "drop", "rulesets": "u-a", "content": "", "new_action": "alert"}
    other = {**row, "uuid": "p-local", "description": "local"}
    lv = live(sets={"a.rules": (True, True)}, uuids={"a.rules": "u-a"}, policies=[row, other])
    same = w.plan(desired(rulesets=["a.rules"], policies=[pol()]), lv, {"policies": {"k1": "p1"}})
    assert same.ops == []
    changed = w.plan(desired(rulesets=["a.rules"], policies=[pol(prio=9)]), lv, {"policies": {"k1": "p1"}})
    assert [(o.kind, o.key, o.uuid, o.changes) for o in changed.ops] == [("set", "k1", "p1", ["prio"])]
    new = w.plan(desired(rulesets=["a.rules"], policies=[pol(), pol("k2")]), lv, {"policies": {"k1": "p1"}})
    assert [(o.kind, o.key) for o in new.ops] == [("add", "k2")]
    gone = w.plan(desired(rulesets=["a.rules"], policies=[]), lv, {"policies": {"k1": "p1"}})
    assert [(o.kind, o.uuid) for o in gone.ops] == [("del", "p1")]          # the local policy p-local is never touched


def test_owned_item_deleted_on_the_firewall_is_added_again():
    lv = live(sets={"a.rules": (True, True)}, uuids={"a.rules": "u-a"})
    p = w.plan(desired(rulesets=["a.rules"], policies=[pol()]), lv, {"policies": {"k1": "p-gone"}})
    assert [(o.kind, o.key) for o in p.ops] == [("add", "k1")]
    assert w.plan(desired(rulesets=["a.rules"]), lv, {"policies": {"k1": "p-gone"}}).ops == []


def test_override_is_found_by_sid_even_when_not_owned():
    lv = live(overrides=[{"uuid": "o1", "sid": "2000001", "enabled": "1", "action": "alert"}])
    p = w.plan(desired(overrides=[{"sid": 2000001, "action": "drop"}]), lv, {})
    assert [(o.kind, o.uuid) for o in p.ops] == [("set", "o1")]
    p = w.plan(desired(overrides=[{"sid": 2000009, "action": "disable"}]), lv, {})
    assert [(o.kind, o.key) for o in p.ops] == [("add", "2000009")]


def test_owned_override_removed_by_sid_and_foreign_one_stays():
    lv = live(overrides=[{"uuid": "o1", "sid": "2000001", "enabled": "1", "action": "drop"}, {"uuid": "o2", "sid": "2000002", "enabled": "1", "action": "drop"}])
    p = w.plan(desired(), lv, {"overrides": {"2000001": "o1"}})
    assert [(o.kind, o.uuid) for o in p.ops] == [("del", "o1")]


def test_delete_unlisted_false_keeps_owned_items():
    row = {"uuid": "p1", "description": "d", "enabled": "1", "prio": "1", "action": "drop", "rulesets": "", "content": "", "new_action": "alert"}
    lv = live(policies=[row])
    assert w.plan(desired(), lv, {"policies": {"k1": "p1"}}, delete_unlisted=False).ops == []


# ── wire items ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_policy_body_translates_files_to_uuids():
    body = w.to_wire_policy(pol(rulesets=["a.rules", "b.rules"], content=["a.x"]), {"a.rules": "u-a", "b.rules": "u-b"})
    assert body["rulesets"] == "u-a,u-b" and body["content"] == "a.x" and body["action"] == "drop" and body["prio"] == "1" and body["enabled"] == "1"


def test_policy_body_refuses_a_set_that_is_not_switched_on():
    with pytest.raises(ValueError):
        w.to_wire_policy(pol(rulesets=["x.rules"]), {"a.rules": "u-a"})


def test_user_rule_and_override_bodies():
    assert w.to_wire_user_rule({"description": "m", "source": "192.0.2.5", "action": "pass", "bypass": True}) == {
        "enabled": "1", "source": "192.0.2.5", "destination": "", "fingerprint": "", "description": "m", "action": "pass", "bypass": "1"}
    assert w.to_wire_override({"sid": 5, "action": "disable"}) == {"sid": "5", "enabled": "0", "action": "alert"}
    assert w.to_wire_override({"sid": 5, "action": "drop"}) == {"sid": "5", "enabled": "1", "action": "drop"}


# ── managed state / ownership ───────────────────────────────────────────────────────────────────────────────────────────────────

def test_managed_state_holds_only_owned_items_and_listed_sids():
    row = {"uuid": "p1", "description": "d", "enabled": "1", "prio": "1", "action": "drop", "rulesets": "u-a", "content": "", "new_action": "alert"}
    lv = live(sets={"a.rules": (True, True), "b.rules": (False, True)}, uuids={"a.rules": "u-a"}, policies=[row, {**row, "uuid": "p-local"}],
              overrides=[{"uuid": "o1", "sid": "1", "enabled": "1", "action": "drop"}, {"uuid": "o2", "sid": "2", "enabled": "1", "action": "drop"}, {"uuid": "o3", "sid": "3", "enabled": "1", "action": "drop"}])
    st = w.managed_state(lv, {"policies": {"k1": "p1"}, "overrides": {"3": "o3"}}, {1})
    assert st["rulesets"] == ["a.rules"] and [p["key"] for p in st["policies"]] == ["k1"] and "uuid" not in st["policies"][0]
    assert [(o["sid"], o["owned"]) for o in st["overrides"]] == [(1, False), (3, True)]


def test_next_ownership_after_ops():
    ops = [w.Op("policies", "add", "k2", None, {}), w.Op("policies", "del", "k1", "p1", None), w.Op("overrides", "add", "7", None, {})]
    got = w.next_ownership({"policies": {"k1": "p1"}}, ops, {("policies", "k2"): "p2", ("overrides", "7"): "o7"}, {"overrides": [{"sid": 7, "action": "drop"}]})
    assert got == {"policies": {"k2": "p2"}, "user_rules": {}, "overrides": {"7": "o7"}}


def test_next_ownership_drops_override_flagged_not_owned():
    got = w.next_ownership({"overrides": {"7": "o7"}}, [], {}, {"overrides": [{"sid": 7, "action": "drop", "owned": False}]})
    assert got["overrides"] == {}


def test_drops_detects_dropping_state():
    assert not w.drops({"policies": [], "overrides": [], "user_rules": []})
    assert w.drops({"policies": [{"enabled": True, "action": ["drop"]}]})
    assert w.drops({"policies": [{"enabled": True, "action": [], "new_action": "drop"}]})
    assert not w.drops({"policies": [{"enabled": False, "action": ["drop"]}]})
    assert w.drops({"overrides": [{"sid": 1, "action": "drop"}]})
    assert w.drops({"user_rules": [{"enabled": True, "action": "drop"}]})
    assert not w.drops({"user_rules": [{"enabled": True, "action": "pass"}]})
