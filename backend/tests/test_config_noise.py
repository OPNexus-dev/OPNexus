"""1.47 A-2: the noise list for the configuration baseline (`config_noise`).

Fixtures are synthetic (addresses only from 192.0.2.x / 198.51.100.x / 203.0.113.x / 2001:db8::); no real configuration file belongs in the
repository. The measurement behind the list (87 pairs of consecutive backups of three test firewalls) is documented in ``config_noise.NOISE``.
What matters most here: a real change (rule, alias, user, certificate, interface) is NEVER suppressed, even when it sits next to noise."""
import copy

import pytest

from app.services import config_noise as cn, config_sections as cs

PEM_A = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t" + "QUJD" * 40
PEM_B = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t" + "WFla" * 40
PW_A = "$2y$11$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123456"
PW_B = "$2y$11$ZZZZZZZZZZZZZZZZZZZZZZuuvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"


def _config(*, ts=1700000000.0, descr="allow web", rule_extra="", alias_ip="203.0.113.7", user_extra="", pw=PW_A, pem=PEM_A, lan_ip="198.51.100.1",
            filter_attrs="", unbound_attrs="", extra_top=""):
    """A small OPNsense configuration; every model carries a ``persisted_at`` stamp derived from ``ts``."""
    def stamp(n):
        return f'persisted_at="{ts + n:.2f}"'
    return f"""<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw-a</hostname><domain>example.test</domain>
    <user><uid>0</uid><name>root</name><password>{pw}</password><pwd_changed_at>1690000000.1</pwd_changed_at></user>{user_extra}
  </system>
  <interfaces><lan><if>vtnet1</if><descr>LAN</descr><ipaddr>{lan_ip}</ipaddr><subnet>24</subnet></lan></interfaces>
  <dnsmasq version="1.0.0" {stamp(1)}><enable>1</enable></dnsmasq>
  <hasync version="1.0.2" {stamp(2)}><disablepreempt>0</disablepreempt></hasync>
  <vlans version="1.0.0" {stamp(3)}/>
  <OPNsense>
    <Firewall>
      <Filter version="1.0.4" {stamp(4)} {filter_attrs}><rules>
        <rule uuid="aaaa-1"><descr>{descr}</descr><source_net>198.51.100.0/24</source_net><action>pass</action></rule>{rule_extra}
      </rules></Filter>
      <Alias version="1.0.1" {stamp(5)}><aliases>
        <alias uuid="al-1"><name>web_hosts</name><type>host</type><content>{alias_ip}</content></alias>
      </aliases></Alias>
    </Firewall>
    <unboundplus version="1.0.0" {stamp(6)} {unbound_attrs}><general><enabled>1</enabled></general></unboundplus>
    <Kea><dhcp4 version="1.0.4" {stamp(7)}><general><enabled>0</enabled></general></dhcp4></Kea>
  </OPNsense>
  <revision><username>root</username><description>made-up</description><time>{ts + 9:.2f}</time></revision>
  <cert><refid>cert1</refid><descr>web</descr><crt>{pem}</crt><prv>{pem}</prv></cert>
  {extra_top}
</opnsense>""".encode()


def _diff(old, new):
    return cs.diff_sections(old, new, salt=b"0123456789abcdef")


def _entries(diff):
    return {(area, kind): [e["path"] if isinstance(e, dict) else e for e in sec[kind]]
            for area, sec in diff["sections"].items() for kind in ("changed", "added", "removed", "reordered") if sec[kind]}


def _stamp_only(**kw):
    return _config(), _config(ts=1700009999.5, **kw)


# ── the data structure ──────────────────────────────────────────────────────────────────────────────────────

def test_noise_entries_are_well_formed_and_evidenced():
    assert cn.NOISE, "the list must not be empty: the measurement found at least the persisted_at stamp"
    for n in cn.NOISE:
        assert n.section in cs.SECTIONS or n.section == "*"
        assert n.kind in ("attribute", "leaf", "subtree")
        assert n.pattern and n.reason.isascii() and len(n.reason) < 200
        assert n.evidence and any(ch.isdigit() for ch in n.evidence)  # every line carries a measured number


def test_nothing_that_carries_content_is_ever_listed_for_the_protected_areas():
    # leaf/subtree noise is forbidden in the areas where a value can be a real decision; only a stamp attribute may appear there
    for n in cn.NOISE:
        if n.section in cn.NEVER_NOISE or n.section == "*":
            assert n.kind == "attribute"
            assert n.check == "epoch"


# ── is_noise ────────────────────────────────────────────────────────────────────────────────────────────────

def test_a_changed_persisted_at_stamp_is_noise_in_any_model():
    for section, path in [("unbound", "OPNsense/unboundplus/@persisted_at"), ("dnsmasq", "dnsmasq/@persisted_at"), ("isc", "OPNsense/DHCRelay/@persisted_at"),
                          ("kea", "OPNsense/Kea/dhcp4/@persisted_at"), ("hasync", "hasync/@persisted_at"), ("interfaces", "vlans/@persisted_at"),
                          ("system", "OPNsense/cron/@persisted_at"), ("other", "OPNsense/IDS/@persisted_at"), ("rules", "OPNsense/Firewall/Filter/@persisted_at")]:
        assert cn.is_noise(section, path, "changed", "1797529476.20", "1797533669.00"), path


def test_without_values_or_with_a_non_stamp_value_nothing_is_suppressed():
    path = "OPNsense/unboundplus/@persisted_at"
    assert not cn.is_noise("unbound", path)  # strict: no values, no verdict
    assert not cn.is_noise("unbound", path, "changed", "1797529476.20", "")
    assert not cn.is_noise("unbound", path, "changed", "1797529476.20", "something else")
    assert not cn.is_noise("unbound", path, "changed", "‹0123456789ab›", "‹ba9876543210›")
    assert not cn.is_noise("unbound", path, "changed", "17975.294", "1797533669.00")  # not a plausible Unix time


@pytest.mark.parametrize("change", ["added", "removed", "reordered"])
def test_a_stamp_that_appears_or_disappears_is_kept(change):
    assert not cn.is_noise("unbound", "OPNsense/unboundplus/@persisted_at", change, "1797529476.20", "1797533669.00")


@pytest.mark.parametrize("section,path", [
    ("unbound", "OPNsense/unboundplus/@version"),  # a model migration is not measured as noise: stays visible
    ("unbound", "OPNsense/unboundplus/@description"),
    ("rules", "OPNsense/Firewall/Filter/rules/rule[aaaa-1]/descr"),
    ("rules", "OPNsense/Firewall/Filter/rules/rule[aaaa-1]/updated/time"),
    ("users", "system/user[root]/pwd_changed_at"),
    ("users", "system/user[root]/password"),
    ("certs", "cert[cert1]/crt"),
    ("interfaces", "interfaces/lan/ipaddr"),
    ("aliases", "OPNsense/Firewall/Alias/aliases/alias[al-1]/content"),
    ("system", "OPNsense/cron/jobs/job[x]/minutes"),
    ("unbound", "OPNsense/unboundplus/@persisted_at/extra"),  # only a path that ENDS in the attribute
    ("unbound", "OPNsense/unboundplus/@persisted_at_x"),
    ("unbound", "@persisted_at"),  # an attribute of the root belongs to no model
])
def test_other_paths_are_not_noise(section, path):
    assert not cn.is_noise(section, path, "changed", "1797529476.20", "1797533669.00")


def test_a_crafted_item_key_cannot_fake_a_stamp_path():
    # the key of an item is data from the firewall: `rule[a]/@persisted_at]` must not be read as a stamp attribute
    path = "OPNsense/Firewall/Alias/aliases/alias[a]/@persisted_at]"
    assert not cn.is_noise("aliases", path, "changed", "1797529476.20", "1797533669.00")
    assert not cn.is_noise("aliases", "OPNsense/Firewall/Alias/aliases/alias[x/@persisted_at", "changed", "1797529476.20", "1797533669.00")


# ── filter_diff: noise goes ─────────────────────────────────────────────────────────────────────────────────

def test_a_pair_that_differs_only_in_stamps_and_revision_has_no_difference_left():
    old, new = _stamp_only()
    raw = _diff(old, new)
    assert not raw["identical"] and raw["sections"], "fixture sanity: the raw diff does see the stamps"
    out = cn.filter_diff(raw)
    assert out["identical"] is True
    assert out["sections"] == {}
    assert out["unknown"] == raw["unknown"]
    assert out["suppressed"] == {"dnsmasq": 1, "hasync": 1, "interfaces": 1, "rules": 1, "aliases": 1, "unbound": 1, "kea": 1}
    assert sum(out["suppressed"].values()) == sum(len(s["changed"]) for s in raw["sections"].values())


def test_filter_diff_does_not_change_its_input():
    old, new = _stamp_only()
    raw = _diff(old, new)
    snapshot = copy.deepcopy(raw)
    cn.filter_diff(raw)
    assert raw == snapshot


def test_no_difference_at_all_stays_no_difference():
    cfg = _config()
    out = cn.filter_diff(_diff(cfg, cfg))
    assert out["identical"] is True and out["sections"] == {} and out["suppressed"] == {}


# ── filter_diff: real changes stay ──────────────────────────────────────────────────────────────────────────

def _only_real(old, new, area, kind):
    out = cn.filter_diff(_diff(old, new))
    assert not out["identical"]
    assert area in out["sections"], out
    assert out["sections"][area][kind], out
    return out


def test_a_changed_rule_survives_next_to_the_stamp_of_its_own_model():
    old, new = _config(), _config(ts=1700009999.5, descr="allow web and ssh")
    out = _only_real(old, new, "rules", "changed")
    assert [e["path"] for e in out["sections"]["rules"]["changed"]] == ["OPNsense/Firewall/Filter/rules/rule/descr"]
    assert out["sections"]["rules"]["suppressed"] == 1
    assert out["suppressed"]["rules"] == 1
    assert set(out["sections"]) == {"rules"}  # every other area had stamps only


def test_an_added_rule_a_removed_rule_and_a_reordered_list_survive():
    extra = '<rule uuid="aaaa-2"><descr>block rest</descr><source_net>any</source_net><action>block</action></rule>'
    out = _only_real(_config(), _config(ts=1700009999.5, rule_extra=extra), "rules", "added")
    assert "OPNsense/Firewall/Filter/rules/rule[aaaa-2]" in [e["path"] for e in out["sections"]["rules"]["added"]]
    out = _only_real(_config(rule_extra=extra), _config(ts=1700009999.5), "rules", "removed")
    assert "OPNsense/Firewall/Filter/rules/rule[aaaa-2]" in [e["path"] for e in out["sections"]["rules"]["removed"]]


def test_a_changed_alias_survives():
    out = _only_real(_config(), _config(ts=1700009999.5, alias_ip="203.0.113.99"), "aliases", "changed")
    assert [e["path"] for e in out["sections"]["aliases"]["changed"]] == ["OPNsense/Firewall/Alias/aliases/alias/content"]


def test_a_new_user_and_a_changed_password_survive():
    user = "<user><uid>2001</uid><name>mallory</name><password>x</password><scope>user</scope></user>"
    out = _only_real(_config(), _config(ts=1700009999.5, user_extra=user), "users", "added")
    assert any("mallory" in e["path"] for e in out["sections"]["users"]["added"])
    out = _only_real(_config(), _config(ts=1700009999.5, pw=PW_B), "users", "changed")
    assert [e["path"] for e in out["sections"]["users"]["changed"]] == ["system/user/password"]


def test_a_changed_certificate_survives_and_stays_without_secrets():
    out = _only_real(_config(), _config(ts=1700009999.5, pem=PEM_B), "certs", "changed")
    paths = [e["path"] for e in out["sections"]["certs"]["changed"]]
    assert "cert/crt" in paths and "cert/prv" in paths
    assert PEM_A not in repr(out) and PEM_B not in repr(out)


def test_a_changed_interface_survives():
    out = _only_real(_config(), _config(ts=1700009999.5, lan_ip="198.51.100.2"), "interfaces", "changed")
    assert [e["path"] for e in out["sections"]["interfaces"]["changed"]] == ["interfaces/lan/ipaddr"]


def test_the_stamp_of_the_rules_model_is_the_only_thing_dropped_when_a_rule_changes():
    raw = _diff(_config(), _config(ts=1700009999.5, descr="x"))
    out = cn.filter_diff(raw)
    kept = {e["path"] for e in out["sections"]["rules"]["changed"]}
    all_ = {e["path"] for e in raw["sections"]["rules"]["changed"]}
    assert all_ - kept == {"OPNsense/Firewall/Filter/@persisted_at"}


def test_a_stamp_that_is_not_a_time_stays_visible():
    old = _config(filter_attrs='note="1797529476.20"')
    new = _config(ts=1700009999.5, filter_attrs='note="1797533669.00"')
    out = cn.filter_diff(_diff(old, new))
    assert [e["path"] for e in out["sections"]["rules"]["changed"]] == ["OPNsense/Firewall/Filter/@note"]


def test_a_stamp_replaced_by_text_stays_visible():
    # `persisted_at` going from a time to an arbitrary text is not the stamp ticking: it is a change
    out = cn.filter_diff(_diff(_config(), _config().replace(b'persisted_at="1700000007.00"', b'persisted_at="by hand"')))
    assert [e["path"] for e in out["sections"]["kea"]["changed"]] == ["OPNsense/Kea/dhcp4/@persisted_at"]


def test_a_removed_or_added_stamp_stays_visible():
    out = cn.filter_diff(_diff(_config(), _config().replace(b' persisted_at="1700000007.00"', b"")))
    assert [e["path"] for e in out["sections"]["kea"]["removed"]] == ["OPNsense/Kea/dhcp4/@persisted_at"]
    out = cn.filter_diff(_diff(_config().replace(b' persisted_at="1700000007.00"', b""), _config()))
    assert [e["path"] for e in out["sections"]["kea"]["added"]] == ["OPNsense/Kea/dhcp4/@persisted_at"]


def test_the_truncated_flag_and_the_unknown_list_are_carried_over(monkeypatch):
    raw = _diff(*_stamp_only())
    raw["sections"]["unbound"]["truncated"] = True
    raw["unknown"] = ["OPNsense/NewPlugin"]
    out = cn.filter_diff(raw)
    # nothing real is left, but the cut-off diff cannot be called clean: the area stays, flagged
    assert out["sections"]["unbound"]["truncated"] is True
    assert out["identical"] is False
    assert out["unknown"] == ["OPNsense/NewPlugin"]


def test_the_result_has_the_shape_of_diff_sections_plus_the_counters():
    old, new = _config(), _config(ts=1700009999.5, descr="x")
    out = cn.filter_diff(_diff(old, new))
    assert set(out) == {"identical", "sections", "unknown", "suppressed"}
    assert set(out["sections"]["rules"]) == {"changed", "added", "removed", "reordered", "truncated", "suppressed"}
    assert all(isinstance(n, int) and n > 0 for n in out["suppressed"].values())
