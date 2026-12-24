"""1.47 A-4 (S1): the fixed severity rules for a deviation from the configuration baseline (`baseline_severity`).

One test per line of the table: the rules are code, not settings, so each line is pinned down here with its reason. No firewall, no database."""
import pytest

from app.services import baseline_severity as bs, config_sections as cs


def test_every_area_of_the_section_model_has_exactly_one_severity_and_a_reason():
    assert set(bs.AREA_SEVERITY) == set(cs.SECTIONS)
    for area, (level, reason) in bs.AREA_SEVERITY.items():
        assert level in bs.LEVELS and reason.startswith("area_")


@pytest.mark.parametrize("area,level", [
    ("rules", "high"), ("nat", "high"), ("users", "high"), ("certs", "high"), ("hasync", "high"), ("interfaces", "high"),
    ("ipsec", "high"), ("openvpn", "high"), ("wireguard", "high"),
    ("aliases", "medium"), ("unbound", "medium"), ("dnsmasq", "medium"), ("kea", "medium"), ("isc", "medium"), ("system", "medium"),
    ("ids", "medium"), ("other", "low"),
])
def test_the_area_table_follows_the_design(area, level):
    assert bs.AREA_SEVERITY[area][0] == level


@pytest.mark.parametrize("area,path,level", [
    ("system", "system/webgui/protocol", "high"), ("system", "system/ssh/enabled", "high"), ("system", "system/disableconsolemenu", "high"),
    ("other", "OPNsense/IDS/general/enabled", "medium"), ("ids", "OPNsense/IDS/general/enabled", "medium"),
    ("system", "OPNsense/Syslog/general/enabled", "low"), ("system", "ntpd/prefer", "low"), ("system", "system/timezone", "low"),
    ("system", "system/hostname", "medium"),              # the rest of system stays medium
    ("system", "system/webguiX", "medium"),               # a prefix is a whole element name, not a text prefix
])
def test_path_exceptions_beat_the_area_and_the_longest_prefix_wins(area, path, level):
    assert bs.entry_severity(area, "changed", path, "a", "b")[0] == level


def test_item_keys_in_a_path_do_not_matter_and_a_crafted_key_cannot_fake_an_exception():
    assert bs.entry_severity("rules", "changed", "OPNsense/Firewall/Filter/rules/rule[system/timezone]/action", "pass", "block")[0] == "high"
    assert bs.entry_severity("system", "changed", "system/user[a/b]/x", "1", "2")[0] == "medium"


def test_a_description_only_change_is_low_whatever_the_area():
    for area, path in [("rules", "OPNsense/Firewall/Filter/rules/rule[u1]/descr"), ("aliases", "OPNsense/Firewall/Alias/aliases/alias[a]/description"),
                       ("users", "system/user[anna]/descr")]:
        assert bs.entry_severity(area, "changed", path, "old", "new") == ("low", "down_descr")
        assert bs.entry_severity(area, "added", path, "x") == ("low", "down_descr")      # a description that appears or disappears
    # a whole item (also one that has a description) is not a description change
    assert bs.entry_severity("rules", "added", "OPNsense/Firewall/Filter/rules/rule[u1]", {"descr": "x", "action": "pass"})[0] == "high"


def test_a_model_version_bump_is_low_but_only_a_changed_one():
    assert bs.entry_severity("unbound", "changed", "OPNsense/unboundplus/@version", "1.0.0", "1.0.1") == ("low", "down_version")
    assert bs.entry_severity("rules", "changed", "OPNsense/Firewall/Filter/@version", "1.0.3", "1.0.4") == ("low", "down_version")
    assert bs.entry_severity("rules", "added", "OPNsense/Firewall/Filter/@version", "1.0.4")[0] == "high"   # an attribute that appears stays what the area says
    assert bs.entry_severity("rules", "changed", "OPNsense/Firewall/Filter/@other", "1", "2")[0] == "high"


def test_a_reordered_list_and_an_added_or_removed_item_take_the_level_of_the_area():
    assert bs.entry_severity("rules", "reordered", "OPNsense/Firewall/Filter/rules/rule")[0] == "high"
    assert bs.entry_severity("aliases", "removed", "OPNsense/Firewall/Alias/aliases/alias[x]", {"name": "x"})[0] == "medium"
    assert bs.entry_severity("other", "added", "OPNsense/monit/x", "1")[0] == "low"


def test_a_new_identifier_only_is_low():
    assert bs.REKEYED == ("low", "down_rekeyed")


def test_the_severity_of_an_area_is_the_highest_entry_but_never_below_the_table_when_the_list_was_cut():
    low = {"severity": "low"}
    med = {"severity": "medium"}
    assert bs.section_severity("rules", [low, med], False) == "medium"      # all entries are descr-like: the section follows its entries
    assert bs.section_severity("rules", [low], False) == "low"
    assert bs.section_severity("rules", [low], True) == "high"              # cut: entries may be missing, never lower than the area
    assert bs.section_severity("rules", [], True) == "high"
    assert bs.section_severity("other", [], True) == "low"


def test_rank_and_threshold_helpers():
    assert bs.rank("high") > bs.rank("medium") > bs.rank("low") > 0
    assert bs.rank("expected") == 0 and bs.rank(None) == 0
    assert bs.threshold_level(3) == "high" and bs.threshold_level(2) == "medium" and bs.threshold_level(1) == "low"
    assert bs.threshold_level(0) == "medium" and bs.threshold_level(9) == "medium"      # outside the range: the default
    assert bs.at_least("high", 2) and bs.at_least("medium", 2) and not bs.at_least("low", 2)


def test_the_rules_have_a_version_that_is_a_positive_int():
    assert isinstance(bs.RULESET_VERSION, int) and bs.RULESET_VERSION >= 1
