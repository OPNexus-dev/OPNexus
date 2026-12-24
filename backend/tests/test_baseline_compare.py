"""1.47 A-4 (S2): the comparison of the baseline with the newest backup (`baseline_compare`), a pure function.

Fixtures are synthetic (addresses only from 192.0.2.x / 198.51.100.x / 203.0.113.x / 2001:db8::). The things that matter most:
a quiet night is clean, a hand change lands in the right area with the right level, the cut-off area is never clean, the same change has
the same fingerprint every night (fixed key) and nothing that is a value, a name or a secret ever reaches what the service stores."""
import json

import pytest

from app.services import baseline_compare as bc, baseline_severity as sev

KEY = b"k" * 32
PW_A = "$2y$11$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123456"
PW_B = "$2y$11$ZZZZZZZZZZZZZZZZZZZZZZuuvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"


def cfg(*, ts=1700000000.0, rule_descr="allow web", rule_action="pass", rules_extra="", alias_ip="203.0.113.7", users_extra="", pw=PW_A, uid="r-1",
        filter_version="1.0.4", unbound_hosts="", sync_to="", rule_uuid="aaaa-1", cat=""):
    def stamp(n):
        return f'persisted_at="{ts + n:.2f}"'
    return f"""<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw-a</hostname><domain>example.test</domain><timezone>Etc/UTC</timezone>
    <user><uid>0</uid><name>root</name><password>{pw}</password></user>{users_extra}
  </system>
  <interfaces><lan><if>vtnet1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></lan></interfaces>
  <hasync version="1.0.2" {stamp(2)}><synchronizetoip>{sync_to}</synchronizetoip></hasync>
  <OPNsense>
    <Firewall>
      <Filter version="{filter_version}" {stamp(4)}><rules>
        <rule uuid="{rule_uuid}"><descr>{rule_descr}</descr><source_net>198.51.100.0/24</source_net><action>{rule_action}</action></rule>
        <rule uuid="static-1"><descr>static</descr><action>pass</action></rule>{rules_extra}
      </rules></Filter>
      <Alias version="1.0.1" {stamp(5)}><aliases>
        <alias uuid="al-1"><name>web_hosts</name><type>host</type><content>{alias_ip}</content></alias>
      </aliases></Alias>{cat}
    </Firewall>
    <unboundplus version="1.0.0" {stamp(6)}><general><enabled>1</enabled></general><hosts>{unbound_hosts}</hosts></unboundplus>
  </OPNsense>
  <revision><username>root</username><time>{ts + 9:.2f}</time></revision>
</opnsense>""".encode()


def run(old, new, key=KEY, expected=None):
    return bc.compare(old, new, key, expected)


# ── a quiet night, a hand change ────────────────────────────────────────────────────────────────────────────────

def test_a_quiet_night_is_clean_only_stamps_and_the_revision_block_differ():
    result = run(cfg(), cfg(ts=1700009999.5))
    assert result["clean"] is True and result["sections"] == {}
    assert bc.summarize(result) == []
    assert sum(result["suppressed"].values()) >= 1            # the stamps were counted as noise, not dropped silently


def test_a_hand_changed_rule_lands_in_rules_and_is_high():
    result = run(cfg(), cfg(ts=1700009999.5, rule_action="block"))
    assert list(result["sections"]) == ["rules"] and result["clean"] is False
    section = result["sections"]["rules"]
    assert section["severity"] == "high" and section["counts"]["changed"] == 1
    entry = section["changed"][0]
    assert entry["path"].endswith("rule[aaaa-1]/action") and (entry["before"], entry["after"]) == ("pass", "block")
    assert entry["severity"] == "high" and entry["id"] and len(entry["id"]) == 12


def test_an_alias_change_is_medium_and_a_dns_host_is_medium_and_both_areas_are_listed_in_order():
    host = '<host uuid="h-1"><hostname>www</hostname><domain>example.test</domain><server>192.0.2.9</server></host>'
    result = run(cfg(), cfg(alias_ip="203.0.113.8", unbound_hosts=host))
    assert list(result["sections"]) == ["aliases", "unbound"]
    assert result["sections"]["aliases"]["severity"] == "medium" and result["sections"]["unbound"]["severity"] == "medium"
    assert result["sections"]["unbound"]["counts"]["added"] == 1


def test_a_description_only_change_is_low_and_a_version_bump_is_low():
    result = run(cfg(), cfg(rule_descr="allow the web"))
    assert result["sections"]["rules"]["severity"] == "low"
    result = run(cfg(), cfg(filter_version="1.0.5"))
    assert result["sections"]["rules"]["severity"] == "low" and result["sections"]["rules"]["changed"][0]["reason"] == "down_version"


def test_the_level_of_an_area_is_its_highest_entry():
    result = run(cfg(), cfg(rule_descr="x", rule_action="block"))
    assert result["sections"]["rules"]["severity"] == "high" and result["sections"]["rules"]["counts"]["changed"] == 2


def test_the_system_section_follows_the_path_exceptions():
    new = cfg().replace(b"<timezone>Etc/UTC</timezone>", b"<timezone>Europe/Berlin</timezone>")
    assert run(cfg(), new)["sections"]["system"]["severity"] == "low"
    new = cfg().replace(b"<hostname>fw-a</hostname>", b"<hostname>fw-b</hostname>")
    assert run(cfg(), new)["sections"]["system"]["severity"] == "medium"


def test_the_category_model_counts_as_a_rule_change():
    cat = '<Category version="1.0.0"><categories><category uuid="c1"><name>office</name></category></categories></Category>'
    result = run(cfg(), cfg(cat=cat))
    assert list(result["sections"]) == ["rules"] and result["sections"]["rules"]["severity"] == "high"


# ── a re-created object ─────────────────────────────────────────────────────────────────────────────────────────

def test_an_object_that_only_got_a_new_identifier_is_one_rekeyed_entry_not_removed_plus_added():
    result = run(cfg(), cfg(rule_uuid="bbbb-2"))
    section = result["sections"]["rules"]
    assert section["counts"] == {"changed": 0, "added": 0, "removed": 0, "reordered": 0, "rekeyed": 1, "expected": 0}
    assert section["severity"] == "low" and section["rekeyed"][0]["path"].endswith("rule[bbbb-2]") and section["rekeyed"][0]["was"].endswith("rule[aaaa-1]")


def test_a_new_identifier_of_the_only_item_is_a_rekeyed_entry_too_not_a_high_uuid_change():
    # one item on each side is paired directly, so the identifier shows up as a changed attribute: that is the same re-creation
    one = lambda uid: ("<opnsense><OPNsense><Firewall><Filter version=\"1.0.4\"><rules><rule uuid=\"%s\"><descr>x</descr><action>pass</action></rule>"
                       "</rules></Filter></Firewall></OPNsense></opnsense>" % uid).encode()
    section = run(one("u-1"), one("u-2"))["sections"]["rules"]
    assert section["counts"]["rekeyed"] == 1 and section["counts"]["changed"] == 0 and section["severity"] == "low"
    both = run(one("u-1"), one("u-2").replace(b"pass", b"block"))["sections"]["rules"]
    assert both["counts"]["rekeyed"] == 1 and both["counts"]["changed"] == 1 and both["severity"] == "high"


def test_a_new_identifier_with_a_changed_value_stays_removed_plus_added_and_high():
    result = run(cfg(), cfg(rule_uuid="bbbb-2", rule_action="block"))
    section = result["sections"]["rules"]
    assert section["counts"]["removed"] == 1 and section["counts"]["added"] == 1 and section["counts"]["rekeyed"] == 0 and section["severity"] == "high"


# ── the list that was cut ───────────────────────────────────────────────────────────────────────────────────────

def _many(n, action="pass"):
    return "".join(f'<rule uuid="m-{i}"><descr>r{i}</descr><action>{action}</action></rule>' for i in range(n))


def test_a_cut_area_is_never_clean_and_a_change_behind_the_cut_changes_the_fingerprint():
    base = cfg(rules_extra=_many(600))
    first = cfg(rules_extra=_many(600, "block"))
    second = cfg(rules_extra=_many(600, "block").replace('<descr>r599</descr><action>block', '<descr>r599</descr><action>reject'))
    a, b = run(base, first), run(base, second)
    assert a["sections"]["rules"]["truncated"] is True and a["clean"] is False and a["sections"]["rules"]["severity"] == "high"
    assert a["sections"]["rules"]["fp"] != b["sections"]["rules"]["fp"]       # the entries shown are the same 500, the last rule is not among them


def test_a_cut_area_keeps_its_table_level_even_when_the_shown_entries_are_all_low():
    base = cfg(rules_extra="".join(f'<rule uuid="m-{i}"><descr>r{i}</descr></rule>' for i in range(600)))
    new = cfg(rules_extra="".join(f'<rule uuid="m-{i}"><descr>q{i}</descr></rule>' for i in range(600)))
    section = run(base, new)["sections"]["rules"]
    assert section["truncated"] is True and section["severity"] == "high"


# ── secrets and fingerprints ────────────────────────────────────────────────────────────────────────────────────

def test_a_changed_secret_is_a_change_and_neither_secret_nor_mark_reaches_the_summary():
    result = run(cfg(), cfg(pw=PW_B))
    assert result["sections"]["users"]["severity"] == "high" and result["sections"]["users"]["counts"]["changed"] == 1
    entry = result["sections"]["users"]["changed"][0]
    assert entry["before"].startswith("‹") and entry["before"] != entry["after"]              # the mark is in the on-demand result (never the secret) ...
    assert PW_A not in json.dumps(result) and PW_B not in json.dumps(result)
    stored = json.dumps(bc.summarize(result))
    assert "‹" not in stored and PW_A not in stored and PW_B not in stored          # ... and never in what is stored


def test_the_fingerprint_is_the_same_every_night_with_a_fixed_key_and_changes_with_another_key():
    old, new = cfg(), cfg(pw=PW_B, ts=1700009999.5)
    one, two = run(old, new), run(old, cfg(pw=PW_B, ts=1700019999.5))          # the next night: only the stamps differ again
    assert one["sections"]["users"]["fp"] == two["sections"]["users"]["fp"]
    assert run(old, new, key=b"other-key-" * 4)["sections"]["users"]["fp"] != one["sections"]["users"]["fp"]
    # the marks of a secret depend on the key, so a random key per run would change the fingerprint every night (reason for the fixed key)
    assert run(old, new, key=b"x" * 32)["sections"]["users"]["changed"][0]["after"] != one["sections"]["users"]["changed"][0]["after"]


def test_a_new_change_in_the_same_area_gives_a_new_fingerprint_and_a_shrinking_one_a_different_one():
    both = run(cfg(), cfg(rule_action="block", rule_descr="x"))["sections"]["rules"]["fp"]
    one = run(cfg(), cfg(rule_action="block"))["sections"]["rules"]["fp"]
    assert both != one and len(both) == 16 and len(one) == 16


def test_the_area_fingerprint_does_not_depend_on_the_baseline_or_the_firewall_only_on_the_difference():
    a = run(cfg(alias_ip="203.0.113.1"), cfg(alias_ip="203.0.113.2", ts=1700005555.5))
    b = run(cfg(alias_ip="203.0.113.1", ts=1699999999.0), cfg(alias_ip="203.0.113.2"))
    assert a["sections"]["aliases"]["fp"] == b["sections"]["aliases"]["fp"]


# ── what is stored ──────────────────────────────────────────────────────────────────────────────────────────────

def test_the_stored_summary_holds_counts_levels_fingerprints_and_at_most_three_generalised_paths_no_values_no_names():
    users = '<user><uid>10</uid><name>anna</name><descr>geheimprojekt</descr><password>' + PW_B + '</password></user>'
    host = "".join(f'<host uuid="h-{i}"><hostname>geheimhost{i}</hostname><server>192.0.2.{i + 1}</server></host>' for i in range(5))
    result = run(cfg(), cfg(users_extra=users, unbound_hosts=host, alias_ip="203.0.113.9", rule_descr="geheimprojekt neu"))
    rows = bc.summarize(result)
    text = json.dumps(rows)
    for word in ("anna", "geheimprojekt", "geheimhost", "192.0.2.", "203.0.113.9", "h-1", "al-1", "aaaa-1"):
        assert word not in text, word
    by_area = {r["area"]: r for r in rows}
    assert set(by_area) == {"users", "unbound", "aliases", "rules"}
    assert all(set(r) == {"area", "severity", "changed", "added", "removed", "reordered", "rekeyed", "suppressed", "truncated", "expected", "fp", "paths"} for r in rows)
    assert all(len(r["paths"]) <= 3 and all("[" not in p for p in r["paths"]) for r in rows)
    assert by_area["unbound"]["added"] == 5 and by_area["unbound"]["paths"] == ["OPNsense/unboundplus/hosts/host"]
    assert by_area["users"]["severity"] == "high" and by_area["rules"]["severity"] == "low" and by_area["rules"]["paths"] == ["OPNsense/Firewall/Filter/rules/rule/descr"]
    assert [r["area"] for r in rows] == ["rules", "aliases", "unbound", "users"]


def test_summaries_are_in_the_order_of_the_areas_of_the_model():
    result = run(cfg(), cfg(alias_ip="203.0.113.9", rule_action="block"))
    assert [r["area"] for r in bc.summarize(result)] == ["rules", "aliases"]


def test_a_path_that_cannot_be_trusted_is_not_stored():
    assert bc.generalise("OPNsense/Firewall/Filter/rules/rule[a]b]/descr") is None
    assert bc.generalise("system/user[anna]/@disabled") == "system/user/@disabled"
    assert bc.generalise("system/user[a b]/na<me") is None                  # an element name with characters outside the plain set
    assert bc.generalise("a/" + "b" * 200) is None


# ── what OPNexus rolled out itself ──────────────────────────────────────────────────────────────────────────────

def test_expected_entries_do_not_count_toward_level_or_fingerprint_but_are_counted_and_listed():
    seen = []

    def expected(area, kind, entry):
        seen.append((area, kind))
        return area == "rules"
    result = run(cfg(), cfg(rule_action="block", alias_ip="203.0.113.9"), expected=expected)
    rules, aliases = result["sections"]["rules"], result["sections"]["aliases"]
    assert rules["severity"] == sev.EXPECTED and rules["fp"] is None and rules["counts"]["expected"] == 1 and rules["changed"][0]["expected"] is True
    assert aliases["severity"] == "medium" and aliases["fp"]
    rows = {r["area"]: r for r in bc.summarize(result)}
    assert rows["rules"]["severity"] == "expected" and rows["rules"]["fp"] is None and rows["rules"]["expected"] == 1 and rows["rules"]["paths"] == []
    assert result["clean"] is False                                   # the alias is a real deviation
    only = run(cfg(), cfg(rule_action="block"), expected=lambda a, k, e: True)
    assert only["clean"] is True and only["sections"]["rules"]["severity"] == "expected"


# ── HA sync source and the total fingerprint ───────────────────────────────────────────────────────────────────

def test_the_sync_source_is_the_node_that_has_a_sync_target():
    assert bc.sync_source(cfg(sync_to="192.0.2.2")) is True
    assert bc.sync_source(cfg(sync_to="")) is False
    assert bc.sync_source(b"<opnsense><system/></opnsense>") is False


def test_the_total_fingerprint_depends_on_the_areas_and_the_baseline_but_is_empty_when_clean():
    rows = bc.summarize(run(cfg(), cfg(rule_action="block")))
    assert bc.total_fingerprint(KEY, rows, "b1") != bc.total_fingerprint(KEY, rows, "b2")
    assert bc.total_fingerprint(KEY, [], "b1") is None
    assert bc.total_fingerprint(KEY, rows, "b1") == bc.total_fingerprint(KEY, rows, "b1")


def test_unknown_nodes_are_reported_without_keys_or_values():
    new = cfg().replace(b"</opnsense>", b"<brandnewmodel><x>1</x></brandnewmodel></opnsense>")
    result = run(cfg(), new)
    assert result["unknown"] == ["brandnewmodel"] and result["sections"]["other"]["severity"] == "low"


def test_anything_that_is_not_a_configuration_is_refused():
    from app.services.backup_diff_service import InvalidConfig
    with pytest.raises(InvalidConfig):
        run(cfg(), b"<html/>")
    with pytest.raises(InvalidConfig):
        run(b"", cfg())


# ── RV3-B2: a pure renumbering of the sequence that keeps the order is not a deviation ─────────────────────────────────────────────

def _seq_rule(ident, seq, descr="r"):
    return f'<rule uuid="{ident}"><sequence>{seq}</sequence><descr>{descr}</descr><action>pass</action></rule>'


def _seq_cfg(*rules, ts=1700000000.0):
    return cfg(ts=ts, rules_extra="".join(_seq_rule(i, s, d) for i, s, d in rules))


BASE_RULES = (("lan-v4", 1, "Default allow LAN"), ("lan-v6", 11, "Default allow LAN IPv6"), ("late", 200, "late"))


def test_a_top_rule_that_renumbers_the_others_without_changing_their_order_is_noise_for_the_rules():
    """OPNsense (moveRuleBefore) gives the rule that was moved to the top the old first number and renumbers the others: 1 -> 51, 11 -> 101. Their order is unchanged."""
    newest = _seq_cfg(("top", 1, "top"), ("lan-v4", 51, "Default allow LAN"), ("lan-v6", 101, "Default allow LAN IPv6"), ("late", 200, "late"), ts=1700009999.5)
    result = run(_seq_cfg(*BASE_RULES), newest, expected=lambda area, kind, entry: kind == "added" and "top" in entry["path"])
    assert result["clean"] is True and result["sections"]["rules"]["changed"] == [] and result["sections"]["rules"]["counts"]["expected"] == 1
    assert result["suppressed"]["rules"] >= 2                                       # counted as noise, not dropped silently


def test_the_renumbering_alone_without_any_expected_entry_shows_no_changed_sequence():
    newest = _seq_cfg(("top", 1, "top"), ("lan-v4", 51, "Default allow LAN"), ("lan-v6", 101, "Default allow LAN IPv6"), ("late", 200, "late"), ts=1700009999.5)
    sec = run(_seq_cfg(*BASE_RULES), newest)["sections"]["rules"]
    assert sec["changed"] == [] and len(sec["added"]) == 1 and sec["counts"]["changed"] == 0          # only the new rule itself is listed


def test_the_numbers_staying_changed_after_the_top_rule_was_deleted_do_not_alarm_either():
    after = _seq_cfg(("lan-v4", 51, "Default allow LAN"), ("lan-v6", 101, "Default allow LAN IPv6"), ("late", 200, "late"), ts=1700009999.5)
    result = run(_seq_cfg(*BASE_RULES), after)
    assert result["clean"] is True and result["sections"] == {} and result["suppressed"]["rules"] >= 2


def test_a_real_reordering_of_two_rules_is_still_a_deviation():
    swapped = _seq_cfg(("lan-v4", 11, "Default allow LAN"), ("lan-v6", 1, "Default allow LAN IPv6"), ("late", 200, "late"), ts=1700009999.5)
    sec = run(_seq_cfg(*BASE_RULES), swapped)["sections"]["rules"]
    assert {e["path"].rsplit("/", 1)[-1] for e in sec["changed"]} == {"sequence"} and len(sec["changed"]) == 2 and sec["severity"] == "high"


def test_rv6_the_before_column_of_a_swap_after_a_renumbering_is_the_number_of_the_baseline_file():
    """RV3-V1: the baseline holds 1 / 11; the firewall renumbered to 51 / 101 and somebody then swapped the two by hand. The Before value is what the baseline file says."""
    swapped = _seq_cfg(("lan-v4", 101, "Default allow LAN"), ("lan-v6", 51, "Default allow LAN IPv6"), ("late", 200, "late"), ts=1700009999.5)
    sec = run(_seq_cfg(*BASE_RULES), swapped)["sections"]["rules"]
    assert {e["path"].split("[")[1].split("]")[0]: (e["before"], e["after"]) for e in sec["changed"]} == {"lan-v4": ("1", "101"), "lan-v6": ("11", "51")}


def test_rv6_a_whole_filter_rule_is_shown_with_every_field_not_cut_at_forty_leaves():
    """RV4-V4: the "All fields" fold ended with "+14 more": a rule has about 55 fields."""
    leaves = "".join(f"<f{i}>v{i}</f{i}>" for i in range(60))
    sec = run(cfg(), cfg(rules_extra=f'<rule uuid="big-1"><descr>big</descr>{leaves}</rule>', ts=1700009999.5))["sections"]["rules"]
    value = sec["added"][0]["value"]
    assert "\u2026" not in value and len(value) == 61


def test_one_rule_that_jumps_over_another_is_still_a_deviation():
    jumped = _seq_cfg(("lan-v4", 300, "Default allow LAN"), ("lan-v6", 11, "Default allow LAN IPv6"), ("late", 200, "late"), ts=1700009999.5)
    assert run(_seq_cfg(*BASE_RULES), jumped)["clean"] is False


def test_a_sequence_change_next_to_another_change_of_the_same_rule_keeps_the_other_change():
    newest = _seq_cfg(("lan-v4", 51, "Default allow LAN CHANGED"), ("lan-v6", 101, "Default allow LAN IPv6"), ("late", 200, "late"), ts=1700009999.5)
    sec = run(_seq_cfg(*BASE_RULES), newest)["sections"]["rules"]
    assert [e["path"].rsplit("/", 1)[-1] for e in sec["changed"]] == ["descr"]


# ── RV3-V8: the change stamp of a hand edit (updated / created / audit) is bookkeeping, never a deviation of its own ────────────────

def _stamped(ident, descr, *, user="root", t="1797815515.21", node="updated", extra=""):
    stamp = f"<{node}><username>{user}</username><time>{t}</time><description>/ui made changes</description></{node}>"
    return f'<rule uuid="{ident}"><descr>{descr}</descr><action>pass</action>{stamp}{extra}</rule>'


def _stamp_cfg(*rules, ts=1700000000.0):
    return cfg(ts=ts, rules_extra="".join(rules))


def test_only_the_change_stamp_of_a_rule_differs_is_no_deviation_and_counted_as_suppressed():
    old = _stamp_cfg(_stamped("x-1", "web", user="opnx-lab", t="1797815500.1"))
    new = _stamp_cfg(_stamped("x-1", "web", user="root", t="1797815999.9"), ts=1700009999.5)
    result = run(old, new)
    assert result["clean"] is True and result["sections"] == {} and result["suppressed"]["rules"] >= 2


def test_a_real_change_keeps_only_the_real_field_and_the_stamp_is_dropped():
    old = _stamp_cfg(_stamped("x-1", "web", user="opnx-lab", t="1797815500.1"))
    new = _stamp_cfg(_stamped("x-1", "web", user="root", t="1797815999.9").replace("<action>pass", "<action>block"), ts=1700009999.5)
    sec = run(old, new)["sections"]["rules"]
    assert [e["path"].rsplit("/", 1)[-1] for e in sec["changed"]] == ["action"] and sec["counts"]["changed"] == 1 and sec["suppressed"] >= 2


def test_a_created_stamp_that_appears_or_changes_is_bookkeeping_too():
    old = _stamp_cfg(_stamped("x-1", "web", node="created", t="1797815500.1"))
    new = _stamp_cfg(_stamped("x-1", "web", node="created", t="1797815999.9", user="root", extra="<updated><username>root</username><time>1797816000.0</time></updated>"), ts=1700009999.5)
    assert run(old, new)["clean"] is True


def test_the_stamp_of_a_rule_that_had_none_before_is_bookkeeping():
    old = _stamp_cfg('<rule uuid="x-1"><descr>web</descr><action>pass</action></rule>')
    new = _stamp_cfg(_stamped("x-1", "web"), ts=1700009999.5)
    assert run(old, new)["clean"] is True


def test_the_mvc_audit_node_is_bookkeeping_too():
    old = _stamp_cfg('<rule uuid="x-1"><descr>web</descr><action>pass</action><audit><updated>1</updated></audit></rule>')
    new = _stamp_cfg('<rule uuid="x-1"><descr>web</descr><action>pass</action><audit><updated>2</updated></audit></rule>', ts=1700009999.5)
    assert run(old, new)["clean"] is True


def test_a_field_that_is_only_called_updated_in_another_area_is_still_reported():
    host = '<host uuid="h-1"><hostname>www</hostname><domain>example.test</domain><server>192.0.2.9</server><updated>a</updated></host>'
    host2 = host.replace("<updated>a", "<updated>b")
    result = run(cfg(unbound_hosts=host), cfg(unbound_hosts=host2, ts=1700009999.5))
    assert result["clean"] is False


def test_a_whole_new_rule_with_a_stamp_is_still_one_added_entry():
    new = _stamp_cfg(_stamped("x-2", "new"), ts=1700009999.5)
    sec = run(cfg(), new)["sections"]["rules"]
    assert len(sec["added"]) == 1 and sec["counts"]["added"] == 1


def test_the_change_stamp_of_a_legacy_port_forward_without_item_key_is_bookkeeping_too():
    def nat_cfg(port, user, t, ts):
        return (f'<?xml version="1.0"?><opnsense><system><hostname>a</hostname></system><nat><rule><descr>pf</descr><protocol>tcp</protocol><local-port>{port}</local-port>'
                f'<updated><username>{user}</username><time>{t}</time></updated></rule></nat><revision><username>root</username><time>{ts}</time></revision></opnsense>').encode()
    sec = bc.compare(nat_cfg(80, "a", "1.0", "1700000000.0"), nat_cfg(81, "b", "2.0", "1700009999.5"), KEY)["sections"]["nat"]
    assert [e["path"] for e in sec["changed"]] == ["nat/rule/local-port"] and sec["counts"]["changed"] == 1
