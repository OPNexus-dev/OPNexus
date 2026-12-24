"""1.47 A-4 S7: the translation of an object of a backup into the language of OPNexus (`baseline_map`) and the "rolled out by OPNexus itself" hook built on it.

Pure tests, synthetic files (addresses only from 192.0.2.x / 198.51.100.x / 203.0.113.x / 2001:db8::). The rule of the hook is: doubt means alarm. So each
condition has a test that shows the alarm when only that one is missing: no deployment of this firewall, status not success, rolled out before the baseline, a
kind without translation, an object that differs from what was sent (a change by hand afterwards), a field OPNexus never sends, a removed object."""
import pytest

from app.models.alias import FirewallAlias
from app.models.npt import NptRule
from app.models.one_to_one import OneToOneRule
from app.models.outbound_nat import OutboundNatRule
from app.models.port_forward import PortForwardRule
from app.models.rule import FirewallRule
from app.services import baseline_compare as bc, baseline_map as bm
from app.services.backup_diff_service import InvalidConfig

KEY = b"k" * 32
WHEN = "2026-12-19T10:00:00+00:00"

# kind -> (model object as OPNexus holds it, a field of the payload that a hand change would alter, the new XML text of it)
OBJECTS = {
    "rule": (lambda: FirewallRule(description="allow web", interface="lan", direction="in", ipprotocol="inet", protocol="TCP", action="pass",
                                  source_net="198.51.100.0/24", source_port=None, destination_net="any", destination_port="443", enabled=True, log=False,
                                  placement="end"), "destination_port", "8443"),
    "alias": (lambda: FirewallAlias(name="web_hosts", type="host", content="203.0.113.7\n203.0.113.8", description="web servers", enabled=True),
              "content", "203.0.113.7\n203.0.113.99"),
    "port_forward": (lambda: PortForwardRule(description="ssh in", interface="wan", ipprotocol="inet", protocol="TCP", source_net="any", source_port=None,
                                             destination_net="198.51.100.5", destination_port="22", target="192.0.2.10", local_port="22", natreflection="",
                                             enabled=True), "target", "192.0.2.99"),
    "outbound_nat": (lambda: OutboundNatRule(description="snat lan", interface="wan", source_net="192.0.2.0/24", destination_net="any", source_not=False,
                                             destination_not=False, enabled=True, ipprotocol="inet", protocol="any", source_port=None, destination_port=None,
                                             target="wanip", target_port=None), "source_net", "192.0.2.128/25"),
    "one_to_one": (lambda: OneToOneRule(description="binat web", interface="wan", source_net="192.0.2.10", destination_net="any", source_not=False,
                                        destination_not=False, enabled=True, type="binat", external="198.51.100.10", natreflection="", log=False),
                   "external", "198.51.100.99"),
    "npt": (lambda: NptRule(description="v6 map", interface="wan", source_net="2001:db8:1::/48", destination_net="2001:db8:2::/48", trackif="",
                            enabled=True, log=False), "destination_net", "2001:db8:3::/48"),
}
UUIDS = {kind: f"{n:08d}-aaaa-4bbb-8ccc-000000000000" for n, kind in enumerate(OBJECTS, 1)}


def _payload(kind):
    spec = bm.SPECS[kind]
    return spec.payload(OBJECTS[kind][0]())


def _el(tag, value):
    if isinstance(value, dict):
        return f"<{tag}>" + "".join(_el(k, v) for k, v in value.items()) + f"</{tag}>"
    return f"<{tag}>{value}</{tag}>"


def _item(kind, ident=None, **changes):
    """The XML element of the object as OPNsense stores it: what OPNexus sends, plus fields it keeps for itself (sequence, ...)."""
    payload = {k: v for k, v in _payload(kind).items() if k != "placement"}
    payload.update(changes)                                   # a field of the payload, or one outside it (a hand-set one)
    return f'<rule uuid="{ident or UUIDS[kind]}">' + "".join(_el(k, v) for k, v in payload.items()) + "<sequence>7</sequence></rule>"


def _alias_item(ident=None, **changes):
    return _item("alias", ident, **changes).replace("<rule ", "<alias ").replace("</rule>", "</alias>")


def _xml(**items):
    """A configuration with the given items (kind -> list of element texts)."""
    def box(kind):
        return "".join(items.get(kind, []))
    return f"""<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw-a</hostname></system>
  <OPNsense><Firewall>
    <Filter version="1.0.4" persisted_at="1700000000.00"><rules>{box('rule')}</rules><snatrules>{box('outbound_nat')}</snatrules><onetoone>{box('one_to_one')}</onetoone><npt>{box('npt')}</npt></Filter>
    <Alias version="1.0.1"><aliases>{box('alias')}</aliases></Alias>
    <DNat version="1.0.0">{box('port_forward')}</DNat>
  </Firewall></OPNsense>
</opnsense>""".encode()


def _full(kind, ident=None, **changes):
    return _alias_item(ident, **changes) if kind == "alias" else _item(kind, ident, **changes)


def _hook(deployments, newest):
    return bm.Expectation(newest, {(kind, ident): (payload, WHEN) for (kind, ident), payload in deployments.items()})


def _deployed(*kinds, ident=None):
    return {(kind, ident or UUIDS[kind]): {k: v for k, v in _payload(kind).items()} for kind in kinds}


def _run(old, new, deployments):
    return bc.compare(old, new, KEY, _hook(deployments, new))


# ── where an entry belongs ──────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("path,expect", [
    ("OPNsense/Firewall/Alias/aliases/alias[11111111-aaaa-4bbb-8ccc-000000000000]/content", ("alias", "11111111-aaaa-4bbb-8ccc-000000000000", "content")),
    ("OPNsense/Firewall/Alias/aliases/alias[11111111-aaaa-4bbb-8ccc-000000000000]", ("alias", "11111111-aaaa-4bbb-8ccc-000000000000", None)),
    ("OPNsense/Firewall/Alias/aliases/alias/content", ("alias", None, "content")),
    ("OPNsense/Firewall/DNat/rule[11111111-aaaa-4bbb-8ccc-000000000000]/source/network", ("port_forward", "11111111-aaaa-4bbb-8ccc-000000000000", "source.network")),
    ("OPNsense/Firewall/Filter/snatrules/rule[11111111-aaaa-4bbb-8ccc-000000000000]/target", ("outbound_nat", "11111111-aaaa-4bbb-8ccc-000000000000", "target")),
    ("OPNsense/Firewall/Filter/rules/rule[11111111-aaaa-4bbb-8ccc-000000000000]/audit/updated", ("rule", "11111111-aaaa-4bbb-8ccc-000000000000", "audit.updated")),
])
def test_locate_finds_kind_key_and_field(path, expect):
    where = bm.locate(path)
    assert (where.kind, where.key, where.rest) == expect


@pytest.mark.parametrize("path", [
    "OPNsense/Firewall/Filter/rules",                                     # the list itself (a reordering), not an object
    "OPNsense/Firewall/Filter/rules/rule[x]/description",                  # a key that is no identifier
    "OPNsense/Firewall/Filter/rules/rule[11111111-aaaa-4bbb-8ccc-000000000000]/a[b]/c",   # a bracket in the rest
    "OPNsense/Firewall/Filter/rules/rulebook[11111111-aaaa-4bbb-8ccc-000000000000]",     # a longer element name
    "OPNsense/Firewall/Filter/general/enable",
    "system/user[root]/name",
    "",
])
def test_locate_refuses_what_is_not_one_object_of_the_six_kinds(path):
    assert bm.locate(path) is None


# ── reading the objects ─────────────────────────────────────────────────────────────────────────────────────────

def test_objects_are_read_by_kind_and_identifier_and_nested_fields_are_dotted():
    objs = bm.Objects(_xml(rule=[_item("rule")], alias=[_alias_item()], port_forward=[_item("port_forward")]))
    assert objs.uuids("rule") == [UUIDS["rule"]] and objs.sole("alias") == UUIDS["alias"]
    assert objs.fields("rule", UUIDS["rule"])["destination_port"] == "443"
    assert objs.fields("port_forward", UUIDS["port_forward"])["source.network"] == "any"
    assert objs.uuids("npt") == [] and objs.sole("npt") is None


def test_secret_looking_leaves_are_dropped_while_reading_and_odd_items_are_not_plain():
    secret = "<password>hunter2-hunter2</password>"
    xml = _xml(alias=[_alias_item().replace("</alias>", secret + "</alias>"),
                      '<alias uuid="short"><name>x</name></alias>',                                            # an identifier that is none
                      _alias_item("22222222-aaaa-4bbb-8ccc-000000000000").replace("</alias>", "<name>twice</name></alias>")])
    objs = bm.Objects(xml)
    assert "password" not in objs.fields("alias", UUIDS["alias"])
    assert objs.uuids("alias") == [UUIDS["alias"], "22222222-aaaa-4bbb-8ccc-000000000000"]
    assert objs.fields("alias", "22222222-aaaa-4bbb-8ccc-000000000000") is None       # a repeated leaf: not a plain field


@pytest.mark.parametrize("raw", [b"", b"   ", b"<not-xml", b"<other/>", b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><opnsense>&a;</opnsense>'])
def test_a_file_that_is_no_configuration_raises_invalid_config(raw):
    with pytest.raises(InvalidConfig):
        bm.Objects(raw)


# ── the translation: what OPNexus sent is what the file says ────────────────────────────────────────────────────

@pytest.mark.parametrize("kind", list(OBJECTS))
def test_an_object_that_was_rolled_out_translates_back_to_exactly_what_was_sent(kind):
    objs = bm.Objects(_xml(**{kind: [_full(kind)]}))
    assert bm.matches_payload(kind, objs.fields(kind, UUIDS[kind]), _payload(kind)) is True


@pytest.mark.parametrize("kind", list(OBJECTS))
def test_one_field_changed_by_hand_is_no_longer_what_was_sent(kind):
    _, field, new = OBJECTS[kind]
    objs = bm.Objects(_xml(**{kind: [_full(kind, **{field: new})]}))
    assert bm.matches_payload(kind, objs.fields(kind, UUIDS[kind]), _payload(kind)) is False


@pytest.mark.parametrize("kind", list(OBJECTS))
def test_no_payload_or_a_missing_object_never_matches(kind):
    objs = bm.Objects(_xml(**{kind: [_full(kind)]}))
    assert bm.matches_payload(kind, objs.fields(kind, UUIDS[kind]), None) is False
    assert bm.matches_payload(kind, None, _payload(kind)) is False


def test_the_placement_of_a_rule_is_not_part_of_the_comparison():
    payload = dict(_payload("rule"), placement="top")           # remembered by OPNexus, never sent, so never in the file
    objs = bm.Objects(_xml(rule=[_item("rule")]))
    assert bm.matches_payload("rule", objs.fields("rule", UUIDS["rule"]), payload) is True


def test_an_object_opnexus_cannot_describe_without_distortion_is_not_translated():
    # a rule with an inverted source and one that is not quick: the take-over refuses them, so they never count as "what OPNexus sent"
    objs = bm.Objects(_xml(rule=[_item("rule", source_not="1")]))
    values, reasons = bm.translate("rule", objs.fields("rule", UUIDS["rule"]))
    assert values is None and "negated_source" in reasons
    objs = bm.Objects(_xml(rule=[_item("rule", quick="0")]))
    assert bm.matches_payload("rule", objs.fields("rule", UUIDS["rule"]), _payload("rule")) is False


def test_a_kind_that_is_switched_off_is_not_translated(monkeypatch):
    monkeypatch.setitem(bm.SPECS, "alias", bm.Spec(**{**bm.SPECS["alias"].__dict__, "enabled": False}))
    assert bm.translate("alias", {"name": "x"}) == (None, ["kind_unsupported"])
    assert bm.translate("nonsense", {}) == (None, ["kind_unsupported"])


# ── the hook inside the real comparison ─────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("kind", list(OBJECTS))
def test_an_object_that_opnexus_rolled_out_is_expected_and_the_comparison_is_clean(kind):
    old, new = _xml(), _xml(**{kind: [_full(kind)]})
    result = _run(old, new, _deployed(kind))
    assert result["clean"] is True
    section = next(iter(result["sections"].values()))
    entry = section["added"][0]
    assert entry["expected"] is True and entry["severity"] == "expected" and entry["rolled_out_at"] == WHEN
    assert section["counts"]["added"] == 0 and section["counts"]["expected"] == 1 and section["fp"] is None
    assert bc.summarize(result)[0]["expected"] == 1 and bc.summarize(result)[0]["fp"] is None


@pytest.mark.parametrize("kind", list(OBJECTS))
def test_the_same_object_without_a_deployment_of_this_firewall_is_a_deviation(kind):
    old, new = _xml(), _xml(**{kind: [_full(kind)]})
    result = _run(old, new, {})
    assert result["clean"] is False
    assert _run(old, new, _deployed(kind, ident="99999999-aaaa-4bbb-8ccc-000000000000"))["clean"] is False       # a deployment, but of another object


@pytest.mark.parametrize("kind", list(OBJECTS))
def test_an_object_changed_by_hand_after_the_rollout_is_a_deviation(kind):
    _, field, new_value = OBJECTS[kind]
    old, new = _xml(), _xml(**{kind: [_full(kind, **{field: new_value})]})
    result = _run(old, new, _deployed(kind))
    assert result["clean"] is False
    assert all(not e.get("expected") for sec in result["sections"].values() for e in sec["added"])


def test_a_rolled_out_change_of_an_existing_object_is_expected_per_field():
    old = _xml(alias=[_alias_item(content="203.0.113.7"), _alias_item("22222222-aaaa-4bbb-8ccc-000000000000", name="other")])
    new = _xml(alias=[_alias_item(), _alias_item("22222222-aaaa-4bbb-8ccc-000000000000", name="other")])
    result = _run(old, new, _deployed("alias"))
    section = result["sections"]["aliases"]
    assert [e["path"].rsplit("/", 1)[-1] for e in section["changed"]] == ["content"]
    assert section["changed"][0]["expected"] is True and result["clean"] is True


def test_the_single_item_of_a_list_has_no_key_in_the_path_and_is_still_found():
    old, new = _xml(alias=[_alias_item(content="203.0.113.7")]), _xml(alias=[_alias_item()])
    entry = _run(old, new, _deployed("alias"))["sections"]["aliases"]["changed"][0]
    assert "[" not in entry["path"] and entry["expected"] is True


def test_a_hand_change_of_a_field_opnexus_never_sends_stays_visible_even_on_a_rolled_out_object():
    old = _xml(rule=[_item("rule")])
    new = _xml(rule=[_item("rule").replace("<sequence>7</sequence>", "<sequence>2</sequence>")])
    result = _run(old, new, _deployed("rule"))
    entry = result["sections"]["rules"]["changed"][0]
    assert entry["path"].endswith("/sequence") and not entry.get("expected") and result["clean"] is False


def test_the_bookkeeping_of_an_item_is_not_a_decision():
    old = _xml(rule=[_item("rule", description="allow web").replace("<sequence>", "<audit><updated>1</updated></audit><sequence>")])
    new = _xml(rule=[_item("rule", description="allow web").replace("<sequence>", "<audit><updated>2</updated></audit><sequence>")])
    result = _run(old, new, _deployed("rule"))
    # RV4: the stamp of an item is dropped by the comparison itself (with or without an item key), so nothing is left to be "expected"
    assert result["clean"] is True and "rules" not in result["sections"]


def test_a_removed_object_is_never_expected_not_even_one_that_opnexus_once_rolled_out():
    old, new = _xml(alias=[_alias_item()]), _xml()
    result = _run(old, new, _deployed("alias"))
    assert result["clean"] is False and result["sections"]["aliases"]["removed"][0].get("expected") is None


def test_another_object_in_the_same_area_is_not_made_expected_by_a_neighbour():
    old = _xml()
    new = _xml(alias=[_alias_item(), _alias_item("33333333-aaaa-4bbb-8ccc-000000000000", name="by_hand", content="203.0.113.50")])
    result = _run(old, new, _deployed("alias"))
    added = result["sections"]["aliases"]["added"]
    assert {e["path"].rsplit("[", 1)[-1][:8]: bool(e.get("expected")) for e in added} == {"00000002": True, "33333333": False}
    assert result["clean"] is False


def test_an_unreadable_newest_file_never_makes_anything_expected():
    hook = bm.Expectation(b"<broken", {("alias", UUIDS["alias"]): (_payload("alias"), WHEN)})
    entry = {"path": f"OPNsense/Firewall/Alias/aliases/alias[{UUIDS['alias']}]", "value": {}}
    assert hook("aliases", "added", entry) is False


def test_the_hook_does_nothing_without_deployments_and_never_for_reordering():
    entry = {"path": f"OPNsense/Firewall/Alias/aliases/alias[{UUIDS['alias']}]", "value": {}}
    assert bm.Expectation(_xml(), {})("aliases", "added", entry) is False
    hook = bm.Expectation(_xml(alias=[_alias_item()]), {("alias", UUIDS["alias"]): (_payload("alias"), WHEN)})
    assert hook("aliases", "reordered", {"path": "OPNsense/Firewall/Alias/aliases/alias"}) is False
    assert hook("aliases", "removed", entry) is False
    assert hook("aliases", "added", entry)["deployed_at"] == WHEN
