"""RV9 B3: the "Changed" row of an item that is alone in its list names the item (the path of such a change has no key)."""
from app.services import baseline_compare as bc, baseline_map

KEY = b"k" * 32
UUID = "4c2d6a1e-8f3b-4f6e-9d3a-1b2c3d4e5f60"


def nat(target, descr="RV9 port forward", uuid=UUID):
    return (f'<?xml version="1.0"?><opnsense><system><hostname>a</hostname></system><nat><rule uuid="{uuid}"><descr>{descr}</descr><protocol>tcp</protocol>'
            f'<target>{target}</target></rule></nat><revision><username>root</username><time>1700000000</time></revision></opnsense>').encode()


def test_changed_single_item_has_no_key_in_the_path_but_a_label():
    old, new = nat("192.0.2.30"), nat("192.0.2.31")
    sec = bc.compare(old, new, KEY)["sections"]["nat"]
    path = sec["changed"][0]["path"]
    assert path == "nat/rule/target"                                              # the compare itself is unchanged (fingerprints stay as they are)
    labels = {**baseline_map.item_labels(old), **baseline_map.item_labels(new)}
    single = {**baseline_map.single_item_labels(old), **baseline_map.single_item_labels(new)}
    assert baseline_map.label_of_path(path, labels) is None                       # the old lookup cannot name it
    assert baseline_map.label_of_path(path, labels, single) == "RV9 port forward"


def test_a_list_with_two_items_is_not_labelled_by_tag_path():
    two = (b'<opnsense><nat><rule uuid="4c2d6a1e-8f3b-4f6e-9d3a-1b2c3d4e5f60"><descr>one</descr></rule>'
           b'<rule uuid="4c2d6a1e-8f3b-4f6e-9d3a-1b2c3d4e5f61"><descr>two</descr></rule></nat></opnsense>')
    assert baseline_map.single_item_labels(two) == {}
    assert baseline_map.single_item_labels(b"<not xml") == {} and baseline_map.single_item_labels(b"") == {}


def test_a_secret_is_never_a_label_and_an_item_without_identifier_has_none():
    xml = (b'<opnsense><x><item uuid="4c2d6a1e-8f3b-4f6e-9d3a-1b2c3d4e5f60"><password>s3</password></item></x>'
           b'<y><item><name>no id</name></item></y></opnsense>')
    assert baseline_map.single_item_labels(xml) == {}


def test_a_path_with_a_key_still_uses_the_key():
    assert baseline_map.label_of_path("a/b[abcdefgh-1]/d", {"abcdefgh-1": "named"}, {"a/b": "other"}) == "named"
    assert baseline_map.label_of_path("system/hostname", {}, {"nat/rule": "x"}) is None


def test_single_label_says_which_segment_it_names():
    single = {"nat/rule": "RV9 port forward"}
    assert baseline_map.single_label("nat/rule/target", single) == ("RV9 port forward", 1)
    assert baseline_map.single_label("nat/other/target", single) is None
    assert baseline_map.single_label("nat", single) is None


def test_the_entry_of_the_answer_carries_label_and_segment():
    from app.routers.baselines import _entry_out
    entry = {"id": "x", "severity": "high", "reason": "r", "path": "nat/rule/target", "before": "192.0.2.30", "after": "192.0.2.31"}
    out = _entry_out(entry, True, {}, {"nat/rule": "RV9 port forward"})
    assert out["label"] == "RV9 port forward" and out["label_at"] == 1
    keyed = _entry_out({**entry, "path": "nat/rule[4c2d6a1e-8f3b-4f6e-9d3a-1b2c3d4e5f60]/target"}, True, {"4c2d6a1e-8f3b-4f6e-9d3a-1b2c3d4e5f60": "n"}, {"nat/rule": "other"})
    assert keyed["label"] == "n" and "label_at" not in keyed
    assert "label" not in _entry_out(entry, False, {}, {"nat/rule": "x"})
