"""Readable text for what a firewall answers when it refuses a change (1.47 fix A, finding 2): no raw JSON, never cut in the middle of a word,
no secrets, and the "category is in use" refusal of OPNsense turned into one sentence with the names of the rules."""
import json

import pytest

from app.services import firewall_errors

LIVE_IN_USE = {
    "errorMessage": "Filter - opnexus-test-hand-cat edited {Filter.rules.rule.11111111-2222-3333-4444-555555555555}\n",
    "errorTitle": "Item categories.category {opnexus-test-b} in use by:",
    "errorLevel": "error",
}


def test_a_validation_becomes_field_and_message_without_json():
    text = firewall_errors.readable({"result": "failed", "validations": {"rule.trackif": "The rule interface requires a prefix ID for association."}})
    assert text == "trackif: The rule interface requires a prefix ID for association."
    assert not any(c in text for c in '{}[]"')


def test_several_validations_are_joined_and_a_list_of_messages_too():
    text = firewall_errors.readable({"result": "failed", "validations": {"rule.source_net": "Invalid prefix.", "rule.interface": ["A", "B"]}})
    assert text == "source_net: Invalid prefix.; interface: A B"


def test_title_and_message_become_one_sentence_without_the_model_path():
    text = firewall_errors.readable(LIVE_IN_USE)
    assert text == "Item categories.category {opnexus-test-b} in use by: Filter - opnexus-test-hand-cat edited"
    assert "11111111" not in text


def test_a_long_text_is_cut_between_words_with_an_ellipsis():
    words = " ".join(f"word{i}" for i in range(200))
    text = firewall_errors.readable({"validations": {"rule.description": words}}, limit=100)
    assert text.endswith("…") and len(text) <= 101
    kept = text[len("description: "):-1].split(" ")
    assert kept == words.split(" ")[:len(kept)], "only whole words are kept"


def test_whole_validations_are_kept_and_the_rest_is_dropped_with_an_ellipsis():
    data = {"validations": {f"rule.f{i}": "message number %d is here" % i for i in range(30)}}
    text = firewall_errors.readable(data, limit=120)
    assert text.endswith("…") and len(text) <= 121
    assert text.startswith("f0: message number 0 is here; f1: ")
    assert all(part.endswith("is here") or part.endswith("…") for part in text.split("; ")), "no half message"


def test_secrets_never_appear():
    text = firewall_errors.readable({"validations": {"ipsec.pre_shared_key": "psk-MARKER", "rule.description": "bad value api-key-MARKER"}}, "api-key-MARKER")
    assert "psk-MARKER" not in text and "api-key-MARKER" not in text
    assert "description: bad value" in text


@pytest.mark.parametrize("data", [None, [], "", 5, {}, {"result": "failed"}, {"status": "error"}])
def test_an_unknown_shape_still_gives_text(data):
    assert isinstance(firewall_errors.readable(data), str)


def test_a_json_string_is_read_like_the_parsed_body():
    assert firewall_errors.readable(json.dumps({"validations": {"rule.x": "No."}})) == "x: No."


def test_the_rules_that_use_a_category_are_found_in_the_refusal():
    assert firewall_errors.in_use_rule_names(LIVE_IN_USE) == ["opnexus-test-hand-cat"]


def test_several_rules_one_per_line_without_duplicates():
    body = dict(LIVE_IN_USE, errorMessage="Filter - one edited {Filter.rules.rule.11111111-2222-3333-4444-555555555555}\n"
                "Filter - two edited {Filter.rules.rule.11111111-2222-3333-4444-555555555556}\nFilter - one edited {Filter.rules.rule.11111111-2222-3333-4444-555555555557}")
    assert firewall_errors.in_use_rule_names(body) == ["one", "two"]


def test_another_refusal_is_not_an_in_use_refusal():
    assert firewall_errors.in_use_rule_names({"errorTitle": "Filter", "errorMessage": "Unexpected error, check log for details"}) is None
    assert firewall_errors.in_use_rule_names(None) is None
    assert firewall_errors.in_use_rule_names("text") is None


def test_the_in_use_without_any_name_is_still_an_in_use_refusal():
    assert firewall_errors.in_use_rule_names({"errorTitle": "Item categories.category {x} in use by:", "errorMessage": ""}) == []


def test_the_sentence_names_at_most_three_rules():
    assert firewall_errors.in_use_sentence(["a"]) == "Kategorie wird noch von Regeln benutzt: a"
    assert firewall_errors.in_use_sentence(["a", "b", "c"]) == "Kategorie wird noch von Regeln benutzt: a, b, c"
    assert firewall_errors.in_use_sentence(["a", "b", "c", "d"]) == "Kategorie wird noch von Regeln benutzt: a, b, c und weitere"
    assert firewall_errors.in_use_sentence([]) == "Kategorie wird noch von Regeln benutzt"
