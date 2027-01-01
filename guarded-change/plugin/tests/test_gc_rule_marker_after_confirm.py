"""0.1.40: the Guarded Change marker leaves the description once the operation is confirmed (the rule reads as written and as
OPNexus deploys it); a description someone else changed meanwhile stays as it is; a changed rule (op set) has no marker."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_type_rule as R  # noqa: E402

U = "11111111-2222-3333-4444-555555555555"


@pytest.fixture
def fw(monkeypatch):
    state = {"rule": {"description": "Block 18087 [gc:abcd1234]", "action": "block"}, "sets": []}

    def php(*a):
        if a[0] == "get":
            return {"rule": dict(state["rule"])}
        if a[0] == "set":
            state["sets"].append((a[1], json.loads(a[2])))
            state["rule"].update(json.loads(a[2]))
            return {"status": "ok", "uuid": a[1], "rule": dict(state["rule"])}
        raise AssertionError(a)
    monkeypatch.setattr(R, "php", php)
    return state


def journal(op="add"):
    return {"change": {"op": op, "rule": {}}, "uuid": U, "marker": "[gc:abcd1234]",
            "post": {"description": "Block 18087 [gc:abcd1234]", "action": "block"}}


def test_the_marker_goes_after_the_confirmation_and_the_journal_follows(fw):
    d = journal()
    R.RuleType().after_confirm(d)
    assert fw["sets"] == [(U, {"description": "Block 18087"})]
    assert d["post"]["description"] == "Block 18087" and d["marker_removed"] is True


def test_a_description_someone_changed_meanwhile_stays(fw):
    fw["rule"]["description"] = "renamed by someone"
    d = journal()
    R.RuleType().after_confirm(d)
    assert fw["sets"] == [] and "marker_removed" not in d


def test_a_changed_rule_carries_no_marker_and_is_left_alone(fw):
    R.RuleType().after_confirm(journal("set"))
    assert fw["sets"] == []
