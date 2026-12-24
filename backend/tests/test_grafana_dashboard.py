"""1.47 A-6: the Grafana dashboard that ships with OPNexus is valid, has the new row, and names only metrics that the metrics service really emits.

Pure (no database). The dashboard lives in the repository's docs folder, which the build host's test copy (only `backend/`) does not have: there the tests skip."""
import json
import pathlib
import re

import pytest

BACKEND = pathlib.Path(__file__).resolve().parents[1]
DASHBOARD = BACKEND.parent / "docs" / "grafana-opnexus.json"

pytestmark = pytest.mark.skipif(not DASHBOARD.exists(), reason="docs/ is not part of this copy of the tree")


def _dashboard() -> dict:
    return json.loads(DASHBOARD.read_text(encoding="utf-8"))


def _all_panels(d: dict):
    for p in d["panels"]:
        yield p
        yield from p.get("panels", [])


def test_the_dashboard_has_unique_ids_and_the_new_row():
    d = _dashboard()
    ids = [p["id"] for p in _all_panels(d)]
    assert len(ids) == len(set(ids))
    row = next(p for p in d["panels"] if p["id"] == 24)
    assert row["type"] == "row" and "Basislinie" in row["title"] and "Baseline" in row["title"]
    assert {25, 26, 27, 28, 29, 30, 31} <= set(ids)
    assert all(" / " in p["title"] for p in _all_panels(d) if p["id"] >= 24)               # German / English like the others


def test_no_panel_overlaps_another_below_the_first_row():
    boxes = [(p["gridPos"]["x"], p["gridPos"]["y"], p["gridPos"]["w"], p["gridPos"]["h"]) for p in _all_panels(_dashboard()) if p["type"] != "row"]
    for i, (x1, y1, w1, h1) in enumerate(boxes):
        for x2, y2, w2, h2 in boxes[i + 1:]:
            assert x1 + w1 <= x2 or x2 + w2 <= x1 or y1 + h1 <= y2 or y2 + h2 <= y1, ((x1, y1, w1, h1), (x2, y2, w2, h2))


def test_every_metric_the_dashboard_names_is_one_the_service_emits():
    source = (BACKEND / "app" / "services" / "metrics_service.py").read_text(encoding="utf-8")
    emitted = set(re.findall(r'"(opnexus_[a-z0-9_]+)"', source))
    used = set()
    for panel in _all_panels(_dashboard()):
        for target in panel.get("targets", []):
            used |= set(re.findall(r"\bopnexus_[a-z0-9_]+", target["expr"]))
    assert used, "the dashboard names no metric at all"
    assert used <= emitted, sorted(used - emitted)


def test_every_new_metric_of_the_package_has_a_panel():
    """A-6: the baseline deviations, the open approval requests, the rule expiry and the rule review (and the age of the comparison) can all be seen in the dashboard."""
    used = {name for panel in _all_panels(_dashboard()) for target in panel.get("targets", []) for name in re.findall(r"\bopnexus_[a-z0-9_]+", target["expr"])}
    for metric in ("opnexus_baseline_deviations", "opnexus_baseline_state", "opnexus_baseline_compared_timestamp_seconds", "opnexus_approval_requests_open",
                   "opnexus_rule_expiry_due", "opnexus_rule_review_due"):
        assert metric in used, metric
