"""1.47 A-6: the metrics of the baseline comparison, of open approval requests and of due rules, and the Grafana dashboard that shows them.

The scrape stays database-only (never a call to a firewall) and every new label comes from a fixed list: no path, no object name, no rule name."""
import uuid
from datetime import datetime, timedelta, timezone


from app.database import SessionLocal
from app.models.approval import ApprovalRequest
from app.models.baseline_drift import BaselineDriftState
from app.services import baseline_drift_service as bd
from tests.test_baseline_compare import cfg
from tests.test_baseline_drift import _firewalls_answer, _host, _run, _setup, _snap  # noqa: F401  (the autouse fixture is needed here too)
from tests.test_metrics import _parse


async def _scrape(client) -> dict[str, float]:
    resp = await client.get("/api/metrics")
    assert resp.status_code == 200
    return _parse(resp.text)


def _of(values: dict[str, float], name: str) -> dict[str, float]:
    return {k: v for k, v in values.items() if k == name or k.startswith(name + "{")}


async def test_a_firewall_without_a_baseline_is_reported_as_no_baseline_and_has_no_age(client):
    await _host(client, "fw-m0")
    values = await _scrape(client)
    assert _of(values, "opnexus_baseline_state") == {'opnexus_baseline_state{host="fw-m0",cluster="",state="no_baseline"}': 1.0}
    assert _of(values, "opnexus_baseline_age_seconds") == {} and _of(values, "opnexus_baseline_deviations") == {}


async def test_a_clean_firewall_has_state_age_and_compared_time(client):
    host_id, _ = await _setup(client, "fw-m1")
    await _run()
    values = await _scrape(client)
    assert values['opnexus_baseline_state{host="fw-m1",cluster="",state="clean"}'] == 1
    assert 0 <= values['opnexus_baseline_age_seconds{host="fw-m1"}'] < 300
    assert abs(values['opnexus_baseline_compared_timestamp_seconds{host="fw-m1"}'] - datetime.now(timezone.utc).timestamp()) < 300
    assert _of(values, "opnexus_baseline_deviations") == {}


async def test_a_deviation_counts_areas_by_level_and_not_the_ones_received_by_sync(client):
    host_id, _ = await _setup(client, "fw-m2", cluster="ha1")
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    values = await _scrape(client)
    state = _of(values, "opnexus_baseline_state")
    assert state == {'opnexus_baseline_state{host="fw-m2",cluster="ha1",state="drift"}': 1.0}
    dev = _of(values, "opnexus_baseline_deviations")
    assert dev and all(k.startswith('opnexus_baseline_deviations{host="fw-m2",cluster="ha1",severity="') for k in dev)
    assert sum(dev.values()) >= 1
    async with SessionLocal() as db:
        row = await db.get(BaselineDriftState, host_id)
        sections = [{**s, "via_sync": True} for s in row.sections]
        row.sections = sections
        await db.commit()
    assert _of(await _scrape(client), "opnexus_baseline_deviations") == {}


async def test_the_metrics_hold_no_path_name_or_value_of_the_configuration(client):
    host_id, _ = await _setup(client, "fw-m3")
    _snap(host_id, cfg(rule_descr="Marker-Rule-Name-4711"))
    await _run()
    text = (await client.get("/api/metrics")).text
    assert "Marker-Rule-Name-4711" not in text and "system/" not in text and "OPNsense/" not in text


async def test_the_state_names_are_from_the_fixed_list_even_for_the_internal_ones(client):
    host_id, _ = await _setup(client, "fw-m4")
    async with SessionLocal() as db:
        db.add(BaselineDriftState(host_id=host_id, state=bd.INTEGRITY, sections=[], section_fps={}, generation=0, unknown_count=0, updated_at=datetime.now(timezone.utc)))
        await db.commit()
    state = _of(await _scrape(client), "opnexus_baseline_state")
    assert list(state) == ['opnexus_baseline_state{host="fw-m4",cluster="",state="integrity"}']
    for internal, shown in (("baseline_integrity", "integrity"), ("no_backup", "stale"), ("disabled", "stale"), ("nonsense", "error")):
        async with SessionLocal() as db:
            row = await db.get(BaselineDriftState, host_id)
            row.state = internal
            await db.commit()
        state = _of(await _scrape(client), "opnexus_baseline_state")
        assert list(state) == [f'opnexus_baseline_state{{host="fw-m4",cluster="",state="{shown}"}}']


async def test_the_scrape_calls_no_firewall(client, respx_mock):
    await _setup(client, "fw-m5")
    await _run()
    before = len(respx_mock.calls)
    await _scrape(client)
    assert len(respx_mock.calls) == before


async def test_open_approval_requests_are_counted_by_area(client):
    now = datetime.now(timezone.utc)
    async with SessionLocal() as db:
        for key, status in (("rules.deploy", "open"), ("rules.deploy", "open"), ("rules.deploy", "approved"), ("not.a.route", "open")):
            db.add(ApprovalRequest(id=uuid.uuid4(), status=status, route_key=key, call_method="POST", call_path="/api/x", call_query={}, call_body={},
                                   host_ids=[], summary={}, preview={}, comment="", requested_by_name="a", requested_at=now, expires_at=now + timedelta(days=1)))
        await db.commit()
    open_by_area = _of(await _scrape(client), "opnexus_approval_requests_open")
    assert open_by_area == {'opnexus_approval_requests_open{area="policy"}': 2.0, 'opnexus_approval_requests_open{area="other"}': 1.0}


async def test_rule_expiry_and_review_are_always_there_even_with_zero(client):
    values = await _scrape(client)
    assert _of(values, "opnexus_rule_expiry_due") == {f'opnexus_rule_expiry_due{{state="{s}"}}': 0.0 for s in ("due", "overdue", "problem")}
    assert values["opnexus_rule_review_due"] == 0


async def _rule_with_lifecycle(client, name, **values) -> None:
    from app.models.rule_lifecycle import RuleLifecycle
    resp = await client.post("/api/rules", json={"description": name, "interface": "lan", "destination_port": "53", "protocol": "tcp"})
    assert resp.status_code == 201, resp.text
    async with SessionLocal() as db:
        db.add(RuleLifecycle(rule_id=uuid.UUID(resp.json()["id"]), auto_disable=False, expiry_attempts=0, updated_at=datetime.now(timezone.utc), updated_by="t", **{"expiry_state": "none", **values}))
        await db.commit()


async def test_rule_expiry_and_review_count_the_rules_and_say_nothing_of_the_rules_while_the_feature_is_off(client):
    from datetime import date
    now = datetime.now(timezone.utc)
    await _rule_with_lifecycle(client, "Marker-Rule-Due-4711", expires_at=now + timedelta(days=3))
    await _rule_with_lifecycle(client, "Marker-Rule-Overdue-4712", expires_at=now - timedelta(days=1))
    await _rule_with_lifecycle(client, "Marker-Rule-Problem-4713", expires_at=now - timedelta(days=2), expiry_state="failed")
    await _rule_with_lifecycle(client, "Marker-Rule-Review-4714", review_on=date.today() - timedelta(days=1))
    await _rule_with_lifecycle(client, "Marker-Rule-Far-4715", expires_at=now + timedelta(days=300))
    off = await _scrape(client)                                                       # the feature is off: nothing is counted
    assert {v for k, v in _of(off, "opnexus_rule_expiry_due").items()} == {0.0} and off["opnexus_rule_review_due"] == 0
    assert (await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": True})).status_code == 200
    values = await _scrape(client)
    assert _of(values, "opnexus_rule_expiry_due") == {'opnexus_rule_expiry_due{state="due"}': 1.0, 'opnexus_rule_expiry_due{state="overdue"}': 1.0, 'opnexus_rule_expiry_due{state="problem"}': 1.0}
    assert values["opnexus_rule_review_due"] == 1
    assert "Marker-Rule" not in (await client.get("/api/metrics")).text                    # only numbers: no rule name, owner or ticket
