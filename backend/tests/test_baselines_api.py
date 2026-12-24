"""1.47 A-5: the routes of the baseline pages: who may read, who may change, what a view may show, the note rule, and that nothing here touches a firewall.

Synthetic backups on the disk of the test, mocked firewalls. Marker strings in names and passwords must never reach an answer of an account without the right."""
import re
import uuid

from sqlalchemy import select

from app import permissions
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.baseline_drift import BaselineDriftState
from app.services import baseline_drift_service as bd
from tests.test_baseline_compare import PW_A, PW_B, cfg
from tests.test_baseline_drift import _firewalls_answer, _host, _run, _setup, _snap  # noqa: F401  (the autouse fixture is needed here too)
from tests.test_fleet_settings import _role_client

USER_MARK = "markpersonzz41"
MARKS = re.compile(r"‹[0-9a-f]{12}›")


def _user_xml(name=USER_MARK):
    return f"<user><uid>2000</uid><name>{name}</name><descr>Full Name zz</descr><password>{PW_B}</password></user>"


async def _drifted(client, name="fw-api1", **change):
    host_id, snap = await _setup(client, name)
    _snap(host_id, cfg(**change))
    await _run()
    return host_id, snap


async def test_the_overview_counts_every_state_and_holds_no_value(client):
    clean, _ = await _setup(client, "fw-ov-clean")
    await _host(client, "fw-ov-none")
    dev, _ = await _drifted(client, "fw-ov-dev", rule_action="block")
    await _run()
    data = (await client.get("/api/baselines")).json()
    rows = {r["name"]: r for r in data["hosts"]}
    assert rows["fw-ov-none"]["state"] == "no_baseline" and rows["fw-ov-none"]["baseline"] is None
    assert rows["fw-ov-clean"]["state"] == "clean" and rows["fw-ov-clean"]["baseline"]["approved_by"]
    assert rows["fw-ov-dev"]["state"] == "drift" and rows["fw-ov-dev"]["sections"]
    assert data["counts"]["no_baseline"] == 1 and data["counts"]["clean"] == 1 and data["counts"]["high"] + data["counts"]["medium"] + data["counts"]["low"] == 1
    assert data["alarm_level"] in ("low", "medium", "high")


async def test_the_detail_has_baseline_state_history_and_marks(client):
    host_id, snap = await _drifted(client, "fw-api2", rule_action="block")
    data = (await client.get(f"/api/hosts/{host_id}/baseline")).json()
    assert data["baseline"]["snapshot_id"] == snap and data["state"]["state"] == "drift" and len(data["history"]) == 1
    assert (await client.get(f"/api/hosts/{uuid.uuid4()}/baseline")).status_code == 404


async def test_the_diff_shows_the_changed_entry_and_never_a_mark_or_a_hash(client):
    host_id, _ = await _drifted(client, "fw-api3", rule_action="block", pw=PW_B)
    resp = await client.get(f"/api/hosts/{host_id}/baseline/diff")
    assert resp.status_code == 200, resp.text
    assert PW_A not in resp.text and PW_B not in resp.text and not MARKS.search(resp.text)
    body = resp.json()
    assert not body["clean"] and "rules" in body["sections"] and body["sections"]["rules"]["counts"]["changed"] >= 1
    assert "‹secret›" in resp.text                                                      # the password change is there, as "a secret changed"
    assert body["noise_fields"] and body["order"][0] == "system"


async def test_an_entry_in_an_item_carries_the_name_of_the_item_so_the_page_need_not_show_the_raw_identifier(client):
    """U3a: the deviation table showed ``rule[a00d53d2-...] > descr``; the entry now says which rule (its description) and keeps the path as detail."""
    ident = "a00d53d2-8107-4d87-a71d-53ac85c1e9da"
    host_id, _ = await _setup(client, "fw-api-label", base={"rule_uuid": ident})
    _snap(host_id, cfg(rule_uuid=ident, rule_action="block"))
    await _run()
    section = (await client.get(f"/api/hosts/{host_id}/baseline/diff")).json()["sections"]["rules"]
    entry = next(e for e in section["changed"] if ident in e["path"])
    assert entry["label"] == "allow web" and entry["path"].endswith("/action")
    assert not any("label" in e for e in section["changed"] if ident not in e["path"])           # an entry without a key in the path has no label


async def test_a_label_never_carries_a_secret_or_an_unreadable_file_gives_none():
    from app.services import baseline_map
    xml = b"<opnsense><x><item uuid='abcdefgh-1'><password>secret</password><name>visible</name></item><item uuid='abcdefgh-2'><description>d</description></item></x></opnsense>"
    assert baseline_map.item_labels(xml) == {"abcdefgh-1": "visible", "abcdefgh-2": "d"}
    assert baseline_map.item_labels(b"<not xml") == {} and baseline_map.item_labels(b"") == {}
    assert baseline_map.label_of_path("a/b[abcdefgh-1]/c[abcdefgh-2]/d", {"abcdefgh-2": "inner"}) == "inner"


async def test_the_user_area_shows_values_only_with_hosts_accounts_and_the_view_is_audited_without_content(client):
    host_id, _ = await _setup(client, "fw-api4")
    _snap(host_id, cfg(users_extra=_user_xml()))
    await _run()
    reader = await _role_client(client, ["backups.read", "hosts.read"])
    try:
        resp = await reader.get(f"/api/hosts/{host_id}/baseline/diff")
        assert resp.status_code == 200 and USER_MARK not in resp.text and "Full Name zz" not in resp.text
        assert resp.json()["sections"]["users"]["values_hidden"] is True and resp.json()["sections"]["users"]["counts"]["added"] == 1
    finally:
        await reader.aclose()
    holder = await _role_client(client, ["backups.read", "hosts.read", "hosts.accounts"])
    try:
        resp = await holder.get(f"/api/hosts/{host_id}/baseline/diff")
        assert resp.status_code == 200 and USER_MARK in resp.text
        assert PW_B not in resp.text and not MARKS.search(resp.text)
    finally:
        await holder.aclose()
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "baseline_accounts_view"))).all()
    assert len(events) == 1 and USER_MARK not in repr(events[0].details) + (events[0].entity_name or "")


async def test_a_snapshot_that_is_not_of_this_firewall_is_not_found(client):
    host_id, _ = await _setup(client, "fw-api5")
    other, _ = await _setup(client, "fw-api5b")
    foreign = _snap(other, cfg(rule_action="block"))
    assert (await client.get(f"/api/hosts/{host_id}/baseline/diff", params={"snapshot_id": foreign})).status_code in (404, 409)
    assert (await client.get(f"/api/hosts/{host_id}/baseline/diff", params={"snapshot_id": "../../etc/passwd"})).status_code == 404
    assert (await client.post(f"/api/hosts/{host_id}/baseline", json={"snapshot_id": foreign, "note": "x"})).status_code == 404


async def test_taking_over_a_deviation_needs_a_note_a_clean_state_does_not(client):
    host_id, _ = await _drifted(client, "fw-api6", rule_action="block")
    bad = await client.post(f"/api/hosts/{host_id}/baseline", json={})
    assert bad.status_code == 422 and bad.json()["detail"]["code"] == "BASELINE_NOTE_REQUIRED"
    assert (await client.post(f"/api/hosts/{host_id}/baseline", json={"note": "   "})).status_code == 422
    ok = await client.post(f"/api/hosts/{host_id}/baseline", json={"note": "planned change"})
    assert ok.status_code == 201, ok.text
    assert ok.json()["baseline"]["note"] == "planned change" and ok.json()["state"]["state"] == "clean"
    again = await client.post(f"/api/hosts/{host_id}/baseline", json={})
    assert again.status_code == 201 and again.json()["state"]["state"] == "clean"


async def test_ending_a_baseline_and_comparing_now(client):
    host_id, _ = await _setup(client, "fw-api7")
    now = await client.post(f"/api/hosts/{host_id}/baseline/compare")
    assert now.status_code == 200 and now.json()["state"]["state"] == "clean"
    assert (await client.delete(f"/api/hosts/{host_id}/baseline")).status_code == 200
    gone = await client.post(f"/api/hosts/{host_id}/baseline/compare")
    assert gone.status_code == 404 and gone.json()["detail"]["code"] == "BASELINE_NOT_FOUND"
    assert (await client.get(f"/api/hosts/{host_id}/baseline/diff")).status_code == 404
    assert (await client.delete(f"/api/hosts/{host_id}/baseline")).status_code == 404
    async with SessionLocal() as db:
        row = await db.get(BaselineDriftState, host_id)
    assert row is not None and row.state == bd.NO_BASELINE


async def test_rv6_comparing_now_is_filed_with_the_backups_and_baselines_not_under_host_maintenance(client):
    host_id, _ = await _setup(client, "fw-api7b")
    assert (await client.post(f"/api/hosts/{host_id}/baseline/compare")).status_code == 200
    async with SessionLocal() as db:
        kinds = {e.kind for e in (await db.scalars(select(AuditEvent).where(AuditEvent.action == "compare", AuditEvent.host_id == str(host_id)))).all()}
    assert kinds == {"backup"}


async def test_rv7_b3_ending_a_baseline_is_not_audited_as_a_delete_of_the_firewall(client):
    host_id, _ = await _setup(client, "fw-api7c")
    assert (await client.delete(f"/api/hosts/{host_id}/baseline")).status_code == 200
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.host_id == str(host_id), AuditEvent.kind.in_(("backup", "host"))))).all()
    actions = {e.action for e in events if e.action in ("delete", "baseline_off")}
    assert actions == {"baseline_off"}, actions


async def test_the_history_lists_every_baseline_newest_first_with_the_firewall_name(client):
    host_id, first = await _setup(client, "fw-api8")
    second = _snap(host_id, cfg(rule_action="block"))
    assert (await client.post(f"/api/hosts/{host_id}/baseline", json={"snapshot_id": second, "note": "n"})).status_code == 201
    items = (await client.get("/api/baselines/history")).json()["items"]
    mine = [i for i in items if i["host_name"] == "fw-api8"]
    assert [i["snapshot_id"] for i in mine] == [second, first] and mine[0]["active"] and not mine[1]["active"]
    assert (await client.get("/api/baselines/history", params={"limit": 0})).status_code == 422


async def test_reading_needs_backups_read_and_changing_needs_backups_baseline(client):
    host_id, _ = await _setup(client, "fw-api9")
    reader = await _role_client(client, ["backups.read", "hosts.read"])
    nobody = await _role_client(client, ["hosts.read"])
    changer = await _role_client(client, ["backups.read", "backups.baseline", "hosts.read"])
    base = f"/api/hosts/{host_id}/baseline"
    try:
        for path in ("/api/baselines", "/api/baselines/history", base, base + "/diff"):
            assert (await reader.get(path)).status_code == 200, path
            denied = await nobody.get(path)
            assert denied.status_code == 403 and denied.json()["detail"]["params"]["permission"] == "backups.read", path
        for call in (reader.post(base, json={}), reader.delete(base), reader.post(base + "/compare")):
            denied = await call
            assert denied.status_code == 403 and denied.json()["detail"]["params"]["permission"] == "backups.baseline"
        assert (await changer.post(base + "/compare")).status_code == 200
        assert (await changer.post(base, json={})).status_code == 201
        assert (await changer.delete(base)).status_code == 200
    finally:
        for c in (reader, nobody, changer):
            await c.aclose()


async def test_nothing_here_asks_a_firewall(client, respx_mock):
    host_id, _ = await _drifted(client, "fw-api10", rule_action="block")
    calls = len(respx_mock.calls)
    for path in ("/api/baselines", "/api/baselines/history", f"/api/hosts/{host_id}/baseline", f"/api/hosts/{host_id}/baseline/diff"):
        assert (await client.get(path)).status_code == 200
    await client.post(f"/api/hosts/{host_id}/baseline/compare")
    await client.post(f"/api/hosts/{host_id}/baseline", json={"note": "n"})
    await client.delete(f"/api/hosts/{host_id}/baseline")
    assert len(respx_mock.calls) == calls


def test_the_right_is_no_longer_waiting_for_its_routes():
    assert "backups.baseline" not in permissions.CHECKED_IN_CODE
    from app.route_permissions import ROUTES
    assert {(m, p): perm for m, p, perm, _ in ROUTES}[("POST", "/api/hosts/{host_id}/baseline")] == "backups.baseline"
