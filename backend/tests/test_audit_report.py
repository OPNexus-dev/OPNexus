"""Change report (GET /api/audit/changes, R13): which operations count as a change, filters, cap, CSV."""
import csv
import io
import uuid
from datetime import datetime, timedelta, timezone

from httpx import ASGITransport, AsyncClient

from app.database import SessionLocal
from app.main import app
from app.models.audit import AuditEvent
from app.services import audit_report_service

NOW = datetime.now(timezone.utc)


def _since(days=30) -> str:
    return (NOW - timedelta(days=days)).isoformat()


async def _operation(steps, actor="admin", base=None, **common):
    """steps: list of (status, extra) -> events with one correlation id, one minute apart."""
    cid = str(uuid.uuid4())
    base = base or NOW - timedelta(minutes=30)
    async with SessionLocal() as db:
        for i, (status, extra) in enumerate(steps):
            values = dict(kind="rule", action="deploy", entity_id="e", entity_name="Rule")
            values.update(common)
            values.update(extra)
            db.add(AuditEvent(correlation_id=cid, actor=actor, status=status, created_at=base + timedelta(minutes=i),
                              details=values.pop("details", {}), **values))
        await db.commit()
    return cid


async def _report(client, **params):
    resp = await client.get("/api/audit/changes", params={"since": _since(), **params})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _ids(report):
    return [i["correlation_id"] for i in report["items"]]


async def test_only_operations_since_the_date_are_listed_newest_first(client):
    old = await _operation([("requested", {}), ("success", {}), ("accepted", {})], base=NOW - timedelta(days=40))
    a = await _operation([("requested", {}), ("success", {}), ("accepted", {})], base=NOW - timedelta(days=10))
    b = await _operation([("requested", {}), ("success", {}), ("accepted", {})], base=NOW - timedelta(days=2))
    report = await _report(client)
    assert _ids(report) == [b, a] and old not in _ids(report)
    assert report["total"] == 2 and report["truncated"] is False


async def test_until_closes_the_period(client):
    a = await _operation([("requested", {}), ("accepted", {})], base=NOW - timedelta(days=10))
    await _operation([("requested", {}), ("accepted", {})], base=NOW - timedelta(days=1))
    report = await _report(client, until=(NOW - timedelta(days=5)).isoformat())
    assert _ids(report) == [a]


async def test_sign_in_and_sign_out_are_not_changes_but_a_password_change_is(client):
    await _operation([("requested", {}), ("accepted", {})], kind="auth", action="login")
    await _operation([("requested", {}), ("accepted", {})], kind="auth", action="logout")
    pw = await _operation([("requested", {}), ("accepted", {})], kind="auth", action="change-password")
    report = await _report(client)
    assert _ids(report) == [pw]
    assert report["skipped"]["not_a_change"] == 2


async def test_refused_attempts_are_left_out_unless_asked_for(client):
    ok = await _operation([("requested", {}), ("success", {}), ("accepted", {})])
    bad = await _operation([("requested", {}), ("rejected", {})])
    denied = await _operation([("denied", {"message": "Nur für Administratoren"})])
    report = await _report(client)
    assert _ids(report) == [ok] and report["skipped"]["refused"] == 2
    everything = await _report(client, include_refused="true")
    assert set(_ids(everything)) == {ok, bad, denied} and everything["skipped"]["refused"] == 0


async def test_an_unclear_or_failed_operation_stays_in_the_report(client):
    ids = [
        await _operation([("requested", {}), ("error", {"message": "timeout"}), ("accepted", {})]),
        await _operation([("requested", {}), ("revert_failed", {}), ("accepted", {})]),
        await _operation([("requested", {}), ("interrupted", {})]),
        await _operation([("requested", {})]),                      # request that never finished
    ]
    assert set(_ids(await _report(client))) == set(ids)


async def test_filters_by_firewall_user_and_kind_and_the_summary_keeps_all_steps(client):
    a = await _operation([("requested", {}), ("success", {"host_id": "h1", "host_name": "fw1"}), ("accepted", {})], actor="anna", kind="rule")
    b = await _operation([("requested", {}), ("success", {"host_id": "h2", "host_name": "fw2"}), ("accepted", {})], actor="bert", kind="alias")
    assert _ids(await _report(client, host_id="h2")) == [b]
    assert _ids(await _report(client, actor="anna")) == [a]
    assert _ids(await _report(client, kind="alias")) == [b]
    only = (await _report(client, host_id="h1"))["items"][0]
    assert only["steps"] == 3 and only["actor"] == "anna" and only["hosts"] == [{"id": "h1", "name": "fw1"}]


async def test_the_comment_and_the_objects_of_a_bulk_operation_are_reported(client):
    bare = {"entity_id": None, "entity_name": None}           # the HTTP steps of a bulk request name no object
    cid = await _operation([("requested", bare),
                            ("pending", {"entity_id": "r1", "entity_name": "Rule A", "details": {"comment": "TICKET-7"}}),
                            ("pending", {"entity_id": "r2", "entity_name": "Rule B"}), ("accepted", bare)])
    item = (await _report(client))["items"][0]
    assert item["correlation_id"] == cid and item["comment"] == "TICKET-7" and item["entities"] == 2


async def test_a_cut_report_says_so(client, monkeypatch):
    monkeypatch.setattr(audit_report_service, "MAX_OPERATIONS", 2)
    newest = [await _operation([("requested", {}), ("accepted", {})], base=NOW - timedelta(days=d)) for d in (3, 2, 1)]
    report = await _report(client)
    assert report["truncated"] is True and report["max_operations"] == 2
    assert _ids(report) == [newest[2], newest[1]]                    # the newest ones are kept
    monkeypatch.setattr(audit_report_service, "MAX_OPERATIONS", 3)
    assert (await _report(client))["truncated"] is False             # exactly at the cap is not cut


async def test_the_report_returns_summaries_without_raw_details(client):
    await _operation([("requested", {}), ("success", {"details": {"before_payload": {"x": 1}, "admin_only": {"ip": "10.0.0.1"}}}), ("accepted", {})])
    item = (await _report(client))["items"][0]
    assert "details" not in item and "admin_only" not in str(item)


async def test_csv_download(client):
    await _operation([("requested", {}), ("success", {"host_id": "h1", "host_name": "fw1", "details": {"comment": "ticket, \"7\""}}), ("accepted", {})],
                     entity_name="Büro-Regel")
    resp = await client.get("/api/audit/changes", params={"since": _since(), "format": "csv"})
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers["content-disposition"] and ".csv" in resp.headers["content-disposition"]
    assert resp.content.startswith(b"\xef\xbb\xbf")                  # byte order mark so Excel reads the umlaut
    rows = list(csv.reader(io.StringIO(resp.text.lstrip("﻿"))))
    assert rows[0] == audit_report_service.CSV_COLUMNS
    row = dict(zip(rows[0], rows[1]))
    assert row["object"] == "Büro-Regel" and row["firewalls"] == "fw1" and row["result"] == "success" and row["comment"] == 'ticket, "7"'


async def test_csv_cells_cannot_run_as_formulas(client):
    await _operation([("requested", {}), ("success", {"details": {"comment": "=HYPERLINK(\"http://evil\")"}}), ("accepted", {})],
                     actor="+cmd", entity_name="@SUM(A1)")
    text = (await client.get("/api/audit/changes", params={"since": _since(), "format": "csv"})).text.lstrip("﻿")
    row = dict(zip(*list(csv.reader(io.StringIO(text)))[:2]))
    assert row["comment"].startswith("'=") and row["actor"] == "'+cmd" and row["object"] == "'@SUM(A1)"


async def test_validation_and_access(client, anon_client):
    assert (await client.get("/api/audit/changes")).status_code == 422                       # a date is required
    assert (await client.get("/api/audit/changes", params={"since": "yesterday"})).status_code == 422
    assert (await client.get("/api/audit/changes", params={"since": _since(), "format": "xml"})).status_code == 422
    assert (await anon_client.get("/api/audit/changes", params={"since": _since()})).status_code == 401


async def test_a_read_only_account_sees_the_same_report(client):
    await _operation([("requested", {}), ("success", {}), ("accepted", {})])
    pw = "report-reader-password-1"
    assert (await client.post("/api/users", json={"username": "report-reader", "password": pw, "role": "read_only"})).status_code == 201
    reader = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        assert (await reader.post("/api/auth/login", json={"username": "report-reader", "password": pw})).status_code == 200
        mine = (await reader.get("/api/audit/changes", params={"since": _since()})).json()
        theirs = await _report(client)
        assert _ids(mine) == _ids(theirs) and mine["total"] == theirs["total"]
    finally:
        await reader.aclose()
