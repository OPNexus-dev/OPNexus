"""The end of every Guarded Change operation is in the audit trail: written in the same transaction as the outcome, under the
correlation id of the request that started it, so the change report shows start and result as ONE row."""
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import audit_report_service, audit_service
from tests.test_guarded_change import ADD, FakePlugin, make_host, make_profile, run, start


async def _events(op_id):
    async with SessionLocal() as db:
        return (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "guarded_change", AuditEvent.action == "operation",
                                                          AuditEvent.entity_id == str(op_id)))).all()


async def test_a_confirmed_change_is_audited_as_success_under_the_starting_request(respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rid = str(uuid.uuid4())
    token = audit_service.context.set({"actor": "alice", "id": rid, "action": "operations"})
    try:
        await audit_service.persist(kind="guarded_change", action="operations", status="requested", message="HTTP request")
        op = await start(profile)
    finally:
        audit_service.context.reset(token)
    op = await run(op.id)
    assert op.outcome == "confirmed"
    (ev,) = await _events(op.id)
    assert (ev.status, ev.correlation_id, ev.host_name) == ("success", rid, "fw1")
    assert ev.entity_name == "Guarded Change fw1: rule add" and ev.actor == "tester (Guarded Change)"
    assert ev.details["outcome"] == "confirmed" and ev.details["change"]["op"] == "add"
    async with SessionLocal() as db:
        report = await audit_report_service.change_report(db, since=datetime.now(timezone.utc) - timedelta(minutes=5))
    row = next((o for o in report["items"] if o["correlation_id"] == rid), None)
    assert row is not None, report
    assert row["result"] == "success" and row["actor"] == "alice" and row["steps"] == 2


async def test_a_rolled_back_change_is_audited_as_reverted(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.post_overall = "failed"
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.change_state == "rolled_back"
    (ev,) = await _events(op.id)
    assert ev.status == "reverted" and ev.correlation_id == str(op.id)      # no request context: the operation's own id


async def test_a_refused_operation_is_audited_as_rejected_nothing_changed(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.supported = False
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome == "refused"
    (ev,) = await _events(op.id)
    assert ev.status == "rejected" and ev.details["change_state"] == "not_applied"


async def test_the_carp_password_never_reaches_the_audit_trail(respx_mock):
    from app.services.guarded_change import engine
    from app.models.guarded_change import GuardedChangeOperation
    op = GuardedChangeOperation(id=uuid.uuid4(), host_name="fw1", outcome="confirmed", change_state="confirmed", holds_lock=False,
                             events=[], created_by="t", message="ok",
                             change={"type": "changeset", "op": "apply", "parts": [
                                 {"type": "vip", "op": "add", "vip": {"mode": "carp", "password": "s3cret"}}]})
    async with SessionLocal() as db:
        db.add(op)
        engine._audit_outcome(op)
        new = [o for o in db.new if isinstance(o, AuditEvent)]
    assert len(new) == 1 and "s3cret" not in str(new[0].details) and new[0].entity_name == "Guarded Change fw1: changeset vip add"


async def test_an_object_id_at_the_end_of_the_path_is_not_logged_as_the_action(client):
    """PUT /api/guarded-change/profiles/<id> used to be recorded with the profile id as its action name."""
    pid = str(uuid.uuid4())
    await client.put(f"/api/guarded-change/profiles/{pid}", json={})
    await client.post(f"/api/guarded-change/operations/{pid}/abort")
    async with SessionLocal() as db:
        actions = (await db.scalars(select(AuditEvent.action).where(AuditEvent.kind == "guarded_change"))).all()
    assert pid not in actions and "edit" in actions and "abort" in actions
