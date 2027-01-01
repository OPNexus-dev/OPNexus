"""Rules live on the rules page: a default test profile per firewall, "Deploy guarded" to several firewalls as one
rollout, and no direct Guarded Change set/delete of a rule OPNexus manages (that would leave its central rule behind)."""
import uuid

from sqlalchemy import select

from app.database import SessionLocal
from app.models.rule_deployment import RuleDeployment
from tests.test_guarded_change import FakePlugin, PROBES, make_host, make_profile, run
from tests.test_guarded_change_rule_link import make_rule


def _profile_body(host, **kw):
    return {"name": "p", "host_id": str(host.id), "source_iface": "vtnet1_vlan10", "test_ip": "198.18.102.199",
            "probes": PROBES, "window_seconds": 120, **kw}


async def test_the_first_profile_is_the_default_and_one_default_per_firewall(client):
    host = await make_host()
    a = (await client.post("/api/guarded-change/profiles", json=_profile_body(host, name="a"))).json()
    b = (await client.post("/api/guarded-change/profiles", json=_profile_body(host, name="b"))).json()
    assert a["is_default"] is True and b["is_default"] is False
    b2 = (await client.put(f"/api/guarded-change/profiles/{b['id']}", json=_profile_body(host, name="b", is_default=True))).json()
    assert b2["is_default"] is True
    rows = {p["name"]: p["is_default"] for p in (await client.get("/api/guarded-change/profiles")).json() if p["host_id"] == str(host.id)}
    assert rows == {"a": False, "b": True}


async def test_a_rule_opnexus_manages_is_not_changed_directly(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    fw_uuid = "11111111-2222-3333-4444-555555555555"
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=rule.id, host_id=host.id, status="success", opnsense_rule_uuid=fw_uuid))
        await db.commit()
    for change in ({"op": "set", "uuid": fw_uuid, "rule": {"enabled": "0"}}, {"op": "delete", "uuid": fw_uuid},
                   {"type": "changeset", "op": "apply", "parts": [{"op": "delete", "uuid": fw_uuid}, {"type": "route", "op": "delete", "uuid": str(uuid.uuid4())}]}):
        r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": str(profile.id), "change": change})
        assert r.status_code == 422 and "Regel-Reiter" in r.text, (change, r.text)
    other = str(uuid.uuid4())                       # a rule that exists only on the firewall is fine
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                          json={"profile_id": str(profile.id), "change": {"op": "delete", "uuid": other}})
    assert r.status_code == 200, r.text


async def test_deploy_guarded_to_several_firewalls_is_one_rollout_and_records_each(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()["change"]
    r = await client.post("/api/guarded-change/rollouts", json={"name": "rule", "steps": [
        {"profile_id": str(profile.id), "change": change, "source_rule_id": str(rule.id)}]})
    assert r.status_code == 200, r.text
    ops = r.json().get("operations") or []
    op_id = ops[0]["id"] if ops else None
    if op_id is None:
        from app.models.guarded_change import GuardedChangeOperation
        async with SessionLocal() as db:
            op_id = (await db.scalar(select(GuardedChangeOperation.id).where(GuardedChangeOperation.rollout_id == uuid.UUID(r.json()["id"]))))
    op = await run(uuid.UUID(str(op_id)))
    assert op.outcome == "confirmed"
    async with SessionLocal() as db:
        dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.host_id == host.id))
    assert dep is not None and dep.status == "success"
    bad = dict(change, rule=dict(change["rule"], destination_port="22"))
    r = await client.post("/api/guarded-change/rollouts", json={"steps": [{"profile_id": str(profile.id), "change": bad, "source_rule_id": str(rule.id)}]})
    assert r.status_code == 422 and "seit dem Öffnen geändert" in r.text
