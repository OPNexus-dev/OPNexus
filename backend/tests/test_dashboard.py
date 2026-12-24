import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.carp_maintenance_window import CarpMaintenanceWindow
from app.models.host import OpnsenseHost
from app.models.host_operation import HostOperation
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment


@pytest.mark.asyncio
async def test_dashboard_summary_aggregates_pending_actions_across_kinds(client, respx_mock):
    import httpx

    respx_mock.get("https://fw-dash.test/api/diagnostics/interface/get_vip_status").mock(
        return_value=httpx.Response(200, json={"rows": []})
    )

    resp = await client.post(
        "/api/hosts",
        json={"name": "fw-dash", "base_url": "https://fw-dash.test", "api_key": "k", "api_secret": "s"},
    )
    assert resp.status_code == 201, resp.text
    host_id = uuid.UUID(resp.json()["id"])

    async with SessionLocal() as db:
        rule = FirewallRule(description="Test-Regel", interface="lan", direction="in")
        db.add(rule)
        await db.flush()
        db.add(RuleDeployment(rule_id=rule.id, host_id=host_id, status="error", message="Zeitüberschreitung"))

        group = PolicyHierarchyGroup(name="Zentrale")
        db.add(group)
        await db.flush()
        hierarchy_rule = PolicyHierarchyRule(
            hierarchy_group_id=group.id, rulebase="pre", description="Hierarchie-Regel",
            interface="wan", direction="in",
        )
        db.add(hierarchy_rule)
        await db.flush()
        db.add(PolicyHierarchyRuleDeployment(policy_hierarchy_id=hierarchy_rule.id, host_id=host_id, status="pending"))

        db.add(HostOperation(
            host_id=host_id, host_name="fw-dash", actor="admin", action="update", status="submitted",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5), fingerprint="f", snapshot={},
        ))
        await db.commit()

    resp = await client.get("/api/dashboard")
    assert resp.status_code == 200, resp.text
    body = resp.json()

    by_kind = {item["kind"]: item for item in body["pending_actions"]}
    assert by_kind["rule"]["entity_name"] == "Test-Regel"
    assert by_kind["rule"]["status"] == "error"
    assert by_kind["rule"]["link"] == f"/rules?rule={rule.id}"
    assert by_kind["policy_hierarchy"]["entity_name"] == "Hierarchie-Regel"
    assert by_kind["policy_hierarchy"]["link"] == f"/policy-hierarchy?group={group.id}"
    assert by_kind["host_operation"]["entity_name"] == "Firmware-Update"
    assert by_kind["host_operation"]["host_name"] == "fw-dash"

    host_names = {h["name"] for h in body["hosts"]}
    assert "fw-dash" in host_names


@pytest.mark.asyncio
async def test_dashboard_excludes_settled_deployments(client, respx_mock):
    import httpx

    respx_mock.get("https://fw-settled.test/api/diagnostics/interface/get_vip_status").mock(
        return_value=httpx.Response(200, json={"rows": []})
    )

    resp = await client.post(
        "/api/hosts",
        json={"name": "fw-settled", "base_url": "https://fw-settled.test", "api_key": "k", "api_secret": "s"},
    )
    host_id = uuid.UUID(resp.json()["id"])

    async with SessionLocal() as db:
        rule = FirewallRule(description="Erledigte Regel", interface="lan", direction="in")
        db.add(rule)
        await db.flush()
        db.add(RuleDeployment(rule_id=rule.id, host_id=host_id, status="success"))
        await db.commit()

    resp = await client.get("/api/dashboard")
    assert resp.status_code == 200
    names = {item["entity_name"] for item in resp.json()["pending_actions"]}
    assert "Erledigte Regel" not in names


@pytest.mark.asyncio
async def test_dashboard_includes_recent_activity(client):
    from app.services import audit_service

    await audit_service.persist(
        kind="rule", action="deploy", status="success",
        entity_id=str(uuid.uuid4()), entity_name="Audit-Regel", host_id=None, host_name=None, message="ok",
    )

    resp = await client.get("/api/dashboard")
    assert resp.status_code == 200
    names = {item["entity_name"] for item in resp.json()["recent_activity"]}
    assert "Audit-Regel" in names


@pytest.mark.asyncio
async def test_dashboard_lists_stuck_alias_deployment(client, respx_mock):
    import httpx

    respx_mock.get("https://fw-alias.test/api/diagnostics/interface/get_vip_status").mock(
        return_value=httpx.Response(200, json={"rows": []})
    )
    resp = await client.post(
        "/api/hosts",
        json={"name": "fw-alias", "base_url": "https://fw-alias.test", "api_key": "k", "api_secret": "s"},
    )
    host_id = uuid.UUID(resp.json()["id"])

    async with SessionLocal() as db:
        alias = FirewallAlias(name="Gitea", type="host", content="10.0.0.1", description="")
        db.add(alias)
        await db.flush()
        db.add(AliasDeployment(alias_id=alias.id, host_id=host_id, status="revert_failed", message="Alias in use"))
        await db.commit()

    body = (await client.get("/api/dashboard")).json()
    item = next(i for i in body["pending_actions"] if i["kind"] == "alias")
    assert item["entity_name"] == "Gitea"
    assert item["status"] == "revert_failed"
    assert item["link"] == f"/aliases?alias={alias.id}"


@pytest.mark.asyncio
async def test_carp_auto_revert_time_is_a_time_value_not_a_german_date(client, respx_mock):
    """F-L1: the open action of an active CARP maintenance window carries the auto-revert time as an ISO 8601 value; the interface writes it in the
    reader's language (the server used to send "17.12. 22:50", also to an English interface)."""
    import httpx

    respx_mock.get("https://fw-carp-win.test/api/diagnostics/interface/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    resp = await client.post("/api/hosts", json={"name": "fw-carp-win", "base_url": "https://fw-carp-win.test", "api_key": "k", "api_secret": "s"})
    host_id = uuid.UUID(resp.json()["id"])
    async with SessionLocal() as db:
        db.add(CarpMaintenanceWindow(host_id=host_id, host_name="fw-carp-win", status="active",
                                     auto_revert_at=datetime(2026, 12, 17, 22, 50, tzinfo=timezone.utc)))
        await db.commit()

    items = [i for i in (await client.get("/api/dashboard")).json()["pending_actions"] if i["kind"] == "carp_auto_revert"]
    assert len(items) == 1
    assert items[0]["message"] == "Automatischer Rückschalt-Zeitpunkt: 2026-12-17T22:50:00+00:00"
    assert "17.12." not in items[0]["message"]



@pytest.mark.asyncio
async def test_the_activity_shows_one_row_per_operation(client):
    """U3b UX4: "requested" and "accepted" of one request are one row, not two; the audit list and the export keep every step."""
    from app.database import SessionLocal
    from app.models.audit import AuditEvent
    from datetime import timedelta
    now = datetime.now(timezone.utc)
    base = dict(actor="admin", kind="user", action="create", entity_id=None)
    async with SessionLocal() as db:
        db.add_all([
            AuditEvent(correlation_id="c1", status="requested", entity_name=None, host_name=None, created_at=now - timedelta(seconds=3), **base),
            AuditEvent(correlation_id="c1", status="accepted", entity_name="Mia", host_name=None, created_at=now - timedelta(seconds=2), **base),
            AuditEvent(correlation_id="c2", status="requested", entity_name=None, host_name=None, created_at=now - timedelta(seconds=1), **base),
            AuditEvent(correlation_id="c3", status="requested", entity_name="Z", host_name=None, created_at=now, **{**base, "kind": "rule", "action": "deploy"}),
            AuditEvent(correlation_id="c3", status="success", entity_name="Z", host_name="fw1", created_at=now + timedelta(seconds=1), **{**base, "kind": "rule", "action": "deploy"}),
            AuditEvent(correlation_id="c3", status="requested", entity_name=None, host_name=None, created_at=now + timedelta(seconds=2), **{**base, "kind": "rule", "action": "deploy"}),
        ])
        await db.commit()
    items = (await client.get("/api/dashboard")).json()["recent_activity"]
    by_cid = [(i["kind"], i["status"], i["entity_name"], i["host_name"]) for i in items]
    assert by_cid.count(("user", "accepted", "Mia", None)) == 1 and not any(i[:2] == ("user", "requested") and i[2] == "Mia" for i in by_cid)
    assert ("user", "requested", None, None) in by_cid           # an operation with one step keeps it
    assert [i for i in by_cid if i[0] == "rule"] == [("rule", "success", "Z", "fw1")]
    assert len(items) == 3
    # the audit trail itself is untouched
    from sqlalchemy import func, select
    async with SessionLocal() as db:
        assert await db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.correlation_id.in_(["c1", "c2", "c3"]))) == 6
