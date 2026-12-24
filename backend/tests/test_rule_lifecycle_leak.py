"""R22 leak check (docs/DESIGN-CAPACITY-LIFECYCLE.md B3, B13 1): owner, ticket, review date and expiry live in their own table and
must never reach the firewall, the preview hash, a revision, the configuration as code or the validation of a rule.

Every test sets the lifecycle with marker strings and compares what the rule produces with what the same rule produced before.
"""
import json
import uuid
from datetime import date, timedelta

import pytest
import yaml
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.config_code import schema as config_schema
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.policy import RuleRevision
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.models.rule_lifecycle import RuleLifecycle
from app.schemas.rule import RuleCreate, RuleEdit, RuleRead
from app.services import policy_service, rule_deploy_service
from tests.test_rule_lifecycle import _enable
from tests.test_rule_placement import _fake_firewall, _host

OWNER, TICKET = "LEAKMARK-owner-ann", "LEAKMARK-ticket-4711"
MARKS = ("LEAKMARK", OWNER, TICKET)

# What these schemas accepted before R22: a new field in any of them is a leak of the lifecycle into the rule.
RULE_FIELDS_OF_THE_API = {"description", "interface", "direction", "ipprotocol", "protocol", "action", "source_net", "source_port", "destination_net",
                          "destination_port", "enabled", "log", "placement", "target_host_ids", "target_group_ids", "category_ids"}
CONFIG_DOC_FIELDS = {"key", "description", "interface", "direction", "ipprotocol", "protocol", "action", "source_net", "source_port",
                     "destination_net", "destination_port", "enabled", "log", "placement", "targets", "categories"}
WIRE_KEYS = {"enabled", "action", "quick", "interface", "direction", "ipprotocol", "protocol", "source_net", "source_port", "destination_net",
             "destination_port", "log", "description"}


def _rule_body(host_id, **kw):
    return {"description": "Allow DNS", "interface": "lan", "direction": "in", "protocol": "tcp", "action": "pass", "destination_port": "53",
            "placement": "end", "target_host_ids": [host_id], **kw}


async def _load_rule(rule_id):
    async with SessionLocal() as db:
        return await db.scalar(select(FirewallRule).where(FirewallRule.id == uuid.UUID(rule_id)).options(
            selectinload(FirewallRule.targets), selectinload(FirewallRule.groups), selectinload(FirewallRule.deployments)))


async def _set_lifecycle(client, rule_id):
    year = date.today() + timedelta(days=200)
    assert (await client.put(f"/api/rules/{rule_id}/lifecycle", json={"owner": OWNER, "ticket": TICKET, "review_on": year.isoformat()})).status_code == 200
    stamp = (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()["updated_at"]
    resp = await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": f"{year.isoformat()}T10:00:00+02:00", "auto_disable": True, "expected_updated_at": stamp})
    assert resp.status_code == 200, resp.text
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/recertify", json={"comment": MARKS[0]})).status_code == 200


def test_no_rule_schema_knows_a_lifecycle_field():
    """RuleCreate/RuleEdit (and with them the validation in configuration as code) and RuleDoc are unchanged: the lifecycle is only ever
    written through its own routes."""
    assert set(RuleCreate.model_fields) == {"description", "interface", "direction", "ipprotocol", "protocol", "action", "source_net", "source_port",
                                            "destination_net", "destination_port", "enabled", "log", "placement", "target_host_ids", "target_group_ids", "category_ids"}
    assert set(RuleEdit.model_fields) == RULE_FIELDS_OF_THE_API | {"expected_updated_at"}
    assert set(config_schema.RuleDoc.model_fields) == CONFIG_DOC_FIELDS


def test_the_lifecycle_columns_share_no_name_with_what_goes_out():
    own = {c.name for c in RuleLifecycle.__table__.columns} - {"updated_at"}        # updated_at: the rule's own is a different thing in RuleRead
    carried = set(policy_service.RULE_FIELDS) | WIRE_KEYS | CONFIG_DOC_FIELDS | RULE_FIELDS_OF_THE_API | {c.name for c in FirewallRule.__table__.columns}
    assert not own & carried, own & carried
    assert not {c.name for c in FirewallRule.__table__.columns} & {"owner", "ticket", "review_on", "expires_at", "auto_disable", "expiry_state"}
    assert RuleRead.model_fields["lifecycle"].annotation is not None


@pytest.mark.asyncio
async def test_extra_lifecycle_keys_in_a_rule_request_are_ignored(client):
    host = await _host(client)
    await _enable(client)
    resp = await client.post("/api/rules", json={**_rule_body(host["id"]), "owner": OWNER, "ticket": TICKET, "lifecycle": {"owner": OWNER}, "expires_at": "2030-01-01T00:00:00Z"})
    assert resp.status_code == 201, resp.text
    assert resp.json()["lifecycle"] is None
    async with SessionLocal() as db:
        assert (await db.scalars(select(RuleLifecycle))).all() == []
        assert "LEAKMARK" not in json.dumps([r.snapshot for r in (await db.scalars(select(RuleRevision))).all()])


@pytest.mark.asyncio
async def test_lifecycle_changes_nothing_in_wire_payload_snapshot_preview_revisions_and_export(client):
    host = await _host(client)
    await _enable(client)
    rule_id = (await client.post("/api/rules", json=_rule_body(host["id"]))).json()["id"]
    # a first edit writes the revision "before first edit" as well, so the history is not trivially empty
    rule = next(r for r in (await client.get("/api/rules")).json() if r["id"] == rule_id)
    edit = {k: rule[k] for k in RULE_FIELDS_OF_THE_API}
    assert (await client.put(f"/api/rules/{rule_id}", json={**edit, "description": "Allow DNS (edited)", "expected_updated_at": rule["updated_at"]})).status_code == 200

    before = await _load_rule(rule_id)
    wire_before, build_before = rule_deploy_service._wire_payload(before), rule_deploy_service._build_payload(before)
    snapshot_before, revisions_before = policy_service.snapshot(before), (await client.get(f"/api/rules/{rule_id}/revisions")).json()
    preview_before, export_before = (await client.get(f"/api/rules/{rule_id}/preview")).json(), (await client.get("/api/config/export")).text
    list_before = [{k: v for k, v in r.items() if k != "lifecycle"} for r in (await client.get("/api/rules")).json()]

    await _set_lifecycle(client, rule_id)

    after = await _load_rule(rule_id)
    assert rule_deploy_service._wire_payload(after) == wire_before and set(wire_before) >= WIRE_KEYS
    assert rule_deploy_service._build_payload(after) == build_before
    assert policy_service.snapshot(after) == snapshot_before and set(snapshot_before) - {"category_ids", "categories_managed"} == set(policy_service.RULE_FIELDS) | {"target_host_ids", "target_group_ids"}
    assert (await client.get(f"/api/rules/{rule_id}/revisions")).json() == revisions_before and len(revisions_before) == 2
    preview_after = (await client.get(f"/api/rules/{rule_id}/preview")).json()
    assert preview_after == preview_before and preview_after["token"] == preview_before["token"]                   # the token a deploy needs is unchanged
    export_after = (await client.get("/api/config/export")).text
    assert export_after == export_before
    assert [{k: v for k, v in r.items() if k != "lifecycle"} for r in (await client.get("/api/rules")).json()] == list_before    # the rule itself: untouched
    for text in (json.dumps(wire_before), json.dumps(snapshot_before), json.dumps(preview_after), json.dumps(revisions_before, default=str), export_after):
        assert not any(mark in text for mark in MARKS)
    # configuration as code round trip: what was exported plans as "nothing to do"
    plan = (await client.post("/api/config/import/plan", json={"yaml": export_after})).json()
    assert plan["items"] == [] and plan["summary"].get("update", 0) == 0 and plan["summary"].get("create", 0) == 0
    assert "lifecycle" not in yaml.safe_load(export_after)["rules"][0]


@pytest.mark.asyncio
async def test_what_is_sent_to_the_firewall_and_stored_as_deployment_carries_no_lifecycle(client, respx_mock):
    host = await _host(client, respx_mock)
    calls = _fake_firewall(respx_mock)
    await _enable(client)
    rule_id = (await client.post("/api/rules", json=_rule_body(host["id"]))).json()["id"]
    await _set_lifecycle(client, rule_id)
    token = (await client.get(f"/api/rules/{rule_id}/preview")).json()["token"]
    resp = await client.post(f"/api/rules/{rule_id}/deploy", json={"preview_token": token})                           # the token of a rule WITH lifecycle data is accepted
    assert resp.status_code == 200, resp.text
    assert len(calls["add"]) == 1
    assert not any(mark in json.dumps(calls["add"][0]) for mark in MARKS)
    assert set(calls["add"][0]) <= WIRE_KEYS | {"sequence"}
    assert (await client.post(f"/api/rules/{rule_id}/confirm")).status_code == 200
    async with SessionLocal() as db:
        deployments = (await db.scalars(select(RuleDeployment))).all()
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind != "rule_lifecycle"))).all()
    assert deployments and all(not any(m in json.dumps([d.last_payload, d.previous_payload, d.message], default=str) for m in MARKS) for d in deployments)
    assert events and not any(m in json.dumps([e.details, e.message, e.entity_name], default=str) for e in events for m in MARKS)
    # the deployment is a real one: the lifecycle did not stop it, and it does not change when the lifecycle does
    settled = (await client.get(f"/api/rules/{rule_id}/preview")).json()["token"]
    stamp = (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()["updated_at"]
    assert (await client.put(f"/api/rules/{rule_id}/lifecycle", json={"owner": "someone else", "expected_updated_at": stamp})).status_code == 200
    assert (await client.get(f"/api/rules/{rule_id}/preview")).json()["token"] == settled


@pytest.mark.asyncio
async def test_restoring_or_cloning_a_rule_leaves_the_lifecycle_alone(client):
    host = await _host(client)
    await _enable(client)
    rule_id = (await client.post("/api/rules", json=_rule_body(host["id"]))).json()["id"]
    await _set_lifecycle(client, rule_id)
    row_before = (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()
    rule = next(r for r in (await client.get("/api/rules")).json() if r["id"] == rule_id)
    assert (await client.put(f"/api/rules/{rule_id}", json={**{k: rule[k] for k in RULE_FIELDS_OF_THE_API}, "description": "second", "expected_updated_at": rule["updated_at"]})).status_code == 200
    assert (await client.get(f"/api/rules/{rule_id}/lifecycle")).json() == row_before                                    # an edit of the draft leaves it alone
    clone = await client.post("/api/rules", json={k: rule[k] for k in RULE_FIELDS_OF_THE_API})                           # what the clone dialog sends
    assert clone.status_code == 201 and clone.json()["lifecycle"] is None
    assert (await client.get(f"/api/rules/{clone.json()['id']}/lifecycle")).json()["owner"] is None                       # not copied
