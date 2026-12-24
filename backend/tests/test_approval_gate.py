"""R18 (A2): the approval gate. Off = no effect; on = a call that needs an approval is refused (409) unless it carries the claim of an
approved request made for exactly this caller, object, action and firewall, at the fingerprint it was approved at."""
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import event, select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.services import approval_fingerprints as fp
from app.services import approval_gate, audit_service
from app.services import approval_registry as registry
from tests.approval_support import ADMIN_PERMISSIONS, DEPLOY_KEYS, PUSH_KEYS, OPERATOR_PERMISSIONS, caller, load_object, make_request, make_world, set_mode

APPROVER = uuid.uuid4()
NONCE = "n" * 43
OPERATOR = uuid.uuid4()


@pytest.fixture
async def world(client, respx_mock):
    return await make_world(client, respx_mock)


async def _enforce(key, object_id, *, host_id=None, host=None, payload=None):
    async with SessionLocal() as db:
        obj = await load_object(key, object_id, db, host_id)
        await approval_gate.enforce(key, db, obj, host=host, payload=payload)


async def _refused(key, object_id, **kwargs) -> HTTPException:
    with pytest.raises(HTTPException) as err:
        await _enforce(key, object_id, **kwargs)
    return err.value


async def _approved(key, obj_id, *, decided_by=APPROVER, nonce=NONCE, status="approved", host=None, **override) -> str:
    """An approved request for this call (items made the way the service will make them); returns the claim header value."""
    route = registry.BY_KEY[key]
    async with SessionLocal() as db:
        obj = await load_object(key, obj_id, db)
        item = {"object_kind": route.kind, "object_id": registry.object_id(route, obj), "action": route.action,
                "host_id": registry.item_host_id(route, obj, host), "fingerprint": await fp.compute(route, db, obj, host=host)}
    item.update(override)
    request_id = await make_request(route_key=key, items=[item], status=status, decided_by_id=decided_by, decided_by_name="boss",
                                    requested_by_name="op", nonce=nonce)
    return f"{request_id}.{nonce}"


async def _mark_deployed(world, uuid_on_firewall="r-1"):
    """The rule is on the firewall (the central rule has a deployment row for its target from the start; it counts once it has a firewall-side uuid)."""
    from app.models.rule_deployment import RuleDeployment
    async with SessionLocal() as db:
        dep = (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == uuid.UUID(world["rule"])))).first()
        if dep is None:
            dep = RuleDeployment(rule_id=uuid.UUID(world["rule"]), host_id=uuid.UUID(world["host_id"]), status="success", last_payload={})
            db.add(dep)
        dep.opnsense_rule_uuid = uuid_on_firewall
        await db.commit()
        return await db.get(OpnsenseHost, uuid.UUID(world["host_id"]))


async def _audit(action):
    async with SessionLocal() as db:
        return (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval", AuditEvent.action == action))).all()


def _code(err: HTTPException) -> str:
    return err.detail["code"]


# ── The duty is off: nothing changes ──────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_with_the_duty_off_the_gate_reads_the_settings_row_and_nothing_else(world):
    await set_mode("off")
    async with SessionLocal() as db:
        rule = await load_object("rules.deploy", world["rule"], db)
        statements = []
        event.listen(db.sync_session.get_bind(), "before_cursor_execute", lambda *a: statements.append(a[2]))
        with caller(OPERATOR, OPERATOR_PERMISSIONS):
            await approval_gate.enforce("rules.deploy", db, rule)
        await approval_gate.enforce_bulk("rules.bulk_deploy", db, [rule])
    assert len([s for s in statements if "approval" in s]) == 2 and all("approval_settings" in s for s in statements if "approval" in s)
    assert not [s for s in statements if "opnsense_hosts" in s or "approval_hosts" in s]
    assert await _audit("required") == []


@pytest.mark.asyncio
async def test_a_missing_settings_row_is_the_same_as_off(world):
    from app.models.approval import ApprovalSettings
    async with SessionLocal() as db:
        await db.execute(ApprovalSettings.__table__.delete())
        await db.commit()
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        await _enforce("rules.deploy", world["rule"])


# ── The duty is on: refused without an approval ─────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_mode_all_refuses_every_gated_route_and_names_the_firewall(world):
    await set_mode("all")
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        for kind, key in {**DEPLOY_KEYS, **PUSH_KEYS}.items():
            err = await _refused(key, world[kind])
            assert err.status_code == 409 and _code(err) == "APPROVAL_REQUIRED", key
            params = err.detail["params"]
            assert params["route_key"] == key and params["hosts"] and params["host_ids"] and isinstance(params["host_ids"], list)
    assert len(await _audit("required")) == 14


@pytest.mark.asyncio
async def test_an_ids_deploy_is_refused_on_the_firewall_its_body_names(world):
    """IDS: one firewall per call. The body names it; without a name the only target is meant (1.47 B-3b), so the duty applies on that one either way."""
    await set_mode("all")
    body = {"host_id": world["host_id"]}
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        unnamed = await _refused("ids_profile.deploy", world["ids_profile"], payload={})            # names no firewall: the only target is meant
        err = await _refused("ids_profile.deploy", world["ids_profile"], payload=body)
    assert _code(unnamed) == "APPROVAL_REQUIRED" and unnamed.detail["params"]["host_ids"] == [world["host_id"]]
    assert err.status_code == 409 and _code(err) == "APPROVAL_REQUIRED"
    assert err.detail["params"]["route_key"] == "ids_profile.deploy" and err.detail["params"]["host_ids"] == [world["host_id"]]


@pytest.mark.asyncio
async def test_the_refusal_says_whether_the_caller_may_ask_for_an_approval(world):
    await set_mode("all")
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        assert (await _refused("rules.deploy", world["rule"])).detail["params"]["can_request"] is True
    with caller(OPERATOR, ADMIN_PERMISSIONS - {"approvals.request"}):
        assert (await _refused("rules.deploy", world["rule"])).detail["params"]["can_request"] is False
    with caller(OPERATOR, OPERATOR_PERMISSIONS - {registry.BY_KEY["rules.deploy"].request_permission}):
        assert (await _refused("rules.deploy", world["rule"])).detail["params"]["can_request"] is False      # may not ask for a rule deploy
    with caller(OPERATOR, frozenset()):
        assert (await _refused("rules.deploy", world["rule"])).detail["params"]["can_request"] is False


@pytest.mark.asyncio
async def test_the_required_entry_in_the_audit_log_names_the_route_the_object_and_the_firewall(world):
    await set_mode("all")
    with caller(OPERATOR, OPERATOR_PERMISSIONS, actor="olli"):
        await _refused("rules.deploy", world["rule"])
    (entry,) = await _audit("required")
    assert (entry.actor, entry.status, entry.entity_id) == ("olli", "refused", world["rule"])
    assert entry.details == {"route_key": "rules.deploy", "hosts": ["fw1"], "approval_area": "policy"}


@pytest.mark.asyncio
async def test_the_gate_writes_nothing_to_the_approval_tables(world):
    from app.models.approval import ApprovalItem, ApprovalRequest
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"])
    with caller(APPROVER, claim=claim):
        await _enforce("rules.deploy", world["rule"])
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        await _refused("rules.deploy", world["rule"])
    async with SessionLocal() as db:
        rows = (await db.scalars(select(ApprovalRequest))).all()
        assert [r.status for r in rows] == ["approved"]
        assert len((await db.scalars(select(ApprovalItem))).all()) == 1


# ── Which firewalls count ────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_mode_selected_only_asks_for_the_selected_firewalls(world):
    await set_mode("selected", host_ids=[])
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        await _enforce("rules.deploy", world["rule"])                                         # nothing selected: free
    await set_mode("selected", host_ids=[world["host_id"]])
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_REQUIRED"
    other = uuid.uuid4()
    async with SessionLocal() as db:
        db.add(OpnsenseHost(id=other, name="elsewhere", base_url="https://else.test", api_key="x", verify_tls=False))
        await db.commit()
    await set_mode("selected", host_ids=[other])
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        await _enforce("rules.deploy", world["rule"])                                         # the rule's firewall is not selected: free


@pytest.mark.asyncio
async def test_a_cluster_partner_of_a_selected_firewall_is_required_too(world):
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(world["host_id"]))
        host.cluster_name = "pair"
        partner = OpnsenseHost(id=uuid.uuid4(), name="fw1-b", base_url="https://fw1-b.test", api_key="x", verify_tls=False,
                               cluster_name="pair")
        db.add(partner)
        await db.commit()
        partner_id = partner.id
    await set_mode("selected", host_ids=[partner_id])                                       # only the partner is selected
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        err = await _refused("rules.deploy", world["rule"])
    assert _code(err) == "APPROVAL_REQUIRED" and err.detail["params"]["hosts"] == "fw1"


@pytest.mark.asyncio
async def test_a_delete_of_an_object_that_was_never_deployed_needs_no_approval(world):
    await set_mode("all")
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        await _enforce("rules.delete", world["rule"])                                         # nothing on any firewall
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_REQUIRED"


@pytest.mark.asyncio
async def test_a_delete_of_a_deployed_object_and_a_remove_from_one_firewall_are_gated(world):
    await set_mode("all")
    host = await _mark_deployed(world)
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        assert _code(await _refused("rules.delete", world["rule"])) == "APPROVAL_REQUIRED"
        err = await _refused("rules.remove", world["rule"], host=host)
        assert _code(err) == "APPROVAL_REQUIRED" and err.detail["params"]["host_ids"] == [world["host_id"]]
    async with SessionLocal() as db:
        elsewhere = OpnsenseHost(id=uuid.uuid4(), name="x", base_url="https://x.test", api_key="x", verify_tls=False)
        db.add(elsewhere)
        await db.commit()
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        await _enforce("rules.remove", world["rule"], host=elsewhere)                          # not deployed there: nothing to remove


@pytest.mark.asyncio
async def test_approvers_roll_out_directly_only_when_the_duty_applies_to_non_approvers(world):
    await set_mode("all", applies_to="non_approvers")
    with caller(APPROVER, ADMIN_PERMISSIONS):
        await _enforce("rules.deploy", world["rule"])
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_REQUIRED"
    await set_mode("all", applies_to="everyone")
    with caller(APPROVER, ADMIN_PERMISSIONS):
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_REQUIRED"      # an admin needs one too


@pytest.mark.asyncio
async def test_a_call_with_no_audit_context_is_refused_not_waved_through(world):
    await set_mode("all")
    err = await _refused("rules.deploy", world["rule"])
    assert _code(err) == "APPROVAL_REQUIRED" and err.detail["params"]["can_request"] is False


# ── The claim ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_valid_claim_lets_the_call_through_and_marks_the_audit_context(world):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"])
    with caller(APPROVER, claim=claim) as ctx:
        await _enforce("rules.deploy", world["rule"])
    assert ctx["approval"]["approved_by"] == "boss" and ctx["approval"]["requested_by"] == "op" and ctx["approval"]["self_approved"] is False
    assert ctx["approval"]["id"] == claim.split(".")[0]
    assert await _audit("approve") == []


@pytest.mark.asyncio
async def test_a_valid_claim_covers_remove_and_delete_of_the_deployed_object(world):
    await set_mode("all")
    host = await _mark_deployed(world)
    for key, kwargs in (("rules.delete", {}), ("rules.remove", {"host": host})):
        claim = await _approved(key, world["rule"], **kwargs)
        with caller(APPROVER, claim=claim):
            await _enforce(key, world["rule"], **kwargs)


@pytest.mark.parametrize("claim", ["", "garbage", "not-a-uuid.abc", f"{uuid.uuid4()}", f"{uuid.uuid4()}.", f"{uuid.uuid4()}.a.b", f"{uuid.uuid4()}.{'x' * 129}"])
@pytest.mark.asyncio
async def test_a_malformed_or_unknown_claim_is_refused_with_403(world, claim):
    await set_mode("all")
    with caller(APPROVER, claim=claim):
        err = await _refused("rules.deploy", world["rule"])
    # an empty header is no claim at all: the plain refusal; everything else is an invalid claim
    assert (err.status_code, _code(err)) == ((409, "APPROVAL_REQUIRED") if claim == "" else (403, "APPROVAL_CLAIM_INVALID"))


@pytest.mark.asyncio
async def test_a_wrong_key_is_refused(world):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"])
    with caller(APPROVER, claim=f"{claim.split('.')[0]}.{'z' * 43}"):
        err = await _refused("rules.deploy", world["rule"])
    assert (err.status_code, _code(err)) == (403, "APPROVAL_CLAIM_INVALID")
    (entry,) = await _audit("approve")
    assert (entry.status, entry.details["reason"]) == ("denied", "wrong_key")


@pytest.mark.parametrize("status", ["open", "executed", "rejected", "withdrawn", "expired", "failed", "unknown"])
@pytest.mark.asyncio
async def test_only_an_approved_request_can_be_claimed(world, status):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"], status=status)
    with caller(APPROVER, claim=claim):
        err = await _refused("rules.deploy", world["rule"])
    assert (err.status_code, _code(err)) == (403, "APPROVAL_CLAIM_INVALID")


@pytest.mark.asyncio
async def test_a_request_without_a_key_cannot_be_claimed(world):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"], nonce=None)
    with caller(APPROVER, claim=f"{claim.split('.')[0]}.anything"):
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_CLAIM_INVALID"


@pytest.mark.asyncio
async def test_a_claim_is_only_good_for_the_caller_it_was_made_for(world):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"])
    with caller(uuid.uuid4(), claim=claim):
        err = await _refused("rules.deploy", world["rule"])
    assert _code(err) == "APPROVAL_CLAIM_INVALID"
    assert (await _audit("approve"))[0].details["reason"] == "other_caller"
    with caller(None, claim=claim):
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_CLAIM_INVALID"
    unmade = await _approved("rules.deploy", world["rule"], decided_by=None, active=False)
    with caller(APPROVER, claim=unmade):
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_CLAIM_INVALID"


@pytest.mark.asyncio
async def test_a_claim_is_only_good_for_its_object_its_action_and_its_firewall(world, client):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"])
    other_rule = await _post_rule(client, world)
    with caller(APPROVER, claim=claim):
        assert _code(await _refused("rules.deploy", other_rule)) == "APPROVAL_CLAIM_INVALID"                # another rule
        assert _code(await _refused("aliases.deploy", world["alias"])) == "APPROVAL_CLAIM_INVALID"          # another kind
    wrong = [("object_id", str(uuid.uuid4())), ("action", "delete"), ("object_kind", "alias"), ("host_id", uuid.uuid4())]
    for field, value in wrong:
        bad = await _approved("rules.deploy", world["rule"], **{field: value})
        with caller(APPROVER, claim=bad):
            assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_CLAIM_INVALID", field
    # a deploy approval cannot be used for the remove or delete of the same rule
    host = await _mark_deployed(world)
    with caller(APPROVER, claim=claim):
        assert _code(await _refused("rules.delete", world["rule"])) == "APPROVAL_CLAIM_INVALID"
        assert _code(await _refused("rules.remove", world["rule"], host=host)) == "APPROVAL_CLAIM_INVALID"


async def _post_rule(client, world, host_id=None):
    from tests import test_rules
    resp = await client.post("/api/rules", json=test_rules._rule_payload([host_id or world["host_id"]], description="second", destination_port="2222"))
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


@pytest.mark.asyncio
async def test_a_changed_object_makes_the_approval_stale_not_invalid(world):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"])
    async with SessionLocal() as db:
        from app.models.rule import FirewallRule
        (await db.get(FirewallRule, uuid.UUID(world["rule"]))).destination_port = "8443"
        await db.commit()
    with caller(APPROVER, claim=claim) as ctx:
        err = await _refused("rules.deploy", world["rule"])
    assert (err.status_code, _code(err)) == (409, "APPROVAL_STALE")
    assert "approval" not in ctx


@pytest.mark.asyncio
async def test_an_approval_made_for_other_content_is_stale(world):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"], fingerprint="0" * 64)
    with caller(APPROVER, claim=claim):
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_STALE"


@pytest.mark.asyncio
async def test_an_approved_request_whose_firewall_is_no_longer_selected_is_not_needed(world):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"])
    await set_mode("off")
    with caller(APPROVER, claim=claim) as ctx:
        await _enforce("rules.deploy", world["rule"])
    assert "approval" not in ctx                                                            # nothing was claimed: the duty is off


# ── Bulk ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_bulk_deploy_is_refused_as_a_whole_when_one_rule_needs_an_approval(world, client):
    from tests import test_rules
    plain = await test_rules._create_host(client, "plain", "https://plain.test")
    other = await _post_rule(client, world, plain["id"])
    await set_mode("selected", host_ids=[world["host_id"]])
    async with SessionLocal() as db:
        rules = [await load_object("rules.deploy", i, db) for i in (world["rule"], other)]
        with caller(OPERATOR, OPERATOR_PERMISSIONS):
            with pytest.raises(HTTPException) as err:
                await approval_gate.enforce_bulk("rules.bulk_deploy", db, rules)
            assert _code(err.value) == "APPROVAL_REQUIRED" and err.value.detail["params"]["route_key"] == "rules.bulk_deploy"
            assert err.value.detail["params"]["hosts"] == "fw1"
            await approval_gate.enforce_bulk("rules.bulk_deploy", db, [rules[1]])                 # the free rule alone passes


@pytest.mark.asyncio
async def test_a_bulk_deploy_needs_the_claim_to_cover_every_rule_that_asks(world, client):
    other = await _post_rule(client, world)
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"])
    async with SessionLocal() as db:
        rules = [await load_object("rules.deploy", i, db) for i in (world["rule"], other)]
        with caller(APPROVER, claim=claim):
            with pytest.raises(HTTPException) as err:
                await approval_gate.enforce_bulk("rules.bulk_deploy", db, rules)
            assert _code(err.value) == "APPROVAL_CLAIM_INVALID"                                  # the second rule is not in the approval
            await approval_gate.enforce_bulk("rules.bulk_deploy", db, rules[:1])


@pytest.mark.asyncio
async def test_a_bulk_deploy_passes_for_an_approver_when_the_duty_is_for_non_approvers(world):
    await set_mode("all", applies_to="non_approvers")
    async with SessionLocal() as db:
        rule = await load_object("rules.deploy", world["rule"], db)
        with caller(APPROVER, ADMIN_PERMISSIONS):
            await approval_gate.enforce_bulk("rules.bulk_deploy", db, [rule])


# ── The two that read the firewall ───────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_network_change_is_gated_by_its_firewall_and_bound_to_its_body(client, respx_mock):
    import copy
    from tests.test_network_changes import VLAN_ADD, _setup
    host_id = await _setup(client, respx_mock, "fw-net")
    await set_mode("all")
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        err = await _refused("network.execute", host_id, payload=VLAN_ADD)
    assert _code(err) == "APPROVAL_REQUIRED" and err.detail["params"]["can_request"] is True      # an operator holds hosts.prepare
    route = registry.BY_KEY["network.execute"]
    async with SessionLocal() as db:
        host = await load_object("network.execute", host_id, db)
        item = {"object_kind": "network", "object_id": None, "action": "execute", "host_id": host.id,
                "fingerprint": await fp.compute(route, db, host, payload=VLAN_ADD)}
    request_id = await make_request(route_key="network.execute", items=[item], status="approved", decided_by_id=APPROVER, decided_by_name="boss", nonce=NONCE)
    with caller(APPROVER, claim=f"{request_id}.{NONCE}") as ctx:
        await _enforce("network.execute", host_id, payload=VLAN_ADD)
        assert ctx["approval"]["id"] == str(request_id)
        changed = copy.deepcopy(VLAN_ADD)
        changed["fields"]["tag"] = "21"
        assert _code(await _refused("network.execute", host_id, payload=changed)) == "APPROVAL_STALE"


@pytest.mark.asyncio
async def test_a_move_is_gated_by_its_firewall_and_bound_to_the_move(client, respx_mock):
    from tests.test_rule_order import Fw
    from tests.test_rules import _create_host
    Fw(respx_mock)
    host = await _create_host(client, "fw1", "https://fw1.test")
    await set_mode("all")
    move = {"rule_uuid": "alpha", "before_uuid": "charlie"}
    with caller(OPERATOR, OPERATOR_PERMISSIONS):
        assert _code(await _refused("order.move", host["id"], payload=move)) == "APPROVAL_REQUIRED"
    route = registry.BY_KEY["order.move"]
    async with SessionLocal() as db:
        obj = await load_object("order.move", host["id"], db)
        item = {"object_kind": "rule_order", "object_id": None, "action": "move", "host_id": obj.id, "fingerprint": await fp.compute(route, db, obj, payload=move)}
    request_id = await make_request(route_key="order.move", items=[item], status="approved", decided_by_id=APPROVER, decided_by_name="boss", nonce=NONCE)
    with caller(APPROVER, claim=f"{request_id}.{NONCE}"):
        await _enforce("order.move", host["id"], payload=move)
        assert _code(await _refused("order.move", host["id"], payload={**move, "before_uuid": "delta"})) == "APPROVAL_STALE"


# ── The claim text ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_parse_claim_accepts_only_an_id_and_a_key():
    ident = uuid.uuid4()
    assert approval_gate.parse_claim(f"{ident}.abc") == (ident, "abc")
    for bad in (None, 5, "", "abc", f"{ident}", f"{ident}.", f".abc", f"{ident}.a.b", f"x.{ident}", f"{ident}.{'a' * 129}"):
        assert approval_gate.parse_claim(bad) is None, bad
    assert approval_gate.nonce_hash("a") != approval_gate.nonce_hash("b") and len(approval_gate.nonce_hash("a")) == 64


@pytest.mark.asyncio
async def test_the_audit_entry_of_a_deployment_carries_the_approval_of_the_call(world):
    from app.models.rule_deployment import RuleDeployment
    approval = {"id": "x", "requested_by": "op", "approved_by": "boss", "self_approved": False}
    for status, with_approval in (("success", True), ("failed", False)):
        with caller(APPROVER) as ctx:
            if with_approval:
                ctx["approval"] = approval
            async with SessionLocal() as db:
                dep = (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == uuid.UUID(world["rule"])))).first()
                if dep is None:
                    db.add(RuleDeployment(rule_id=uuid.UUID(world["rule"]), host_id=uuid.UUID(world["host_id"]), status=status, last_payload={}))
                else:
                    dep.status = status
                await db.commit()
    async with SessionLocal() as db:
        entries = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "rule", AuditEvent.entity_id == world["rule"]).order_by(AuditEvent.created_at))).all()
    assert [(e.status, e.details.get("approval")) for e in entries][-2:] == [("success", approval), ("failed", None)]
