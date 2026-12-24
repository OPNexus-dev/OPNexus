"""R18 (A2): the fingerprint an approval is bound to. Deterministic; every editable field, target, address, deployment state and
secret changes it; what the preview token cannot see (the order draft of the hierarchy) is part of it."""
import copy
import uuid

import httpx
import pytest

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.host_variable import HostVariable
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.rule_deployment import RuleDeployment
from app.services import approval_fingerprints as fp
from app.services import approval_registry as registry
from app.services import (category_policy_service, npt_policy_service, acme_secret_store, cert_key_store, ipsec_psk_store, one_to_one_policy_service, alias_policy_service,
                          port_forward_policy_service, outbound_nat_policy_service, policy_service, policy_hierarchy_service, ipsec_service,
                          openvpn_service, wireguard_service)
from tests.approval_support import DEPLOY_KEYS, PUSH_KEYS, load_object, make_world

FIELDS = {
    "rule": policy_service.RULE_FIELDS, "alias": alias_policy_service.ALIAS_FIELDS, "port_forward": port_forward_policy_service.PORT_FORWARD_FIELDS,
    "one_to_one": one_to_one_policy_service.ONE_TO_ONE_FIELDS, "npt": npt_policy_service.NPT_FIELDS, "category": category_policy_service.CATEGORY_FIELDS, "outbound_nat": outbound_nat_policy_service.OUTBOUND_NAT_FIELDS,
    "hierarchy_rule": policy_hierarchy_service.HIERARCHY_RULE_FIELDS, "ipsec": ipsec_service.IPSEC_FIELDS,
    "openvpn": openvpn_service.OPENVPN_FIELDS, "wireguard": wireguard_service.WIREGUARD_FIELDS,
}


ALTERNATIVE = {("ipsec", "ike_version"): "ikev1"}      # values the payload builder has to be able to read


def _changed(value):
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, dict):
        return {**value, "x": "y"}
    if isinstance(value, list):
        return [*value, "x"]
    return f"{value}x" if value else "x"


async def _fingerprint(key, object_id, *, host_id=None, host=None, payload=None):
    async with SessionLocal() as db:
        route = registry.BY_KEY[key]
        obj = await load_object(key, object_id, db, host_id)
        return await fp.compute(route, db, obj, host=host, payload=payload)


@pytest.fixture
async def world(client, respx_mock):
    return await make_world(client, respx_mock)


@pytest.mark.asyncio
async def test_it_is_deterministic_and_a_sha256(world):
    for kind, key in {**DEPLOY_KEYS, **PUSH_KEYS}.items():
        first = await _fingerprint(key, world[kind])
        assert first == await _fingerprint(key, world[kind]) and len(first) == 64 and int(first, 16) >= 0, key


@pytest.mark.asyncio
async def test_it_is_bound_to_the_route_the_object_and_the_firewall(world):
    deploy = await _fingerprint("rules.deploy", world["rule"])
    assert deploy != await _fingerprint("rules.delete", world["rule"])                                       # another action on the same object
    assert deploy != await _fingerprint("aliases.deploy", world["alias"])                                   # another object
    host = uuid.UUID(world["host_id"])
    async with SessionLocal() as db:
        other = await db.get(OpnsenseHost, host)
    assert await _fingerprint("rules.remove", world["rule"], host=other) != await _fingerprint("rules.delete", world["rule"])


@pytest.mark.asyncio
async def test_a_remove_is_bound_to_the_firewall_it_names(world, client):
    second = (await client.post("/api/hosts", json={"name": "fw2", "base_url": "https://fw2.test", "api_key": "k", "api_secret": "s", "verify_tls": False})).json()
    async with SessionLocal() as db:
        first_host, second_host = await db.get(OpnsenseHost, uuid.UUID(world["host_id"])), await db.get(OpnsenseHost, uuid.UUID(second["id"]))
    one = await _fingerprint("rules.remove", world["rule"], host=first_host)
    assert one == await _fingerprint("rules.remove", world["rule"], host=first_host)
    assert one != await _fingerprint("rules.remove", world["rule"], host=second_host)


@pytest.mark.parametrize("kind", sorted(FIELDS))
@pytest.mark.asyncio
async def test_every_editable_field_changes_it(world, kind):
    key = DEPLOY_KEYS[kind]
    base = await _fingerprint(key, world[kind])
    stale = []
    for field in FIELDS[kind]:
        async with SessionLocal() as db:
            route, obj = registry.BY_KEY[key], await load_object(key, world[kind], db)
            setattr(obj, field, ALTERNATIVE.get((kind, field)) or _changed(getattr(obj, field)))
            if await fp.compute(route, db, obj) == base:
                stale.append(field)
            db.expunge_all()
    assert stale == [], f"{kind}: editing {stale} does not change the fingerprint"


@pytest.mark.parametrize("kind", ["rule", "alias", "port_forward", "one_to_one", "npt", "category", "outbound_nat", "ipsec", "openvpn", "wireguard"])
@pytest.mark.asyncio
async def test_the_targets_and_the_firewall_address_change_it(world, client, respx_mock, kind):
    key = DEPLOY_KEYS[kind]
    base = await _fingerprint(key, world[kind])
    async with SessionLocal() as db:                                                  # the firewall moved to another address
        host = await db.get(OpnsenseHost, uuid.UUID(world["host_id"]))
        host.base_url = "https://fw1-new.test"
        await db.commit()
    moved = await _fingerprint(key, world[kind])
    assert moved != base
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(world["host_id"]))
        host.enabled = False
        await db.commit()
    assert await _fingerprint(key, world[kind]) != moved                                # disabled: no longer a target


@pytest.mark.asyncio
async def test_a_target_added_changes_it(world, client):
    base = await _fingerprint("rules.deploy", world["rule"])
    second = (await client.post("/api/hosts", json={"name": "fw2", "base_url": "https://fw2.test", "api_key": "k", "api_secret": "s", "verify_tls": False})).json()
    async with SessionLocal() as db:
        rule = await load_object("rules.deploy", world["rule"], db)
        rule.targets.append(await db.get(OpnsenseHost, uuid.UUID(second["id"])))
        await db.commit()
    assert await _fingerprint("rules.deploy", world["rule"]) != base


@pytest.mark.asyncio
async def test_a_deployment_state_change_changes_it(world):
    base = await _fingerprint("rules.deploy", world["rule"])
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=uuid.UUID(world["rule"]), host_id=uuid.UUID(world["host_id"]), status="success", opnsense_rule_uuid="fw-uuid-1",
                              last_payload={"description": "x"}))
        await db.commit()
    deployed = await _fingerprint("rules.deploy", world["rule"])
    assert deployed != base
    # a delete or a remove binds the same state
    assert await _fingerprint("rules.delete", world["rule"]) != await _fingerprint("rules.deploy", world["rule"])


@pytest.mark.asyncio
async def test_a_host_variable_changes_it(world):
    async with SessionLocal() as db:
        rule = await load_object("rules.deploy", world["rule"], db)
        rule.source_net = "{{LAN_NET}}"
        db.add(HostVariable(host_id=uuid.UUID(world["host_id"]), name="LAN_NET", value="10.0.0.0/24"))
        await db.commit()
    first = await _fingerprint("rules.deploy", world["rule"])
    assert first == await _fingerprint("rules.deploy", world["rule"])
    async with SessionLocal() as db:
        await db.execute(HostVariable.__table__.update().values(value="10.9.0.0/24"))
        await db.commit()
    assert await _fingerprint("rules.deploy", world["rule"]) != first


@pytest.mark.asyncio
async def test_a_rotated_secret_changes_it(world):
    ipsec = await _fingerprint("ipsec.deploy", world["ipsec"])
    ipsec_psk_store.save_secret(uuid.UUID(world["ipsec"]), "another-secret-value")
    assert await _fingerprint("ipsec.deploy", world["ipsec"]) != ipsec
    cert, account = await _fingerprint("certificates.push", world["certificate"]), await _fingerprint("acme_accounts.push", world["acme_account"])
    cert_key_store.save_secret(uuid.UUID(world["certificate"]), "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----")
    acme_secret_store.save_secret(uuid.UUID(world["acme_account"]), "hmac-1")
    assert await _fingerprint("certificates.push", world["certificate"]) != cert
    changed = await _fingerprint("acme_accounts.push", world["acme_account"])
    assert changed != account
    acme_secret_store.save_secret(uuid.UUID(world["acme_account"]), "hmac-2")
    assert await _fingerprint("acme_accounts.push", world["acme_account"]) != changed


@pytest.mark.asyncio
async def test_the_secret_itself_is_not_in_the_fingerprint_input(world):
    """A fingerprint is a hash, but the input must not carry the secret either (a request stores only the hash of the key material)."""
    cert_key_store.save_secret(uuid.UUID(world["certificate"]), "SUPER-SECRET-KEY-MATERIAL")
    async with SessionLocal() as db:
        state = fp._cert_state(registry.BY_KEY["certificates.push"], await load_object("certificates.push", world["certificate"], db), None)
    assert "SUPER-SECRET-KEY-MATERIAL" not in repr(state) and state["secret"] and len(state["secret"]) == 64


CERT_EDITS = {
    "certificate": ("certificates.push", ["host_id", "action", "description", "commonname", "country", "state", "city", "organization", "email", "key_type",
                                          "digest", "cert_type", "lifetime", "caref", "csr_payload", "crt_payload", "private_key_set", "opnsense_uuid",
                                          "status", "updated_at"]),
    "acme_account": ("acme_accounts.push", ["host_id", "name", "description", "email", "ca", "custom_ca", "eab_kid", "eab_hmac_set", "enabled",
                                            "opnsense_uuid", "status", "register_status", "updated_at"]),
    "acme_request": ("acme_requests.push", ["host_id", "name", "alt_names", "account_id", "validation_ref", "key_length", "ocsp", "auto_renewal",
                                            "renew_interval", "enabled", "opnsense_uuid", "status", "sign_status", "updated_at"]),
}


@pytest.mark.parametrize("kind", sorted(CERT_EDITS))
@pytest.mark.asyncio
async def test_every_certificate_field_changes_it(world, kind):
    key, fields = CERT_EDITS[kind]
    assert tuple(fields) == fp.CERT_FIELDS[kind]                                  # the test lists exactly what the fingerprint is bound on
    base = await _fingerprint(key, world[kind])
    stale = []
    from datetime import datetime, timezone
    for field in fields:
        async with SessionLocal() as db:
            route, obj = registry.BY_KEY[key], await load_object(key, world[kind], db)
            value = getattr(obj, field)
            if field == "updated_at":
                new = datetime(2031, 1, 1, tzinfo=timezone.utc)
            elif field in ("host_id", "account_id"):
                new = uuid.uuid4()
            else:
                new = _changed(value if value is not None else "")
            setattr(obj, field, new)
            with db.no_autoflush:                                                  # a made-up firewall id is never written
                if await fp.compute(route, db, obj) == base:
                    stale.append(field)
            db.expunge_all()
    assert stale == []


@pytest.mark.asyncio
async def test_a_change_of_the_firewall_changes_a_certificate_fingerprint(world):
    base = await _fingerprint("certificates.push", world["certificate"])
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(world["host_id"]))
        host.verify_tls = not host.verify_tls
        await db.commit()
    assert await _fingerprint("certificates.push", world["certificate"]) != base


# ── What the preview token cannot see: the order of the hierarchy rules ─────────────────────────────────────────────────

async def _hierarchy_world(client, respx_mock):
    from tests.test_policy_hierarchy import _create_group, _create_host_in_group, _hrule_payload, mock_status
    from tests.test_rules import _rule_payload
    mock_status(respx_mock)
    group = await _create_group(client, "Edge")
    host = await _create_host_in_group(client, "fw-order", "https://fw-order.test", group["id"])
    first = (await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"], description="first"))).json()
    second = (await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"], description="second", destination_port="23"))).json()
    rule = (await client.post("/api/rules", json=_rule_payload([host["id"]]))).json()
    async with SessionLocal() as db:
        for number, hr in enumerate((first, second), start=1):
            db.add(PolicyHierarchyRuleDeployment(policy_hierarchy_id=uuid.UUID(hr["id"]), host_id=uuid.UUID(host["id"]), status="success",
                                                 opnsense_policy_hierarchy_uuid=f"hier-{number}", last_payload={}))
        await db.commit()
    return {"host": host, "first": first["id"], "second": second["id"], "rule": rule["id"], "group": group["id"]}


async def _swap_sequences(a, b):
    async with SessionLocal() as db:
        first, second = await db.get(PolicyHierarchyRule, uuid.UUID(a)), await db.get(PolicyHierarchyRule, uuid.UUID(b))
        first.sequence, second.sequence = second.sequence + 1, first.sequence
        await db.commit()


@pytest.mark.asyncio
async def test_an_unapproved_order_draft_changes_the_fingerprint_of_a_plain_deploy(client, respx_mock):
    """Every rule, alias and NAT deploy re-establishes the hierarchy order too: an order change made after the approval must make it stale."""
    w = await _hierarchy_world(client, respx_mock)
    async with SessionLocal() as db:
        token_before = policy_service.preview(await load_object("rules.deploy", w["rule"], db))["token"]
    before = await _fingerprint("rules.deploy", w["rule"])
    await _swap_sequences(w["first"], w["second"])
    async with SessionLocal() as db:
        assert policy_service.preview(await load_object("rules.deploy", w["rule"], db))["token"] == token_before     # the token alone would not notice
        order = await fp.hierarchy_order(db, [await db.get(OpnsenseHost, uuid.UUID(w["host"]["id"]))])
    assert await _fingerprint("rules.deploy", w["rule"]) != before
    assert list(order.values())[0]["lan"]["pre"] == ["hier-2", "hier-1"] or list(order.values())[0]["lan"]["pre"] == ["hier-1", "hier-2"]


@pytest.mark.asyncio
async def test_the_order_state_lists_only_firewalls_with_a_hierarchy_group(world):
    async with SessionLocal() as db:
        plain = await db.get(OpnsenseHost, uuid.UUID(world["host_id"]))
        assert await fp.hierarchy_order(db, [plain]) == {}


@pytest.mark.asyncio
async def test_a_hierarchy_rule_deploy_binds_the_order_too(client, respx_mock):
    w = await _hierarchy_world(client, respx_mock)
    before = await _fingerprint("hierarchy.deploy", w["first"])
    await _swap_sequences(w["first"], w["second"])
    assert await _fingerprint("hierarchy.deploy", w["first"]) != before


@pytest.mark.asyncio
async def test_enforcing_the_order_again_binds_the_targets_and_the_order(client, respx_mock):
    w = await _hierarchy_world(client, respx_mock)
    before = await _fingerprint("hierarchy.reassert", w["group"])
    assert before == await _fingerprint("hierarchy.reassert", w["group"])
    await _swap_sequences(w["first"], w["second"])
    after = await _fingerprint("hierarchy.reassert", w["group"])
    assert after != before
    async with SessionLocal() as db:                                                  # a firewall of the subtree moves
        host = await db.get(OpnsenseHost, uuid.UUID(w["host"]["id"]))
        host.base_url = "https://fw-order-moved.test"
        await db.commit()
    assert await _fingerprint("hierarchy.reassert", w["group"]) != after


# ── The two that read the firewall ───────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_moving_a_rule_binds_the_live_order_and_the_move(client, respx_mock):
    from tests.test_rule_order import Fw
    from tests.test_rules import _create_host
    fw = Fw(respx_mock)
    host = await _create_host(client, "fw1", "https://fw1.test")
    move = {"rule_uuid": "alpha", "before_uuid": "charlie"}
    first = await _fingerprint("order.move", host["id"], payload=move)
    assert first == await _fingerprint("order.move", host["id"], payload={**move, "acknowledge_management_risk": True})      # the acknowledgement is not part of it
    assert first != await _fingerprint("order.move", host["id"], payload={**move, "before_uuid": "delta"})
    assert first != await _fingerprint("order.move", host["id"], payload={**move, "rule_uuid": "bravo"})
    fw.seq["delta"] = 150                                                                                                   # somebody else moved a rule on the firewall
    assert first != await _fingerprint("order.move", host["id"], payload=move)


@pytest.mark.asyncio
async def test_a_firewall_that_cannot_be_read_is_an_error_not_a_pass(client, respx_mock):
    from tests.test_rule_order import Fw
    from tests.test_rules import _create_host
    fw = Fw(respx_mock)
    host = await _create_host(client, "fw1", "https://fw1.test")
    fw.down = True
    with pytest.raises(Exception) as err:
        await _fingerprint("order.move", host["id"], payload={"rule_uuid": "alpha", "before_uuid": None})
    assert getattr(err.value, "status_code", None) == 502


@pytest.mark.asyncio
async def test_a_network_change_binds_the_body_and_the_live_state(client, respx_mock):
    from tests.test_network_changes import VLAN_ADD, _setup
    host_id = await _setup(client, respx_mock, "fw-net")
    first = await _fingerprint("network.execute", host_id, payload=VLAN_ADD)
    assert first == await _fingerprint("network.execute", host_id, payload={**VLAN_ADD, "preview_token": "t" * 64, "acknowledge": True})    # token/ack are not part of it
    changed = copy.deepcopy(VLAN_ADD)
    changed["fields"]["tag"] = "21"
    assert first != await _fingerprint("network.execute", host_id, payload=changed)
    assert first != await _fingerprint("network.execute", host_id, payload={**VLAN_ADD, "action": "add", "kind": "vlan", "fields": {**VLAN_ADD["fields"], "descr": "other"}})


@pytest.mark.asyncio
async def test_network_fingerprint_ignores_acknowledged_risks(client, respx_mock):
    """Q7-03: the list of confirmed risks is an acknowledgement, not content: a pending approval keeps its fingerprint."""
    from tests.test_network_changes import VLAN_ADD, _setup
    host_id = await _setup(client, respx_mock, "fw-net-ack")
    first = await _fingerprint("network.execute", host_id, payload=VLAN_ADD)
    for listed in ([], ["management_interface"], ["a", "b", "c"], None):
        assert first == await _fingerprint("network.execute", host_id, payload={**VLAN_ADD, "acknowledge": True, "acknowledged_risks": listed})


@pytest.mark.asyncio
async def test_a_network_change_binds_the_firewall_record(client, respx_mock):
    from tests.test_network_changes import VLAN_ADD, _setup
    host_id = await _setup(client, respx_mock, "fw-net")
    first = await _fingerprint("network.execute", host_id, payload=VLAN_ADD)
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
        host.verify_tls = not host.verify_tls                                           # how OPNexus talks to the firewall is part of what was approved
        await db.commit()
    assert first != await _fingerprint("network.execute", host_id, payload=VLAN_ADD)


@pytest.mark.asyncio
async def test_a_bulk_route_has_no_fingerprint_of_its_own(world):
    async with SessionLocal() as db:
        with pytest.raises(ValueError):
            await fp.compute(registry.BY_KEY["rules.bulk_deploy"], db, None)


@pytest.mark.asyncio
async def test_a_category_fingerprint_has_no_hierarchy_order_part(client, respx_mock):
    """A category changes no traffic and no rule order (1.47, B-1a): the order of the hierarchy rules is not part of what is approved for it."""
    from tests.test_categories import _category_payload
    assert registry.KINDS["category"].reasserts_order is False
    assert all(registry.KINDS[k].reasserts_order for k in ("rule", "alias", "port_forward", "one_to_one", "npt", "outbound_nat"))
    w = await _hierarchy_world(client, respx_mock)
    category = (await client.post("/api/categories", json=_category_payload([w["host"]["id"]]))).json()["id"]
    before = await _fingerprint("categories.deploy", category)
    rule_before = await _fingerprint("rules.deploy", w["rule"])
    await _swap_sequences(w["first"], w["second"])
    assert await _fingerprint("categories.deploy", category) == before          # the order is no part of it ...
    assert await _fingerprint("rules.deploy", w["rule"]) != rule_before         # ... but of every rule deploy
