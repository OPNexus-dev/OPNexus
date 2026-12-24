"""Helpers for the approval tests: switch the duty on, make request rows without the (later) service, set the audit context a request has."""
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from app import permissions
from app.database import SessionLocal
from app.models.approval import ApprovalHost, ApprovalItem, ApprovalRequest, ApprovalSettings
from app.services import approval_gate, audit_service
from app.singleton import SINGLETON_ID

ADMIN_PERMISSIONS = permissions.ALL
OPERATOR_PERMISSIONS = permissions.builtin_permissions("operator", operators_may_deploy=True)


async def set_mode(mode="all", *, applies_to="everyone", host_ids=(), allow_self_approval=False, expiry_hours=72, exempt_areas=()):
    async with SessionLocal() as db:
        row = await db.get(ApprovalSettings, SINGLETON_ID)
        if row is None:
            row = ApprovalSettings(id=SINGLETON_ID)
            db.add(row)
        row.mode, row.applies_to, row.allow_self_approval, row.expiry_hours = mode, applies_to, allow_self_approval, expiry_hours
        row.exempt_areas = sorted(exempt_areas)       # Q-1: the areas that are NOT under the duty (empty: all of them)
        await db.execute(ApprovalHost.__table__.delete())
        for host_id in host_ids:
            db.add(ApprovalHost(host_id=uuid.UUID(str(host_id))))
        await db.commit()


async def make_request(*, route_key="rules.deploy", items=(), status="open", requested_by_id=None, requested_by_name="op", decided_by_id=None,
                       decided_by_name=None, nonce=None, self_approved=False, expires_in_hours=72, db=None) -> uuid.UUID:
    """A request row with its items. ``items``: dicts with object_kind, object_id, action, host_id, fingerprint (active defaults to True)."""
    async def run(session):
        now = datetime.now(timezone.utc)
        row = ApprovalRequest(
            status=status, route_key=route_key, call_method="POST", call_path="/api/x", call_query={}, call_body=None, host_ids=[], summary={}, preview={},
            comment="", requested_by_id=requested_by_id, requested_by_name=requested_by_name, requested_at=now, expires_at=now + timedelta(hours=expires_in_hours),
            decided_by_id=decided_by_id, decided_by_name=decided_by_name, self_approved=self_approved,
            nonce_hash=approval_gate.nonce_hash(nonce) if nonce else None, result={}, correlation_id=str(uuid.uuid4()))
        session.add(row)
        await session.flush()
        for position, item in enumerate(items):
            session.add(ApprovalItem(request_id=row.id, position=position, active=item.get("active", True), object_kind=item["object_kind"],
                                     object_id=item.get("object_id"), action=item["action"], host_id=item.get("host_id"), fingerprint=item["fingerprint"]))
        await session.commit()
        return row.id
    if db is not None:
        return await run(db)
    async with SessionLocal() as session:
        return await run(session)


@contextmanager
def caller(user_id, held=ADMIN_PERMISSIONS, claim=None, actor="tester"):
    """The audit context the middleware sets for a request (who, what they hold, the approval claim)."""
    token = audit_service.context.set({"actor": actor, "id": str(uuid.uuid4()), "action": "deploy", "user_id": str(user_id),
                                       "permissions": frozenset(held), "approval_claim": claim})
    try:
        yield audit_service.context.get()
    finally:
        audit_service.context.reset(token)


# ── One object of every kind the register knows ──────────────────────────────────────────────────────────────────

DEPLOY_KEYS = {"rule": "rules.deploy", "alias": "aliases.deploy", "port_forward": "port_forward.deploy", "one_to_one": "one_to_one.deploy", "npt": "npt.deploy", "category": "categories.deploy",
               "outbound_nat": "outbound_nat.deploy", "hierarchy_rule": "hierarchy.deploy", "ipsec": "ipsec.deploy", "openvpn": "openvpn.deploy",
               "wireguard": "wireguard.deploy"}
PUSH_KEYS = {"certificate": "certificates.push", "acme_account": "acme_accounts.push", "acme_request": "acme_requests.push"}


def mock_firewalls(respx_mock):
    import httpx
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(url__regex=r".*/firewall/source_nat/get$").mock(
        return_value=httpx.Response(200, json={"filter": {"general": {"snat_mode": {"hybrid": {"selected": 1}}}}}))
    respx_mock.get(url__regex=r".*/firewall/filter/searchRule.*").mock(return_value=httpx.Response(200, json={"rows": []}))


async def make_world(client, respx_mock, host_name="fw1") -> dict:
    """A firewall, one central object of each of the eleven deployable kinds targeting it, one certificate, one ACME account and request."""
    from tests import test_acme, test_aliases, test_categories, test_certificates, test_ipsec, test_npt, test_one_to_one, test_openvpn, test_outbound_nat, test_policy_hierarchy
    from tests import test_ids_profiles, test_port_forward, test_rules, test_wireguard
    mock_firewalls(respx_mock)
    host = await test_rules._create_host(client, host_name, f"https://{host_name}.test")
    ids = [host["id"]]

    async def post(url, payload):
        resp = await client.post(url, json=payload)
        assert resp.status_code == 201, (url, resp.text)
        return resp.json()["id"]

    world = {"host": host, "host_id": host["id"]}
    world["rule"] = await post("/api/rules", test_rules._rule_payload(ids))
    world["alias"] = await post("/api/aliases", test_aliases._alias_payload(ids))
    world["port_forward"] = await post("/api/port-forward", test_port_forward._pf_payload(ids))
    world["one_to_one"] = await post("/api/one-to-one", test_one_to_one._nat_payload(ids))
    world["npt"] = await post("/api/npt", test_npt._npt_payload(ids))
    world["category"] = await post("/api/categories", test_categories._category_payload(ids))
    world["outbound_nat"] = await post("/api/outbound-nat", test_outbound_nat._nat_payload(ids))
    world["ipsec"] = await post("/api/ipsec/tunnels", test_ipsec._tunnel_payload(ids))
    world["openvpn"] = await post("/api/openvpn/instances", test_openvpn._instance_payload(ids))
    world["wireguard"] = await post("/api/wireguard/tunnels", test_wireguard._tunnel_payload(ids))
    world["ids_profile"] = await post("/api/ids/profiles", test_ids_profiles._profile(ids))
    group = await test_policy_hierarchy._create_group(client, "Root")
    world["hierarchy_group"] = group["id"]
    world["hierarchy_host"] = await test_policy_hierarchy._create_host_in_group(client, f"{host_name}-h", f"https://{host_name}-h.test", group["id"])
    world["hierarchy_rule"] = await post("/api/policy-hierarchy/rules", test_policy_hierarchy._hrule_payload(group["id"]))
    world["certificate"] = await post("/api/certificates/managed", test_certificates._cert_payload(host["id"]))
    world["acme_account"] = await post("/api/acme/accounts", test_acme._account_payload(host["id"]))
    world["acme_request"] = await post("/api/acme/certificates", test_acme._cert_request_payload(host["id"], world["acme_account"]))
    return world


async def load_object(route_key: str, object_id, db, host_id=None):
    """The loaded object of a register route, the way the routers load it."""
    from app.services import approval_registry as registry
    route = registry.BY_KEY[route_key]
    params = {}
    if route.id_param:
        params[route.id_param] = uuid.UUID(str(object_id))
    if route.host_param:
        params[route.host_param] = uuid.UUID(str(host_id or object_id))
    return await registry.load(db, route, params)
