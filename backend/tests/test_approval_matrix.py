"""R18 (A3): the approval gate sits in EVERY route of the register, and nowhere else.

The matrix drives the real HTTP routes (session, token ``deploy``, token ``admin``) and checks, per route of the register:

* T2   the duty on, no approval: 409 APPROVAL_REQUIRED naming the route, nothing written to a firewall
* T2   the duty on, a valid claim for exactly that call: the gate lets it through (the route then goes on to its own checks)
* T3   a bulk deploy: refused as a whole (no partial success), and every rule of it must be covered by the claim
* T4   (L2) an unapproved change of the order of the hierarchy rules makes an approved alias deploy stale: it reaches the route
* T20  the ways back, the rule cleanup and the central drafts are never gated
* T24  the duty off (no row, mode off, a firewall that is not selected): every route answers and behaves byte for byte as with no gate
"""
import json
import re
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.database import Base, SessionLocal, engine
from app.models.approval import ApprovalItem, ApprovalRequest
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.models.user import AdminUser
from app.services import approval_fingerprints as fp
from app.services.approval_gate import PREFLIGHT_ROUTES
from app.services import approval_gate, dhcp_leases
from app.services import approval_registry as registry
from tests.approval_support import ADMIN_PERMISSIONS, caller, load_object, make_request, make_world, set_mode
from tests.test_api_tokens import _bearer, _make
from tests.test_network_changes import VLAN_ADD, _item, _setup as network_setup, opnexus_seen  # noqa: F401 - the fixture: a DHCP preview asks which address OPNexus comes from

ALL_KEYS = sorted(registry.BY_KEY)
NETWORK_BODY = {"network.execute": {**VLAN_ADD}, "network.batch_execute": {"items": [{"kind": "dns_host", "action": "add", "fields": {}}]},
                "guarded_change.start": {"change": {"op": "add", "rule": {}}}}


def area_of_key(key: str) -> str:
    """The area the register gives the call that ``calls_of`` makes for this key (the body of a network call decides)."""
    area = registry.area_of(registry.BY_KEY[key], NETWORK_BODY.get(key))
    assert area in registry.APPROVAL_AREAS, key
    return area


def others_than(area: str) -> list[str]:
    """Every area this release offers except ``area``: exempt, so that only ``area`` is under the duty."""
    return [a for a in registry.available_areas() if a != area]
BASES = {"rules": ("rule", "/api/rules"), "aliases": ("alias", "/api/aliases"), "port_forward": ("port_forward", "/api/port-forward"),
         "one_to_one": ("one_to_one", "/api/one-to-one"), "npt": ("npt", "/api/npt"), "categories": ("category", "/api/categories"), "outbound_nat": ("outbound_nat", "/api/outbound-nat"),
         "hierarchy": ("hierarchy_rule", "/api/policy-hierarchy/rules"), "ipsec": ("ipsec", "/api/ipsec/tunnels"),
         "openvpn": ("openvpn", "/api/openvpn/instances"), "wireguard": ("wireguard", "/api/wireguard/tunnels")}
BATCH_ROW = {"kind": "dns_host", "action": "add", "fields": {"hostname": "host-a", "domain": "example.test", "rr": "A", "server": "192.0.2.10"}}
ZERO = "0" * 64   # a preview token that never fits: a call that passes the gate stops right after it, at the route's own token check
APPROVAL_CODES = {"APPROVAL_REQUIRED", "APPROVAL_CLAIM_INVALID", "APPROVAL_STALE"}


# ── The world ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _add_deployments(world) -> None:
    """Every central object was once deployed to the firewall ``fw-old`` (which it no longer targets): delete and remove have
    something to take off. The three certificate objects count as written once they have a firewall-side uuid."""
    from tests.test_rules import _create_host
    old = await _create_host(world["client"], "fw-old", "https://fw-old.test")
    world["old_host_id"] = old["id"]
    async with SessionLocal() as db:
        for _, (kind, _base) in BASES.items():
            spec = registry.KINDS[kind]
            obj = await db.get(registry._resolve(spec.model), uuid.UUID(world[kind]))
            relation = type(obj).deployments.property
            deployment = relation.mapper.class_(host_id=uuid.UUID(old["id"]), status="success", **{relation.local_remote_pairs[0][1].key: obj.id})
            for attr in spec.deployed_attrs:
                setattr(deployment, attr, f"fw-{attr}")
            db.add(deployment)
        profile = await db.get(IdsProfile, uuid.UUID(world["ids_profile"]))
        db.add(IdsProfileDeployment(profile_id=profile.id, host_id=uuid.UUID(old["id"]), status="success"))
        for kind in registry.CERT_KINDS:
            (await db.get(registry._resolve(registry.KINDS[kind].model), uuid.UUID(world[kind]))).opnsense_uuid = f"fw-{kind}"
        await db.commit()


async def _add_account_objects(client, respx_mock, world) -> None:
    """1.47 B-2a: one firewall group and one firewall account, drafted for ``fw-1`` and once deployed to ``fw-old`` (which now answers like an OPNsense: the
    password, second-factor and key routes read it before they write)."""
    from app.models.fw_account import FwAccountDeployment, FwGroupDeployment
    from tests.fw_account_replica import Replica
    from tests.fw_account_support import mk_account, mk_group
    replica = Replica(respx_mock, "https://fw-old.test")
    user = replica.add_user("jdoe", priv=["page-dashboard-all"])
    group = replica.add_group("ops", priv=["page-dashboard-all"])
    world["fw_group"] = (await mk_group(client, [world["host_id"]]))["id"]
    world["fw_account"] = (await mk_account(client, [world["host_id"]]))["id"]
    async with SessionLocal() as db:
        db.add(FwGroupDeployment(fw_group_id=uuid.UUID(world["fw_group"]), host_id=uuid.UUID(world["old_host_id"]), status="success", opnsense_fw_group_uuid=group["uuid"]))
        db.add(FwAccountDeployment(fw_account_id=uuid.UUID(world["fw_account"]), host_id=uuid.UUID(world["old_host_id"]), status="success",
                                   opnsense_fw_account_uuid=user["uuid"]))
        await db.commit()


async def matrix_world(client, respx_mock) -> dict:
    from tests.test_rules import _create_host
    world = await make_world(client, respx_mock)
    world["client"] = client
    await _add_deployments(world)
    await _add_account_objects(client, respx_mock, world)
    world["net_host_id"] = await network_setup(client, respx_mock, "fw-net")
    world["order_host_id"] = (await _create_host(client, "fw-ord", "https://fw-ord.test"))["id"]
    # 1.47 B-4: a DRAFT of a plugin job (the register's route plugin_jobs.start starts it); the draft itself writes nothing to a firewall
    draft = await client.post("/api/plugin-jobs", json={"kind": "plugin_install", "plugin": "os-matrix", "host_ids": [world["host_id"]]})
    assert draft.status_code == 201, draft.text
    world["plugin_job"] = draft.json()["id"]
    # 1.47 A-13: a DRAFT of a settings roll-out, made in the database (the route would read the firewall); `setting_rollouts.start` starts it
    from app.models.fleet_job import FleetJob, FleetJobItem
    async with SessionLocal() as db:
        rollout = FleetJob(kind="setting_rollout", status="draft", created_by="test", acknowledged_risks=[], options={"canary_host_id": world["host_id"], "wave_size": None, "confirm_minutes": 10},
                           subject={"kind": "tunable", "key": "net.inet.icmp.icmplim", "mode": "apply", "desired": {"tunable": "net.inet.icmp.icmplim", "value": "250"}, "source": {"type": "typed"}, "host_count": 1})
        db.add(rollout)
        await db.flush()
        db.add(FleetJobItem(job_id=rollout.id, host_id=uuid.UUID(world["host_id"]), host_name="fw", wave=0, position=0, action="add", expected_before={}, status="queued",
                            result={}, before={}, after={"send": {"tunable": "net.inet.icmp.icmplim", "value": "250"}}))
        await db.commit()
        world["setting_rollout"] = str(rollout.id)
        # 1.47 B-3b: a DRAFT of an IDS/IPS roll-out in waves (the register's route ids_rollouts.start starts it)
        ids_job = FleetJob(kind="ids_rollout", status="draft", created_by="test", acknowledged_risks=[], options={"pause_after_wave": True, "canary_host_id": None},
                           subject={"profile_id": world["ids_profile"], "profile_name": "matrix", "profile_hash": "0" * 64, "mode": "ids", "enabled": True, "risky": False, "host_count": 1,
                                    "waves": [{"label": "", "host_ids": [world["host_id"]], "soak_minutes": 0}], "confirm_ok": False, "observe_seconds": 60, "rulesets": 0})
        db.add(ids_job)
        await db.flush()
        db.add(FleetJobItem(job_id=ids_job.id, host_id=uuid.UUID(world["host_id"]), host_name="fw", wave=0, position=0, action="deploy", expected_before={}, status="queued",
                            result={}, before={}, after={}))
        await db.commit()
        world["ids_rollout"] = str(ids_job.id)
    # B5.2: a firewall with a Guarded Change test profile (a start writes nothing to the firewall before the engine runs it)
    from app.models.guarded_change import GuardedChangeProfile
    from app.services.guarded_change import service as gc_service
    world["gc_host_id"] = (await _create_host(client, "fw-sc", "https://fw-sc.test"))["id"]
    async with SessionLocal() as db:
        data = gc_service.validate_profile({"source_iface": "vtnet1_vlan10", "test_ip": "198.18.102.199", "window_seconds": 300,
                                            "probes": [{"id": "tcp-ok", "kind": "tcp", "dst": "198.18.110.61", "port": 18081, "expect": "answered"}]})
        prof = GuardedChangeProfile(id=uuid.uuid4(), host_id=uuid.UUID(world["gc_host_id"]), created_by="t", **data)
        db.add(prof)
        await db.commit()
        world["gc_profile_id"] = str(prof.id)
    return world


async def calls_of(client, world) -> dict[str, tuple[str, str, dict | None]]:
    """The HTTP call of every route of the register: (method, url, body). A deploy carries a token that never fits, a remove the real one."""
    out = {}
    for prefix, (kind, base) in BASES.items():
        oid = world[kind]
        token = (await client.get(f"{base}/{oid}/preview")).json()["token"]
        out[f"{prefix}.deploy"] = ("POST", f"{base}/{oid}/deploy", {"preview_token": ZERO})
        out[f"{prefix}.delete"] = ("DELETE", f"{base}/{oid}", None)
        out[f"{prefix}.remove"] = ("POST", f"{base}/{oid}/deployments/{world['old_host_id']}/remove", {"preview_token": token})
    ids_token = (await client.get(f"/api/ids/profiles/{world['ids_profile']}/preview")).json()["token"]
    out["ids_profile.deploy"] = ("POST", f"/api/ids/profiles/{world['ids_profile']}/deploy", {"preview_token": ZERO, "host_id": world["host_id"]})
    out["ids_profile.remove"] = ("POST", f"/api/ids/profiles/{world['ids_profile']}/deployments/{world['old_host_id']}/remove", {"preview_token": ids_token})
    out["ids_profile.undo"] = ("POST", f"/api/ids/profiles/{world['ids_profile']}/deployments/{world['old_host_id']}/undo", {"preview_token": ids_token})
    out["rules.bulk_deploy"] = ("POST", "/api/rules/bulk/deploy", {"items": [{"rule_id": world["rule"], "preview_token": ZERO}]})
    out["hierarchy.reassert"] = ("POST", f"/api/policy-hierarchy/groups/{world['hierarchy_group']}/reassert-ordering", None)
    out["order.move"] = ("POST", f"/api/rule-order/hosts/{world['order_host_id']}/move", {"rule_uuid": "alpha", "before_uuid": None})
    out["guarded_change.start"] = ("POST", f"/api/guarded-change/hosts/{world['gc_host_id']}/operations",
                               {"profile_id": world["gc_profile_id"], "change": {"op": "add", "rule": {"action": "pass"}}, "request_key": "matrix-1"})
    out["network.execute"] = ("POST", f"/api/hosts/{world['net_host_id']}/network/changes", {**VLAN_ADD, "preview_token": ZERO, "acknowledge": False})
    out["network.batch_execute"] = ("POST", f"/api/hosts/{world['net_host_id']}/network/batches", {"items": [BATCH_ROW], "preview_token": ZERO, "acknowledge": False})
    out["ha_sync.restart"] = ("POST", f"/api/hosts/{world['net_host_id']}/ha-sync/restart", {"item": "kea", "preview_token": ZERO, "acknowledge": False})
    out["dhcp_lease.delete"] = ("POST", f"/api/hosts/{world['net_host_id']}/dhcp/leases/delete", {"address": "192.0.2.10", "preview_token": ZERO, "acknowledge": False})
    out["setting_rollouts.start"] = ("POST", f"/api/setting-rollouts/{world['setting_rollout']}/start", {"preview_token": ZERO, "acknowledged_risks": []})
    out["plugin_jobs.start"] = ("POST", f"/api/plugin-jobs/{world['plugin_job']}/start", {"preview_token": ZERO, "acknowledged_risks": []})
    out["ids_rollouts.start"] = ("POST", f"/api/ids/rollouts/{world['ids_rollout']}/start", {"preview_token": ZERO, "acknowledged_risks": []})
    out["baseline.fix"] = ("POST", f"/api/hosts/{world['net_host_id']}/baseline/fix", {"action_ids": ["0" * 16], "preview_token": ZERO, "acknowledge_management_risk": False})
    old = world["old_host_id"]
    for key, url, body in (("fw_groups.deploy", f"/api/fw-groups/{world['fw_group']}/deploy", {"preview_token": ZERO}),
                           ("fw_groups.remove", f"/api/fw-groups/{world['fw_group']}/deployments/{old}/remove", {"preview_token": ZERO}),
                           ("fw_accounts.deploy", f"/api/fw-accounts/{world['fw_account']}/deploy", {"preview_token": ZERO}),
                           ("fw_accounts.remove", f"/api/fw-accounts/{world['fw_account']}/deployments/{old}/remove", {"preview_token": ZERO}),
                           ("fw_accounts.scramble", f"/api/fw-accounts/{world['fw_account']}/scramble-password", {"host_ids": [old]}),
                           ("fw_accounts.otp_remove", f"/api/fw-accounts/{world['fw_account']}/otp/remove", {"host_ids": [old]}),
                           ("fw_accounts.key_revoke", f"/api/fw-accounts/{world['fw_account']}/hosts/{old}/api-keys/revoke", {"key_ref": "no-such-key"}),
                           ("fw_accounts.secret_ticket", f"/api/fw-accounts/{world['fw_account']}/secret-tickets", {"action": "password", "host_ids": [old]})):
        out[key] = ("POST", url, body)
    for key, base, kind, suffix in (("certificates.push", "/api/certificates/managed", "certificate", "/push"), ("certificates.delete", "/api/certificates/managed", "certificate", ""),
                                    ("acme_accounts.push", "/api/acme/accounts", "acme_account", "/push"), ("acme_accounts.register", "/api/acme/accounts", "acme_account", "/register"),
                                    ("acme_accounts.delete", "/api/acme/accounts", "acme_account", ""), ("acme_requests.push", "/api/acme/certificates", "acme_request", "/push"),
                                    ("acme_requests.sign", "/api/acme/certificates", "acme_request", "/sign"), ("acme_requests.delete", "/api/acme/certificates", "acme_request", "")):
        out[key] = ("DELETE" if key.endswith(".delete") else "POST", f"{base}/{world[kind]}{suffix}", None)
    assert set(out) == set(registry.BY_KEY), set(out) ^ set(registry.BY_KEY)
    assert all(registry.BY_KEY[k].method == m for k, (m, _u, _b) in out.items())
    return out


async def send(client, call, headers=None):
    """The response, or the exception the route ended in AFTER the gate (an unmocked firewall call, say): never an approval answer."""
    method, url, body = call
    try:
        return await client.request(method, url, json=body, headers=headers or {})
    except Exception as exc:                                                       # noqa: BLE001 - the route went on past the gate into an unmocked call
        return exc


def _code(resp) -> str | None:
    if isinstance(resp, Exception):
        return None
    try:
        detail = resp.json().get("detail")
    except Exception:                                                              # noqa: BLE001
        return None
    return detail.get("code") if isinstance(detail, dict) else None


# ── An approved request for exactly one call ──────────────────────────────────────────────────────────────────────────────────────

APPROVER_NAME = "admin"


async def _approver_id() -> uuid.UUID:
    from app.config import settings
    async with SessionLocal() as db:
        return (await db.scalar(select(AdminUser.id).where(AdminUser.username == settings.admin_username)))


async def _item_for(db, world, key, call, *, object_id=None) -> dict:
    route = registry.BY_KEY[key]
    method, url, body = call
    host = None
    if route.kind in registry.HOST_KINDS:
        obj = await db.get(OpnsenseHost, uuid.UUID(world[{"rule_order": "order_host_id", "guarded_change": "gc_host_id"}.get(route.kind, "net_host_id")]))
    else:
        obj = await load_object(key, object_id or world[route.kind], db)
        host = await db.get(OpnsenseHost, uuid.UUID(world["old_host_id"])) if route.action in registry.HOST_ACTIONS else None
    payload = body if route.kind in (*registry.HOST_KINDS, *registry.ACCOUNT_KINDS) or (route.kind == "ids_profile" and route.action == "deploy") else None
    return {"object_kind": route.kind, "object_id": registry.object_id(route, obj), "action": route.action,
            "host_id": registry.item_host_id(route, obj, host), "fingerprint": await fp.compute(route, db, obj, host=host, payload=payload)}


async def claim_for(world, key, call, *, rule_ids=None) -> str:
    """The claim header of an approved request that covers this call (a bulk deploy: one item per rule)."""
    nonce = "n" * 43
    async with SessionLocal() as db:
        if registry.BY_KEY[key].bulk:
            single = registry.BY_KEY["rules.deploy"]
            items = [await _item_for(db, world, "rules.deploy", ("POST", "", None), object_id=rid) for rid in (rule_ids or [world["rule"]])]
            assert all(i["action"] == single.action for i in items)
        else:
            items = [await _item_for(db, world, key, call)]
    request_id = await make_request(route_key=key, items=items, status="approved", decided_by_id=await _approver_id(), decided_by_name="boss",
                                    requested_by_name="op", nonce=nonce)
    return f"{request_id}.{nonce}"


@pytest.fixture(autouse=True)
def _lease_preview(monkeypatch):
    """The fingerprint of "forget a lease" reads the lease table through the preview (what it reads is pinned in test_kea_lease_delete): here only the gate
    is looked at, so the preview answers a fixed token and the matrix world needs no lease table."""
    from app.services import kea_lease_delete_service

    async def fake(db, host, address):
        return {"token": "l" * 64}

    monkeypatch.setattr(kea_lease_delete_service, "preview", fake)

    from app.services import baseline_fix_service

    async def fake_fix(db, host, action_ids, plan_=None):
        return {"token": "f" * 64, "actions": [], "needs_acknowledge": False, "can_execute": True}

    monkeypatch.setattr(baseline_fix_service, "preview", fake_fix)


@pytest.fixture
def gate_spy(monkeypatch):
    """What the gate answered at each place it was asked: [(route key, "ok" | the error code)]."""
    seen: list[tuple[str, str]] = []
    real, real_bulk = approval_gate.enforce, approval_gate.enforce_bulk

    def spy(inner):
        async def wrapped(key, db, obj, **kwargs):
            try:
                await inner(key, db, obj, **kwargs)
            except Exception as exc:                                                # noqa: BLE001
                seen.append((key, (getattr(exc, "detail", None) or {}).get("code", type(exc).__name__)))
                raise
            seen.append((key, "ok"))
        return wrapped

    monkeypatch.setattr(approval_gate, "enforce", spy(real))
    monkeypatch.setattr(approval_gate, "enforce_bulk", spy(real_bulk))
    return seen


# ── T2: refused without an approval ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("key", ALL_KEYS)
@pytest.mark.asyncio
async def test_gated_routes_refuse_without_approval(client, respx_mock, key):
    world = await matrix_world(client, respx_mock)
    call = (await calls_of(client, world))[key]
    await set_mode("all")
    for principal in ("session", "deploy", "admin"):
        dhcp_leases._last_read.clear()          # the lease routes are throttled per account and firewall: three callers in a row must each reach the gate
        if principal == "session":
            before = len(respx_mock.calls)
            resp = await send(client, call)
        else:
            token = (await _make(client, scope=principal, name=f"t-{principal}"))["token"]
            before = len(respx_mock.calls)
            async with _bearer(token) as bearer:
                resp = await send(bearer, call)
            if key.startswith("fw_") and principal == "deploy":
                # rolling out firewall accounts needs accounts.deploy (administrators only, "secret": no token below scope admin holds it, a token of scope deploy is refused for the route as such): refused before the gate, firewall untouched
                assert resp.status_code == 403 and _code(resp) in ("PERMISSION_MISSING", "API_TOKEN_SCOPE_FORBIDDEN"), (key, principal, resp.status_code, resp.text[:300])
                assert len(respx_mock.calls) == before
                continue
            if key == "dhcp_lease.delete" and principal == "deploy":
                # forgetting a lease also needs hosts.leases (personal data, "secret": no token below scope admin holds it): refused before the gate, firewall untouched
                assert resp.status_code == 403 and _code(resp) == "PERMISSION_MISSING", (key, principal, resp.status_code, resp.text[:300])
                assert resp.json()["detail"]["params"]["permission"] == "hosts.leases" and len(respx_mock.calls) == before
                continue
        assert not isinstance(resp, Exception), (key, principal, resp)
        assert resp.status_code == 409 and _code(resp) == "APPROVAL_REQUIRED", (key, principal, resp.status_code, resp.text[:300])
        params = resp.json()["detail"]["params"]
        assert params["route_key"] == key and params["host_ids"], (key, principal, params)
        assert len(respx_mock.calls) == before, (key, principal, "the firewall was touched")              # nothing read or written
    async with SessionLocal() as db:
        assert (await db.scalars(select(ApprovalRequest))).all() == []                                  # the gate never creates a request itself


@pytest.mark.parametrize("key", ALL_KEYS)
@pytest.mark.asyncio
async def test_a_valid_claim_lets_every_gated_route_through_the_gate(client, respx_mock, gate_spy, key):
    world = await matrix_world(client, respx_mock)
    call = (await calls_of(client, world))[key]
    await set_mode("all")
    claim = await claim_for(world, key, call)
    del gate_spy[:]
    resp = await send(client, call, {"X-OPNexus-Approval": claim})
    assert _code(resp) not in APPROVAL_CODES, (key, getattr(resp, "text", resp))
    assert gate_spy and all(outcome == "ok" for _, outcome in gate_spy), (key, gate_spy)
    asked = {k for k, _ in gate_spy}
    assert asked == ({"rules.bulk_deploy", "rules.deploy"} if key == "rules.bulk_deploy" else {key}), (key, gate_spy)
    if not isinstance(resp, Exception):
        assert resp.status_code != 403 or _code(resp) != "APPROVAL_CLAIM_INVALID"


@pytest.mark.asyncio
async def test_a_claim_is_good_for_its_own_call_only(client, respx_mock, gate_spy):
    world = await matrix_world(client, respx_mock)
    calls = await calls_of(client, world)
    await set_mode("all")
    claim = await claim_for(world, "aliases.deploy", calls["aliases.deploy"])
    for key in ("rules.deploy", "aliases.delete", "aliases.remove", "port_forward.deploy", "ipsec.deploy", "certificates.push", "network.execute"):
        resp = await send(client, calls[key], {"X-OPNexus-Approval": claim})
        assert resp.status_code == 403 and _code(resp) == "APPROVAL_CLAIM_INVALID", (key, resp.text[:200])
    # and the claim itself still works for the alias deploy, and is no replacement for a missing one elsewhere
    assert _code(await send(client, calls["aliases.deploy"], {"X-OPNexus-Approval": claim})) not in APPROVAL_CODES


@pytest.mark.asyncio
async def test_a_claim_of_another_account_is_refused_at_the_route(client, respx_mock):
    world = await matrix_world(client, respx_mock)
    calls = await calls_of(client, world)
    await set_mode("all")
    item = await _claim_item(world, "rules.deploy", calls["rules.deploy"])
    request_id = await make_request(route_key="rules.deploy", items=[item], status="approved", decided_by_id=uuid.uuid4(), decided_by_name="somebody",
                                    nonce="n" * 43)
    resp = await send(client, calls["rules.deploy"], {"X-OPNexus-Approval": f"{request_id}.{'n' * 43}"})
    assert resp.status_code == 403 and _code(resp) == "APPROVAL_CLAIM_INVALID"


async def _claim_item(world, key, call) -> dict:
    async with SessionLocal() as db:
        return await _item_for(db, world, key, call)


# ── T3: the bulk deploy ────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _second_rule(client, world, host_id) -> str:
    from tests import test_rules
    resp = await client.post("/api/rules", json=test_rules._rule_payload([host_id], description="second"))
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


@pytest.mark.asyncio
async def test_bulk_deploy_gated_whole_and_per_item(client, respx_mock, gate_spy):
    from tests.test_rules import _create_host
    world = await matrix_world(client, respx_mock)
    other = (await _create_host(client, "fw-free", "https://fw-free.test"))["id"]
    second = await _second_rule(client, world, other)
    body = {"items": [{"rule_id": world["rule"], "preview_token": ZERO}, {"rule_id": second, "preview_token": ZERO}]}
    call = ("POST", "/api/rules/bulk/deploy", body)

    # only the firewall of the FIRST rule needs an approval: the whole call is refused, the free rule is not deployed either
    await set_mode("selected", host_ids=[world["host_id"]])
    before = len(respx_mock.calls)
    resp = await send(client, call)
    assert resp.status_code == 409 and _code(resp) == "APPROVAL_REQUIRED" and resp.json()["detail"]["params"]["route_key"] == "rules.bulk_deploy"
    assert len(respx_mock.calls) == before
    # the same when it is the LAST rule that needs one (the gate looks at all of them, not at the first)
    body["items"].reverse()
    await set_mode("selected", host_ids=[world["host_id"]])
    assert _code(await send(client, call)) == "APPROVAL_REQUIRED"
    body["items"].reverse()

    # a claim for the first rule only does not cover the second one that needs it too
    await set_mode("all")
    only_first = await claim_for(world, "rules.bulk_deploy", call, rule_ids=[world["rule"]])
    resp = await send(client, call, {"X-OPNexus-Approval": only_first})
    assert resp.status_code == 403 and _code(resp) == "APPROVAL_CLAIM_INVALID"
    # a claim that names both goes through, and every rule is checked again on the single-rule path
    async with SessionLocal() as db:
        await db.execute(ApprovalItem.__table__.update().values(active=False))                 # the first request is over: one open request per object
        await db.commit()
    del gate_spy[:]
    both = await claim_for(world, "rules.bulk_deploy", call, rule_ids=[world["rule"], second])
    resp = await send(client, call, {"X-OPNexus-Approval": both})
    assert resp.status_code == 200, resp.text
    assert [r["status"] for r in resp.json()["results"]] == ["failed", "failed"]                          # both stopped at their own (never fitting) token
    assert [k for k, o in gate_spy if o == "ok"].count("rules.deploy") == 2 and ("rules.bulk_deploy", "ok") in gate_spy
    assert all(r["error"]["code"] == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN" for r in resp.json()["results"])


@pytest.mark.asyncio
async def test_bulk_deploy_with_a_missing_rule_is_still_reported_per_item(client, respx_mock):
    world = await matrix_world(client, respx_mock)
    await set_mode("all")
    ghost = str(uuid.uuid4())
    resp = await send(client, ("POST", "/api/rules/bulk/deploy", {"items": [{"rule_id": ghost, "preview_token": ZERO}]}))
    assert resp.status_code == 200 and resp.json()["results"][0]["status"] == "failed"                  # nothing to approve: the loop reports it as before
    await set_mode("off")
    assert (await send(client, ("POST", "/api/rules/bulk/deploy", {"items": [{"rule_id": ghost, "preview_token": ZERO}]}))).status_code == 200


# ── T4 (L2): the order of the hierarchy rules reaches the routes ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_hierarchy_order_draft_makes_an_approved_alias_deploy_stale_at_the_route(client, respx_mock):
    from tests import test_aliases, test_policy_hierarchy
    from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
    world = await matrix_world(client, respx_mock)
    group, host = world["hierarchy_group"], world["hierarchy_host"]["id"]
    second = (await client.post("/api/policy-hierarchy/rules", json=test_policy_hierarchy._hrule_payload(group, description="Allow HTTPS", destination_port="443")))
    assert second.status_code == 201, second.text
    first_id, second_id = world["hierarchy_rule"], second.json()["id"]
    async with SessionLocal() as db:                                                # both hierarchy rules are on that firewall: the order means something
        for number, rid in enumerate((first_id, second_id)):
            db.add(PolicyHierarchyRuleDeployment(policy_hierarchy_id=uuid.UUID(rid), host_id=uuid.UUID(host), status="success",
                                                 opnsense_policy_hierarchy_uuid=f"h-{number}"))
        await db.commit()
    alias = (await client.post("/api/aliases", json=test_aliases._alias_payload([host], name="Behind_Hierarchy")))
    assert alias.status_code == 201, alias.text
    alias_id = alias.json()["id"]
    await set_mode("all")
    call = ("POST", f"/api/aliases/{alias_id}/deploy", {"preview_token": ZERO})
    async with SessionLocal() as db:
        item = await _item_for(db, {"alias": alias_id}, "aliases.deploy", call, object_id=alias_id)
    request_id = await make_request(route_key="aliases.deploy", items=[item], status="approved", decided_by_id=await _approver_id(), decided_by_name="boss",
                                    nonce="n" * 43)
    claim = {"X-OPNexus-Approval": f"{request_id}.{'n' * 43}"}
    assert _code(await send(client, call, claim)) == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"      # the gate lets it through to the route's own token check
    # an unapproved change of the order draft (the central draft is free): the alias deploy would carry it to the firewall
    rows = (await client.get(f"/api/policy-hierarchy/rules?hierarchy_group_id={group}")).json()
    pre = sorted((r for r in rows if r["rulebase"] == "pre" and r["hierarchy_group_id"] == group), key=lambda r: r["sequence"])
    assert len(pre) == 2
    swapped = await client.put(f"/api/policy-hierarchy/groups/{group}/rules/pre/order",
                               json={"items": [{"id": r["id"], "expected_updated_at": r["updated_at"]} for r in reversed(pre)]})
    assert swapped.status_code == 200, swapped.text
    resp = await send(client, call, claim)
    assert resp.status_code == 409 and _code(resp) == "APPROVAL_STALE", resp.text[:300]


# ── T20: the ways back and the exception are never gated ─────────────────────────────────────────────────────────────────────

_WORLD_IDS = {"rule_id": "rule", "alias_id": "alias", "op_id": "rule", "host_id": "host_id", "operation_id": "rule", "item_id": "rule"}


def _fill(template: str, world) -> str:
    base = template.split("/{")[0]
    kind = {"/api/rules": "rule", "/api/aliases": "alias", "/api/port-forward": "port_forward", "/api/one-to-one": "one_to_one", "/api/npt": "npt", "/api/categories": "category",
            "/api/outbound-nat": "outbound_nat", "/api/policy-hierarchy/rules": "hierarchy_rule"}.get(base)
    def value(match):
        name = match.group(1)
        if name == "rule_id":
            return world[kind or "rule"]
        if name == "host_id":
            return world["old_host_id"] if kind else world["host_id"]
        return str(uuid.uuid4())
    return re.sub(r"\{(\w+)\}", value, template)


@pytest.mark.asyncio
async def test_way_back_never_gated(client, respx_mock):
    world = await matrix_world(client, respx_mock)
    await set_mode("all")
    for method, template in sorted(registry.WAY_BACK | registry.EXEMPT | registry.CENTRAL):
        body = {"preview_token": ZERO} if template.endswith("retry-rollback") else ({"rule_ids": [world["rule"]]} if template.endswith("bulk/confirm") else
                {"token": "t" * 64} if template.endswith("repair") else {})
        resp = await send(client, (method, _fill(template, world), body))
        assert _code(resp) not in APPROVAL_CODES, (method, template, getattr(resp, "text", resp))
    async with SessionLocal() as db:
        required = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval"))).all()
    assert required == []                                                           # not one of them asked the gate


# ── J8 (1.44 WP-18): "Undo" is an ordinary change, so it is under the duty like any other ──────────────────────────────────────────

COUNTER_CHANGES = {   # what "Undo" sends: the way back of an add, of an edit and of a delete (frontend/lib/networkUndo.ts)
    "after_add": {"kind": "dhcp_host", "action": "del", "uuid": "created-1", "fields": {}},
    "after_set": {"kind": "dns_host", "action": "set", "uuid": "u1", "fields": {"server": "192.0.2.5"}},
    "after_del": {"kind": "kea_reservation", "action": "add", "fields": {"subnet": "s1", "ip_address": "192.168.77.120", "hw_address": "00:00:5e:00:53:77"}},
}


@pytest.mark.parametrize("which", sorted(COUNTER_CHANGES))
@pytest.mark.asyncio
async def test_a_counter_change_is_under_the_approval_duty(client, respx_mock, which):
    world = await matrix_world(client, respx_mock)
    await set_mode("all")
    call = ("POST", f"/api/hosts/{world['net_host_id']}/network/changes", {**COUNTER_CHANGES[which], "preview_token": ZERO, "acknowledge": True})
    for principal in ("session", "deploy", "admin"):
        before = len(respx_mock.calls)
        if principal == "session":
            resp = await send(client, call)
        else:
            token = (await _make(client, scope=principal, name=f"t-undo-{principal}-{which}"))["token"]
            async with _bearer(token) as bearer:
                resp = await send(bearer, call)
        assert not isinstance(resp, Exception), (principal, resp)
        assert resp.status_code == 409 and _code(resp) == "APPROVAL_REQUIRED", (principal, resp.status_code, resp.text[:300])
        assert resp.json()["detail"]["params"]["route_key"] == "network.execute"
        assert len(respx_mock.calls) == before, "the firewall was touched"


@pytest.mark.asyncio
async def test_the_approval_of_the_original_change_does_not_cover_its_counter_change(client, respx_mock, gate_spy):
    world = await matrix_world(client, respx_mock)
    calls = await calls_of(client, world)
    _item(respx_mock, "/dnsmasq/settings/getHost/created-1", "host", {"host": "host-a", "domain": "example.test", "ip": "192.0.2.50", "hwaddr": "00:00:5e:00:53:77"})
    await set_mode("all")
    counter = ("POST", calls["network.execute"][1], {**COUNTER_CHANGES["after_add"], "preview_token": ZERO, "acknowledge": True})
    claim = await claim_for(world, "network.execute", calls["network.execute"])
    assert _code(await send(client, calls["network.execute"], {"X-OPNexus-Approval": claim})) not in APPROVAL_CODES        # the original goes through the gate
    resp = await send(client, counter, {"X-OPNexus-Approval": claim})
    assert resp.status_code == 409 and _code(resp) == "APPROVAL_STALE", resp.text[:300]                                      # same route, another change: no longer fits (a second request for this firewall cannot be open next to it: uq_approval_items_active)


# ── T24: the duty off changes nothing ─────────────────────────────────────────────────────────────────────────────────────────

_CONFIG_KEY = re.compile(r"\b[a-z][a-z0-9_]*-[0-9a-f]{12}\b")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_TIME = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:?\d\d)?")
_KEEP_TABLES = {"admin_users", "sessions"}


async def _reset_database() -> None:
    from sqlalchemy import text
    async with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            if table.name in _KEEP_TABLES:
                continue
            await conn.execute(text("TRUNCATE TABLE audit_events") if table.name == "audit_events" else table.delete())


def _normalise(value) -> str:
    seen: dict[str, str] = {}
    text = json.dumps(value, sort_keys=True, default=str)
    text = _TIME.sub("<time>", text)
    text = _UUID.sub(lambda m: seen.setdefault(m.group(0).lower(), f"<id{len(seen)}>"), text)
    return _CONFIG_KEY.sub("<key>", text)                                           # the random config key of a central object ("ids-0be05b3dc2fb")


async def _observe(client, respx_mock, key: str, prepare) -> str:
    """Run one route against a freshly made world; what it answered, what it asked of the firewalls, what it audited and what it left in the
    approval tables - ids and times made comparable."""
    await _reset_database()
    world = await matrix_world(client, respx_mock)
    call = (await calls_of(client, world))[key]
    await prepare(world)
    async with SessionLocal() as db:
        known = set((await db.scalars(select(AuditEvent.id))).all())
    sent = len(respx_mock.calls)
    resp = await send(client, call)
    outcome = ["exception", type(resp).__name__, str(resp)] if isinstance(resp, Exception) else ["response", resp.status_code, resp.text]
    firewall = [[c.request.method, str(c.request.url), c.request.content.decode(errors="replace")] for c in list(respx_mock.calls)[sent:]]
    async with SessionLocal() as db:
        audit = [[e.actor, e.kind, e.action, e.status, e.entity_id, e.entity_name, e.host_id, e.host_name, e.message, e.details]
                 for e in (await db.scalars(select(AuditEvent).order_by(AuditEvent.created_at, AuditEvent.id))).all() if e.id not in known]
        approvals = [len((await db.scalars(select(model))).all()) for model in (ApprovalRequest, ApprovalItem)]
    return _normalise({"outcome": outcome, "firewall": firewall, "audit": audit, "approval_rows": approvals})


@pytest.mark.parametrize("key", ALL_KEYS)
@pytest.mark.asyncio
async def test_gate_off_identical(client, respx_mock, monkeypatch, key):
    async def nothing(*args, **kwargs):
        return None

    async def free(world):
        return None

    async def off_row(world):
        await set_mode("off")

    async def selected_elsewhere(world):
        async with SessionLocal() as db:
            other = OpnsenseHost(id=uuid.uuid4(), name="elsewhere", base_url="https://else.test", api_key="x", verify_tls=False)
            db.add(other)
            await db.commit()
        await set_mode("selected", host_ids=[other.id])

    async def own_area_exempt(world):
        await set_mode("all", exempt_areas=[area_of_key(key)])               # Q-1: the duty is on for everything but the kind of change of this very route

    # the reference: the gate replaced by a function that does nothing, as before 1.43
    with monkeypatch.context() as patch:
        patch.setattr(approval_gate, "enforce", nothing)
        patch.setattr(approval_gate, "enforce_bulk", nothing)
        reference = await _observe(client, respx_mock, key, free)
    assert json.loads(reference)["approval_rows"] == [0, 0]
    for name, prepare in (("no settings row", free), ("mode off", off_row), ("selected, not this firewall", selected_elsewhere),
                          ("all, the area of this route exempt", own_area_exempt)):
        assert await _observe(client, respx_mock, key, prepare) == reference, (key, name)


@pytest.mark.asyncio
async def test_off_writes_no_approval_rows_and_asks_the_gate_for_nothing_but_the_settings(client, respx_mock):
    world = await matrix_world(client, respx_mock)
    for key, call in (await calls_of(client, world)).items():
        await send(client, call)
    async with SessionLocal() as db:
        assert (await db.scalars(select(ApprovalRequest))).all() == [] and (await db.scalars(select(ApprovalItem))).all() == []
        assert [e for e in (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval"))).all()] == []


# ── A certificate record that never reached the firewall is free to delete (DESIGN-APPROVAL 3.2) ────────────────────────────────

@pytest.mark.asyncio
async def test_deleting_a_record_that_never_reached_the_firewall_is_free_and_written_one_is_not(client, respx_mock):
    world = await matrix_world(client, respx_mock)
    calls = await calls_of(client, world)
    await set_mode("all")
    for key, kind in (("certificates.delete", "certificate"), ("acme_accounts.delete", "acme_account"), ("acme_requests.delete", "acme_request")):
        assert _code(await send(client, calls[key])) == "APPROVAL_REQUIRED", key                  # written to the firewall: gated
        async with SessionLocal() as db:
            (await db.get(registry._resolve(registry.KINDS[kind].model), uuid.UUID(world[kind]))).opnsense_uuid = None
            await db.commit()
        resp = await send(client, calls[key])
        assert _code(resp) != "APPROVAL_REQUIRED", (key, getattr(resp, "text", resp))              # nothing on a firewall: free (it may still hit another rule)


@pytest.mark.asyncio
async def test_central_drafts_are_free_under_the_duty(client, respx_mock):
    """Editing a central draft writes no firewall: only the roll-out is under the duty (DESIGN-APPROVAL 3.1)."""
    from tests import test_aliases, test_rules
    world = await matrix_world(client, respx_mock)
    await set_mode("all")
    rule = next(r for r in (await client.get("/api/rules")).json() if r["id"] == world["rule"])
    resp = await client.put(f"/api/rules/{world['rule']}", json={**test_rules._rule_payload([world["host_id"]]), "expected_updated_at": rule["updated_at"]})
    assert resp.status_code == 200, resp.text
    alias = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == world["alias"])
    resp = await client.put(f"/api/aliases/{world['alias']}", json={**test_aliases._alias_payload([world["host_id"]]), "expected_updated_at": alias["updated_at"]})
    assert resp.status_code == 200, resp.text
    assert (await client.post("/api/rules", json=test_rules._rule_payload([world["host_id"]], description="another"))).status_code == 201
    async with SessionLocal() as db:
        assert (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval"))).all() == []


# ── Q-1: the duty by kind of change ───────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("key", ALL_KEYS)
@pytest.mark.asyncio
async def test_gated_routes_refuse_only_in_their_area(client, respx_mock, key):
    """Only the area of the route is under the duty (every other offered area is exempt): the route still answers APPROVAL_REQUIRED, and says why."""
    world = await matrix_world(client, respx_mock)
    call = (await calls_of(client, world))[key]
    area = area_of_key(key)
    await set_mode("all", exempt_areas=others_than(area))
    before = len(respx_mock.calls)
    resp = await send(client, call)
    assert not isinstance(resp, Exception) and resp.status_code == 409 and _code(resp) == "APPROVAL_REQUIRED", (key, getattr(resp, "text", resp))
    assert resp.json()["detail"]["params"]["approval_area"] == area and len(respx_mock.calls) == before
    async with SessionLocal() as db:
        entries = list((await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval", AuditEvent.action == "required"))).all())
    if key in PREFLIGHT_ROUTES:
        assert entries == []                  # the question the request dialog asks when it opens writes no row (1.47 D4)
        return
    (entry,) = entries
    assert entry.details["approval_area"] == area and entry.details["route_key"] == key


@pytest.mark.parametrize("key", ALL_KEYS)
@pytest.mark.asyncio
async def test_gated_routes_are_not_refused_when_their_area_is_exempt(client, respx_mock, key):
    world = await matrix_world(client, respx_mock)
    call = (await calls_of(client, world))[key]
    await set_mode("all", exempt_areas=[area_of_key(key)])
    resp = await send(client, call)
    assert _code(resp) not in APPROVAL_CODES, (key, getattr(resp, "text", resp))
    async with SessionLocal() as db:
        assert (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval"))).all() == []


def _network(world, **body):
    return ("POST", f"/api/hosts/{world['net_host_id']}/network/changes", {"preview_token": ZERO, "acknowledge": False, **body})


@pytest.mark.asyncio
async def test_a_network_change_follows_the_kind_in_the_body(client, respx_mock):
    from tests.system_support import FakeSystem      # 1.47 B-5: the preview of a tunable reads the firewall's own list
    world = await matrix_world(client, respx_mock)
    FakeSystem(respx_mock, "https://10.20.30.57")
    vlan = _network(world, **VLAN_ADD)
    tunable = _network(world, kind="tunable", action="add", fields={"tunable": "vfs.read_max", "value": "128"})
    cron = _network(world, kind="cron_job", action="add", fields={"command": "x"})
    dns = _network(world, kind="dns_host", action="add", fields={"hostname": "a", "domain": "example.test", "server": "192.0.2.1"})
    await set_mode("all", exempt_areas=["network"])              # "network" is out, "system" is still under the duty
    assert _code(await send(client, vlan)) != "APPROVAL_REQUIRED" and _code(await send(client, dns)) != "APPROVAL_REQUIRED"
    for call in (tunable, cron):
        resp = await send(client, call)
        assert _code(resp) == "APPROVAL_REQUIRED" and resp.json()["detail"]["params"]["approval_area"] == "system"
    await set_mode("all", exempt_areas=["system"])
    for call in (tunable, cron):
        assert _code(await send(client, call)) != "APPROVAL_REQUIRED"
    for call in (vlan, dns):
        assert _code(await send(client, call)) == "APPROVAL_REQUIRED"


@pytest.mark.asyncio
async def test_an_unknown_kind_in_the_body_is_the_strictest_case(client, respx_mock):
    """Every other area is exempt and the body still asks: a kind no table knows is under the duty."""
    world = await matrix_world(client, respx_mock)
    await set_mode("all", exempt_areas=list(registry.available_areas())[:-1])      # one offered area is left under the duty
    batch = ("POST", f"/api/hosts/{world['net_host_id']}/network/batches",
             {"items": [{"kind": "dns_host", "action": "add"}, {"kind": "mystery", "action": "add"}], "preview_token": ZERO, "acknowledge": False})
    assert (await send(client, batch)).status_code == 422             # a batch refuses an unknown kind before the gate (validate_request) ...
    assert (await send(client, _network(world, kind="not-a-kind", action="add", fields={}))).status_code == 422       # ... the schema of a single change as well
    # ... and the gate itself, asked directly, answers the strict way
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(world["net_host_id"]))
        with pytest.raises(Exception) as err:
            await approval_gate.enforce("network.execute", db, host, payload={"kind": "mystery", "action": "add"})
    assert err.value.detail["code"] == "APPROVAL_REQUIRED" and err.value.detail["params"]["approval_area"] == "unknown"


@pytest.mark.asyncio
async def test_a_batch_of_dns_rows_follows_network(client, respx_mock):
    world = await matrix_world(client, respx_mock)
    batch = ("POST", f"/api/hosts/{world['net_host_id']}/network/batches", {"items": [BATCH_ROW], "preview_token": ZERO, "acknowledge": False})
    await set_mode("all", exempt_areas=["network"])
    assert _code(await send(client, batch)) != "APPROVAL_REQUIRED"
    await set_mode("all", exempt_areas=["policy", "vpn", "certificates", "system"])
    assert _code(await send(client, batch)) == "APPROVAL_REQUIRED"
    async with SessionLocal() as db:                           # a batch that mixes two areas is under the duty as soon as one of them is
        host = await db.get(OpnsenseHost, uuid.UUID(world["net_host_id"]))
        await set_mode("all", exempt_areas=["network"])
        with pytest.raises(Exception) as err:
            await approval_gate.enforce("network.batch_execute", db, host, payload={"items": [{"kind": "dns_host"}, {"kind": "cron_job"}]})
        assert err.value.detail["params"]["approval_area"] == "network,system"


@pytest.mark.asyncio
async def test_a_bulk_deploy_of_rules_follows_policy(client, respx_mock):
    world = await matrix_world(client, respx_mock)
    call = ("POST", "/api/rules/bulk/deploy", {"items": [{"rule_id": world["rule"], "preview_token": ZERO}]})
    await set_mode("all", exempt_areas=["policy"])
    resp = await send(client, call)
    assert _code(resp) != "APPROVAL_REQUIRED" and resp.status_code == 200          # the loop reports the unfitting token per item, as with the duty off
    await set_mode("all", exempt_areas=["vpn", "network"])
    assert _code(await send(client, call)) == "APPROVAL_REQUIRED"


@pytest.mark.asyncio
async def test_a_claim_is_still_verified_when_the_area_was_taken_out(client, respx_mock, gate_spy):
    """Asked, then the area was taken out of the duty, then approved: the executor's call carries the claim, which is checked all the same
    (so ``details.approval`` and the second fingerprint check do not depend on the settings of the moment). A forged one is refused."""
    world = await matrix_world(client, respx_mock)
    calls = await calls_of(client, world)
    await set_mode("all")
    claim = await claim_for(world, "rules.deploy", calls["rules.deploy"])
    await set_mode("all", exempt_areas=["policy"])
    del gate_spy[:]
    assert _code(await send(client, calls["rules.deploy"], {"X-OPNexus-Approval": claim})) not in APPROVAL_CODES
    assert gate_spy == [("rules.deploy", "ok")]
    forged = f"{uuid.uuid4()}.{'x' * 43}"
    resp = await send(client, calls["rules.deploy"], {"X-OPNexus-Approval": forged})
    assert resp.status_code == 403 and _code(resp) == "APPROVAL_CLAIM_INVALID"
    other = await send(client, calls["aliases.deploy"], {"X-OPNexus-Approval": claim})                    # a claim for another call stays refused, area exempt or not
    assert other.status_code == 403 and _code(other) == "APPROVAL_CLAIM_INVALID"


@pytest.mark.asyncio
async def test_asking_for_an_approval_in_an_exempt_area_is_not_applicable(client, respx_mock):
    from tests.approval_flow_support import ask, deploy_call
    world = await matrix_world(client, respx_mock)
    await set_mode("all", exempt_areas=["policy"])
    resp = await ask(client, deploy_call(world["rule"]))
    assert resp.status_code == 409 and _code(resp) == "APPROVAL_NOT_APPLICABLE", resp.text
    await set_mode("all", exempt_areas=["vpn"])
    assert (await ask(client, deploy_call(world["rule"]))).status_code == 201


async def _free(key: str, object_id: str) -> bool:
    async with SessionLocal() as db:                       # a session of its own each time: the settings are read afresh
        obj = await load_object(key, object_id, db)
        return await approval_gate.ensure_free_to_deploy(key, db, obj)


@pytest.mark.asyncio
async def test_the_rule_expiry_is_free_in_an_exempt_area_and_the_ha_trigger_follows_network(client, respx_mock):
    world = await matrix_world(client, respx_mock)
    async def ha_free() -> bool:
        async with SessionLocal() as db:
            return await approval_gate.ensure_free_to_deploy("ha_sync.restart", db, await db.get(OpnsenseHost, uuid.UUID(world["net_host_id"])))
    await set_mode("all")
    assert await _free("rules.deploy", world["rule"]) is False and await ha_free() is False
    await set_mode("all", exempt_areas=["policy"])
    assert await _free("rules.deploy", world["rule"]) is True and await ha_free() is False
    await set_mode("all", exempt_areas=["network"])
    assert await _free("rules.deploy", world["rule"]) is False and await ha_free() is True
