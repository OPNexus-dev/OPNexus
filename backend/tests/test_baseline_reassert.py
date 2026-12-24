"""1.47 A-12 (S12): `reassert_to_host` - the state OPNexus last rolled out goes back on a firewall that was changed by hand, for the six kinds.

The firewall is a small stateful fake: it answers the search of a kind with its rows, takes a `set*` and remembers what it was sent, answers apply with ok. What matters:
the write happens although `last_payload` equals what a normal deploy would send (which would skip it), the rollback target is the state the firewall HAD (not
`last_payload`), nothing is written when the firewall already says the same, and every refusal happens before a write."""
import importlib
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.errors import ErrorCode
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.host import OpnsenseHost
from app.models.npt import NptDeployment, NptRule
from app.models.one_to_one import OneToOneRule
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat import OutboundNatRule
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.port_forward import PortForwardRule
from app.models.port_forward_deployment import PortForwardDeployment
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.models.host_operation import HostOperation
from app.services import baseline_map, checked_deploy, deploy_flow, rule_deploy_service
from app.services import rule_management_guard_service
from tests.test_rules import _create_host

OK_GUARD = lambda *a, **k: {"hosts": [], "risk": "none"}                        # noqa: E731
BLOCKS = {"hosts": [{"host_id": "x", "host_name": "fw1", "status": "ok", "risk": "blocks", "opnexus_address_known": True,
                     "findings": [{"sure": True, "who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "reason": "rule"}]}], "risk": "blocks"}

# kind -> (model factory, model class, deployment class, fk, uuid attr, search path, set path, apply path, field of the payload a hand change alters, the hand value)
TABLE = {
    "rule": (lambda: FirewallRule(description="allow web", interface="lan", direction="in", ipprotocol="inet", protocol="TCP", action="pass", source_net="198.51.100.0/24",
                                  source_port=None, destination_net="any", destination_port="443", enabled=True, log=False, placement="end"),
             RuleDeployment, "rule_id", "opnsense_rule_uuid", "/firewall/filter/searchRule", "/firewall/filter/setRule/", "/firewall/filter/apply", "action", "block"),
    "alias": (lambda: FirewallAlias(name="web_hosts", type="host", content="203.0.113.7\n203.0.113.8", description="web servers", enabled=True),
              AliasDeployment, "alias_id", "opnsense_alias_uuid", "/firewall/alias/searchItem", "/firewall/alias/setItem/", "/firewall/alias/reconfigure", "content", "203.0.113.99"),
    "port_forward": (lambda: PortForwardRule(description="ssh in", interface="wan", ipprotocol="inet", protocol="TCP", source_net="any", source_port=None,
                                             destination_net="198.51.100.5", destination_port="22", target="192.0.2.10", local_port="22", natreflection="", enabled=True),
                     PortForwardDeployment, "port_forward_id", "opnsense_port_forward_uuid", "/firewall/d_nat/searchRule", "/firewall/d_nat/setRule/", "/firewall/d_nat/apply",
                     "target", "192.0.2.99"),
    "one_to_one": (lambda: OneToOneRule(description="binat web", interface="wan", source_net="192.0.2.10", destination_net="any", source_not=False, destination_not=False,
                                        enabled=True, type="binat", external="198.51.100.10", natreflection="", log=False),
                   OneToOneDeployment, "one_to_one_id", "opnsense_one_to_one_uuid", "/firewall/one_to_one/searchRule", "/firewall/one_to_one/setRule/",
                   "/firewall/one_to_one/apply", "external", "198.51.100.99"),
    "outbound_nat": (lambda: OutboundNatRule(description="snat lan", interface="wan", source_net="192.0.2.0/24", destination_net="any", source_not=False, destination_not=False,
                                             enabled=True, ipprotocol="inet", protocol="any", source_port=None, destination_port=None, target="wanip", target_port=None),
                     OutboundNatDeployment, "outbound_nat_id", "opnsense_outbound_nat_uuid", "/firewall/source_nat/searchRule", "/firewall/source_nat/setRule/",
                     "/firewall/source_nat/apply", "source_net", "192.0.2.128/25"),
    "npt": (lambda: NptRule(description="v6 map", interface="wan", source_net="2001:db8:1::/48", destination_net="2001:db8:2::/48", trackif="", enabled=True, log=False),
            NptDeployment, "npt_id", "opnsense_npt_uuid", "/firewall/npt/searchRule", "/firewall/npt/setRule/", "/firewall/npt/apply", "destination_net", "2001:db8:3::/48"),
}
SWEEP = {"rule": ("rule_deploy_service", "sweep_expired_deployments"), "alias": ("alias_deploy_service", "sweep_expired_alias_deployments"),
         "port_forward": ("port_forward_deploy_service", "sweep_expired_port_forward_deployments"), "one_to_one": ("one_to_one_deploy_service", "sweep_expired_one_to_one_deployments"),
         "outbound_nat": ("outbound_nat_deploy_service", "sweep_expired_outbound_nat_deployments"), "npt": ("npt_deploy_service", "sweep_expired_npt_deployments")}
REMOTE = "aaaaaaaa-1111-4222-8333-444444444444"


def _flat(payload, prefix=""):
    out = {}
    for key, value in payload.items():
        if isinstance(value, dict):
            out.update(_flat(value, prefix + key + "."))
        else:
            out[prefix + key] = value
    return out


class Firewall:
    """One firewall: the rows its search answers (flat, as the search call gives them), the calls it got, and what it was last set to."""

    def __init__(self, respx_mock, base, kind, rows):
        self.base, self.kind, self.rows, self.calls, self.snat_mode = base, kind, rows, [], "hybrid"
        respx_mock.route(url__startswith=base).mock(side_effect=self.answer)

    def answer(self, request):
        path, method = request.url.path, request.method
        self.calls.append((method, path))
        if path.endswith("get_vip_status"):
            return httpx.Response(200, json={"rows": []})
        if path.endswith("/source_nat/get"):
            return httpx.Response(200, json={"filter": {"general": {"snat_mode": {self.snat_mode: {"selected": 1}}}}})
        if method == "GET" and path.endswith(TABLE[self.kind][4]):
            return httpx.Response(200, json={"rows": self.rows, "total": len(self.rows)})
        if method == "POST" and "/set" in path:
            return httpx.Response(200, json={"result": "saved"})
        if method == "POST" and path.endswith(("/apply", "/reconfigure")):
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(200, json={"rows": [], "total": 0})

    def writes(self):
        return [p for m, p in self.calls if m == "POST" and "/set" in p]

    def sent(self):
        return [c for c in self.calls if c[0] == "POST" and "/set" in c[1]]


def _live_row(kind, payload, ident=REMOTE, **changes):
    row = {**{k: ("" if v is None else v) for k, v in _flat({k: v for k, v in payload.items() if k != "placement"}).items()}, "uuid": ident, **changes}
    return row


async def _world(client, respx_mock, kind, *, hand=True, name="fw1"):
    """A firewall with one deployed object of the kind; the firewall's own row differs by the hand change (or not)."""
    factory, dep_cls, fk, uattr, search, set_path, apply_path, field, hand_value = TABLE[kind]
    fw = Firewall(respx_mock, f"https://{name}.test", kind, [])               # first: adding the firewall asks it for its CARP state
    host = await _create_host(client, name, f"https://{name}.test")
    host_id = uuid.UUID(host["id"])
    async with SessionLocal() as db:
        model_host = await db.get(OpnsenseHost, host_id)
        obj = factory()
        obj.targets = [model_host]
        obj.groups = []
        db.add(obj)
        await db.flush()
        spec = baseline_map.SPECS[kind]
        payload = spec.payload(obj, None)
        db.add(dep_cls(**{fk: obj.id, "host_id": host_id, "status": "success", uattr: REMOTE, "last_payload": payload, "previous_payload": None, "message": None}))
        await db.commit()
        object_id = obj.id
    fw.rows.append(_live_row(kind, payload, **({field: hand_value} if hand else {})))
    fw.calls.clear()                                                           # what the tests count starts after the setup
    return fw, object_id, host_id, payload


async def _run(kind, object_id, host_id, **kwargs):
    async with SessionLocal() as db:
        return await checked_deploy.reassert_checked(db, kind, object_id, await db.get(OpnsenseHost, host_id), **kwargs)


async def _deployment(kind, object_id):
    dep_cls, fk = TABLE[kind][1], TABLE[kind][2]
    async with SessionLocal() as db:
        return (await db.scalars(select(dep_cls).where(getattr(dep_cls, fk) == object_id))).one()


@pytest.fixture(autouse=True)
def _guard_quiet(monkeypatch):
    for name in ("check_rule", "check_alias", "check_port_forward", "check_one_to_one", "check_npt"):
        async def ok(*a, **k):
            return {"hosts": [], "risk": "none"}
        monkeypatch.setattr(rule_management_guard_service, name, ok)


# ── the core: the hand state is overwritten, and the rollback goes back to the hand state ──────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(TABLE))
async def test_a_hand_changed_object_gets_the_rolled_out_state_back_and_the_rollback_target_is_the_hand_state(client, respx_mock, kind):
    fw, object_id, host_id, payload = await _world(client, respx_mock, kind)
    result = await _run(kind, object_id, host_id)
    assert result.written is True and [p.endswith(TABLE[kind][5] + REMOTE) for p in fw.writes()] == [True]
    sent = next(c for c in respx_mock.calls if c.request.method == "POST" and "/set" in c.request.url.path)
    body = httpx.Response(200, content=sent.request.content).json()
    field, hand = TABLE[kind][7], TABLE[kind][8]
    assert hand not in str(body)                                                           # what was sent is the rolled-out state, not the hand value
    row = await _deployment(kind, object_id)
    assert row.status == "pending" and row.revert_deadline is not None
    assert baseline_map.clean_payload(row.last_payload) == baseline_map.clean_payload(payload)             # last_payload is the rolled-out state
    assert hand in _flat(row.previous_payload).values()                                                   # the rollback target is what the firewall HAD


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(TABLE))
async def test_an_unconfirmed_repair_is_taken_back_to_the_hand_state(client, respx_mock, kind):
    fw, object_id, host_id, _ = await _world(client, respx_mock, kind)
    await _run(kind, object_id, host_id)
    row = await _deployment(kind, object_id)
    hand_state = dict(row.previous_payload)
    field, hand = TABLE[kind][7], TABLE[kind][8]
    async with SessionLocal() as db:
        stored = await db.get(TABLE[kind][1], row.id)
        stored.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=5)
        await db.commit()
        module, name = SWEEP[kind]
        await getattr(importlib.import_module(f"app.services.{module}"), name)(db)
    sets = fw.sent()
    assert len(sets) == 2                                                                      # the repair, then the revert
    last = httpx.Response(200, content=[c for c in respx_mock.calls if c.request.method == "POST" and "/set" in c.request.url.path][-1].request.content).json()
    assert hand in str(last) and hand in _flat(hand_state).values()                            # the revert wrote the hand state again, not the rolled-out one


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(TABLE))
async def test_nothing_is_written_when_the_firewall_already_says_the_same(client, respx_mock, kind):
    fw, object_id, host_id, _ = await _world(client, respx_mock, kind, hand=False)
    result = await _run(kind, object_id, host_id)
    assert result.written is False and fw.writes() == []
    assert (await _deployment(kind, object_id)).status == "success"


# ── refusals: nothing is written ────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(TABLE))
async def test_an_object_that_is_not_on_the_firewall_any_more_is_not_repaired(client, respx_mock, kind):
    fw, object_id, host_id, _ = await _world(client, respx_mock, kind)
    fw.rows.clear()
    with pytest.raises(deploy_flow.ReassertRefused) as exc:
        await _run(kind, object_id, host_id)
    assert exc.value.reason == "not_on_firewall" and fw.writes() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(TABLE))
async def test_a_live_object_that_opnexus_cannot_describe_is_not_repaired(client, respx_mock, kind):
    fw, object_id, host_id, _ = await _world(client, respx_mock, kind)
    if kind == "alias":
        fw.rows[0]["type"] = "internal"                           # one of OPNsense's own aliases: no object of OPNexus
    else:
        fw.rows[0]["interface"] = "lan,opt1"                      # two interfaces: the model has one
    with pytest.raises(deploy_flow.ReassertRefused) as exc:
        await _run(kind, object_id, host_id)
    assert exc.value.reason == "live_not_translatable" and ("system" if kind == "alias" else "interface_not_single") in exc.value.details["reasons"] and fw.writes() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["pending", "error", "revert_failed", "reverted"])
async def test_only_a_settled_deployment_is_repaired(client, respx_mock, status):
    fw, object_id, host_id, _ = await _world(client, respx_mock, "alias")
    async with SessionLocal() as db:
        row = (await db.scalars(select(AliasDeployment))).one()
        row.status = status
        await db.commit()
    with pytest.raises((deploy_flow.ReassertRefused, Exception)) as exc:
        await _run("alias", object_id, host_id)
    assert fw.writes() == [] and exc.type.__name__ in ("ReassertRefused", "HTTPException")


@pytest.mark.asyncio
async def test_an_object_that_was_never_rolled_out_to_this_firewall_is_not_repaired(client, respx_mock):
    fw, object_id, host_id, _ = await _world(client, respx_mock, "alias")
    async with SessionLocal() as db:
        await db.execute(AliasDeployment.__table__.delete())
        await db.commit()
    with pytest.raises(deploy_flow.ReassertRefused) as exc:
        await _run("alias", object_id, host_id)
    assert exc.value.reason == "not_deployed" and fw.writes() == []


@pytest.mark.asyncio
async def test_an_object_edited_in_opnexus_after_the_roll_out_is_refused_the_draft_is_never_written(client, respx_mock):
    fw, object_id, host_id, _ = await _world(client, respx_mock, "alias")
    async with SessionLocal() as db:
        (await db.get(FirewallAlias, object_id)).content = "203.0.113.200"
        await db.commit()
    with pytest.raises(Exception) as exc:
        await _run("alias", object_id, host_id)
    assert exc.value.detail["code"] == ErrorCode.BASELINE_FIX_CENTRAL_CHANGED.value and fw.writes() == []


@pytest.mark.asyncio
async def test_a_firewall_that_is_not_a_target_of_the_object_any_more_is_refused(client, respx_mock):
    fw, object_id, host_id, _ = await _world(client, respx_mock, "alias")
    async with SessionLocal() as db:
        obj = await db.get(FirewallAlias, object_id, options=checked_deploy.alias_load_options())
        obj.targets = []
        await db.commit()
    with pytest.raises(Exception) as exc:
        await _run("alias", object_id, host_id)
    assert exc.value.detail["code"] == ErrorCode.BASELINE_FIX_NOT_TARGET.value and fw.writes() == []


@pytest.mark.asyncio
async def test_an_open_maintenance_blocks_the_repair(client, respx_mock):
    fw, object_id, host_id, _ = await _world(client, respx_mock, "alias")
    async with SessionLocal() as db:
        db.add(HostOperation(host_id=host_id, host_name="fw1", actor="x", action="reboot", status="submitted", expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                             fingerprint="f" * 64, snapshot={}))
        await db.commit()
    with pytest.raises(Exception) as exc:
        await _run("alias", object_id, host_id)
    assert exc.value.detail["code"] == "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY" and fw.writes() == []


@pytest.mark.asyncio
async def test_the_management_path_guard_stops_a_risky_repair_unless_it_is_acknowledged(client, respx_mock, monkeypatch):
    async def blocks(*a, **k):
        return BLOCKS
    monkeypatch.setattr(rule_management_guard_service, "check_rule", blocks)
    fw, object_id, host_id, _ = await _world(client, respx_mock, "rule")
    with pytest.raises(Exception) as exc:
        await _run("rule", object_id, host_id)
    assert exc.value.detail["code"] == "MANAGEMENT_PATH_AT_RISK" and fw.writes() == []
    result = await _run("rule", object_id, host_id, acknowledge=True)
    assert result.written is True and len(fw.writes()) == 1


@pytest.mark.asyncio
async def test_outbound_nat_needs_the_manual_mode_of_the_firewall(client, respx_mock):
    fw, object_id, host_id, _ = await _world(client, respx_mock, "outbound_nat")
    fw.snat_mode = "automatic"
    with pytest.raises(Exception):
        await _run("outbound_nat", object_id, host_id)
    assert fw.writes() == []


@pytest.mark.asyncio
async def test_a_firewall_that_only_receives_the_sync_item_is_not_written(client, respx_mock, monkeypatch):
    fw, object_id, host_id, _ = await _world(client, respx_mock, "alias")
    from app.services import ha_sync_service

    async def receiver(db, host, item):
        return ha_sync_service.SyncRole(role="receiver", source_host="fw-source")
    monkeypatch.setattr(ha_sync_service, "sync_role", receiver)
    with pytest.raises(Exception) as exc:
        await _run("alias", object_id, host_id)
    assert exc.value.detail["code"] == ErrorCode.BASELINE_FIX_HA_SYNC_RECEIVER.value and fw.writes() == []


@pytest.mark.asyncio
async def test_a_normal_deploy_would_have_skipped_the_write_this_is_the_reason_for_the_new_function(client, respx_mock):
    """The red test of the design: `_deploy_to_host` compares `last_payload` with what it would send and returns without a write, however the firewall looks."""
    fw, object_id, host_id, _ = await _world(client, respx_mock, "rule")
    async with SessionLocal() as db:
        rule = await db.get(FirewallRule, object_id)
        host = await db.get(OpnsenseHost, host_id)
        row = await rule_deploy_service._deploy_to_host(db, rule, host)                  # noqa: SLF001
        assert row.status == "success"
    assert fw.writes() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["alias", "rule"])
async def test_a_refusal_before_anything_is_written_leaves_the_settled_deployment_as_it_was(client, respx_mock, monkeypatch, kind):
    """1.47 review L4: a central category that is missing on the firewall refuses the write before any call; the deployment used to become "error" and the answer said
    "written"."""
    from app.services import category_wire
    from app.services.opnsense_client import OpnsenseAPIError

    async def missing(*args, **kwargs):
        raise OpnsenseAPIError("Kategorie x ist auf fw1 nicht vorhanden; zuerst die Kategorie ausrollen. Nichts geschrieben")
    monkeypatch.setattr(category_wire, "wire_payload", missing)
    fw, object_id, host_id, _ = await _world(client, respx_mock, kind)
    before = await _deployment(kind, object_id)
    with pytest.raises(deploy_flow.ReassertRefused) as caught:
        await _run(kind, object_id, host_id)
    assert caught.value.reason == "write_refused" and "Kategorie" in caught.value.details["reasons"][0]
    assert fw.writes() == []
    after = await _deployment(kind, object_id)
    assert after.status == "success" and after.message is None and after.revert_deadline is None and after.previous_payload is None
    assert after.last_payload == before.last_payload and after.deployed_at == before.deployed_at
