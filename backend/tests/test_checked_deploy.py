"""R22-0 / R20 WP3: the checked deploy of one object (services/checked_deploy.py) - its contract, its order, and that every route uses it.

``test_deploy_equivalence.py`` proves that the six routes still behave exactly as before. This file pins what is new: ``origin`` and
``strict_guard``, the entry for the callers without a route, and the structure that keeps a path from skipping a check."""
import ast
import dataclasses
import pathlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest

import app as app_package
from app.database import SessionLocal
from app.errors import ErrorCode, api_error
from app.models.host_operation import HostOperation
from app.services import approval_gate, capacity_check, checked_deploy, management_guard, rule_deploy_entry, rule_management_guard_service
from tests import test_aliases, test_rules
from tests.test_deploy_equivalence import Firewalls, _blocks, _unknown

APP_DIR = pathlib.Path(app_package.__file__).parent
ROUTERS = {"rules": "RULE", "aliases": "ALIAS", "port_forward": "PORT_FORWARD", "one_to_one": "ONE_TO_ONE", "npt": "NPT", "categories": "CATEGORY", "outbound_nat": "OUTBOUND_NAT",
           "policy_hierarchy": "HIERARCHY_RULE"}
DOWN = {"allow": "10.0.0.1"}


async def _rule_world(client, respx_mock, hosts=1):
    firewalls = Firewalls(respx_mock, [f"https://fw{i + 1}.test" for i in range(hosts)])
    created = [await test_rules._create_host(client, f"fw{i + 1}", f"https://fw{i + 1}.test") for i in range(hosts)]
    resp = await client.post("/api/rules", json=test_rules._rule_payload([h["id"] for h in created]))
    assert resp.status_code == 201, resp.text
    return uuid.UUID(resp.json()["id"]), firewalls


def _pushes(firewalls):
    return [c for c in firewalls.calls if c[0] == "POST"]


async def _call(kind, object_id, **kwargs):
    async with SessionLocal() as db:
        return await checked_deploy.deploy_checked(db, kind, object_id, **kwargs)


# ── the contract of origin and gate ──────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_request_without_the_gate_is_refused_before_anything_is_read(client, respx_mock):
    rule_id, firewalls = await _rule_world(client, respx_mock)
    start = len(firewalls.calls)
    with pytest.raises(ValueError, match="approval gate"):
        await _call(checked_deploy.RULE, rule_id)
    with pytest.raises(ValueError, match="approval gate"):
        await rule_deploy_entry.deploy_checked(None, rule_id)          # even the shortcut: nothing is touched, not even the session
    assert firewalls.calls[start:] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("origin", ["job", "run"])
async def test_only_a_request_goes_through_the_gate(client, respx_mock, origin):
    rule_id, firewalls = await _rule_world(client, respx_mock)

    async def gate(entity):
        raise AssertionError("the gate is for requests")
    with pytest.raises(ValueError, match="only a request"):
        await _call(checked_deploy.RULE, rule_id, gate=gate, origin=origin)
    assert _pushes(firewalls) == []


@pytest.mark.asyncio
async def test_an_unknown_origin_is_refused(client, respx_mock):
    rule_id, firewalls = await _rule_world(client, respx_mock)
    with pytest.raises(ValueError, match="origin"):
        await _call(checked_deploy.RULE, rule_id, origin="cron")
    assert _pushes(firewalls) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("origin", ["job", "run"])
async def test_a_job_and_a_run_deploy_without_the_gate(client, respx_mock, monkeypatch, origin):
    asked = []
    real = approval_gate.enforce

    async def spy(key, db, obj, **kw):
        asked.append(key)
        return await real(key, db, obj, **kw)
    monkeypatch.setattr(approval_gate, "enforce", spy)
    rule_id, firewalls = await _rule_world(client, respx_mock)
    done = await _call(checked_deploy.RULE, rule_id, origin=origin)
    assert asked == []
    assert [h.name for h in done.hosts] == ["fw1"] and done.entity.deployments[0].status == "pending"
    assert [c[1] for c in _pushes(firewalls)][0].endswith("/api/firewall/filter/addRule")


@pytest.mark.asyncio
async def test_a_request_calls_the_gate_with_the_loaded_object_before_the_token_is_compared(client, respx_mock):
    rule_id, firewalls = await _rule_world(client, respx_mock)
    seen = []

    async def gate(entity):
        seen.append((type(entity).__name__, entity.id))
        raise api_error(409, ErrorCode.UPSTREAM_REJECTED, reason="approval")
    with pytest.raises(Exception) as refused:
        await _call(checked_deploy.RULE, rule_id, preview_token="0" * 64, gate=gate)
    assert seen == [("FirewallRule", rule_id)]
    assert refused.value.detail["params"] == {"reason": "approval"}          # the gate spoke first, not the stale token
    assert _pushes(firewalls) == []


# ── the other checks apply to a job exactly as to a person ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_stale_token_open_deployment_and_missing_targets_stop_a_job_too(client, respx_mock):
    rule_id, firewalls = await _rule_world(client, respx_mock)
    with pytest.raises(Exception) as stale:
        await _call(checked_deploy.RULE, rule_id, preview_token="0" * 64, origin="job")
    assert stale.value.status_code == 409 and stale.value.detail["code"] == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"
    await _call(checked_deploy.RULE, rule_id, origin="job")
    with pytest.raises(Exception) as open_:
        await _call(checked_deploy.RULE, rule_id, origin="job")
    assert open_.value.status_code == 409 and open_.value.detail["code"] == "OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN"
    assert len(_pushes(firewalls)) >= 1


@pytest.mark.asyncio
async def test_a_job_is_stopped_by_an_open_maintenance(client, respx_mock):
    rule_id, firewalls = await _rule_world(client, respx_mock)
    async with SessionLocal() as db:
        from sqlalchemy import select
        from app.models.host import OpnsenseHost
        host = await db.scalar(select(OpnsenseHost))
        db.add(HostOperation(host_id=host.id, host_name=host.name, actor="x", action="reboot", status="submitted",
                             expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="f" * 64, snapshot={}))
        await db.commit()
    with pytest.raises(Exception) as blocked:
        await _call(checked_deploy.RULE, rule_id, origin="job")
    assert blocked.value.detail["code"] == "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY"
    assert _pushes(firewalls) == []


@pytest.mark.asyncio
async def test_a_job_is_stopped_by_a_sure_overflow_of_an_alias(client, respx_mock, monkeypatch):
    firewalls = Firewalls(respx_mock, ["https://fw1.test"])
    host = await test_rules._create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/aliases", json=test_aliases._alias_payload([host["id"]]))
    alias_id = uuid.UUID(resp.json()["id"])

    def full(*a, **k):
        raise api_error(409, ErrorCode.CAPACITY_EXCEEDED, host="fw1", limit=3000, after=3001)
    monkeypatch.setattr(capacity_check, "enforce_alias", full)
    with pytest.raises(Exception) as refused:
        await _call(checked_deploy.ALIAS, alias_id, origin="run")
    assert refused.value.detail["code"] == "CAPACITY_EXCEEDED"
    assert _pushes(firewalls) == []


# ── hosts: one firewall at a time (the blueprint run) ───────────────────────────────────────────────────────────────────────

async def _hosts_of(names):
    from sqlalchemy import select
    from app.models.host import OpnsenseHost
    async with SessionLocal() as db:
        return {h.name: h for h in (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.name.in_(names)))).all()}


@pytest.mark.asyncio
async def test_one_firewall_is_pushed_to_but_the_equality_is_checked_on_all_targets(client, respx_mock, monkeypatch):
    rule_id, firewalls = await _rule_world(client, respx_mock, hosts=2)
    by_name = await _hosts_of(["fw1", "fw2"])
    seen = {}

    async def interface(hosts, name):
        seen["interface"] = sorted(h.name for h in hosts)
        return {h.name: "LAN" for h in hosts}

    async def settled(db, hosts, values):
        seen["settled"] = sorted(h.name for h in hosts)

    async def guard(db, entity, hosts, fresh=False):
        seen["guard"] = sorted(h.name for h in hosts)
        return {"hosts": [], "risk": "none"}
    monkeypatch.setattr(checked_deploy, "check_interface_consistency", interface)
    monkeypatch.setattr(checked_deploy, "ensure_aliases_settled", settled)
    monkeypatch.setattr(rule_management_guard_service, "check_rule", guard)
    done = await _call(checked_deploy.RULE, rule_id, origin="run", hosts=[by_name["fw2"]])
    assert seen == {"interface": ["fw1", "fw2"], "settled": ["fw2"], "guard": ["fw2"]}
    assert [h.name for h in done.hosts] == ["fw2"]
    assert {c[1].split("/", 1)[0] for c in _pushes(firewalls)} == {"fw2.test"}                 # nothing at all was written to fw1
    assert [d.host.name for d in done.entity.deployments] == ["fw2"]


@pytest.mark.asyncio
async def test_a_firewall_that_is_not_a_target_is_a_mistake_of_the_caller(client, respx_mock):
    rule_id, firewalls = await _rule_world(client, respx_mock, hosts=1)
    Firewalls(respx_mock, ["https://fw9.test"])
    other = await test_rules._create_host(client, "fw9", "https://fw9.test")
    stranger = (await _hosts_of(["fw9"]))["fw9"]
    assert other["name"] == "fw9"
    with pytest.raises(ValueError, match="enabled targets"):
        await _call(checked_deploy.RULE, rule_id, origin="run", hosts=[stranger])
    assert _pushes(firewalls) == []


@pytest.mark.asyncio
async def test_without_hosts_the_object_goes_to_every_enabled_target(client, respx_mock):
    rule_id, firewalls = await _rule_world(client, respx_mock, hosts=2)
    done = await _call(checked_deploy.RULE, rule_id, origin="job")
    assert sorted(h.name for h in done.hosts) == ["fw1", "fw2"]
    assert {c[1].split("/", 1)[0] for c in _pushes(firewalls) if "addRule" in c[1]} == {"fw1.test", "fw2.test"}


# ── strict_guard (R12: where nobody is there to acknowledge a doubtful answer) ───────────────────────────────────────────────

def _guard(monkeypatch, answer):
    async def check(*a, **k):
        return answer()
    monkeypatch.setattr(rule_management_guard_service, "check_rule", check)


@pytest.mark.asyncio
async def test_a_doubtful_answer_only_stops_a_strict_guard(client, respx_mock, monkeypatch):
    rule_id, firewalls = await _rule_world(client, respx_mock)
    _guard(monkeypatch, _unknown())
    with pytest.raises(Exception) as strict:
        await _call(checked_deploy.RULE, rule_id, origin="job", strict_guard=True)
    assert strict.value.status_code == 409 and strict.value.detail["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert _pushes(firewalls) == []
    done = await _call(checked_deploy.RULE, rule_id, origin="job")                 # the default is the behaviour of the routes: a hint only
    assert done.entity.deployments[0].status == "pending" and len(_pushes(firewalls)) >= 1


def _unreadable(host="fw1"):
    return lambda *a, **k: {"hosts": [{"host_id": "x", "host_name": host, "status": "unavailable", "risk": "none", "opnexus_address_known": None, "findings": []}],
                            "risk": "none"}


@pytest.mark.asyncio
async def test_a_firewall_that_cannot_be_read_only_stops_a_strict_guard(client, respx_mock, monkeypatch):
    """The expiry job has no person to decide on a firewall that does not answer; a route (or a VPN change) lets it pass as before."""
    rule_id, firewalls = await _rule_world(client, respx_mock)
    _guard(monkeypatch, _unreadable())
    with pytest.raises(Exception) as strict:
        await _call(checked_deploy.RULE, rule_id, origin="job", strict_guard=True)
    assert strict.value.status_code == 409 and strict.value.detail["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert _pushes(firewalls) == []
    done = await _call(checked_deploy.RULE, rule_id, origin="job")
    assert done.entity.deployments[0].status == "pending"


@pytest.mark.asyncio
@pytest.mark.parametrize("strict", [False, True])
async def test_a_sure_finding_stops_a_job_either_way(client, respx_mock, monkeypatch, strict):
    rule_id, firewalls = await _rule_world(client, respx_mock)
    _guard(monkeypatch, _blocks())
    with pytest.raises(Exception) as refused:
        await _call(checked_deploy.RULE, rule_id, origin="job", strict_guard=strict)
    assert refused.value.detail["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert _pushes(firewalls) == []


@pytest.mark.asyncio
async def test_the_entry_of_the_expiry_job_passes_origin_and_strictness_on(client, respx_mock, monkeypatch):
    """``rule_deploy_entry.deploy_checked`` is what the job of the rule lifecycle calls: no gate, strict guard - and it must hand both on."""
    rule_id, firewalls = await _rule_world(client, respx_mock)
    _guard(monkeypatch, _unknown())
    async with SessionLocal() as db:
        with pytest.raises(Exception) as strict:
            await rule_deploy_entry.deploy_checked(db, rule_id, origin="job", strict_guard=True)
    assert strict.value.status_code == 409 and strict.value.detail["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert _pushes(firewalls) == []
    async with SessionLocal() as db:                                   # a hint only without strictness, and no gate was asked for
        done = await rule_deploy_entry.deploy_checked(db, rule_id, None, False, "expired", origin="job")
    assert done.entity.deployments[0].status == "pending"
    async with SessionLocal() as db:
        with pytest.raises(ValueError, match="approval gate"):          # the default origin is a request: it needs the gate
            await rule_deploy_entry.deploy_checked(db, rule_id)


@pytest.mark.asyncio
async def test_a_finding_is_acknowledged_by_the_caller_only_when_the_caller_says_so(client, respx_mock, monkeypatch):
    rule_id, firewalls = await _rule_world(client, respx_mock)
    _guard(monkeypatch, _unknown())
    done = await _call(checked_deploy.RULE, rule_id, origin="run", strict_guard=True, acknowledge=True)
    assert done.entity.deployments[0].status == "pending"


@pytest.mark.asyncio
async def test_strict_and_the_acknowledgement_reach_the_guard_of_every_kind_that_has_one(monkeypatch):
    seen = []

    async def checked(check, acknowledged, *, strict=False, unavailable_is_risky=False):
        seen.append((acknowledged, strict, unavailable_is_risky))
        return []

    class Stop(Exception):
        pass

    async def settled(*a, **k):
        return None

    async def no_roles(builder, entity, hosts):
        return hosts

    async def deploy(db, e, hosts):
        raise Stop
    monkeypatch.setattr(management_guard, "checked", checked)
    monkeypatch.setattr(checked_deploy, "ensure_aliases_settled", settled)
    monkeypatch.setattr(checked_deploy, "role_targets", no_roles)
    monkeypatch.setattr(capacity_check, "enforce_alias", settled)

    async def no_twins(db, kind, entity, hosts):      # RV30: the look for an identical object on the firewall has its own tests (test_firewall_twins.py)
        return hosts
    monkeypatch.setattr(checked_deploy.firewall_twin_service, "link_or_refuse", no_twins)
    monkeypatch.setattr(checked_deploy, "require_manual_mode", settled)      # outbound NAT
    host = type("H", (), {"enabled": True, "name": "fw1", "id": uuid.uuid4(), "policy_hierarchy_group_id": uuid.uuid4()})()
    for name, kind in checked_deploy.KINDS.items():
        if kind.guard is None:
            continue
        entity = type("E", (), {"deployments": [], "ipprotocol": "inet", "protocol": "TCP", "type": "host", "interface": "lan", "source_net": None, "destination_net": None, "source_port": None,
                                "destination_port": None, "target": None, "external": None})()

        async def load(db, i, entity=entity):
            return entity
        probe = dataclasses.replace(kind, takes_comment=False, load=load, preview=lambda e, g: {"token": "t"}, hosts_of=lambda e, g: [host], deploy=deploy, load_groups=None, ha_sync_item=None)   # (the HA check has its own tests)
        for acknowledge, strict in ((False, True), (True, False), (False, False)):
            del seen[:]
            with pytest.raises(Stop):
                await checked_deploy.deploy_checked(None, probe, uuid.uuid4(), origin="job", strict_guard=strict, acknowledge=acknowledge)
            assert seen == [(acknowledge, strict, strict)], (name, acknowledge, strict)       # a firewall that cannot be read counts only where strict does


# ── the structure: no route and no kind can leave a check out ─────────────────────────────────────────────────────────────────

def _function(path, name):
    tree = ast.parse((APP_DIR / path).read_text())
    return next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == name)


def _calls(node):
    """(name, line) of every call in a function, in source order; ``kind.deploy`` and the like are named by their attribute."""
    out = []
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            out.append((n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "?"), n.lineno))
    return sorted(out, key=lambda c: c[1])


def test_the_checks_stand_in_the_order_the_routes_always_had_and_the_push_is_last():
    # since 1.48 the checks up to the guards are ``prepare_checked`` (the bulk rollout of rules uses them too), which ``deploy_checked`` calls first
    prepare, function = _function("services/checked_deploy.py", "prepare_checked"), _function("services/checked_deploy.py", "deploy_checked")
    assert _calls(function)[0][0] == "prepare_checked"
    first = {}
    for name, line in _calls(prepare) + _calls(function):
        first.setdefault(name, line)
    chain = ["checked_comment", "load", "preview", "gate", "role_targets", "require_manual_mode", "_ensure_equal_on_all", "ensure_aliases_settled",
             "enforce_alias", "checked", "get", "link_or_refuse", "deploy", "clear_ack", "refresh"]
    lines = [first[c] for c in chain]
    assert lines == sorted(lines), dict(zip(chain, lines))
    # the token and the open-deployment checks sit between the gate and the target firewalls (statement order, read from the source)
    source = (APP_DIR / "services/checked_deploy.py").read_text()
    start = source.index("async def prepare_checked")      # the read-ahead above it asks the same questions early
    order = [source.index(s, start) for s in ("await gate(entity)", "preview_token != plan", "d.status in (\"pending\", \"revert_failed\")", "kind.hosts_of(",
                                       "role_targets(kind.payload_builder", "kind.manual_mode", "_ensure_equal_on_all(targets", "ensure_aliases_settled(db, pushed",
                                       "capacity_check.enforce_alias", "management_guard.checked(", "firewall_twin_service.link_or_refuse(", "kind.deploy(db, entity, to_push)")]
    assert order == sorted(order)
    # nothing but the push writes: the only calls that can reach a firewall are the checks (reads) and kind.deploy
    assert [n for n, _ in _calls(prepare) + _calls(function) if n.startswith(("deploy_", "push_", "add_", "set_", "del_", "apply", "reconfigure"))] == []


def test_every_route_goes_through_the_checked_deploy_and_none_pushes_by_itself():
    for router, constant in ROUTERS.items():
        tree = ast.parse((APP_DIR / f"routers/{router}.py").read_text())
        deploy = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name in ("deploy", "_deploy_checked"))
        names = {n.func.attr for n in ast.walk(deploy) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        assert "deploy_checked" in names, router
        constants = {n.attr for n in ast.walk(deploy) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "checked_deploy"
                     and n.attr.isupper()}
        assert constants == ({constant} if router != "rules" else set()), (router, constants)
        # the checks themselves are not in the router any more
        forbidden = {"role_targets", "check_interface_consistency", "check_alias_consistency", "ensure_aliases_settled", "require_manual_mode",
                     "enforce_alias", "checked", "deploy_rule", "deploy_alias", "deploy_port_forward", "deploy_one_to_one", "deploy_npt", "deploy_category", "deploy_outbound_nat",
                     "deploy_hierarchy_rule", "preview"}
        called = {n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "") for n in ast.walk(deploy) if isinstance(n, ast.Call)}
        assert not (called & forbidden), (router, called & forbidden)
    # the rules route reaches the same function through the entry the expiry job uses
    rules = _function("routers/rules.py", "_deploy_checked")
    assert "deploy_checked" in {n.func.attr for n in ast.walk(rules) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}


def test_the_gate_of_every_route_is_handed_to_the_checked_deploy_and_nobody_else_calls_it():
    for router in ROUTERS:
        function = _function(f"routers/{router}.py", "_deploy_checked" if router == "rules" else "deploy")
        passed = [kw for n in ast.walk(function) if isinstance(n, ast.Call) for kw in n.keywords if kw.arg == "gate"]
        assert len(passed) == 1 and isinstance(passed[0].value, ast.Name) and passed[0].value.id == "gate", router
    tree = ast.parse((APP_DIR / "services/checked_deploy.py").read_text())
    assert "approval_gate" not in {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}      # the register stays the routers' business


def test_each_kind_is_used_by_exactly_one_route_and_the_table_says_what_each_checks():
    assert set(checked_deploy.KINDS) == {"rule", "alias", "port_forward", "one_to_one", "npt", "category", "outbound_nat", "hierarchy_rule"}
    K = checked_deploy
    assert [k.name for k in K.KINDS.values() if k.capacity] == ["alias"]                              # R19: aliases only
    assert [k.name for k in K.KINDS.values() if k.guard is None] == ["category"]       # R12 guard: every kind but the category (no traffic, no management path)
    assert [k.name for k in K.KINDS.values() if k.guard_needs_hierarchy] == ["outbound_nat"]       # outbound NAT only re-orders hierarchy rules
    assert [k.name for k in K.KINDS.values() if k.manual_mode] == ["outbound_nat"]
    assert [k.name for k in K.KINDS.values() if k.takes_comment] == ["rule"] and [k.name for k in K.KINDS.values() if k.clears_ack] == ["rule"]
    assert [k.name for k in K.KINDS.values() if not k.fields] == ["alias", "category"]                # no interface/alias equality for aliases and categories
    assert [k.name for k in K.KINDS.values() if k.load_groups] == ["hierarchy_rule"]
    assert K.ALIAS.no_hosts == ErrorCode.ALIAS_HAT_KEINE_ZIEL_HOSTS and K.RULE.no_hosts == ErrorCode.REGEL_HAT_KEINE_ZIEL_HOSTS
    used = []
    for router in ROUTERS:
        source = (APP_DIR / f"routers/{router}.py").read_text()
        used += [c for c in ("RULE", "ALIAS", "PORT_FORWARD", "ONE_TO_ONE", "NPT", "CATEGORY", "OUTBOUND_NAT", "HIERARCHY_RULE") if f"checked_deploy.{c}," in source]
    assert sorted(used) == sorted(["ALIAS", "PORT_FORWARD", "ONE_TO_ONE", "NPT", "CATEGORY", "OUTBOUND_NAT", "HIERARCHY_RULE"])     # rules uses it via the entry
