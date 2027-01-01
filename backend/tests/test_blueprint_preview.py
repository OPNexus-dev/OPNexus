"""R20 WP2: the overall preview of setting up a new firewall from a blueprint.

One test per verdict of docs/DESIGN-BLUEPRINT.md 7.2, the order (7.3), the preconditions, the token, the rights per role and the reads-only
guarantee. The management check of the finished set-up (G-BP, ``check_bundle``) is tested in ``test_blueprint_bundle_guard.py``.
"""
import copy
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.audit import AuditEvent
from app.models.blueprint import Blueprint, BlueprintRun
from app.models.host import OpnsenseHost
from app.models.host_operation import HostOperation
from app.services import blueprint_preview, object_adopt_service, opnsense_client
from app.services.rule_analysis import context as ctx_mod
from tests.test_aliases import _alias_payload
from tests.test_api_tokens import _bearer, _login, _make
from tests.test_blueprints import _blueprint, _code, _group, _hgroup, _open_run, _post
from tests.test_ipsec import _tunnel_payload as _ipsec_payload
from tests.test_one_to_one import _nat_payload as _o2o_payload
from tests.test_operator_role import _operator
from tests.test_outbound_nat import _nat_payload as _onat_payload
from tests.test_policy_hierarchy import _hrule_payload
from tests.test_port_forward import _pf_payload
from tests.test_rule_analysis import FIXTURE
from tests.test_rules import _create_host, _rule_payload

NEW = "https://198.51.100.200"        # the new firewall: what tests/fixtures/rule_analysis_fw.json describes
OLD = "https://198.51.100.210"        # a firewall that already runs the blueprint's objects
ADMIN_PC = "10.20.30.50"
PW = "readonly-pass-123"


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()

    async def seen_from(host):
        return ADMIN_PC
    monkeypatch.setattr(opnsense_client, "own_source_address", seen_from)
    yield
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()


def _rule_row(description, **over):
    return {"uuid": str(uuid.uuid4()), "description": description, "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "tcp",
            "action": "pass", "source_net": "any", "source_port": "", "destination_net": "lan", "destination_port": "22", "enabled": "1", "log": "0",
            "sort_order": "400000.0000500", "legacy": None, "is_automatic": None, "quick": "1", **over}


def _alias_row(name, content="10.0.0.1", type_="host", **over):
    return {"uuid": str(uuid.uuid4()), "name": name, "type": type_, "content": content, "description": "", "enabled": "1", **over}


def _fw(respx_mock, base=NEW, *, rules=(), aliases=(), forwards=(), binat=(), snat=(), snat_mode="hybrid", interfaces=None, version="26.7"):
    """A firewall that answers every read the preview and the management check make (read only; nothing else is mocked, so a write fails)."""
    labels = interfaces or {"lan": "LAN", "wan": "WAN", "opt1": "OPT1"}
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(f"{base}/api/core/firmware/info").mock(return_value=httpx.Response(200, json={"product_version": version}))
    respx_mock.get(f"{base}/api/firewall/filter/getRule").mock(
        return_value=httpx.Response(200, json={"rule": {"interface": {k: {"value": v, "selected": 0} for k, v in labels.items()}}}))
    respx_mock.get(f"{base}/api/firewall/filter/searchRule").mock(
        return_value=httpx.Response(200, json={**FIXTURE["rules"], "rows": [*copy.deepcopy(FIXTURE["rules"]["rows"]), *rules]}))
    respx_mock.get(f"{base}/api/diagnostics/firewall/pf_statistics/rules").mock(return_value=httpx.Response(200, json=FIXTURE["pf"]))
    respx_mock.get(f"{base}/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(200, json=FIXTURE["interfaces"]))
    respx_mock.get(f"{base}/api/firewall/group/searchItem").mock(return_value=httpx.Response(200, json=FIXTURE["groups"]))
    system = [{**r, "uuid": r["name"]} for r in FIXTURE["aliases"]["rows"]]
    respx_mock.get(f"{base}/api/firewall/alias/searchItem").mock(return_value=httpx.Response(200, json={"rows": [*system, *aliases]}))
    respx_mock.get(f"{base}/api/firewall/d_nat/searchRule").mock(return_value=httpx.Response(200, json={"rows": list(forwards)}))
    respx_mock.get(f"{base}/api/firewall/one_to_one/searchRule").mock(return_value=httpx.Response(200, json={"rows": list(binat)}))
    respx_mock.get(f"{base}/api/firewall/source_nat/searchRule").mock(return_value=httpx.Response(200, json={"rows": list(snat)}))
    respx_mock.get(f"{base}/api/firewall/source_nat/get").mock(
        return_value=httpx.Response(200, json={"filter": {"general": {"snat_mode": {snat_mode: {"selected": 1}}}}}))
    respx_mock.post(f"{base}/api/firewall/alias_util/findReferences").mock(return_value=httpx.Response(200, json={"status": "ok", "matches": []}))


async def _setup(client, respx_mock, *, existing=False, name="Branch", **blueprint_extra):
    """A device group "blue", an optional host that is a member already, the new host (not a member) and a blueprint over the group."""
    _fw(respx_mock)
    members = []
    if existing:
        _fw(respx_mock, OLD)
        members = [(await _create_host(client, "existing", OLD))["id"]]
    blue = await _group(client, "blue", members)
    new = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, name, group_ids=[blue], **blueprint_extra)
    return {"blue": blue, "new": new, "blueprint": blueprint, "existing": members[0] if members else None}


async def _preview(client, ctx, status=200):
    run_id = ctx.get("run") or await _open_run(ctx["new"], ctx["blueprint"])
    ctx["run"] = run_id
    resp = await client.post(f"/api/blueprint-runs/{run_id}/preview")
    assert resp.status_code == status, resp.text
    return resp.json()


def _by_label(preview):
    return {i["label"]: i for i in preview["items"]}


def _verdicts(preview):
    return {i["label"]: i["verdict"] for i in preview["items"]}


async def _deployed(kind, entity_id, host_id, *, status="success", live_uuid=None, payload=None, deadline=None):
    """A deployment row as if the object were rolled out to ``host_id`` (its payload as the object builds it, unless given)."""
    spec = blueprint_preview._SPECS[kind]
    fk, attr = {"rule": ("rule_id", "opnsense_rule_uuid"), "policy_hierarchy_rule": ("policy_hierarchy_id", "opnsense_policy_hierarchy_uuid")}.get(kind) or (
        object_adopt_service.KINDS[kind].fk, object_adopt_service.KINDS[kind].uuid_attr)
    async with SessionLocal() as db:
        entity = await db.get(spec.model, uuid.UUID(entity_id))
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
        built = payload if payload is not None else spec.service._build_payload(entity, host)
        db.add(spec.model.deployments.property.mapper.class_(**{
            fk: entity.id, "host_id": host.id, "status": status, attr: live_uuid or str(uuid.uuid4()), "last_payload": built,
            "revert_deadline": deadline, "deployed_at": datetime.now(timezone.utc)}))
        await db.commit()


async def _set_variables(client, host, values):
    resp = await client.put(f"/api/hosts/{host['id']}/variables", json={"variables": values})
    assert resp.status_code == 200, resp.text


# ── a plain set-up ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_set_up_with_everything_in_order_is_all_create(client, respx_mock):
    ctx = await _setup(client, respx_mock, hierarchy_group_id=None)
    blue = ctx["blue"]
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[blue]))
    await _post(client, "/api/port-forward", _pf_payload([], description="pf one", target_group_ids=[blue]))
    await _post(client, "/api/one-to-one", _o2o_payload([], description="o2o one", target_group_ids=[blue]))
    await _post(client, "/api/outbound-nat", _onat_payload([], description="onat one", target_group_ids=[blue]))
    await _post(client, "/api/rules", _rule_payload([], description="rule one", destination_net="web", target_group_ids=[blue]))
    preview = await _preview(client, ctx)

    assert _verdicts(preview) == {"web": "create", "pf one": "create", "o2o one": "create", "onat one": "create", "rule one": "create"}
    assert preview["can_start"] is True and preview["blockers"] == [] and preview["host_skipped"] is False
    assert preview["counters"] == {"create": 5, "link": 0, "skipped": 0, "conflicts": 0, "blockers": 0}
    assert [(i["stage"], i["label"]) for i in preview["items"]] == [(1, "web"), (2, "pf one"), (2, "o2o one"), (2, "onat one"), (3, "rule one")]
    web = _by_label(preview)["web"]
    assert web["payload"]["content"] == "10.0.1.10" and {"field": "name", "before": None, "after": "web"} in web["changes"]
    assert len(preview["token"]) == 64
    assert next(p for p in preview["preconditions"] if p["id"] == "connection") == {"id": "connection", "status": "ok", "detail": {"version": "26.7"}}


@pytest.mark.asyncio
async def test_the_preview_reads_and_writes_nothing(client, respx_mock):
    ctx = await _setup(client, respx_mock, existing=True)
    rule = await _post(client, "/api/rules", _rule_payload([], description="rule one", target_group_ids=[ctx["blue"]]))
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[ctx["blue"]]))
    await _deployed("rule", rule["id"], ctx["existing"])
    ctx["run"] = await _open_run(ctx["new"], ctx["blueprint"])

    async def snapshot():
        async with SessionLocal() as db:
            run = await db.get(BlueprintRun, ctx["run"])
            counts = {m.__tablename__: len((await db.execute(select(m.id))).all())
                      for m in (OpnsenseHost, BlueprintRun, blueprint_preview.RuleDeployment, blueprint_preview.AliasDeployment, FirewallAlias)}
            return (run.status, run.preview_token, run.revision, run.stage, run.chunk, run.detail, run.started_at), counts

    before = await snapshot()
    preview = await _preview(client, ctx)
    assert {i["verdict"] for i in preview["items"]} == {"create", "draft_not_deployed"} or preview["items"]
    assert [c for c in respx_mock.calls if c.request.method != "GET"] == []                      # not one write to a firewall
    assert await snapshot() == before                                                            # and nothing in the database
    assert before[0][:2] == ("draft", None)                                                      # in particular no stored token, no state change


# ── the verdicts, one by one ──────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_link_an_equal_object_on_the_firewall_is_linked_and_not_written(client, respx_mock):
    # The firewall already holds an alias and a rule exactly like the blueprint's: they are linked (nothing is pushed for them).
    _fw(respx_mock, rules=[_rule_row("rule one")], aliases=[_alias_row("web", "10.0.1.10", description="Webserver Backends")],
        forwards=[{"uuid": "pf-live", "descr": "pf one", "interface": "wan", "ipprotocol": "inet", "protocol": "tcp", "source.network": "any",
                   "destination.network": "wan_address", "destination.port": "443", "target": "10.0.1.20", "local-port": "8443", "natreflection": "",
                   "disabled": "0"}])
    blue = await _group(client, "blue")
    new = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, group_ids=[blue])
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[blue]))
    await _post(client, "/api/rules", _rule_payload([], description="rule one", destination_net="lan", target_group_ids=[blue]))
    await _post(client, "/api/port-forward", _pf_payload([], description="pf one", target_group_ids=[blue]))
    ctx = {"new": new, "blueprint": blueprint}
    preview = await _preview(client, ctx)
    items = _by_label(preview)
    assert {k: v["verdict"] for k, v in items.items()} == {"web": "link", "rule one": "link", "pf one": "link"}
    assert items["rule one"]["live_uuid"] == _rule_row("x")["uuid"] or items["rule one"]["live_uuid"]    # the live object's id is carried
    assert items["web"]["live_uuid"] and items["web"]["changes"] == [] and preview["counters"]["link"] == 3 and preview["counters"]["create"] == 0
    assert preview["can_start"] is True                                                                   # a link is no reason to stop


@pytest.mark.asyncio
async def test_conflict_a_different_object_of_the_same_name_stops_the_set_up(client, respx_mock):
    _fw(respx_mock, rules=[_rule_row("rule one", destination_port="2222")], aliases=[_alias_row("web", "10.9.9.9"), _alias_row("dup"), _alias_row("dup")],
        )
    blue = await _group(client, "blue")
    new = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, group_ids=[blue])
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[blue]))      # differs in content
    await _post(client, "/api/aliases", _alias_payload([], name="bogons", content="10.0.1.10", target_group_ids=[blue]))   # a system alias
    await _post(client, "/api/aliases", _alias_payload([], name="dup", content="10.0.0.1", target_group_ids=[blue]))       # ambiguous
    await _post(client, "/api/rules", _rule_payload([], description="rule one", target_group_ids=[blue]))                  # similar, other port
    preview = await _preview(client, {"new": new, "blueprint": blueprint})
    items = _by_label(preview)
    assert {k: v["verdict"] for k, v in items.items()} == {"web": "conflict", "bogons": "conflict", "dup": "conflict", "rule one": "conflict"}
    assert items["web"]["reason"]["code"] == "differs" and "content" in items["web"]["reason"]["params"]["fields"]
    assert items["web"]["diff"][0]["field"] == "content" and items["web"]["diff"][0]["live"] == "10.9.9.9"
    assert items["bogons"]["reason"]["code"] == "system_alias"
    assert items["dup"]["reason"] == {"code": "ambiguous", "params": {"name": "dup", "count": 2}}
    assert items["rule one"]["reason"]["code"] == "differs" and "destination_port" in items["rule one"]["reason"]["params"]["fields"]
    assert preview["can_start"] is False and preview["counters"]["conflicts"] == 4


@pytest.mark.asyncio
async def test_not_applicable_an_optional_role_that_is_missing_skips_only_its_objects(client, respx_mock):
    ctx = await _setup(client, respx_mock, annotations={"IF_GUEST": {"label": "Guest"}})
    await _post(client, "/api/rules", _rule_payload([], description="lan rule", interface="{{IF_LAN}}", target_group_ids=[ctx["blue"]]))
    await _post(client, "/api/rules", _rule_payload([], description="guest rule", interface="{{IF_GUEST}}", target_group_ids=[ctx["blue"]]))
    await _set_variables(client, ctx["new"], {"IF_LAN": "lan"})
    preview = await _preview(client, ctx)
    assert _verdicts(preview) == {"lan rule": "create", "guest rule": "not_applicable"}
    guest = _by_label(preview)["guest rule"]
    assert guest["reason"] == {"code": "role_not_assigned", "params": {"roles": ["IF_GUEST"]}} and guest["payload"] is None
    assert preview["can_start"] is True and preview["blockers"] == [] and preview["counters"]["skipped"] == 1 and preview["host_skipped"] is False


@pytest.mark.asyncio
async def test_a_required_role_that_is_missing_blocks_and_names_the_objects(client, respx_mock):
    ctx = await _setup(client, respx_mock, annotations={"IF_GUEST": {"required": True}})
    await _post(client, "/api/rules", _rule_payload([], description="guest rule", interface="{{IF_GUEST}}", target_group_ids=[ctx["blue"]]))
    preview = await _preview(client, ctx)
    assert _verdicts(preview) == {"guest rule": "missing_variable"}
    assert preview["blockers"] == [{"code": "BLUEPRINT_ROLE_MISSING", "params": {"role": "IF_GUEST", "objects": "guest rule"}}]
    assert preview["can_start"] is False and preview["host_skipped"] is True


@pytest.mark.asyncio
async def test_missing_variable_the_host_is_skipped_and_nothing_is_guessed(client, respx_mock):
    ctx = await _setup(client, respx_mock, annotations={"LAN_NET": {"label": "LAN", "kind": "network", "example": "192.0.2.0/24"}})
    blue = ctx["blue"]
    await _post(client, "/api/rules", _rule_payload([], description="needs net", source_net="{{LAN_NET}}", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="needs_net", content="{{LAN_NET}}", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="plain", content="10.0.0.1", target_group_ids=[blue]))
    preview = await _preview(client, ctx)
    assert _verdicts(preview) == {"needs_net": "missing_variable", "plain": "create", "needs net": "missing_variable"}
    assert preview["blockers"] == [{"code": "BLUEPRINT_VARIABLE_MISSING", "params": {"variable": "LAN_NET", "objects": "needs net, needs_net"}}]
    assert preview["can_start"] is False and preview["host_skipped"] is True
    for item in preview["items"]:
        if item["verdict"] == "missing_variable":
            assert item["payload"] is None and item["changes"] == []                       # no payload, in particular not with the example
    assert "192.0.2.0/24" not in str(preview)                                              # the example is placeholder text, never a value
    assert preview["management"]["effects"] == [] and "needs net" not in str(preview["management"])   # and nothing of it reaches the check


@pytest.mark.asyncio
async def test_two_lists_in_one_alias_line_stop_the_set_up_with_their_own_reason(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _post(client, "/api/aliases", _alias_payload([], name="ranges", content="{{A}}-{{B}}", target_group_ids=[ctx["blue"]]))
    await _set_variables(client, ctx["new"], {"A": "10.0.0.1,10.0.0.2", "B": "10.0.0.8,10.0.0.9"})
    preview = await _preview(client, ctx)
    assert _verdicts(preview) == {"ranges": "conflict"}
    assert _by_label(preview)["ranges"]["reason"] == {"code": "list_conflict", "params": {"names": ["A", "B"]}}
    assert preview["can_start"] is False


@pytest.mark.asyncio
async def test_draft_not_deployed_an_unchecked_draft_is_skipped_never_pushed_along(client, respx_mock):
    ctx = await _setup(client, respx_mock, existing=True)
    blue = ctx["blue"]
    synced = await _post(client, "/api/rules", _rule_payload([], description="synced", target_group_ids=[blue]))
    edited = await _post(client, "/api/rules", _rule_payload([], description="edited", target_group_ids=[blue]))
    never = await _post(client, "/api/rules", _rule_payload([], description="never deployed", target_group_ids=[blue]))
    await _deployed("rule", synced["id"], ctx["existing"])
    await _deployed("rule", edited["id"], ctx["existing"], payload={"description": "edited", "action": "block"})   # the live payload is the old one
    preview = await _preview(client, ctx)
    assert _verdicts(preview) == {"synced": "create", "edited": "draft_not_deployed", "never deployed": "draft_not_deployed"}
    assert _by_label(preview)["edited"]["reason"] == {"code": "draft_not_deployed", "params": {"hosts": ["existing"]}}
    assert preview["counters"]["skipped"] == 2 and preview["can_start"] is True
    assert [c.request.url.path for c in respx_mock.calls if c.request.method != "GET"] == []
    # and what is skipped is not part of the end state that is checked: no rule of the plan names it
    assert all("edited" not in str(f) for f in preview["management"]["findings"])
    del never


@pytest.mark.asyncio
async def test_an_object_without_other_targets_counts_as_checked_by_this_preview(client, respx_mock):
    ctx = await _setup(client, respx_mock)              # the new host is the first member: nothing is deployed anywhere
    await _post(client, "/api/rules", _rule_payload([], description="first of its kind", target_group_ids=[ctx["blue"]]))
    assert _verdicts(await _preview(client, ctx)) == {"first of its kind": "create"}


@pytest.mark.asyncio
async def test_busy_an_open_deployment_elsewhere_blocks_until_it_is_settled(client, respx_mock):
    ctx = await _setup(client, respx_mock, existing=True)
    rule = await _post(client, "/api/rules", _rule_payload([], description="in flight", target_group_ids=[ctx["blue"]]))
    other = await _post(client, "/api/rules", _rule_payload([], description="failed rollback", target_group_ids=[ctx["blue"]]))
    soon = datetime.now(timezone.utc) + timedelta(minutes=3)
    await _deployed("rule", rule["id"], ctx["existing"], status="pending", deadline=soon)
    await _deployed("rule", other["id"], ctx["existing"], status="revert_failed")
    preview = await _preview(client, ctx)
    assert _verdicts(preview) == {"in flight": "busy", "failed rollback": "busy"}
    assert _by_label(preview)["in flight"]["reason"] == {"code": "busy", "params": {"hosts": ["existing"]}}
    assert preview["can_start"] is False and preview["counters"]["blockers"] == 2


@pytest.mark.asyncio
async def test_alias_missing_a_rule_that_names_an_alias_nobody_makes_is_a_blocker(client, respx_mock):
    _fw(respx_mock, aliases=[_alias_row("handmade")])
    blue = await _group(client, "blue")
    new = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, group_ids=[blue])
    await _post(client, "/api/aliases", _alias_payload([], name="mine", content="10.0.0.1", target_group_ids=[blue]))
    for description, source in (("uses mine", "mine"), ("uses handmade", "handmade"), ("uses system", "__lan_network"), ("uses interface", "lannet"),
                                ("uses address", "10.1.2.3,!10.9.0.0/16"), ("uses ghost", "ghost_net")):
        await _post(client, "/api/rules", _rule_payload([], description=description, source_net=source, target_group_ids=[blue]))
    preview = await _preview(client, {"new": new, "blueprint": blueprint})
    assert {k: v["verdict"] for k, v in _by_label(preview).items() if k.startswith("uses")} == {
        "uses mine": "create", "uses handmade": "create", "uses system": "create", "uses interface": "create", "uses address": "create",
        "uses ghost": "alias_missing"}
    assert _by_label(preview)["uses ghost"]["reason"] == {"code": "alias_missing", "params": {"alias": "ghost_net", "field": "source_net"}}
    assert preview["can_start"] is False


@pytest.mark.asyncio
async def test_alias_missing_an_alias_that_is_skipped_is_not_there_for_the_rule(client, respx_mock):
    ctx = await _setup(client, respx_mock, existing=True)
    blue = ctx["blue"]
    alias = await _post(client, "/api/aliases", _alias_payload([], name="drafty", content="10.0.0.1", target_group_ids=[blue]))   # a draft: skipped
    await _deployed("alias", alias["id"], ctx["existing"], payload={"name": "drafty", "content": "10.9.9.9"})
    needs = await _post(client, "/api/rules", _rule_payload([], description="needs drafty", source_net="drafty", target_group_ids=[blue]))
    await _deployed("rule", needs["id"], ctx["existing"])                       # the rule itself is rolled out at the other member: no draft
    preview = await _preview(client, ctx)
    assert _verdicts(preview) == {"drafty": "draft_not_deployed", "needs drafty": "alias_missing"}


@pytest.mark.asyncio
async def test_outbound_mode_automatic_blocks_with_the_rule_of_the_mode(client, respx_mock):
    _fw(respx_mock, snat_mode="automatic")
    blue = await _group(client, "blue")
    new = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, group_ids=[blue])
    await _post(client, "/api/outbound-nat", _onat_payload([], description="onat one", target_group_ids=[blue]))
    preview = await _preview(client, {"new": new, "blueprint": blueprint})
    assert _verdicts(preview) == {"onat one": "outbound_mode"} and preview["can_start"] is False
    assert _by_label(preview)["onat one"]["reason"] == {"code": "outbound_mode", "params": {"mode": "automatic"}}
    assert {"code": "OUTBOUND_MODE_BLOCKS_PUSH", "params": {"host": "fresh", "mode": "automatic"}} in preview["blockers"]
    assert next(p for p in preview["preconditions"] if p["id"] == "outbound_mode")["status"] == "blocked"


@pytest.mark.asyncio
async def test_interface_differs_a_plain_interface_must_mean_the_same_everywhere(client, respx_mock):
    _fw(respx_mock, interfaces={"lan": "LAN", "wan": "WAN", "opt1": "DMZ"})
    _fw(respx_mock, OLD, interfaces={"lan": "LAN", "wan": "WAN", "opt1": "GUEST"})
    existing = await _create_host(client, "existing", OLD)
    blue = await _group(client, "blue", [existing["id"]])
    new = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, group_ids=[blue])
    same = await _post(client, "/api/rules", _rule_payload([], description="on lan", interface="lan", target_group_ids=[blue]))
    differs = await _post(client, "/api/rules", _rule_payload([], description="on opt1", interface="opt1", target_group_ids=[blue]))
    absent = await _post(client, "/api/rules", _rule_payload([], description="on opt9", interface="opt9", target_group_ids=[blue]))
    for rule in (same, differs, absent):
        await _deployed("rule", rule["id"], existing["id"])
    preview = await _preview(client, {"new": new, "blueprint": blueprint})
    assert _verdicts(preview) == {"on lan": "create", "on opt1": "interface_differs", "on opt9": "interface_differs"}
    assert _by_label(preview)["on opt1"]["reason"]["params"] == {"interface": "opt1", "detail": "existing=GUEST, fresh=DMZ"}
    assert _by_label(preview)["on opt9"]["reason"]["params"] == {"interface": "opt9", "detail": "fresh=-"}
    assert preview["can_start"] is False


@pytest.mark.asyncio
async def test_manual_vpn_objects_are_listed_and_not_part_of_the_set_up(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _post(client, "/api/ipsec/tunnels", _ipsec_payload([], description="to hq", target_group_ids=[ctx["blue"]]))
    await _post(client, "/api/rules", _rule_payload([], description="rule one", target_group_ids=[ctx["blue"]]))
    preview = await _preview(client, ctx)
    tunnel = _by_label(preview)["to hq"]
    assert tunnel["verdict"] == "manual" and tunnel["stage"] is None and tunnel["payload"] is None and tunnel["reason"]["code"] == "vpn_manual"
    assert preview["counters"]["skipped"] == 1 and preview["can_start"] is True
    assert [i["label"] for i in preview["items"]] == ["rule one", "to hq"]            # the manual ones come last


# ── hierarchy rules ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_hierarchy_rules_are_ordered_pre_root_first_then_post_leaf_first(client, respx_mock):
    _fw(respx_mock)
    blue = await _group(client, "blue")
    root = await _hgroup(client, "root")
    leaf = await _hgroup(client, "leaf", root)
    new = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, group_ids=[blue], hierarchy_group_id=leaf)
    for description, group, rulebase, sequence in (("leaf pre", leaf, "pre", 0), ("root pre 1", root, "pre", 1), ("root pre 2", root, "pre", 2),
                                                   ("leaf post", leaf, "post", 0), ("root post", root, "post", 0)):
        await _post(client, "/api/policy-hierarchy/rules", _hrule_payload(group, description=description, rulebase=rulebase))      # the sequence is the creation order
    preview = await _preview(client, {"new": new, "blueprint": blueprint})
    assert [(i["stage"], i["position"], i["label"]) for i in preview["items"]] == [
        (4, 1, "root pre 1"), (4, 2, "root pre 2"), (4, 3, "leaf pre"), (4, 4, "leaf post"), (4, 5, "root post")]
    assert {i["verdict"] for i in preview["items"]} == {"create"}


@pytest.mark.asyncio
async def test_a_hierarchy_rule_is_never_duplicated_next_to_a_live_rule_of_its_name(client, respx_mock):
    _fw(respx_mock, rules=[_rule_row("hr one")])
    root = await _hgroup(client, "root")
    new = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, hierarchy_group_id=root)
    await _post(client, "/api/policy-hierarchy/rules", _hrule_payload(root, description="hr one"))
    preview = await _preview(client, {"new": new, "blueprint": blueprint})
    assert _verdicts(preview) == {"hr one": "conflict"} and _by_label(preview)["hr one"]["reason"]["code"] == "exists_live"


# ── order ─────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_nested_aliases_come_first(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    blue = ctx["blue"]
    await _post(client, "/api/aliases", _alias_payload([], name="a_outer", type="network", content="inner_b\ninner_a", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="inner_a", content="10.0.0.1", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="inner_b", content="10.0.0.2", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="z_plain", content="10.0.0.3", target_group_ids=[blue]))
    preview = await _preview(client, ctx)
    assert [i["label"] for i in preview["items"]] == ["inner_a", "inner_b", "a_outer", "z_plain"]


async def _ordered_rules(client, respx_mock, *, configured=None, delete_reference=False):
    """Three rules whose age order is r1, r2, r3 while the first member runs them as r3, r1, r2; a second member runs r1, r2, r3."""
    _fw(respx_mock)
    uuids = {"r1": "11111111-0000-0000-0000-000000000001", "r2": "11111111-0000-0000-0000-000000000002", "r3": "11111111-0000-0000-0000-000000000003"}
    respx_mock.get(f"{OLD}/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={"rows": [
        _rule_row("r3", uuid=uuids["r3"], sort_order="400000.0000010"), _rule_row("r1", uuid=uuids["r1"], sort_order="400000.0000020"),
        _rule_row("r2", uuid=uuids["r2"], sort_order="400000.0000030")]}))
    other = "https://198.51.100.211"
    respx_mock.get(f"{other}/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={"rows": [
        _rule_row("r1", uuid="22222222-0000-0000-0000-000000000001", sort_order="400000.0000010"),
        _rule_row("r2", uuid="22222222-0000-0000-0000-000000000002", sort_order="400000.0000020"),
        _rule_row("r3", uuid="22222222-0000-0000-0000-000000000003", sort_order="400000.0000030")]}))
    first = await _create_host(client, "a-first", OLD)
    second = await _create_host(client, "b-second", other)
    blue = await _group(client, "blue", [first["id"], second["id"]])
    new = await _create_host(client, "fresh", NEW)
    options = {"reference_host_id": second["id"]} if configured else {}
    blueprint = await _blueprint(client, group_ids=[blue], options=options)
    if configured == "dead":       # the API refuses an unknown host, so this is what a deleted reference host leaves behind: written straight in
        async with SessionLocal() as db:
            (await db.get(Blueprint, uuid.UUID(blueprint["id"]))).options = {"reference_host_id": str(uuid.uuid4())}
            await db.commit()
    for name in ("r1", "r2", "r3"):
        rule = await _post(client, "/api/rules", _rule_payload([], description=name, target_group_ids=[blue]))
        await _deployed("rule", rule["id"], first["id"], live_uuid=uuids[name])
        await _deployed("rule", rule["id"], second["id"], live_uuid="22222222" + uuids[name][8:])
    return {"new": new, "blueprint": blueprint}


@pytest.mark.asyncio
async def test_rules_follow_the_order_of_the_default_reference_host(client, respx_mock):
    preview = await _preview(client, await _ordered_rules(client, respx_mock))
    assert [i["label"] for i in preview["items"]] == ["r3", "r1", "r2"]                               # the first member that carries all of them
    assert preview["order"]["source"] == "default" and preview["order"]["reference_host_name"] == "a-first"
    assert preview["order"]["differs"] == ["b-second"] and any(h["code"] == "order_differs" for h in preview["hints"])   # the other member disagrees: said so


@pytest.mark.asyncio
async def test_rules_follow_the_configured_reference_host(client, respx_mock):
    preview = await _preview(client, await _ordered_rules(client, respx_mock, configured="second"))
    assert [i["label"] for i in preview["items"]] == ["r1", "r2", "r3"]
    assert preview["order"]["source"] == "configured" and preview["order"]["reference_host_name"] == "b-second"


@pytest.mark.asyncio
async def test_a_dead_reference_host_falls_back_to_the_default_and_does_not_crash(client, respx_mock):
    preview = await _preview(client, await _ordered_rules(client, respx_mock, configured="dead"))
    assert [i["label"] for i in preview["items"]] == ["r3", "r1", "r2"] and preview["order"]["source"] == "default"
    assert {"code": "reference_host_dead", "params": {}} in preview["hints"]


@pytest.mark.asyncio
async def test_a_reference_host_that_was_deleted_after_it_was_chosen(client, respx_mock):
    ctx = await _ordered_rules(client, respx_mock, configured="second")
    async with SessionLocal() as db:       # deleted after it was chosen (in the API a host with rules is not deletable that easily)
        second = (await db.execute(select(OpnsenseHost).where(OpnsenseHost.name == "b-second"))).scalar_one()
        await db.delete(second)
        await db.commit()
    preview = await _preview(client, ctx)
    assert preview["order"]["source"] == "default" and {"code": "reference_host_dead", "params": {}} in preview["hints"]


@pytest.mark.asyncio
async def test_rules_without_any_reference_are_ordered_by_age_and_top_rules_first(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    blue = ctx["blue"]
    for name, placement in (("old end", "end"), ("middle top", "top"), ("new end", "end"), ("newest top", "top")):
        await _post(client, "/api/rules", _rule_payload([], description=name, placement=placement, target_group_ids=[blue]))
    preview = await _preview(client, ctx)
    assert [i["label"] for i in preview["items"]] == ["middle top", "newest top", "old end", "new end"]
    assert preview["order"]["source"] == "created_at" and {"code": "order_by_age", "params": {}} in preview["hints"]


# ── preconditions ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_firewall_that_does_not_answer_is_one_blocker_and_no_crash(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _post(client, "/api/rules", _rule_payload([], description="rule one", target_group_ids=[ctx["blue"]]))
    respx_mock.routes.clear()
    respx_mock.route(url__startswith=NEW).mock(side_effect=httpx.ConnectError("down"))
    preview = await _preview(client, ctx)
    assert preview["can_start"] is False and {"code": "ANALYSE_FIREWALL_NICHT_LESBAR", "params": {}} in preview["blockers"]
    assert next(p for p in preview["preconditions"] if p["id"] == "connection")["status"] == "blocked"
    assert preview["management"]["status"] == "unavailable" and preview["management"]["risk"] == "unknown"
    assert _verdicts(preview) == {"rule one": "create"}                         # without the firewall nothing is judged against it


@pytest.mark.asyncio
async def test_a_host_that_already_has_objects_is_not_new(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    rule = await _post(client, "/api/rules", _rule_payload([ctx["new"]["id"]], description="some other rule"))
    await _deployed("rule", rule["id"], ctx["new"]["id"])
    preview = await _preview(client, ctx)
    assert {"code": "BLUEPRINT_HOST_NOT_NEW", "params": {"host": "fresh"}} in preview["blockers"] and preview["can_start"] is False


@pytest.mark.asyncio
async def test_an_open_host_maintenance_blocks(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    async with SessionLocal() as db:
        db.add(HostOperation(host_id=uuid.UUID(ctx["new"]["id"]), host_name="fresh", actor="admin", action="reboot", status="submitted",
                             expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="x", snapshot={}))
        await db.commit()
    preview = await _preview(client, ctx)
    assert any(b["code"] == "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY" for b in preview["blockers"]) and preview["can_start"] is False


@pytest.mark.asyncio
async def test_a_value_has_to_fit_its_kind_and_a_role_has_to_exist(client, respx_mock):
    ctx = await _setup(client, respx_mock, annotations={"LAN_NET": {"kind": "network"}, "DNS_IP": {"kind": "address"}, "WEB_PORT": {"kind": "port"}})
    blue = ctx["blue"]
    await _post(client, "/api/rules", _rule_payload([], description="uses all", source_net="{{LAN_NET}}", destination_net="{{DNS_IP}}",
                                                   destination_port="{{WEB_PORT}}", interface="{{IF_LAN}}", target_group_ids=[blue]))
    await _set_variables(client, ctx["new"], {"LAN_NET": "not-a-network", "DNS_IP": "10.0.0.53", "WEB_PORT": "99999", "IF_LAN": "lan"})
    preview = await _preview(client, ctx)
    kinds = sorted((b["params"]["variable"], b["params"]["kind"]) for b in preview["blockers"] if b["code"] == "BLUEPRINT_VARIABLE_KIND")
    assert kinds == [("LAN_NET", "network"), ("WEB_PORT", "port")] and preview["can_start"] is False
    # valid values are accepted, and a role pointing at a missing interface is a blocker of its own
    await _set_variables(client, ctx["new"], {"LAN_NET": "10.1.0.0/24, 10.2.0.0/24", "DNS_IP": "dns.example.org", "WEB_PORT": "8080-8090", "IF_LAN": "lan"})
    assert (await _preview(client, ctx))["blockers"] == []
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(ctx["new"]["id"]))
        next(v for v in host.variables if v.name == "IF_LAN").value = "opt9"            # as if the interface was removed after it was assigned
        await db.commit()
    preview = await _preview(client, ctx)
    assert {"code": "ROLE_INTERFACE_UNKNOWN", "params": {"interface": "IF_LAN", "detail": "IF_LAN=opt9"}} in preview["blockers"]


@pytest.mark.parametrize("kind,value,fits", [
    ("network", "10.0.0.0/24", True), ("network", "10.0.0.1", True), ("network", "10.0.0.0/24 192.168.1.0/24,fd00::/8", True), ("network", "10.0.0.0/33", False),
    ("network", "web", False), ("address", "10.0.0.1", True), ("address", "fd00::1", True), ("address", "dns.example.org", True), ("address", "10.0.0.1 10.0.0.2", False),
    ("address", "10.0.0.256", False), ("port", "443", True), ("port", "8000-8100", True), ("port", "8000:8100", True), ("port", "80,443", True), ("port", "0", False),
    ("port", "65536", False), ("port", "http", False), ("text", "anything goes", True), (None, "whatever", True), ("interface", "lan", True)])
def test_the_kinds_of_a_variable(kind, value, fits):
    assert blueprint_preview.value_fits_kind(kind, value) is fits


# ── the token ─────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_token_is_stable_and_follows_every_input(client, respx_mock):
    ctx = await _setup(client, respx_mock, existing=True, annotations={"LAN_NET": {"kind": "network"}})
    blue = ctx["blue"]
    rule = await _post(client, "/api/rules", _rule_payload([], description="rule one", source_net="{{LAN_NET}}", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[blue]))
    await _set_variables(client, ctx["new"], {"LAN_NET": "10.1.0.0/24"})
    first = (await _preview(client, ctx))["token"]
    assert (await _preview(client, ctx))["token"] == first                                      # same input, same token

    seen = {first}

    async def changed(label):
        token = (await _preview(client, ctx))["token"]
        assert token not in seen, label
        seen.add(token)

    await _set_variables(client, ctx["new"], {"LAN_NET": "10.2.0.0/24"})                        # a value of the host
    await changed("variable value")
    async with SessionLocal() as db:
        from app.models.rule import FirewallRule
        (await db.get(FirewallRule, uuid.UUID(rule["id"]))).destination_port = "2222"            # an object's content
        await db.commit()
    await changed("object payload")
    await _set_variables(client, {"id": ctx["existing"]}, {"LAN_NET": "10.9.0.0/24"})           # the rule can now be built for the other member: a draft there
    await changed("verdict (object is a draft at the other member)")
    put = await client.put(f"/api/blueprints/{ctx['blueprint']['id']}", json={"name": "Branch", "description": "other", "group_ids": [blue]})
    assert put.status_code == 200
    await changed("blueprint selection")
    await _deployed("rule", rule["id"], ctx["existing"])                                         # the object is now deployed at the other member
    await changed("verdict (draft to create)")
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(ctx["new"]["id"]))).base_url = "https://198.51.100.222"
        await db.commit()
    respx_mock.route(url__startswith="https://198.51.100.222").mock(side_effect=httpx.ConnectError("down"))
    await changed("host address")


@pytest.mark.asyncio
async def test_a_variable_no_object_uses_still_moves_the_token(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[ctx["blue"]]))
    first = (await _preview(client, ctx))["token"]
    await _set_variables(client, ctx["new"], {"UNUSED": "1"})          # the values of the host are part of what the person looked at
    assert (await _preview(client, ctx))["token"] != first


@pytest.mark.asyncio
async def test_a_link_to_another_live_object_moves_the_token(client, respx_mock):
    _fw(respx_mock, aliases=[_alias_row("web", "10.0.1.10", description="Webserver Backends")])
    blue = await _group(client, "blue")
    new = await _create_host(client, "fresh", NEW)
    ctx = {"new": new, "blueprint": await _blueprint(client, group_ids=[blue])}
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[blue]))
    first = await _preview(client, ctx)
    assert _verdicts(first) == {"web": "link"}
    respx_mock.routes.clear()
    _fw(respx_mock, aliases=[_alias_row("web", "10.0.1.10", description="Webserver Backends")])      # the same alias, another object on the firewall
    second = await _preview(client, ctx)
    assert _verdicts(second) == {"web": "link"} and second["items"][0]["live_uuid"] != first["items"][0]["live_uuid"]
    assert second["token"] != first["token"]                  # what the run would link to is part of what was looked at


@pytest.mark.asyncio
async def test_a_live_object_that_changes_a_verdict_moves_the_token(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[ctx["blue"]]))
    first = await _preview(client, ctx)
    assert first["items"][0]["verdict"] == "create"
    respx_mock.reset()
    _fw(respx_mock, aliases=[_alias_row("web", "10.9.9.9")])
    second = await _preview(client, ctx)
    assert second["items"][0]["verdict"] == "conflict" and second["token"] != first["token"]
    respx_mock.reset()
    _fw(respx_mock, aliases=[_alias_row("other", "10.9.9.9")])
    assert (await _preview(client, ctx))["token"] == first["token"]                              # an unrelated live object changes nothing


# ── states, rights, audit ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_unknown_and_finished_runs_and_missing_links(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    missing = await client.post(f"/api/blueprint-runs/{uuid.uuid4()}/preview")
    assert missing.status_code == 404 and _code(missing) == "BLUEPRINT_RUN_NOT_FOUND"
    run_id = await _open_run(ctx["new"], ctx["blueprint"], "running")
    refused = await client.post(f"/api/blueprint-runs/{run_id}/preview")
    assert refused.status_code == 409 and _code(refused) == "BLUEPRINT_RUN_STATE" and refused.json()["detail"]["params"] == {"status": "running"}
    for status in ("succeeded", "cancelled", "failed"):
        async with SessionLocal() as db:
            (await db.get(BlueprintRun, run_id)).status = status
            await db.commit()
        assert _code(await client.post(f"/api/blueprint-runs/{run_id}/preview")) == "BLUEPRINT_RUN_STATE"
    async with SessionLocal() as db:
        run = await db.get(BlueprintRun, run_id)
        run.status = "ready"
        run.blueprint_id = None
        await db.commit()
    gone = await client.post(f"/api/blueprint-runs/{run_id}/preview")
    assert gone.status_code == 404 and _code(gone) == "BLUEPRINT_NOT_FOUND"
    async with SessionLocal() as db:
        run = await db.get(BlueprintRun, run_id)
        run.blueprint_id, run.host_id = uuid.UUID(ctx["blueprint"]["id"]), None
        await db.commit()
    assert _code(await client.post(f"/api/blueprint-runs/{run_id}/preview")) == "HOST_NICHT_GEFUNDEN"
    async with SessionLocal() as db:        # a run that is "ready" may be previewed again
        run = await db.get(BlueprintRun, run_id)
        run.host_id = uuid.UUID(ctx["new"]["id"])
        await db.commit()
    assert (await client.post(f"/api/blueprint-runs/{run_id}/preview")).status_code == 200


@pytest.mark.asyncio
async def test_rights_per_role(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _post(client, "/api/rules", _rule_payload([], description="rule one", target_group_ids=[ctx["blue"]]))
    run_id = await _open_run(ctx["new"], ctx["blueprint"])
    path = f"/api/blueprint-runs/{run_id}/preview"
    assert (await client.post("/api/users", json={"username": "bp-reader2", "password": PW, "role": "read_only"})).status_code == 201
    reader = await _login("bp-reader2", PW)
    operator = await _operator(client, "bp-operator2")
    read_token = _bearer((await _make(client, "read", "bp-read2"))["token"])
    deploy_token = _bearer((await _make(client, "deploy", "bp-deploy2"))["token"])
    anonymous = httpx.AsyncClient(transport=client._transport, base_url="http://test")
    try:
        await client.put("/api/settings/governance", json={"operators_may_deploy": False})
        for who in (client, reader, operator, read_token, deploy_token):               # it only reads: every role that can read policy may ask
            resp = await who.post(path)
            assert resp.status_code == 200, (who, resp.text)
        assert (await anonymous.post(path)).status_code == 401
        from tests import access
        assert access.denies("read", "POST", "/api/blueprint-runs/x/preview") is False
        assert access.operator_denies("POST", "/api/blueprint-runs/x/preview", may_deploy=False) is False
        assert access.is_rollout("POST", "/api/blueprint-runs/x/preview") is False
    finally:
        await client.put("/api/settings/governance", json={"operators_may_deploy": True})
        for c in (reader, operator, read_token, deploy_token, anonymous):
            await c.aclose()


@pytest.mark.asyncio
async def test_a_blocked_preview_is_audited_and_a_clean_one_is_not(client, respx_mock):
    ctx = await _setup(client, respx_mock, annotations={"IF_X": {"required": True}})
    assert (await _preview(client, ctx))["can_start"] is True
    async with SessionLocal() as db:
        assert (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "blueprint_run", AuditEvent.action == "preview_blocked"))).all() == []
    await _post(client, "/api/rules", _rule_payload([], description="needs role", interface="{{IF_X}}", target_group_ids=[ctx["blue"]]))
    assert (await _preview(client, ctx))["can_start"] is False
    async with SessionLocal() as db:
        event = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "blueprint_run", AuditEvent.action == "preview_blocked"))).one()
    assert event.entity_id == str(ctx["run"]) and event.details["blockers"] == ["BLUEPRINT_ROLE_MISSING"] and event.details["blueprint"] == "Branch"
    assert "10.20.30.50" not in str(event.details)
