"""R20 WP3: the run of a new firewall's set-up (docs/DESIGN-BLUEPRINT.md sections 10 to 14).

The firewall is a stateful mock (``World``): it answers every read the preview and the run make, it takes writes (and shows what was written
on the next read) and it keeps every call, so a test can say "nothing was written" or "this was written first". Nothing real is touched.
"""
import copy
import json
import uuid
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app import runtime_settings
from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.audit import AuditEvent
from app.models.blueprint import BlueprintRun, BlueprintRunItem
from app.models.host import OpnsenseHost
from app.models.policy import DeviceGroup
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.services import (alias_deploy_service, approval_gate, checked_deploy, backup_store, blueprint_run_service, management_guard, opnsense_client, rollout_health,
                          rule_management_guard_service)
from app.services.rule_analysis import context as ctx_mod
from tests import approval_flow_support, approval_support
from tests.test_aliases import _alias_payload
from tests.test_api_tokens import _bearer, _login, _make
from tests.test_blueprint_preview import ADMIN_PC, NEW, OLD, PW, _alias_row, _deployed, _fw, _rule_row
from tests.test_blueprints import _blueprint, _code, _group, _hgroup, _post
from tests.test_one_to_one import _nat_payload as _o2o_payload
from tests.test_outbound_nat import _nat_payload as _onat_payload
from tests.test_policy_hierarchy import _hrule_payload
from tests.test_port_forward import _pf_payload
from tests.test_operator_role import _operator
from tests.test_rule_analysis import FIXTURE
from tests.test_rules import _create_host, _rule_payload

RUNS = "/api/blueprint-runs"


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


# ── the firewall ─────────────────────────────────────────────────────────────────────────────────────────────────

class World:
    """A new firewall that holds what was written to it. ``calls``: (method, path, body) in order."""

    def __init__(self, respx_mock, base=NEW, *, add_status=200, backup_ok=True):
        self.base, self.calls, self.add_status, self.backup_ok, self.counter = base, [], add_status, backup_ok, 0
        self.rules, self.aliases, self.forwards, self.binat, self.snat = [], [], [], [], []
        respx_mock.route(url__startswith=base).mock(side_effect=self.answer)

    # what was written
    def writes(self):
        return [c for c in self.calls if c[0] == "POST" and not c[1].endswith("findReferences")]

    def paths(self):
        return [c[1].split("/api/", 1)[1] for c in self.writes()]

    def adds(self, kind="addItem"):
        return [c for c in self.writes() if c[1].endswith(kind) or "/add" in c[1]]

    def deletes(self):
        return [c for c in self.writes() if "/del" in c[1]]

    def answer(self, request):
        path, method = request.url.path, request.method
        body = request.content.decode() if request.content else ""
        parsed = json.loads(body) if body.startswith(("{", "[")) else body
        self.calls.append((method, path, parsed))
        if method == "GET":
            return self._read(path)
        return self._write(path, parsed)

    def _read(self, path):
        if path.endswith("get_vip_status"):
            return httpx.Response(200, json={"rows": []})
        if path.endswith("core/firmware/info"):
            return httpx.Response(200, json={"product_version": "26.7"})
        if "core/backup/download" in path:
            return httpx.Response(200, content=b"<opnsense/>") if self.backup_ok else httpx.Response(500, json={"message": "no backup"})
        if path.endswith("filter/getRule"):
            return httpx.Response(200, json={"rule": {"interface": {k: {"value": v, "selected": 0} for k, v in {"lan": "LAN", "wan": "WAN", "opt1": "OPT1"}.items()}}})
        if path.endswith("filter/searchRule"):
            return httpx.Response(200, json={**FIXTURE["rules"], "rows": [*copy.deepcopy(FIXTURE["rules"]["rows"]), *self.rules]})
        if path.endswith("pf_statistics/rules"):
            return httpx.Response(200, json=FIXTURE["pf"])
        if path.endswith("interfacesInfo"):
            return httpx.Response(200, json=FIXTURE["interfaces"])
        if path.endswith("group/searchItem"):
            return httpx.Response(200, json=FIXTURE["groups"])
        if path.endswith("alias/searchItem"):
            system = [{**r, "uuid": r["name"]} for r in FIXTURE["aliases"]["rows"]]
            return httpx.Response(200, json={"rows": [*system, *self.aliases]})
        if path.endswith("d_nat/searchRule"):
            return httpx.Response(200, json={"rows": self.forwards})
        if path.endswith("one_to_one/searchRule"):
            return httpx.Response(200, json={"rows": self.binat})
        if path.endswith("source_nat/searchRule"):
            return httpx.Response(200, json={"rows": self.snat})
        if path.endswith("source_nat/get"):
            return httpx.Response(200, json={"filter": {"general": {"snat_mode": {"hybrid": {"selected": 1}}}}})
        return httpx.Response(200, json={"rows": [], "total": 0})

    def _write(self, path, body):
        if path.endswith("findReferences"):
            return httpx.Response(200, json={"status": "ok", "matches": []})
        if "/add" in path:
            if self.add_status == 0:         # a clean refusal: the firewall says no and did nothing
                return httpx.Response(200, json={"result": "failed", "validations": {"alias.name": "not allowed"}})
            if self.add_status != 200:       # an error half way: whether the firewall did it is unclear
                return httpx.Response(self.add_status, json={"result": "failed", "message": "refused by the firewall"})
            self.counter += 1
            new = f"fw-uuid-{self.counter}"
            self._store(path, new, body)
            return httpx.Response(200, json={"result": "saved", "uuid": new})
        if "/del" in path:
            gone = path.rsplit("/", 1)[1]
            for rows in (self.rules, self.aliases, self.forwards, self.binat, self.snat):
                rows[:] = [r for r in rows if r["uuid"] != gone]
            return httpx.Response(200, json={"result": "deleted"})
        if path.endswith(("/apply", "/reconfigure")):
            return httpx.Response(200, json={"status": "ok"})
        if "/moveRuleBefore/" in path:              # as OPNsense answers it ({"status": "ok"}), and the rule does move
            selected, target = path.rsplit("/", 2)[1:]
            anchor = next(r for r in [*FIXTURE["rules"]["rows"], *self.rules] if r["uuid"] == target)
            moved = next(r for r in self.rules if r["uuid"] == selected)
            moved.update(prio_group=anchor.get("prio_group"), sort_order=str(float(anchor["sort_order"]) - 0.0001))
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(200, json={"result": "saved"})

    def _store(self, path, new, body):
        fields = next(iter(body.values())) if isinstance(body, dict) and body else {}
        if path.endswith("alias/addItem"):
            self.aliases.append({"uuid": new, "name": fields.get("name"), "type": fields.get("type", "host"), "content": fields.get("content", ""),
                                 "description": fields.get("description", ""), "enabled": "1"})
        elif path.endswith("filter/addRule"):
            self.rules.append(_rule_row(fields.get("description", ""), uuid=new, source_net=fields.get("source_net", "any"),
                                        destination_net=fields.get("destination_net", "any")))
        elif path.endswith("d_nat/addRule"):
            self.forwards.append({"uuid": new, "descr": fields.get("descr", ""), **fields})
        elif path.endswith("one_to_one/addRule"):
            self.binat.append({"uuid": new, **fields})
        elif path.endswith("source_nat/addRule"):
            self.snat.append({"uuid": new, **fields})


# ── a small blueprint and helpers ────────────────────────────────────────────────────────────────────────────────

async def _setup(client, respx_mock, *, rule=True, alias=True, extra_aliases=0, blueprint_name="Branch", **world):
    """The new firewall "fresh" (no member of anything), a group "blue", a blueprint over it, an alias "web" and a rule that names it."""
    firewall = World(respx_mock, **world)
    blue = await _group(client, "blue")
    new = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, blueprint_name, group_ids=[blue])
    ids, stamp = {}, None
    if alias:
        made = await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[blue]))
        ids["alias"], stamp = made["id"], made["updated_at"]
    for n in range(extra_aliases):
        await _post(client, "/api/aliases", _alias_payload([], name=f"extra{n}", content=f"10.0.2.{n + 1}", target_group_ids=[blue]))
    if rule:
        ids["rule"] = (await _post(client, "/api/rules", _rule_payload([], description="rule one", destination_net="web" if alias else "lan",
                                                                        target_group_ids=[blue])))["id"]
    return {"firewall": firewall, "blue": blue, "new": new, "blueprint": blueprint, "ids": ids, "alias_stamp": stamp if alias else None}


async def _prove_elsewhere(client, respx_mock, ctx, *, status="success"):
    """Another firewall "existing" that is a member of the group and has every object of the blueprint deployed as it is now (R18: the proof
    that a second person has seen the objects where they are live)."""
    _fw(respx_mock, OLD)
    old = await _create_host(client, "existing", OLD)
    assert (await client.put(f"/api/groups/{ctx['blue']}", json={"name": "blue", "host_ids": [old["id"]]})).status_code == 200
    for kind, object_id in ctx["ids"].items():
        await _deployed(kind, object_id, old["id"], status=status)
    return old


async def _edit_alias(client, ctx, content):
    resp = await client.put(f"/api/aliases/{ctx['ids']['alias']}", json={**_alias_payload([], name="web", content=content, target_group_ids=[ctx["blue"]]),
                                                                      "expected_updated_at": ctx["alias_stamp"]})
    assert resp.status_code == 200, resp.text


async def _create(client, ctx, status=201):
    resp = await client.post(RUNS, json={"host_id": ctx["new"]["id"], "blueprint_id": ctx["blueprint"]["id"]})
    assert resp.status_code == status, resp.text
    if status == 201:
        ctx["run"] = resp.json()["id"]
    return resp


async def _preview(client, ctx):
    resp = await client.post(f"{RUNS}/{ctx['run']}/preview")
    assert resp.status_code == 200, resp.text
    ctx["token"] = resp.json()["token"]
    return resp.json()


async def _start(client, ctx, status=200, **body):
    payload = {"preview_token": ctx.get("token"), "acknowledge_management_risk": False, "confirm_name": "", "comment": "", **body}
    resp = await client.post(f"{RUNS}/{ctx['run']}/start", json=payload)
    assert resp.status_code == status, resp.text
    return resp


async def _ready(client, respx_mock, **kw):
    """A run that is started: created, previewed, started."""
    ctx = await _setup(client, respx_mock, **kw)
    await _create(client, ctx)
    await _preview(client, ctx)
    await _start(client, ctx)
    return ctx


async def _step(client, ctx, what, status=200, **body):
    resp = await client.post(f"{RUNS}/{ctx['run']}/{what}", json=body or None)
    assert resp.status_code == status, resp.text
    return resp.json()


async def _get(client, ctx):
    resp = await client.get(f"{RUNS}/{ctx['run']}")
    assert resp.status_code == 200, resp.text
    return resp.json()


def _states(view):
    return {i["object_label"]: i["status"] for i in view["items"]}


async def _drive(client, ctx, limit=40):
    """advance / confirm / verify until the run ends (as the UI's wizard does it)."""
    for _ in range(limit):
        view = await _get(client, ctx)
        if view["status"] in ("succeeded", "failed", "cancelled"):
            return view
        step = {"running": "advance", "awaiting_confirm": "confirm", "verifying": "verify"}[view["status"]]
        after = await _step(client, ctx, step)
        if after["status"] == view["status"] == "verifying" and after["detail"]:
            return after
    raise AssertionError("the run does not end")


async def _db_run(ctx):
    async with SessionLocal() as db:
        return await db.get(BlueprintRun, uuid.UUID(ctx["run"]))


async def _members(ctx):
    async with SessionLocal() as db:
        group = await db.get(DeviceGroup, uuid.UUID(ctx["blue"]), populate_existing=True)
        await db.refresh(group, ["hosts"])
        return {str(h.id) for h in group.hosts}


# ── the whole run ────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_run_from_the_first_click_to_succeeded(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    firewall = ctx["firewall"]
    created = (await _create(client, ctx)).json()
    assert created["status"] == "draft" and created["items"] == [] and created["confirm_deadline"] is None and created["firewall_reachable"] is None
    preview = await _preview(client, ctx)
    assert preview["can_start"] is True and preview["management"]["risk"] != "blocks"
    assert firewall.writes() == [] and await _members(ctx) == set()                          # a preview writes and joins nothing

    started = (await _start(client, ctx, comment="first site")).json()
    assert started["status"] == "running" and started["started_by"] == "admin" and started["approval"] == {"mode": "not_required"}
    assert ctx["new"]["id"] in await _members(ctx)                                           # S0: the membership ...
    assert firewall.writes() == []                                                           # ... and still nothing written to the firewall
    assert any(c[1].endswith("core/backup/download/this") for c in firewall.calls)           # ... after the backup
    assert [i["status"] for i in started["items"]] == ["queued", "queued"]

    first = await _step(client, ctx, "advance")                                              # stage 1: the alias; the next object is stage 3
    assert first["status"] == "awaiting_confirm" and first["chunk"] == 1 and _states(first) == {"web": "pushed", "rule one": "queued"}
    assert firewall.paths() == ["firewall/alias/addItem", "firewall/alias/reconfigure"]
    watching = await _get(client, ctx)
    assert watching["confirm_deadline"] is not None and watching["firewall_reachable"] is True

    after_confirm = await _step(client, ctx, "confirm")
    assert after_confirm["status"] == "running" and _states(after_confirm) == {"web": "confirmed", "rule one": "queued"}
    second = await _step(client, ctx, "advance")
    assert second["status"] == "awaiting_confirm" and second["chunk"] == 2 and _states(second)["rule one"] == "pushed"
    last = await _step(client, ctx, "confirm")
    assert last["status"] == "verifying" and last["stage"] == 5 and set(_states(last).values()) == {"confirmed"}

    done = await _step(client, ctx, "verify")
    assert done["status"] == "succeeded" and done["finished_at"] and done["detail"] is None
    async with SessionLocal() as db:
        deployments = (await db.scalars(select(AliasDeployment))).all() + (await db.scalars(select(RuleDeployment))).all()
        assert {d.status for d in deployments} == {"success"}
        run = await db.get(BlueprintRun, uuid.UUID(ctx["run"]))
        assert run.snapshot["membership"] == {"groups_added": [ctx["blue"]], "hierarchy_set": False} and run.snapshot["comment"] == "first site"
        assert backup_store.list_snapshots(uuid.UUID(ctx["new"]["id"]))                       # the safety copy is kept
    assert (await client.get(RUNS)).json()[0]["id"] == ctx["run"] and "items" not in (await client.get(RUNS)).json()[0]


@pytest.mark.asyncio
async def test_a_stage_never_mixes_with_the_next_and_at_most_five_objects_per_call(client, respx_mock):
    ctx = await _ready(client, respx_mock, rule=False, extra_aliases=6)                    # seven aliases of stage 1
    first = await _step(client, ctx, "advance")
    assert sum(1 for i in first["items"] if i["status"] == "pushed") == blueprint_run_service.PER_CALL and first["status"] == "running"
    second = await _step(client, ctx, "advance")
    assert sum(1 for i in second["items"] if i["status"] == "pushed") == 7 and second["status"] == "awaiting_confirm" and second["chunk"] == 1
    assert (await _step(client, ctx, "confirm"))["status"] == "verifying"


@pytest.mark.asyncio
async def test_half_the_window_ends_a_section(client, respx_mock):
    ctx = await _ready(client, respx_mock, rule=False, extra_aliases=6)                    # seven objects of one stage
    first = await _step(client, ctx, "advance")
    assert sum(1 for i in first["items"] if i["status"] == "pushed") == blueprint_run_service.PER_CALL and first["status"] == "running"
    window = float(runtime_settings.value("deploy_confirm_window_seconds"))
    async with SessionLocal() as db:                                                         # the first push is older than half the window
        for item in (await db.scalars(select(BlueprintRunItem).where(BlueprintRunItem.run_id == uuid.UUID(ctx["run"]), BlueprintRunItem.status == "pushed"))).all():
            item.pushed_at = datetime.now(timezone.utc) - timedelta(seconds=window / 2 + 5)
        await db.commit()
    second = await _step(client, ctx, "advance")
    assert second["status"] == "awaiting_confirm" and sum(1 for i in second["items"] if i["status"] == "pushed") == 5    # the section is closed
    assert sum(1 for i in second["items"] if i["status"] == "queued") == 2
    await _step(client, ctx, "confirm")
    third = await _step(client, ctx, "advance")                                              # the rest is the next section
    assert third["chunk"] == 2 and sum(1 for i in third["items"] if i["status"] == "pushed") == 2


# ── S0: what stops a start, and that a stop writes nothing ───────────────────────────────────────────────────────

async def _nothing_happened(ctx, *, backup_asked=False, members=frozenset()):
    run = await _db_run(ctx)
    assert run.status == "draft" and run.preview_token is None and run.started_at is None
    assert ctx["firewall"].writes() == [] and await _members(ctx) == set(members)
    assert any(c[1].endswith("core/backup/download/this") for c in ctx["firewall"].calls) is backup_asked       # the backup only where it was tried
    async with SessionLocal() as db:
        assert (await db.scalars(select(BlueprintRunItem).where(BlueprintRunItem.run_id == run.id))).all() == []


@pytest.mark.asyncio
async def test_a_missing_variable_stops_the_start_and_nothing_is_written(client, respx_mock):
    ctx = await _setup(client, respx_mock, rule=False, alias=False)
    await _post(client, "/api/rules", _rule_payload([], description="needs net", source_net="{{LAN_NET}}", target_group_ids=[ctx["blue"]]))
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert preview["can_start"] is False
    refused = await _start(client, ctx, status=409)
    assert _code(refused) == "BLUEPRINT_VARIABLE_MISSING" and refused.json()["detail"]["params"]["variable"] == "LAN_NET"
    await _nothing_happened(ctx)


@pytest.mark.asyncio
async def test_a_stale_token_is_refused_and_so_is_a_changed_object(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    await _preview(client, ctx)
    wrong = await _start(client, {**ctx, "token": "0" * 64}, status=409)
    assert _code(wrong) == "BLUEPRINT_RUN_STALE"
    await _nothing_happened(ctx)

    await _edit_alias(client, ctx, "10.0.1.99")
    stale = await _start(client, ctx, status=409)                                          # the token of the old preview: the world changed since
    assert _code(stale) == "BLUEPRINT_RUN_STALE"
    await _nothing_happened(ctx)
    await _preview(client, ctx)                                                             # a new look, a new token: now it starts
    await _start(client, ctx)


@pytest.mark.asyncio
async def test_a_backup_that_fails_leaves_everything_as_it_was(client, respx_mock):
    ctx = await _setup(client, respx_mock, backup_ok=False)
    await _create(client, ctx)
    await _preview(client, ctx)
    refused = await _start(client, ctx, status=502)
    assert _code(refused) == "BLUEPRINT_BACKUP_FAILED" and refused.json()["detail"]["params"]["host"] == "fresh"
    await _nothing_happened(ctx, backup_asked=True)


@pytest.mark.asyncio
async def test_a_run_can_only_start_from_a_draft_and_only_once(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    again = await _start(client, ctx, status=409)
    assert _code(again) == "BLUEPRINT_RUN_STATE" and again.json()["detail"]["params"] == {"status": "running"}
    for what in ("confirm", "verify"):
        refused = await client.post(f"{RUNS}/{ctx['run']}/{what}")
        assert refused.status_code == 409 and _code(refused) == "BLUEPRINT_RUN_STATE", what
    ctx2 = await _setup_draft_only(client, respx_mock)
    for what in ("advance", "confirm", "verify"):
        refused = await client.post(f"{RUNS}/{ctx2['run']}/{what}")
        assert refused.status_code == 409 and _code(refused) == "BLUEPRINT_RUN_STATE", what


async def _setup_draft_only(client, respx_mock):
    firewall = World(respx_mock, "https://198.51.100.202")
    host = await _create_host(client, "draft-fw", "https://198.51.100.202")
    blueprint = await _blueprint(client, "Draft only")
    ctx = {"firewall": firewall, "new": host, "blueprint": blueprint}
    await _create(client, ctx)
    return ctx


@pytest.mark.asyncio
async def test_a_second_run_for_the_same_firewall_is_refused_and_a_firewall_with_objects_is_not_new(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    second = await _create(client, ctx, status=409)
    assert _code(second) == "BLUEPRINT_RUN_ACTIVE" and second.json()["detail"]["params"] == {"blueprint": "Branch"}
    await _step(client, ctx, "abort")                                                      # the first one ends: the next may begin
    await _create(client, ctx)
    async with SessionLocal() as db:                                                       # a firewall OPNexus already deploys to is not a new one
        alias = await db.get(FirewallAlias, uuid.UUID(ctx["ids"]["alias"]))
        db.add(AliasDeployment(alias_id=alias.id, host_id=uuid.UUID(ctx["new"]["id"]), status="success", opnsense_alias_uuid="x",
                               deployed_at=datetime.now(timezone.utc), last_payload={}))
        await db.commit()
    await _step(client, ctx, "abort")
    refused = await _create(client, ctx, status=409)
    assert _code(refused) == "BLUEPRINT_HOST_NOT_NEW"


@pytest.mark.asyncio
async def test_a_firewall_in_another_hierarchy_group_cannot_be_set_up_from_a_blueprint_with_one(client, respx_mock):
    firewall = World(respx_mock)
    root, other = await _hgroup(client, "root"), await _hgroup(client, "other")
    host = await _create_host(client, "fresh", NEW)
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(host["id"]))).policy_hierarchy_group_id = uuid.UUID(other)
        await db.commit()
    blueprint = await _blueprint(client, "Hier", hierarchy_group_id=root)
    ctx = {"firewall": firewall, "new": host, "blueprint": blueprint}
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert preview["can_start"] is False
    assert {"code": "BLUEPRINT_HIERARCHY_GROUP_TAKEN", "params": {"host": "fresh"}} in preview["blockers"]
    refused = await _start(client, ctx, status=409)
    assert _code(refused) == "BLUEPRINT_HIERARCHY_GROUP_TAKEN"
    assert firewall.writes() == []
    async with SessionLocal() as db:
        assert str((await db.get(OpnsenseHost, uuid.UUID(host["id"]))).policy_hierarchy_group_id) == other          # not moved


# ── the lock-out case ────────────────────────────────────────────────────────────────────────────────────────────

async def _lockout(client, respx_mock):
    ctx = await _setup(client, respx_mock, rule=False, alias=False)
    blue = ctx["blue"]
    await _post(client, "/api/aliases", _alias_payload([], name="ADMINS", type="host", content=ADMIN_PC, target_group_ids=[blue]))
    await _post(client, "/api/rules", _rule_payload([], description="block admins", action="block", protocol="any", source_net="ADMINS",
                                                    destination_net="any", destination_port="", placement="top", target_group_ids=[blue]))
    await _create(client, ctx)
    return ctx


@pytest.mark.asyncio
async def test_a_sure_lock_out_needs_the_tick_and_the_name_of_the_firewall(client, respx_mock):
    ctx = await _lockout(client, respx_mock)
    preview = await _preview(client, ctx)
    assert preview["management"]["risk"] == "blocks" and preview["can_start"] is True        # a finding is a decision, not a blocker

    without = await _start(client, ctx, status=409)
    assert _code(without) == "MANAGEMENT_PATH_AT_RISK"
    wrong_name = await _start(client, ctx, status=409, acknowledge_management_risk=True, confirm_name="fresh2")
    assert _code(wrong_name) == "BLUEPRINT_NAME_REQUIRED" and wrong_name.json()["detail"]["params"] == {"host": "fresh"}
    no_name = await _start(client, ctx, status=409, acknowledge_management_risk=True)
    assert _code(no_name) == "BLUEPRINT_NAME_REQUIRED"
    await _nothing_happened(ctx)

    started = (await _start(client, ctx, acknowledge_management_risk=True, confirm_name=" fresh ")).json()
    assert started["status"] == "running"
    run = await _db_run(ctx)
    assert run.management_ack and run.management_ack["findings"][0]["host"] == "fresh"
    async with SessionLocal() as db:
        starts = (await db.scalars(select(AuditEvent).where(AuditEvent.entity_id == ctx["run"], AuditEvent.kind == "blueprint_run", AuditEvent.action == "start", AuditEvent.status == "success"))).all()
        assert len(starts) == 1 and starts[0].details["management_ack"]                                 # what was acknowledged is in the audit entry


@pytest.mark.asyncio
async def test_the_acknowledged_lock_out_is_pushed_with_the_acknowledgement(client, respx_mock):
    ctx = await _lockout(client, respx_mock)
    await _preview(client, ctx)
    await _start(client, ctx, acknowledge_management_risk=True, confirm_name="fresh")
    view = await _drive(client, ctx)
    assert view["status"] == "succeeded"                                                    # every per-object check took the acknowledgement
    assert any(p.endswith("filter/addRule") for p in ctx["firewall"].paths())


async def _to_the_rule(client, ctx):
    """The alias goes through; the answer of the advance that tries the rule."""
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    return await _step(client, ctx, "advance")


@pytest.mark.asyncio
async def test_a_new_sure_finding_during_the_run_is_not_covered_by_the_start_acknowledgement(client, respx_mock):
    """The tick at the start covers the findings the person SAW. A sure finding of a later push (another one: who/port/interface differ) stops
    the run before that object is written, however long after the start it happens."""
    ctx = await _lockout(client, respx_mock)
    await _preview(client, ctx)
    await _start(client, ctx, acknowledge_management_risk=True, confirm_name="fresh")
    async with SessionLocal() as db:
        run = await db.get(BlueprintRun, uuid.UUID(ctx["run"]))
        run.management_ack = {"findings": [], "paths": [["fresh", "somebody-else", 9, "lan", None, None]]}      # not what the push finds
        await db.commit()
    view = await _to_the_rule(client, ctx)
    assert view["status"] == "running" and view["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert _states(view)["block admins"] == "failed"
    assert not any(p.endswith("filter/addRule") for p in ctx["firewall"].paths())              # nothing of the rule reached the firewall


@pytest.mark.asyncio
async def test_the_start_acknowledgement_does_not_cover_another_source(client, respx_mock):
    """1.48 review: same who, port and interface, but another management network is locked out than the one the person saw."""
    async def sources(value):
        assert (await client.put("/api/settings/governance", json={"cleanup_management_sources": [value]})).status_code == 200

    ctx = await _setup(client, respx_mock, rule=False, alias=False)
    await _post(client, "/api/aliases", _alias_payload([], name="ADMINS", type="host", content=f"{ADMIN_PC}\n10.20.30.51\n10.20.30.52",
                                                       target_group_ids=[ctx["blue"]]))
    await _post(client, "/api/rules", _rule_payload([], description="block admins", action="block", protocol="any", source_net="ADMINS",
                                                    destination_net="any", destination_port="", placement="top", target_group_ids=[ctx["blue"]]))
    await _create(client, ctx)
    await sources("10.20.30.51")
    await _preview(client, ctx)
    await _start(client, ctx, acknowledge_management_risk=True, confirm_name="fresh")
    stored = (await _db_run(ctx)).management_ack
    assert any("10.20.30.51" in key for key in stored["paths"]) and "10.20.30" not in str(stored["findings"])
    async with SessionLocal() as db:
        audit = (await db.scalars(select(AuditEvent).where(AuditEvent.entity_id == ctx["run"], AuditEvent.action == "start"))).all()
        assert "10.20.30" not in str([a.details for a in audit])          # management addresses stay out of the audit log
    await sources("10.20.30.52")
    view = await _to_the_rule(client, ctx)
    assert view["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK", view
    assert not any(p.endswith("filter/addRule") for p in ctx["firewall"].paths())


@pytest.mark.asyncio
async def test_without_any_acknowledgement_a_sure_finding_stops_the_push(client, respx_mock):
    ctx = await _lockout(client, respx_mock)
    await _preview(client, ctx)
    await _start(client, ctx, acknowledge_management_risk=True, confirm_name="fresh")
    async with SessionLocal() as db:
        run = await db.get(BlueprintRun, uuid.UUID(ctx["run"]))
        run.management_ack = None
        await db.commit()
    view = await _to_the_rule(client, ctx)
    assert view["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and not any(p.endswith("filter/addRule") for p in ctx["firewall"].paths())


@pytest.mark.asyncio
async def test_a_harmless_set_up_is_not_blocked_and_needs_no_acknowledgement(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert preview["management"]["risk"] in ("none", "unknown")
    started = (await _start(client, ctx)).json()                                            # no tick, no name
    assert started["status"] == "running"
    assert (await _drive(client, ctx))["status"] == "succeeded"


@pytest.mark.asyncio
async def test_a_doubtful_finding_is_only_a_hint(client, respx_mock, monkeypatch):
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    preview = await _preview(client, ctx)

    async def doubtful(*args, **kwargs):
        return {**preview["management"], "risk": "unknown"}
    monkeypatch.setattr(blueprint_run_service.blueprint_preview, "build_preview", _with_management(doubtful, blueprint_run_service.blueprint_preview.build_preview))
    started = (await _start(client, ctx)).json()
    assert started["status"] == "running"


def _with_management(management, original):
    async def build(db, run, blueprint, host, *, fresh=False):
        result = await original(db, run, blueprint, host, fresh=fresh)
        result["management"] = await management()
        return result
    return build


# ── the way back is never checked ────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_way_back_is_never_checked_against_the_management_path(client, respx_mock, monkeypatch):
    ctx = await _ready(client, respx_mock)
    pushed = await _step(client, ctx, "advance")
    assert _states(pushed)["web"] == "pushed"

    def refuse(*args, **kwargs):
        raise AssertionError("the way back asked the management check")
    monkeypatch.setattr(management_guard, "checked", refuse)
    monkeypatch.setattr(rule_management_guard_service, "check_removal", refuse)
    monkeypatch.setattr(rule_management_guard_service, "check_removals", refuse)
    monkeypatch.setattr(rule_management_guard_service, "check_bundle", refuse)
    gone = await _step(client, ctx, "abort", mode="keep")
    assert gone["status"] == "cancelled" and _states(gone) == {"web": "reverted", "rule one": "skipped"}
    assert any("/del" in p for p in ctx["firewall"].paths())                                  # it really went back off the firewall


# ── an object that changed, a window that ended, an object that failed ───────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_object_that_changed_after_the_preview_is_skipped_and_the_run_pauses(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    await _edit_alias(client, ctx, "10.0.1.99")
    paused = await _step(client, ctx, "advance")
    assert _states(paused)["web"] == "skipped" and paused["status"] == "running" and paused["detail"]["code"] == "BLUEPRINT_OBJECT_CHANGED"
    assert paused["detail"]["params"] == {"object": "web"}
    item = next(i for i in paused["items"] if i["object_label"] == "web")
    assert item["reason"]["code"] == "object_changed"
    assert ctx["firewall"].writes() == []                                                  # the changed object was not written
    async with SessionLocal() as db:
        assert (await db.scalars(select(AliasDeployment))).all() == []
    resumed = await _step(client, ctx, "advance")                                          # the person continues: the rest goes on
    assert resumed["detail"] is None and _states(resumed)["rule one"] == "pushed"
    assert (await _step(client, ctx, "confirm"))["status"] == "verifying"                  # skipped counts as resolved
    assert (await _step(client, ctx, "verify"))["status"] == "succeeded"


async def _sweep_all():
    from app.services import rule_deploy_service
    async with SessionLocal() as db:
        await alias_deploy_service.sweep_expired_alias_deployments(db)
    async with SessionLocal() as db:
        await rule_deploy_service.sweep_expired_deployments(db)


async def _expire(model):
    async with SessionLocal() as db:
        for dep in (await db.scalars(select(model))).all():
            dep.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=5)
        await db.commit()


@pytest.mark.asyncio
async def test_a_window_that_ends_pauses_the_run_and_the_next_advance_pushes_again(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    await _expire(AliasDeployment)
    before = await _get(client, ctx)                                                       # due, not yet taken back by the sweeper
    assert before["detail"]["code"] == "BLUEPRINT_WINDOW_EXPIRED" and _states(before)["web"] == "pushed"
    await _sweep_all()
    after = await _get(client, ctx)
    assert after["status"] == "running" and _states(after)["web"] == "reverted" and after["detail"]["code"] == "BLUEPRINT_WINDOW_EXPIRED"
    assert next(i for i in after["items"] if i["object_label"] == "web")["reason"]["code"] == "window_expired"
    assert ctx["firewall"].aliases == []                                                   # the firewall took it back

    again = await _step(client, ctx, "advance")                                            # the person continues
    assert _states(again)["web"] == "pushed" and again["detail"] is None and len(ctx["firewall"].aliases) == 1
    done = await _drive(client, ctx)
    assert done["status"] == "succeeded"


@pytest.mark.asyncio
async def test_confirming_after_the_window_does_not_lose_the_run(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    await _expire(AliasDeployment)
    await _sweep_all()
    answer = await _step(client, ctx, "confirm")                                         # nothing is left to confirm: the run pauses, it is not lost
    assert answer["status"] == "running" and answer["detail"]["code"] == "BLUEPRINT_WINDOW_EXPIRED" and _states(answer)["web"] == "reverted"
    assert (await _step(client, ctx, "advance"))["detail"] is None


@pytest.mark.asyncio
async def test_a_push_whose_status_never_reached_the_item_is_taken_over(client, respx_mock, monkeypatch):
    """The process ended (or the answer was lost) between the push and the item's status: the next advance sees the open deployment and
    takes the object over as waiting instead of pushing again, getting "a deployment is open" and burning the object's second try."""
    ctx = await _ready(client, respx_mock)
    real = checked_deploy.deploy_checked

    async def push_then_crash(*args, **kwargs):
        await real(*args, **kwargs)
        raise RuntimeError("the process ended")
    monkeypatch.setattr(checked_deploy, "deploy_checked", push_then_crash)
    crashed = await _step(client, ctx, "advance")
    assert _states(crashed)["web"] == "failed" and len(ctx["firewall"].aliases) == 1
    monkeypatch.setattr(checked_deploy, "deploy_checked", real)
    after = await _step(client, ctx, "advance")
    assert after["status"] == "awaiting_confirm" and _states(after)["web"] == "pushed" and len(ctx["firewall"].aliases) == 1
    item = next(i for i in after["items"] if i["object_label"] == "web")
    assert item["reason"] is None and item["chunk"] == 1
    assert (await _drive(client, ctx))["status"] == "succeeded"


@pytest.mark.asyncio
async def test_a_failed_item_whose_deployment_was_confirmed_meanwhile_counts_as_confirmed(client, respx_mock, monkeypatch):
    ctx = await _ready(client, respx_mock)
    real = checked_deploy.deploy_checked

    async def push_then_crash(*args, **kwargs):
        await real(*args, **kwargs)
        raise RuntimeError("the process ended")
    monkeypatch.setattr(checked_deploy, "deploy_checked", push_then_crash)
    assert _states(await _step(client, ctx, "advance"))["web"] == "failed"
    monkeypatch.setattr(checked_deploy, "deploy_checked", real)
    assert (await client.post(f"/api/aliases/{ctx['ids']['alias']}/confirm")).status_code == 200      # somebody confirmed it by the normal route
    after = await _step(client, ctx, "advance")
    assert _states(after)["web"] == "confirmed" and len(ctx["firewall"].aliases) == 1                 # not pushed a second time
    assert (await _drive(client, ctx))["status"] == "succeeded"


@pytest.mark.asyncio
async def test_a_queued_item_with_an_open_deployment_is_taken_over(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    async with SessionLocal() as db:
        item = (await db.scalars(select(BlueprintRunItem).where(BlueprintRunItem.object_label == "web"))).one()
        item.status, item.pushed_at, item.chunk = "queued", None, 0
        run = await db.get(BlueprintRun, uuid.UUID(ctx["run"]))
        run.status = "running"                                                                   # the state the crash left: the advance never got to set the next one
        await db.commit()
    after = await _step(client, ctx, "advance")
    assert _states(after)["web"] == "pushed" and len(ctx["firewall"].aliases) == 1 and after["status"] == "awaiting_confirm"
    async with SessionLocal() as db:
        status = (await db.scalars(select(AliasDeployment))).one().status
    assert status == "pending"


@pytest.mark.asyncio
async def test_a_firewall_that_refuses_an_object_fails_it_once_retries_once_and_then_waits_for_the_person(client, respx_mock):
    ctx = await _ready(client, respx_mock, add_status=0)
    failed = await _step(client, ctx, "advance")
    assert _states(failed)["web"] == "failed" and failed["detail"]["code"] == "BLUEPRINT_ITEM_FAILED" and failed["detail"]["params"]["object"] == "web"
    assert next(i for i in failed["items"] if i["object_label"] == "web")["reason"]["code"] == "push_failed"
    second = await _step(client, ctx, "advance")                                          # the one retry
    assert _states(second)["web"] == "failed" and next(i for i in second["items"] if i["object_label"] == "web")["reason"]["retried"] is True
    third = await _step(client, ctx, "advance")                                           # no third try: the person decides
    assert _states(third)["web"] == "failed" and third["status"] == "running" and len([c for c in ctx["firewall"].calls if c[1].endswith("alias/addItem")]) == 2
    assert _states(third)["rule one"] == "queued" and third["detail"]["code"] == "BLUEPRINT_ITEM_FAILED"       # nothing builds on what is not there
    assert not any(c[1].endswith("filter/addRule") for c in ctx["firewall"].calls)
    ended = await _step(client, ctx, "abort")
    assert ended["status"] == "cancelled" and _states(ended)["rule one"] == "skipped"


@pytest.mark.asyncio
async def test_an_unclear_outcome_is_never_pushed_again_by_the_run(client, respx_mock):
    ctx = await _ready(client, respx_mock, add_status=500)                                 # the firewall may or may not have done it
    failed = await _step(client, ctx, "advance")
    web = next(i for i in failed["items"] if i["object_label"] == "web")
    assert web["status"] == "failed" and web["reason"]["params"]["state"] == "revert_failed" and "retried" not in web["reason"]
    for _ in range(2):
        again = await _step(client, ctx, "advance")
        assert _states(again)["web"] == "failed" and "retried" not in next(i for i in again["items"] if i["object_label"] == "web")["reason"]
    assert len([c for c in ctx["firewall"].calls if c[1].endswith("alias/addItem")]) == 1      # one attempt, however often the person continues


# ── verify ───────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_probe_that_fails_keeps_the_run_in_verifying(client, respx_mock, monkeypatch):
    ctx = await _ready(client, respx_mock)
    async with SessionLocal() as db:
        run = await db.get(BlueprintRun, uuid.UUID(ctx["run"]))
        run.snapshot = {**run.snapshot, "probes": [{"type": "ping", "target": "10.0.0.1"}]}
        await db.commit()
    for _ in range(4):
        view = await _get(client, ctx)
        if view["status"] == "verifying":
            break
        await _step(client, ctx, {"running": "advance", "awaiting_confirm": "confirm"}[view["status"]])

    async def failing(host, probes):
        return [{"key": "ping 10.0.0.1", "ok": False}]
    monkeypatch.setattr(rollout_health, "run_probes", failing)
    bad = await _step(client, ctx, "verify")
    assert bad["status"] == "verifying" and bad["detail"]["code"] == "BLUEPRINT_VERIFY_FAILED" and "probe ping 10.0.0.1" in bad["detail"]["params"]["failed"]

    async def passing(host, probes):
        return [{"key": "ping 10.0.0.1", "ok": True}]
    monkeypatch.setattr(rollout_health, "run_probes", passing)
    good = await _step(client, ctx, "verify")
    assert good["status"] == "succeeded" and good["detail"] is None


@pytest.mark.asyncio
async def test_verify_notices_an_object_that_is_not_on_the_firewall(client, respx_mock):
    ctx = await _ready(client, respx_mock, rule=False)
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    ctx["firewall"].aliases.clear()                                                        # somebody removed it by hand meanwhile
    bad = await _step(client, ctx, "verify")
    assert bad["status"] == "verifying" and "web: not_on_firewall" in bad["detail"]["params"]["failed"]


# ── abort ────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_abort_before_the_start_just_ends_the_draft(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    ended = await _step(client, ctx, "abort")
    assert ended["status"] == "cancelled" and ended["finished_at"]
    assert ctx["firewall"].writes() == [] and await _members(ctx) == set()
    assert not any(c[1].endswith("core/backup/download/this") for c in ctx["firewall"].calls)


@pytest.mark.asyncio
async def test_abort_keep_takes_back_what_waits_and_leaves_what_is_confirmed(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    await _step(client, ctx, "advance")                                                    # the rule waits for its confirmation
    ended = await _step(client, ctx, "abort", mode="keep")
    assert ended["status"] == "cancelled" and _states(ended) == {"web": "confirmed", "rule one": "reverted"}
    assert [a["name"] for a in ctx["firewall"].aliases] == ["web"] and ctx["firewall"].rules == []
    assert ctx["new"]["id"] in await _members(ctx)                                         # the membership stays: it is what the person keeps
    again = await client.post(f"{RUNS}/{ctx['run']}/abort")
    assert again.status_code == 409 and _code(again) == "BLUEPRINT_RUN_STATE"


@pytest.mark.asyncio
async def test_abort_keep_leaves_what_somebody_confirmed_by_the_normal_route(client, respx_mock):
    """The run still lists the object as waiting, but the deployment is confirmed: ``keep`` must not take it back off the firewall."""
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    assert (await client.post(f"/api/aliases/{ctx['ids']['alias']}/confirm")).status_code == 200
    ended = await _step(client, ctx, "abort", mode="keep")
    assert ended["status"] == "cancelled" and _states(ended)["web"] == "confirmed"
    assert [a["name"] for a in ctx["firewall"].aliases] == ["web"] and ctx["firewall"].deletes() == []


@pytest.mark.asyncio
async def test_abort_keep_leaves_a_confirmation_that_lands_after_the_look(client, respx_mock, monkeypatch):
    """The confirmation arrives between the abort's first look at the objects and the moment it would take one back: the object is looked at
    again under the lock, right before its turn."""
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    assert (await client.post(f"/api/aliases/{ctx['ids']['alias']}/confirm")).status_code == 200

    async def no_look(*args, **kwargs):
        return False
    monkeypatch.setattr(blueprint_run_service, "_settle", no_look)           # the first look sees the object as still waiting
    ended = await _step(client, ctx, "abort", mode="keep")
    assert ended["status"] == "cancelled" and _states(ended)["web"] == "confirmed"
    assert [a["name"] for a in ctx["firewall"].aliases] == ["web"] and ctx["firewall"].deletes() == []


@pytest.mark.asyncio
async def test_abort_remove_asks_for_a_rule_somebody_confirmed_by_the_normal_route(client, respx_mock, monkeypatch):
    """The run still lists the rule as waiting; removing it later would be a delete nobody asked the management check about."""
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    await _step(client, ctx, "advance")
    assert (await client.post(f"/api/rules/{ctx['ids']['rule']}/confirm")).status_code == 200
    asked = []

    async def check(db, rules, host, **kwargs):
        asked.append([r.description for r in rules])
        return {"hosts": [{"host_name": "fresh", "risk": "blocks", "findings": [{"sure": True, "verdict": "block", "who": "opnexus"}]}]}
    monkeypatch.setattr(rule_management_guard_service, "check_removals", check)
    refused = await client.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove"})
    assert refused.status_code == 409 and _code(refused) == "MANAGEMENT_PATH_AT_RISK" and asked == [["rule one"]]
    assert ctx["firewall"].deletes() == []


@pytest.mark.asyncio
async def test_abort_does_not_take_back_what_the_sweeper_took_back_meanwhile(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    await _expire(AliasDeployment)
    await _sweep_all()
    deleted = len(ctx["firewall"].deletes())
    ended = await _step(client, ctx, "abort", mode="keep")
    assert ended["status"] == "cancelled" and _states(ended)["web"] == "reverted" and len(ctx["firewall"].deletes()) == deleted


@pytest.mark.asyncio
async def test_abort_remove_asks_the_management_check_once_for_all_rules(client, respx_mock, monkeypatch):
    ctx = await _setup(client, respx_mock)
    await _post(client, "/api/rules", _rule_payload([], description="rule two", destination_net="web", target_group_ids=[ctx["blue"]]))
    await _create(client, ctx)
    await _preview(client, ctx)
    await _start(client, ctx)
    for _ in range(2):
        await _step(client, ctx, "advance")
        await _step(client, ctx, "confirm")
    asked = []

    async def check(db, rules, host, **kwargs):
        asked.append(sorted(r.description for r in rules))
        return {"hosts": [{"host_name": "fresh", "risk": "blocks", "findings": [{"sure": True, "verdict": "block", "who": "opnexus"}]}]}

    def never(*args, **kwargs):
        raise AssertionError("one rule at a time")
    monkeypatch.setattr(rule_management_guard_service, "check_removals", check)
    monkeypatch.setattr(rule_management_guard_service, "check_removal", never)
    refused = await client.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove"})
    assert refused.status_code == 409 and _code(refused) == "MANAGEMENT_PATH_AT_RISK"
    assert asked == [["rule one", "rule two"]] and ctx["firewall"].deletes() == []


@pytest.mark.asyncio
async def test_two_rules_that_cover_for_each_other_are_one_question_when_both_go(monkeypatch):
    seen = []

    async def assess(db, host, build, fresh=False):
        rows = [{"uuid": "a"}, {"uuid": "b"}, {"uuid": "c"}]
        scenario = build(ctx_mod.Context(rows=rows, pf=None, interfaces={}, groups=None, aliases={}, port_forwards=None))
        seen.append(([r["uuid"] for r in scenario.before.rows], [r["uuid"] for r in scenario.after.rows]))
        return management_guard.new_result(host)
    monkeypatch.setattr(management_guard, "assess", assess)
    host = SimpleNamespace(id=uuid.uuid4(), name="h")

    def rule(live):
        return SimpleNamespace(deployments=[SimpleNamespace(host_id=host.id, opnsense_rule_uuid=live)])
    await rule_management_guard_service.check_removals(None, [rule("a"), rule("B")], host)
    assert seen == [(["a", "b", "c"], ["c"])]                                              # both gone in the "after" picture, in ONE assessment
    seen.clear()
    nothing = await rule_management_guard_service.check_removals(None, [SimpleNamespace(deployments=[])], host)
    assert nothing == {"hosts": [], "risk": "none"} and seen == []                           # never deployed there: nothing to ask


@pytest.mark.asyncio
async def test_abort_remove_takes_everything_off_and_ends_the_membership(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    assert ctx["firewall"].aliases and ctx["firewall"].rules
    ended = await _step(client, ctx, "abort", mode="remove", acknowledge_management_risk=True)
    assert ended["status"] == "cancelled" and set(_states(ended).values()) == {"reverted"}
    assert ctx["firewall"].aliases == [] and ctx["firewall"].rules == []
    deletes = [c[1].rsplit("/", 2)[1] for c in ctx["firewall"].deletes()]
    assert deletes == ["delRule", "delItem"]                                                  # the rule goes before the alias it names
    assert await _members(ctx) == set()
    async with SessionLocal() as db:
        assert (await db.scalars(select(AliasDeployment))).all() == [] and (await db.scalars(select(RuleDeployment))).all() == []
        host = await db.get(OpnsenseHost, uuid.UUID(ctx["new"]["id"]))
        assert host is not None                                                           # the firewall itself stays registered


@pytest.mark.asyncio
async def test_abort_remove_still_works_when_a_rule_of_the_run_was_deleted_meanwhile(client, respx_mock):
    """V-06: the abort asked for every rule of the run and answered 404 for one that was deleted by its own route: the run stayed open for ever."""
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    async with SessionLocal() as db:
        await db.delete(await db.get(FirewallRule, uuid.UUID(ctx["ids"]["rule"])))
        await db.commit()
    ended = await _step(client, ctx, "abort", mode="remove", acknowledge_management_risk=True)
    assert ended["status"] == "cancelled" and "reverted" in set(_states(ended).values())
    assert (await client.delete(f"/api/blueprints/{ctx['blueprint']['id']}")).status_code in (200, 204)       # nothing holds the blueprint any more


@pytest.mark.asyncio
async def test_abort_remove_leaves_a_group_the_firewall_was_in_before_the_run(client, respx_mock):
    firewall = World(respx_mock)
    blue = await _group(client, "blue")
    host = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, "Branch", group_ids=[blue])
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[blue]))
    assert (await client.put(f"/api/groups/{blue}", json={"name": "blue", "host_ids": [host["id"]]})).status_code == 200      # a member already
    ctx = {"firewall": firewall, "blue": blue, "new": host, "blueprint": blueprint}
    await _create(client, ctx)
    await _preview(client, ctx)
    await _start(client, ctx)
    run = await _db_run(ctx)
    assert run.snapshot["membership"]["groups_added"] == []
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    await _step(client, ctx, "abort", mode="remove")
    assert host["id"] in await _members(ctx)                                               # it was in the group before: it stays there


@pytest.mark.asyncio
async def test_abort_remove_asks_the_management_check_for_a_rule_before_the_first_thing_goes(client, respx_mock, monkeypatch):
    ctx = await _ready(client, respx_mock)
    for _ in range(2):
        await _step(client, ctx, "advance")
        await _step(client, ctx, "confirm")
    asked = []

    async def check(db, rules, host, **kwargs):
        asked.append([r.description for r in rules])
        return {"hosts": [{"host_name": "fresh", "risk": "blocks", "findings": [{"sure": True, "verdict": "block", "who": "opnexus"}]}]}
    monkeypatch.setattr(rule_management_guard_service, "check_removals", check)
    refused = await client.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove"})
    assert refused.status_code == 409 and _code(refused) == "MANAGEMENT_PATH_AT_RISK" and asked == [["rule one"]]
    assert ctx["firewall"].deletes() == [] and await _members(ctx) == {ctx["new"]["id"]}    # nothing was touched
    assert (await _get(client, ctx))["status"] == "verifying"


# ── link without a direct target ─────────────────────────────────────────────────────────────────────────────────

async def _linked_world(client, respx_mock):
    firewall = World(respx_mock)
    firewall.aliases.append(_alias_row("web", "10.0.1.10", description="Webserver Backends"))
    blue = await _group(client, "blue")
    host = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, "Branch", group_ids=[blue])
    alias = await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[blue]))
    ctx = {"firewall": firewall, "blue": blue, "new": host, "blueprint": blueprint, "alias": alias}
    await _create(client, ctx)
    return ctx


@pytest.mark.asyncio
async def test_an_equal_object_on_the_firewall_is_linked_without_a_write_and_without_a_direct_target(client, respx_mock):
    ctx = await _linked_world(client, respx_mock)
    firewall = ctx["firewall"]
    preview = await _preview(client, ctx)
    assert [i["verdict"] for i in preview["items"]] == ["link"]
    await _start(client, ctx)
    view = await _step(client, ctx, "advance")
    assert _states(view) == {"web": "linked"} and view["status"] == "verifying" and firewall.writes() == []
    async with SessionLocal() as db:
        row = await db.get(FirewallAlias, uuid.UUID(ctx["alias"]["id"]), populate_existing=True)
        await db.refresh(row, ["targets"])
        assert row.targets == []                                                           # reached through the group only
        deployment = (await db.scalars(select(AliasDeployment).where(AliasDeployment.alias_id == row.id))).one()
        assert deployment.status == "success" and deployment.opnsense_alias_uuid == firewall.aliases[0]["uuid"]
    assert (await _step(client, ctx, "verify"))["status"] == "succeeded"


@pytest.mark.asyncio
async def test_abort_remove_never_deletes_what_the_run_only_linked(client, respx_mock):
    ctx = await _linked_world(client, respx_mock)
    await _preview(client, ctx)
    await _start(client, ctx)
    await _step(client, ctx, "advance")
    ended = await _step(client, ctx, "abort", mode="remove")
    assert ended["status"] == "cancelled" and _states(ended) == {"web": "reverted"}
    assert [a["name"] for a in ctx["firewall"].aliases] == ["web"] and ctx["firewall"].writes() == []          # it was there before: it stays
    async with SessionLocal() as db:
        assert (await db.scalars(select(AliasDeployment))).all() == []                       # OPNexus only stops managing it
    assert await _members(ctx) == set()


# ── the first run and the second person (R18) ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_first_run_on_a_new_firewall_is_exempt_for_an_approver_when_approval_is_on(client, respx_mock):
    await approval_support.set_mode("all")
    ctx = await _setup(client, respx_mock)
    await _prove_elsewhere(client, respx_mock, ctx)                                        # every object is confirmed active on another firewall
    await _create(client, ctx)
    await _preview(client, ctx)
    started = (await _start(client, ctx)).json()
    assert started["approval"]["mode"] == "exempt_initial" and started["approval"]["by"] == "admin"
    view = await _drive(client, ctx)
    assert view["status"] == "succeeded"                                                   # every push of the run went through without a request
    async with SessionLocal() as db:
        run = await db.get(BlueprintRun, uuid.UUID(ctx["run"]))
        assert run.approval["mode"] == "exempt_initial"
        start = (await db.scalars(select(AuditEvent).where(AuditEvent.entity_id == ctx["run"], AuditEvent.kind == "blueprint_run", AuditEvent.action == "start", AuditEvent.status == "success"))).one()
        assert start.details["approval"]["mode"] == "exempt_initial"

    # and only the first: the next change of this firewall goes through the normal gate
    later = await client.post("/api/rules", json=_rule_payload([ctx["new"]["id"]], description="later rule"))
    assert later.status_code == 201
    rule_id = later.json()["id"]
    gated = await client.post(f"/api/rules/{rule_id}/deploy")
    assert gated.status_code == 409 and _code(gated) == "APPROVAL_REQUIRED"


@pytest.mark.asyncio
async def test_without_the_duty_the_run_needs_no_exemption(client, respx_mock):
    await approval_support.set_mode("off")
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    await _preview(client, ctx)
    assert (await _start(client, ctx)).json()["approval"] == {"mode": "not_required"}


@pytest.mark.asyncio
async def test_a_new_firewall_alone_does_not_free_an_object_nobody_has_seen(client, respx_mock):
    """F5 of the R18 review: "no deployment on the host" is no proof. The group has no other member, the objects were never rolled out anywhere
    (an admin made them and nobody else ever looked): with the duty on, the run is refused for the approver too, before anything is written."""
    await approval_support.set_mode("all")
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert preview["can_start"] is False
    blocker = next(b for b in preview["blockers"] if b["code"] == "BLUEPRINT_OBJECT_NEVER_APPROVED")
    assert blocker["params"] == {"host": "fresh", "objects": "rule one, web"}
    assert all(i["approved_elsewhere"] is False for i in preview["items"])
    refused = await _start(client, ctx, status=409)
    assert _code(refused) == "BLUEPRINT_OBJECT_NEVER_APPROVED" and refused.json()["detail"]["params"]["objects"] == "rule one, web"
    await _nothing_happened(ctx)


@pytest.mark.asyncio
async def test_an_object_that_is_only_half_proven_blocks_the_whole_set_up(client, respx_mock):
    await approval_support.set_mode("all")
    ctx = await _setup(client, respx_mock, alias=False, rule=False)
    _fw(respx_mock, OLD)
    old = await _create_host(client, "existing", OLD)
    other = await _group(client, "other", [old["id"]])
    alias = await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[ctx["blue"], other]))
    await _post(client, "/api/rules", _rule_payload([], description="rule one", destination_net="web", target_group_ids=[ctx["blue"]]))
    await _deployed("alias", alias["id"], old["id"])                                          # the alias is live elsewhere, the rule never was
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert {i["label"]: i["approved_elsewhere"] for i in preview["items"]} == {"web": True, "rule one": False}
    assert next(b for b in preview["blockers"] if b["code"] == "BLUEPRINT_OBJECT_NEVER_APPROVED")["params"]["objects"] == "rule one"
    assert _code(await _start(client, ctx, status=409)) == "BLUEPRINT_OBJECT_NEVER_APPROVED"
    await _nothing_happened(ctx)


@pytest.mark.asyncio
async def test_a_deployment_that_was_taken_back_proves_nothing(client, respx_mock):
    await approval_support.set_mode("all")
    ctx = await _setup(client, respx_mock)
    await _prove_elsewhere(client, respx_mock, ctx, status="reverted")                 # "unchanged" in the preview, but not active there
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert preview["can_start"] is False and any(b["code"] == "BLUEPRINT_OBJECT_NEVER_APPROVED" for b in preview["blockers"])


@pytest.mark.asyncio
async def test_with_the_duty_off_or_for_other_firewalls_nothing_is_asked(client, respx_mock):
    ctx = await _setup(client, respx_mock)                                                  # nothing proven anywhere
    await _create(client, ctx)
    for mode in ("off", "selected"):                                                         # "selected" without this firewall: it is not asked
        await approval_support.set_mode(mode)
        preview = await _preview(client, ctx)
        assert preview["can_start"] is True and not any(b["code"] == "BLUEPRINT_OBJECT_NEVER_APPROVED" for b in preview["blockers"]), mode


@pytest.mark.asyncio
async def test_an_approver_of_the_non_approvers_duty_is_not_held_up_by_the_proof(client, respx_mock):
    """"Applies to non-approvers": an approver rolls out directly there, object by object. The run takes nothing from the gate."""
    await approval_support.set_mode("all", applies_to="non_approvers")
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert preview["can_start"] is True
    assert (await _start(client, ctx)).json()["approval"]["mode"] == "exempt_initial"


@pytest.mark.asyncio
async def test_the_start_hands_the_unproven_objects_to_the_approval_step(client, respx_mock, monkeypatch):
    """Even if the preview did not block (here: its question is switched off), the start itself refuses with the approval error."""
    await approval_support.set_mode("all")
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)

    async def no_proof_needed(*args, **kwargs):
        return False
    monkeypatch.setattr(approval_gate, "initial_run_needs_proof", no_proof_needed)
    preview = await _preview(client, ctx)
    assert preview["can_start"] is True
    refused = await _start(client, ctx, status=409)
    detail = refused.json()["detail"]
    assert detail["code"] == "APPROVAL_REQUIRED" and detail["params"]["can_request"] is False and detail["params"]["route_key"] == "blueprint_runs.start"
    await _nothing_happened(ctx)


@pytest.mark.asyncio
async def test_initial_run_itself_refuses_an_unproven_object(client, respx_mock):
    """The last line of defence: whatever the preview said, the approval step does not exempt a run that names an unproven object."""
    from fastapi import HTTPException
    await approval_support.set_mode("all")
    ctx = await _setup(client, respx_mock)
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(ctx["new"]["id"]))
        with approval_support.caller(uuid.uuid4(), actor="tester"):
            assert (await approval_gate.initial_run(db, host, unproven=[]))["mode"] == "exempt_initial"
            with pytest.raises(HTTPException) as refused:
                await approval_gate.initial_run(db, host, unproven=["web"])
        detail = refused.value.detail
        assert refused.value.status_code == 409 and detail["code"] == "APPROVAL_REQUIRED" and detail["params"]["can_request"] is False
        with approval_support.caller(uuid.uuid4(), held=[p for p in approval_support.ADMIN_PERMISSIONS if p != "approvals.decide"]):
            with pytest.raises(HTTPException):
                await approval_gate.initial_run(db, host, unproven=[])


# ── Q-1: a run is judged by the areas of its objects ─────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_run_whose_areas_are_exempt_needs_no_proof_and_remembers_its_areas(client, respx_mock):
    """Alias and rule are "policy": with policy out of the duty the unproven objects are no blocker, the run is not_required (as with the duty off),
    and when policy comes back under the duty LATER, the run is judged by what it holds (it is a duty that came later)."""
    from app.services import blueprint_run_service
    await approval_support.set_mode("all", exempt_areas=["policy"])
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert preview["can_start"] is True and not any(b["code"] == "BLUEPRINT_OBJECT_NEVER_APPROVED" for b in preview["blockers"])
    started = (await _start(client, ctx)).json()
    assert started["approval"] == {"mode": "not_required", "areas": ["policy"]}
    async with SessionLocal() as db:
        run, host = await db.get(BlueprintRun, uuid.UUID(ctx["run"])), await db.get(OpnsenseHost, uuid.UUID(ctx["new"]["id"]))
        assert await blueprint_run_service._duty_came_later(db, run, host) is False
    await approval_support.set_mode("all", exempt_areas=["vpn"])
    async with SessionLocal() as db:
        run, host = await db.get(BlueprintRun, uuid.UUID(ctx["run"])), await db.get(OpnsenseHost, uuid.UUID(ctx["new"]["id"]))
        assert await blueprint_run_service._duty_came_later(db, run, host) is True


@pytest.mark.asyncio
async def test_a_run_of_policy_objects_is_not_freed_by_another_area_being_exempt(client, respx_mock):
    await approval_support.set_mode("all", exempt_areas=["vpn", "network", "certificates", "system"])
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert any(b["code"] == "BLUEPRINT_OBJECT_NEVER_APPROVED" for b in preview["blockers"])


@pytest.mark.asyncio
async def test_initial_run_follows_the_areas_it_is_given(client, respx_mock):
    from fastapi import HTTPException
    from app.services import approval_registry as registry
    await approval_support.set_mode("all", exempt_areas=["vpn"])
    ctx = await _setup(client, respx_mock)
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(ctx["new"]["id"]))
        with approval_support.caller(uuid.uuid4(), actor="tester"):
            assert (await approval_gate.initial_run(db, host, unproven=["web"], areas=frozenset({"vpn"})))["mode"] == "not_required"
            with pytest.raises(HTTPException):                                                  # one object of an area under the duty: as before
                await approval_gate.initial_run(db, host, unproven=["web"], areas=frozenset({"vpn", "policy"}))
            with pytest.raises(HTTPException):                                                  # no areas known: strict
                await approval_gate.initial_run(db, host, unproven=["web"], areas=None)
            with pytest.raises(HTTPException):                                                  # an object of a kind nobody knows: strict
                await approval_gate.initial_run(db, host, unproven=["web"], areas=registry.run_areas(["alias", "mystery"]))
            assert await approval_gate.initial_run_needs_proof(db, host, frozenset({"vpn"})) is False
            assert await approval_gate.initial_run_needs_proof(db, host, frozenset({"policy"})) is True


def test_every_object_kind_of_a_blueprint_has_an_area():
    from app.services import approval_registry as registry, blueprint_service
    assert set(registry.BLUEPRINT_KIND_AREA) == set(blueprint_service.OBJECT_KINDS)
    assert set(registry.BLUEPRINT_KIND_AREA.values()) <= set(registry.APPROVAL_AREAS)
    assert registry.run_areas([]) is None and registry.run_areas(["rule", "ipsec_tunnel"]) == frozenset({"policy", "vpn"})
    assert registry.run_areas(["rule", "unknown"]) == frozenset({"policy", None})


@pytest.mark.asyncio
async def test_somebody_who_cannot_decide_gets_a_clear_answer_and_nothing_happens(client, respx_mock, monkeypatch):
    await approval_support.set_mode("all")
    ctx = await _setup(client, respx_mock)
    old = await _prove_elsewhere(client, respx_mock, ctx)
    await _create(client, ctx)
    await _preview(client, ctx)

    async def nobody_decides(*args, **kwargs):
        return False
    real = approval_gate.initial_run
    seen = {}

    async def as_non_approver(db, host, **kwargs):
        from app.services import audit_service
        ctx_ = audit_service.context.get()
        seen["before"] = ctx_.get("permissions")
        ctx_["permissions"] = frozenset(p for p in (ctx_.get("permissions") or ()) if p != "approvals.decide")
        try:
            return await real(db, host, **kwargs)
        finally:
            ctx_["permissions"] = seen["before"]
    monkeypatch.setattr(approval_gate, "initial_run", as_non_approver)
    refused = await _start(client, ctx, status=409)
    detail = refused.json()["detail"]
    assert detail["code"] == "APPROVAL_REQUIRED" and detail["params"]["can_request"] is False and detail["params"]["route_key"] == "blueprint_runs.start"
    await _nothing_happened(ctx, members={old["id"]})


# ── rights ───────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_rights_per_role(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    assert (await client.post("/api/users", json={"username": "run-reader", "password": PW, "role": "read_only"})).status_code == 201
    reader = await _login("run-reader", PW)
    operator = await _operator(client, "run-operator")
    run = f"{RUNS}/{ctx['run']}"
    try:
        # read only: reads, writes nothing
        assert (await reader.get(RUNS)).status_code == 200 and (await reader.get(run)).status_code == 200
        assert (await reader.post(f"{run}/preview")).status_code in (200, 409)
        assert (await reader.post(RUNS, json={"host_id": ctx["new"]["id"], "blueprint_id": ctx["blueprint"]["id"]})).status_code == 403
        for what in ("start", "advance", "confirm", "verify", "abort"):
            assert (await reader.post(f"{run}/{what}", json={})).status_code == 403, what

        # an operator may look, prepare and confirm, but the membership is set by whoever manages firewalls (hosts.manage), so no start/advance
        assert (await operator.get(run)).status_code == 200
        denied = await operator.post(f"{run}/advance")
        assert denied.status_code == 403 and _code(denied) == "PERMISSION_MISSING" and denied.json()["detail"]["params"]["permission"] == "hosts.manage"
        assert _code(await operator.post(f"{run}/start", json={"preview_token": "0" * 64})) == "PERMISSION_MISSING"
        assert _code(await operator.post(f"{run}/abort", json={"mode": "remove"})) == "PERMISSION_MISSING"
        await _step(client, ctx, "advance")
        confirmed = await operator.post(f"{run}/confirm")
        assert confirmed.status_code == 200, confirmed.text                                # the confirm needs policy.write only
        keep = await operator.post(f"{run}/abort", json={"mode": "keep"})
        assert keep.status_code == 200 and keep.json()["status"] == "cancelled"

        # with "operators may deploy" off an operator cannot even take the deploy-tier steps
        await client.put("/api/settings/governance", json={"operators_may_deploy": False})
        for what in ("start", "advance", "verify", "abort"):
            assert (await operator.post(f"{run}/{what}", json={})).status_code == 403, what
    finally:
        await client.put("/api/settings/governance", json={"operators_may_deploy": True})
        await reader.aclose()
        await operator.aclose()


@pytest.mark.asyncio
async def test_a_token_may_prepare_but_never_decide(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    run = f"{RUNS}/{ctx['run']}"
    tokens = {scope: _bearer((await _make(client, scope, f"run-{scope}"))["token"]) for scope in ("read", "deploy", "admin")}
    try:
        assert (await tokens["read"].get(RUNS)).status_code == 200 and (await tokens["read"].get(run)).status_code == 200
        assert (await tokens["read"].post(f"{RUNS}/{uuid.uuid4()}/preview")).status_code == 404       # allowed (it only reads): the run does not exist
        assert (await tokens["read"].post(RUNS, json={"host_id": ctx["new"]["id"], "blueprint_id": ctx["blueprint"]["id"]})).status_code == 403
        for scope in ("deploy", "admin"):
            for what in ("start", "advance", "confirm", "verify", "abort"):
                denied = await tokens[scope].post(f"{run}/{what}", json={})
                assert denied.status_code == 403, (scope, what, denied.text)
        for what in ("start", "advance", "confirm", "verify", "abort"):
            assert (await tokens["read"].post(f"{run}/{what}", json={})).status_code == 403, what
        assert (await _get(client, ctx))["status"] == "running" and ctx["firewall"].writes() == []         # none of it did anything
        created = await tokens["deploy"].post(RUNS, json={"host_id": ctx["new"]["id"], "blueprint_id": ctx["blueprint"]["id"]})
        assert created.status_code == 409 and _code(created) == "BLUEPRINT_RUN_ACTIVE"                    # allowed to ask; the open run is the answer
    finally:
        for token in tokens.values():
            await token.aclose()


# ── one operation in the audit view ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_all_requests_of_a_run_are_one_operation_in_the_audit_view(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    await _create(client, ctx)
    await _preview(client, ctx)
    await _start(client, ctx)
    assert (await _drive(client, ctx))["status"] == "succeeded"
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).order_by(AuditEvent.created_at))).all()
    mine = [e for e in events if e.entity_id == ctx["run"] and e.kind == "blueprint_run"]
    assert {e.action for e in mine} >= {"create", "start", "stage_start", "chunk_confirm", "verify", "succeeded"}
    assert {e.correlation_id for e in mine} == {ctx["run"]}                                 # create, start, advance, confirm, verify: one id
    requests = [e for e in events if e.kind == "blueprint_run" and e.status in ("requested", "accepted") and e.entity_id == ctx["run"]]
    assert len(requests) >= 10 and {e.correlation_id for e in requests} == {ctx["run"]}          # and the entries of the requests themselves, from the preview on
    deployments = [e for e in events if e.kind in ("alias", "rule") and e.action == "deploy"]
    assert len(deployments) >= 2 and {e.correlation_id for e in deployments} == {ctx["run"]}
    assert all(e.details.get("comment") == "Blueprint Branch" for e in deployments)          # "Blueprint <name>" as the comment of every roll-out


@pytest.mark.asyncio
async def test_an_id_in_the_path_that_is_no_run_does_not_become_the_operation_of_the_request(client, respx_mock):
    foreign = str(uuid.uuid4())                                                                # e.g. the operation of somebody else's request
    resp = await client.post(f"{RUNS}/{foreign}/advance")
    assert resp.status_code == 404
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.correlation_id == foreign))).all()
        mine = (await db.scalars(select(AuditEvent).where(AuditEvent.details["path"].as_string() == f"{RUNS}/{foreign}/advance"))).all()
    assert events == [] and mine and all(e.correlation_id != foreign for e in mine)          # the request is still in the log, under its own id


async def _exempt_run_in_progress(client, respx_mock):
    await approval_support.set_mode("all")
    ctx = await _setup(client, respx_mock)
    await _prove_elsewhere(client, respx_mock, ctx)
    await _create(client, ctx)
    await _preview(client, ctx)
    assert (await _start(client, ctx)).json()["approval"]["mode"] == "exempt_initial"
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    return ctx


async def _runner(client):
    """An account that may deploy and manage firewalls but not decide (a custom role)."""
    role = await client.post("/api/roles", json={"name": "run-runner", "permissions": ["policy.read", "policy.write", "policy.deploy", "hosts.manage"]})
    assert role.status_code in (201, 409), role.text
    key = role.json()["key"] if role.status_code == 201 else next(r["key"] for r in (await client.get("/api/roles")).json() if r["name"] == "run-runner")
    user_id = await approval_flow_support.make_user(client, "run-runner", key)
    return user_id, await approval_flow_support.login("run-runner")


@pytest.mark.asyncio
async def test_only_an_approver_or_the_starter_ends_an_exempt_run_with_the_removal(client, respx_mock):
    ctx = await _exempt_run_in_progress(client, respx_mock)
    runner_id, runner = await _runner(client)
    try:
        assert (await runner.post(f"{RUNS}/{ctx['run']}/advance")).status_code == 200                      # continuing is open to who may deploy and manage
        denied = await runner.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove"})
        assert denied.status_code == 409 and _code(denied) == "APPROVAL_REQUIRED" and denied.json()["detail"]["params"]["can_request"] is False
        assert denied.json()["detail"]["params"]["route_key"] == "blueprint_runs.abort_remove"
        assert ctx["firewall"].deletes() == [] and (await _get(client, ctx))["status"] in ("running", "awaiting_confirm")      # nothing was touched
        async with SessionLocal() as db:                                                               # the one who started it, who no longer holds the right
            run = await db.get(BlueprintRun, uuid.UUID(ctx["run"]))
            run.started_by_id = runner_id
            await db.commit()
        removed = await runner.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove"})
        assert removed.status_code == 200 and removed.json()["status"] == "cancelled" and ctx["firewall"].aliases == []
    finally:
        await runner.aclose()


@pytest.mark.asyncio
async def test_keeping_what_is_there_needs_no_approval_for_anybody(client, respx_mock):
    ctx = await _exempt_run_in_progress(client, respx_mock)
    _, runner = await _runner(client)
    try:
        kept = await runner.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "keep"})
        assert kept.status_code == 200 and kept.json()["status"] == "cancelled"
    finally:
        await runner.aclose()


@pytest.mark.asyncio
async def test_another_approver_may_end_an_exempt_run_with_the_removal(client, respx_mock):
    ctx = await _exempt_run_in_progress(client, respx_mock)
    await approval_flow_support.make_user(client, "run-second-admin", "admin")
    second = await approval_flow_support.login("run-second-admin")
    try:
        ended = await second.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove", "acknowledge_management_risk": True})
        assert ended.status_code == 200 and ended.json()["status"] == "cancelled" and ctx["firewall"].aliases == []
    finally:
        await second.aclose()


@pytest.mark.asyncio
async def test_the_rollback_of_an_abort_is_audited_as_a_rollback_of_the_same_operation(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    await _step(client, ctx, "abort", mode="keep")
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.correlation_id == ctx["run"]))).all()
    assert {"rollback", "abort"} <= {e.action for e in events}
    assert {e.status for e in events if e.action == "rollback" and e.kind == "blueprint_run"} == {"success"}


# ── every kind of object ─────────────────────────────────────────────────────────────────────────────────────────

async def _all_kinds(client, respx_mock):
    firewall = World(respx_mock)
    blue = await _group(client, "blue")
    root = await _hgroup(client, "root")
    host = await _create_host(client, "fresh", NEW)
    blueprint = await _blueprint(client, "Everything", group_ids=[blue], hierarchy_group_id=root)
    await _post(client, "/api/aliases", _alias_payload([], name="web", content="10.0.1.10", target_group_ids=[blue]))
    await _post(client, "/api/port-forward", _pf_payload([], description="pf one", target_group_ids=[blue]))
    await _post(client, "/api/one-to-one", _o2o_payload([], description="o2o one", target_group_ids=[blue]))
    await _post(client, "/api/outbound-nat", _onat_payload([], description="onat one", target_group_ids=[blue]))
    await _post(client, "/api/rules", _rule_payload([], description="rule one", destination_net="web", target_group_ids=[blue]))
    await _post(client, "/api/policy-hierarchy/rules", _hrule_payload(root, description="hr one"))
    ctx = {"firewall": firewall, "blue": blue, "root": root, "new": host, "blueprint": blueprint}
    await _create(client, ctx)
    preview = await _preview(client, ctx)
    assert preview["can_start"] is True and {i["verdict"] for i in preview["items"]} == {"create"} and len(preview["items"]) == 6
    await _start(client, ctx)
    return ctx


@pytest.mark.asyncio
async def test_every_kind_of_object_goes_through_a_run_in_the_order_of_the_stages(client, respx_mock):
    ctx = await _all_kinds(client, respx_mock)
    async with SessionLocal() as db:
        assert str((await db.get(OpnsenseHost, uuid.UUID(ctx["new"]["id"]))).policy_hierarchy_group_id) == ctx["root"]       # the hierarchy group is set at S0
    view = await _drive(client, ctx)
    assert view["status"] == "succeeded" and set(_states(view).values()) == {"confirmed"}
    assert [(i["stage"], i["object_label"]) for i in view["items"]] == [(1, "web"), (2, "pf one"), (2, "o2o one"), (2, "onat one"), (3, "rule one"), (4, "hr one")]
    adds = [c[1].split("/api/", 1)[1] for c in ctx["firewall"].calls if c[0] == "POST" and "/add" in c[1]]
    assert adds == ["firewall/alias/addItem", "firewall/d_nat/addRule", "firewall/one_to_one/addRule", "firewall/source_nat/addRule",
                    "firewall/filter/addRule", "firewall/filter/addRule"]                          # the alias before what names it, the hierarchy rule last
    assert view["chunk"] == 4                                                              # four stages, four sections, four confirmations


@pytest.mark.asyncio
async def test_abort_remove_takes_every_kind_back_off_in_the_reverse_order_and_leaves_the_hierarchy_group(client, respx_mock):
    ctx = await _all_kinds(client, respx_mock)
    for _ in range(8):
        view = await _get(client, ctx)
        if view["status"] == "verifying":
            break
        await _step(client, ctx, {"running": "advance", "awaiting_confirm": "confirm"}[view["status"]])
    assert (await _get(client, ctx))["status"] == "verifying"
    ended = await _step(client, ctx, "abort", mode="remove", acknowledge_management_risk=True)
    assert ended["status"] == "cancelled" and set(_states(ended).values()) == {"reverted"}
    removed = [c[1].split("/api/", 1)[1] for c in ctx["firewall"].deletes()]
    assert [r.rsplit("/", 1)[0] for r in removed] == ["firewall/filter/delRule", "firewall/filter/delRule", "firewall/source_nat/delRule",
                                                         "firewall/one_to_one/delRule", "firewall/d_nat/delRule", "firewall/alias/delItem"]
    firewall = ctx["firewall"]
    assert firewall.rules == [] and firewall.aliases == [] and firewall.forwards == [] and firewall.binat == [] and firewall.snat == []
    async with SessionLocal() as db:
        assert (await db.get(OpnsenseHost, uuid.UUID(ctx["new"]["id"]))).policy_hierarchy_group_id is None
    assert await _members(ctx) == set()


# ── the pieces ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_second_process_that_claims_the_run_first_makes_this_one_stale(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    async with SessionLocal() as db:
        run = await db.get(BlueprintRun, uuid.UUID(ctx["run"]))
        async with SessionLocal() as other:
            await blueprint_run_service._claim(other, await other.get(BlueprintRun, uuid.UUID(ctx["run"])))        # somebody was faster
        with pytest.raises(Exception) as caught:
            await blueprint_run_service._claim(db, run)
    assert caught.value.status_code == 409 and caught.value.detail["code"] == "BLUEPRINT_RUN_STALE"


def test_the_fingerprint_changes_with_everything_that_is_pushed():
    base = blueprint_run_service.fingerprint("rule", {"a": 1}, "top", None)
    assert base == blueprint_run_service.fingerprint("rule", {"a": 1}, "top", None)
    assert len({base, blueprint_run_service.fingerprint("alias", {"a": 1}, "top", None), blueprint_run_service.fingerprint("rule", {"a": 2}, "top", None),
                blueprint_run_service.fingerprint("rule", {"a": 1}, "end", None), blueprint_run_service.fingerprint("rule", {"a": 1}, "top", "floating")}) == 5


@pytest.mark.asyncio
async def test_a_run_that_does_not_exist_is_a_404_everywhere(client):
    missing = uuid.uuid4()
    assert (await client.get(f"{RUNS}/{missing}")).status_code == 404
    for what in ("start", "advance", "confirm", "verify", "abort"):
        resp = await client.post(f"{RUNS}/{missing}/{what}", json={"preview_token": "0" * 64})
        assert resp.status_code == 404 and _code(resp) == "BLUEPRINT_RUN_NOT_FOUND", what
    assert (await client.post(RUNS, json={"host_id": str(missing), "blueprint_id": str(missing)})).status_code == 404
