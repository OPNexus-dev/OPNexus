"""R23 rest, objects: device groups, the role of an account and custom roles refuse a save made over somebody else's change
("changed in the meantime by X at T"); the 1.42 checks (hosts, variables, channels, windows, rollout plans, hierarchy groups) keep
their old code and now say who and when where the audit trail knows it. A client that sends no version keeps working."""
from datetime import datetime

import httpx
import pytest

from app.database import SessionLocal
from app.services import audit_service, edit_version
from tests.test_edit_conflicts import WINDOW
from tests.test_rules import _create_host

BY = "EDIT_CONFLICT_BY"
GENERIC = "EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87"


def _assert_named(response, who="admin"):
    """409, the new code, the name of the last editor and a readable time."""
    assert response.status_code == 409, response.text
    detail = response.json()["detail"]
    assert detail["code"] == BY
    assert detail["params"]["by"] == who
    datetime.fromisoformat(detail["params"]["at"])


def _assert_generic_with_name(response, who="admin"):
    """The 1.42 shape: the old code stays, the name and the time come as extra params."""
    assert response.status_code == 409, response.text
    detail = response.json()["detail"]
    assert detail["code"] == GENERIC
    assert detail["params"]["by"] == who
    datetime.fromisoformat(detail["params"]["at"])


# ── the lookup of "who changed it last" ──────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_last_change_is_the_newest_finished_write_of_the_object():
    async def log(actor, status, action="edit", entity="obj-1", kind="thing"):
        await audit_service.persist(kind=kind, action=action, status=status, entity_id=entity, entity_name="x")
    ctx = audit_service.context.set({"actor": "first", "id": "c1"})
    try:
        await log("first", "accepted")
    finally:
        audit_service.context.reset(ctx)
    for actor, status, kwargs in (("second", "success", {}), ("third", "requested", {}), ("fourth", "rejected", {}), ("fifth", "denied", {}),
                                  ("sixth", "accepted", {"action": "delete"}), ("seventh", "accepted", {"entity": "obj-2"}),
                                  ("eighth", "accepted", {"kind": "other"})):
        ctx = audit_service.context.set({"actor": actor, "id": "c"})
        try:
            await log(actor, status, **kwargs)
        finally:
            audit_service.context.reset(ctx)
    async with SessionLocal() as db:
        found = await edit_version.last_change(db, "thing", "obj-1")
        assert found is not None and found[0] == "second"                # newest finished write; not requested/rejected/denied, not another action/object/kind
        datetime.fromisoformat(found[1])
        assert (await edit_version.last_change(db, "thing", "nothing")) is None
        assert (await edit_version.last_change(db, "thing", "obj-1", actions=("delete",)))[0] == "sixth"
        assert (await edit_version.last_change(db, "thing", None)) is None   # None means "the entries without an object"


@pytest.mark.asyncio
async def test_last_change_without_an_object_finds_only_entries_without_one():
    ctx = audit_service.context.set({"actor": "someone", "id": "c"})
    try:
        await audit_service.persist(kind="solo", action="edit", status="accepted", entity_id=None)
        await audit_service.persist(kind="solo", action="edit", status="accepted", entity_id="x")
    finally:
        audit_service.context.reset(ctx)
    async with SessionLocal() as db:
        assert (await edit_version.last_change(db, "solo", None))[0] == "someone"


@pytest.mark.asyncio
async def test_check_never_refuses_without_an_expectation_and_never_asks_the_trail_when_it_fits():
    async with SessionLocal() as db:
        await edit_version.check(db, None, "abc", "thing", "x")
        await edit_version.check(db, "abc", "abc", "thing", "x")
        with pytest.raises(Exception) as err:
            await edit_version.check(db, "old", "abc", "thing", "nobody")
        assert err.value.status_code == 409 and err.value.detail == {"code": GENERIC, "params": {}}   # nothing known: the generic answer, as before
        with pytest.raises(Exception) as err:
            await edit_version.check(db, "old", "abc", by="column-user", at=datetime(2026, 1, 2, 3, 4, 5))
        assert err.value.detail["code"] == BY and err.value.detail["params"] == {"by": "column-user", "at": "2026-01-02T03:04:05"}
        with pytest.raises(Exception) as err:
            await edit_version.check(db, "old", "abc", by="column-user", at=datetime(2026, 1, 2, 3, 4, 5), named=False)
        assert err.value.detail["code"] == GENERIC and err.value.detail["params"]["by"] == "column-user"


def test_a_secret_counts_as_a_hash_only(monkeypatch):
    from app.services import notification_secret_store
    assert edit_version.secret_mark("no-such-secret") == ""
    notification_secret_store.save_secret("vback-unit", "hunter2-hunter2")
    try:
        one = edit_version.secret_mark("vback-unit")
        assert len(one) == 64 and "hunter2" not in one
        notification_secret_store.save_secret("vback-unit", "hunter3-hunter3")
        assert edit_version.secret_mark("vback-unit") != one
    finally:
        notification_secret_store.delete_secret("vback-unit")


# ── device groups ────────────────────────────────────────────────────────────────────────────────────────────

async def _two_hosts(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    return await _create_host(client, "fw-a", "https://fw-a.test"), await _create_host(client, "fw-b", "https://fw-b.test")


async def _group(client, group_id):
    return next(g for g in (await client.get("/api/groups")).json() if g["id"] == group_id)


@pytest.mark.asyncio
async def test_group_save_over_someone_elses_change_is_refused(client, respx_mock):
    a, b = await _two_hosts(client, respx_mock)
    made = (await client.post("/api/groups", json={"name": "G", "description": "", "host_ids": [a["id"]]})).json()
    assert made["version"] and (await _group(client, made["id"]))["version"] == made["version"]
    saved = await client.put(f"/api/groups/{made['id']}", json={"name": "G", "description": "", "host_ids": [a["id"], b["id"]], "expected_version": made["version"]})
    assert saved.status_code == 200 and saved.json()["version"] != made["version"]
    stale = await client.put(f"/api/groups/{made['id']}", json={"name": "G", "description": "mine", "host_ids": [], "expected_version": made["version"]})
    _assert_named(stale)
    after = await _group(client, made["id"])
    assert after["description"] == "" and sorted(after["host_ids"]) == sorted([a["id"], b["id"]]) and after["version"] == saved.json()["version"]   # nothing was written


@pytest.mark.asyncio
async def test_group_without_a_version_saves_as_before_and_a_member_change_alone_moves_the_version(client, respx_mock):
    a, b = await _two_hosts(client, respx_mock)
    made = (await client.post("/api/groups", json={"name": "G", "description": "", "host_ids": [a["id"]]})).json()
    again = await client.put(f"/api/groups/{made['id']}", json={"name": "G", "description": "", "host_ids": [a["id"]]})
    assert again.status_code == 200 and again.json()["version"] == made["version"]                 # same values, same version
    members = await client.put(f"/api/groups/{made['id']}", json={"name": "G", "description": "", "host_ids": [a["id"], b["id"]]})
    assert members.status_code == 200 and members.json()["version"] != made["version"]              # only the host list differs
    order = await client.put(f"/api/groups/{made['id']}", json={"name": "G", "description": "", "host_ids": [b["id"], a["id"]]})
    assert order.json()["version"] == members.json()["version"]                                      # the order of members does not count


@pytest.mark.asyncio
async def test_group_conflict_comes_before_the_impact_preview_is_judged(client, respx_mock):
    a, _ = await _two_hosts(client, respx_mock)
    made = (await client.post("/api/groups", json={"name": "G", "description": "", "host_ids": []})).json()
    assert (await client.put(f"/api/groups/{made['id']}", json={"name": "G", "description": "x", "host_ids": [a["id"]]})).status_code == 200
    stale = await client.put(f"/api/groups/{made['id']}", json={"name": "G", "description": "", "host_ids": [], "preview_token": "0" * 64,
                                                                "expected_version": made["version"]})
    _assert_named(stale)                                                                            # not the "impact changed" answer


# ── the role of an account ───────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_account_role_change_over_someone_elses_change_is_refused(client):
    made = (await client.post("/api/users", json={"username": "vb-target", "password": "password-123456"})).json()
    assert made["version"]
    url = f"/api/users/{made['id']}/role"
    ok = await client.patch(url, json={"role": "operator", "expected_version": made["version"]})
    assert ok.status_code == 200 and ok.json()["version"] != made["version"]
    stale = await client.patch(url, json={"role": "admin", "expected_version": made["version"]})
    _assert_named(stale)
    row = next(u for u in (await client.get("/api/users")).json() if u["id"] == made["id"])
    assert row["role"] == "operator" and row["version"] == ok.json()["version"]                     # nothing was written
    assert (await client.patch(url, json={"role": "read_only", "expected_version": row["version"]})).status_code == 200
    assert (await client.patch(url, json={"role": "operator"})).status_code == 200                  # no version: as before


@pytest.mark.asyncio
async def test_a_password_reset_does_not_move_the_account_version(client):
    made = (await client.post("/api/users", json={"username": "vb-pw", "password": "password-123456"})).json()
    reset = await client.post(f"/api/users/{made['id']}/reset-password", json={"new_password": "another-pass-12345"})
    assert reset.status_code == 200 and reset.json()["version"] == made["version"]


# ── custom roles ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_role_edit_over_someone_elses_change_is_refused(client):
    made = (await client.post("/api/roles", json={"name": "Auditors", "permissions": ["audit.read"]})).json()
    assert made["version"]
    url = f"/api/roles/{made['key']}"
    ok = await client.put(url, json={"name": "Auditors", "description": "first", "permissions": ["audit.read"], "expected_version": made["version"]})
    assert ok.status_code == 200 and ok.json()["version"] != made["version"]
    stale = await client.put(url, json={"name": "Auditors", "description": "second", "permissions": ["audit.read"], "expected_version": made["version"]})
    _assert_named(stale)                                                                            # the name comes from updated_by / updated_at
    roles = {r["key"]: r for r in (await client.get("/api/roles")).json()}
    assert roles["auditors"]["description"] == "first" and roles["auditors"]["version"] == ok.json()["version"]
    assert (await client.put(url, json={"name": "Auditors", "description": "third", "permissions": ["audit.read"]})).status_code == 200


@pytest.mark.asyncio
async def test_role_version_follows_the_permissions_as_a_set(client):
    made = (await client.post("/api/roles", json={"name": "Mixed", "permissions": ["audit.read", "hosts.read"]})).json()
    same = await client.put(f"/api/roles/{made['key']}", json={"name": "Mixed", "permissions": ["hosts.read", "audit.read"]})
    assert same.json()["version"] == made["version"]                                                 # order is not an edit
    fewer = await client.put(f"/api/roles/{made['key']}", json={"name": "Mixed", "permissions": ["audit.read"]})
    assert fewer.json()["version"] != made["version"]
    builtin = next(r for r in (await client.get("/api/roles")).json() if r["key"] == "operator")
    assert builtin["version"]


# ── the checks of 1.42 keep their code and say who and when ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_host_conflict_names_the_last_editor_under_the_old_code(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-a", "https://fw-a.test")
    assert (await client.patch(f"/api/hosts/{host['id']}", json={"cluster_name": "pair", "expected_version": host["version"]})).status_code == 200
    stale = await client.patch(f"/api/hosts/{host['id']}", json={"enabled": False, "expected_version": host["version"]})
    _assert_generic_with_name(stale)


@pytest.mark.asyncio
async def test_variables_conflict_names_the_last_editor_under_the_old_code(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-a", "https://fw-a.test")
    url = f"/api/hosts/{host['id']}/variables"
    start = (await client.get(url)).json()
    assert (await client.put(url, json={"variables": {"LAN_NET": "192.168.1.0/24"}, "expected_version": start["version"]})).status_code == 200
    _assert_generic_with_name(await client.put(url, json={"variables": {"LAN_NET": "10.0.0.0/8"}, "expected_version": start["version"]}))


@pytest.mark.asyncio
async def test_window_conflict_names_the_last_editor_under_the_old_code(client):
    made = (await client.post("/api/maintenance-windows", json=WINDOW)).json()
    url = f"/api/maintenance-windows/{made['id']}"
    assert (await client.put(url, json={**WINDOW, "duration_minutes": 90, "expected_version": made["version"]})).status_code == 200
    _assert_generic_with_name(await client.put(url, json={**WINDOW, "duration_minutes": 60, "expected_version": made["version"]}))


@pytest.mark.asyncio
async def test_channel_conflict_names_the_last_editor_under_the_old_code(client):
    row = (await client.post("/api/notifications/channels", json={"name": "Ops", "channel_type": "ntfy", "enabled": True, "config": {"topic": "opnexus-ops"}})).json()
    url = f"/api/notifications/channels/{row['id']}"
    assert (await client.put(url, json={"name": "Ops 2", "expected_updated_at": row["updated_at"]})).status_code == 200
    _assert_generic_with_name(await client.put(url, json={"name": "Ops 3", "expected_updated_at": row["updated_at"]}))


@pytest.mark.asyncio
async def test_plan_conflict_names_the_last_editor_under_the_old_code(client):
    group = (await client.post("/api/groups", json={"name": "g1", "description": "", "host_ids": []})).json()
    plan = {"name": "Plan", "description": "", "action": "update", "waves": [{"label": "1", "soak_minutes": 0, "carp_handover": False,
                                                                                "require_approval": False, "group_ids": [group["id"]]}]}
    row = (await client.post("/api/rollouts/plans", json=plan)).json()
    url = f"/api/rollouts/plans/{row['id']}"
    assert (await client.put(url, json={**plan, "description": "one", "expected_updated_at": row["updated_at"]})).status_code == 200
    _assert_generic_with_name(await client.put(url, json={**plan, "description": "two", "expected_updated_at": row["updated_at"]}))


@pytest.mark.asyncio
async def test_hierarchy_group_conflict_stays_exactly_as_it_was(client):
    made = (await client.post("/api/policy-hierarchy/groups", json={"name": "Root", "description": "", "parent_id": None})).json()
    body = {"name": "Root", "description": "", "parent_id": None}
    url = f"/api/policy-hierarchy/groups/{made['id']}"
    assert (await client.put(url, json={**body, "description": "one", "expected_version": made["version"]})).status_code == 200
    stale = await client.put(url, json={**body, "description": "two", "expected_version": made["version"]})
    assert stale.status_code == 409 and stale.json()["detail"] == {"code": GENERIC, "params": {}}   # these edits are not in the audit trail: no name to give
