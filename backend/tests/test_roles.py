"""R29: custom roles. A role is a set of permissions; accounts hold one role; a token never does more than its account."""
import uuid

import pytest
from sqlalchemy import select

from app import permissions
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.role import OidcRoleMapping, Role
from app.models.user import AdminUser
from app.services import oidc_service
from tests.test_api_tokens import PASSWORD, _bearer, _login

PW = "custom-role-password-1"


async def _role(client, name="Auditor", perms=("audit.read", "audit.export"), **extra):
    resp = await client.post("/api/roles", json={"name": name, "permissions": list(perms), **extra})
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _account(client, username, role):
    resp = await client.post("/api/users", json={"username": username, "password": PW, "role": role})
    assert resp.status_code == 201, resp.text
    return await _login(username, PW)


def _code(resp):
    return resp.json()["detail"]["code"]


# ── The catalogue and the list ───────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_catalogue_and_the_built_in_roles_are_listed(client):
    catalogue = (await client.get("/api/permissions")).json()
    assert {p["name"] for p in catalogue} == set(permissions.BY_NAME)
    roles = {r["key"]: r for r in (await client.get("/api/roles")).json()}
    assert list(roles)[:3] == ["admin", "operator", "read_only"] and all(roles[k]["builtin"] for k in ("admin", "operator", "read_only"))
    assert set(roles["admin"]["permissions"]) == permissions.ALL
    admins = [u for u in (await client.get("/api/users")).json() if u["role"] == "admin"]
    assert roles["admin"]["accounts"] == len(admins) >= 1   # other tests leave accounts behind, so count them instead of assuming one
    assert "policy.deploy" not in roles["read_only"]["permissions"] and "policy.write" in roles["operator"]["permissions"]


@pytest.mark.asyncio
async def test_everybody_may_read_the_roles_but_only_an_admin_changes_them(client):
    op = await _account(client, "op-roles", "operator")
    try:
        assert (await op.get("/api/roles")).status_code == 200 and (await op.get("/api/permissions")).status_code == 200
        denied = await op.post("/api/roles", json={"name": "Mine", "permissions": ["audit.read"]})
        assert denied.status_code == 403 and _code(denied) == "ADMIN_REQUIRED"
    finally:
        await op.aclose()


# ── Making roles ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_role_is_made_from_a_name_and_a_choice_of_permissions(client):
    role = await _role(client, name="Network Auditor", description="reads the audit", perms=("audit.read", "security.read", "audit.read"))
    assert role["key"] == "network-auditor" and role["builtin"] is False
    assert role["permissions"] == ["audit.read", "security.read"]                          # sorted, once
    assert role["accounts"] == 0 and role["updated_by"] == "admin"


@pytest.mark.asyncio
@pytest.mark.parametrize("payload,status,code", [
    ({"name": "Admin", "permissions": []}, 409, "ROLE_EXISTS"),                              # a name the built-in roles use
    ({"name": "x", "key": "admin", "permissions": []}, 422, "ROLE_INVALID"),                 # a key the built-in roles use
    ({"name": "x", "key": "Bad Key", "permissions": []}, 422, "ROLE_INVALID"),
    ({"name": "x", "key": "a", "permissions": []}, 422, "ROLE_INVALID"),
    ({"name": "x", "key": "-lead", "permissions": []}, 422, "ROLE_INVALID"),
    ({"name": "x", "key": "double--dash", "permissions": []}, 422, "ROLE_INVALID"),
    ({"name": "Fine", "permissions": ["no.such"]}, 422, "ROLE_PERMISSION_UNKNOWN"),
    ({"name": "!!!", "permissions": []}, 422, "ROLE_INVALID"),                               # nothing left of the name for a key
])
async def test_a_bad_role_is_refused(client, payload, status, code):
    resp = await client.post("/api/roles", json=payload)
    assert resp.status_code == status and _code(resp) == code, resp.text


@pytest.mark.asyncio
async def test_a_role_name_exists_once_whatever_the_case(client):
    await _role(client, name="Auditor")
    again = await client.post("/api/roles", json={"name": "auditor", "permissions": []})
    assert again.status_code == 409 and _code(again) == "ROLE_EXISTS"


# ── What an account with such a role can do ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_auditor_sees_the_audit_and_nothing_else(client):
    await _role(client, name="Auditor", perms=("audit.read", "audit.export"))
    auditor = await _account(client, "anna-audit", "auditor")
    try:
        assert (await auditor.get("/api/audit")).status_code == 200
        assert (await auditor.get("/api/audit/changes", params={"since": "2020-01-01T00:00:00Z"})).status_code == 200
        assert (await auditor.get("/api/settings/audit-export")).status_code == 403            # audit.export is for ADMINISTERING the export: not held for reading settings
        for method, path in (("GET", "/api/hosts"), ("GET", "/api/rules"), ("GET", "/api/logs"), ("GET", "/api/settings/backups"),
                             ("POST", "/api/rules"), ("POST", "/api/groups"), ("DELETE", "/api/users/" + str(uuid.uuid4())), ("GET", "/api/metrics")):
            resp = await auditor.request(method, path, json={} if method != "GET" else None)
            assert resp.status_code == 403 and _code(resp) == "PERMISSION_MISSING", (method, path, resp.text)
        me = (await auditor.get("/api/auth/me")).json()
        assert me["role"] == "auditor" and set(me["permissions"]) == {"audit.read", "audit.export"}
    finally:
        await auditor.aclose()


@pytest.mark.asyncio
async def test_a_role_that_prepares_but_may_not_deploy_cannot_deploy_even_with_a_token(client):
    await _role(client, name="Drafter", perms=("policy.read", "policy.write", "hosts.read"))
    drafter = await _account(client, "dora-draft", "drafter")
    try:
        assert (await drafter.post("/api/groups", json={"name": "drafts"})).status_code == 201       # preparing: yes
        assert (await drafter.post(f"/api/rules/{uuid.uuid4()}/deploy")).status_code == 403            # deploying: no, whatever the governance switch says
        token = (await drafter.post("/api/tokens", json={"name": "ci", "scope": "deploy", "current_password": PW})).json()
        async with _bearer(token["token"]) as api:
            assert (await api.get("/api/rules")).status_code == 200
            assert (await api.post(f"/api/rules/{uuid.uuid4()}/deploy")).status_code == 403
            assert (await api.get("/api/auth/me")).json()["permissions"] == ["hosts.read", "policy.read", "policy.write"]
    finally:
        await drafter.aclose()


@pytest.mark.asyncio
async def test_the_scopes_offered_follow_what_the_account_holds(client):
    await _role(client, name="Viewer", perms=("audit.read",))
    viewer = await _account(client, "vera-view", "viewer")
    try:
        denied = await viewer.post("/api/tokens", json={"name": "a", "scope": "deploy", "current_password": PW})
        assert denied.status_code == 403 and _code(denied) == "API_TOKEN_SCOPE_TOO_HIGH"
        assert (await viewer.post("/api/tokens", json={"name": "b", "scope": "read", "current_password": PW})).status_code == 201
    finally:
        await viewer.aclose()


@pytest.mark.asyncio
async def test_changing_a_role_takes_effect_on_the_next_request(client):
    role = await _role(client, name="Looker", perms=("hosts.read",))
    looker = await _account(client, "lars-look", "looker")
    try:
        assert (await looker.get("/api/hosts")).status_code == 200 and (await looker.get("/api/rules")).status_code == 403
        changed = await client.put(f"/api/roles/{role['key']}", json={"name": "Looker", "permissions": ["hosts.read", "policy.read"]})
        assert changed.status_code == 200 and changed.json()["accounts"] == 1
        assert (await looker.get("/api/rules")).status_code == 200                               # the same session, no new sign-in
        await client.put(f"/api/roles/{role['key']}", json={"name": "Looker", "permissions": ["hosts.read"]})
        assert (await looker.get("/api/rules")).status_code == 403
    finally:
        await looker.aclose()


@pytest.mark.asyncio
async def test_an_account_whose_role_vanished_holds_nothing(client):
    await _role(client, name="Ghost", perms=("hosts.read",))
    ghost = await _account(client, "gus-ghost", "ghost")
    try:
        async with SessionLocal() as db:
            await db.delete(await db.get(Role, "ghost"))
            await db.commit()
        assert (await ghost.get("/api/hosts")).status_code == 403
        assert (await ghost.get("/api/auth/me")).json()["permissions"] == []
    finally:
        await ghost.aclose()


# ── Nobody hands out more than they hold ─────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_nobody_makes_or_assigns_a_role_that_does_more_than_they_may(client):
    await _role(client, name="Role Keeper", perms=("roles.manage", "users.manage", "audit.read"))
    await _role(client, name="Deployer", perms=("policy.deploy", "policy.read"))
    keeper = await _account(client, "kim-keeper", "role-keeper")
    try:
        too_much = await keeper.post("/api/roles", json={"name": "Sneaky", "permissions": ["audit.read", "policy.deploy"]})
        assert too_much.status_code == 403 and _code(too_much) == "ROLE_PERMISSION_NOT_YOURS" and "policy.deploy" in too_much.json()["detail"]["params"]["permissions"]
        fine = await keeper.post("/api/roles", json={"name": "Small", "permissions": ["audit.read"]})
        assert fine.status_code == 201
        # an existing role with more than the keeper holds cannot be handed to an account by the keeper, nor made bigger by them
        resp = await keeper.post("/api/users", json={"username": "nina", "password": PW, "role": "deployer"})
        assert resp.status_code == 403 and _code(resp) == "ROLE_PERMISSION_NOT_YOURS"
        assert (await keeper.post("/api/users", json={"username": "nina", "password": PW, "role": "small"})).status_code == 201
        grow = await keeper.put("/api/roles/small", json={"name": "Small", "permissions": ["audit.read", "hosts.manage"]})
        assert grow.status_code == 403 and _code(grow) == "ROLE_PERMISSION_NOT_YOURS"
        # a role that holds more than the keeper does is not theirs to strip down or to remove either
        shrink = await keeper.put("/api/roles/deployer", json={"name": "Deployer", "permissions": ["policy.read"]})
        assert shrink.status_code == 403 and _code(shrink) == "ROLE_PERMISSION_NOT_YOURS"
        gone = await keeper.delete("/api/roles/deployer")
        assert gone.status_code == 403 and _code(gone) == "ROLE_PERMISSION_NOT_YOURS"
        assert (await client.put("/api/roles/deployer", json={"name": "Deployer", "permissions": ["policy.read"]})).status_code == 200   # the admin may
        keep = await keeper.put("/api/roles/small", json={"name": "Small (renamed)", "permissions": ["audit.read"]})
        assert keep.status_code == 200 and keep.json()["name"] == "Small (renamed)"
    finally:
        await keeper.aclose()


@pytest.mark.asyncio
async def test_a_role_cannot_be_given_to_an_account_that_does_not_exist_as_a_role(client):
    resp = await client.post("/api/users", json={"username": "olga", "password": PW, "role": "nonexistent"})
    assert resp.status_code == 422 and _code(resp) == "ROLE_NOT_FOUND"
    made = await client.post("/api/users", json={"username": "otto", "password": PW, "role": "read_only"})
    bad = await client.patch(f"/api/users/{made.json()['id']}/role", json={"role": "nonexistent"})
    assert bad.status_code == 422 and _code(bad) == "ROLE_NOT_FOUND"
    assert (await client.patch(f"/api/users/{made.json()['id']}/role", json={"role": "operator"})).status_code == 200


# ── Changing and removing ────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_built_in_roles_cannot_be_changed_or_removed(client):
    for key in ("admin", "operator", "read_only"):
        put = await client.put(f"/api/roles/{key}", json={"name": key, "permissions": []})
        assert put.status_code == 409 and _code(put) == "ROLE_BUILTIN"
        delete = await client.delete(f"/api/roles/{key}")
        assert delete.status_code == 409 and _code(delete) == "ROLE_BUILTIN"
    assert (await client.put("/api/roles/ghost", json={"name": "x", "permissions": []})).status_code == 404
    assert (await client.delete("/api/roles/ghost")).status_code == 404


@pytest.mark.asyncio
async def test_a_role_in_use_cannot_be_removed(client):
    await _role(client, name="Busy", perms=("hosts.read",))
    worker = await _account(client, "walt-work", "busy")
    await worker.aclose()
    async with SessionLocal() as db:
        db.add(OidcRoleMapping(position=1, group="busy-group", role_key="busy"))
        await db.commit()
    refused = await client.delete("/api/roles/busy")
    assert refused.status_code == 409 and _code(refused) == "ROLE_IN_USE"
    assert refused.json()["detail"]["params"] == {"accounts": 1, "sso_groups": 1}
    async with SessionLocal() as db:
        await db.execute(OidcRoleMapping.__table__.delete())
        user = await db.scalar(select(AdminUser).where(AdminUser.username == "walt-work"))
        user.role = "read_only"
        await db.commit()
    assert (await client.delete("/api/roles/busy")).status_code == 204


@pytest.mark.asyncio
async def test_every_change_to_a_role_is_audited_with_the_permissions_before_and_after(client):
    await _role(client, name="Traced", perms=("hosts.read",))
    await client.put("/api/roles/traced", json={"name": "Traced", "permissions": ["hosts.read", "policy.read"]})
    await client.delete("/api/roles/traced")
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "role", AuditEvent.status == "success").order_by(AuditEvent.created_at))).all()
    assert [r.action for r in rows] == ["create", "edit", "delete"]
    assert rows[1].details["permissions_before"] == ["hosts.read"] and rows[1].details["permissions"] == ["hosts.read", "policy.read"]
    assert all(r.actor == "admin" and r.entity_name == "Traced" for r in rows)


# ── Single sign-on ───────────────────────────────────────────────────────────────────────────────────────────

def _cfg(rows=(), **legacy):
    class Cfg:
        admin_group = operator_group = read_only_group = None
        role_mappings = list(rows)
    cfg = Cfg()
    for k, v in legacy.items():
        setattr(cfg, k, v)
    return cfg


def test_the_first_matching_row_decides_and_the_old_three_fields_still_work_without_rows():
    assert oidc_service.role_for(_cfg([("Staff", "auditor"), ("Admins", "admin")]), ["admins", "staff"]) == "auditor"      # order, not rank
    assert oidc_service.role_for(_cfg([("Admins", "admin"), ("Staff", "auditor")]), ["Staff", "ADMINS"]) == "admin"
    assert oidc_service.role_for(_cfg([("Staff", "auditor")]), ["other"]) is None
    legacy = _cfg(admin_group="Admins", operator_group="Ops", read_only_group="Everyone")
    assert oidc_service.role_for(legacy, ["Everyone", "Ops"]) == "operator"                                                    # most privileged first, as before
    assert oidc_service.role_for(legacy, ["Everyone", "Admins"]) == "admin"
    assert oidc_service.mappings(_cfg([("  ", "admin")])) == []                                                             # a blank group never matches


@pytest.mark.asyncio
async def test_the_group_list_is_saved_read_back_and_checked(client):
    await _role(client, name="Auditor", perms=("audit.read",))
    saved = await client.put("/api/settings/oidc", json={"role_mappings": [{"group": "Staff", "role": "auditor"}, {"group": "Admins", "role": "admin"}]})
    assert saved.status_code == 200, saved.text
    assert saved.json()["role_mappings"] == [{"group": "Staff", "role": "auditor"}, {"group": "Admins", "role": "admin"}]
    assert saved.json()["admin_group"] == "Admins" and saved.json()["operator_group"] is None            # the old fields follow the list
    again = (await client.get("/api/settings/oidc")).json()
    assert [m["group"] for m in again["role_mappings"]] == ["Staff", "Admins"]
    unknown = await client.put("/api/settings/oidc", json={"role_mappings": [{"group": "X", "role": "nonexistent"}]})
    assert unknown.status_code == 422 and _code(unknown) == "ROLE_NOT_FOUND"
    assert len((await client.get("/api/settings/oidc")).json()["role_mappings"]) == 2                    # the failed save changed nothing
    cleared = (await client.put("/api/settings/oidc", json={"role_mappings": []})).json()
    assert cleared["role_mappings"] == [] and cleared["admin_group"] is None


@pytest.mark.asyncio
async def test_the_old_fields_in_a_request_become_the_rows(client):
    saved = (await client.put("/api/settings/oidc", json={"admin_group": "Admins", "read_only_group": "Everyone"})).json()
    assert saved["role_mappings"] == [{"group": "Admins", "role": "admin"}, {"group": "Everyone", "role": "read_only"}]


@pytest.mark.asyncio
async def test_a_group_cannot_be_mapped_to_a_role_the_editor_could_not_hand_out(client):
    await _role(client, name="Sso Keeper", perms=("settings.write", "audit.read"))
    await _role(client, name="Deployer", perms=("policy.deploy",))
    keeper = await _account(client, "sue-sso", "sso-keeper")
    try:
        resp = await keeper.put("/api/settings/oidc", json={"role_mappings": [{"group": "G", "role": "deployer"}]})
        assert resp.status_code == 403 and _code(resp) == "ROLE_PERMISSION_NOT_YOURS"
        assert (await keeper.put("/api/settings/oidc", json={"role_mappings": [{"group": "G", "role": "sso-keeper"}]})).status_code == 200
    finally:
        await keeper.aclose()


# ── Review findings of 1.42 (Opus review, H1, H2, L1, L4) ────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_h1_a_user_manager_cannot_take_over_an_account_that_holds_more(client):
    """A "helpdesk" role with users.manage must not reset, re-role or delete an administrator (that would be the admin's sign-in)."""
    await _role(client, name="Helpdesk", perms=("users.manage", "users.read", "audit.read"))
    helpdesk = await _account(client, "hanna-help", "helpdesk")
    admin_id = (await client.get("/api/users")).json()
    admin_id = next(u["id"] for u in admin_id if u["username"] == "admin")
    await _role(client, name="Tiny", perms=("audit.read",))
    small = (await client.post("/api/users", json={"username": "viewer-h1", "password": PW, "role": "tiny"})).json()["id"]
    try:
        for method, path, body in (
            ("post", f"/api/users/{admin_id}/reset-password", {"new_password": "taken-over-password-1"}),
            ("post", f"/api/users/{admin_id}/reset-2fa", None),
            ("patch", f"/api/users/{admin_id}/role", {"role": "read_only"}),
            ("patch", f"/api/users/{admin_id}/role", {"role": "tiny"}),      # a role the helpdesk may hand out: the TARGET is what is refused
            ("delete", f"/api/users/{admin_id}", None),
        ):
            resp = await getattr(helpdesk, method)(path, **({"json": body} if body is not None else {}))
            assert resp.status_code == 403 and _code(resp) == "ROLE_PERMISSION_NOT_YOURS", (method, path, resp.text)
        # an account that holds no more than the helpdesk does is theirs to manage
        assert (await helpdesk.post(f"/api/users/{small}/reset-password", json={"new_password": "fresh-password-123"})).status_code == 200
        assert (await helpdesk.post(f"/api/users/{small}/reset-2fa")).status_code == 200
    finally:
        await helpdesk.aclose()
    assert (await client.post(f"/api/users/{small}/reset-password", json={"new_password": "admin-did-this-123"})).status_code == 200


@pytest.mark.asyncio
async def test_l4_nobody_changes_their_own_role(client):
    me = next(u["id"] for u in (await client.get("/api/users")).json() if u["username"] == "admin")
    resp = await client.patch(f"/api/users/{me}/role", json={"role": "operator"})
    assert resp.status_code == 409 and _code(resp) == "OWN_ROLE_UNCHANGEABLE"


@pytest.mark.asyncio
async def test_h2_the_provider_cannot_be_repointed_while_a_group_leads_to_a_role_the_editor_lacks(client):
    """settings.write alone must not be a way to administrator: the stored "group X -> admin" row stays when only the issuer changes."""
    await _role(client, name="Sso Editor", perms=("settings.write", "audit.read"))
    assert (await client.put("/api/settings/oidc", json={"role_mappings": [{"group": "Admins", "role": "admin"}]})).status_code == 200
    editor = await _account(client, "erik-editor", "sso-editor")
    try:
        for change in ({"issuer": "https://evil.example"}, {"groups_claim": "mine"}, {"enabled": True}, {"display_name": "x"}):
            resp = await editor.put("/api/settings/oidc", json=change)
            assert resp.status_code == 403 and _code(resp) == "ROLE_PERMISSION_NOT_YOURS", (change, resp.text)
    finally:
        await editor.aclose()
    # the administrator still may; and once no row leads above the editor, the editor may too
    assert (await client.put("/api/settings/oidc", json={"display_name": "Corp SSO"})).status_code == 200
    assert (await client.put("/api/settings/oidc", json={"role_mappings": [{"group": "Readers", "role": "sso-editor"}]})).status_code == 200
    editor = await _login("erik-editor", PW)
    try:
        assert (await editor.put("/api/settings/oidc", json={"display_name": "Edited"})).status_code == 200
    finally:
        await editor.aclose()


# ── M1: the route table is the only gate, so it fails closed ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_m1_a_route_the_index_cannot_name_is_refused_not_let_through(client, monkeypatch):
    from app import route_index
    monkeypatch.setattr(route_index, "resolve", lambda app, method, path: None)
    for method, path in (("get", "/api/hosts"), ("get", "/api/users"), ("get", "/api/settings/oidc")):
        resp = await getattr(client, method)(path)
        assert resp.status_code == 403 and _code(resp) == "PERMISSION_MISSING", (path, resp.text)
    monkeypatch.undo()
    # what the router itself does not serve stays a plain 404
    assert (await client.get("/api/this-is-not-a-route")).status_code == 404


@pytest.mark.asyncio
async def test_m1_the_openapi_schema_is_not_treated_as_an_unmapped_route(client, monkeypatch):
    from app import route_index
    monkeypatch.setattr(route_index, "resolve", lambda app, method, path: None)
    assert (await client.get("/api/openapi.json")).status_code == 200


# ── U3b: the account's own answer names its role (the lock texts show the name, never the key) ───────────────

@pytest.mark.asyncio
async def test_me_names_the_role_of_a_custom_role_by_its_display_name(client):
    await _role(client, name="U3b Viewer", perms=("audit.read",))
    viewer = await _account(client, "u3b-name-view", "u3b-viewer")
    try:
        body = (await viewer.get("/api/auth/me")).json()
        assert body["role"] == "u3b-viewer" and body["role_name"] == "U3b Viewer"
    finally:
        await viewer.aclose()
    assert (await client.get("/api/auth/me")).json()["role_name"] == "admin"           # a built-in role has no stored name: the key (the frontend translates it)
