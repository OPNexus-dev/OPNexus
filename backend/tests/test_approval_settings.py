"""R18 (A1): the switch of the approval duty, who may read and change it, the three rights, which firewalls need an approval
(cluster partners always with), the one-open-request-per-object rule of the tables, and that switching off lets go of the queue."""
import uuid

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import permissions
from app.database import SessionLocal
from app.models.approval import ApprovalHost, ApprovalItem, ApprovalRequest, ApprovalSettings
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.services import approval_policy
from tests.approval_support import make_request, set_mode
from tests.test_api_tokens import _bearer
from tests.test_roles import _account, _role
from tests.test_rules import _create_host

GENERIC_CONFLICT = "EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87"


def _code(resp):
    return resp.json()["detail"]["code"]


async def _fw(client, respx_mock, name, cluster=None):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, name, f"https://{name}.test")
    if cluster:
        assert (await client.patch(f"/api/hosts/{host['id']}", json={"cluster_name": cluster})).status_code == 200
    return host


async def _only_admin(client):
    """admin_users survives the whole test session: accounts of earlier tests (administrators, holders of a deciding role) would count as approvers."""
    for u in (await client.get("/api/users")).json():
        if u["username"] != "admin":
            assert (await client.delete(f"/api/users/{u['id']}")).status_code == 204


async def _put(client, **payload):
    return await client.put("/api/settings/approvals", json=payload)


# ── Defaults and the round trip ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_duty_is_off_by_default(client):
    await _only_admin(client)
    body = (await client.get("/api/settings/approvals")).json()
    assert (body["mode"], body["applies_to"], body["allow_self_approval"], body["expiry_hours"]) == ("off", "everyone", False, 72)
    assert body["host_ids"] == [] and body["effective_host_ids"] == [] and body["version"] and body["updated_by"] == ""
    assert body["approver_accounts"] == 1            # the bootstrap administrator: the only one who could decide


@pytest.mark.asyncio
async def test_settings_round_trip_and_audit(client, respx_mock):
    a, b = await _fw(client, respx_mock, "fw-a"), await _fw(client, respx_mock, "fw-b")
    resp = await _put(client, mode="selected", applies_to="non_approvers", allow_self_approval=True, expiry_hours=24, host_ids=[a["id"], b["id"]])
    assert resp.status_code == 200, resp.text
    body = (await client.get("/api/settings/approvals")).json()
    assert (body["mode"], body["applies_to"], body["allow_self_approval"], body["expiry_hours"]) == ("selected", "non_approvers", True, 24)
    assert sorted(body["host_ids"]) == sorted([a["id"], b["id"]]) and body["updated_by"] and body["updated_at"]
    async with SessionLocal() as db:
        assert {r.host_id for r in (await db.scalars(select(ApprovalHost))).all()} == {uuid.UUID(a["id"]), uuid.UUID(b["id"])}
        entry = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings", AuditEvent.action == "edit"))).one()
    assert entry.details["changes"]["mode"] == {"old": "off", "new": "selected"}
    assert sorted(entry.details["changes"]["hosts"]["new"]) == ["fw-a", "fw-b"] and entry.details["changes"]["hosts"]["old"] == []
    # taking one out of the list: only the other stays
    assert (await _put(client, host_ids=[b["id"]])).status_code == 200
    assert (await client.get("/api/settings/approvals")).json()["host_ids"] == [b["id"]]


@pytest.mark.asyncio
async def test_a_put_that_changes_nothing_writes_no_audit_entry(client):
    assert (await _put(client, mode="off", expiry_hours=72)).status_code == 200
    async with SessionLocal() as db:
        assert (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings"))).all() == []


@pytest.mark.asyncio
async def test_a_partial_put_keeps_what_it_does_not_name(client):
    assert (await _put(client, mode="all", applies_to="non_approvers", expiry_hours=10)).status_code == 200
    assert (await _put(client, expiry_hours=11)).status_code == 200
    body = (await client.get("/api/settings/approvals")).json()
    assert (body["mode"], body["applies_to"], body["expiry_hours"]) == ("all", "non_approvers", 11)


@pytest.mark.asyncio
async def test_cluster_partners_are_shown_as_included(client, respx_mock):
    a, b = await _fw(client, respx_mock, "pair-a", "pair"), await _fw(client, respx_mock, "pair-b", "pair")
    solo = await _fw(client, respx_mock, "solo")
    await _put(client, mode="selected", host_ids=[a["id"]])
    body = (await client.get("/api/settings/approvals")).json()
    assert body["host_ids"] == [a["id"]] and sorted(body["effective_host_ids"]) == sorted([a["id"], b["id"]]) and solo["id"] not in body["effective_host_ids"]


@pytest.mark.parametrize("payload,field", [
    ({"mode": "sometimes"}, "mode"), ({"applies_to": "nobody"}, "applies_to"), ({"expiry_hours": 0}, "expiry_hours"),
    ({"expiry_hours": 721}, "expiry_hours"), ({"host_ids": ["not-an-id"]}, "host_ids"), ({"host_ids": [str(uuid.uuid4())]}, "host_ids"),
    ({"areas": ["policy", "nonsense"]}, "areas"), ({"areas": []}, "areas"),
])
@pytest.mark.asyncio
async def test_invalid_settings_are_refused_and_nothing_changes(client, payload, field):
    resp = await _put(client, **payload)
    assert resp.status_code == 422 and _code(resp) == "APPROVAL_SETTINGS_INVALID" and resp.json()["detail"]["params"]["field"] == field
    assert (await client.get("/api/settings/approvals")).json()["mode"] == "off"


@pytest.mark.parametrize("payload", [{"mode": "all"}, {"applies_to": "non_approvers"}, {"allow_self_approval": True}, {"expiry_hours": 10}, "hosts",
                                     {"areas": ["policy", "vpn"]}])
@pytest.mark.asyncio
async def test_each_value_the_page_edits_changes_the_version(client, respx_mock, payload):
    host = await _fw(client, respx_mock, "fw-v")
    if payload == "hosts":
        payload = {"host_ids": [host["id"]]}
    before = (await client.get("/api/settings/approvals")).json()["version"]
    assert (await _put(client, **payload)).status_code == 200
    assert (await client.get("/api/settings/approvals")).json()["version"] != before


@pytest.mark.asyncio
async def test_a_stale_version_is_refused_and_a_missing_one_is_not(client):
    v1 = (await client.get("/api/settings/approvals")).json()["version"]
    assert (await _put(client, mode="all", expected_version=v1)).status_code == 200
    stale = await _put(client, mode="off", expected_version=v1)
    assert stale.status_code == 409 and _code(stale) == GENERIC_CONFLICT
    assert (await client.get("/api/settings/approvals")).json()["mode"] == "all"       # not written
    assert (await _put(client, mode="off")).status_code == 200                           # no version: as before


# ── Who may read and change it ─────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_everybody_may_read_but_only_an_administrator_changes_it(client):
    for username, role in (("op-appr", "operator"), ("ro-appr", "read_only")):
        who = await _account(client, username, role)
        try:
            assert (await who.get("/api/settings/approvals")).status_code == 200
            resp = await who.put("/api/settings/approvals", json={"mode": "all"})
            assert resp.status_code == 403, role
        finally:
            await who.aclose()
    assert (await client.get("/api/settings/approvals")).json()["mode"] == "off"


@pytest.mark.asyncio
async def test_a_token_below_admin_cannot_change_it(client):
    from tests.test_api_tokens import PASSWORD
    for scope, status in (("read", 403), ("deploy", 403), ("admin", 403)):      # the duty's switch is session only, whatever the scope (F1)
        token = (await client.post("/api/tokens", json={"name": f"t-{scope}", "scope": scope, "current_password": PASSWORD})).json()
        async with _bearer(token["token"]) as api:
            assert (await api.get("/api/settings/approvals")).status_code == 200
            assert (await api.put("/api/settings/approvals", json={"mode": "off"})).status_code == status, scope


# ── The three rights ────────────────────────────────────────────────────────────────────────────────────────────

def test_the_three_rights_and_who_holds_them():
    names = ("approvals.read", "approvals.request", "approvals.decide")
    assert [permissions.BY_NAME[n].tier for n in names] == ["read", "prepare", "admin"]
    for may_deploy in (True, False):
        admin = permissions.builtin_permissions("admin", operators_may_deploy=may_deploy)
        operator = permissions.builtin_permissions("operator", operators_may_deploy=may_deploy)
        reader = permissions.builtin_permissions("read_only", operators_may_deploy=may_deploy)
        assert set(names) <= admin
        assert {"approvals.read", "approvals.request"} <= operator and "approvals.decide" not in operator       # also while deploying is admin-only
        assert "approvals.read" in reader and not {"approvals.request", "approvals.decide"} & reader
    assert permissions.BY_NAME["approvals.decide"].admin_only
    assert {"approvals.request", "approvals.decide"} <= permissions.CHECKED_IN_CODE


def test_what_a_token_may_hold_of_them():
    admin = permissions.builtin_permissions("admin", operators_may_deploy=True)
    assert {n for n in permissions.effective(admin, "read") if n.startswith("approvals.")} == {"approvals.read"}
    assert {n for n in permissions.effective(admin, "deploy") if n.startswith("approvals.")} == {"approvals.read", "approvals.request"}
    assert {n for n in permissions.effective(admin, "admin") if n.startswith("approvals.")} == {"approvals.read", "approvals.request", "approvals.decide"}


@pytest.mark.asyncio
async def test_an_account_shows_the_rights_it_holds(client):
    me = (await client.get("/api/auth/me")).json()
    assert {"approvals.read", "approvals.request", "approvals.decide"} <= set(me["permissions"])
    op = await _account(client, "op-rights", "operator")
    try:
        mine = set((await op.get("/api/auth/me")).json()["permissions"])
        assert {"approvals.read", "approvals.request"} <= mine and "approvals.decide" not in mine
    finally:
        await op.aclose()


@pytest.mark.asyncio
async def test_the_approver_count_follows_the_roles_including_custom_ones(client):
    await _only_admin(client)
    assert (await client.get("/api/settings/approvals")).json()["approver_accounts"] == 1
    await _role(client, name="Deciders", perms=("approvals.decide", "approvals.read"))
    await _account(client, "dec-1", "deciders")
    await _account(client, "dec-2", "deciders")
    await _account(client, "op-3", "operator")                                  # an operator does not decide
    assert (await client.get("/api/settings/approvals")).json()["approver_accounts"] == 3
    async with SessionLocal() as db:
        assert len(await approval_policy.approver_account_ids(db)) == 3


# ── Which firewalls need an approval ───────────────────────────────────────────────────────────────────────────

async def _host_rows(*names):
    async with SessionLocal() as db:
        rows = {h.name: h for h in (await db.scalars(select(OpnsenseHost))).all()}
        return [rows[n] for n in names]


@pytest.mark.asyncio
async def test_off_needs_nothing_all_needs_everything(client, respx_mock):
    await _fw(client, respx_mock, "fw-1")
    (host,) = await _host_rows("fw-1")
    async with SessionLocal() as db:
        assert await approval_policy.requires(db, host) is False
        assert await approval_policy.required_hosts(db, [host]) == []
    await set_mode("all")
    async with SessionLocal() as db:
        assert await approval_policy.requires(db, host) is True
        assert [h.name for h in await approval_policy.required_hosts(db, [host, host])] == ["fw-1"]            # no duplicates


@pytest.mark.asyncio
async def test_selected_needs_the_picked_firewalls_and_their_partners(client, respx_mock):
    picked = await _fw(client, respx_mock, "pair-1", "pair")
    await _fw(client, respx_mock, "pair-2", "pair")
    await _fw(client, respx_mock, "other-1", "other-pair")
    await _fw(client, respx_mock, "other-2", "other-pair")
    await _fw(client, respx_mock, "loner")
    await set_mode("selected", host_ids=[picked["id"]])
    one, two, o1, o2, loner = await _host_rows("pair-1", "pair-2", "other-1", "other-2", "loner")
    async with SessionLocal() as db:
        assert [await approval_policy.requires(db, h) for h in (one, two, o1, o2, loner)] == [True, True, False, False, False]
        assert [h.name for h in await approval_policy.required_hosts(db, [loner, two, o1])] == ["pair-2"]


@pytest.mark.asyncio
async def test_selected_with_an_empty_list_needs_nothing(client, respx_mock):
    await _fw(client, respx_mock, "fw-e")
    await set_mode("selected")
    (host,) = await _host_rows("fw-e")
    async with SessionLocal() as db:
        assert await approval_policy.requires(db, host) is False


@pytest.mark.asyncio
async def test_reading_the_policy_never_writes():
    async with SessionLocal() as db:
        assert await approval_policy.read_settings(db) is None                    # no row (a cleaned table) means off, and nothing is created
        assert await approval_policy.required_hosts(db, []) == []
        assert not db.new and not db.dirty
    async with SessionLocal() as db:
        assert await db.get(ApprovalSettings, 1) is None


# ── The tables ─────────────────────────────────────────────────────────────────────────────────────────────────

def _item(**over):
    return {"object_kind": "rule", "object_id": str(uuid.uuid4()), "action": "deploy", "host_id": None, "fingerprint": "f" * 64, **over}


@pytest.mark.asyncio
async def test_there_is_one_open_request_per_object_and_action_even_without_a_firewall():
    item = _item()
    await make_request(items=[item])
    with pytest.raises(IntegrityError):
        await make_request(items=[item])                                                  # same object, action, no firewall: NULLs count as equal
    await make_request(items=[{**item, "action": "delete"}])                              # another action
    await make_request(items=[{**item, "host_id": uuid.uuid4()}])                         # another firewall
    await make_request(items=[{**item, "object_id": str(uuid.uuid4())}])                  # another object
    await make_request(items=[{**item, "active": False}], status="executed")              # a finished one does not count
    await make_request(items=[{**item, "active": False}], status="rejected")


@pytest.mark.asyncio
async def test_a_network_change_has_no_object_but_is_still_one_per_firewall():
    host = uuid.uuid4()
    item = _item(object_kind="network", object_id=None, action="execute", host_id=host)
    await make_request(route_key="network.execute", items=[item])
    with pytest.raises(IntegrityError):
        await make_request(route_key="network.execute", items=[item])


@pytest.mark.asyncio
async def test_deleting_a_request_deletes_its_items():
    request_id = await make_request(items=[_item(), _item()])
    async with SessionLocal() as db:
        await db.delete(await db.get(ApprovalRequest, request_id))
        await db.commit()
        assert (await db.scalars(select(ApprovalItem))).all() == []


# ── Switching off ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_switching_off_withdraws_every_open_request_and_leaves_the_rest(client):
    await _put(client, mode="all")
    open_a = await make_request(items=[_item()], requested_by_name="anna")
    open_b = await make_request(items=[_item(action="delete")], requested_by_name="bob")
    running = await make_request(items=[_item(action="remove")], status="approved", nonce="n" * 20)
    done = await make_request(items=[_item(active=False)], status="executed")
    resp = await _put(client, mode="off")
    assert resp.status_code == 200
    async with SessionLocal() as db:
        rows = {r.id: r for r in (await db.scalars(select(ApprovalRequest))).all()}
        assert [(rows[i].status, rows[i].close_reason) for i in (open_a, open_b)] == [("withdrawn", "approvals_disabled")] * 2
        assert rows[running].status == "approved" and rows[done].status == "executed"          # being executed / finished: not touched
        active = {(i.request_id) for i in (await db.scalars(select(ApprovalItem).where(ApprovalItem.active))).all()}
        assert active == {running}
        withdrawals = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval", AuditEvent.action == "withdraw"))).all()
        assert {e.entity_id for e in withdrawals} == {str(open_a), str(open_b)} and all(e.details["close_reason"] == "approvals_disabled" for e in withdrawals)
        edit = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings", AuditEvent.details["changes"]["mode"]["new"].as_string() == "off"))).one()
        assert sorted(edit.details["withdrawn"]) == sorted([str(open_a), str(open_b)])


@pytest.mark.asyncio
async def test_changing_the_mode_between_on_states_keeps_the_queue(client, respx_mock):
    host = await _fw(client, respx_mock, "fw-keep")
    await _put(client, mode="all")
    request_id = await make_request(items=[_item()])
    assert (await _put(client, mode="selected", host_ids=[host["id"]])).status_code == 200
    async with SessionLocal() as db:
        assert (await db.get(ApprovalRequest, request_id)).status == "open"


# ── Q-1: the areas (kinds of change) ────────────────────────────────────────────────────────────────────────────────

ALL_AREAS = ["policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids"]
OFFERED = ["policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids"]        # the areas that have a route in this release (every area, since B-2a)


@pytest.mark.asyncio
async def test_a_fresh_installation_has_every_area_under_the_duty_and_offers_the_ones_with_routes(client):
    await _only_admin(client)
    body = (await client.get("/api/settings/approvals")).json()
    assert body["areas"] == ALL_AREAS and body["available_areas"] == OFFERED
    assert (await client.get("/api/approvals/summary")).json()["areas"] == []                    # the duty is off: nothing to show


@pytest.mark.asyncio
async def test_the_areas_round_trip_in_the_positive_view_and_the_audit_says_what_was_taken_out(client):
    assert (await _put(client, mode="all")).status_code == 200
    resp = await _put(client, areas=["policy", "vpn", "certificates", "network", "accounts", "plugins"])
    assert resp.status_code == 200, resp.text
    assert resp.json()["areas"] == ["policy", "vpn", "certificates", "network", "accounts", "plugins"]      # "system" and "ids" are out; the areas without a route stay under the duty
    assert (await client.get("/api/settings/approvals")).json()["areas"] == resp.json()["areas"]
    async with SessionLocal() as db:
        assert (await db.get(ApprovalSettings, 1)).exempt_areas == ["ids", "system"]               # stored sorted
        entry = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings", AuditEvent.details["weakened"].as_string().contains("areas_removed")))).one()
    assert entry.details["weakened"] == ["areas_removed"] and entry.details["areas_removed"] == ["system", "ids"] and entry.details["switched_off"] is False
    assert entry.details["changes"]["areas"] == {"old": ALL_AREAS, "new": [a for a in ALL_AREAS if a not in ("system", "ids")]}
    assert entry.message == "Freigabepflicht abgeschwächt"
    summary = (await client.get("/api/approvals/summary")).json()
    assert summary["enabled"] is True and summary["areas"] == resp.json()["areas"]


@pytest.mark.asyncio
async def test_a_put_without_areas_keeps_them_and_one_with_the_same_areas_writes_nothing(client):
    await _put(client, mode="all", areas=["policy", "vpn"])
    assert (await _put(client, expiry_hours=5)).status_code == 200
    assert (await client.get("/api/settings/approvals")).json()["areas"] == ["policy", "vpn"]
    async with SessionLocal() as db:
        before = len((await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings"))).all())
    assert (await _put(client, areas=["vpn", "policy"])).status_code == 200                       # the same set, another order
    async with SessionLocal() as db:
        assert len((await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings"))).all()) == before


@pytest.mark.asyncio
async def test_an_unknown_area_and_none_left_are_refused_and_nothing_changes(client):
    await _put(client, mode="all", areas=["policy", "vpn"])
    for payload, reason in (({"areas": ["policy", "nonsense"]}, "unknown_area"), ({"areas": []}, "none_left")):
        resp = await _put(client, **payload)
        assert resp.status_code == 422 and _code(resp) == "APPROVAL_SETTINGS_INVALID", payload
        assert resp.json()["detail"]["params"] == {"field": "areas", "reason": reason}, resp.text
    body = (await client.get("/api/settings/approvals")).json()
    assert body["mode"] == "all" and body["areas"] == ["policy", "vpn"]


@pytest.mark.asyncio
async def test_an_area_without_a_route_cannot_be_taken_out_and_one_that_is_exempt_can_come_back(client):
    await _put(client, mode="all")
    await _put(client, areas=["policy"])
    resp = await _put(client, areas=ALL_AREAS)       # the page sends the offered areas it shows ticked
    assert resp.status_code == 200 and resp.json()["areas"] == ALL_AREAS
    async with SessionLocal() as db:
        assert (await db.get(ApprovalSettings, 1)).exempt_areas == []
        entries = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings").order_by(AuditEvent.created_at))).all()
    assert [e.details["weakened"] for e in entries] == [[], ["areas_removed"], []]                # switching on is none, taking an area out is one, taking it back in is none


@pytest.mark.asyncio
async def test_switching_on_with_areas_taken_out_raises_no_weakening_and_switching_off_is_switched_off(client):
    assert (await _put(client, mode="all", areas=["policy", "vpn"])).status_code == 200
    assert (await _put(client, mode="off")).status_code == 200
    async with SessionLocal() as db:
        entries = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings").order_by(AuditEvent.created_at))).all()
    assert [e.details["weakened"] for e in entries] == [[], ["switched_off"]]


@pytest.mark.asyncio
async def test_taking_an_area_out_leaves_the_open_requests_standing(client):
    await _put(client, mode="all")
    open_id = await make_request(items=[_item()])
    assert (await _put(client, areas=["vpn", "certificates", "network", "system"])).status_code == 200
    async with SessionLocal() as db:
        assert (await db.get(ApprovalRequest, open_id)).status == "open"


@pytest.mark.asyncio
async def test_a_stale_areas_value_in_the_database_counts_for_nothing_and_a_put_cleans_it(client):
    await _put(client, mode="all")
    async with SessionLocal() as db:
        (await db.get(ApprovalSettings, 1)).exempt_areas = ["system", "renamed-later"]
        await db.commit()
    body = (await client.get("/api/settings/approvals")).json()
    assert body["areas"] == [a for a in ALL_AREAS if a != "system"]
    assert (await _put(client, areas=ALL_AREAS)).status_code == 200
    async with SessionLocal() as db:
        assert (await db.get(ApprovalSettings, 1)).exempt_areas == []


@pytest.mark.asyncio
async def test_a_token_cannot_change_the_areas(client):
    from tests.test_api_tokens import PASSWORD
    await _put(client, mode="all")
    token = (await client.post("/api/tokens", json={"name": "t-areas", "scope": "admin", "current_password": PASSWORD})).json()
    async with _bearer(token["token"]) as api:
        assert (await api.put("/api/settings/approvals", json={"areas": ["policy"]})).status_code == 403
    assert (await client.get("/api/settings/approvals")).json()["areas"] == ALL_AREAS
