"""Helpers for the tests of the approval requests (lifecycle, execution, security, accounts): people, a firewall with rules, the gate in
front of the rule routes, and a tap on the call the approval makes.

The gate lines in the routers belong to another package (A3, "Einbau in die Schreibpfade"). Here the gate is put in front of the same
code by ``gate_rules`` / ``gate_network`` (monkeypatch), at the very place the design names: right after the object is loaded and before
the endpoint's own checks. With the real lines merged the patch only checks twice.
"""
import uuid
from types import SimpleNamespace

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models.approval import ApprovalRequest
from app.models.audit import AuditEvent
from app.models.user import AdminUser
from app.services import approval_executor, approval_gate, audit_service
from tests import test_rules

PW = "approver-pass-12345"


# ── People ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

MADE_USERS: set[str] = set()      # accounts this helper made: conftest's _clean_tables deletes them after the test (admin_users survives the session)


async def make_user(client, username: str, role: str = "operator") -> uuid.UUID:
    """A fresh account (admin_users survives the test session: one left by an earlier test is deleted first, and conftest deletes it after the test)."""
    MADE_USERS.add(username)
    for u in (await client.get("/api/users")).json():
        if u["username"] == username:
            assert (await client.delete(f"/api/users/{u['id']}")).status_code == 204
    resp = await client.post("/api/users", json={"username": username, "password": PW, "role": role})
    assert resp.status_code == 201, resp.text
    return uuid.UUID(resp.json()["id"])


async def login(username: str, password: str = PW) -> AsyncClient:
    ac = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    resp = await ac.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return ac


async def user_id(username: str) -> uuid.UUID:
    async with SessionLocal() as db:
        return (await db.scalar(select(AdminUser.id).where(AdminUser.username == username)))


async def demote_other_admins(client, keep: str = "admin") -> None:
    """admin_users survives the whole test session: other admin accounts left by earlier tests must not count as approvers."""
    for u in (await client.get("/api/users")).json():
        if u["role"] == "admin" and u["username"] != keep:
            resp = await client.patch(f"/api/users/{u['id']}/role", json={"role": "read_only"})
            assert resp.status_code == 200, resp.text


async def login_with_token(username: str, scope: str = "deploy") -> tuple[AsyncClient, AsyncClient, str]:
    """(browser client, token client, token id) of an account."""
    browser = await login(username)
    resp = await browser.post("/api/tokens", json={"name": f"t-{uuid.uuid4().hex[:6]}", "scope": scope, "current_password": PW})
    assert resp.status_code == 201, resp.text
    api = AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"Authorization": f"Bearer {resp.json()['token']}"})
    return browser, api, resp.json()["id"]


# ── Firewalls and rules ─────────────────────────────────────────────────────────────────────────────────────────────────────────

def mock_vip(respx_mock) -> None:
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


def mock_deploy(respx_mock, base_url="https://fw1.test", uuid_="abc-123"):
    """The two calls of a rule deploy; returns (addRule route, apply route) so a test can count what reached the firewall."""
    add = respx_mock.post(f"{base_url}/api/firewall/filter/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": uuid_}))
    apply = respx_mock.post(f"{base_url}/api/firewall/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    return add, apply


async def simple_world(client, respx_mock, rules: int = 1, host_name: str = "fw1") -> dict:
    """One firewall and ``rules`` central rules aimed at it (nothing deployed yet)."""
    mock_vip(respx_mock)
    host = await test_rules._create_host(client, host_name, f"https://{host_name}.test")
    ids = []
    for n in range(rules):
        resp = await client.post("/api/rules", json=test_rules._rule_payload([host["id"]], description=f"Allow {22 + n}", destination_port=str(22 + n)))
        assert resp.status_code == 201, resp.text
        ids.append(resp.json()["id"])
    return {"host": host, "host_id": host["id"], "rule": ids[0], "rules": ids, "base_url": f"https://{host_name}.test"}


async def preview_token(client, rule_id: str) -> str:
    resp = await client.get(f"/api/rules/{rule_id}/preview")
    assert resp.status_code == 200, resp.text
    return resp.json()["token"]


async def edit_rule(client, rule_id: str, **changes) -> None:
    """Change the draft of a rule (the way the page does: the whole rule and the version it was read at)."""
    current = next(r for r in (await client.get("/api/rules")).json() if r["id"] == rule_id)
    payload = test_rules._rule_payload(current["target_host_ids"], **changes, expected_updated_at=current["updated_at"])
    resp = await client.put(f"/api/rules/{rule_id}", json=payload)
    assert resp.status_code == 200, resp.text


def deploy_call(rule_id: str, token: str | None = None, **body) -> dict:
    body = {**({"preview_token": token} if token else {}), **body}
    return {"method": "POST", "path": f"/api/rules/{rule_id}/deploy", **({"body": body} if body else {})}


async def ask(client, call: dict, comment: str = "please roll this out"):
    return await client.post("/api/approvals", json={"call": call, "comment": comment})


async def ask_ok(client, call: dict, comment: str = "please roll this out") -> dict:
    resp = await ask(client, call, comment)
    assert resp.status_code == 201, resp.text
    return resp.json()


async def row_of(approval_id) -> ApprovalRequest:
    async with SessionLocal() as db:
        return await db.get(ApprovalRequest, uuid.UUID(str(approval_id)))


async def audit_of(action: str | None = None, kind: str = "approval", status: str | None = None) -> list[AuditEvent]:
    async with SessionLocal() as db:
        query = select(AuditEvent).where(AuditEvent.kind == kind)
        if action:
            query = query.where(AuditEvent.action == action)
        if status:
            query = query.where(AuditEvent.status == status)
        return list((await db.scalars(query.order_by(AuditEvent.created_at))).all())


def code_of(resp) -> str:
    return resp.json()["detail"]["code"]


# ── The gate in front of the rule routes (what package A3 builds into the routers) ────────────────────────────────────────

def gate_rules(monkeypatch) -> None:
    """``await approval_gate.enforce("rules.deploy", db, rule)`` right after the rule is loaded, before the preview-token check; the
    same for delete and remove (told apart by the action the middleware put in the audit context)."""
    from app.routers import rules
    original = rules._deploy_checked

    async def deploy(db, rule_id, *args, **kwargs):
        await approval_gate.enforce("rules.deploy", db, await rules._load_rule(db, rule_id))
        return await original(db, rule_id, *args, **kwargs)
    monkeypatch.setattr(rules, "_deploy_checked", deploy)

    refuse = rules._refuse_unacknowledged_removal

    async def removal(db, rule, hosts, acknowledged):
        action = (audit_service.context.get() or {}).get("action")
        if action == "delete":
            await approval_gate.enforce("rules.delete", db, rule)
        elif action == "remove":
            await approval_gate.enforce("rules.remove", db, rule, host=hosts[0])
        return await refuse(db, rule, hosts, acknowledged)
    monkeypatch.setattr(rules, "_refuse_unacknowledged_removal", removal)


def gate_network(monkeypatch, calls: list | None = None, risks: tuple[str, ...] = ()) -> list:
    """A network change with the gate in front of it and a fake firewall behind it: ``preview`` answers a token made of what was sent
    (secrets included) and the risks ``risks`` (codes), ``execute`` records what it was given (``acknowledged_risks`` as the endpoint got it:
    None = the call carried no list). Returns the list of recorded executions."""
    import hashlib
    import json

    from app.services import network_change_service as svc
    executed = calls if calls is not None else []

    async def preview(db, host, kind, action, uuid_, fields):
        token = hashlib.sha256(json.dumps([str(host.id), kind, action, uuid_, fields], sort_keys=True).encode()).hexdigest()
        return {"token": token, "kind": kind, "action": action, "uuid": uuid_, "host_id": str(host.id), "host_name": host.name,
                "changes": [{"field": k, "before": None, "after": "(gesetzt)" if k in svc.SECRET_FIELDS.get(kind, set()) else v} for k, v in fields.items()],
                "risks": [{"code": code, "params": {}} for code in risks], "warnings": [], "blocks": [], "requires_acknowledgement": bool(risks),
                "management_device": None, "can_execute": True, "_fields": fields}

    async def execute(db, host, kind, action, uuid_, fields, token, acknowledged, *, acknowledged_risks=None, undo_of=None):
        await approval_gate.enforce("network.execute", db, host, payload=SimpleNamespace(
            model_dump=lambda: {"kind": kind, "action": action, "uuid": uuid_, "fields": fields, "preview_token": token, "acknowledge": acknowledged,
                                "acknowledged_risks": acknowledged_risks}))
        executed.append({"host": host.name, "kind": kind, "action": action, "fields": dict(fields), "token": token, "acknowledged": acknowledged,
                         "acknowledged_risks": acknowledged_risks})
        return {"status": "ok", "uuid": "new-uuid", "verified": True, "mismatches": [], "backup_id": "b-1"}

    monkeypatch.setattr(svc, "preview", preview)
    monkeypatch.setattr(svc, "execute", execute)
    return executed


# ── A tap on the call the approval makes ───────────────────────────────────────────────────────────────────────────────────────

class Tap:
    """Records every call ``approval_executor.run`` makes (call and claim) and can run something first (``before``) or change the call."""

    def __init__(self, monkeypatch):
        self.calls: list[tuple[approval_executor.Call, str]] = []
        self.responses: list = []
        self.before = None          # async function(call, claim, cookie) run before the real call
        self.replace = None         # function(call) -> call: what is actually sent
        real = approval_executor.run

        async def run(app_, call, *, cookie, claim):
            self.calls.append((call, claim))
            if self.before is not None:
                await self.before(call, claim, cookie)
            sent = self.replace(call) if self.replace is not None else call
            response = await real(app_, sent, cookie=cookie, claim=claim)
            self.responses.append(response)
            return response
        monkeypatch.setattr(approval_executor, "run", run)

    @property
    def claim(self) -> str:
        return self.calls[-1][1]


@pytest.fixture
def tap(monkeypatch):
    return Tap(monkeypatch)
