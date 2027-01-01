"""Security review 2026-11-28, OPX-06 and OPX-07: every change leaves an audit entry, also a refused one."""
import uuid

import pytest
from sqlalchemy import select

from app import route_index
from app.auth_middleware import audit_event
from app.database import SessionLocal
from app.main import app
from app.models.audit import AuditEvent
from app.models.governance import GovernanceSettings
from tests.test_operator_role import _operator

# Writing routes that have no request entry from the middleware, and why. A NEW writing route must get a kind in
# auth_middleware.audit_event or be named here with its reason.
WITHOUT_REQUEST_ENTRY = {
    "/api/adopt/apply": "each taken-over object is recorded by the deployment hook",
    "/api/blocklist/": "blocklist_service writes its own entries; check only reads",
    "/api/compliance/check": "only reads the firewalls",
    "/api/dns/resolve": "only reads",
    "/api/mcp": "read-only tools",
    "/api/internal/gui/": "gateway only; gui_ticket_service writes its own entries",
    "/internal/gui/": "gateway only; gui_ticket_service writes its own entries",
    "/api/ha/standby/": "the standby database is read-only; a take-over is recorded by app.ha_audit",
    "/api/settings": "own display preferences (theme, language)",
    "/api/settings/dashboard": "own dashboard layout",
}
_SKIPPED_ENDINGS = ("/preview", "/carp-preview", "/revisions", "/import/plan", "/network/exists", "/start-notes")


def _concrete(template: str) -> str:
    path = template.replace("{kind}", "rule").replace("{rulebase}", "pre")
    while "{" in path:
        start, end = path.index("{"), path.index("}")
        path = path[:start] + str(uuid.uuid4()) + path[end + 1:]
    return path


def test_every_writing_route_has_an_audit_kind_or_a_named_reason():
    missing = []
    for entry in route_index.build(app):
        method = next(iter(entry.methods))
        template = entry.template
        if method not in ("POST", "PUT", "PATCH", "DELETE") or template.endswith(_SKIPPED_ENDINGS):
            continue
        if any(template == key or (key.endswith("/") and template.startswith(key)) for key in WITHOUT_REQUEST_ENTRY):
            continue
        if not audit_event(_concrete(template), method)[1]:
            missing.append(f"{method} {template}")
    assert not missing, "writing routes without an audit entry:\n" + "\n".join(sorted(missing))


async def _rows(path: str) -> list[AuditEvent]:
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).order_by(AuditEvent.created_at))).all()
    return [r for r in rows if (r.details or {}).get("path") == path]


HOST, OBJECT, OTHER = (str(uuid.UUID(int=n, version=4)) for n in (1, 2, 3))


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,body,kind,action,entity,host", [
    ("PUT", "/api/logs/settings", {}, "settings", "edit", "logs", None),
    ("PUT", "/api/overlay/settings", {}, "overlay", "edit", "settings", None),
    ("POST", "/api/overlay/peers", {"name": "peer-1"}, "overlay", "create", None, None),
    ("DELETE", f"/api/overlay/peers/{OBJECT}", None, "overlay", "delete", OBJECT, None),
    ("POST", "/api/policy-hierarchy/groups", {"name": "g1"}, "policy_hierarchy", "create", None, None),
    ("PUT", f"/api/policy-hierarchy/rules/{OBJECT}", {}, "policy_hierarchy", "edit", OBJECT, None),
    ("POST", f"/api/policy-hierarchy/rules/{OBJECT}/deployments/{HOST}/remove", None, "policy_hierarchy", "remove", OBJECT, HOST),
    ("PUT", f"/api/policy-hierarchy/groups/{OBJECT}/rules/pre/order", {}, "policy_hierarchy", "order", OBJECT, None),
    ("POST", f"/api/rule-order/hosts/{HOST}/move", {}, "rule_order", "move", None, HOST),
    ("POST", f"/api/rule-order/hosts/{HOST}/links/repair", None, "rule_order", "repair", None, HOST),
    ("POST", f"/api/pending-confirmations/policy/alias/{OBJECT}/revert", None, "alias", "revert", OBJECT, None),
])
async def test_a_change_is_written_to_the_audit_trail(client, method, path, body, kind, action, entity, host):
    await client.request(method, path, json=body)
    rows = await _rows(path)
    assert rows, "no audit entry"
    first = rows[0]
    assert (first.status, first.actor, first.kind, first.action, first.entity_id, first.host_id) == ("requested", "admin", kind, action, entity, host)


ROLLOUTS = [
    ("POST", f"/api/rule-order/hosts/{HOST}/move"),
    ("POST", f"/api/rule-order/hosts/{HOST}/revert"),
    ("POST", f"/api/policy-hierarchy/rules/{OBJECT}/deploy"),
    ("DELETE", f"/api/policy-hierarchy/rules/{OBJECT}"),
    ("POST", f"/api/policy-hierarchy/rules/{OBJECT}/deployments/{HOST}/remove"),
    ("POST", f"/api/policy-hierarchy/rules/{OBJECT}/deployments/{HOST}/retry-rollback"),
    ("POST", f"/api/policy-hierarchy/groups/{OTHER}/reassert-ordering"),
]


@pytest.mark.asyncio
async def test_a_refused_rollout_answers_403_and_is_recorded_once(client):
    async with SessionLocal() as db:
        db.add(GovernanceSettings(id=1, operators_may_deploy=False))
        await db.commit()
    op = await _operator(client, "no-deploy")
    try:
        for method, path in ROLLOUTS:
            resp = await op.request(method, path)
            assert resp.status_code == 403 and resp.json()["detail"]["code"] == "DEPLOY_NEEDS_ADMIN", (path, resp.text)
            assert [(r.status, r.actor) for r in await _rows(path)] == [("denied", "no-deploy")], path
    finally:
        await op.aclose()
