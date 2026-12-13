"""R22-3 (docs/DESIGN-CAPACITY-LIFECYCLE.md B4, B13 5 and 6): the expiry job of the rule lifecycle.

A fake firewall keeps the state of its rules (``enabled`` per uuid) and every call it gets, so the tests can say what was written and what
was only read. The management guard is replaced by a canned answer where the test is about something else (it is exercised for real in
the tests of B4.5/B4.7 at the end)."""
import asyncio
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app import leader
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.governance import GovernanceSettings
from app.models.host import OpnsenseHost
from app.models.host_operation import HostOperation
from app.models.policy import RuleRevision
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.models.rule_lifecycle import RuleLifecycle
from app.services import approval_gate, checked_deploy, rule_cleanup_service, rule_deploy_service, rule_lifecycle_service as job
from app.services import management_guard, notification_checks, opnsense_client, policy_hierarchy_deploy_service, rule_management_guard_service
from app.singleton import SINGLETON_ID
from tests import test_rules
from tests.test_rule_lifecycle import _account

CONFIRM_WINDOW = 180


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch):
    monkeypatch.setattr(job, "VERIFY_WAIT_SECONDS", 0)


# ── the world ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

class Fw:
    """One catch-all route per firewall. ``rules[base][uuid]`` is the ``enabled`` value of the firewall's own copy."""

    def __init__(self, respx_mock, bases):
        self.calls: list[tuple[str, str, dict | str]] = []
        self.rules: dict[str, dict[str, str]] = {b: {} for b in bases}
        self.bodies: dict[str, dict[str, dict]] = {b: {} for b in bases}      # what was last sent per rule: searchRule shows it (the real guard reads it)
        self.counter = 0
        self.down: set[str] = set()                # bases that do not answer getRule/<uuid> (a read after the write)
        self.refuse_write: set[str] = set()        # bases whose setRule is refused
        self.live_enabled: dict[str, str] = {}     # base -> what getRule says, whatever was written (a firewall that did not take it)
        for base in bases:
            respx_mock.route(url__startswith=base).mock(side_effect=lambda request, base=base: self._answer(base, request))

    def _answer(self, base, request):
        path, method = request.url.path, request.method
        body = request.content.decode() if request.content else ""
        parsed = json.loads(body) if body.startswith(("{", "[")) else body
        self.calls.append((method, f"{base}{path}", parsed))
        if path.endswith("get_vip_status"):
            return httpx.Response(200, json={"rows": []})
        if path.endswith("/source_nat/get"):
            return httpx.Response(200, json={"filter": {"general": {"snat_mode": {"hybrid": {"selected": 1}}}}})
        if "/firewall/filter/getRule" in path:
            ident = path.rsplit("getRule", 1)[1].strip("/")
            if not ident:   # the template: what the interface name means (equality check of a multi-host deploy)
                return httpx.Response(200, json={"rule": {"interface": {"lan": {"value": "LAN", "selected": 0}}}})
            if base in self.down:
                raise httpx.ConnectError("down")
            enabled = self.live_enabled.get(base, self.rules[base].get(ident))
            return httpx.Response(200, json={"rule": {"enabled": enabled, "description": "x"}}) if enabled is not None else httpx.Response(200, json=[])
        if method == "POST" and path.endswith("/addRule"):
            self.counter += 1
            ident = f"fw-uuid-{self.counter}"
            self.rules[base][ident] = parsed["rule"]["enabled"]
            self.bodies[base][ident] = parsed["rule"]
            return httpx.Response(200, json={"result": "saved", "uuid": ident})
        if method == "POST" and "/setRule/" in path:
            if base in self.refuse_write:
                return httpx.Response(200, json={"result": "failed", "message": "refused"})
            self.rules[base][path.rsplit("/", 1)[1]] = parsed["rule"]["enabled"]
            self.bodies[base][path.rsplit("/", 1)[1]] = parsed["rule"]
            return httpx.Response(200, json={"result": "saved"})
        if method == "POST" and path.endswith("/apply"):
            return httpx.Response(200, json={"status": "ok"})
        if method == "POST":
            return httpx.Response(200, json={"result": "saved"})
        if path.endswith("/filter/searchRule"):
            rows = [{**body, "uuid": ident, "sort_order": f"000001.{i + 1:07d}", "is_automatic": None, "quick": "1"}
                    for i, (ident, body) in enumerate(self.bodies[base].items())]
            return httpx.Response(200, json={"rows": rows, "total": len(rows)})
        return httpx.Response(200, json={"rows": [], "total": 0})

    def writes(self):
        """Every POST that changes a rule (apply is the reload that follows a change)."""
        return [c for c in self.calls if c[0] == "POST" and ("/addRule" in c[1] or "/setRule/" in c[1] or "/delRule/" in c[1])]


def _none_guard(hosts_status="ok", risk="none", findings=()):
    def check(db, rule, hosts, *, fresh=False):
        return {"hosts": [{"host_id": str(h.id), "host_name": h.name, "status": hosts_status, "risk": risk, "opnexus_address_known": True,
                           "findings": list(findings)} for h in hosts], "risk": risk}

    async def run(db, rule, hosts, *, fresh=False):
        return check(db, rule, hosts, fresh=fresh)
    return run


@pytest.fixture
def guard_ok(monkeypatch):
    monkeypatch.setattr(rule_management_guard_service, "check_rule", _none_guard())


async def _deploy(client, rule_id):
    token = (await client.get(f"/api/rules/{rule_id}/preview")).json()["token"]
    resp = await client.post(f"/api/rules/{rule_id}/deploy", json={"preview_token": token})
    assert resp.status_code == 200, resp.text
    assert (await client.post(f"/api/rules/{rule_id}/confirm")).status_code == 200


async def _world(client, respx_mock, hosts=1, deploy=True, confirm=True, **rule_fields):
    firewalls = Fw(respx_mock, [f"https://fw{i + 1}.test" for i in range(hosts)])
    created = [await test_rules._create_host(client, f"fw{i + 1}", f"https://fw{i + 1}.test") for i in range(hosts)]
    resp = await client.post("/api/rules", json=test_rules._rule_payload([h["id"] for h in created], **{"description": "Temporary access", **rule_fields}))
    assert resp.status_code == 201, resp.text
    rule_id = resp.json()["id"]
    if deploy:
        token = (await client.get(f"/api/rules/{rule_id}/preview")).json()["token"]
        done = await client.post(f"/api/rules/{rule_id}/deploy", json={"preview_token": token})
        assert done.status_code == 200, done.text
        if confirm:
            assert (await client.post(f"/api/rules/{rule_id}/confirm")).status_code == 200
    return uuid.UUID(rule_id), firewalls, created


async def _enable(client):
    resp = await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": True})
    assert resp.status_code == 200, resp.text


async def _arm(client, rule_id, *, auto=True):
    """Sets an automatic expiry through the API (as a person does) and then makes it due: expiry in the past, the feature on since a day."""
    await _enable(client)
    resp = await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                                                                          "auto_disable": auto, "expected_updated_at": None})
    assert resp.status_code == 200, resp.text
    await _make_due(rule_id)


async def _make_due(rule_id, **extra):
    async with SessionLocal() as db:
        row = await db.get(RuleLifecycle, rule_id)
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        row.expiry_next_try = datetime.now(timezone.utc) - timedelta(minutes=1)
        for key, value in extra.items():
            setattr(row, key, value)
        gov = await db.get(GovernanceSettings, SINGLETON_ID)
        gov.rule_lifecycle_enabled_at = datetime.now(timezone.utc) - timedelta(days=1)
        await db.commit()


async def _run():
    async with SessionLocal() as db:
        return await job.run_due(db)


async def _row(rule_id) -> RuleLifecycle:
    async with SessionLocal() as db:
        return await db.get(RuleLifecycle, rule_id)


async def _rule(rule_id) -> FirewallRule:
    async with SessionLocal() as db:
        return await db.get(FirewallRule, rule_id)


async def _deployments(rule_id) -> list[RuleDeployment]:
    async with SessionLocal() as db:
        return list((await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id))).all())


async def _audit(**where):
    async with SessionLocal() as db:
        query = select(AuditEvent).order_by(AuditEvent.created_at)
        for key, value in where.items():
            query = query.where(getattr(AuditEvent, key) == value)
        return list((await db.scalars(query)).all())


async def _revisions(rule_id) -> list[str]:
    async with SessionLocal() as db:
        return [r.note for r in (await db.scalars(select(RuleRevision).where(RuleRevision.rule_id == rule_id).order_by(RuleRevision.created_at))).all()]


async def _skipped_untouched(rule_id, firewalls, before, code, *, hosts=None):
    """The shape of every skip of B4.3: nothing written, the draft as it was, the reason and the next attempt stored."""
    row = await _row(rule_id)
    assert row.expiry_state == "skipped" and row.expiry_detail["code"] == code, row.expiry_detail
    if hosts is not None:
        assert row.expiry_detail["hosts"] == hosts
    assert timedelta(minutes=14) < row.expiry_next_try - datetime.now(timezone.utc) <= timedelta(minutes=15)
    assert row.expiry_attempts == 1
    assert len(firewalls.writes()) == before
    rule = await _rule(rule_id)
    assert rule.enabled is True
    assert not any("Ablauf" in note for note in await _revisions(rule_id))
    return row


# ── success (B13 5) ──────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_expiry_switches_the_rule_off_through_the_normal_path_and_confirms_after_the_machine_check(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    stamp_before = (await _row(rule_id)).updated_at
    rule_before = await _rule(rule_id)
    assert await _run() == {"done": 1}

    assert list(fw.rules["https://fw1.test"].values()) == ["0"]                         # the firewall's own copy is off
    row = await _row(rule_id)
    assert row.expiry_state == "done" and row.expiry_detail is None and row.expiry_next_try is None and row.expiry_attempts == 1
    assert row.updated_at == stamp_before                                               # the version mark of people's edits is not the job's
    rule = await _rule(rule_id)
    assert rule.enabled is False and rule.updated_at > rule_before.updated_at           # the draft is off, an editor of the old draft gets the normal conflict
    assert (await _revisions(rule_id))[-1] == job.REVISION_NOTE
    assert [d.status for d in await _deployments(rule_id)] == ["success"] and (await _deployments(rule_id))[0].revert_deadline is None
    # the rule was read back from the firewall before the window was closed
    reads = [i for i, c in enumerate(fw.calls) if c[0] == "GET" and "/getRule/fw-uuid-1" in c[1]]
    sets = [i for i, c in enumerate(fw.calls) if "/setRule/" in c[1]]
    assert sets and reads and reads[-1] > sets[-1]
    # the audit trail: deploy and confirm by the system actor with the comment, then the lifecycle entry
    deploys = [e for e in await _audit(kind="rule", action="deploy") if e.actor == job.ACTOR]
    assert deploys and deploys[-1].details["comment"] == f"{job.COMMENT}, set by admin" and deploys[-1].details["requested_payload"]["enabled"] == "0"
    confirms = await _audit(kind="rule", action="confirm")
    assert confirms and confirms[-1].actor == job.ACTOR and confirms[-1].status == "success" and confirms[-1].details["comment"].endswith("set by admin")
    done = await _audit(kind="rule_lifecycle", action="expiry_done")
    assert len(done) == 1 and done[0].actor == job.ACTOR and done[0].entity_id == str(rule_id)


@pytest.mark.asyncio
async def test_a_second_round_does_nothing_for_a_finished_expiry(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    assert await _run() == {"done": 1}
    writes = len(fw.writes())
    assert await _run() == {}
    assert len(fw.writes()) == writes


@pytest.mark.asyncio
async def test_a_reminder_only_expiry_is_never_carried_out(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id, auto=False)
    before = len(fw.calls)
    assert await _run() == {}
    assert len(fw.calls) == before and (await _rule(rule_id)).enabled is True


@pytest.mark.asyncio
async def test_a_not_yet_due_expiry_is_left_alone(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _enable(client)
    await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(), "auto_disable": True,
                                                                      "expected_updated_at": None})
    before = len(fw.calls)
    assert await _run() == {} and len(fw.calls) == before


@pytest.mark.asyncio
async def test_both_firewalls_of_a_pair_are_switched_off_and_confirmed_after_both_checks(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock, hosts=2)
    await _arm(client, rule_id)
    assert await _run() == {"done": 1}
    assert [list(fw.rules[b].values()) for b in sorted(fw.rules)] == [["0"], ["0"]]
    assert {d.status for d in await _deployments(rule_id)} == {"success"}


# ── the machine check: nothing is confirmed that was not proven (B4.4 step 5) ────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_firewall_that_did_not_take_the_change_stops_the_confirmation_and_the_sweeper_takes_it_back(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock, hosts=2)
    await _arm(client, rule_id)
    fw.live_enabled["https://fw2.test"] = "1"          # fw2 says the rule is still on
    assert await _run() == {"failed": 1}
    row = await _row(rule_id)
    assert row.expiry_state == "failed" and row.expiry_detail["code"] == "verify_failed" and row.expiry_detail["hosts"] == ["fw2"]
    assert row.expiry_next_try is None                                                   # no new attempt on its own
    deployments = await _deployments(rule_id)
    assert {d.status for d in deployments} == {"pending"}                               # NOT confirmed, on either firewall
    assert not [e for e in await _audit(kind="rule", action="confirm") if e.actor == job.ACTOR]
    # the normal sweeper does its work when the window runs out: the rule is active again (the safe side for access)
    async with SessionLocal() as db:
        for d in (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id))).all():
            d.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()
    async with SessionLocal() as db:
        await rule_deploy_service.sweep_expired_deployments(db)
    assert list(fw.rules["https://fw1.test"].values()) == ["1"] and list(fw.rules["https://fw2.test"].values()) == ["1"]
    assert await _run() == {}                                                            # and the job does not try again
    assert (await _row(rule_id)).expiry_state == "failed"
    failed = await _audit(kind="rule_lifecycle", action="expiry_failed")
    assert len(failed) == 1 and failed[0].details["code"] == "verify_failed"


@pytest.mark.asyncio
async def test_a_firewall_that_cannot_be_read_back_is_not_confirmed(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    fw.down.add("https://fw1.test")
    assert await _run() == {"failed": 1}
    assert (await _row(rule_id)).expiry_detail["code"] == "verify_failed"
    assert {d.status for d in await _deployments(rule_id)} == {"pending"}


@pytest.mark.asyncio
async def test_a_refused_write_is_failed_without_a_new_attempt(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    fw.refuse_write.add("https://fw1.test")
    assert await _run() == {"failed": 1}
    row = await _row(rule_id)
    assert row.expiry_state == "failed" and row.expiry_detail["code"] == "write_failed" and row.expiry_detail["hosts"] == ["fw1"]
    assert list(fw.rules["https://fw1.test"].values()) == ["1"]
    writes = len(fw.writes())
    fw.refuse_write.clear()
    assert await _run() == {}                                                            # no flapping on a firewall that is giving errors
    assert len(fw.writes()) == writes
    assert not [e for e in await _audit(kind="rule", action="confirm") if e.actor == job.ACTOR]


@pytest.mark.asyncio
async def test_the_confirmation_is_not_given_without_the_machine_check(client, respx_mock, guard_ok, monkeypatch):
    """The window is closed only through the check: with the check refusing, ``confirm_rule`` is never reached."""
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    called = []

    async def spy(db, rule):
        called.append(rule.id)
        return []
    monkeypatch.setattr(job, "confirm_rule", spy)
    fw.live_enabled["https://fw1.test"] = "1"
    await _run()
    assert called == []


# ── B4.3: every precondition ends in a skip, never in a write ────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_already_disabled_everywhere_is_done_without_a_write(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock, deploy=False)
    rule = (await client.get("/api/rules")).json()[0]
    edit = {k: rule[k] for k in ("description", "interface", "direction", "ipprotocol", "protocol", "action", "source_net", "source_port",
                                 "destination_net", "destination_port", "log", "placement", "target_host_ids", "target_group_ids")}
    assert (await client.put(f"/api/rules/{rule_id}", json={**edit, "enabled": False, "expected_updated_at": rule["updated_at"]})).status_code == 200
    await _deploy(client, rule_id)
    await _arm(client, rule_id)
    writes = len(fw.writes())
    assert await _run() == {"done": 1}
    row = await _row(rule_id)
    assert row.expiry_state == "done" and row.expiry_detail == {"code": "already_disabled"}
    assert len(fw.writes()) == writes


@pytest.mark.asyncio
async def test_a_rule_that_was_never_deployed_only_gets_its_draft_switched_off(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock, deploy=False)
    await _arm(client, rule_id)
    calls = len(fw.calls)
    assert await _run() == {"done": 1}
    assert len(fw.calls) == calls                                                        # not one call to a firewall
    assert (await _row(rule_id)).expiry_detail == {"code": "never_deployed"}
    assert (await _rule(rule_id)).enabled is False and (await _revisions(rule_id))[-1] == job.REVISION_NOTE


@pytest.mark.asyncio
async def test_an_open_confirmation_window_postpones_the_expiry(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock, confirm=False)
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    await _skipped_untouched(rule_id, fw, before, "open_deployment", hosts=["fw1"])
    assert [d.status for d in await _deployments(rule_id)] == ["pending"]


@pytest.mark.asyncio
async def test_an_unreviewed_draft_does_not_ride_along(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    rule = (await client.get("/api/rules")).json()[0]
    edit = {k: rule[k] for k in ("interface", "direction", "ipprotocol", "protocol", "action", "source_net", "source_port", "destination_net",
                                 "destination_port", "enabled", "log", "placement", "target_host_ids", "target_group_ids")}
    assert (await client.put(f"/api/rules/{rule_id}", json={**edit, "description": "Changed but not deployed", "expected_updated_at": rule["updated_at"]})).status_code == 200
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    row = await _skipped_untouched(rule_id, fw, before, "draft_differs", hosts=["fw1"])
    assert row.expiry_attempts == 1
    assert (await _rule(rule_id)).description == "Changed but not deployed"


@pytest.mark.asyncio
async def test_a_rule_still_active_on_a_firewall_that_is_no_target_any_more_postpones_the_expiry(client, respx_mock, guard_ok):
    rule_id, fw, created = await _world(client, respx_mock, hosts=2)
    other = created[1]["id"]
    rule = (await client.get("/api/rules")).json()[0]
    edit = {k: rule[k] for k in ("description", "interface", "direction", "ipprotocol", "protocol", "action", "source_net", "source_port", "destination_net",
                                 "destination_port", "enabled", "log", "placement", "target_group_ids")}
    assert (await client.put(f"/api/rules/{rule_id}", json={**edit, "target_host_ids": [created[0]["id"]], "expected_updated_at": rule["updated_at"]})).status_code == 200
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    await _skipped_untouched(rule_id, fw, before, "retained_target", hosts=["fw2"])
    assert other


@pytest.mark.asyncio
async def test_a_missing_variable_postpones_the_expiry(client, respx_mock, guard_ok):
    rule_id, fw, created = await _world(client, respx_mock, deploy=False, source_net="{{LAN_NET}}")
    assert (await client.put(f"/api/hosts/{created[0]['id']}/variables", json={"variables": {"LAN_NET": "192.168.7.0/24"}})).status_code == 200
    await _deploy(client, rule_id)
    assert (await client.put(f"/api/hosts/{created[0]['id']}/variables", json={"variables": {"OTHER": "x"}})).status_code == 200      # LAN_NET is gone
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    await _skipped_untouched(rule_id, fw, before, "missing_variable", hosts=["fw1"])


@pytest.mark.asyncio
async def test_a_running_maintenance_postpones_the_expiry(client, respx_mock, guard_ok):
    rule_id, fw, created = await _world(client, respx_mock)
    async with SessionLocal() as db:
        host = await db.scalar(select(OpnsenseHost))
        db.add(HostOperation(host_id=host.id, host_name=host.name, actor="x", action="reboot", status="submitted",
                             expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="f" * 64, snapshot={}))
        await db.commit()
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    await _skipped_untouched(rule_id, fw, before, "maintenance")


@pytest.mark.asyncio
async def test_a_carp_maintenance_window_postpones_the_expiry(client, respx_mock, guard_ok):
    from app.models.carp_maintenance_window import CarpMaintenanceWindow
    rule_id, fw, _ = await _world(client, respx_mock)
    async with SessionLocal() as db:
        host = await db.scalar(select(OpnsenseHost))
        db.add(CarpMaintenanceWindow(host_id=host.id, host_name=host.name, status="active"))
        await db.commit()
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    await _skipped_untouched(rule_id, fw, before, "maintenance", hosts=["fw1"])


@pytest.mark.asyncio
async def test_an_open_cleanup_postpones_the_expiry(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)

    async def open_cleanup(db, host_ids, **kw):
        return True
    monkeypatch.setattr(rule_cleanup_service, "has_open_cleanup", open_cleanup)
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    await _skipped_untouched(rule_id, fw, before, "cleanup")


@pytest.mark.asyncio
async def test_a_firewall_that_cannot_be_checked_postpones_the_expiry(client, respx_mock, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    monkeypatch.setattr(rule_management_guard_service, "check_rule", _none_guard(hosts_status="unavailable"))
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    await _skipped_untouched(rule_id, fw, before, "unreachable", hosts=["fw1"])


@pytest.mark.asyncio
async def test_a_disabled_firewall_is_a_reason_to_wait_not_to_write(client, respx_mock, guard_ok):
    rule_id, fw, created = await _world(client, respx_mock)
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(created[0]["id"]))).enabled = False
        await db.commit()
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    await _skipped_untouched(rule_id, fw, before, "unreachable")


@pytest.mark.asyncio
async def test_interface_or_alias_meaning_different_postpones_the_expiry(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock, hosts=2)

    async def differs(hosts, interface):
        return {"fw1": "LAN", "fw2": "DMZ"}
    monkeypatch.setattr(checked_deploy, "check_interface_consistency", differs)
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    await _skipped_untouched(rule_id, fw, before, "inconsistent")


# ── B4.5: the management-path guard is strict ────────────────────────────────────────────────────────────────────────────────

FINDING = {"sure": True, "who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "reason": "rule", "network": "10.9.9.0/24"}


@pytest.mark.asyncio
@pytest.mark.parametrize("risk", ["blocks", "unknown"])
async def test_a_finding_or_a_doubtful_answer_of_the_guard_skips_and_is_never_acknowledged(client, respx_mock, monkeypatch, risk):
    rule_id, fw, _ = await _world(client, respx_mock)
    monkeypatch.setattr(rule_management_guard_service, "check_rule", _none_guard(risk=risk, findings=[FINDING]))
    await _arm(client, rule_id)
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    row = await _skipped_untouched(rule_id, fw, before, "management_path", hosts=["fw1"])
    assert row.expiry_detail["findings"][0]["port"] == 443
    assert "10.9.9.0" not in json.dumps(row.expiry_detail)                              # facts, no addresses of management sources
    skipped = await _audit(kind="rule_lifecycle", action="expiry_skipped")
    assert len(skipped) == 1 and "10.9.9.0" not in json.dumps(skipped[0].details)
    assert not [e for e in await _audit(kind="rule") if e.details and e.details.get("management_ack")]


@pytest.mark.asyncio
async def test_the_guard_that_runs_inside_the_checked_deploy_is_strict_too(client, respx_mock, monkeypatch):
    """The first answer (the job's own look) is clean, the answer at the push is doubtful: still nothing is written."""
    rule_id, fw, _ = await _world(client, respx_mock)
    asked = []

    async def check(db, rule, hosts, *, fresh=False):
        asked.append(1)
        return await _none_guard(risk="none" if len(asked) == 1 else "unknown")(db, rule, hosts, fresh=fresh)
    monkeypatch.setattr(rule_management_guard_service, "check_rule", check)
    await _arm(client, rule_id)
    asked.clear()
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    assert len(asked) == 2                                                                # the job's look and the one at the push
    await _skipped_untouched(rule_id, fw, before, "management_path")


@pytest.mark.asyncio
async def test_a_clean_guard_lets_the_job_write(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    assert await _run() == {"done": 1} and len(fw.writes()) == 2     # the first deploy and the switch-off


@pytest.mark.asyncio
async def test_without_a_management_source_the_real_guard_stops_a_pass_rule(client, respx_mock):
    """B4.5 with the real guard: out of the box (no management source known) the job does not switch off a pass rule that could be the way in."""
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    writes = len(fw.writes())
    assert await _run() == {"skipped": 1}
    assert (await _row(rule_id)).expiry_detail["code"] == "management_path" and len(fw.writes()) == writes and (await _rule(rule_id)).enabled is True


@pytest.mark.asyncio
async def test_a_block_rule_expires_without_the_guard_objecting(client, respx_mock):
    """B4.7: switching a block rule off only ever adds permission, so the real guard has nothing to say - also when no source is known."""
    rule_id, fw, _ = await _world(client, respx_mock, action="block", description="Block the attacker", destination_port="")
    await _arm(client, rule_id)
    assert await _run() == {"done": 1}
    assert list(fw.rules["https://fw1.test"].values()) == ["0"] and (await _rule(rule_id)).enabled is False


# ── retry, give up, missed ───────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_skipped_expiry_is_tried_again_after_the_interval_and_succeeds_once_the_cause_is_gone(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    async with SessionLocal() as db:
        host = await db.scalar(select(OpnsenseHost))
        op = HostOperation(host_id=host.id, host_name=host.name, actor="x", action="reboot", status="submitted",
                           expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="f" * 64, snapshot={})
        db.add(op)
        await db.commit()
        op_id = op.id
    await _arm(client, rule_id)
    assert await _run() == {"skipped": 1}
    assert await _run() == {}                                                            # not before 15 minutes are over
    async with SessionLocal() as db:
        (await db.get(HostOperation, op_id)).status = "done"
        await db.commit()
    await _make_due(rule_id)                                                             # time passes: next try due
    assert await _run() == {"done": 1}
    row = await _row(rule_id)
    assert row.expiry_attempts == 2 and row.expiry_state == "done"
    assert len(await _audit(kind="rule_lifecycle", action="expiry_skipped")) == 1       # the same reason twice is written once


@pytest.mark.asyncio
async def test_the_same_reason_is_logged_once_but_a_different_reason_is_logged_again(client, respx_mock, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    monkeypatch.setattr(rule_management_guard_service, "check_rule", _none_guard(hosts_status="unavailable"))
    await _arm(client, rule_id)
    await _run()
    await _make_due(rule_id)
    await _run()
    assert len(await _audit(kind="rule_lifecycle", action="expiry_skipped")) == 1
    monkeypatch.setattr(rule_management_guard_service, "check_rule", _none_guard(risk="unknown"))
    await _make_due(rule_id)
    await _run()
    assert [e.details["code"] for e in await _audit(kind="rule_lifecycle", action="expiry_skipped")] == ["unreachable", "management_path"]


@pytest.mark.asyncio
async def test_after_24_hours_of_skipping_the_expiry_is_failed_and_the_alarm_stays(client, respx_mock, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    monkeypatch.setattr(rule_management_guard_service, "check_rule", _none_guard(risk="unknown"))
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="skipped", expiry_since=datetime.now(timezone.utc) - timedelta(hours=25), expiry_attempts=96)
    assert await _run() == {"failed": 1}
    row = await _row(rule_id)
    assert row.expiry_state == "failed" and row.expiry_detail["gave_up"] is True and row.expiry_detail["code"] == "management_path"
    assert row.expiry_next_try is None
    assert await _run() == {}
    assert len(await _audit(kind="rule_lifecycle", action="expiry_failed")) == 1


@pytest.mark.asyncio
async def test_just_under_24_hours_the_job_still_tries(client, respx_mock, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    monkeypatch.setattr(rule_management_guard_service, "check_rule", _none_guard(risk="unknown"))
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="skipped", expiry_since=datetime.now(timezone.utc) - timedelta(hours=23, minutes=50))
    assert await _run() == {"skipped": 1}
    assert (await _row(rule_id)).expiry_state == "skipped"


@pytest.mark.asyncio
async def test_an_expiry_that_passed_while_the_feature_was_off_is_missed_not_carried_out(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    async with SessionLocal() as db:       # the feature was (re)switched on AFTER the expiry
        (await db.get(GovernanceSettings, SINGLETON_ID)).rule_lifecycle_enabled_at = datetime.now(timezone.utc)
        await db.commit()
    before = len(fw.calls)
    assert await _run() == {"missed": 1}
    assert len(fw.calls) == before and (await _rule(rule_id)).enabled is True
    row = await _row(rule_id)
    assert row.expiry_state == "missed" and row.expiry_detail["code"] == "missed" and row.expiry_next_try is None
    missed = await _audit(kind="rule_lifecycle", action="expiry_missed")
    assert len(missed) == 1 and missed[0].entity_id == str(rule_id)
    assert await _run() == {}


@pytest.mark.asyncio
async def test_an_expiry_that_became_due_after_the_feature_was_switched_on_is_not_missed(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    async with SessionLocal() as db:       # switched on at 12:00, expiry at 12:30 (both in the past now)
        gov = await db.get(GovernanceSettings, SINGLETON_ID)
        gov.rule_lifecycle_enabled_at = datetime.now(timezone.utc) - timedelta(hours=2)
        row = await db.get(RuleLifecycle, rule_id)
        row.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        await db.commit()
    assert await _run() == {"done": 1}


@pytest.mark.asyncio
async def test_a_deleted_rule_takes_its_expiry_with_it(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock, deploy=False)
    await _arm(client, rule_id)
    assert (await client.delete(f"/api/rules/{rule_id}")).status_code == 204
    assert await _run() == {} and await _row(rule_id) is None


# ── off means off ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_with_the_feature_off_nothing_new_starts(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    assert (await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": False})).status_code == 200
    before = len(fw.calls)
    assert await _run() == {}
    assert len(fw.calls) == before and (await _row(rule_id)).expiry_state == "scheduled"


@pytest.mark.asyncio
async def test_a_step_under_way_is_finished_even_when_the_feature_is_switched_off(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)

    async def die(*a, **k):
        raise asyncio.CancelledError()
    real = job._verify_and_confirm
    monkeypatch.setattr(job, "_verify_and_confirm", die)
    with pytest.raises(asyncio.CancelledError):
        await _run()
    assert (await _row(rule_id)).expiry_state == "verifying"
    monkeypatch.setattr(job, "_verify_and_confirm", real)
    assert (await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": False})).status_code == 200
    await _make_due(rule_id, expiry_next_try=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert await _run() == {"done": 1}
    assert (await _row(rule_id)).expiry_state == "done"


# ── a restart in the middle: resume, never write twice ───────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_process_that_died_before_the_push_starts_the_attempt_again_with_one_write(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="running", expiry_attempts=1, expiry_since=datetime.now(timezone.utc) - timedelta(minutes=10))
    before = len(fw.writes())
    assert await _run() == {"scheduled": 1, "done": 1}
    assert len(fw.writes()) == before + 1                      # one write for the switch-off, not two
    assert (await _row(rule_id)).expiry_state == "done"


@pytest.mark.asyncio
async def test_a_process_that_died_after_the_push_verifies_and_confirms_without_writing_again(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)

    async def die(*a, **k):
        raise asyncio.CancelledError()
    real = job._verify_and_confirm
    monkeypatch.setattr(job, "_verify_and_confirm", die)
    with pytest.raises(asyncio.CancelledError):
        await _run()
    assert {d.status for d in await _deployments(rule_id)} == {"pending"}
    writes = len(fw.writes())
    monkeypatch.setattr(job, "_verify_and_confirm", real)
    assert await _run() == {}                                  # the lease of the dead run has not run out: nobody else touches it
    await _make_due(rule_id, expiry_next_try=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert await _run() == {"done": 1}
    assert len(fw.writes()) == writes                          # no second write
    assert {d.status for d in await _deployments(rule_id)} == {"success"}


@pytest.mark.asyncio
async def test_a_dead_run_whose_window_has_run_out_is_failed_and_confirms_nothing(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)

    async def die(*a, **k):
        raise asyncio.CancelledError()
    real = job._verify_and_confirm
    monkeypatch.setattr(job, "_verify_and_confirm", die)
    with pytest.raises(asyncio.CancelledError):
        await _run()
    monkeypatch.setattr(job, "_verify_and_confirm", real)
    async with SessionLocal() as db:
        for d in (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id))).all():
            d.revert_deadline = datetime.now(timezone.utc) + timedelta(seconds=2)         # closing: inside the margin
        await db.commit()
    await _make_due(rule_id, expiry_next_try=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert await _run() == {"failed": 1}
    assert (await _row(rule_id)).expiry_detail["code"] == "interrupted"
    assert {d.status for d in await _deployments(rule_id)} == {"pending"}


@pytest.mark.asyncio
async def test_a_window_that_is_about_to_close_is_not_confirmed_by_the_machine_check(client, respx_mock, guard_ok, monkeypatch):
    """The window is still open, but would run out before the answer is acted on: the job does not race the sweeper."""
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    monkeypatch.setattr(job, "VERIFY_MARGIN", timedelta(hours=2))                       # every window counts as closing
    assert await _run() == {"failed": 1}
    assert (await _row(rule_id)).expiry_detail["code"] == "verify_failed"
    assert {d.status for d in await _deployments(rule_id)} == {"pending"}               # not confirmed: the sweeper reverts it


class _MarginThatGrows:
    """VERIFY_MARGIN as the job adds it to a time: nothing the first time (the first look at the windows), two hours from then on (the look with the
    rows locked, after the reads of the firewalls took their time: a window that was open at the first look is about to close at the second)."""

    def __init__(self):
        self.used = 0

    def __radd__(self, moment):
        self.used += 1
        return moment + (timedelta(0) if self.used == 1 else timedelta(hours=2))


@pytest.mark.asyncio
async def test_a_window_that_closes_between_the_two_looks_is_not_confirmed(client, respx_mock, guard_ok, monkeypatch):
    """The second look (rows locked) is what keeps the job from racing the sweeper: ``confirm_rule`` itself only asks that the window is not over."""
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    margin = _MarginThatGrows()
    monkeypatch.setattr(job, "VERIFY_MARGIN", margin)
    assert await _run() == {"failed": 1}
    assert margin.used >= 2, "the first look passed and the second one was made"
    assert (await _row(rule_id)).expiry_detail["code"] == "verify_failed"
    assert {d.status for d in await _deployments(rule_id)} == {"pending"}               # not confirmed: the sweeper reverts it


@pytest.mark.asyncio
async def test_a_dead_run_that_had_already_been_confirmed_is_just_closed(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    assert await _run() == {"done": 1}
    await _make_due(rule_id, expiry_state="verifying", expiry_attempts=1)               # the row did not get its "done"
    writes = len(fw.writes())
    assert await _run() == {"done": 1}
    assert len(fw.writes()) == writes


# ── two instances, a standby, the leader gate ────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_row_locked_by_another_instance_is_not_taken(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    async with SessionLocal() as holder:
        locked = await holder.scalar(select(RuleLifecycle).where(RuleLifecycle.rule_id == rule_id).with_for_update())
        assert locked is not None
        before = len(fw.writes())
        assert await asyncio.wait_for(_run(), 10) == {}                                 # SKIP LOCKED: the other instance's row is not touched, not waited for
        assert len(fw.writes()) == before
        await holder.rollback()
    assert await _run() == {"done": 1}


@pytest.mark.asyncio
async def test_two_instances_at_the_same_moment_write_once(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    before = len(fw.writes())
    first, second = await asyncio.gather(_run(), _run())
    assert {"done": 1} in (first, second) and {} in (first, second)
    assert len(fw.writes()) == before + 1
    assert (await _row(rule_id)).expiry_attempts == 1


class _Standby:
    async def checkpoint(self):
        raise leader.LeadershipLost()


@pytest.mark.asyncio
async def test_a_node_that_is_not_the_leader_writes_nothing(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    monkeypatch.setattr(leader, "gate", _Standby())
    before = len(fw.calls)
    with pytest.raises(leader.LeadershipLost):
        await _run()
    assert len(fw.calls) == before and (await _row(rule_id)).expiry_state == "scheduled"


@pytest.mark.asyncio
async def test_the_loop_asks_the_leader_gate_first_and_is_registered_in_it(monkeypatch):
    from app import main
    called = []

    async def run_due(db):
        called.append(1)
        return {}
    monkeypatch.setattr(job, "run_due", run_due)
    monkeypatch.setattr(leader, "gate", _Standby())
    with pytest.raises(leader.LeadershipLost):
        await asyncio.wait_for(main._rule_lifecycle_loop(), 10)                              # a loop that never asks the gate would run on: the timeout fails it
    assert called == []
    import inspect
    assert '"rule-lifecycle": _rule_lifecycle_loop' in inspect.getsource(main.lifespan)


# ── R18 (B5): the job is never blocked by the approval duty ──────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_job_runs_with_the_approval_duty_on_without_a_request_and_without_asking_the_gate(client, respx_mock, guard_ok, monkeypatch):
    from tests import approval_support
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await approval_support.set_mode("all", applies_to="everyone")
    asked = []
    real = approval_gate.enforce

    async def spy(*a, **k):
        asked.append(a)
        return await real(*a, **k)
    monkeypatch.setattr(approval_gate, "enforce", spy)
    assert await _run() == {"done": 1}
    assert asked == []
    assert list(fw.rules["https://fw1.test"].values()) == ["0"]
    from app.models.approval import ApprovalRequest
    async with SessionLocal() as db:
        assert (await db.scalars(select(ApprovalRequest))).all() == []
    assert not await _audit(kind="approval", action="required")


# ── review fixes (1.43 fix round, package fixb) ──────────────────────────────────────────────────────────────────────────────────

async def _crash_after_the_push(monkeypatch, rule_id):
    """The process dies in ``verifying``: the push is out and the window armed, the row says ``verifying``. Returns the real function."""
    async def die(*a, **k):
        raise asyncio.CancelledError()
    real = job._verify_and_confirm
    monkeypatch.setattr(job, "_verify_and_confirm", die)
    with pytest.raises(asyncio.CancelledError):
        await _run()
    monkeypatch.setattr(job, "_verify_and_confirm", real)
    assert (await _row(rule_id)).expiry_state == "verifying"
    return real


async def _let_the_sweeper_revert(rule_id):
    async with SessionLocal() as db:
        for d in (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id))).all():
            d.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()
    async with SessionLocal() as db:
        await rule_deploy_service.sweep_expired_deployments(db)


# A1: the sweeper was faster than the recovery

@pytest.mark.asyncio
async def test_a_dead_run_whose_change_the_sweeper_already_took_back_is_failed_and_never_written_again(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _crash_after_the_push(monkeypatch, rule_id)
    await _let_the_sweeper_revert(rule_id)
    assert [d.status for d in await _deployments(rule_id)] == ["reverted"]               # no open deployment is left: the sweeper had the window
    assert list(fw.rules["https://fw1.test"].values()) == ["1"]
    writes = len(fw.writes())
    await _make_due(rule_id, expiry_next_try=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert await _run() == {"failed": 1}
    row = await _row(rule_id)
    assert row.expiry_state == "failed" and row.expiry_detail["code"] == "interrupted" and row.expiry_detail["hosts"] == ["fw1"]
    assert row.expiry_next_try is None and len(fw.writes()) == writes                    # not a second write
    assert await _run() == {} and len(fw.writes()) == writes                             # and no endless loop


@pytest.mark.asyncio
async def test_a_dead_run_in_running_with_a_deployment_reverted_since_the_start_is_failed(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="running", expiry_attempts=1, expiry_since=datetime.now(timezone.utc) - timedelta(minutes=10))
    async with SessionLocal() as db:       # written by this expiry (after its start) and taken back by the sweeper
        d = (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id))).one()
        d.status, d.deployed_at = "reverted", datetime.now(timezone.utc)
        await db.commit()
    writes = len(fw.writes())
    assert await _run() == {"failed": 1}
    assert (await _row(rule_id)).expiry_detail["code"] == "interrupted" and len(fw.writes()) == writes


@pytest.mark.asyncio
async def test_a_verifying_row_is_failed_even_without_any_trace_of_a_revert(client, respx_mock, guard_ok):
    """``verifying`` is committed only after the push: whatever the deployments look like now, the attempt wrote - it is never started again."""
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="verifying", expiry_attempts=1, expiry_since=datetime.now(timezone.utc) - timedelta(minutes=3))
    writes = len(fw.writes())
    assert await _run() == {"failed": 1}
    assert (await _row(rule_id)).expiry_detail["code"] == "interrupted" and len(fw.writes()) == writes


@pytest.mark.asyncio
async def test_a_deployment_reverted_before_the_expiry_started_does_not_stop_a_restart(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="running", expiry_attempts=1, expiry_since=datetime.now(timezone.utc) - timedelta(minutes=10))
    async with SessionLocal() as db:
        d = (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id))).one()
        d.status, d.deployed_at = "reverted", datetime.now(timezone.utc) - timedelta(hours=1)
        await db.commit()
    assert await _run() == {"scheduled": 1, "done": 1}


@pytest.mark.asyncio
async def test_a_restart_after_a_dead_run_gives_up_after_24_hours(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="running", expiry_attempts=40, expiry_since=datetime.now(timezone.utc) - timedelta(hours=25))
    before = len(fw.writes())
    assert await _run() == {"failed": 1}
    row = await _row(rule_id)
    assert row.expiry_detail["code"] == "interrupted" and row.expiry_detail["gave_up"] is True and len(fw.writes()) == before


@pytest.mark.asyncio
async def test_a_run_that_dies_again_and_again_is_not_started_for_ever(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="running", expiry_attempts=3, expiry_since=datetime.now(timezone.utc) - timedelta(minutes=10),
                    expiry_detail={"restarts": job.MAX_RESTARTS})
    before = len(fw.writes())
    assert await _run() == {"failed": 1}
    row = await _row(rule_id)
    assert row.expiry_detail["code"] == "interrupted" and row.expiry_detail["restarts"] == job.MAX_RESTARTS + 1 and len(fw.writes()) == before


@pytest.mark.asyncio
async def test_a_run_that_died_fewer_times_than_the_limit_is_started_again(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="running", expiry_attempts=3, expiry_since=datetime.now(timezone.utc) - timedelta(minutes=10),
                    expiry_detail={"restarts": job.MAX_RESTARTS - 1})
    assert await _run() == {"scheduled": 1, "done": 1}


@pytest.mark.asyncio
async def test_a_restart_counts_the_dead_runs_in_the_detail(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _make_due(rule_id, expiry_state="running", expiry_attempts=1, expiry_since=datetime.now(timezone.utc) - timedelta(minutes=10))

    async with SessionLocal() as db:
        assert await job._recover(db) == {"scheduled": 1}
    row = await _row(rule_id)
    assert row.expiry_state == "scheduled" and row.expiry_detail == {"restarts": 1} and abs((row.expiry_next_try - datetime.now(timezone.utc)).total_seconds()) < 30


# A2: the windows are looked at again, locked, before anything is confirmed

@pytest.mark.asyncio
async def test_a_window_that_closes_while_the_firewalls_are_read_back_confirms_nothing_on_any_firewall(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, created = await _world(client, respx_mock, hosts=2)
    await _arm(client, rule_id)
    real = opnsense_client.get_rule

    async def get_rule(host, ident):
        result = await real(host, ident)
        if host.name == "fw1":             # while the reads go on, the window of the OTHER firewall runs out
            async with SessionLocal() as db:
                for d in (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id))).all():
                    if d.host_id == uuid.UUID(created[1]["id"]):
                        d.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
                await db.commit()
        return result
    monkeypatch.setattr(job.opnsense_client, "get_rule", get_rule)
    assert await _run() == {"failed": 1}
    assert (await _row(rule_id)).expiry_detail["code"] == "verify_failed"
    assert {d.status for d in await _deployments(rule_id)} == {"pending"}                # NOT confirmed on fw1 either: no mixed state
    assert not [e for e in await _audit(kind="rule", action="confirm") if e.actor == job.ACTOR]


@pytest.mark.asyncio
async def test_the_windows_are_locked_while_they_are_confirmed(client, respx_mock, guard_ok, monkeypatch):
    """A row lock on the pending deployments: a second session that wants them waits until the confirmation is committed."""
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    seen = []
    real = job.confirm_rule

    async def spy(db, rule):
        async with SessionLocal() as other:
            try:
                await other.scalar(select(RuleDeployment.id).where(RuleDeployment.rule_id == rule.id).with_for_update(nowait=True))
                seen.append("free")
            except Exception:  # noqa: BLE001 - the database refuses: somebody (the job) holds the rows
                seen.append("locked")
        return await real(db, rule)
    monkeypatch.setattr(job, "confirm_rule", spy)
    assert await _run() == {"done": 1}
    assert seen == ["locked"]


# A3: who is named in the comment

@pytest.mark.asyncio
async def test_the_deploy_comment_names_who_set_the_expiry_not_who_touched_the_row_last(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    op = await _account(client, "lc-op-touch", "operator")
    try:
        stamp = (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()["updated_at"]
        assert (await op.put(f"/api/rules/{rule_id}/lifecycle", json={"owner": "network team", "expected_updated_at": stamp})).status_code == 200
        assert (await _row(rule_id)).updated_by == "lc-op-touch"                          # the version mark names the operator ...
        await _make_due(rule_id, expiry_state="failed")
        assert (await op.post(f"/api/rules/{rule_id}/lifecycle/retry-expiry")).status_code == 200    # ... and a retry too
    finally:
        await op.aclose()
    assert await _run() == {"done": 1}
    deploys = [e for e in await _audit(kind="rule", action="deploy") if e.actor == job.ACTOR]
    assert deploys[-1].details["comment"] == f"{job.COMMENT}, set by admin"                  # ... but the comment names the one who set the expiry
    confirms = [e for e in await _audit(kind="rule", action="confirm") if e.actor == job.ACTOR]
    assert confirms and confirms[-1].details["comment"] == f"{job.COMMENT}, set by admin"


# A4: a firewall that is disabled in OPNexus

@pytest.mark.asyncio
async def test_a_rule_that_stays_active_on_a_disabled_firewall_is_done_with_a_warning_and_an_open_alarm(client, respx_mock, guard_ok):
    rule_id, fw, created = await _world(client, respx_mock, hosts=2)
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(created[1]["id"]))).enabled = False         # the CARP partner is switched off in OPNexus
        await db.commit()
    await _arm(client, rule_id)
    assert await _run() == {"done": 1}
    assert list(fw.rules["https://fw1.test"].values()) == ["0"] and list(fw.rules["https://fw2.test"].values()) == ["1"]
    row = await _row(rule_id)
    assert row.expiry_state == "done" and row.expiry_detail == {"code": "disabled_host", "hosts": ["fw2"]}
    async with SessionLocal() as db:
        problems = await notification_checks.check_rule_expiry_problem(db)
    assert problems[str(rule_id)]["reason"] == "disabled_host" and problems[str(rule_id)]["hosts"] == ["fw2"] and problems[str(rule_id)]["state"] == "done"
    async with SessionLocal() as db:
        from app.services import rule_lifecycle_store
        report = await rule_lifecycle_store.report(db, "problem")
    assert [i.rule_id for i in report.items] == [rule_id]


@pytest.mark.asyncio
async def test_a_dead_run_that_was_confirmed_with_a_disabled_partner_is_closed_with_the_same_warning(client, respx_mock, guard_ok):
    rule_id, fw, created = await _world(client, respx_mock, hosts=2)
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(created[1]["id"]))).enabled = False
        await db.commit()
    await _arm(client, rule_id)
    assert await _run() == {"done": 1}
    await _make_due(rule_id, expiry_state="verifying", expiry_attempts=1, expiry_detail=None)       # the row did not get its "done"
    writes = len(fw.writes())
    assert await _run() == {"done": 1}
    assert len(fw.writes()) == writes and (await _row(rule_id)).expiry_detail == {"code": "disabled_host", "hosts": ["fw2"]}


@pytest.mark.asyncio
async def test_a_clean_done_closes_the_alarm_and_has_no_detail(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock, hosts=2)
    await _arm(client, rule_id)
    assert await _run() == {"done": 1}
    assert (await _row(rule_id)).expiry_detail is None
    async with SessionLocal() as db:
        assert await notification_checks.check_rule_expiry_problem(db) == {}


# A5: an expiry that lies too far back is missed

async def _long_ago(rule_id, expires: timedelta, **extra):
    await _make_due(rule_id, expires_at=datetime.now(timezone.utc) - expires, **extra)
    async with SessionLocal() as db:
        (await db.get(GovernanceSettings, SINGLETON_ID)).rule_lifecycle_enabled_at = datetime.now(timezone.utc) - timedelta(days=10)
        await db.commit()


@pytest.mark.asyncio
async def test_an_expiry_that_is_first_looked_at_more_than_24_hours_late_is_missed_not_carried_out(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _long_ago(rule_id, job.MISSED_AFTER + timedelta(minutes=5))
    before = len(fw.calls)
    assert await _run() == {"missed": 1}
    row = await _row(rule_id)
    assert row.expiry_state == "missed" and row.expiry_detail["code"] == "missed" and len(fw.calls) == before and (await _rule(rule_id)).enabled is True


@pytest.mark.asyncio
async def test_an_expiry_just_under_24_hours_late_is_carried_out(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _long_ago(rule_id, job.MISSED_AFTER - timedelta(minutes=10))
    assert await _run() == {"done": 1}


@pytest.mark.asyncio
async def test_a_persons_retry_of_an_old_expiry_is_not_missed(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    await _long_ago(rule_id, timedelta(days=3), expiry_state="failed", expiry_detail={"code": "management_path", "gave_up": True},
                    expiry_since=datetime.now(timezone.utc) - timedelta(days=2))
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/retry-expiry")).status_code == 200
    assert await _run() == {"done": 1}


# A6: guard gap, lease, locked settle

def test_the_strict_guard_counts_an_unreadable_firewall_as_risky_and_the_normal_one_does_not():
    answer = {"hosts": [{"host_name": "a", "risk": "none", "status": "unavailable", "findings": []},
                        {"host_name": "b", "risk": "none", "status": "ok", "findings": []}]}
    assert [h["host_name"] for h in management_guard.risky_hosts(answer, strict=True, unavailable_is_risky=True)] == ["a"]
    assert management_guard.risky_hosts(answer, strict=False) == []
    assert management_guard.risky_hosts(answer, strict=True) == []        # "doubtful" alone does not count a firewall that cannot be read (VPN guard)


@pytest.mark.asyncio
async def test_a_firewall_that_becomes_unreadable_between_the_looks_stops_the_write(client, respx_mock, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    asked = []

    async def check(db, rule, hosts, *, fresh=False):
        asked.append(1)
        return await _none_guard(hosts_status="ok" if len(asked) == 1 else "unavailable")(db, rule, hosts, fresh=fresh)
    monkeypatch.setattr(rule_management_guard_service, "check_rule", check)
    await _arm(client, rule_id)
    asked.clear()
    before = len(fw.writes())
    assert await _run() == {"skipped": 1}
    assert len(asked) == 2 and len(fw.writes()) == before and (await _row(rule_id)).expiry_state == "skipped"


@pytest.mark.asyncio
async def test_the_lease_is_renewed_before_a_dead_run_is_resumed(client, respx_mock, guard_ok, monkeypatch):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    real = await _crash_after_the_push(monkeypatch, rule_id)
    await _make_due(rule_id, expiry_next_try=datetime.now(timezone.utc) - timedelta(seconds=1))
    leases = []

    async def spy(db, rule_id_, *a, **k):
        leases.append((await _row(rule_id_)).expiry_next_try)            # what another instance would see while this one resumes
        return await real(db, rule_id_, *a, **k)
    monkeypatch.setattr(job, "_verify_and_confirm", spy)
    assert await _run() == {"done": 1}
    assert leases and leases[0] - datetime.now(timezone.utc) > job.RUN_LEASE - timedelta(seconds=30)


@pytest.mark.asyncio
async def test_a_missed_verdict_does_not_overwrite_an_expiry_that_was_moved_meanwhile(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    old = (await _row(rule_id)).expires_at.isoformat()
    async with SessionLocal() as db:                       # a person set a new date after the job had looked at the old one
        row = await db.get(RuleLifecycle, rule_id)
        row.expires_at = datetime.now(timezone.utc) + timedelta(hours=5)
        row.expiry_state, row.expiry_next_try = "scheduled", row.expires_at
        await db.commit()
    async with SessionLocal() as db:
        await job._settle(db, rule_id, job.Outcome("missed", "missed", {"expires_at": old}))
    row = await _row(rule_id)
    assert row.expiry_state == "scheduled" and row.expiry_detail is None
    assert not await _audit(kind="rule_lifecycle", action="expiry_missed")


@pytest.mark.asyncio
async def test_settling_waits_for_a_persons_change_of_the_row_and_then_does_not_overwrite_it(client, respx_mock, guard_ok):
    rule_id, fw, _ = await _world(client, respx_mock)
    await _arm(client, rule_id)
    old = (await _row(rule_id)).expires_at.isoformat()
    moved = datetime.now(timezone.utc) + timedelta(hours=5)
    async with SessionLocal() as person:                    # a person moves the date: the change is under way (row locked), not yet committed
        row = await person.get(RuleLifecycle, rule_id)
        row.expires_at, row.expiry_next_try = moved, moved
        await person.flush()
        async with SessionLocal() as db:
            task = asyncio.create_task(job._settle(db, rule_id, job.Outcome("missed", "missed", {"expires_at": old})))
            await asyncio.sleep(0.7)
            assert not task.done()                          # the job waits for the person's change instead of deciding on the old picture
            await person.commit()
            await asyncio.wait_for(task, 10)
    row = await _row(rule_id)
    assert row.expiry_state == "scheduled" and row.expires_at == moved and row.expiry_detail is None
    assert not await _audit(kind="rule_lifecycle", action="expiry_missed")


# F4: the job never rolls out an order nobody released

@pytest.mark.asyncio
async def test_the_job_does_not_reassert_the_hierarchy_order_but_a_normal_deploy_does(client, respx_mock, guard_ok, monkeypatch):
    calls = []

    async def spy(db, host, interfaces=None):
        calls.append(host.name)
    monkeypatch.setattr(policy_hierarchy_deploy_service, "reassert_after_managed_change", spy)
    rule_id, fw, _ = await _world(client, respx_mock)
    assert calls == ["fw1"]                                  # the person's deploy re-asserts the order of the hierarchy rules
    calls.clear()
    await _arm(client, rule_id)
    assert await _run() == {"done": 1}
    assert calls == [] and list(fw.rules["https://fw1.test"].values()) == ["0"]     # the job writes the switch and nothing else
