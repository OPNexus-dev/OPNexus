"""Settings › addresses and ports (1.48): the routes are a validated door to the updater, the outcomes without a browser reach the audit trail."""
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import proxy_settings_service, updater_client

PLAN_ID = "a" * 64


@pytest.fixture
def updater(monkeypatch):
    """A stand-in for the updater: records what the backend sends and answers like it."""
    class Fake:
        def __init__(self):
            self.calls, self.reject, self.last, self.plan = [], None, None, {"ok": True, "changed": ["PROXY_HTTPS_PORT"], "warnings": []}

        def _go(self, name, *args):
            self.calls.append((name, *args))
            if self.reject:
                raise updater_client.UpdaterRejected(self.reject)
            return {"job": {"id": "0123456789abcdef"}}

        async def status(self):
            self._go("status")
            return {"status": {"sites": ["10.0.0.5"]}, "pending": None}

        async def view(self):
            return {"pending": None, "last": self.last, "job": None, "now": 1}

        async def make_plan(self, body):
            self._go("plan", body)
            return {"plan": dict(self.plan, warnings=[])}

        async def apply(self, body):
            return self._go("apply", body)

        async def confirm(self, host):
            return self._go("confirm", host)

        async def revert(self):
            return self._go("revert")

    fake = Fake()
    for name, attr in (("proxy_status", fake.status), ("proxy_view", fake.view), ("proxy_plan", fake.make_plan),
                       ("proxy_apply", fake.apply), ("proxy_confirm", fake.confirm), ("proxy_revert", fake.revert)):
        monkeypatch.setattr(updater_client, name, attr)
    return fake


@pytest.fixture
async def db_session():
    async with SessionLocal() as db:
        yield db


async def _events(db):
    return (await db.execute(select(AuditEvent).where(AuditEvent.action.like("proxy_settings%")))).scalars().all()


async def test_plan_passes_only_the_given_values(client, updater):
    res = await client.post("/api/system/proxy/plan", json={"https_port": 9000, "sites": ["10.0.0.5", "[fd00::1]"]})
    assert res.status_code == 200, res.text
    assert updater.calls == [("plan", {"https_port": 9000, "sites": ["10.0.0.5", "[fd00::1]"]})]


@pytest.mark.parametrize("body", [
    {}, {"sites": []}, {"sites": ["a b"]}, {"sites": ["a,b"]}, {"sites": ["a\n"]}, {"sites": ["{$HOME}"]}, {"sites": ["--yes"]}, {"sites": "a.lan"},
    {"default_sni": "a\nb"}, {"cert_mode": "custom"}, {"https_port": "443"}, {"https_port": True}, {"https_port": 0}, {"http_port": 65536},
    {"bind": "::1"}, {"bind": "1.2.3.4\n"}, {"http_redirect": "off"}, {"https_port": 9000, "command": "x"},
])
async def test_bad_values_never_reach_the_updater(client, updater, body):
    res = await client.post("/api/system/proxy/plan", json=body)
    assert res.status_code == 422, res.text
    assert updater.calls == []


@pytest.mark.parametrize("plan_id", ["", "x" * 64, PLAN_ID + "\n", None])
async def test_apply_needs_a_plan_id(client, updater, plan_id):
    body = {"https_port": 9000, **({} if plan_id is None else {"plan_id": plan_id})}
    assert (await client.post("/api/system/proxy/apply", json=body)).status_code == 422
    assert updater.calls == []


async def test_apply_is_audited_with_the_change_id(client, db_session, updater):
    res = await client.post("/api/system/proxy/apply", json={"https_port": 9000, "plan_id": PLAN_ID})
    assert res.status_code == 202, res.text
    [event] = await _events(db_session)
    assert event.action == "proxy_settings_apply" and event.entity_id == "proxy-settings:0123456789abcdef"


async def test_confirm_sends_the_host_the_request_arrived_on(client, updater):
    res = await client.post("/api/system/proxy/confirm", headers={"host": "new.lan:9000", "origin": "http://new.lan:9000"})
    assert res.status_code == 202, res.text
    assert updater.calls == [("confirm", "new.lan:9000")]


async def test_updater_refusals_become_codes(client, updater):
    for code, expected in (("wrong_address", "PROXY_WRONG_ADDRESS"), ("proxy_pending", "PROXY_PENDING"), ("busy", "PROXY_BUSY"),
                           ("ha_standby", "PROXY_STANDBY"), ("something_new", "UPDATER_REJECTED")):
        updater.reject = code
        res = await client.post("/api/system/proxy/revert")
        assert res.status_code == 409 and res.json()["detail"]["code"] == expected, res.text


async def test_without_updater_the_page_is_read_only(client, monkeypatch):
    async def gone():
        raise updater_client.UpdaterUnavailable("not_enabled")
    monkeypatch.setattr(updater_client, "proxy_status", gone)
    monkeypatch.setattr(updater_client, "proxy_view", gone)
    state = (await client.get("/api/system/proxy")).json()
    assert state["available"] is False and state["reason"] == "not_enabled" and "cookie_secure" in state
    assert (await client.get("/api/system/proxy/pending")).json()["pending"] is None


async def test_a_revert_nobody_clicked_is_audited_and_alarmed_once(db_session, updater):
    updater.last = {"id": "abcd", "outcome": "reverted", "reason": "timeout", "class": "B", "source": "web", "at": 2**62,
                    "changes": [{"key": "PROXY_HTTPS_PORT", "old": "443", "new": "9000"}]}
    assert await proxy_settings_service.record_outcome(db_session) == "proxy_settings_revert"
    assert await proxy_settings_service.record_outcome(db_session) is None
    [event] = await _events(db_session)
    assert event.status == "rolled_back" and event.details["reason"] == "timeout"
    assert "abcd" in await proxy_settings_service.check_reverted(db_session)
    assert await proxy_settings_service.check_failed(db_session) == {}


async def test_a_failed_revert_is_a_critical_alarm_and_a_manual_one_none(db_session, updater):
    updater.last = {"id": "ab", "outcome": "revert_failed", "reason": "timeout", "at": 2**62, "changes": []}
    assert "ab" in await proxy_settings_service.check_failed(db_session)
    updater.last = {"id": "cd", "outcome": "reverted", "reason": "manual", "at": 2**62, "changes": []}
    assert await proxy_settings_service.check_reverted(db_session) == {}
    updater.last = {"id": "ef", "outcome": "reverted", "reason": "timeout", "at": 1, "changes": []}
    assert await proxy_settings_service.check_reverted(db_session) == {}
