"""The idle timeout and the mandatory second factor reach the firewall interfaces opened through OPNexus (GUI gateway)."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from app import gui_gateway as gw, runtime_settings
from app.database import SessionLocal
from app.models.gui_access import GuiSession
from app.models.user import Session
from app.services import gui_ticket_service
from tests.test_gui_access import gui_env  # noqa: F401
from tests.test_gui_gateway import _get, _open, _ticket, firewall, setup  # noqa: F401


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _age(minutes: float) -> None:
    async with SessionLocal() as db:
        await db.execute(update(Session).values(last_used_at=_now() - timedelta(minutes=minutes)))
        await db.commit()


async def _last_used() -> datetime:
    async with SessionLocal() as db:
        return await db.scalar(select(Session.last_used_at))


async def _recheck(setup, cookie, **kwargs):
    setup["clock"].now += 31
    return await _get(setup, "/ui/x", cookie, **kwargs)


def test_what_counts_as_somebody_working():
    assert gw._user_action("GET", "/ui/core/dashboard", {"sec-fetch-user": "?1"})          # a click
    assert gw._user_action("POST", "/api/firewall/filter/apply", {})                         # a change
    assert gw._user_action("POST", "/interfaces.php", {})
    assert not gw._user_action("GET", "/api/diagnostics/system/system_resources", {})        # a widget fetching by itself
    assert not gw._user_action("POST", "/api/firewall/alias/searchItem", {})                 # a table loading
    assert not gw._user_action("POST", "/api/core/service/search", {})


@pytest.mark.asyncio
async def test_working_in_the_firewall_keeps_the_session_alive(setup, monkeypatch):
    cookie = await _open(setup)
    monkeypatch.setitem(runtime_settings._cache, "session_idle_timeout_minutes", 15)
    await _age(10)
    before = await _last_used()
    assert (await _get(setup, "/ui/x", cookie)).status_code == 200          # the page fetching by itself
    assert (await _recheck(setup, cookie)).status_code == 200
    assert await _last_used() == before
    assert (await _get(setup, "/ui/x", cookie, extra={"Sec-Fetch-User": "?1"})).status_code == 200
    assert (await _recheck(setup, cookie)).status_code == 200
    assert await _last_used() > before + timedelta(minutes=9)


@pytest.mark.asyncio
async def test_an_idle_session_ends_the_firewall_interface(setup, monkeypatch):
    cookie = await _open(setup)
    monkeypatch.setitem(runtime_settings._cache, "session_idle_timeout_minutes", 15)
    assert (await _get(setup, "/ui/x", cookie, extra={"Sec-Fetch-User": "?1"})).status_code == 200
    await _age(20)
    expired = await _last_used()
    assert (await _recheck(setup, cookie)).status_code == 401              # too late: the pending click revives nothing
    assert await _last_used() == expired
    assert setup["gateway"].sessions == {}
    async with SessionLocal() as db:
        assert (await db.scalar(select(GuiSession.end_reason))) == "session"


@pytest.mark.asyncio
async def test_an_idle_session_gets_no_ticket_redeemed(setup, monkeypatch):
    ticket, _ = await _ticket(setup)
    monkeypatch.setitem(runtime_settings._cache, "session_idle_timeout_minutes", 15)
    await _age(20)
    async with SessionLocal() as db:
        row = await gui_ticket_service.get_settings(db)
        session = await db.scalar(select(Session))
        reason, _, _ = await gui_ticket_service._live_check(db, row, session.token_hash, session.user_id, setup["host_id"], 9441)
    assert reason == "session"


@pytest.mark.asyncio
async def test_mandatory_second_factor_ends_the_firewall_interface(setup, monkeypatch):
    cookie = await _open(setup)
    monkeypatch.setitem(runtime_settings._cache, "require_second_factor", True)
    assert (await _recheck(setup, cookie)).status_code == 401
    async with SessionLocal() as db:
        assert (await db.scalar(select(GuiSession.end_reason))) == "second_factor"
