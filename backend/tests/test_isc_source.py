"""The ISC source (1.44 Phase 2, P2-07): one read for every caller, and the newest local backup for the callers that run all the time.

Fixture: tests/fixtures/opnsense_26_7/config_isc_dhcp.xml (rebuilt from the plugin source, `derived`; the lab has an empty <dhcpd/>). Not live: UNCHECKED
against a firewall with the ISC plugin (live step L-A)."""
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.services import backup_store, dhcp_leases, dhcp_service, isc_source
from tests.dhcp_world import isc_active, isc_config_xml, firewall


@pytest.fixture(autouse=True)
def _clean(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    for reset in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared):
        reset.clear()
    yield
    for reset in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared):
        reset.clear()


def _snapshot(host_id, content: bytes, age: timedelta) -> str:
    name = backup_store.save_snapshot(host_id, content)
    stamp = time.time() - age.total_seconds()
    os.utime(backup_store._host_dir(host_id) / name, (stamp, stamp))
    return name


# ── the live read: one download for the page ───────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_overview_and_checks_share_one_download(client, respx_mock):
    host_id, routes = await firewall(client, respx_mock, "https://198.51.100.161", "fw-src1", answers=isc_active(),
                                     backup=httpx.Response(200, content=isc_config_xml()))
    respx_mock.get(url__regex=r".*/dnsmasq/leases/search.*").mock(return_value=httpx.Response(200, json={"rows": []}))     # the checks read the leases of the other services too
    overview = await client.get(f"/api/hosts/{host_id}/dhcp")
    checks = await client.get(f"/api/hosts/{host_id}/dhcp/checks")
    assert overview.json()["isc_status"] == "ok" and checks.json()["isc_status"] == "ok"
    assert routes["/core/backup/download/this"].call_count == 1


@pytest.mark.asyncio
async def test_a_second_account_is_refused_for_the_read_interval_not_given_a_second_download(client, respx_mock):
    host_id, routes = await firewall(client, respx_mock, "https://198.51.100.162", "fw-src2", answers=isc_active(),
                                     backup=httpx.Response(403, json={"errorMessage": "Forbidden"}))
    first = await client.get(f"/api/hosts/{host_id}/dhcp")
    again = await client.get(f"/api/hosts/{host_id}/dhcp")
    assert first.json()["isc_status"] == "unavailable" and again.json()["isc_status"] == "throttled"
    assert routes["/core/backup/download/this"].call_count == 1


@pytest.mark.asyncio
async def test_the_shared_copy_is_a_copy_for_every_caller(monkeypatch):
    host = type("Host", (), {"id": uuid.uuid4()})()
    reads = []

    async def download(_host):
        reads.append(1)
        return isc_config_xml()
    monkeypatch.setattr(isc_source.opnsense_client, "download_backup", download)
    first, status = await isc_source.live(host, account="a")
    assert status == "ok" and first.interfaces[0].staticmaps
    first.interfaces[0].staticmaps.clear()            # what the overview does for a caller without hosts.leases
    again, status = await isc_source.live(host, account="b")
    assert status == "ok" and again.interfaces[0].staticmaps and len(reads) == 1


# ── the backup read ─────────────────────────────────────────────────────────────────────────────────────────────

def test_the_newest_backup_is_used_with_its_time():
    host = uuid.uuid4()
    _snapshot(host, b"<opnsense><dhcpd><lan><enable>1</enable><range><from>198.51.100.5</from><to>198.51.100.9</to></range></lan></dhcpd></opnsense>", timedelta(days=3))
    _snapshot(host, isc_config_xml(), timedelta(hours=2))
    config, at = isc_source.from_backup(host)
    assert config is not None and config.interfaces[0].range_from == "192.0.2.100"
    assert timedelta(hours=1) < datetime.now(timezone.utc) - at < timedelta(hours=3)


def test_backup_older_than_7_days_is_not_used():
    host = uuid.uuid4()
    _snapshot(host, isc_config_xml(), timedelta(days=8))
    assert isc_source.from_backup(host) == (None, None)
    config, at, state = isc_source.from_backup_state(host)
    assert config is None and state == "too_old" and at is not None          # the cache can say "too old", not "none"
    _snapshot(host, isc_config_xml(), timedelta(days=6, hours=23))
    assert isc_source.from_backup(host)[0] is not None


def test_the_age_limit_is_seven_days():
    assert isc_source.MAX_BACKUP_AGE == timedelta(days=7)


def test_only_the_newest_backup_counts_even_when_it_is_unreadable():
    host = uuid.uuid4()
    _snapshot(host, isc_config_xml(), timedelta(days=2))
    _snapshot(host, b"<html/>", timedelta(hours=1))
    assert isc_source.from_backup(host) == (None, None)
    assert isc_source.from_backup_state(host)[2] == "unreadable"


def test_a_snapshot_that_cannot_be_read_is_unreadable_and_not_none(monkeypatch):
    host = uuid.uuid4()
    _snapshot(host, isc_config_xml(), timedelta(hours=1))
    monkeypatch.setattr(backup_store, "read_snapshot", lambda *args, **kwargs: None)
    config, at, state = isc_source.from_backup_state(host)
    assert (config, state) == (None, "unreadable") and at is not None


def test_no_backup_is_none_and_never_a_download(respx_mock):
    host = uuid.uuid4()
    assert isc_source.from_backup(host) == (None, None) and isc_source.from_backup_state(host) == (None, None, "none")
    assert len(respx_mock.calls) == 0


def test_a_backup_never_yields_a_secret():
    host = uuid.uuid4()
    xml = isc_config_xml().replace(b"</lan>", b"<ddnsdomainkey>DDNS-KEY-MARK</ddnsdomainkey><omapikey>OMAPI-KEY-MARK</omapikey></lan>", 1)
    _snapshot(host, xml, timedelta(hours=1))
    config, _ = isc_source.from_backup(host)
    assert config is not None and "DDNS-KEY-MARK" not in config.model_dump_json() and "OMAPI-KEY-MARK" not in config.model_dump_json()
