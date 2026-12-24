"""1.47 B-4: what is kept of a firmware log: never the raw text, no address, no long token, at most twenty lines."""
from app.services import plugin_job_log as joblog

KEY = "a" * 40
MIRROR_LOG = f"""Fetching meta.conf: 100%
>>> Installing os-x
pkg: https://mirror.example.test/{KEY}/FreeBSD:14:amd64/26.7/latest/All/os-x-1.0.pkg
Fetching http://user:pass@198.51.100.7:8080/path?token={KEY}
Checksum 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ERROR: Installation out of date.
"""


def test_an_address_never_survives_in_the_excerpt():
    text = "\n".join(joblog.excerpt(MIRROR_LOG))
    assert "mirror.example.test" not in text and "198.51.100.7" not in text and "user:pass" not in text and "https://" not in text and "http://" not in text
    assert "<url>" in text


def test_a_long_hex_or_base64_piece_is_replaced():
    text = "\n".join(joblog.excerpt(MIRROR_LOG))
    assert KEY not in text and "0123456789abcdef0123456789abcdef" not in text and "<redacted>" in text


def test_only_the_last_twenty_lines_are_kept_each_cut_short():
    log = "\n".join(f"line {n} " + "x" * 400 for n in range(60))
    lines = joblog.excerpt(log)
    assert len(lines) <= joblog.MAX_LINES and lines[-1].startswith("line 59")
    assert all(len(line) <= joblog.MAX_LINE_CHARS for line in lines)
    assert sum(len(line) for line in lines) <= joblog.MAX_EXCERPT_CHARS


def test_the_secrets_of_the_firewall_itself_are_removed():
    lines = joblog.excerpt("pkg: using key SECRETKEY-1234 for the repository\nDone", ("SECRETKEY-1234",))
    assert "SECRETKEY-1234" not in "\n".join(lines)


def test_something_that_is_not_text_is_an_empty_excerpt():
    assert joblog.excerpt(None) == [] and joblog.excerpt(12) == []        # type: ignore[arg-type]


def test_the_log_codes():
    assert joblog.classify("ERROR: Installation out of date.") == "core_outdated"
    assert joblog.classify("pkg: No packages available to install matching 'os-x' have been found") == "not_found"
    assert joblog.classify("os-x is already installed") == "already_in_state"
    assert joblog.classify("something nobody has seen") == "other" and joblog.classify("") == "other"


def test_the_reboot_marker_and_the_name_of_the_package():
    assert joblog.reboot_marker("done\n***REBOOT***") and not joblog.reboot_marker("done")
    assert joblog.mentions(">>> Installing OS-X", "os-x") and not joblog.mentions(">>> Installing os-y", "os-x") and not joblog.mentions("os-x", "")


async def _stored_excerpt(client, respx_mock):
    from tests.plugin_job_support import FakeFirewall, draft, job, make_host, run_until_idle, start
    fw = FakeFirewall(respx_mock, "https://198.51.100.61", available=["os-x"], effect="fails")
    original = fw._effect

    def noisy(action, name):
        original(action, name)
        fw.log = MIRROR_LOG
    fw._effect = noisy
    created = await draft(client, "plugin_install", "os-x", [await make_host(client, "fw-a", "https://198.51.100.61")])
    assert (await start(client, created["id"])).status_code == 200
    await run_until_idle()
    return (await job(client, created["id"]))["items"][0]


import pytest  # noqa: E402
from tests.plugin_job_support import fresh_caches  # noqa: E402,F401


@pytest.mark.asyncio
async def test_what_the_job_stores_and_the_api_shows_holds_no_address_and_no_token(client, respx_mock):
    item = await _stored_excerpt(client, respx_mock)
    text = "\n".join(item["log_excerpt"])
    assert item["code"] == "core_outdated" and "mirror.example.test" not in text and KEY not in text and "198.51.100.7" not in text
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models.audit import AuditEvent
    from app.models.fleet_job import FleetJobItem
    async with SessionLocal() as db:
        stored = str([i.result for i in (await db.scalars(select(FleetJobItem))).all()]) + str([r.details for r in (await db.scalars(select(AuditEvent))).all()])
    assert "mirror.example.test" not in stored and KEY not in stored
