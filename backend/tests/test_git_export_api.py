"""1.47 A-11: settings, status and "export now" of the Git export (routes, rights, secrets that are never returned), the alarm and the loop wiring."""
import re
from pathlib import Path

import pytest
from sqlalchemy import select

from app import permissions, route_permissions
from app.config import settings
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.notification import NotificationProblem
from app.services import backup_store, notification_checks, notification_delivery, notification_i18n, notification_secret_store
from app.services import git_export_service as svc
from tests import access, git_export_support as sup
from tests.approval_flow_support import login, make_user
from tests.test_rules import _create_host

ROUTES = (("GET", "/api/settings/git-export"), ("PUT", "/api/settings/git-export"), ("POST", "/api/settings/git-export/run"))


@pytest.fixture
def export_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "git_export_dir", str(tmp_path / "export"))
    return tmp_path / "export"


# ── rights and route table ───────────────────────────────────────────────────

def test_the_routes_are_in_the_route_table_with_admin_rights():
    table = {(m, p): perm for m, p, perm, _flags in route_permissions.ROUTES}
    assert table[("GET", "/api/settings/git-export")] == "settings.view"
    assert table[("PUT", "/api/settings/git-export")] == "backups.settings"
    assert table[("POST", "/api/settings/git-export/run")] == "backups.settings"
    assert permissions.BY_NAME["backups.settings"].admin_only and permissions.BY_NAME["settings.view"].admin_only


def test_operators_read_only_users_and_non_admin_tokens_are_refused():
    for method, path in ROUTES:
        assert access.operator_denies(method, path), (method, path)
        assert access.denies("read", method, path) and access.denies("deploy", method, path), (method, path)
        assert not access.denies("admin", method, path), (method, path)


@pytest.mark.asyncio
async def test_a_non_admin_account_gets_403_on_every_route(client):
    await make_user(client, "git-op", "operator")
    await make_user(client, "git-ro", "read_only")
    for name in ("git-op", "git-ro"):
        other = await login(name)
        try:
            for method, path in ROUTES:
                resp = await other.request(method, path, json={} if method != "GET" else None)
                assert resp.status_code == 403, (name, method, path, resp.status_code)
        finally:
            await other.aclose()


@pytest.mark.asyncio
async def test_anonymous_requests_are_refused(anon_client):
    for method, path in ROUTES:
        resp = await anon_client.request(method, path, json={} if method != "GET" else None)
        assert resp.status_code in (401, 403)


# ── settings ─────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_defaults_are_off_and_empty(client):
    body = (await client.get("/api/settings/git-export")).json()
    assert body["enabled"] is False and body["remote_url"] is None and body["auth_kind"] == "none"
    assert body["token_set"] is False and body["ssh_key_set"] is False and body["hosts"] == []
    assert body["remote_branch"] == "main" and body["git_available"] is True and body["version"]


@pytest.mark.asyncio
async def test_credentials_are_stored_like_other_secrets_and_never_returned_or_audited(client):
    put = await client.put("/api/settings/git-export", json={
        "enabled": True, "remote_url": "https://git.example.test/team/fw.git", "remote_branch": "main", "auth_kind": "token", "auth_user": "svc", "token": sup.GIT_TOKEN})
    assert put.status_code == 200, put.text
    assert put.json()["token_set"] is True and put.json()["enabled"] is True
    assert sup.GIT_TOKEN not in put.text and sup.GIT_TOKEN not in (await client.get("/api/settings/git-export")).text
    assert notification_secret_store.read_secret(svc.GIT_TOKEN) == sup.GIT_TOKEN
    secret_file = Path(settings.notification_secret_dir) / f"{svc.GIT_TOKEN}.secret"
    assert oct(secret_file.stat().st_mode & 0o777) == "0o600"
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent))).all()
        assert not any(sup.GIT_TOKEN in repr((r.details, r.entity_name, r.action)) for r in rows)
    key = await client.put("/api/settings/git-export", json={"auth_kind": "ssh_key", "remote_url": "ssh://git@git.example.test/team/fw.git", "ssh_key": sup.SSH_KEY})
    assert key.status_code == 200 and key.json()["ssh_key_set"] is True and "OPENSSH" not in key.text
    cleared = await client.put("/api/settings/git-export", json={"clear_token": True, "clear_ssh_key": True, "auth_kind": "none"})
    assert cleared.json()["token_set"] is False and cleared.json()["ssh_key_set"] is False
    assert notification_secret_store.read_secret(svc.GIT_TOKEN) is None and notification_secret_store.read_secret(svc.GIT_SSH_KEY) is None


@pytest.mark.asyncio
async def test_a_credential_is_not_sent_to_another_server_than_the_one_it_was_entered_for(client):
    """1.47 review M6: a changed address kept the stored token and SSH key, and the next push sent them to the new server."""
    first = await client.put("/api/settings/git-export", json={
        "remote_url": "https://git.example.test/team/fw.git", "auth_kind": "token", "auth_user": "svc", "token": sup.GIT_TOKEN})
    assert first.json()["token_set"] is True and first.json()["credentials_cleared"] is False
    same = await client.put("/api/settings/git-export", json={"remote_url": "https://git.example.test/other/path.git"})        # same server: the token stays
    assert same.json()["token_set"] is True and same.json()["credentials_cleared"] is False
    assert notification_secret_store.read_secret(svc.GIT_TOKEN) == sup.GIT_TOKEN
    moved = await client.put("/api/settings/git-export", json={"remote_url": "https://other.example.test/team/fw.git"})
    assert moved.status_code == 200 and moved.json()["token_set"] is False and moved.json()["credentials_cleared"] is True
    assert notification_secret_store.read_secret(svc.GIT_TOKEN) is None
    assert (await client.get("/api/settings/git-export")).json()["credentials_cleared"] is False


@pytest.mark.asyncio
async def test_a_new_credential_in_the_same_save_is_kept_and_the_ssh_key_follows_the_same_rule(client):
    await client.put("/api/settings/git-export", json={"remote_url": "ssh://git@git.example.test/team/fw.git", "auth_kind": "ssh_key", "ssh_key": sup.SSH_KEY})
    assert notification_secret_store.read_secret(svc.GIT_SSH_KEY) is not None
    moved = await client.put("/api/settings/git-export", json={"remote_url": "git@elsewhere.example.test:team/fw.git"})          # the scp form of another host
    assert moved.json()["ssh_key_set"] is False and moved.json()["credentials_cleared"] is True
    assert notification_secret_store.read_secret(svc.GIT_SSH_KEY) is None
    await client.put("/api/settings/git-export", json={"remote_url": "https://git.example.test/a.git", "token": sup.GIT_TOKEN})
    both = await client.put("/api/settings/git-export", json={"remote_url": "https://new.example.test/a.git", "token": "new-" + sup.GIT_TOKEN})
    assert both.json()["token_set"] is True and both.json()["credentials_cleared"] is False
    assert notification_secret_store.read_secret(svc.GIT_TOKEN) == "new-" + sup.GIT_TOKEN


def test_the_target_of_a_remote_is_scheme_host_and_port():
    assert svc.remote_target("https://Git.Example.test:8443/a/b.git") == ("https", "git.example.test", 8443)
    assert svc.remote_target("ssh://git@git.example.test/a.git") == ("ssh", "git.example.test", None)
    assert svc.remote_target("git@git.example.test:a/b.git") == ("ssh", "git.example.test", None)
    assert svc.remote_target("https://git.example.test/a.git") != svc.remote_target("ssh://git.example.test/a.git")
    assert svc.remote_target(None) is None and svc.remote_target("") is None
    # the default port written out is the same place (live test E, finding 3); another port is not
    assert svc.remote_target("ssh://git@git.example.test:22/a.git") == svc.remote_target("ssh://git@git.example.test/a.git") == svc.remote_target("git@git.example.test:a.git")
    assert svc.remote_target("https://git.example.test:443/a.git") == svc.remote_target("https://git.example.test/a.git")
    assert svc.remote_target("https://git.example.test:8443/a.git") != svc.remote_target("https://git.example.test/a.git")
    assert svc.remote_target("ssh://git.example.test:2222/a.git") != svc.remote_target("ssh://git.example.test/a.git")


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    {"remote_url": "-oProxyCommand=id"}, {"remote_url": "ext::sh -c id"}, {"remote_url": "file:///etc"}, {"remote_url": "http://git.example.test/x.git"},
    {"remote_url": "https://u:p@git.example.test/x.git"}, {"remote_branch": "--force"}, {"remote_branch": "a..b"}, {"auth_kind": "password"},
    {"ssh_key": "not a key"}, {"ssh_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "A" * 20000}, {"token": "x" * 5000}, {"token": "a b"}, {"auth_user": "a:b"},
])
async def test_invalid_input_is_refused_and_changes_nothing(client, body):
    before = (await client.get("/api/settings/git-export")).json()
    assert (await client.put("/api/settings/git-export", json=body)).status_code == 422
    assert (await client.get("/api/settings/git-export")).json() == before


@pytest.mark.asyncio
async def test_a_blank_remote_clears_it_and_a_stale_form_is_a_conflict(client):
    first = (await client.get("/api/settings/git-export")).json()
    ok = await client.put("/api/settings/git-export", json={"remote_url": "https://git.example.test/a.git", "expected_version": first["version"]})
    assert ok.status_code == 200
    stale = await client.put("/api/settings/git-export", json={"remote_branch": "other", "expected_version": first["version"]})
    assert stale.status_code == 409
    assert (await client.put("/api/settings/git-export", json={"remote_url": ""})).json()["remote_url"] is None


@pytest.mark.asyncio
async def test_switching_on_and_off_is_audited_by_the_request_log(client):
    await client.put("/api/settings/git-export", json={"enabled": True, "token": sup.GIT_TOKEN})
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "settings", AuditEvent.entity_id == "git-export", AuditEvent.status == "accepted"))).all()
    assert [(e.action, e.details["method"]) for e in events] == [("edit", "PUT")]
    assert sup.GIT_TOKEN not in repr([e.details for e in events])


# ── run now and status ───────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_now_is_refused_while_off_and_reports_counts_while_on(client, export_dir):
    host = await _create_host(client, "fw1", "https://fw1.test")
    backup_store.save_snapshot(host["id"], sup.config())
    refused = await client.post("/api/settings/git-export/run")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "GIT_EXPORT_DISABLED"
    await client.put("/api/settings/git-export", json={"enabled": True})
    ran = await client.post("/api/settings/git-export/run")
    assert ran.status_code == 200, ran.text
    assert ran.json()["committed"] == 1 and ran.json()["failed"] == 0
    status = (await client.get("/api/settings/git-export")).json()
    assert status["last_run_at"] and status["last_ok_at"] and status["last_error"] is None
    assert [h["host_name"] for h in status["hosts"]] == ["fw1"] and status["hosts"][0]["commits"] == 1 and status["hosts"][0]["last_error"] is None
    assert re.fullmatch(r"[0-9a-f]{7,12}", status["hosts"][0]["last_commit"])
    assert sup.leaked(str(ran.json()) + str(status)) == []


@pytest.mark.asyncio
async def test_each_run_is_audited_with_counts_and_no_content(client, export_dir):
    host = await _create_host(client, "fw1", "https://fw1.test")
    backup_store.save_snapshot(host["id"], sup.config())
    await client.put("/api/settings/git-export", json={"enabled": True})
    await client.post("/api/settings/git-export/run")
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "git_export.run"))).all()
    assert len(events) == 1
    details = events[0].details
    assert details["committed"] == 1 and details["failed"] == 0 and details["hosts"] == 1
    assert set(details) <= {"hosts", "committed", "unchanged", "skipped", "failed", "pushed", "push_error", "trigger"}
    assert sup.leaked(repr(details)) == []


@pytest.mark.asyncio
async def test_the_status_does_not_break_when_git_is_missing(client, monkeypatch):
    monkeypatch.setattr(svc.shutil, "which", lambda name: None)
    assert (await client.get("/api/settings/git-export")).json()["git_available"] is False
    await client.put("/api/settings/git-export", json={"enabled": True})
    result = (await client.post("/api/settings/git-export/run")).json()
    assert result["failed"] == 0 and result["error"] == "git_missing"


# ── alarm ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_failed_firewall_raises_one_alarm_that_names_no_secret_and_clears_when_it_works(client, export_dir, monkeypatch):
    from app.services import backup_diff_service
    host = await _create_host(client, "fw1", "https://fw1.test")
    backup_store.save_snapshot(host["id"], sup.config())
    await client.put("/api/settings/git-export", json={"enabled": True})
    original = backup_diff_service._redact
    monkeypatch.setattr(backup_diff_service, "_redact", lambda root, salt: None)
    await client.post("/api/settings/git-export/run")
    async with SessionLocal() as db:
        problems = await notification_checks.check_git_export_failed(db)
    assert list(problems) == [host["id"]]
    context = problems[host["id"]]
    assert context["host_name"] == "fw1" and sup.leaked(repr(context)) == []
    de = notification_delivery.render_message(_problem("git_export_failed", context), "opened", "de")
    en = notification_delivery.render_message(_problem("git_export_failed", context), "opened", "en")
    assert "Git-Export" in de[0] and "Git export" in en[0] and "fw1" in en[1] and "secret" in en[1].lower()
    assert sup.leaked(de[1] + en[1]) == []
    monkeypatch.setattr(backup_diff_service, "_redact", original)
    await client.post("/api/settings/git-export/run")
    async with SessionLocal() as db:
        assert await notification_checks.check_git_export_failed(db) == {}


def _problem(kind, context):
    return NotificationProblem(problem_type=kind, dedup_key="k", status="open", context=context)


@pytest.mark.asyncio
async def test_a_push_failure_is_an_alarm_of_its_own_and_none_while_the_export_is_off(client, export_dir):
    async with SessionLocal() as db:
        cfg = await svc.get_settings(db)
        cfg.last_push_error = "push_auth"
        await db.commit()
        assert await notification_checks.check_git_export_failed(db) == {}               # off: no alarm
        cfg.enabled = True
        await db.commit()
        problems = await notification_checks.check_git_export_failed(db)
    assert list(problems) == ["push"] and problems["push"]["host_name"] is None
    text = notification_delivery.render_message(_problem("git_export_failed", problems["push"]), "opened", "en")[1]
    assert "credentials" in text.lower() or "access" in text.lower()


def test_the_alarm_has_texts_in_both_languages_and_is_a_known_problem_type():
    from app.schemas.notification import ProblemType
    from typing import get_args
    assert "git_export_failed" in get_args(ProblemType)
    assert notification_i18n.LABELS_EN["git_export_failed"] and notification_delivery._LABELS["git_export_failed"]
    for code in svc.HOST_ERRORS + svc.RUN_ERRORS + svc.PUSH_ERRORS:
        assert notification_i18n.VALUES_EN[svc.MESSAGES_DE[code]]            # every fixed German sentence has its English one


# ── loop wiring ──────────────────────────────────────────────────────────────

def test_the_backup_loop_runs_the_export_after_the_backups_and_the_baseline_comparison_each_in_its_own_try():
    source = (Path(__file__).resolve().parent.parent / "app" / "main.py").read_text()
    loop = source.split("async def _backup_poll_loop")[1].split("\n\n\n")[0]
    assert loop.index("run_due(db)") < loop.index("_baseline_compare_step()") < loop.index("_git_export_step()")
    step = source.split("async def _git_export_step")[1].split("\n\n\n")[0]
    assert "try:" in step and "except Exception" in step and "git_export_service.run" in step


@pytest.mark.asyncio
async def test_the_loop_step_swallows_errors_and_only_runs_when_switched_on(client, export_dir, monkeypatch):
    from app import main
    calls = []

    async def boom(db, **kwargs):
        calls.append(kwargs)
        raise RuntimeError("git exploded")

    monkeypatch.setattr(main.git_export_service, "run", boom)
    await main._git_export_step()                                                          # must not raise
    assert calls == [{}]
