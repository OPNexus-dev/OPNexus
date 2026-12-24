"""1.47 A-11: Git export of the backups. The acceptance test: no commit of the repository holds a secret; the scanner stops the export when the normaliser
fails; the push never takes the export down and never shows a credential; only safe remote addresses are accepted. Real `git` is used throughout, in
temporary directories (the only remote is a local bare repository)."""
import base64
import os
import stat
import subprocess
from pathlib import Path

import pytest

from app.config import settings
from app.database import SessionLocal
from app.services import backup_diff_service, backup_store, git_export_scan as scan, git_export_service as svc, notification_secret_store
from tests import git_export_support as sup
from tests.test_rules import _create_host


@pytest.fixture
def export_dir(tmp_path, monkeypatch):
    path = tmp_path / "export"
    monkeypatch.setattr(settings, "git_export_dir", str(path))
    return path


async def _enable(**fields):
    async with SessionLocal() as db:
        cfg = await svc.get_settings(db)
        cfg.enabled = True
        for key, value in fields.items():
            setattr(cfg, key, value)
        await db.commit()


async def _run(force=False):
    async with SessionLocal() as db:
        return await svc.run(db, force=force)


def _repo(export_dir: Path) -> Path:
    return export_dir / "repo"


async def _host(client, name="fw1", url="https://fw1.test"):
    return await _create_host(client, name, url)


# ── the scanner ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text, rule", [
    (f"<password>{sup.BCRYPT}</password>", "password_hash"),
    (f"<x>{sup.SHA512}</x>", "password_hash"),
    ("<x>$1$abcdefgh$abcdefghijklmnopqrstuv</x>", "password_hash"),
    ("<x>$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG</x>", "password_hash"),
    (sup.PEM_KEY, "private_key"),
    (sup.SSH_KEY, "private_key"),
    ("-----BEGIN RSA PRIVATE KEY-----", "private_key"),
    ("-----BEGIN ENCRYPTED PRIVATE KEY-----", "private_key"),
    (f"<prv>{sup.CERT_PRIV_B64}</prv>", "private_key"),
    (f"<x>{sup.GIT_TOKEN}</x>", "token"),
    ("<x>glpat-abcdefghijklmnopqrst</x>", "token"),
    ("<x>AKIAABCDEFGHIJKLMNOP</x>", "token"),
    ("<x>xoxb-1234567890-abcdef</x>", "token"),
    (f"<password>{sup.MAIL_PASSWORD}</password>", "secret_field"),
    (f"<rocommunity>{sup.SNMP_COMMUNITY}</rocommunity>", "secret_field"),
    (f"<otp_seed>{sup.OTP_SEED}</otp_seed>", "secret_field"),
    (f"<pre-shared-key>{sup.IPSEC_PSK}</pre-shared-key>", "secret_field"),
    (f"<privkey>{sup.WG_PRIVATE}</privkey>", "secret_field"),
    (f"<private>{sup.WG_PRIVATE}</private>", "secret_field"),
    (f'<a><b token="{sup.API_SECRET}"/></a>', "secret_field"),
    ("<x>" + "A1b2" * 60 + "</x>", "blob"),
])
def test_scanner_finds_every_kind_of_secret(text, rule):
    assert rule in scan.scan(text)


def test_scanner_finds_a_base64_pem_at_every_alignment():
    pem = b"-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
    for pad in range(3):
        blob = base64.b64encode(b"x" * pad + pem).decode()
        assert "private_key" in scan.scan(f"<a>{blob}</a>"), pad


def test_scanner_lets_marks_and_ordinary_values_through_and_never_returns_the_match():
    clean = ("<section name=\"system\"><system><hostname>fw1</hostname><password>‹0123456789ab›</password><priv>page-all</priv>"
             "<authtype>local</authtype><keylen>2048</keylen><token/><no_private_reverse>1</no_private_reverse><descr>Rule $1 costs $5</descr></system></section>")
    assert scan.scan(clean) == []
    hits = scan.scan(f"<password>{sup.MAIL_PASSWORD}</password> {sup.BCRYPT}")
    assert all(isinstance(h, str) and sup.MAIL_PASSWORD not in h and sup.BCRYPT not in h for h in hits)


def test_scanner_reports_unparseable_text_as_a_finding_instead_of_passing_it():
    assert scan.scan("<a><b></a>") == ["unparseable"]


# ── the remote address ───────────────────────────────────────────────────────

@pytest.mark.parametrize("url", [
    "https://git.example.test/team/fw-config.git", "https://git.example.test:8443/team/fw.git", "https://198.51.100.9/x/y", "https://[2001:db8::5]/x/y.git",
    "ssh://git@git.example.test/team/fw.git", "ssh://git.example.test:2222/team/fw.git", "git@git.example.test:team/fw.git", "git.example.test:team/fw.git",
])
def test_valid_remote_addresses_are_accepted(url):
    assert svc.validate_remote(url) == url


@pytest.mark.parametrize("url", [
    "", " ", "-oProxyCommand=touch /tmp/x", "--upload-pack=touch /tmp/x", "-u", "ext::sh -c touch% /tmp/x", "fd::17/foo", "file:///srv/repo.git", "/srv/repo.git",
    "../repo", "http://git.example.test/x.git", "ftp://git.example.test/x.git", "git://git.example.test/x.git", "https://user:secret@git.example.test/x.git",
    "https://git.example.test/x y.git", "https://git.example.test/x\n.git", "https://git.example.test/$(id)", "https://git.example.test/`id`", "ssh://git.example.test/;id",
    "https://", "ssh:///x", "git@host:-x", "host::x", "https://git.example.test/x.git?x=1", "https://git.example.test/../../x", "a" * 400,
])
def test_dangerous_or_unsupported_remote_addresses_are_refused(url):
    with pytest.raises(svc.RemoteInvalid):
        svc.validate_remote(url)


def test_local_paths_and_file_urls_work_only_when_the_test_switch_is_on(monkeypatch, tmp_path):
    for url in (str(tmp_path / "bare.git"), f"file://{tmp_path}/bare.git"):
        with pytest.raises(svc.RemoteInvalid):
            svc.validate_remote(url)
    monkeypatch.setattr(svc, "_ALLOW_LOCAL", True)
    for url in (str(tmp_path / "bare.git"), f"file://{tmp_path}/bare.git"):
        assert svc.validate_remote(url) == url
    with pytest.raises(svc.RemoteInvalid):
        svc.validate_remote("-" + str(tmp_path))


@pytest.mark.parametrize("branch, ok", [("main", True), ("backup/fw-config", True), ("release-1.47", True), ("--force", False), ("-x", False), ("a..b", False),
                                         ("a b", False), ("a//b", False), ("a/", False), ("", False), ("x" * 120, False), ("a:b", False), ("a@{b", False), ("a.lock", False)])
def test_branch_names(branch, ok):
    if ok:
        assert svc.validate_branch(branch) == branch
    else:
        with pytest.raises(svc.RemoteInvalid):
            svc.validate_branch(branch)


# ── the export ───────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_nothing_happens_while_the_export_is_off(client, export_dir):
    host = await _host(client)
    backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert result["enabled"] is False and result["committed"] == 0
    assert not export_dir.exists()
    async with SessionLocal() as db:
        assert (await svc.get_settings(db)).enabled is False                       # default: off


@pytest.mark.asyncio
async def test_no_commit_of_the_repository_holds_a_secret(client, export_dir):
    """ACCEPTANCE: hash, private key, API token, SSH key, OTP seed, certificate key, SNMP community, WireGuard key, IPsec PSK and mail password, in
    configurations that change over several runs: not one of them is in any commit (messages, patches, files)."""
    host = await _host(client, "Branch Office 1")
    await _enable()
    backup_store.save_snapshot(host["id"], sup.config())
    first = await _run()
    assert first["committed"] == 1 and first["failed"] == 0, first
    backup_store.save_snapshot(host["id"], sup.config(rule_descr="allow web and mail", extra_secret=f"<system2><password>{sup.MAIL_PASSWORD}2</password></system2>"))
    assert (await _run())["committed"] == 1
    backup_store.save_snapshot(host["id"], sup.config(rule_descr="allow web and mail", hostname="fw1b", extra_secret=f"<ssh2><privatekey>{sup.SSH_KEY}</privatekey></ssh2>"))
    assert (await _run())["committed"] == 1
    repo = _repo(export_dir)
    history = sup.everything_ever_committed(repo)
    assert sup.leaked(history) == []
    assert sup.leaked(history.replace("2</password>", "</password>")) == []        # the changed value of the second run as well
    assert "PRIVATE KEY" not in history
    assert len(sup.git(repo, "log", "--format=%H").split()) == 4                    # initial commit + three changes
    assert "Branch Office 1" in sup.git(repo, "log", "--format=%s")


@pytest.mark.asyncio
async def test_a_changed_secret_still_shows_up_as_a_change_without_its_value(client, export_dir):
    host = await _host(client)
    await _enable()
    backup_store.save_snapshot(host["id"], sup.config())
    await _run()
    changed = sup.config().replace(sup.MAIL_PASSWORD.encode(), b"another-mail-secret-77")
    backup_store.save_snapshot(host["id"], changed)
    assert (await _run())["committed"] == 1
    repo = _repo(export_dir)
    patch = sup.git(repo, "log", "-1", "-p", "--format=%s")
    assert "another-mail-secret-77" not in patch and sup.MAIL_PASSWORD not in patch
    assert "‹" in patch                                                              # both sides show as marks, and the marks differ


@pytest.mark.asyncio
async def test_one_commit_per_change_per_firewall_named_by_firewall_and_areas_author_opnexus(client, export_dir):
    one, two = await _host(client, "fw-one", "https://one.test"), await _host(client, "fw-two", "https://two.test")
    await _enable()
    for host in (one, two):
        backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert result["committed"] == 2
    backup_store.save_snapshot(one["id"], sup.config(rule_descr="allow web and ssh"))
    assert (await _run())["committed"] == 1                                          # fw-two did not change
    repo = _repo(export_dir)
    subjects = sup.git(repo, "log", "--format=%s").splitlines()
    assert subjects[0].startswith("fw-one: ") and "Firewall rules" in subjects[0]
    assert sorted(s.split(":")[0] for s in subjects[1:3]) == ["fw-one", "fw-two"]
    assert set(sup.git(repo, "log", "--format=%an|%cn").splitlines()) == {"OPNexus|OPNexus"}
    body = sup.git(repo, "log", "-1", "--format=%b")
    assert "Backup: " in body
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()


@pytest.mark.asyncio
async def test_commit_messages_are_clean_for_odd_firewall_names(client, export_dir):
    host = await _host(client, "fw‮-x\nsecond line", "https://odd.test")
    await _enable()
    backup_store.save_snapshot(host["id"], sup.config())
    await _run()
    subject = sup.git(_repo(export_dir), "log", "-1", "--format=%s")
    assert "\n" not in subject.strip() and "‮" not in subject and "fw" in subject


@pytest.mark.asyncio
async def test_a_run_without_change_makes_no_commit_and_neither_do_the_volatile_fields(client, export_dir):
    host = await _host(client)
    await _enable()
    backup_store.save_snapshot(host["id"], sup.config())
    assert (await _run())["committed"] == 1
    backup_store.save_snapshot(host["id"], sup.config())                                    # same content, new backup
    assert (await _run())["committed"] == 0
    backup_store.save_snapshot(host["id"], sup.config(persisted_at="1700009999", revision_time="1700009999"))   # only stamps ticked
    result = await _run()
    assert result["committed"] == 0 and result["unchanged"] == 1
    assert len(sup.git(_repo(export_dir), "log", "--format=%H").split()) == 2             # initial + one
    assert "persisted_at" not in sup.everything_ever_committed(_repo(export_dir))


@pytest.mark.asyncio
async def test_an_area_that_disappears_removes_its_file_and_a_new_one_adds_it(client, export_dir):
    host = await _host(client)
    await _enable()
    backup_store.save_snapshot(host["id"], sup.config())
    await _run()
    directory = next(p for p in _repo(export_dir).iterdir() if p.is_dir() and p.name != ".git")
    assert (directory / "snmpd.xml").exists() is False and (directory / "system.xml").exists()
    without = b"\n".join(line for line in sup.config().splitlines() if b"interfaces" not in line)
    backup_store.save_snapshot(host["id"], without)
    assert (await _run())["committed"] == 1
    assert not (directory / "interfaces.xml").exists()
    backup_store.save_snapshot(host["id"], sup.config())
    assert (await _run())["committed"] == 1 and (directory / "interfaces.xml").exists()


@pytest.mark.asyncio
async def test_a_renamed_firewall_keeps_its_history_in_the_same_directory_lineage(client, export_dir):
    host = await _host(client, "old-name")
    await _enable()
    backup_store.save_snapshot(host["id"], sup.config())
    await _run()
    assert (await client.patch(f"/api/hosts/{host['id']}", json={"name": "new-name"})).status_code == 200
    backup_store.save_snapshot(host["id"], sup.config(rule_descr="changed"))
    await _run()
    repo = _repo(export_dir)
    dirs = [p.name for p in repo.iterdir() if p.is_dir() and p.name != ".git"]
    assert len(dirs) == 1 and dirs[0].startswith("new-name-") and dirs[0].endswith(host["id"][:8])
    assert "old-name" in sup.git(repo, "log", "--format=%s", "--", dirs[0]) or "new-name" in sup.git(repo, "log", "--format=%s")


@pytest.mark.asyncio
async def test_disabled_firewalls_and_firewalls_without_backup_are_skipped(client, export_dir):
    off, empty = await _host(client, "off", "https://off.test"), await _host(client, "empty", "https://empty.test")
    await _enable()
    backup_store.save_snapshot(off["id"], sup.config())
    await client.patch(f"/api/hosts/{off['id']}", json={"enabled": False})
    result = await _run()
    assert result["committed"] == 0 and result["failed"] == 0 and result["skipped"] == 1 and result["hosts"] == 1       # the switched-off firewall is not looked at at all


@pytest.mark.asyncio
async def test_an_unreadable_backup_fails_that_firewall_only(client, export_dir):
    bad, good = await _host(client, "bad", "https://bad.test"), await _host(client, "good", "https://good.test")
    await _enable()
    backup_store.save_snapshot(bad["id"], b"<opnsense><unclosed></opnsense")
    backup_store.save_snapshot(good["id"], sup.config())
    result = await _run()
    assert (result["committed"], result["failed"]) == (1, 1)
    async with SessionLocal() as db:
        states = {s.host_id.hex: s.last_error for s in await svc.list_states(db)}
    assert states[bad["id"].replace("-", "")] == "unreadable" and states[good["id"].replace("-", "")] is None


@pytest.mark.asyncio
async def test_a_wiped_repository_is_rebuilt_from_the_newest_backup(client, export_dir):
    host = await _host(client)
    await _enable()
    backup_store.save_snapshot(host["id"], sup.config())
    await _run()
    import shutil
    shutil.rmtree(_repo(export_dir))
    assert (await _run())["committed"] == 1
    assert sup.leaked(sup.everything_ever_committed(_repo(export_dir))) == []


@pytest.mark.asyncio
async def test_a_dirty_worktree_left_by_a_crash_does_not_leak_into_the_next_commit(client, export_dir):
    host = await _host(client)
    await _enable()
    backup_store.save_snapshot(host["id"], sup.config())
    await _run()
    (_repo(export_dir) / "stray.txt").write_text("left over")
    backup_store.save_snapshot(host["id"], sup.config(rule_descr="again"))
    await _run()
    assert "stray.txt" not in sup.git(_repo(export_dir), "ls-files")


# ── mutation: the normaliser fails, the scanner must stop the export ────────────

@pytest.mark.asyncio
async def test_mutation_without_the_normaliser_the_scanner_stops_the_export_and_nothing_is_committed(client, export_dir, monkeypatch):
    host = await _host(client)
    await _enable()
    monkeypatch.setattr(backup_diff_service, "_redact", lambda root, salt: None)         # the normaliser no longer hides anything
    backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert (result["committed"], result["failed"]) == (0, 1), result
    repo = _repo(export_dir)
    assert len(sup.git(repo, "log", "--format=%H").split()) == 1                          # only the initial commit
    assert sup.git(repo, "status", "--porcelain").strip() == ""                           # and no file left behind
    assert [p for p in repo.iterdir() if p.name != ".git" and p.is_dir()] == []
    assert sup.leaked(sup.everything_ever_committed(repo) + "".join(str(p) for p in repo.rglob("*"))) == []
    async with SessionLocal() as db:
        state = (await svc.list_states(db))[0]
    assert state.last_error == "secret_found"
    assert not any(sup.leaked(p.read_text(errors="ignore")) for p in export_dir.rglob("*") if p.is_file() and ".git" not in p.parts)


@pytest.mark.asyncio
async def test_mutation_the_scanner_alone_stops_a_leak_in_the_files_that_were_built(client, export_dir, monkeypatch):
    host = await _host(client)
    await _enable()
    real = svc.build_files

    def leaky(xml, salt):
        files = real(xml, salt)
        files["system.xml"] += f"<!-- {sup.BCRYPT} -->"
        return files

    monkeypatch.setattr(svc, "build_files", leaky)
    backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert (result["committed"], result["failed"]) == (0, 1)
    assert sup.leaked(sup.everything_ever_committed(_repo(export_dir))) == []


@pytest.mark.asyncio
async def test_a_failed_firewall_does_not_hold_the_others_back_and_recovers(client, export_dir, monkeypatch):
    bad, good = await _host(client, "bad", "https://bad.test"), await _host(client, "good", "https://good.test")
    await _enable()
    backup_store.save_snapshot(bad["id"], sup.config())
    backup_store.save_snapshot(good["id"], sup.config(hostname="goodhost").replace(sup.MAIL_PASSWORD.encode(), b"mailpw-other-1234"))
    original = backup_diff_service._redact
    calls = {"n": 0}

    def flaky(root, salt):
        calls["n"] += 1
        if calls["n"] == 1:
            return None
        return original(root, salt)

    monkeypatch.setattr(backup_diff_service, "_redact", flaky)
    result = await _run()
    assert (result["committed"], result["failed"]) == (1, 1)
    monkeypatch.setattr(backup_diff_service, "_redact", original)
    result = await _run()
    assert (result["committed"], result["failed"]) == (1, 0)
    async with SessionLocal() as db:
        assert all(s.last_error is None for s in await svc.list_states(db))


# ── push ─────────────────────────────────────────────────────────────────────

def _bare(tmp_path) -> Path:
    path = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", "-q", "-b", "main", str(path)], check=True)
    return path


@pytest.mark.asyncio
async def test_push_to_a_local_bare_repository_carries_the_same_clean_history(client, export_dir, tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "_ALLOW_LOCAL", True)
    bare = _bare(tmp_path)
    host = await _host(client)
    await _enable(remote_url=str(bare), remote_branch="main")
    backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert result["pushed"] is True and result["push_error"] is None
    assert len(sup.git(bare, "log", "--format=%H", "main").split()) == 2
    assert sup.leaked(sup.everything_ever_committed(bare)) == []
    backup_store.save_snapshot(host["id"], sup.config(rule_descr="x2"))
    assert (await _run())["pushed"] is True
    assert len(sup.git(bare, "log", "--format=%H", "main").split()) == 3
    assert (await _run())["pushed"] is None                                                # nothing new, nothing to push


@pytest.mark.asyncio
async def test_a_failing_push_never_stops_the_export_is_reported_and_retried(client, export_dir, tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "_ALLOW_LOCAL", True)
    host = await _host(client)
    missing = tmp_path / "not-there.git"
    await _enable(remote_url=str(missing))
    backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert result["committed"] == 1 and result["failed"] == 0
    assert result["pushed"] is False and result["push_error"] in svc.PUSH_ERRORS
    async with SessionLocal() as db:
        cfg = await svc.get_settings(db)
        assert cfg.push_pending is True and cfg.last_push_error == result["push_error"]
    subprocess.run(["git", "init", "--bare", "-q", "-b", "main", str(missing)], check=True)
    result = await _run()
    assert result["pushed"] is True
    assert len(sup.git(missing, "log", "--format=%H", "main").split()) == 2
    async with SessionLocal() as db:
        cfg = await svc.get_settings(db)
        assert cfg.push_pending is False and cfg.last_push_error is None


@pytest.mark.asyncio
async def test_a_rejected_push_is_reported_as_rejected(client, export_dir, tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "_ALLOW_LOCAL", True)
    bare = _bare(tmp_path)
    other = tmp_path / "other"
    subprocess.run(["git", "clone", "-q", str(bare), str(other)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(other), "-c", "user.name=x", "-c", "user.email=x@example.test", "commit", "--allow-empty", "-q", "-m", "foreign"], check=True)
    subprocess.run(["git", "-C", str(other), "push", "-q", "origin", "HEAD:main"], check=True, capture_output=True)
    host = await _host(client)
    await _enable(remote_url=str(bare))
    backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert result["pushed"] is False and result["push_error"] == "push_rejected"
    assert result["committed"] == 1


@pytest.mark.asyncio
async def test_a_push_to_an_address_that_does_not_answer_is_given_up_after_a_minute_and_reported_as_unreachable(client, export_dir, monkeypatch):
    """U3a: "Export now" showed only a spinner for about two minutes when the remote did not answer. The push has its own limit (60 s) and the failure reads as unreachable."""
    seen = []

    async def spy(args, *, cwd, env_extra=None, timeout=120):
        if args and args[0] == "push":
            seen.append(timeout)
            return 124, "", "timeout"
        return await real(args, cwd=cwd, env_extra=env_extra, timeout=timeout)

    real = svc._git
    monkeypatch.setattr(svc, "_git", spy)
    host = await _host(client)
    await _enable(remote_url="https://git.example.test/team/fw.git")
    backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert seen == [svc.PUSH_TIMEOUT] and svc.PUSH_TIMEOUT <= 60
    assert result["committed"] == 1 and result["push_error"] == "push_network"


@pytest.mark.asyncio
async def test_credentials_travel_in_the_environment_only_and_no_error_text_is_kept(client, export_dir, tmp_path, monkeypatch):
    seen = []

    async def spy(args, *, cwd, env_extra=None, timeout=120):
        seen.append((list(args), dict(env_extra or {})))
        if args and args[0] == "push":
            return 128, "", f"fatal: could not read Password for 'https://u:{sup.GIT_TOKEN}@git.example.test': Authentication failed"
        return await real(args, cwd=cwd, env_extra=env_extra, timeout=timeout)

    real = svc._git
    monkeypatch.setattr(svc, "_git", spy)
    notification_secret_store.save_secret(svc.GIT_TOKEN, sup.GIT_TOKEN)
    host = await _host(client)
    await _enable(remote_url="https://git.example.test/team/fw.git", auth_kind="token", auth_user="svc-opnexus", token_set=True)
    backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert result["committed"] == 1 and result["push_error"] == "push_auth"
    pushes = [(a, e) for a, e in seen if a and a[0] == "push"]
    assert len(pushes) == 1
    args, env = pushes[0]
    assert all(sup.GIT_TOKEN not in a and base64.b64encode(f"svc-opnexus:{sup.GIT_TOKEN}".encode()).decode() not in a for a in args)
    assert "--" in args and args.index("--") < args.index("https://git.example.test/team/fw.git")
    assert env["GIT_CONFIG_KEY_0"] == "http.extraHeader" and base64.b64encode(f"svc-opnexus:{sup.GIT_TOKEN}".encode()).decode() in env["GIT_CONFIG_VALUE_0"]
    assert set(env) == {"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"}       # only the header, on top of the fixed clean environment
    async with SessionLocal() as db:
        cfg = await svc.get_settings(db)
        stored = " ".join(str(getattr(cfg, c.name)) for c in cfg.__table__.columns)
        assert sup.GIT_TOKEN not in stored and "Authentication failed" not in stored
        assert sup.GIT_TOKEN not in " ".join(str(getattr(s, c.name)) for s in await svc.list_states(db) for c in s.__table__.columns)


@pytest.mark.asyncio
async def test_ssh_key_goes_to_a_private_temporary_file_that_is_removed_afterwards(client, export_dir, monkeypatch):
    holder = {}

    async def spy(args, *, cwd, env_extra=None, timeout=120):
        if args and args[0] == "push":
            command = (env_extra or {})["GIT_SSH_COMMAND"]
            path = Path(command.split("-i ", 1)[1].split()[0].strip("'\""))
            holder.update(command=command, path=path, mode=stat.S_IMODE(path.stat().st_mode), body=path.read_text())
            return 255, "", "Permission denied (publickey)."
        return await real(args, cwd=cwd, env_extra=env_extra, timeout=timeout)

    real = svc._git
    monkeypatch.setattr(svc, "_git", spy)
    notification_secret_store.save_secret(svc.GIT_SSH_KEY, sup.SSH_KEY)
    host = await _host(client)
    await _enable(remote_url="ssh://git@git.example.test/team/fw.git", auth_kind="ssh_key", ssh_key_set=True)
    backup_store.save_snapshot(host["id"], sup.config())
    result = await _run()
    assert result["push_error"] == "push_auth"
    assert holder["mode"] == 0o600 and holder["body"].strip() == sup.SSH_KEY.strip() and holder["body"].endswith("\n")
    assert "IdentitiesOnly=yes" in holder["command"] and "BatchMode=yes" in holder["command"] and "known_hosts" in holder["command"]
    assert not holder["path"].exists()                                                     # gone, also after a failed push
    assert sup.SSH_KEY not in holder["command"]


@pytest.mark.asyncio
async def test_git_runs_with_a_clean_environment_and_fixed_options(client, export_dir, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:db-password-in-env@db/x")
    captured = []
    real_run = subprocess.run

    def spy(args, **kwargs):
        captured.append((list(args), dict(kwargs.get("env") or {})))
        return real_run(args, **kwargs)

    monkeypatch.setattr(svc.subprocess, "run", spy)
    host = await _host(client)
    await _enable()
    backup_store.save_snapshot(host["id"], sup.config())
    await _run()
    assert captured
    for args, env in captured:
        assert args[0] == "git" and "db-password-in-env" not in " ".join(env.values())
        assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert env["GIT_AUTHOR_NAME"] == "OPNexus" and env["GIT_COMMITTER_NAME"] == "OPNexus"
        assert "core.hooksPath=" + os.devnull in args and "commit.gpgsign=false" in args and "http.followRedirects=false" in args
        assert "https" in env["GIT_ALLOW_PROTOCOL"] and "ext" not in env["GIT_ALLOW_PROTOCOL"] and "file" not in env["GIT_ALLOW_PROTOCOL"]


# ── the secret salt ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_marks_are_stable_between_runs_differ_between_firewalls_and_the_salt_never_enters_the_repo(client, export_dir):
    one, two = await _host(client, "one", "https://one.test"), await _host(client, "two", "https://two.test")
    await _enable()
    for host in (one, two):
        backup_store.save_snapshot(host["id"], sup.config())
    await _run()
    repo = _repo(export_dir)
    dirs = sorted(p for p in repo.iterdir() if p.is_dir() and p.name != ".git")
    a, b = [(d / "system.xml").read_text() for d in dirs]
    assert a != b                                                                          # same password on two firewalls: different marks
    backup_store.save_snapshot(one["id"], sup.config(rule_descr="other"))
    backup_store.save_snapshot(two["id"], sup.config(rule_descr="other"))
    await _run()
    assert [(d / "system.xml").read_text() for d in dirs] == [a, b]                        # the system area did not change: no new mark
    salt = notification_secret_store.read_secret(svc.SALT)
    assert salt and salt not in sup.everything_ever_committed(repo)


@pytest.mark.parametrize("url", [
    "https://127.0.0.1/x/y.git", "ssh://git@localhost/x/y.git", "https://169.254.169.254/x", "ssh://git@[::1]/x/y.git", "git@169.254.1.5:team/fw.git",
    "https://100.100.100.200/x", "https://[::ffff:127.0.0.1]/x", "https://0.0.0.0/x",
    "ssh://127.1/x/y.git", "ssh://2130706433/x/y.git", "https://017700000001/x", "https://169.254.43518/x", "https://0x7f000001/x",
])
def test_remote_refuses_loopback_link_local_and_metadata_targets(url):
    with pytest.raises(svc.RemoteInvalid):
        svc.validate_remote(url)


def test_report_mail_carries_date_and_message_id(monkeypatch):
    import smtplib
    from types import SimpleNamespace
    from app.services import notification_delivery as nd
    sent = {}

    class Fake:
        def __init__(self, *a, **k): pass
        def send_message(self, m): sent["m"] = m
        def quit(self): pass
        def close(self): pass

    monkeypatch.setattr(smtplib, "SMTP", Fake)
    row = SimpleNamespace(smtp_username="", smtp_password_set=False, smtp_security="none", smtp_from_address="opnexus@example.org",
                          smtp_to_addresses=["a@example.org"], smtp_host="198.51.100.9", smtp_port=25)
    nd._send_email_sync(row, "subj", "body")
    assert sent["m"]["Date"] and sent["m"]["Message-ID"].endswith("@example.org>")


async def test_remote_name_that_resolves_to_a_forbidden_address_is_refused(monkeypatch):
    from app.services import url_guard

    async def fake(host, port=None):
        return ["169.254.169.254"] if host.endswith(".metadata.example") else ["198.51.100.7"]

    monkeypatch.setattr(url_guard, "resolve_host", fake)
    with pytest.raises(svc.RemoteInvalid):
        await svc.ensure_remote_resolved_safe("https://x.metadata.example/a/b.git")
    await svc.ensure_remote_resolved_safe("https://git.example.test/a/b.git")
