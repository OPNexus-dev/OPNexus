"""Git export of the backups (1.47, A-11): the normalised configuration of every firewall, secrets removed, as commits in a Git repository.

What goes in
------------
Only what ``config_sections.split_sections`` returns for the NEWEST stored backup of a firewall: the configuration split into the areas of
``config_sections`` (``<firewall>-<id>/rules.xml``, ``nat.xml`` ...), parsed with defusedxml, without the volatile ``<revision>`` block, with every secret
(password, key, token, PSK, community, hash, long blob; leaves and attributes) replaced by a short mark ``‹0123456789ab›`` and the save stamps
(``persisted_at``) removed. The marks are keyed with a salt of the installation (and of the firewall) that never leaves the server, so a changed secret
shows up as a changed mark but the value cannot be recovered or looked up from the repository, and the same password on two firewalls differs.
**The raw backups are never written**: the only way text reaches the repository is :func:`build_files`.

Second line of defence: ``git_export_scan`` looks at every file before it is written. A finding (hash, private key, token, a secret-named field with a
value that is not a mark ...) stops the export of that firewall: nothing is written, nothing is committed, the state says ``secret_found`` and the alarm
``git_export_failed`` opens. The rest of the fleet goes on.

Commits
-------
One commit per firewall and run in which something changed: the subject is ``<firewall>: <areas>`` (names of ``config_sections.LABELS``), the body lists
the backup and the change per area; author and committer ``OPNexus``. Nothing changed (also: only the stamps ticked) = no commit.

Push
----
Optional, to a remote with an https or ssh address (``validate_remote``; local paths and ``file://`` only while the test switch ``_ALLOW_LOCAL`` is on).
The access token or SSH key is stored like the other secrets of OPNexus (``notification_secret_store``, mode 0600), passed to git in its environment
(never on the command line), and never returned, logged or audited. A push that fails never stops the export: it is recorded as a short code, retried
with the next run and shown as an alarm. git's own error text is never kept (it can name an address or carry a credential).

git is started without a shell, with an argument list, a fixed option set, a clean environment (no inherited variables) and ``--`` before the address.
"""
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.git_export import GitExportSettings, GitExportState
from app.models.host import OpnsenseHost
from app.services import audit_service, backup_store, config_noise, config_sections, notification_secret_store
from app.services import git_export_scan as scan
from app.services.backup_diff_service import InvalidConfig
from app.singleton import get_or_create

logger = logging.getLogger(__name__)

GIT_TOKEN, GIT_SSH_KEY, SALT = "git_export_token", "git_export_ssh_key", "git_export_salt"
HOST_ERRORS = ("unreadable", "secret_found", "commit_failed")
RUN_ERRORS = ("git_missing", "repo_unavailable")
PUSH_TIMEOUT = 60                # seconds a push may take: an unreachable address (a dropped connection attempt) is given up after this, not after the two minutes the operating system waits
PUSH_ERRORS = ("push_auth", "push_rejected", "push_network", "push_failed")

# The German source texts of the alarm (English: notification_i18n.VALUES_EN). Fixed sentences: no value, no address, nothing git printed.
MESSAGES_DE = {
    "unreadable": "Die neueste Sicherung dieser Firewall ist keine lesbare OPNsense-Konfiguration und wurde nicht exportiert.",
    "secret_found": "Der Export dieser Firewall wurde gestoppt: in der bereinigten Konfiguration steckt noch etwas, das wie ein Geheimnis aussieht. Es wurde nichts geschrieben und nichts übertragen.",
    "commit_failed": "Der Git-Export konnte die Änderung dieser Firewall nicht ins Repository schreiben. Speicherplatz und Rechte des Datenverzeichnisses prüfen.",
    "git_missing": "Das Programm git fehlt im Backend-Image: der Git-Export kann nicht laufen.",
    "repo_unavailable": "Das Repository des Git-Exports lässt sich nicht anlegen oder öffnen. Speicherplatz und Rechte des Datenverzeichnisses prüfen.",
    "push_auth": "Die Übertragung an das Remote-Repository ist an der Anmeldung gescheitert. Zugangsdaten und Rechte des Zugangs prüfen.",
    "push_rejected": "Das Remote-Repository hat die Übertragung abgelehnt, weil es Commits enthält, die dieses Repository nicht kennt. Ein leeres Repository als Ziel verwenden.",
    "push_network": "Das Remote-Repository ist nicht erreichbar. Adresse, Netzwerk und Zertifikat prüfen.",
    "push_failed": "Die Übertragung an das Remote-Repository ist fehlgeschlagen.",
}

# Test switch: lets the push go to a local bare repository. Never set outside tests (there is no setting or variable for it).
_ALLOW_LOCAL = False

_lock = asyncio.Lock()
_FIXED_OPTIONS = ["-c", f"core.hooksPath={os.devnull}", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "core.fsmonitor=false",
                  "-c", "core.quotepath=false", "-c", "gc.autoDetach=false", "-c", "protocol.ext.allow=never", "-c", "http.followRedirects=false"]


class RemoteInvalid(ValueError):
    """The remote address or the branch name is not one of the accepted shapes."""


# ── what may be configured ───────────────────────────────────────────────────

_HOST = r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]{2,45}\])"
_PATH = r"/(?:[A-Za-z0-9_~%+@-][A-Za-z0-9._~%+@-]*)(?:/[A-Za-z0-9_~%+@-][A-Za-z0-9._~%+@-]*)*/?"
_USER = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}"
_HTTPS = re.compile(rf"^https://{_HOST}(?::\d{{1,5}})?{_PATH}\Z")
_SSH_URL = re.compile(rf"^ssh://(?:{_USER}@)?{_HOST}(?::\d{{1,5}})?{_PATH}\Z")
_SCP = re.compile(rf"^(?:{_USER}@)?(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{{0,200}}[A-Za-z0-9])?):(?:/(?!/))?[A-Za-z0-9_~%+@][A-Za-z0-9._~%+@/-]*\Z")
_HELPER = re.compile(r"^[A-Za-z0-9_+.-]+::")     # git's transport helpers (ext::, fd::): run programs
_LOCAL = re.compile(r"^/[A-Za-z0-9_][A-Za-z0-9._/-]*\Z")
_BRANCH = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/-]{0,98}\Z")


_METADATA = {ipaddress.ip_address("fd00:ec2::254"), ipaddress.ip_address("100.100.100.200")}


def _forbidden_target(url: str) -> bool:
    """Loopback, link-local, unspecified, multicast, the cloud metadata addresses and ``localhost``: the same places the notification channels refuse (a literal
    only; a name that resolves there is not looked up here, as for the channels' syntax check)."""
    target = remote_target(url)
    if target is None:
        return False
    host = target[1].strip("[]")
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:        # the legacy shorthands every resolver accepts: 127.1, 2130706433, 0x7f000001, 017700000001, 169.254.43518
            ip = ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(host)))
        except (OSError, ValueError):
            return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip in _METADATA


async def ensure_remote_resolved_safe(url: str) -> None:
    """A NAME that currently resolves to loopback, link-local or a metadata address is refused like such a literal (``RemoteInvalid``). A name that does not resolve
    passes (the push then fails with its own code); local test paths and hosts are not checked while the test switch is on."""
    from app.services import url_guard
    if _ALLOW_LOCAL:
        return
    target = remote_target(url)
    if target is None:
        return
    host = target[1].strip("[]")
    try:
        ipaddress.ip_address(host)
        return                                        # a literal was judged by validate_remote
    except ValueError:
        pass
    try:
        addresses = await url_guard.resolve_host(host, target[2])
    except OSError:
        return
    if url_guard._any_forbidden(addresses):
        raise RemoteInvalid("address")


def validate_remote(url: str) -> str:
    """The address, unchanged, when it is an accepted shape: ``https://host[:port]/path``, ``ssh://[user@]host[:port]/path`` or ``[user@]host:path``.
    No credentials in the address (they are separate settings), nothing that starts with ``-``, no whitespace or shell characters, no query, no ``..``,
    no transport helpers (``ext::``, ``fd::``). Local paths and ``file://`` only while the test switch is on."""
    if not isinstance(url, str) or not url or len(url) > 300 or url != url.strip() or url.startswith("-") or ".." in url or _HELPER.match(url):
        raise RemoteInvalid("address")
    if _HTTPS.match(url) or _SSH_URL.match(url) or _SCP.match(url):
        if not _ALLOW_LOCAL and _forbidden_target(url):
            raise RemoteInvalid("address")
        return url
    if _ALLOW_LOCAL:
        path = url[len("file://"):] if url.startswith("file://") else url
        if _LOCAL.match(path):
            return url
    raise RemoteInvalid("address")


_URL_TARGET = re.compile(r"^(?P<scheme>https|ssh)://(?:[^@/]+@)?(?P<host>\[[^\]]+\]|[^:/]+)(?::(?P<port>\d+))?/")
_DEFAULT_PORT = {"https": 443, "ssh": 22}
_SCP_TARGET = re.compile(r"^(?:[^@:/]+@)?(?P<host>[^:/]+):")


def remote_target(url: str | None) -> tuple[str, str, int | None] | None:
    """Where a remote address leads: (``https`` or ``ssh``, host in lower case, port or None). The stored access token and SSH key belong to THIS place: a changed target
    must not be sent the old credential (1.47 review M6). A path or the user name in the address is not part of it. None for no address or one this does not recognise."""
    if not url:
        return None
    match = _URL_TARGET.match(url)
    if match:
        port = int(match["port"]) if match["port"] else None
        if port == _DEFAULT_PORT[match["scheme"]]:
            port = None                    # ``host`` and ``host:22`` are the same place: writing the default port out is no change of target (live test E, finding 3)
        return match["scheme"], match["host"].lower(), port
    if "://" not in url:
        match = _SCP_TARGET.match(url)
        if match:
            return "ssh", match["host"].lower(), None
    return None


def validate_branch(name: str) -> str:
    if (not isinstance(name, str) or not _BRANCH.match(name) or ".." in name or "//" in name or name.endswith(("/", ".", ".lock")) or "@{" in name
            or "/." in name or any(part.endswith(".lock") for part in name.split("/"))):
        raise RemoteInvalid("branch")
    return name


def validate_user(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._@+-]{0,99}", name or ""):
        raise RemoteInvalid("user")
    return name


# ── paths and git ────────────────────────────────────────────────────────────

def base_dir() -> Path:
    return Path(settings.git_export_dir or (Path(settings.opnsense_backup_dir) / "_git-export"))


def repo_dir() -> Path:
    return base_dir() / "repo"


def git_available() -> bool:
    return shutil.which("git") is not None


def _env(extra: dict | None = None) -> dict:
    home = base_dir() / "home"
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    protocols = "https:ssh" + (":file" if _ALLOW_LOCAL else "")
    env = {
        "PATH": os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin", "HOME": str(home), "LANG": "C", "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": protocols,
        "GIT_AUTHOR_NAME": "OPNexus", "GIT_AUTHOR_EMAIL": "opnexus@localhost", "GIT_COMMITTER_NAME": "OPNexus", "GIT_COMMITTER_EMAIL": "opnexus@localhost",
    }
    env.update(extra or {})
    return env


async def _git(args: list[str], *, cwd: Path, env_extra: dict | None = None, timeout: int = 120) -> tuple[int, str, str]:
    """(exit code, stdout, stderr). No shell; ``args`` are git's arguments after the fixed options."""
    command = ["git", *_FIXED_OPTIONS, *args]
    try:
        done = await asyncio.to_thread(subprocess.run, command, cwd=str(cwd), env=_env(env_extra), capture_output=True, text=True, encoding="utf-8",
                                       errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", "git missing"
    except OSError:
        return 126, "", "git not startable"
    return done.returncode, done.stdout, done.stderr


async def _ensure_repo() -> Path:
    repo = repo_dir()
    repo.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not (repo / ".git").is_dir():
        rc, _, _ = await _git(["init", "-q", "-b", "main"], cwd=repo)
        if rc != 0:
            raise OSError("git init")
    rc, _, _ = await _git(["rev-parse", "--verify", "-q", "HEAD"], cwd=repo)
    if rc != 0:
        rc, _, _ = await _git(["commit", "-q", "--allow-empty", "--no-verify", "-m", "Initial commit: configuration export of OPNexus"], cwd=repo)
        if rc != 0:
            raise OSError("git commit")
    return repo


async def _clean(repo: Path) -> bool:
    """The working tree back to the last commit (also after a crash in the middle of a run); only OPNexus writes here."""
    rc1, _, _ = await _git(["reset", "-q", "--hard", "HEAD"], cwd=repo)
    rc2, _, _ = await _git(["clean", "-fdxq"], cwd=repo)
    return rc1 == 0 and rc2 == 0


# ── the salt and the files ───────────────────────────────────────────────────

def _master_salt() -> bytes:
    value = notification_secret_store.read_secret(SALT)
    if not value:
        value = secrets.token_hex(32)
        notification_secret_store.save_secret(SALT, value)
    return value.encode()


def _host_salt(master: bytes, host_id: uuid.UUID) -> bytes:
    return hmac.new(master, host_id.bytes, hashlib.sha256).digest()[:16]


_STAMP = re.compile(r' persisted_at="' + config_noise._EPOCH.pattern + '"')


def build_files(xml: bytes, salt: bytes) -> dict[str, str]:
    """``{"<area>.xml": text}``: the only text that ever reaches the repository. Raises ``InvalidConfig`` for anything that is not a configuration."""
    parts = config_sections.split_sections(xml, salt)["sections"]
    return {f"{area}.xml": _STAMP.sub("", text) + "\n" for area, text in parts.items()}


def host_dirname(host: OpnsenseHost) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", host.name).strip("-._")[:60] or "host"
    return f"{slug}-{str(host.id)[:8]}"


def _subject_text(name: str) -> str:
    text = "".join(ch if unicodedata.category(ch)[0] not in "CZ" or ch == " " else " " for ch in name)
    return re.sub(r"\s+", " ", text).strip()[:80] or "firewall"


def _changes(directory: Path, files: dict[str, str]) -> dict[str, str]:
    """{area file: added | changed | removed} between what is in the repository and what was built."""
    result = {}
    for name, text in files.items():
        path = directory / name
        if not path.is_file():
            result[name] = "added"
        elif path.read_text(encoding="utf-8", errors="replace") != text:
            result[name] = "changed"
    if directory.is_dir():
        for path in directory.glob("*.xml"):
            if path.name not in files:
                result[path.name] = "removed"
    return result


def _commit_message(host: OpnsenseHost, snapshot_id: str, changes: dict[str, str], renamed: bool) -> tuple[str, str]:
    areas = [name.removesuffix(".xml") for name in sorted(changes, key=lambda n: (config_sections.SECTIONS.index(n.removesuffix(".xml"))
                                                                               if n.removesuffix(".xml") in config_sections.SECTIONS else 99, n))]
    labels = [config_sections.LABELS.get(a, a) for a in areas]
    shown = labels[:5] + ([f"+{len(labels) - 5} more"] if len(labels) > 5 else [])
    what = ", ".join(shown) if shown else "renamed"
    subject = f"{_subject_text(host.name)}: {what}"
    lines = [f"Backup: {snapshot_id}"] + [f"{a}: {changes[f'{a}.xml']}" for a in areas] + (["Firewall renamed in OPNexus"] if renamed else [])
    return subject, "\n".join(lines)


def _move_directory(repo: Path, host: OpnsenseHost, directory: Path) -> bool:
    """A firewall that was renamed keeps its history in one directory: the old one (same id suffix) is renamed. True if it was."""
    suffix = "-" + str(host.id)[:8]
    for old in repo.iterdir():
        if old.is_dir() and old.name != ".git" and old.name.endswith(suffix) and old.name != directory.name and not directory.exists():
            old.rename(directory)
            return True
    return False


# ── one firewall ─────────────────────────────────────────────────────────────

async def _state(db: AsyncSession, host_id: uuid.UUID) -> GitExportState:
    row = await db.get(GitExportState, host_id)
    if row is None:
        row = GitExportState(host_id=host_id, commits=0)
        db.add(row)
    return row


async def _export_host(db: AsyncSession, host: OpnsenseHost, repo: Path, master: bytes, force: bool) -> str:
    """"committed", "unchanged", "skipped" or "failed". The state row carries the reason of a failure as a code."""
    state = await _state(db, host.id)
    now = datetime.now(timezone.utc)
    state.last_run_at = now
    snapshots = backup_store.list_snapshots(host.id)
    if not snapshots:
        return "skipped"
    newest = snapshots[0]["id"]
    directory = repo / host_dirname(host)
    renamed = _move_directory(repo, host, directory)
    if not force and not renamed and state.last_snapshot_id == newest and state.last_error is None and directory.is_dir():
        return "unchanged"
    xml = backup_store.read_snapshot(host.id, newest)
    if xml is None:
        return "skipped"
    try:
        files = build_files(xml, _host_salt(master, host.id))
    except InvalidConfig:
        state.last_error = "unreadable"
        return "failed"
    findings = sorted({rule for text in files.values() for rule in scan.scan(text)})
    if findings:
        logger.warning("Git export of firewall %s stopped by the secret scan (%s); nothing was written", host.id, ", ".join(findings))
        await _clean(repo)
        state.last_error = "secret_found"
        return "failed"
    changes = _changes(directory, files)
    if not changes and not renamed:
        state.last_snapshot_id, state.last_error = newest, None
        return "unchanged"
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name, change in changes.items():
            if change == "removed":
                (directory / name).unlink()
            else:
                (directory / name).write_text(files[name], encoding="utf-8")
        subject, body = _commit_message(host, newest, changes, renamed)
        rc, _, _ = await _git(["add", "-A"], cwd=repo)
        if rc == 0:
            rc, _, _ = await _git(["commit", "-q", "--no-verify", "-m", subject, "-m", body], cwd=repo)
        if rc != 0:
            raise OSError("git")
        _, head, _ = await _git(["rev-parse", "--short=10", "HEAD"], cwd=repo)
    except OSError:
        await _clean(repo)
        state.last_error = "commit_failed"
        return "failed"
    state.last_snapshot_id, state.last_error = newest, None
    state.last_commit, state.last_commit_at, state.commits = head.strip(), now, (state.commits or 0) + 1
    return "committed"


# ── push ─────────────────────────────────────────────────────────────────────

def _classify_push(stderr: str) -> str:
    text = stderr.lower()
    if any(w in text for w in ("authentication failed", "permission denied", "could not read username", "could not read password", "access denied",
                               "returned error: 401", "returned error: 403", "publickey", "invalid credentials", "terminal prompts disabled")):
        return "push_auth"
    if any(w in text for w in ("rejected", "non-fast-forward", "fetch first", "failed to push some refs", "stale info")):
        return "push_rejected"
    if any(w in text for w in ("could not resolve", "connection refused", "timed out", "timeout", "unable to access", "network is unreachable", "no route to host",
                               "ssl", "certificate", "connection reset", "host key verification", "could not read from remote", "does not appear to be a git repository",
                               "unable to connect", "not found")):
        return "push_network"
    return "push_failed"


async def _push(cfg: GitExportSettings, repo: Path) -> str | None:
    """None = pushed; otherwise the code of the failure. Never raises, never returns git's text."""
    try:
        url, branch = validate_remote(cfg.remote_url or ""), validate_branch(cfg.remote_branch)
        await ensure_remote_resolved_safe(url)
    except RemoteInvalid:
        return "push_failed"
    env: dict[str, str] = {}
    cleanup: Path | None = None
    try:
        if url.startswith("https://") and cfg.auth_kind == "token":
            token = notification_secret_store.read_secret(GIT_TOKEN)
            if not token or not cfg.auth_user:
                return "push_auth"
            basic = base64.b64encode(f"{cfg.auth_user}:{token}".encode()).decode()
            env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraHeader", "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}"})
        elif not url.startswith("https://") and not url.startswith(("/", "file://")):
            known = base_dir() / "known_hosts"
            options = f"-F {os.devnull} -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile='{known}' -o ConnectTimeout=20"
            if cfg.auth_kind == "ssh_key":
                key = notification_secret_store.read_secret(GIT_SSH_KEY)
                if not key:
                    return "push_auth"
                cleanup = Path(tempfile.mkdtemp(prefix="opnexus-gitkey-"))
                key_file = cleanup / "id"
                fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as handle:
                    handle.write(key.strip() + "\n")
                options += f" -o IdentitiesOnly=yes -i '{key_file}'"
            env["GIT_SSH_COMMAND"] = f"ssh {options}"
        rc, _, err = await _git(["push", "--porcelain", "--no-verify", "--", url, f"refs/heads/main:refs/heads/{branch}"], cwd=repo, env_extra=env, timeout=PUSH_TIMEOUT)
    finally:
        if cleanup is not None:
            shutil.rmtree(cleanup, ignore_errors=True)
    if rc == 0:
        return None
    code = _classify_push(err)
    logger.warning("Git export: push failed (%s)", code)                    # the code only: git's text can hold an address or a credential
    return code


# ── the run ──────────────────────────────────────────────────────────────────

async def get_settings(db: AsyncSession) -> GitExportSettings:
    return await get_or_create(db, GitExportSettings, enabled=False, remote_branch="main", auth_kind="none", token_set=False, ssh_key_set=False,
                               last_commits=0, push_pending=False)


async def list_states(db: AsyncSession) -> list[GitExportState]:
    return list((await db.scalars(select(GitExportState).order_by(GitExportState.host_id))).all())


def _empty(enabled: bool) -> dict:
    return {"enabled": enabled, "hosts": 0, "committed": 0, "unchanged": 0, "skipped": 0, "failed": 0, "pushed": None, "push_error": None, "error": None}


async def run(db: AsyncSession, *, force: bool = False, trigger: str = "schedule") -> dict:
    """Exports every enabled firewall whose newest backup is not exported yet, then pushes. ``force`` re-evaluates the newest backup of every firewall
    (also an unchanged one) and always tries to push. Never raises for a problem of one firewall or of the remote."""
    cfg = await get_settings(db)
    if not cfg.enabled:
        return _empty(False)
    async with _lock:
        result = _empty(True)
        now = datetime.now(timezone.utc)
        cfg.last_run_at = now
        if not git_available():
            cfg.last_error, result["error"] = "git_missing", "git_missing"
            await db.commit()
            return result
        try:
            repo = await _ensure_repo()
            master = _master_salt()
        except OSError:
            logger.warning("Git export: the repository cannot be created or opened")
            cfg.last_error, result["error"] = "repo_unavailable", "repo_unavailable"
            await db.commit()
            return result
        cfg.last_error = None
        await _clean(repo)
        hosts = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all())
        result["hosts"] = len(hosts)
        for host in hosts:
            try:
                outcome = await _export_host(db, host, repo, master, force)
            except Exception:  # one firewall must never stop the others
                logger.exception("Git export of firewall %s failed", host.id)
                await _clean(repo)
                (await _state(db, host.id)).last_error = "commit_failed"
                outcome = "failed"
            result[outcome] += 1
            await db.commit()
        cfg.last_commits = result["committed"]
        if result["failed"] == 0:
            cfg.last_ok_at = now
        if cfg.remote_url and (result["committed"] or cfg.push_pending or force):
            if result["committed"]:
                cfg.push_pending = True
            error = await _push(cfg, repo)
            result["pushed"], result["push_error"] = error is None, error
            cfg.last_push_error = error
            if error is None:
                cfg.push_pending, cfg.last_push_at = False, datetime.now(timezone.utc)
        elif not cfg.remote_url:
            cfg.push_pending, cfg.last_push_error = False, None
        await db.commit()
    if result["committed"] or result["failed"] or result["push_error"] or trigger == "manual":
        await _audit(result, trigger)
    return result


async def _audit(result: dict, trigger: str) -> None:
    """One audit entry per run that did something: counts only, never a name, a path or a value."""
    details = {key: result[key] for key in ("hosts", "committed", "unchanged", "skipped", "failed", "pushed", "push_error")}
    details["trigger"] = trigger
    token = None
    if audit_service.context.get() is None:
        token = audit_service.context.set({"actor": "system:git-export", "id": str(uuid.uuid4())})
    try:
        await audit_service.persist(kind="backup", action="git_export.run", status="ok" if not result["failed"] and not result["push_error"] else "failed", details=details)
    except Exception:
        logger.exception("Git export: audit entry failed")
    finally:
        if token is not None:
            audit_service.context.reset(token)
