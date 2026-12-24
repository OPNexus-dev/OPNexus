"""The wire format of firewall accounts and groups (1.47, B-2a): what OPNexus accepts FROM a firewall and what it sends TO one.

Firewall accounts are the users and groups ON the OPNsense firewalls (``auth/user``, ``auth/group``), not the OPNexus accounts.

The rule of this module is that a secret never survives it. OPNsense answers ``auth/user/search`` with the password hash (``password``), the API
key hashes (``apikeys``) and the SSH keys, and ``auth/user/get`` with the OTP seed (``otp_seed``, ``otp_uri``) in clear (P2 probe 3.2). Every
``reduce_*`` function BUILDS A NEW dict out of an allow list of fields, with the type and the length of each value checked; whatever is not on
the list (also a field a later OPNsense version adds) is gone with the raw object. What is derived from a secret is a fact about it, never the
secret: ``password_present``, ``api_key_count``, ``otp_present``. The reducers are called INSIDE the client functions (opnsense_client.py), so no
raw answer leaves the client.

``SENT_USER`` / ``SENT_GROUP`` are the only keys a payload may hold (the payload ends up in ``previous_payload``/``last_payload`` and the audit trail).
``password``, ``scrambled_password``, ``otp_seed`` and ``apikeys`` are never in it: the secret actions of B-2b are their own calls.
Pure functions, no I/O."""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
import struct
from urllib.parse import quote
from datetime import date, datetime
from typing import Any

MAX_STR = 1024
MAX_LIST = 200
MAX_ROWS = 2000
MAX_KEYS = 20

READ_USER = ("uuid", "uid", "name", "disabled", "scope", "expires", "descr", "email", "comment", "shell", "priv", "group_memberships", "is_admin")
READ_GROUP = ("uuid", "gid", "name", "scope", "description", "priv", "member", "source_networks")
READ_PRIV = ("id", "name", "authority")
SENT_USER = frozenset({"name", "disabled", "expires", "descr", "email", "comment", "shell", "priv", "group_memberships", "authorizedkeys"})
SENT_GROUP = frozenset({"name", "description", "priv", "source_networks"})
AUTHORITIES = ("limited", "administrative", "unrestricted")
SYSTEM_GROUPS = frozenset({"admins"})                         # the group the "administrator" switch of an account is a membership of
ADMINS_GROUP = "admins"

USERNAME = re.compile(r"^[A-Za-z0-9._-]{1,32}\Z")
GROUPNAME = re.compile(r"^[A-Za-z0-9._-]{1,32}\Z")
EMAIL = re.compile(r"^[^@\s,;<>\"']{1,128}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,}\Z")
SHELL = re.compile(r"^/[A-Za-z0-9._/-]{1,62}\Z")
PRIV_ID = re.compile(r"^[A-Za-z0-9._:*-]{1,128}\Z")
NETWORK = re.compile(r"^[0-9A-Fa-f:.]{2,45}(/\d{1,3})?\Z")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|PuTTY-User-Key-File|^\s*-----BEGIN ", re.IGNORECASE | re.MULTILINE)


class Malformed(ValueError):
    """A value of an answer is of the wrong type or too long. The text never carries the value."""


# ── Reading ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _text(value: Any, limit: int = MAX_STR) -> str:
    if value is None or value == [] or value == {}:
        return ""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    if not isinstance(value, str) or len(value) > limit:
        raise Malformed("field")
    return value


def selected(value: Any) -> list[str]:
    """The chosen entries of a field in any of the shapes OPNsense uses: a comma separated text (search rows), a list, or the option map of a
    form ``{"opt": {"value": "..", "selected": 1}}`` (get). Strings only, no empty entries, at most MAX_LIST."""
    if value is None or value == "":
        return []
    if isinstance(value, dict):
        out = [str(k) for k, option in value.items() if isinstance(option, dict) and str(option.get("selected", "0")) in ("1", "true", "True") and str(k) != ""]
        if not out and value and not all(isinstance(o, dict) for o in value.values()):
            out = [str(v) for v in value.values() if isinstance(v, (str, int)) and str(v) != ""]
    elif isinstance(value, list):
        out = [str(v) for v in value if isinstance(v, (str, int)) and str(v) != ""]
    elif isinstance(value, str):
        out = [part.strip() for part in value.split(",") if part.strip()]
    else:
        raise Malformed("field")
    if len(out) > MAX_LIST or any(len(v) > MAX_STR for v in out):
        raise Malformed("list")
    return out


def _flag(value: Any) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _scalar_choice(value: Any) -> str:
    """A select field with ONE choice (shell, language): the chosen key or the plain text."""
    chosen = selected(value)
    return chosen[0] if chosen else ""


def decode_authorized_keys(row: dict) -> list[str]:
    """The public SSH keys of an answer (one per entry). ``%authorizedkeys`` is the clear text, ``authorizedkeys`` its Base64. Public keys are
    no secret; every line is checked like an input (a line that is not a key is dropped, not passed on)."""
    raw = row.get("%authorizedkeys")
    if not isinstance(raw, str) or not raw:
        encoded = row.get("authorizedkeys")
        raw = ""
        if isinstance(encoded, str) and encoded and len(encoded) <= MAX_STR * 8:
            try:
                raw = base64.b64decode(encoded, validate=False).decode("utf-8", "replace")
            except ValueError:
                raw = ""
    keys = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or len(line) > 8192:
            continue
        try:
            parse_public_key(line)
        except Malformed:
            continue
        keys.append(line)
        if len(keys) >= MAX_KEYS * 2:
            break
    return keys


def api_key_count(value: Any) -> int:
    """How many API keys the ``apikeys`` field holds (lines ``key|hash``), nothing else of it."""
    if isinstance(value, str):
        return len([line for line in value.splitlines() if line.strip()])
    if isinstance(value, list):
        return len(value)
    return 0


def reduce_user(row: Any) -> dict:
    """A user row of ``auth/user/search`` or the ``user`` of ``auth/user/get``, reduced to the allow list. A row that does not fit becomes
    ``{"uuid", "name", "malformed": True}`` (the rest of the list is still usable)."""
    if not isinstance(row, dict):
        return {"uuid": "", "name": "", "malformed": True}
    try:
        priv = selected(row.get("priv"))
        out = {
            "uuid": _text(row.get("uuid"), 64),
            "uid": _text(row.get("uid"), 16),
            "name": _text(row.get("name"), 320),
            "disabled": _flag(row.get("disabled")),
            "scope": _text(row.get("scope"), 16) or "user",
            "expires": _text(row.get("expires"), 32),
            "descr": _text(row.get("descr")),
            "email": _text(row.get("email")),
            "comment": _text(row.get("comment")),
            "shell": _scalar_choice(row.get("shell")),
            "priv": sorted(set(priv)),
            "group_memberships": selected(row.get("group_memberships")),
            "is_admin": _flag(row.get("is_admin")) or "page-all" in priv,
            "authorizedkeys": decode_authorized_keys(row),
            # derived from the secrets, then the secrets are gone
            "password_present": bool(_text(row.get("password"), 4096).strip()) if "password" in row else None,
            "api_key_count": api_key_count(row.get("apikeys")) if "apikeys" in row else None,
            "otp_present": bool(_text(row.get("otp_seed"), 4096).strip()) if "otp_seed" in row else None,
        }
    except Malformed:
        return {"uuid": "", "name": "", "malformed": True}
    if not out["name"] or not out["uuid"]:
        return {"uuid": out["uuid"], "name": out["name"], "malformed": True}
    return out


def reduce_group(row: Any) -> dict:
    if not isinstance(row, dict):
        return {"uuid": "", "name": "", "malformed": True}
    try:
        out = {
            "uuid": _text(row.get("uuid"), 64),
            "gid": _text(row.get("gid"), 16),
            "name": _text(row.get("name"), 64),
            "scope": _text(row.get("scope"), 16) or "user",
            "description": _text(row.get("description")),
            "priv": sorted(set(selected(row.get("priv")))),
            "member": selected(row.get("member")),
            "source_networks": selected(row.get("source_networks")),
        }
    except Malformed:
        return {"uuid": "", "name": "", "malformed": True}
    if not out["name"] or not out["uuid"]:
        return {"uuid": out["uuid"], "name": out["name"], "malformed": True}
    return out


def reduce_priv(row: Any) -> dict | None:
    """One right of ``auth/priv/search``: id, name, authority. The lists of users and groups holding it are dropped (they are names of accounts)."""
    if not isinstance(row, dict):
        return None
    try:
        ident, name = _text(row.get("id"), 128), _text(row.get("name"), 255)
        authority = row.get("authority")
        if isinstance(authority, (list, dict)):
            authority = next(iter(authority.values() if isinstance(authority, dict) else authority), "")
        authority = str(authority or "").strip().lower()
    except Malformed:
        return None
    if not ident:
        return None
    return {"id": ident, "name": name, "authority": authority if authority in AUTHORITIES else ""}


def reduce_api_key(row: Any, own_key: str | None = None) -> dict | None:
    """One row of ``auth/user/searchApiKey``: who, the last six characters of the key, its id (for revoking), created, description, and whether it is
    THE key OPNexus uses on this firewall (``own_key`` is compared here and not passed on)."""
    if not isinstance(row, dict):
        return None
    try:
        key = _text(row.get("key"), 512)
        out = {
            "username": _text(row.get("username"), 320),
            "key_hint": key[-6:],
            "id": _text(row.get("id"), 1024),
            "created": _text(row.get("created"), 32),
            "descr": _text(row.get("descr"), 255),
            "is_management": bool(own_key) and key == own_key,
        }
    except Malformed:
        return None
    return out if out["username"] and key else None


def key_ref(host_id, username: str, key_id: str) -> str:
    """The reference the web interface and the API use for one API key in a list and when it is revoked: a hash of (firewall, user, id). The id itself (the Base64 of
    the whole public half of the key, what ``delApiKey`` takes) never leaves the server; the list shows only the last six characters (``key_hint``) and this reference
    (1.47 live test C, finding 4). Revoking looks the reference up in a fresh read of the firewall."""
    return hashlib.sha256(f"{host_id}|{username}|{key_id}".encode()).hexdigest()[:32]


def key_id_of(key: str) -> str:
    """The id ``delApiKey`` takes: the Base64 of the key text (OPNsense encodes the key a second time so the request is not mangled)."""
    return base64.b64encode(key.encode()).decode()


# ── SSH public keys ───────────────────────────────────────────────────────────────────────────────────────────────────────────

_SSH_TYPES = {
    "ssh-ed25519": "ed25519", "sk-ssh-ed25519@openssh.com": "ed25519-sk",
    "ecdsa-sha2-nistp256": "ecdsa256", "ecdsa-sha2-nistp384": "ecdsa384", "ecdsa-sha2-nistp521": "ecdsa521",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ecdsa256-sk", "ssh-rsa": "rsa",
}
MIN_RSA_BITS = 3072


def contains_private_key(text: str) -> bool:
    """Somebody pasted a PRIVATE key where the public one belongs. Checked on the whole input before anything else is looked at."""
    return bool(_PRIVATE_KEY.search(text or ""))


def parse_public_key(line: str) -> dict:
    """``{"type", "fingerprint", "comment"}`` of one authorized_keys line (``<type> <base64> [comment]``, no options) or raises Malformed (no value in the
    message). RSA keys below 3 072 bits are refused. The fingerprint is ``SHA256:`` + the unpadded Base64 of the key blob hash, as ssh-keygen prints it."""
    parts = (line or "").strip().split(None, 2)
    if len(parts) < 2 or parts[0] not in _SSH_TYPES:
        raise Malformed("ssh_type")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError as exc:
        raise Malformed("ssh_base64") from exc
    try:
        (length,) = struct.unpack(">I", blob[:4])
        if blob[4:4 + length].decode("ascii") != parts[0] or length > 64:
            raise Malformed("ssh_blob")
        if parts[0] == "ssh-rsa":
            offset = 4 + length
            fields = []
            for _ in range(2):
                (size,) = struct.unpack(">I", blob[offset:offset + 4])
                fields.append(blob[offset + 4:offset + 4 + size])
                offset += 4 + size
            bits = int.from_bytes(fields[1], "big").bit_length()
            if bits < MIN_RSA_BITS:
                raise Malformed("ssh_rsa_small")
    except (struct.error, UnicodeDecodeError, IndexError) as exc:
        raise Malformed("ssh_blob") from exc
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return {"type": _SSH_TYPES[parts[0]], "fingerprint": fingerprint, "comment": parts[2].strip()[:255] if len(parts) > 2 else ""}


def fingerprints(keys: list[str]) -> list[str]:
    out = []
    for key in keys:
        try:
            out.append(parse_public_key(key)["fingerprint"])
        except Malformed:
            continue
    return out


# ── Input checks (the schemas call these; the answer is a code, never the value) ───────────────────────────────────────────────

def valid_username(name: str) -> bool:
    return bool(USERNAME.match(name or ""))


def valid_groupname(name: str) -> bool:
    return bool(GROUPNAME.match(name or "")) and name not in SYSTEM_GROUPS


def valid_email(value: str) -> bool:
    return value == "" or bool(EMAIL.match(value))


def valid_shell(value: str) -> bool:
    return value == "" or bool(SHELL.match(value))


def valid_priv(value: str) -> bool:
    return bool(PRIV_ID.match(value or ""))


def valid_network(value: str) -> bool:
    return bool(NETWORK.match(value or ""))


def is_nologin(shell: str) -> bool:
    """No shell chosen counts as no login (the default is "none for all but root", the firewall decides for root itself)."""
    return shell == "" or shell.rsplit("/", 1)[-1] == "nologin"


def expires_to_wire(value: date | None) -> str:
    """OPNsense stores and accepts ``MM/DD/YYYY``."""
    return value.strftime("%m/%d/%Y") if value else ""


def expires_from_wire(text: str) -> date | None:
    for fmt in ("%m/%d/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(text.strip(), fmt).date()
        except ValueError:
            continue
    return None


def is_expired(text: str, today: date | None = None) -> bool:
    expires = expires_from_wire(text or "")
    return expires is not None and expires < (today or date.today())


def only_sent(payload: dict, allowed: frozenset[str]) -> dict:
    """``payload`` itself when every key is allowed, else AssertionError (a programming error: a secret field must never be put into a payload)."""
    extra = set(payload) - allowed
    if extra:
        raise AssertionError(f"payload keys not allowed: {sorted(extra)}")
    return payload


# ── Secrets that go TO a firewall (B-2b) ──────────────────────────────────────────────────────────────────────────────────────────
# A password, an OTP seed or a new API key lives in the memory of ONE call: it is checked here, sent by ``opnsense_client`` and never stored, logged or put into a
# payload (``SENT_USER`` has no field for it). The messages of these functions never carry the value.

PASSWORD_MIN_CHARS, PASSWORD_MAX_BYTES = 12, 72          # bcrypt uses 72 bytes at most: more would silently be ignored
OTP_SEED_BYTES = 20                                    # 160 bit: 32 Base32 characters, what authenticator apps and OPNsense's own seed have
OTP_SEED = re.compile(r"^[A-Z2-7]{16,64}\Z")
ISSUER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}\Z")
DEFAULT_ISSUER = "OPNsense"


class PasswordProblem(ValueError):
    """The password does not fit the rules. ``reason`` is a stable word (short, long, encoding, control, name, placeholder), the message never holds the password."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def check_password(password: str, username: str) -> None:
    """12 characters at least, 72 bytes of UTF-8 at most (strict UTF-8: ``encoding`` for a text that is none), no control characters, not containing the account name, no ``{{``. Raises PasswordProblem."""
    if not isinstance(password, str) or len(password) < PASSWORD_MIN_CHARS:
        raise PasswordProblem("short")
    try:
        encoded = password.encode("utf-8")                    # strict: a lone surrogate cannot be sent, and must be refused here, before a ticket is used
    except UnicodeEncodeError:
        raise PasswordProblem("encoding") from None
    if len(encoded) > PASSWORD_MAX_BYTES:
        raise PasswordProblem("long")
    if any(ord(c) < 32 or ord(c) == 127 for c in password):
        raise PasswordProblem("control")
    if len(username or "") >= 3 and username.lower() in password.lower():
        raise PasswordProblem("name")
    if "{{" in password:                      # the client refuses a text that looks like an unresolved site variable
        raise PasswordProblem("placeholder")


def new_otp_seed() -> str:
    """A fresh seed made HERE (OPNexus does not use ``newOtpSeed`` of the firewall): the same seed goes to every chosen firewall."""
    return base64.b32encode(secrets.token_bytes(OTP_SEED_BYTES)).decode().rstrip("=")


def valid_otp_seed(seed: str) -> bool:
    return isinstance(seed, str) and bool(OTP_SEED.match(seed))


def valid_issuer(issuer: str) -> bool:
    return isinstance(issuer, str) and bool(ISSUER.match(issuer))


def otp_uri(username: str, seed: str, issuer: str = DEFAULT_ISSUER) -> str:
    """The ``otpauth://`` URI an authenticator app reads from the QR code (the label is ``issuer:account``, both percent-encoded)."""
    label = f"{quote(issuer, safe='')}:{quote(username, safe='')}"
    return f"otpauth://totp/{label}?secret={seed}&issuer={quote(issuer, safe='')}&algorithm=SHA1&digits=6&period=30"


class ApiKeyOnce:
    """The key and the secret of a NEW API key, as ``addApiKey`` answered once. Held only until the answer is given to the person; its text never shows a value
    (``repr``, ``str``, pickling and logging all give the hint of the key only)."""

    __slots__ = ("key", "secret")

    def __init__(self, key: str, secret: str):
        self.key, self.secret = key, secret

    @property
    def hint(self) -> str:
        return self.key[-6:]

    def __repr__(self) -> str:
        return f"ApiKeyOnce(…{self.hint})"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("an API key secret is not stored")


def parse_new_api_key(data: Any) -> ApiKeyOnce:
    """The answer of ``auth/user/addApiKey``: ``{"result": "ok", "key": .., "secret": ..}`` (live on 26.7.10). Anything else raises Malformed (no value in it)."""
    if not isinstance(data, dict) or str(data.get("result", "")).lower() != "ok":
        raise Malformed("api_key_answer")
    key, secret = data.get("key"), data.get("secret")
    if not (isinstance(key, str) and isinstance(secret, str)) or not (8 <= len(key) <= 512) or not (8 <= len(secret) <= 512):
        raise Malformed("api_key_answer")
    return ApiKeyOnce(key, secret)
