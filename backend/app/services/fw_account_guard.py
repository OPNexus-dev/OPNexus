"""The guard of firewall accounts (1.47, B-2a, S3): would this change lock OPNexus - or the last human administrator - out of a firewall?

A PURE function: no database, no network, no clock but the one you pass. ``evaluate(before, ops, mgmt, ...)`` takes the picture of one firewall as it is
now (``State``, built from the reduced answers by ``state_from_live``), the operations a deploy is about to write (``Op`` classes below) and who OPNexus
is on this firewall (``MgmtIdentity``), builds the picture AFTER the operations (``apply``) and compares the two. It is called twice by the deploy: for
the display (``target-check``, preview) and - fresh, with a reading taken right before the write - to enforce (``fw_account_deploy_service``).

Why it exists: OPNsense only checks that the CALLER may still reach ``/api/auth/user`` after a change ("can not lock itself out", core UserController).
It does not stop the API user of OPNexus from losing the right to read rules, to restore a backup or to reach the firewall at all, and it does not
keep one human administrator. All of that is decided here.

The management account is the account the API key of OPNexus belongs to (found with ``searchApiKey``: the row whose key is OPNexus's own); "protected"
accounts (a setting) are treated the same. A firewall on which OPNexus cannot tell which account it is gets every write blocked (``accounts_mgmt_unidentified``).

Findings are ``{"code", "params", "level"}`` with level ``block`` (not to be acknowledged), ``risk`` (acknowledged by code) or ``warning``. The texts live in the
web interface (``network.blocks|risks|warnings.<code>``); the parameters never carry a secret (there is none in the state)."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import date
from typing import Iterable, Mapping, Sequence

from app.services import fw_account_wire as wire

FULL = "page-all"                                  # covers every other right
ALWAYS_UNRESTRICTED = frozenset({FULL, "page-system-usermanager"})        # full access even when the right catalogue could not be read
ROOT = "root"
ADMINS = wire.ADMINS_GROUP


# ── The picture of a firewall ─────────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Acct:
    name: str
    disabled: bool = False
    expires: str = ""
    priv: frozenset = frozenset()
    system: bool = False                           # scope "system" (root, www, nobody ...)
    shell: str = ""
    keys: frozenset = frozenset()                  # SSH key fingerprints
    api_keys: int = 0


@dataclass(frozen=True)
class Grp:
    name: str
    priv: frozenset = frozenset()
    members: frozenset = frozenset()               # account NAMES
    source_networks: tuple = ()
    system: bool = False


@dataclass(frozen=True)
class State:
    accounts: Mapping[str, Acct] = field(default_factory=dict)
    groups: Mapping[str, Grp] = field(default_factory=dict)
    authority: Mapping[str, str] = field(default_factory=dict)         # right id -> limited | administrative | unrestricted ("" unknown); empty: catalogue unread


@dataclass(frozen=True)
class MgmtIdentity:
    name: str | None = None                        # the account OPNexus's API key belongs to; None = not found, ambiguous, or not readable
    key_ids: frozenset = frozenset()               # the ids (``delApiKey``) of the keys OPNexus itself uses
    protected: frozenset = frozenset()             # accounts the settings protect like the management account

    @property
    def names(self) -> frozenset:
        return frozenset(n for n in ({self.name} if self.name else set()) | set(self.protected))


def identify(api_keys: Sequence[dict] | None, protected: Iterable[str] = ()) -> MgmtIdentity:
    """Who is OPNexus on this firewall? ``api_keys``: the reduced rows of ``searchApiKey`` (None: they could not be read). More than one account behind the
    keys OPNexus uses counts as not found (nobody knows which one to protect)."""
    protected = frozenset(p for p in protected if p)
    if api_keys is None:
        return MgmtIdentity(None, frozenset(), protected)
    own = [row for row in api_keys if row.get("is_management")]
    names = {row["username"] for row in own}
    return MgmtIdentity(next(iter(names)) if len(names) == 1 else None, frozenset(row["id"] for row in own if row.get("id")), protected)


def state_from_live(users: Sequence[dict], groups: Sequence[dict], privileges: Sequence[dict] = ()) -> State:
    """The picture of a firewall from the reduced answers (``reduce_user``, ``reduce_group``, ``reduce_priv``). A malformed row is left out."""
    by_uid = {u["uid"]: u["name"] for u in users if not u.get("malformed") and u.get("uid")}
    accounts = {}
    for user in users:
        if user.get("malformed"):
            continue
        accounts[user["name"]] = Acct(
            name=user["name"], disabled=bool(user.get("disabled")), expires=user.get("expires") or "", priv=frozenset(user.get("priv") or ()),
            system=user.get("scope") == "system", shell=user.get("shell") or "", keys=frozenset(wire.fingerprints(user.get("authorizedkeys") or [])),
            api_keys=int(user.get("api_key_count") or 0))
    out_groups = {}
    for group in groups:
        if group.get("malformed"):
            continue
        out_groups[group["name"]] = Grp(
            name=group["name"], priv=frozenset(group.get("priv") or ()), members=frozenset(by_uid[m] for m in group.get("member") or () if m in by_uid),
            source_networks=tuple(group.get("source_networks") or ()), system=group.get("scope") == "system")
    return State(accounts, out_groups, {p["id"]: p.get("authority") or "" for p in privileges})


# ── The operations a deploy writes ────────────────────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class GroupUpsert:
    name: str
    priv: frozenset = frozenset()
    source_networks: tuple = ()


@dataclass(frozen=True)
class GroupDelete:
    name: str


@dataclass(frozen=True)
class AccountUpsert:
    name: str
    disabled: bool = False
    expires: str = ""
    priv: frozenset = frozenset()
    shell: str = ""
    keys: frozenset | None = None                  # SSH key fingerprints; None = not managed (the keys on the firewall stay)
    memberships: frozenset | None = None           # the group names (``admins`` for the administrator switch); None = not managed


@dataclass(frozen=True)
class AccountDelete:
    name: str


@dataclass(frozen=True)
class KeyRevoke:
    username: str
    key_id: str


@dataclass(frozen=True)
class SecretAction:
    """Password, OTP or a new API key of an account (B-2b), a random password (``scramble``) or OTP removal: changes nothing the picture holds."""
    name: str
    action: str


Op = GroupUpsert | GroupDelete | AccountUpsert | AccountDelete | KeyRevoke | SecretAction


def apply(before: State, ops: Sequence[Op]) -> State:
    """The picture of the firewall after the operations. Groups first (an account's membership may name a group made by the same run)."""
    accounts, groups = dict(before.accounts), dict(before.groups)
    for op in ops:
        if isinstance(op, GroupUpsert):
            old = groups.get(op.name)
            groups[op.name] = Grp(op.name, frozenset(op.priv), old.members if old else frozenset(), tuple(op.source_networks), old.system if old else False)
        elif isinstance(op, GroupDelete):
            groups.pop(op.name, None)
    for op in ops:
        if isinstance(op, AccountUpsert):
            old = accounts.get(op.name)
            accounts[op.name] = Acct(op.name, op.disabled, op.expires, frozenset(op.priv), old.system if old else False, op.shell,
                                     old.keys if (old and op.keys is None) else frozenset(op.keys or ()), old.api_keys if old else 0)
            if op.memberships is not None:
                for gname, group in list(groups.items()):
                    wanted = gname in op.memberships
                    if wanted != (op.name in group.members):
                        groups[gname] = Grp(group.name, group.priv, (group.members | {op.name}) if wanted else (group.members - {op.name}), group.source_networks, group.system)
        elif isinstance(op, AccountDelete):
            accounts.pop(op.name, None)
            for gname, group in list(groups.items()):
                if op.name in group.members:
                    groups[gname] = Grp(group.name, group.priv, group.members - {op.name}, group.source_networks, group.system)
    return State(accounts, groups, before.authority)


# ── Rights ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def effective(state: State, name: str, *, source: str | None = None, honour_networks: bool = False) -> frozenset:
    """The rights of an account: its own plus those of every group it is a member of. ``honour_networks``: a group with ``source_networks`` grants its rights only
    to a caller whose ``source`` address is inside one of them (an unknown source is outside: the conservative reading)."""
    account = state.accounts.get(name)
    if account is None:
        return frozenset()
    rights = set(account.priv)
    for group in state.groups.values():
        if name not in group.members:
            continue
        if honour_networks and group.source_networks and not _inside(source, group.source_networks):
            continue
        rights |= group.priv
    return frozenset(rights)


def _inside(source: str | None, networks: Iterable[str]) -> bool:
    if not source:
        return False
    try:
        address = ipaddress.ip_address(source.strip())
    except ValueError:
        return False
    for net in networks:
        try:
            if address in ipaddress.ip_network(net.strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def covers(rights: Iterable[str], right: str) -> bool:
    rights = set(rights)
    return right in rights or FULL in rights


def lost(before: Iterable[str], after: Iterable[str]) -> list[str]:
    after = set(after)
    return sorted(r for r in set(before) if not covers(after, r))


def unrestricted_rights(state: State, rights: Iterable[str]) -> frozenset:
    """The rights of the set that give full access (the catalogue's ``unrestricted`` ones, ``page-all`` and the user manager)."""
    return frozenset(r for r in rights if r in ALWAYS_UNRESTRICTED or state.authority.get(r) == "unrestricted")


def full_access(state: State, name: str) -> bool:
    return bool(unrestricted_rights(state, effective(state, name)))


def can_log_in(account: Acct, today: date) -> bool:
    return not account.disabled and not wire.is_expired(account.expires, today)


def _finding(level: str, code: str, **params) -> dict:
    return {"code": code, "params": params, "level": level}


# ── The check ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def evaluate(before: State, ops: Sequence[Op], mgmt: MgmtIdentity, *, host: str = "", own_sources: Sequence[str] | None = None,
             today: date | None = None) -> list[dict]:
    """Every finding of the change: blocks first. ``own_sources``: the address(es) the firewall sees OPNexus connect from (None or empty: unknown)."""
    today = today or date.today()
    ops = list(ops)
    if not ops:
        return []
    after = apply(before, ops)
    out: list[dict] = []

    def add(level: str, code: str, **params) -> None:
        out.append(_finding(level, code, host=host, **params))

    if mgmt.name is None:
        add("block", "accounts_mgmt_unidentified")

    _system_and_root(before, after, ops, add, today)
    _management(before, after, ops, mgmt, own_sources, add)
    _last_admin(before, after, mgmt, today, add)
    _admins_group(before, after, add)
    _risks(before, after, ops, add, today)
    out.sort(key=lambda f: {"block": 0, "risk": 1, "warning": 2}[f["level"]])
    return out


def blocks(findings: Iterable[dict]) -> list[dict]:
    return [f for f in findings if f["level"] == "block"]


def risks(findings: Iterable[dict]) -> list[dict]:
    return [f for f in findings if f["level"] == "risk"]


def warnings(findings: Iterable[dict]) -> list[dict]:
    return [f for f in findings if f["level"] == "warning"]


def _system_and_root(before: State, after: State, ops, add, today: date) -> None:
    for op in ops:
        if isinstance(op, (AccountUpsert, AccountDelete)):
            old = before.accounts.get(op.name)
            if old is not None and old.system and op.name != ROOT:
                add("block", "accounts_system_account", name=op.name)
        if isinstance(op, (GroupUpsert, GroupDelete)):
            old = before.groups.get(op.name)
            if old is not None and old.system:
                if op.name != ADMINS:
                    add("block", "accounts_system_account", name=op.name)
    root = before.accounts.get(ROOT)
    if root is None:
        return
    new = after.accounts.get(ROOT)
    removed = new is None
    disabled = new is not None and new.disabled and not root.disabled
    expiring = new is not None and new.expires != root.expires and bool(new.expires)
    left_admins = ROOT in before.groups.get(ADMINS, Grp(ADMINS)).members and ROOT not in after.groups.get(ADMINS, Grp(ADMINS)).members
    if removed or disabled or expiring or left_admins:
        add("block", "accounts_root_protected")
    elif new is not None and (new.shell != root.shell or new.priv != root.priv or new.keys != root.keys
                              or effective(before, ROOT) != effective(after, ROOT)):
        add("risk", "accounts_root_change")


def _management(before: State, after: State, ops, mgmt: MgmtIdentity, own_sources, add) -> None:
    sources = [s for s in (own_sources or []) if s] or [None]
    for name in sorted(mgmt.names):
        old = before.accounts.get(name)
        if old is None:
            continue
        new = after.accounts.get(name)
        if new is None:
            add("block", "accounts_mgmt_delete", name=name)
            continue
        if (new.disabled and not old.disabled) or (new.expires and new.expires != old.expires):
            add("block", "accounts_mgmt_disable", name=name)
        gone = lost(effective(before, name), effective(after, name))
        if gone:
            add("block", "accounts_mgmt_privileges_reduced", name=name, lost=gone)
            continue
        # a group that only grants from some networks: seen from every address OPNexus connects from (unknown address = outside)
        for src in sources:
            gone_src = lost(effective(before, name, source=src, honour_networks=True), effective(after, name, source=src, honour_networks=True))
            if gone_src:
                add("block", "accounts_mgmt_source_network", name=name, lost=gone_src)
                break
    for op in ops:
        if isinstance(op, KeyRevoke) and op.key_id in mgmt.key_ids:
            add("block", "accounts_mgmt_key_revoke", name=op.username)
        if isinstance(op, SecretAction) and op.name in mgmt.names and op.action in ("password", "scramble"):
            add("warning", "accounts_mgmt_password_note", name=op.name)


def human_admins(state: State, mgmt: MgmtIdentity, today: date | None = None) -> list[str]:
    """The accounts that could log in and have full access, apart from the management account and the protected ones (a person must still reach the firewall)."""
    today = today or date.today()
    return sorted(n for n, a in state.accounts.items() if n not in mgmt.names and can_log_in(a, today) and full_access(state, n))


def _last_admin(before: State, after: State, mgmt: MgmtIdentity, today: date, add) -> None:
    if human_admins(before, mgmt, today) and not human_admins(after, mgmt, today):
        add("block", "accounts_last_admin")


def _admins_group(before: State, after: State, add) -> None:
    old, new = before.groups.get(ADMINS), after.groups.get(ADMINS)
    if old is None:
        return
    gone = lost(old.priv, new.priv if new else ())
    if new is None or gone:
        add("block", "accounts_admins_group_reduced", lost=gone)


def _risks(before: State, after: State, ops, add, today: date) -> None:
    for name in sorted(after.accounts):
        new = after.accounts[name]
        old = before.accounts.get(name)
        got = unrestricted_rights(after, effective(after, name)) - unrestricted_rights(before, effective(before, name))
        if got and not (FULL in effective(before, name)):
            add("risk", "accounts_grants_unrestricted", name=name, privs=sorted(got))
        if new.keys - (old.keys if old else frozenset()) and not wire.is_nologin(new.shell):
            add("risk", "accounts_adds_ssh_access", name=name, count=len(new.keys), fingerprints=sorted(new.keys - (old.keys if old else frozenset())))
        was_ok = old is not None and can_log_in(old, today)
        if old is not None and was_ok and not can_log_in(new, today):
            add("risk", "accounts_disables", name=name, keys=old.api_keys)
    for op in ops:
        if isinstance(op, AccountDelete) and op.name in before.accounts:
            add("risk", "accounts_deletes_lossy", name=op.name, keys=before.accounts[op.name].api_keys, kind="account")
        if isinstance(op, GroupDelete) and op.name in before.groups and before.groups[op.name].members:
            add("risk", "accounts_deletes_lossy", name=op.name, keys=0, kind="group", members=sorted(before.groups[op.name].members))
        if isinstance(op, GroupUpsert):
            old = before.groups.get(op.name)
            if old is not None and tuple(old.source_networks) != tuple(op.source_networks) and op.source_networks:
                add("risk", "accounts_source_networks", group=op.name, networks=", ".join(op.source_networks))
