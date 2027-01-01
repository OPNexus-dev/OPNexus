"""Who may do what: the catalogue of permissions, the built-in roles and the decision (R29).

A **permission** is a fixed name with an area, a tier and (for tokens) a "secret" mark. The tier says what kind of thing it
permits and is what the three built-in roles are made of:

  read     look at something                 admin, operator, read_only (not what is marked admin_only: pages that show
                                             what only an administrator may see)
  prepare  change OPNexus's own drafts       admin, operator
  deploy   change a firewall                 admin, operator (only while "operators may deploy" is on)
  admin    who may reach OPNexus, where data goes, what cannot be undone    admin only

A **role** is a set of permissions. The built-in roles are defined here, in code, so an update that adds a permission puts it in
the right built-in roles; custom roles (stored in the database) pick from the catalogue. A **token** can only narrow the
permissions of its account: ``read`` keeps the read tier, ``deploy`` keeps read, prepare and deploy, ``admin`` keeps everything.
"secret" permissions (settings pages that show addresses or credentials) are never kept by a token below ``admin``.

Which route needs which permission is written down in ``route_permissions.py``: one table, deny by default.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

TIERS = ("read", "prepare", "deploy", "admin")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")

PUBLIC = "PUBLIC"      # no sign-in needed (login, health, the standby's own door)
SELF = "SELF"          # the signed-in person's own account (password, second factor, own tokens, own theme): every role
INTERNAL = "INTERNAL"  # /internal/*: authenticated by its own shared secret, never by a session


@dataclass(frozen=True)
class Permission:
    name: str
    area: str
    tier: str
    secret: bool = False       # a token below scope admin never holds it
    admin_only: bool = False   # not part of the operator or read_only role (the page shows what only an administrator may see)


def _p(name: str, tier: str, *, secret: bool = False, admin_only: bool = False) -> Permission:
    return Permission(name, name.split(".")[0], tier, secret, admin_only or tier == "admin")


CATALOGUE: tuple[Permission, ...] = (
    # firewalls. hosts.leases (1.44): the DHCP lease table and the static ISC assignments (MAC addresses and device names are personal data); "secret",
    # so no token below scope admin holds it; a custom role does not get it by itself. hosts.accounts (1.47): the user and group names of the firewalls
    # (fleet settings matrix; later the firewall accounts page), personal data in the same way.
    _p("hosts.read", "read"), _p("hosts.leases", "read", secret=True), _p("hosts.accounts", "read", secret=True), _p("hosts.prepare", "prepare"), _p("hosts.operate", "deploy"), _p("hosts.manage", "admin"), _p("hosts.gui", "admin"),
    # rules, aliases, NAT, hierarchy, groups, order, analysis
    _p("policy.read", "read"), _p("policy.write", "prepare"), _p("policy.deploy", "deploy"), _p("policy.cleanup", "admin"), _p("policy.recertify", "prepare"),
    _p("vpn.read", "read"), _p("vpn.write", "prepare"), _p("vpn.deploy", "deploy"),
    # IDS/IPS profiles (1.47 B-3): ids.write prepares (drafts, confirm, revert-now), ids.deploy rolls out (and takes a confirmed rollout back). Reading is hosts.read.
    _p("ids.write", "prepare"), _p("ids.deploy", "deploy"),
    _p("certificates.read", "read"), _p("certificates.write", "prepare"), _p("certificates.deploy", "deploy"),
    _p("maintenance.read", "read"), _p("maintenance.plan", "prepare"), _p("maintenance.execute", "deploy"),
    _p("logs.read", "read"), _p("logs.settings", "admin"),
    _p("audit.read", "read"), _p("audit.export", "admin"),
    _p("security.read", "read"), _p("security.check", "prepare"),
    _p("backups.read", "read"), _p("backups.run", "prepare"), _p("backups.settings", "admin"), _p("backups.download", "read", secret=True, admin_only=True),
    # backups.baseline (1.47): declare a stored backup the reference state of a firewall (and end it). Prepare tier, like policy.recertify and notifications.ack: it only
    # changes OPNexus's own record (what the nightly comparison measures against), is audited, writes nothing to a firewall and shows no secret.
    _p("backups.baseline", "prepare"),
    _p("config.export", "read"), _p("config.apply", "admin"),
    _p("mcp.use", "read"), _p("metrics.read", "read"),
    # OPNexus itself
    _p("notifications.read", "read", secret=True), _p("notifications.ack", "prepare"), _p("governance.read", "read", secret=True), _p("system_settings.read", "read", secret=True),
    _p("system.read", "read"), _p("system.status", "read", admin_only=True), _p("system.update", "admin"),
    _p("ha.status", "read", admin_only=True), _p("ha.manage", "admin"),
    _p("settings.read", "read"), _p("settings.view", "read", secret=True, admin_only=True), _p("settings.write", "admin"),
    _p("users.read", "read"), _p("users.manage", "admin"), _p("tokens.manage", "admin"), _p("roles.manage", "admin"),
    # firewall accounts and groups (1.47, B-2): the users and groups ON the firewalls, kept as central objects. accounts.write changes OPNexus's own drafts (prepare tier);
    # accounts.deploy writes to a firewall and so can lock people out, give access or end it: admin only, and "secret" (never held by a token below scope admin).
    _p("accounts.write", "prepare", secret=True), _p("accounts.deploy", "deploy", secret=True, admin_only=True),
    # four-eyes approval of changes to a firewall (R18)
    _p("approvals.read", "read"), _p("approvals.request", "prepare"), _p("approvals.decide", "admin"),
    # scheduled reports by e-mail (1.47 A-8). reports.read: the list of schedules with their recipient addresses (personal data, so "secret" like notifications.read: no
    # token below scope admin). reports.plan: create, change, delete and send a schedule now; prepare tier, it changes only OPNexus's own record and sends only what the
    # planning account may read itself (checked again at every send); recipients outside the notification recipients and a device group filter need settings.write.
    _p("reports.read", "read", secret=True), _p("reports.plan", "prepare"),
    # Guarded Change: guarded changes with an automatic rollback on the firewall (read / prepare profiles and previews / run them)
    _p("guarded_change.read", "read"), _p("guarded_change.write", "prepare"), _p("guarded_change.operate", "deploy"),
)
BY_NAME: dict[str, Permission] = {p.name: p for p in CATALOGUE}
ALL: frozenset[str] = frozenset(BY_NAME)

BUILTIN_ROLES = ("admin", "operator", "read_only")

# Permissions no route row names, because a router checks them for what it shows (see has()). The approvals ones are checked by the
# approval gate and service (who may ask for / decide a request and what the caller of a deploy may do without one).
CHECKED_IN_CODE = frozenset({"tokens.manage", "approvals.request", "approvals.decide"})


def _names(tiers: Iterable[str], *, secret: bool | None = None, admin_only: bool | None = None) -> frozenset[str]:
    wanted = set(tiers)
    return frozenset(p.name for p in CATALOGUE if p.tier in wanted and (secret is None or p.secret == secret)
                     and (admin_only is None or p.admin_only == admin_only))


def builtin_permissions(role: str, *, operators_may_deploy: bool) -> frozenset[str]:
    """The permissions of a built-in role. ``operators_may_deploy`` is the governance switch: it only affects the operator."""
    if role == "admin":
        return ALL
    if role == "operator":
        return _names(("read", "prepare", "deploy") if operators_may_deploy else ("read", "prepare"), admin_only=False)
    if role == "read_only":
        return _names(("read",), admin_only=False)
    return frozenset()


def scope_permissions(scope: str) -> frozenset[str]:
    """What a token of this scope can ever hold, whatever its account may do."""
    if scope == "admin":
        return ALL
    if scope == "deploy":
        return _names(("read", "prepare", "deploy"), secret=False)
    if scope == "read":
        return _names(("read",), secret=False)
    return frozenset()


def allowed_scopes(held: frozenset[str]) -> tuple[str, ...]:
    """The token scopes an account may create. A token never does more than its account (``effective`` narrows it), so this is only
    about not offering a scope that could not do anything: read always; deploy for whoever may prepare or deploy something; admin
    for whoever holds an admin-tier permission."""
    scopes = ["read"]
    tiers = {BY_NAME[name].tier for name in held if name in BY_NAME}
    if tiers & {"prepare", "deploy"}:
        scopes.append("deploy")
    if "admin" in tiers:
        scopes.append("admin")
    return tuple(scopes)


def effective(role_permissions: frozenset[str], token_scope: str | None) -> frozenset[str]:
    return role_permissions if token_scope is None else role_permissions & scope_permissions(token_scope)


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reason: str = ""      # "", "no_permission", "session_only", "token_scope", "unmapped"


def decide(held: frozenset[str], token_scope: str | None, method: str, permission: str | None, flags: str = "") -> Verdict:
    """Is a request allowed? ``held`` = effective permissions (role narrowed by the token, see ``effective``);
    ``permission`` = what the route table says (None = the route is not in the table: refused, deny by default)."""
    if permission is None:
        return Verdict(False, "unmapped")
    if permission in (PUBLIC, INTERNAL):
        return Verdict(True)
    if token_scope is not None and "s" in flags:
        return Verdict(False, "session_only")
    if permission == SELF:
        if token_scope is not None and "a" in flags and token_scope != "admin":
            return Verdict(False, "token_scope")
        return Verdict(True)
    if token_scope == "read" and method.upper() not in SAFE_METHODS and "r" not in flags:
        return Verdict(False, "token_scope")           # a read token reads; a few POSTs that only read are marked "r"
    return Verdict(True) if permission in held else Verdict(False, "no_permission")


def read_only(held: frozenset[str]) -> bool:
    """Holds nothing that changes anything (no prepare, deploy or admin permission): the pages grey out their write controls."""
    return not any(BY_NAME[n].tier != "read" for n in held if n in BY_NAME)


def has(request, name: str) -> bool:
    """Does the account behind this request (narrowed by its token, if any) hold the permission? For the few places where a page
    shows more or less depending on it; whether a route may be called at all is decided before the router runs."""
    return name in getattr(getattr(request, "state", None), "permissions", frozenset())
