"""The live picture of the accounts of one firewall (1.47, B-2a): users, groups, rights and API keys as the firewall has them now, REDUCED (no secret), and
who OPNexus is on that firewall. Read fresh whenever a decision depends on it (the target check, the guard right before a write); nothing is cached.

Reading personal data (names, e-mail addresses) is recorded WITHOUT content: the firewall and the number of rows (``audit_personal_view``)."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass

from app.config import settings
from app.models.host import OpnsenseHost
from app.services import audit_service, fw_account_guard as guard, fw_account_wire as wire, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError, OpnsenseNotFoundError


@dataclass
class Live:
    host: OpnsenseHost
    users: list[dict]
    groups: list[dict]
    privileges: list[dict]
    api_keys: list[dict] | None            # None: not readable (403 on searchApiKey): the management account cannot be identified
    state: guard.State
    mgmt: guard.MgmtIdentity

    def user(self, name: str) -> dict | None:
        return next((u for u in self.users if u.get("name") == name and not u.get("malformed")), None)

    def group(self, name: str) -> dict | None:
        return next((g for g in self.groups if g.get("name") == name and not g.get("malformed")), None)

    def gids(self) -> dict[str, str]:
        return {g["name"]: g["gid"] for g in self.groups if not g.get("malformed") and g.get("gid")}

    def has_networks(self) -> bool:
        return any(g.get("source_networks") for g in self.groups if not g.get("malformed"))


def protected_names() -> frozenset[str]:
    return frozenset(n.strip() for n in (settings.fw_accounts_protected or "").split(",") if n.strip())


async def read(host: OpnsenseHost) -> Live:
    """Read the firewall. Raises OpnsenseForbiddenError (no right ``page-system-usermanager``), OpnsenseNotFoundError/404 status (no user API before 25.1) and
    the other OpnsenseAPIErrors as they come; a rights catalogue or an API key list that cannot be read is NOT an error (the guard then blocks, see ``identify``)."""
    users, groups = await asyncio.gather(opnsense_client.search_fw_users(host), opnsense_client.search_fw_groups(host))
    privileges: list[dict] = []
    try:
        privileges = await opnsense_client.search_fw_privileges(host)
    except OpnsenseAPIError:
        privileges = []           # the guard then only knows page-all and the user manager as full access
    api_keys: list[dict] | None
    try:
        api_keys = await opnsense_client.search_fw_api_keys(host)
    except OpnsenseAPIError as exc:
        if isinstance(exc, opnsense_client.AccountsListTooLarge):
            raise
        api_keys = None
    state = guard.state_from_live(users, groups, privileges)
    return Live(host, users, groups, privileges, api_keys, state, guard.identify(api_keys, protected_names()))


def is_unsupported(exc: Exception) -> bool:
    return isinstance(exc, OpnsenseNotFoundError) or getattr(exc, "status", None) == 404


def is_forbidden(exc: Exception) -> bool:
    return isinstance(exc, OpnsenseForbiddenError)


async def own_sources(host: OpnsenseHost) -> list[str]:
    """The address the firewall sees OPNexus connect from (needed only when a group has source networks); empty = not known."""
    try:
        address = await opnsense_client.own_source_address(host)
    except OpnsenseAPIError:
        return []
    return [address] if address else []


async def audit_view(action: str, host: OpnsenseHost, rows: int) -> None:
    """Who looked at the accounts of which firewall: the entry holds the firewall and the number of rows, NEVER a name, e-mail address or key."""
    await audit_service.persist(kind="fw_account", action=action, host_id=str(host.id), host_name=host.name, status="ok", details={"rows": int(rows)})


def live_user_payload(user: dict, live: Live) -> dict:
    """What ``set`` would have to send to put this user back as it is now (the rollback of a take-over and of a delete): ``SENT_USER`` fields only."""
    gids = live.gids()
    uid = user.get("uid")
    memberships = sorted(gids[g["name"]] for g in live.groups if not g.get("malformed") and uid and uid in (g.get("member") or ()) and g["name"] in gids)
    return {
        "name": user["name"], "disabled": "1" if user.get("disabled") else "0", "expires": user.get("expires") or "", "descr": user.get("descr") or "",
        "email": user.get("email") or "", "comment": user.get("comment") or "", "shell": user.get("shell") or "", "priv": ",".join(sorted(user.get("priv") or ())),
        "group_memberships": ",".join(memberships), "authorizedkeys": "\n".join(user.get("authorizedkeys") or ()),
    }


def live_group_payload(group: dict) -> dict:
    return {"name": group["name"], "description": group.get("description") or "", "priv": ",".join(sorted(group.get("priv") or ())),
            "source_networks": ",".join(group.get("source_networks") or ())}
