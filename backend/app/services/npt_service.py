"""Reading NPTv6 rules from a firewall (1.47, B-6): the list with the columns every version has, and the read-only target check.

``list_rules``: up to OPNsense 25.7 ``searchRule`` answers only enabled, sequence, source_net, destination_net, trackif and description (the
controller names its columns; 26.1 and later answer all of them, S0 result in docs/PLAN-1.47-DESIGN-B6.md). A row without ``interface`` is
completed from ``getRule/{uuid}`` (one more GET per row, only on those versions).

``target_check``: what the preview cannot know because it reads the database only - does the firewall have NPTv6 and may the API user use it,
does it only RECEIVE the sync item "NAT" from a node that is not a target, does the rule overlap another one on the same interface. Reads
firewalls, writes nothing; the answer is codes with parameters (the texts are ``network.blocks|warnings.<code>`` in the web interface)."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.services import ha_sync_service, npt_prefix, opnsense_client, variables_service
from app.services.nat_live_service import split_rows
from app.services.network_kinds_core import risk
from app.services.npt_deploy_service import _build_payload
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError, OpnsenseNotFoundError
from app.services.policy_service import effective_hosts


async def list_rules(host: OpnsenseHost) -> list[dict]:
    """The NPTv6 rules of ``host`` with at least uuid, enabled, interface, source_net, destination_net, trackif, log, description."""
    data = await opnsense_client.search_npt_rules(host)
    rows = [r for r in split_rows(data)["rules"] if str(r.get("uuid") or "").strip()]
    out = []
    for row in rows:
        if "interface" not in row or "log" not in row:
            try:
                form = opnsense_client.rule_write_payload(await opnsense_client.get_npt_rule(host, str(row["uuid"])))
            except OpnsenseNotFoundError:
                form = {}
            row = {**form, **row, "interface": row.get("interface", form.get("interface", "")), "log": row.get("log", form.get("log", "0"))}
        out.append(row)
    return out


def _overlaps(a: str, b: str) -> bool:
    first, second = npt_prefix.parse(a), npt_prefix.parse(b)
    return first is not None and second is not None and first.overlaps(second)


async def target_check(db: AsyncSession, rule, hosts: list[OpnsenseHost]) -> dict:
    """``hosts``: the enabled targets the rule would be written to (role-less hosts left out by the router)."""
    target_names = {h.name for h in effective_hosts(rule) if h.enabled}
    results = []
    for host in hosts:
        blocks: list[dict] = []
        warnings: list[dict] = []
        live: list[dict] | None = None
        status = "ok"
        try:
            live = await list_rules(host)
        except OpnsenseForbiddenError:
            blocks.append(risk("npt_forbidden", host=host.name))
        except OpnsenseAPIError as exc:
            if getattr(exc, "status", None) == 404:
                blocks.append(risk("npt_unsupported", host=host.name))
            else:
                status = "unavailable"          # not reachable: the deploy reports its own error
        sync = await ha_sync_service.sync_role(db, host, ha_sync_service.NAT)
        if sync.role == "receiver" and sync.source_host not in target_names:
            blocks.append(risk("npt_ha_sync_receiver", host=host.name, source=sync.source_host))
        elif sync.role == "unknown":
            warnings.append(risk("npt_ha_sync_unclear", host=host.name, unreadable=", ".join(sync.unreadable) or host.name))
        elif sync.role == "source" and host.cluster_name:
            nodes = list((await db.scalars(select(OpnsenseHost).where(
                OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all())
            received = await ha_sync_service.receiver_items(nodes)
            receivers = sorted(name for name, items in received.items() if ha_sync_service.NAT in items and name not in target_names and name != host.name)
            if receivers:
                warnings.append(risk("npt_sync_copies_to_partner", host=host.name, receivers=", ".join(receivers)))
        try:
            payload = _build_payload(rule, host)
        except variables_service.MissingVariables:
            payload = None
        if payload is not None:
            bad = npt_prefix.invalid_after_variables(payload)
            if bad:
                blocks.append(risk("invalid_after_variables", host=host.name, field=bad[0]))
        if payload is not None and live is not None:
            own = {d.opnsense_npt_uuid for d in rule.deployments if d.opnsense_npt_uuid}      # also the copy the HA sync made under a partner's UUID
            for other in live:
                if other.get("uuid") in own or str(other.get("interface") or "") != payload["interface"]:
                    continue
                for mine, theirs in ((payload["source_net"], other.get("source_net")), (payload["destination_net"], other.get("destination_net"))):
                    if mine and theirs and _overlaps(mine, str(theirs)):
                        warnings.append(risk("npt_overlap", host=host.name, other=str(other.get("description") or other.get("uuid")),
                                             interface=payload["interface"], prefix=str(theirs)))
                        break
        results.append({"host_id": str(host.id), "host_name": host.name, "status": status, "blocks": blocks, "warnings": warnings})
    return {"hosts": results}
