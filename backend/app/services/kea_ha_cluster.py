"""The cluster side of the Kea HA checks (1.44 Phase 2, P2-09): reads every node of a cluster and hands the pure checks what they need.

Reads only: the Kea HA settings of each node (`kea_ha_service`), the addresses of each node (to tell whether a peer URL names a node, like the HA
sync target, `ha_sync_service.node_addresses`) and whether Kea is ticked in the OPNsense HA config sync (`core/hasync/get`: only the ticked ids
and whether a target is set are looked at, never the sync password). Nothing is stored.
"""
from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.schemas.dhcp import KeaHaCluster, KeaHaClusterNode
from app.services import ha_sync_service, kea_ha_checks, kea_ha_service, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError


async def in_config_sync(hosts: Sequence[OpnsenseHost]) -> bool | None:
    """True when a node of the cluster syncs Kea to its partner, False when every node could be read and none does, None when that is not
    known (a node's HA settings could not be read and no readable node syncs Kea)."""
    unreadable = False
    for host in hosts:
        try:
            answer = await opnsense_client.get_hasync(host)
        except OpnsenseAPIError:
            unreadable = True
            continue
        if ha_sync_service.has_sync_target(answer) and ha_sync_service.KEA in ha_sync_service.sync_items(answer):
            return True
    return None if unreadable else False


async def load_lease_counts(db: AsyncSession, hosts: Sequence[OpnsenseHost]) -> dict[str, int] | None:
    """Active Kea leases per node name from the sampler of P2-08 (`naming_samples`). The sampler is not part of this package: until it is
    merged there are no samples, and `kea_ha.lease_skew` is undecided ("no_samples"). P2-08 fills this function."""
    return None


async def compare(db: AsyncSession, cluster_name: str, hosts: Sequence[OpnsenseHost]) -> KeaHaCluster:
    """The Kea HA comparison of the enabled nodes of a cluster."""
    readings: list[tuple[OpnsenseHost, kea_ha_service.KeaHaRead]] = []
    shown: list[KeaHaClusterNode] = []
    unreachable: list[str] = []
    for host in hosts:
        read = await kea_ha_service.read(host)
        shown.append(KeaHaClusterNode(host_id=str(host.id), host_name=host.name, status=read.status, kea_ha=read.ha))
        if read.status == "unavailable":
            unreachable.append(host.name)
        if read.status == "ok":
            readings.append((host, read))
    findings = []
    # HA is off on every node: no check applies, so the addresses of the nodes and the HA sync are not read at all
    if len(readings) >= 2 and any(r.ha is not None and r.ha.enabled for _, r in readings):
        nodes = []
        for host, read in readings:
            addresses, complete = await ha_sync_service.node_addresses(host)
            nodes.append(kea_ha_checks.ClusterNode(host.name, read, addresses, complete))
        findings = kea_ha_checks.cluster_findings(
            nodes, in_config_sync=await in_config_sync(hosts), lease_counts=await load_lease_counts(db, hosts))
    return KeaHaCluster(cluster_name=cluster_name, nodes=shown, compared=sorted(h.name for h, _ in readings), unreachable=sorted(unreachable), findings=findings)
