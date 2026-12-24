from typing import Literal

from pydantic import BaseModel, Field


class HaNode(BaseModel):
    host_id: str
    host_name: str
    reachable: bool
    role: str | None = None  # CARP: MASTER / BACKUP / None
    firmware: str | None = None
    # System > High Availability as read from the firewall. The sync password itself is never returned.
    pfsync_interface: str | None = None  # identifier (lan, opt1 ...), None = disabled
    pfsync_peer_ip: str | None = None
    pfsync_version: str | None = None
    config_sync_target: str | None = None  # "Synchronize config to IP" - set on the node that pushes
    config_sync_user: str | None = None
    config_sync_password_set: bool = False
    sync_items: list[str] = Field(default_factory=list)
    interfaces: dict[str, list[str]] = Field(default_factory=dict)  # assigned identifier -> own (non-CARP) addresses
    carp_vips: list[dict] = Field(default_factory=list)  # {interface, address, vhid, advskew}
    unavailable: list[str] = Field(default_factory=list)


class HaCheck(BaseModel):
    code: str  # stable id, the UI translates it (cluster.ha.check.<code>)
    level: Literal["ok", "info", "warn", "block"]
    params: dict[str, str] = Field(default_factory=dict)


class ClusterHa(BaseModel):
    cluster_name: str
    nodes: list[HaNode]
    # not_configured: no pfsync anywhere / partial: some nodes or settings missing / configured: both nodes set up
    state: Literal["not_configured", "partial", "configured", "unknown"]
    # True when a setup could start (two reachable nodes, no blocking finding)
    ready_for_setup: bool
    checks: list[HaCheck]
