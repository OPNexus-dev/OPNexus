"""Forget one Kea lease (1.46 K6): request and answer of ``/api/hosts/{host_id}/dhcp/leases/delete``.

The address is the only thing the client names. It must be an IPv4 address (Kea DHCPv4); a list, a mask or a name is refused by the schema, so the text that
reaches the firewall is always ONE address that this module has parsed itself."""
import ipaddress
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class KeaLeaseDeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str = Field(max_length=15)

    @field_validator("address")
    @classmethod
    def _one_ipv4_address(cls, value: str) -> str:
        text = value.strip()
        if not (text.isascii() and text == value):
            raise ValueError("not an address")
        return str(ipaddress.IPv4Address(text))      # raises ValueError (a 422) for anything else


class KeaLeaseDeleteExecute(KeaLeaseDeleteRequest):
    preview_token: str = Field(min_length=64, max_length=64)
    acknowledge: bool = False
    acknowledged_risks: list[str] | None = Field(default=None, max_length=20)


class KeaLeaseDeletePreview(BaseModel):
    """What deleting the lease does. Deliberately no MAC address, client id or host name: the person looked at the lease table to choose it, and the
    picture of an approval request is stored."""
    token: str
    host_id: str
    host_name: str
    address: str
    interface: str                 # as OPNsense shows it ("LAN"); "" when unknown
    subnet: str                    # the Kea subnet that holds the address ("" when none is known)
    kind: Literal["dynamic", "static", ""]
    risks: list[dict[str, Any]]
    warnings: list[dict[str, Any]]
    blocks: list[dict[str, Any]]
    requires_acknowledgement: bool
    can_execute: bool


class KeaLeasePartner(BaseModel):
    """The other node of a Kea pair, after a deletion (1.46): the partner keeps the lease and gives it back at its next sync, so the answer says what its
    table showed. ``still_has``: it holds the lease (forget it there with a second call); ``other_device``: it holds the address for another device (the forgotten lease is gone there, the address is not free);
    ``clear``: readable, Kea runs, no such lease; ``not_checked``: not readable, or Kea does not run there."""
    host_id: str
    host_name: str
    state: Literal["still_has", "other_device", "clear", "not_checked"]


class KeaLeaseDeleteResult(BaseModel):
    status: Literal["applied", "unverified"]
    address: str
    verified: bool                 # the lease is gone when the table was read again, here and (on a Kea pair) on the partner
    mismatches: list[str]          # still_present / unreadable (this firewall); partner_still_has / partner_other_device / partner_not_checked (the pair)
    partner: KeaLeasePartner | None = None      # only on a Kea pair; None when OPNexus knows no single partner
