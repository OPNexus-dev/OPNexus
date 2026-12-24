"""The prefix rules of an NPTv6 rule (1.47, B-6), written once for the schema, the router and the per-firewall check after the variables are filled in.

Facts (opnsense/core 24.1 to master, Filter.php ``performValidation`` and ``NptRule.php``, S0 result in docs/PLAN-1.47-DESIGN-B6.md):
  * ``source_net`` (the internal prefix) is required, ``destination_net`` (the external prefix) optional; both are IPv6 only, without wildcards;
    an address without a mask counts as /128;
  * internal and external prefix must have the SAME length ("External subnet should match internal subnet");
  * a track interface and an external prefix together are refused by the firewall ("A track interface is only allowed without an external prefix");
  * without both, the firewall takes the address of the rule interface (``(if:0)/mask``): allowed up to 26.1, from master only for an interface
    with SLAAC or a static IPv6 address - the firewall decides, OPNexus only warns.
A prefix may also be a site variable ``{{NAME}}`` (a role is only allowed for the interface fields): it is checked per firewall after it is filled in."""
import ipaddress

from app.errors import ErrorCode, api_error
from app.services import variables_service

FIELDS = ("source_net", "destination_net")


def is_variable(value: str) -> bool:
    return bool(variables_service.PLACEHOLDER.fullmatch(value or ""))


def parse(value: str) -> ipaddress.IPv6Network | None:
    """The IPv6 network a text names (host bits are cut off, a bare address is a /128), None when it is not one."""
    try:
        return ipaddress.IPv6Network((value or "").strip(), strict=False)
    except ValueError:
        return None


def normalise(value: str) -> str | None:
    """The canonical text of a prefix (``2001:DB8:A::/48`` -> ``2001:db8:a::/48``); a variable stays as it is; None = not a prefix."""
    value = (value or "").strip()
    if is_variable(value):
        return "{{" + variables_service.PLACEHOLDER.fullmatch(value).group(1) + "}}"
    net = parse(value)
    return str(net) if net is not None else None


def validate(source_net: str, destination_net: str, trackif: str) -> dict[str, str]:
    """The canonical ``source_net`` and ``destination_net`` of a draft; raises the 422 for the first thing that is wrong."""
    out: dict[str, str] = {}
    for field, value in (("source_net", source_net), ("destination_net", destination_net)):
        if field == "destination_net" and not (value or "").strip():
            out[field] = ""
            continue
        normal = normalise(value)
        if normal is None:
            raise api_error(422, ErrorCode.NPT_PREFIX_INVALID, field=field)
        out[field] = normal
    if (trackif or "").strip() and out["destination_net"]:
        raise api_error(422, ErrorCode.NPT_TRACKIF_AND_DESTINATION)
    if not _lengths_match(out["source_net"], out["destination_net"]):
        raise api_error(422, ErrorCode.NPT_PREFIX_LENGTH_MISMATCH)
    return out


def _lengths_match(source_net: str, destination_net: str) -> bool:
    if not destination_net or is_variable(source_net) or is_variable(destination_net):
        return True      # a variable is checked per firewall once it has a value
    return parse(source_net).prefixlen == parse(destination_net).prefixlen


def invalid_after_variables(payload: dict) -> list[str]:
    """The fields of an already resolved payload that are not valid: a prefix that is none, or two prefixes of different length."""
    bad = [field for field in FIELDS if payload.get(field) and parse(payload[field]) is None]
    if not bad and payload.get("destination_net") and not _lengths_match(payload["source_net"], payload["destination_net"]):
        bad = ["destination_net"]
    return bad
