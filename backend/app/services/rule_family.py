"""Rules for IPv4 and IPv6 at once (``ipprotocol`` inet46, "IPv4+IPv6").

OPNsense turns one such rule into one inet and one inet6 line with the same label, for every item of the source and the destination. A fixed address belongs to one
family only, so it would end up in a line of the other family (``inet6 from 10.0.0.1``) and the firewall could not load its ruleset. The firewall refuses a single
address itself but not one inside a comma list, so OPNexus refuses both: in the form (schemas), on take-over (rule_adopt_service) and, for site variables that turn
into an address, before the push (checked_deploy).

The protocol IPV6-ICMP is accepted for IPv6 only, for every rule OPNexus writes (inet46 and inet alike): OPNsense writes ``inet proto ipv6-icmp``, pf rejects it
and the whole ruleset of the firewall is not loaded, while the firewall's API still answers OK (seen on OPNsense 26.7). ``ICMP`` is the way for the other cases:
on an IPv6 line of a filter rule OPNsense turns it into ICMPv6, which is why IPv6 with ICMP is left alone. NAT rules are written without that check of pf (a
port forward or outbound NAT for IPV6-ICMP on IPv4 loads and never matches); they are refused for the same reason it makes no sense, in the form and on take-over.
"""
from app.schemas import _checks

HYBRID = "inet46"
FIELDS = ("source_net", "destination_net")
ICMP6_NAMES = frozenset({"ipv6-icmp", "icmpv6", "icmp6", "58"})


def literal_in(value) -> str | None:
    """The first fixed address or network among the comma separated items of a source or destination, else None. An item with a ``{{VARIABLE}}`` is judged when
    it is filled in. Whatever holds a "." or ":" cannot be a name (any, (self), an alias, an interface), so it counts as an address too."""
    for raw in str(value or "").split(","):
        item = raw.strip()
        item = item[1:].strip() if item.startswith("!") else item
        if _checks.has_placeholder(item):
            continue
        if _checks.is_ip_or_cidr(item) or "." in item or ":" in item:
            return item
    return None


def hybrid_literal(payload: dict) -> tuple[str, str] | None:
    """(field, value) of the fixed address in a rule payload for both families, else None."""
    if payload.get("ipprotocol") != HYBRID:
        return None
    for field in FIELDS:
        value = literal_in(payload.get(field))
        if value is not None:
            return field, value
    return None


def icmp6_conflict(ipprotocol, protocol) -> bool:
    """IPV6-ICMP in a rule that is not IPv6 only (no IP version named: IPv4, the default of the forms and of OPNsense)."""
    return str(ipprotocol or "inet") != "inet6" and is_icmp6(protocol)


# A state rolled out before this was refused can be what a rollback writes back.
ROLLBACK_OFF_TEXT = ("Zurückgenommen, die Regel dabei ausgeschaltet: IPV6-ICMP geht nur mit der IP-Version IPv6, "
                     "sonst kann die Firewall ihr Regelwerk nicht laden.")


def loadable(payload: dict) -> tuple[dict, str | None]:
    """``(what may be written back, the note for the row)``: an enabled IPV6-ICMP rule outside IPv6 is written switched off."""
    if str(payload.get("enabled", "1")) == "0" or not icmp6_conflict(payload.get("ipprotocol"), payload.get("protocol")):
        return payload, None
    return {**payload, "enabled": "0"}, ROLLBACK_OFF_TEXT


def is_icmp6(protocol) -> bool:
    return str(protocol or "").strip().lower() in ICMP6_NAMES


ICMP6_TEXT = ("Das Protokoll IPV6-ICMP geht nur mit der IP-Version IPv6. "
              "Wähle die IP-Version IPv6 oder das Protokoll ICMP.")


def refuse_icmp6(cls, value, info):
    """Pydantic field validator of protocol (``ipprotocol`` is declared before it)."""
    if icmp6_conflict(info.data.get("ipprotocol"), value):
        raise ValueError(ICMP6_TEXT)
    return value


LITERAL_TEXT = ("IPv4+IPv6: Feste Adressen und Netze sind in einer Regel für beide IP-Versionen nicht möglich. "
                "Nutze any, einen Alias oder eine Schnittstelle, oder wähle IPv4 oder IPv6.")


def refuse_literal(cls, value, info):
    """Pydantic field validator of source_net/destination_net (``ipprotocol`` is declared before them)."""
    if info.data.get("ipprotocol") == HYBRID and literal_in(value) is not None:
        raise ValueError(LITERAL_TEXT)
    return value
