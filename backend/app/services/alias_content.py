"""When do two alias contents mean the same? One answer for every place that compares them (GitHub issue #9).

The order of the entries of an alias has no meaning: the firewall loads them into a set (a pf table, a port list), for every alias type OPNexus knows
(host, network, port, networkgroup, mac, asn, geoip, url, urltable). Two contents are equal when they hold the same entries, each as often, in any order.
Nothing else is treated as equal: no ranges are merged, no spelling is changed, "!x" and "x" are different entries. One case stays strict: a content that
holds an entry both plain and negated contradicts itself, and which of the two the firewall keeps was not verified, so there the order counts.

Only for COMPARING. What OPNexus writes to a firewall and records as the way back keeps the order it has. The frontend twin is ``frontend/lib/aliasContent.ts``."""


def entries(content) -> list[str]:
    return [line.strip() for line in str(content or "").splitlines() if line.strip()]


def key(content) -> tuple[str, ...]:
    """Equal for two contents exactly when they mean the same."""
    lines = entries(content)
    plain = {line for line in lines if not line.startswith("!")}
    contradicts = any(line.startswith("!") and line[1:].strip() in plain for line in lines)
    return tuple(lines) if contradicts else tuple(sorted(lines))


def same(a, b) -> bool:
    return key(a) == key(b)
