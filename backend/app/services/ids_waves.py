"""The waves of an IDS/IPS roll-out over several firewalls (1.47 B-3b, design 3.11): pure planning, no database, no firewall.

* ``order`` puts the firewalls of one wave in the order they are written: pair by pair, the BACKUP node BEFORE the MASTER (a failover then lands on a firewall that already
  runs the new profile and was watched), never both nodes at once (the step of the second waits for the observation of the first).
* ``default_waves`` is the plan when the profile names none: a canary (ONE firewall: a standalone one before a pair node, and of a pair the BACKUP) and "the rest".
* ``from_specs`` turns the waves a person wrote (``[{label, host_ids, group_ids, soak_minutes}]``) into the same shape; a target the person did not name follows in a last
  wave, a name that is no target (any more) is dropped.
* ``canary_problem`` is the rule: a profile that can drop traffic (IPS, or a drop rule) rolled out to more than one firewall needs a first wave of exactly ONE firewall.
"""
from __future__ import annotations

from typing import Any

DEFAULT_SOAK_RISKY = 30        # minutes between the confirmation of a wave and the next one for IPS / drop; none for the rest
MAX_WAVES = 10


def _rank(role: str | None) -> int:
    return 0 if str(role or "").upper() == "BACKUP" else 2 if str(role or "").upper() == "MASTER" else 1


def _cluster(host) -> str:
    return (host.cluster_name or host.name).casefold()


def order(hosts: list, roles: dict) -> list:
    """Pair by pair (clusters by name), BACKUP first inside a pair, then by name."""
    by_cluster: dict[str, list] = {}
    for host in sorted(hosts, key=lambda h: (h.name.casefold(), str(h.id))):
        by_cluster.setdefault(_cluster(host), []).append(host)
    out: list = []
    for _key, members in sorted(by_cluster.items()):
        out.extend(sorted(members, key=lambda h: (_rank(roles.get(h.id)), h.name.casefold(), str(h.id))))
    return out


def _canary_choice(hosts: list, roles: dict):
    """The firewall that goes first: a standalone one (the first by name); else a node of the first pair, the BACKUP one."""
    counts: dict[str, int] = {}
    for h in hosts:
        counts[_cluster(h)] = counts.get(_cluster(h), 0) + 1
    standalone = [h for h in sorted(hosts, key=lambda h: (h.name.casefold(), str(h.id))) if counts[_cluster(h)] == 1]
    if standalone:
        return standalone[0]
    return order(hosts, roles)[0]


def default_waves(hosts: list, roles: dict, *, soak: int) -> list[dict]:
    if not hosts:
        return []
    if len(hosts) == 1:
        return [{"label": "", "host_ids": [str(hosts[0].id)], "soak_minutes": 0}]
    first = _canary_choice(hosts, roles)
    rest = [h for h in order(hosts, roles) if h.id != first.id]
    return [{"label": "canary", "host_ids": [str(first.id)], "soak_minutes": soak}, {"label": "rest", "host_ids": [str(h.id) for h in rest], "soak_minutes": 0}]


def from_specs(specs: list[dict], hosts: list, roles: dict, groups: dict[str, set[str]], *, soak: int) -> list[dict]:
    """``groups``: group id -> ids of its hosts. A wave that ends up with no target is dropped."""
    by_id = {str(h.id): h for h in hosts}
    placed: set[str] = set()
    waves: list[dict] = []
    for spec in specs:
        ids = [str(i) for i in spec.get("host_ids") or []]
        for group_id in spec.get("group_ids") or []:
            ids.extend(sorted(groups.get(str(group_id), set())))
        members = [by_id[i] for i in dict.fromkeys(ids) if i in by_id and i not in placed]
        if not members:
            continue
        placed |= {str(h.id) for h in members}
        waves.append({"label": str(spec.get("label") or "")[:60], "host_ids": [str(h.id) for h in order(members, roles)], "soak_minutes": int(spec.get("soak_minutes", soak) or 0)})
    left = [h for h in hosts if str(h.id) not in placed]
    if left:
        waves.append({"label": "rest", "host_ids": [str(h.id) for h in order(left, roles)], "soak_minutes": 0})
    return waves[:MAX_WAVES]


def plan(hosts: list, roles: dict, specs: list[dict] | None, groups: dict[str, set[str]], *, risky: bool) -> list[dict]:
    soak = DEFAULT_SOAK_RISKY if risky else 0
    return from_specs(specs, hosts, roles, groups, soak=soak) if specs else default_waves(hosts, roles, soak=soak)


def canary_problem(waves: list[dict], *, risky: bool) -> bool:
    """True when the plan breaks the canary rule: risky and more than one firewall, but the first wave is not exactly one firewall."""
    total = sum(len(w["host_ids"]) for w in waves)
    return bool(risky and total > 1 and (not waves or len(waves[0]["host_ids"]) != 1))


def flat(waves: list[dict]) -> list[tuple[str, int, int]]:
    """(host id, wave, position) in the order of writing."""
    out: list[tuple[str, int, int]] = []
    position = 0
    for index, wave in enumerate(waves):
        for host_id in wave["host_ids"]:
            out.append((host_id, index, position))
            position += 1
    return out


def risky(profile: Any) -> bool:
    """IPS that is switched on, or a drop anywhere in the profile (a drop in IDS mode only reports, but the person who adds a drop wants it to act the moment the mode changes)."""
    from app.services import ids_wire
    if profile.mode == "ips" and profile.enabled:
        return True
    return bool(ids_wire.drops({"policies": profile.policies or [], "user_rules": profile.user_rules or [], "overrides": profile.overrides or []}))
