"""What the kind modules of the network change flow share (1.44 Phase 2, P2-00).

``network_change_service`` keeps the flow (preview / execute / verify); the data and the checks of one family of kinds live in
``network_kinds_dns`` and ``network_kinds_dhcp``. Those two must not import the flow (it imports them), so the few helpers they both need sit
here: building a risk entry, reading an address or network out of a form value, and reducing the firewall's answer for one object.
"""
import functools
import ipaddress
import re
from contextlib import contextmanager
from contextvars import ContextVar

# Fields of an object that are sent to the firewall but never returned, hashed into the token only, never audited. A kind module adds its own
# entries (``network_change_service`` merges them into this one object, so ``flatten`` sees them).
SECRET_FIELDS: dict[str, set[str]] = {"vip": {"password"}}


# The kinds that are ONE settings object per firewall (no uuid, only the action "set"; 1.44 Phase 2, P2-05): the whitelist names dotted paths of any depth
# (`general.interfaces`). The tables of the kinds are in network_kinds_dhcp (Kea) and network_kinds_dns (Unbound, dnsmasq), all with an empty whitelist
# until P2-15/16/17 name their fields.
SINGLETON_KINDS = frozenset({"kea_settings", "unbound_settings", "dnsmasq_settings"})


_LEAF_PATH = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)+")


def leaf_path_problems(paths) -> list[str]:
    """What is wrong with the whitelist of a settings kind: an entry must be a dotted path with at least two parts (``section.field``; a bare
    section would send a whole section) of plain names, and no entry may be the parent of another (the two could not be sent together)."""
    entries = sorted(set(paths))
    problems = [f"not a section.field path: {p}" for p in entries if not _LEAF_PATH.fullmatch(p)]
    problems += [f"{p} is the parent of {q}" for p in entries for q in entries if q.startswith(p + ".")]
    return problems


def is_select(value) -> bool:
    """OPNsense answers a select field as {option: {value, selected}}."""
    return isinstance(value, dict) and bool(value) and all(isinstance(o, dict) and "selected" in o for o in value.values())


def explode_deep(node: dict, prefix: str = "") -> dict:
    """A settings answer as dotted paths: {"general": {"interfaces": {...select...}, "enabled": "1"}} -> {"general.interfaces": {...}, "general.enabled": "1"}.
    A select field stays one entry (its options are not paths); every other nested dict is walked."""
    out: dict = {}
    for key, value in node.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict) and not is_select(value) and value:
            out.update(explode_deep(value, f"{path}."))
        else:
            out[path] = value
    return out


def risk(code: str, **params) -> dict:
    return {"code": code, "params": params}


def ip(text: str):
    try:
        return ipaddress.ip_interface(text.strip()).ip
    except ValueError:
        return None


def network(text: str):
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None


def explode(node: dict) -> dict:
    """Kea nests its DHCP options one level deep; treat them as "option_data.<name>" like the whitelist does."""
    out: dict = {}
    for key, value in node.items():
        if key == "option_data" and isinstance(value, dict):
            for child, inner in value.items():
                out[f"option_data.{child}"] = inner
        else:
            out[key] = value
    return out


def flatten(kind: str, node: dict) -> dict[str, str]:
    """OPNsense answers select fields as {option: {selected: 0|1}}; reduce to the selected value(s)."""
    out: dict[str, str] = {}
    for key, value in (explode_deep(node) if kind in SINGLETON_KINDS else explode(node)).items():
        if key in SECRET_FIELDS.get(kind, set()):
            continue
        if isinstance(value, dict):
            selected = [k for k, o in value.items() if isinstance(o, dict) and o.get("selected") and k != ""]
            if value and all(isinstance(o, dict) and "selected" in o for o in value.values()):
                out[key] = ",".join(selected)
            continue
        if isinstance(value, list) and not value:
            out[key] = ""             # an EMPTY select (no Kea option, no dnsmasq tag, no subnet yet) arrives as `[]`; never the text "[]" (LBC-3)
            continue
        out[key] = "" if value is None else str(value)
    return out


# ── Request-scoped read memo (1.44 Phase 2, P2-06) ──────────────────────────────────────────────────────────────────────────────
# A batch preview judges up to 100 rows against the SAME firewall. The reads that do not depend on the row (the inventory, the
# management addresses, the HA roles, the guard's address and lease read, the other firewalls' addresses, the right to apply Unbound,
# the Kea default, the host override list) are made once per preview instead of once per row: one consistent picture (the lease
# read is throttled per firewall, so only row 1 would have got it) and about a hundred times fewer requests. Outside a batch the memo is
# not active and every decorated function behaves exactly as without the decorator.
_read_memo: ContextVar[dict | None] = ContextVar("opnexus_read_memo", default=None)


@contextmanager
def read_memo():
    token = _read_memo.set({})
    try:
        yield
    finally:
        _read_memo.reset(token)


def _memo_key(value):
    ident = getattr(value, "id", None)
    if ident is not None and hasattr(value, "base_url"):      # a firewall row
        return ("host", str(ident))
    if hasattr(value, "execute") and hasattr(value, "scalars"):   # a database session: never part of the key
        return ("db",)
    return repr(value)


def memoized(func):
    """Decorator for an ``async`` read: inside ``read_memo()`` the first call per (function, arguments) is made, the others get its answer.
    A failure is not kept (the next call asks again). Returned objects are shared: the callers only read them."""
    @functools.wraps(func)
    async def wrapper(*args, **kwargs):
        memo = _read_memo.get()
        if memo is None:
            return await func(*args, **kwargs)
        key = (func.__module__, func.__qualname__, tuple(_memo_key(a) for a in args), tuple(sorted((k, _memo_key(v)) for k, v in kwargs.items())))
        if key not in memo:
            memo[key] = await func(*args, **kwargs)
        return memo[key]
    return wrapper
