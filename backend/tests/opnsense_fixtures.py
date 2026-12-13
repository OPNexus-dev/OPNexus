"""Loader for the anonymised OPNsense 26.7 answers in tests/fixtures/opnsense_26_7/ (1.44 DNS/DHCP strand, WP-00).

Every package of the strand reads its mock answers from here instead of inventing them. The files are made by
scripts/rel/capture_dns_dhcp_fixtures.py (read-only GETs against the lab firewalls, anonymised before writing). Each JSON file carries a
`_fixture` header with its origin: "live" (as the firewall answered), "live+derived" (live envelope, some rows or fields rebuilt),
"code" (rows rebuilt from the OPNsense source, the lab has none: leases) or "derived" (made from another fixture).

    from tests.opnsense_fixtures import load, meta
    respx_mock.get(f"{BASE}/unbound/settings/searchForward").respond(200, json=load("unbound_search_forward"))

`load` returns the answer exactly as the firewall sends it (without the `_fixture` header); `meta` returns the header.
"""
from __future__ import annotations

import json
from pathlib import Path

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "opnsense_26_7"


def names() -> list[str]:
    """File names (with extension) of all fixtures."""
    return sorted(p.name for p in FIXTURE_DIR.iterdir() if p.is_file())


def _read(name: str) -> str:
    path = FIXTURE_DIR / (name if "." in name else name + ".json")
    return path.read_text(encoding="utf-8")


def load(name: str) -> dict:
    """The answer of a JSON fixture (`name` with or without `.json`), as a fresh dict every time, without the `_fixture` header."""
    data = json.loads(_read(name))
    data.pop("_fixture", None)
    return data


def meta(name: str) -> dict:
    """The `_fixture` header (source, host, opnsense, captured, note) of a JSON fixture."""
    return json.loads(_read(name)).get("_fixture", {})


def load_text(name: str) -> str:
    """A text fixture (config.xml excerpt) as it is, header comment included (XML parsers ignore it)."""
    return _read(name)
