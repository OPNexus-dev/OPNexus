"""1.47 B-7: the catalog of well known DNS blocklists (a fixed list in the code, `GET /api/dns/blocklist-catalog`).

The catalog only helps to pick an address: every address has to pass the very validator a typed address passes, has to be https and without a token, a
login or tracking parameters, and every entry names its license (name, text, project) and has both languages. The route needs the right to read hosts and asks
no firewall. Only the public addresses of the catalog itself stand in the data; everything else is a documentation address."""
import inspect
import pathlib
import re
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app.route_permissions import ROUTES
from app.services import dns_blocklist_catalog as cat
from app.services import network_kinds_dns as dns
from tests.test_dns_blocklists import ADD, Firewall, _preview
from tests.test_dns_write import setup
from tests.test_dhcp_leases import _account

ENTRIES = cat.catalog()
IDS = [e.id for e in ENTRIES]
# names of other products in the descriptions would be advertising or a claim; the catalog names lists and their publishers only
FORBIDDEN = ("pi-hole", "pihole", "pfblocker", "pfsense", "nextdns", "adguard home", "unifi", "ubiquiti", "firewalla", "sophos", "fortinet", "cloudflare gateway",
             "better than", "best ", "recommended by", "unbeatable")
TRACKING = re.compile(r"^(utm_|fbclid|gclid|msclkid|mc_eid|_ga|ref$|referrer|source$|campaign|affiliate|aff$|pk_)", re.I)


def test_the_catalog_is_not_empty_and_has_the_families_the_plan_names():
    names = " ".join(e.name for e in ENTRIES)
    for word in ("HaGeZi", "StevenBlack", "Phishing Army"):
        assert word in names
    assert len(ENTRIES) >= 8


def test_ids_and_addresses_are_unique():
    assert len(set(IDS)) == len(IDS)
    urls = [e.url for e in ENTRIES]
    assert len(set(urls)) == len(urls) and len({u.lower() for u in urls}) == len(urls)
    assert all(re.fullmatch(r"[a-z0-9-]{3,40}", i) for i in IDS)


@pytest.mark.parametrize("entry", ENTRIES, ids=IDS)
def test_every_address_passes_the_validator_of_a_typed_address_and_is_a_plain_https_address(entry):
    assert dns.blocklist_url(entry.url) is True
    dns.validate_dns("dns_dnsbl", {"lists": entry.url})                          # the whole validation of the policy field, not only the address check
    parts = urlsplit(entry.url)
    assert parts.scheme == "https" and parts.hostname and parts.port is None
    assert not parts.username and not parts.password, "no login in a catalog address"
    assert not parts.fragment
    assert not [k for k in parse_qs(parts.query) if TRACKING.match(k)], "no tracking parameter"
    assert not parts.query, "a catalog address carries no query at all, so it cannot carry a token either"
    assert entry.url == entry.url.strip() and len(entry.url) <= dns.MAX_URL


def test_all_addresses_together_pass_as_the_list_field_of_one_policy():
    text = ",".join(e.url for e in ENTRIES)
    dns.validate_dns("dns_dnsbl", {"lists": text})
    assert dns.normalise_list("dns_dnsbl", "lists", text) == text      # the normalisation of the field leaves them as they are


@pytest.mark.parametrize("entry", ENTRIES, ids=IDS)
def test_every_entry_names_license_text_and_source_and_has_both_languages(entry):
    for field in (entry.name, entry.license, entry.description.en, entry.description.de):
        assert isinstance(field, str) and field.strip() and field == field.strip()
    for link in (entry.license_url, entry.source_url):
        assert dns.blocklist_url(link) and link.startswith("https://") and not urlsplit(link).query
    assert entry.description.de != entry.description.en, "a German text that is the English one means it was forgotten"
    assert len(entry.description.en) <= 200 and len(entry.description.de) <= 220, "a short description"
    assert entry.id in cat.DESCRIPTION_DE
    if entry.license_check:
        assert entry.note and entry.note.en and entry.note.de and entry.note.de != entry.note.en
    else:
        assert entry.note is None


def test_the_german_tables_have_no_orphans_and_the_notes_belong_to_entries_that_ask_for_a_license_check():
    assert set(cat.DESCRIPTION_DE) == set(IDS)
    assert set(cat.NOTE_DE) == {e.id for e in ENTRIES if e.license_check}


@pytest.mark.parametrize("entry", ENTRIES, ids=IDS)
def test_no_pseudo_plurals_no_marketing_and_no_names_of_other_products(entry):
    text = " ".join([entry.name, entry.description.en, entry.description.de, (entry.note.en + entry.note.de) if entry.note else ""]).lower()
    for word in FORBIDDEN:
        assert not re.search(rf"(?<![a-z0-9]){re.escape(word.strip())}(?![a-z0-9])", text), word      # whole words: "Unified" is not "unifi"
    assert not re.search(r"\w\((s|e|n|en)\)", text)
    assert " du " not in f" {entry.description.en.lower()} "
    assert not re.search(r"\b(Sie|Ihre|Ihr|Ihnen)\b", entry.description.de + (entry.note.de if entry.note else "")), "du form"


def test_the_licenses_are_the_ones_the_data_says_and_a_restriction_is_flagged():
    by_id = {e.id: e for e in ENTRIES}
    assert {e.license for e in ENTRIES if e.id.startswith("hagezi-")} == {"GPL-3.0"}
    assert by_id["stevenblack-unified"].license == "MIT"
    assert by_id["phishing-army"].license == "CC BY-NC 4.0" and by_id["phishing-army"].license_check is True
    assert [e.id for e in ENTRIES if e.license_check] == ["phishing-army"], "only the entry with a restriction asks for a check"


def test_the_catalog_holds_no_list_content_and_no_other_dependency():
    source = inspect.getsource(cat)
    for forbidden in ("httpx", "requests", "urllib.request", "open(", "network_change", "opnsense_client", "AsyncSession"):
        assert forbidden not in source, forbidden


def test_nothing_that_exports_or_stores_the_configuration_uses_the_catalog():
    root = pathlib.Path(cat.__file__).resolve().parents[1]
    users = sorted(str(p.relative_to(root)) for p in root.rglob("*.py") if "dns_blocklist_catalog" in p.read_text() and p.name != "dns_blocklist_catalog.py")
    assert users == ["routers/dns.py"]


def test_the_route_is_in_the_table_with_the_right_to_read_hosts_and_is_a_get():
    rows = [(m, perm, flags) for m, p, perm, flags in ROUTES if p == "/api/dns/blocklist-catalog"]
    assert rows == [("GET", "hosts.read", "")]


@pytest.mark.asyncio
async def test_the_route_answers_the_catalog_for_a_read_only_account_and_asks_no_firewall(client, respx_mock):
    viewer = await _account(client, "viewer-blcat", "read_only")
    resp = await viewer.get("/api/dns/blocklist-catalog")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert [e["id"] for e in body] == IDS
    assert body[0].keys() >= {"id", "name", "url", "description", "license", "license_url", "source_url", "license_check", "note"}
    assert body[0]["description"].keys() == {"en", "de"}
    assert len(respx_mock.calls) == 0
    await viewer.aclose()


@pytest.mark.asyncio
async def test_the_route_needs_a_session_and_the_right(client, anon_client):
    assert (await anon_client.get("/api/dns/blocklist-catalog")).status_code in (401, 403)
    resp = await client.post("/api/roles", json={"name": "nocat", "permissions": ["audit.read"]})
    assert resp.status_code == 201, resp.text
    other = await _account(client, "user-nocat", "nocat")
    assert (await other.get("/api/dns/blocklist-catalog")).status_code == 403
    await other.aclose()


@pytest.mark.asyncio
async def test_a_policy_made_of_catalog_addresses_runs_the_normal_preview_and_a_tampered_one_is_refused(client, respx_mock):
    host_id = await setup(client, respx_mock, "blcat1")
    Firewall(respx_mock)
    fields = {**ADD["fields"], "lists": ",".join(e.url for e in ENTRIES[:3])}
    ok = await _preview(client, host_id, kind="dns_dnsbl", action="add", fields=fields)
    assert ok.status_code == 200 and ok.json()["can_execute"] is True
    assert "/hagezi/" not in ok.text and "https://raw" not in ok.text, "the preview shows the hosts of the addresses inside the warning, never an address with its path"
    bad = await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**fields, "lists": ENTRIES[0].url + ",ftp://lists.example.test/a.txt"})
    assert bad.status_code == 422
    twice = await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**fields, "lists": f"{ENTRIES[0].url},{ENTRIES[0].url}"})
    assert twice.status_code == 422
