"""The catalog of well known DNS blocklists (1.47 B-7): a fixed list in the code that helps to PICK an address for a blocklist policy.

What it is: per list a name, the public address of the list file, a short description (English and German), the name of the license, a link to the license
text and a link to the project. What it is not: a copy of any list. OPNexus never downloads, stores or passes on the content of a list; the firewall
downloads it from the publisher when the policy is applied. The catalog is not part of the configuration (not exported, not in the configuration as code):
a chosen address is written into the field `lists` of the policy in the change dialog and travels the same way as an address typed by hand, through the same
validation (`network_kinds_dns.blocklist_url`, `_validate_dnsbl`), preview, risks and approval. None of the addresses carries a token.

How an entry gets in: only lists whose public license is known and can be named with a link. `license_check` marks a list whose license text is not one of the
well known ones or that has a restriction the user has to read (non commercial use): the dialog then asks the user to check the license of the publisher.
The addresses are the ones the publishers name for plain domain lists or the hosts file format (what the Unbound blocklist of OPNsense reads).
"""
from typing import Optional

from pydantic import BaseModel

GPL3_URL = "https://www.gnu.org/licenses/gpl-3.0.html"
MIT_URL = "https://opensource.org/license/mit"
CC_BY_NC4_URL = "https://creativecommons.org/licenses/by-nc/4.0/"

_HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard"   # plain domain lists ("-onlydomains"; the subdomains are covered by the resolver); checked 2026-12-19: HTTP 200
_HAGEZI_SOURCE = "https://github.com/hagezi/dns-blocklists"


class CatalogText(BaseModel):
    en: str
    de: str


class BlocklistCatalogEntry(BaseModel):
    id: str
    name: str
    url: str
    description: CatalogText
    license: str                 # the name of the license of the list
    license_url: str             # the text of that license
    source_url: str              # the project of the list
    license_check: bool = False  # the user has to read the license of the publisher before using the list (restriction, e.g. non commercial)
    note: Optional[CatalogText] = None


class _Entry(BaseModel):
    """An entry as written down here: English text only; the German side stands in the two tables below (checked by the tests: every entry has both)."""
    id: str
    name: str
    url: str
    description: str
    license: str
    license_url: str
    source_url: str
    license_check: bool = False
    note: Optional[str] = None


def _hagezi(slug: str, file: str, name: str, en: str) -> _Entry:
    return _Entry(id=f"hagezi-{slug}", name=name, url=f"{_HAGEZI}/{file}-onlydomains.txt", description=en, license="GPL-3.0", license_url=GPL3_URL, source_url=_HAGEZI_SOURCE)


CATALOG: tuple[_Entry, ...] = (
    _hagezi("light", "light", "HaGeZi Light",
            "Small list against ads, trackers and malware with as few false positives as possible. A good start for many networks."),
    _hagezi("multi", "multi", "HaGeZi Normal",
            "The all-round list against ads, trackers, scam and malware. Balanced between protection and compatibility."),
    _hagezi("pro", "pro", "HaGeZi Pro",
            "Stricter than Normal: more ads, trackers and malware blocked. Single pages can break, so keep an allowed-domains list at hand."),
    _hagezi("pro-plus", "pro.plus", "HaGeZi Pro++",
            "Very strict: Pro plus more trackers and risky domains. Expect more false positives; for networks that can handle exceptions."),
    _hagezi("ultimate", "ultimate", "HaGeZi Ultimate",
            "The strictest of the family. Blocks aggressively and needs exceptions; not for networks without someone who looks after the lists."),
    _hagezi("tif", "tif", "HaGeZi Threat Intelligence Feeds",
            "Only threats: malware, phishing, command-and-control and scam domains from many feeds. Large, but few false positives."),
    _Entry(
        id="stevenblack-unified", name="StevenBlack Unified Hosts",
        url="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        description="Long-standing hosts file against ads and malware, merged from several sources. Hosts file format.",
        license="MIT", license_url=MIT_URL, source_url="https://github.com/StevenBlack/hosts"),
    _Entry(
        id="phishing-army", name="Phishing Army",
        url="https://phishing.army/download/phishing_army_blocklist.txt",
        description="Domains used for phishing, collected from public sources. Plain list of domains.",
        license="CC BY-NC 4.0", license_url=CC_BY_NC4_URL, source_url="https://phishing.army/", license_check=True,
        note="The publisher allows non-commercial use only. Read the license on its site before you use the list in a company or for customers."),
)


# The German side (du form). Keys are the ids of the entries.
DESCRIPTION_DE: dict[str, str] = {
    "hagezi-light": "Kleine Liste gegen Werbung, Tracker und Schadsoftware mit möglichst wenigen Fehlalarmen. Ein guter Einstieg für viele Netze.",
    "hagezi-multi": "Die Allround-Liste gegen Werbung, Tracker, Betrug und Schadsoftware. Ausgewogen zwischen Schutz und Verträglichkeit.",
    "hagezi-pro": "Strenger als Normal: blockiert mehr Werbung, Tracker und Schadsoftware. Einzelne Seiten können kaputtgehen, halte deshalb eine Liste erlaubter Domains bereit.",
    "hagezi-pro-plus": "Sehr streng: Pro plus weitere Tracker und riskante Domains. Rechne mit mehr Fehlalarmen; für Netze, die Ausnahmen pflegen können.",
    "hagezi-ultimate": "Die strengste der Familie. Blockiert aggressiv und braucht Ausnahmen; nichts für Netze, in denen sich niemand um die Listen kümmert.",
    "hagezi-tif": "Nur Bedrohungen: Domains von Schadsoftware, Phishing, Steuerungsservern und Betrug aus vielen Quellen. Groß, aber wenige Fehlalarme.",
    "stevenblack-unified": "Langjährige Hosts-Datei gegen Werbung und Schadsoftware, aus mehreren Quellen zusammengeführt. Hosts-Dateiformat.",
    "phishing-army": "Domains, die für Phishing genutzt werden, aus öffentlichen Quellen gesammelt. Einfache Liste von Domains.",
}
NOTE_DE: dict[str, str] = {
    "phishing-army": "Der Herausgeber erlaubt nur nicht-kommerzielle Nutzung. Lies die Lizenz auf seiner Seite, bevor du die Liste in einer Firma oder für Kunden einsetzt.",
}


def catalog() -> list[BlocklistCatalogEntry]:
    """All entries with both languages. An entry without a German text is a programming error (the tests catch it): it would show English text, never fail."""
    return [
        BlocklistCatalogEntry(
            **e.model_dump(exclude={"description", "note"}), description=CatalogText(en=e.description, de=DESCRIPTION_DE.get(e.id, e.description)),
            note=CatalogText(en=e.note, de=NOTE_DE.get(e.id, e.note)) if e.note else None)
        for e in CATALOG
    ]
