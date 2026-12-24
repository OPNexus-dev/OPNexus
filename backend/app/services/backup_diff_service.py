"""Readable, redacted diff between two stored config backups of the same host.

Both files are parsed (defusedxml), the volatile ``revision`` block is dropped, and every leaf that
looks like a secret (password, key, token, PSK, community...) or is a long blob (certificates,
private keys) is replaced by a short hash. A changed secret therefore still shows up as a change,
but its value never leaves the server. Output is a unified diff, capped in size.
"""
import difflib
import hashlib
import hmac
import os
import re
from xml.etree.ElementTree import Element, indent, tostring

import defusedxml.ElementTree as safe_ET

MAX_LINES = 3000
MAX_BYTES = 32 * 1024 * 1024
_SECRET = re.compile(r"pass|pwd|psk|secret|key|token|prv|hash|community|bindpw|privpass|otp|seed|cred", re.I)
_HARMLESS_SUFFIX = re.compile(r"(len|length|type|size|bits|file|name)$", re.I)
_BLOB = 120
# Leaves that are hidden by WHERE they sit, whatever the tag looks like (P2-18): the list addresses of a DNS blocklist policy can carry a token
# (`<dnsbl><blocklist uuid=...><lists>https://...?key=...</lists>` and the older flat `<dnsbl><lists>`). Tag names inside an element called `dnsbl`.
_HIDDEN_BELOW = {"dnsbl": {"lists"}}


class InvalidConfig(ValueError):
    pass


def _hidden_by_place(el: Element, parents: dict) -> bool:
    node = parents.get(el)
    while node is not None:
        if el.tag in _HIDDEN_BELOW.get(node.tag, ()):
            return True
        node = parents.get(node)
    return False


def _mark(salt: bytes, text: str) -> str:
    # Salted per diff: both sides of one diff share the salt (so a change shows), but the value cannot be
    # looked up in a dictionary or compared across hosts/requests.
    return "‹" + hmac.new(salt, text.encode(), hashlib.sha256).hexdigest()[:12] + "›"


def _secret_name(name: str) -> bool:
    return bool(_SECRET.search(name)) and not _HARMLESS_SUFFIX.search(name)


def _redact(root: Element, salt: bytes) -> None:
    parents = {child: parent for parent in root.iter() for child in parent}
    for el in root.iter():
        if len(el) == 0 and el.text and el.text.strip():
            text = el.text.strip()
            if _secret_name(el.tag) or len(text) > _BLOB or _hidden_by_place(el, parents):
                el.text = _mark(salt, text)
        for name, value in list(el.attrib.items()):  # attributes are hidden by the same rules as leaves (A-1)
            if value and (_secret_name(name) or len(value) > _BLOB):
                el.set(name, _mark(salt, value))


def parse_redacted(xml_bytes: bytes, salt: bytes) -> Element:
    """The parsed configuration (defusedxml) without the volatile ``revision`` block and with every secret/blob leaf replaced by its mark.
    Shared with ``config_sections`` so that there is one place that decides what is secret."""
    if not xml_bytes.strip() or len(xml_bytes) > MAX_BYTES:
        raise InvalidConfig("leer oder zu groß")
    try:
        root = safe_ET.fromstring(xml_bytes)
    except Exception as exc:  # defusedxml raises several parse/forbidden-entity types
        raise InvalidConfig(type(exc).__name__) from None
    if root.tag != "opnsense":
        raise InvalidConfig("keine OPNsense-Konfiguration")
    for volatile in root.findall("revision"):
        root.remove(volatile)
    _redact(root, salt)
    return root


def normalise(xml_bytes: bytes, salt: bytes) -> list[str]:
    root = parse_redacted(xml_bytes, salt)
    indent(root, space="  ")
    return tostring(root, encoding="unicode").splitlines()


# The two header lines of the text diff carry fixed ASCII labels, not a word of one language: the web interface writes them in the language of the page.
OLD_LABEL, NEW_LABEL = "old", "new"


def diff(old: bytes, new: bytes) -> dict:
    salt = os.urandom(16)
    a, b = normalise(old, salt), normalise(new, salt)
    lines = list(difflib.unified_diff(a, b, OLD_LABEL, NEW_LABEL, lineterm="", n=2))
    added = sum(1 for l in lines if l.startswith("+") and not l.startswith("+++"))
    removed = sum(1 for l in lines if l.startswith("-") and not l.startswith("---"))
    return {"identical": not lines, "added": added, "removed": removed, "truncated": len(lines) > MAX_LINES, "lines": lines[:MAX_LINES]}
