"""Readable, redacted diff between two stored config backups of the same host.

Both files are parsed (defusedxml), the volatile ``revision`` block is dropped, and every leaf that
looks like a secret is replaced by a short hash. A changed secret therefore still shows up as a change,
but its value never leaves the server. Output is a unified diff, capped in size.

What "looks like a secret" means, in this order: its NAME (password, key, token, PSK, community...); a long blob (certificates,
private keys); its PLACE (``_HIDDEN_BELOW``; and the records of ``_STORES``, where every value is hidden that is not known to be
harmless); its SHAPE (a long random-looking value: a plugin whose field names no pattern knows). Names alone are not enough:
plugins name credentials as they like.
"""
import difflib
import hashlib
import hmac
import os
import re
from xml.etree.ElementTree import Element, indent, tostring

import defusedxml.ElementTree as safe_ET

from app.services import alias_secrets

MAX_LINES = 3000
MAX_BYTES = 32 * 1024 * 1024
_SECRET = re.compile(r"pass|pwd|psk|secret|key|token|prv|hash|community|bindpw|privpass|otp|seed|cred|hmac|authdata|webhook|_pw$", re.I)
_HARMLESS_SUFFIX = re.compile(r"(len|length|type|size|bits|file|name)$", re.I)
_BLOB = 120
# Leaves that are hidden by WHERE they sit, whatever the tag looks like (P2-18): the list addresses of a DNS blocklist policy can carry a token
# (`<dnsbl><blocklist uuid=...><lists>https://...?key=...</lists>` and the older flat `<dnsbl><lists>`). Tag names inside an element called `dnsbl`.
_HIDDEN_BELOW = {"dnsbl": {"lists"}}

# Records of a plugin that hold credentials of other services under names no pattern can list (ACME: a set of fields per DNS provider and per
# automation). ``(plugin element, record element)``. Inside such a record a value is hidden unless its field is known to be harmless.
_STORES = {("AcmeClient", "validation"), ("AcmeClient", "action"), ("AcmeClient", "account")}
# Fields of those records that describe the record and never are a credential: exact names, and endings of the per-provider fields
# (``dns_cf_email``, ``acme_vault_url``). A field that matches ``_SECRET`` stays hidden whatever stands here. Not harmless: the free command line
# of the SSH automation (``remote_ssh_command``), people write tokens into it.
_STORE_PLAIN = {"id", "enabled", "name", "description", "type", "method", "email", "ca", "custom_ca", "eab_kid", "statusCode", "statusLastUpdate",
                "dns_service", "http_service", "tlsalpn_service", "dns_sleep", "http_haproxyInject", "http_haproxyFrontends", "configd",
                "configd_generic_command"}
_STORE_PLAIN_END = re.compile(
    r"_(user|username|login|login_name|email|server|serverid|host|hostname|port|zone|zone_id|region|ttl|sld|tld|insecure|sourceip|subdomain|root_domain|"
    r"account_id|account_name|project_name|customer|subscriptionid|tenantid|appid|clientid|apiver|authtype|realm|nodename|scheme|protocol|url|uri|baseurl|"
    r"updateurl|endpoint|prefix|interface|ipaddresses|autodiscovery|create|devicename|reboot|kvv2|remote_path|chgrp|chmod|modtime|filename_cert|"
    r"filename_key|filename_ca|filename_fullchain|identity_type|apps|ftp)$")
# The shape of a generated token: no blanks, only the characters of base64 / URL-safe tokens, also as ``id:token`` or a comma separated list.
# Fields that hold names and free text are not judged by shape.
_TOKEN_SHAPE = re.compile(r"[A-Za-z0-9+/=_.~:,-]{20,}")
_TOKEN_PIECE = re.compile(r"[A-Za-z0-9]{16,}")
# Credentials in an address of any scheme (``influx://user:password@host``); http and https are masked by ``alias_secrets``.
_URL_LOGIN = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#\"'<>]*@")
_NAMES = {"name", "descr", "description", "hostname", "domain"}


class InvalidConfig(ValueError):
    pass


def _below(root: Element, tag: str):
    """Every element below an element called ``tag`` (not that element itself)."""
    for box in root.iter(tag):
        for el in box.iter():
            if el is not box:
                yield el


def _by_place(root: Element) -> tuple[set[Element], set[Element]]:
    """``(leaves hidden by their place, elements inside a record of _STORES)``, collected once per file: asking every leaf for its ancestors made
    the comparison of a large configuration almost twice as slow."""
    hidden = {el for tag, leaves in _HIDDEN_BELOW.items() for el in _below(root, tag) if el.tag in leaves}
    stored = {el for plugin, record in _STORES for box in _below(root, plugin) if box.tag == record for el in box.iter() if el is not box}
    return hidden, stored


def _mark(salt: bytes, text: str) -> str:
    # Salted per diff: both sides of one diff share the salt (so a change shows), but the value cannot be
    # looked up in a dictionary or compared across hosts/requests.
    return "‹" + hmac.new(salt, text.encode(), hashlib.sha256).hexdigest()[:12] + "›"


def _secret_name(name: str) -> bool:
    return bool(_SECRET.search(name)) and not _HARMLESS_SUFFIX.search(name)


def _plain_in_store(el: Element, text: str) -> bool:
    return text in ("0", "1") or el.tag in _STORE_PLAIN or bool(_STORE_PLAIN_END.search(el.tag))


def _looks_generated(text: str) -> bool:
    """A long value that reads like a generated token: at least one unbroken part of letters AND digits that keeps jumping between
    small letters, capitals and digits. Names made of words ("AllowRDPToServer2019", "web_hosts_2024") do not jump that often."""
    if not _TOKEN_SHAPE.fullmatch(text) or "://" in text:      # an address is masked, not hidden as a whole
        return False
    for piece in _TOKEN_PIECE.findall(text):
        classes = ["d" if c.isdigit() else "u" if c.isupper() else "l" for c in piece]
        if "d" not in classes or ("u" not in classes and "l" not in classes):
            continue
        jumps = sum(1 for x, y in zip(classes, classes[1:]) if x != y) / (len(classes) - 1)
        if "u" in classes and "l" in classes:
            if jumps >= 0.4:
                return True
        elif len(piece) >= 24 and jumps >= 0.25:
            return True
    return False


def _mask_addresses(text: str) -> str:
    """Addresses with a login or an access token (URL alias, GeoIP download with its licence key): readable, the credential replaced."""
    if "://" not in text:
        return text
    return _URL_LOGIN.sub(rf"\g<1>{alias_secrets.MASK}@", alias_secrets.mask_text(text))


def _redact(root: Element, salt: bytes) -> None:
    hidden, stored = _by_place(root)
    for el in root.iter():
        if len(el) == 0 and el.text and el.text.strip():
            text = el.text.strip()
            if (_secret_name(el.tag) or len(text) > _BLOB or el in hidden or (el in stored and not _plain_in_store(el, text))
                    or (el.tag not in _NAMES and _looks_generated(text))):
                el.text = _mark(salt, text)
            elif (masked := _mask_addresses(text)) != text:      # the mark behind it: a change still shows
                el.text = f"{masked} {_mark(salt, text)}"
        for name, value in list(el.attrib.items()):  # attributes are hidden by the same rules as leaves (A-1)
            if value and (_secret_name(name) or len(value) > _BLOB or _looks_generated(value)):
                el.set(name, _mark(salt, value))
            elif (masked := _mask_addresses(value)) != value:
                el.set(name, f"{masked} {_mark(salt, value)}")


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
