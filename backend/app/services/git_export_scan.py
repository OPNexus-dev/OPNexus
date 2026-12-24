"""Second line of defence of the Git export (1.47, A-11): a scanner for typical secrets that runs on every file BEFORE it is written to the repository.

The first line is the normaliser (``backup_diff_service.parse_redacted``): it replaces every secret leaf and attribute and every long blob by a short salted
mark. This scanner does not trust it. It looks at what the normaliser produced and reports anything that still looks like a secret:

* ``password_hash``  crypt/bcrypt/yescrypt/argon2 password hashes (``$2y$..``, ``$6$..``, ``$argon2id$..``)
* ``private_key``    a PEM private key block, also base64-encoded the way config.xml stores certificate keys
* ``token``          well-known token formats (GitHub, GitLab, AWS key id, Slack)
* ``secret_field``   an element or attribute whose NAME says it holds a secret (password, key, token, psk, community, seed ...) and whose value is not a mark
* ``blob``           a long unbroken base64 run (a certificate, a key or a keystore that should have become a mark)
* ``unparseable``    text that is not well-formed XML, so the field check could not be done: refused rather than passed

A finding is a rule name only. The matched text is never returned, logged or stored. One finding on one file stops the export of that firewall: the file is
not written and nothing is committed (``git_export_service``).

Pure functions, standard library plus the already used defusedxml.
"""
import base64
import re

import defusedxml.ElementTree as safe_ET

MARK = re.compile(r"^‹[0-9a-f]{12}›$")

_HASH = re.compile(
    r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{50,}"                          # bcrypt
    r"|\$6\$[./A-Za-z0-9]{0,16}\$[./A-Za-z0-9]{80,}"                  # sha512crypt
    r"|\$5\$[./A-Za-z0-9]{0,16}\$[./A-Za-z0-9]{40,}"                  # sha256crypt
    r"|\$1\$[./A-Za-z0-9]{0,8}\$[./A-Za-z0-9]{20,}"                   # md5crypt
    r"|\$y\$[./A-Za-z0-9$]{20,}"                                      # yescrypt
    r"|\$argon2(?:id|i|d)\$"                                          # argon2
    r"|\$pbkdf2[-a-z0-9]*\$")
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|sk-[A-Za-z0-9]{32,})\b")
_BLOB = re.compile(r"[A-Za-z0-9+/_-]{150,}={0,2}")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

# Names that say "this holds a secret". Close to the rule of the normaliser, with a few more (private, salt; "private" not as in the dnsmasq switch no_private_reverse): the check is meant to catch the normaliser
# failing, not to second-guess its name list. A suffix that makes it a setting ABOUT the secret (key length, key type, file name) is harmless.
_SECRET_NAME = re.compile(r"pass|pwd|psk|secret|token|key|prv|hash|community|otp|seed|cred|bindpw|private(?!_?(?:reverse|net|network|ip|addr|address|dns))|salt", re.I)
_HARMLESS_SUFFIX = re.compile(r"(len|length|type|size|bits|file|name)$", re.I)


def _decodes_to_a_key(run: str) -> bool:
    for shift in range(4):                                             # a run may start in the middle of a base64 quartet
        piece = run[shift:]
        piece = piece[: len(piece) - len(piece) % 4]
        if len(piece) < 16:
            continue
        try:
            raw = base64.b64decode(piece, validate=True)
        except ValueError:
            continue
        if _PEM.search(raw.decode("latin-1")):
            return True
    return False


def _secret_name(name: str) -> bool:
    return bool(_SECRET_NAME.search(name)) and not _HARMLESS_SUFFIX.search(name)


def _fields(text: str) -> bool | None:
    """True if a secret-named field holds a value that is not a mark, False if none does, None if the text is not well-formed XML."""
    try:
        root = safe_ET.fromstring(text)
    except Exception:  # defusedxml raises several parse/forbidden-entity types
        return None
    for el in root.iter():
        if len(el) == 0 and el.text and el.text.strip() and _secret_name(el.tag) and not MARK.match(el.text.strip()):
            return True
        for name, value in el.attrib.items():
            if value.strip() and _secret_name(name) and not MARK.match(value.strip()):
                return True
    return False


def scan(text: str) -> list[str]:
    """The rule names (sorted, no duplicates) that match ``text``; ``[]`` = nothing found. Never contains the matched text."""
    found: set[str] = set()
    if _HASH.search(text):
        found.add("password_hash")
    if _PEM.search(text) or any(_decodes_to_a_key(run) for run in _BASE64_RUN.findall(text)):
        found.add("private_key")
    if _TOKEN.search(text):
        found.add("token")
    if _BLOB.search(text):
        found.add("blob")
    fields = _fields(text)
    if fields is None:
        found.add("unparseable")
    elif fields:
        found.add("secret_field")
    return sorted(found)
