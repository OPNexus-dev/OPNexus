"""Scrub text that came back from a firewall before it is stored, logged or
shown to a user.

An upstream error body can echo the request that caused it — including the
password, pre-shared key or private key we just sent — or contain secret-bearing
configuration. OPNexus keeps these messages (deployment status, maintenance
results, host status detail) and read-only users can see them, so they must not
carry such values. Redaction is applied where the exception is built
(opnsense_client), so every consumer gets the safe version.
"""
import json
import re
from typing import Any

from app.services.alias_secrets import mask_text

MAX_LENGTH = 300
# An error answer longer than this (in characters) is neither parsed nor searched: none of it is shown. Cutting it and searching the rest is no way out,
# a cut JSON text shows parts of quoted values.
MAX_ANSWER = 256 * 1024
MAX_DEPTH = 100          # of a parsed structure: what is nested deeper is hidden as a whole (an API answer has a handful of levels)
_REDACTED = "[redacted]"

# Field names whose value is (or may be) secret material.
_SECRET_KEY = re.compile(
    r"pass|secret|psk|pre_?shared|private|prv|token|api_?key|apikey|credential|auth|crt|cert|\bkey\b|_key|key_|tls_?key|(?<![a-z])otp(?![a-z])|seed",
    re.IGNORECASE,
)
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|$)", re.DOTALL)
# key=value / key: value pairs in non-JSON text. Read in two steps, each in time proportional to the text: a whole word (letters, digits, "_", ".",
# "-"), and only if that word names something secret the separator and the value behind it. There is no length limit for a name.
_WORD = re.compile(r"[\w.\-]+")
_SECRET_WORD = re.compile(r"(?i)pass|secret|psk|token|private|api_?key|key|otp_|seed")
_SEPARATOR_VALUE = re.compile(r"[\"']?\s*[=:]\s*(\"[^\"]*\"|'[^']*'|[^\s,;&]+)")


# Keys under which OPNsense lists per-field validation errors
# ({"validations": {"instance.cert": "Please select a valid certificate"}}).
# There the field name says WHICH field failed. "cert", "crt" and "auth" in it
# do not make the message secret, so those three alone stop triggering the
# redaction (otherwise every certificate/auth error from the firewall reads
# "[redacted]"). Real secret names (psk, key, password, ...) still do.
_VALIDATION_KEYS = {"validations", "validation"}
_SECRET_KEY_IN_VALIDATIONS = re.compile(
    r"pass|secret|psk|pre_?shared|private|prv|token|api_?key|apikey|credential|\bkey\b|_key|key_|tls_?key|(?<![a-z])otp(?![a-z])|seed",
    re.IGNORECASE,
)
# Fields of Unbound whose NAME contains "private" but which hold a list of address ranges / domains, not a secret ("advanced.privateaddress"):
# the firewall's validation text for them ("A value is required.") is what the user needs to read (LBC-6).
_NOT_SECRET_VALIDATION_FIELDS = {"privateaddress", "privatedomain"}


def _hidden_key(key: str, in_validations: bool) -> bool:
    """Whether the text values under this key are secret."""
    if not key or (in_validations and key.rsplit(".", 1)[-1].lower() in _NOT_SECRET_VALIDATION_FIELDS):
        return False
    return (_SECRET_KEY_IN_VALIDATIONS if in_validations else _SECRET_KEY).search(key) is not None


def unshown(length: int) -> str:
    """What stands in place of an answer that is too large or too deeply nested to be shown."""
    return f"Die Antwort der Firewall ist zu groß oder zu tief verschachtelt, um sie anzuzeigen ({length} Zeichen)"


def _scrub_json(value: Any, key: str = "", in_validations: bool = False, hidden: bool | None = None, depth: int = 0) -> Any:
    if depth > MAX_DEPTH and isinstance(value, (dict, list)):
        return _REDACTED
    if isinstance(value, dict):
        nested = in_validations or key in _VALIDATION_KEYS
        return {k: _scrub_json(v, str(k), nested, depth=depth + 1) for k, v in value.items()}
    if hidden is None:
        hidden = _hidden_key(key, in_validations)       # once for a whole list, not once per entry
    if isinstance(value, list):
        return [_scrub_json(v, key, in_validations, hidden, depth + 1) for v in value]
    if isinstance(value, str):
        return _REDACTED if hidden else mask_text(_scrub_text(value))       # addresses with a token too (URL aliases)
    return value


def _scrub_pairs(text: str) -> str:
    """The value of every ``name=value`` / ``name: value`` pair with a secret-like name replaced."""
    out: list[str] = []
    done = 0
    for word in _WORD.finditer(text):
        name = word.group()
        # A word inside a value that is already replaced is skipped, and so is a name that ends in "." or "-".
        if word.start() < done or not (name[-1].isalnum() or name[-1] == "_") or not _SECRET_WORD.search(name):
            continue
        pair = _SEPARATOR_VALUE.match(text, word.end())
        if pair:
            out += (text[done:pair.start(1)], _REDACTED)
            done = pair.end()
    out.append(text[done:])
    return "".join(out)


def _scrub_text(text: str) -> str:
    return _scrub_pairs(_PEM.sub(_REDACTED, text))


def scrub_text(text: str) -> str:
    """The secret-bearing parts of a longer free text (PEM blocks, ``name=value`` pairs with a secret-like name) replaced; nothing else changes
    (no cut, line breaks stay). For text that is kept whole, such as a firmware log (services/firmware_log_service.py)."""
    return _scrub_text(text or "")


def redact_text(text: str, *known_secrets: str | None) -> str:
    """Return a bounded, secret-free rendering of an upstream response body."""
    text = text or ""
    if len(text) > MAX_ANSWER:
        return unshown(len(text))
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    except RecursionError:
        return unshown(len(text))
    if isinstance(parsed, (dict, list)):
        text = json.dumps(_scrub_json(parsed), ensure_ascii=False)
    else:
        text = mask_text(_scrub_text(text))
    for secret in known_secrets:
        if secret and len(secret) >= 4:
            text = text.replace(secret, _REDACTED)
    text = " ".join(text.split())
    return text if len(text) <= MAX_LENGTH else text[:MAX_LENGTH] + "…"


def redact_data(data: Any, *known_secrets: str | None) -> str:
    """Same for an already-parsed JSON structure."""
    try:
        text = json.dumps(data, ensure_ascii=False, default=str)
    except RecursionError:
        return _REDACTED
    return redact_text(text, *known_secrets)


# The last part of a change row's field name (``local.auth``, ``psk.keyType``) that only NAMES a setting and never holds a secret: "authentication" is the method (pubkey, psk,
# eap), "key type" the kind of pre-shared key, the identities and the description are labels. The broad pattern above matches them through "auth" / "key" / the section
# "psk" in front (RV23: the approver saw "[redacted]" for them). Secrets stay hidden by name: password, psk, secret, key material, token, ...
_PLAIN_FIELD_NAMES = {"auth", "authentication", "authmethod", "keytype", "keysize", "keylength", "type", "ident", "remoteident", "localident", "identity", "id", "description", "descr",
                      "enabled", "mode", "version"}


def _secret_field(field: str) -> bool:
    """Whether a change row with this FIELD NAME holds a secret (broad pattern, minus the names that only describe a setting)."""
    last = re.sub(r"[^a-z0-9]", "", field.rsplit(".", 1)[-1].lower())
    if last in _PLAIN_FIELD_NAMES:
        return False
    return _SECRET_KEY.search(field) is not None


def _is_count_row(row: dict) -> bool:
    """A change row that is only a number: ``kind == "count"`` AND before/after really are whole numbers (or empty). A row that merely CLAIMS to be a count
    but carries text stays hidden under a secret-looking field name (RV2). ``bool`` is not a number here."""
    return row.get("kind") == "count" and all(row.get(k) is None or (isinstance(row.get(k), int) and not isinstance(row.get(k), bool)) for k in ("before", "after"))


def scrub(data: Any) -> Any:
    """A parsed JSON structure with every value whose key looks secret replaced (the structure is kept, unlike ``redact_data``).
    Also the ``before``/``after`` of a ``{"field": ..., "before": ..., "after": ...}`` change row whose FIELD NAME looks secret."""
    def walk(value: Any, depth: int = 0) -> Any:
        if depth > MAX_DEPTH and isinstance(value, (dict, list)):
            return _REDACTED
        if isinstance(value, dict):
            # A row of kind "count" holds only a number (the SSH keys of an account are shown as how many): nothing to hide, and "[redacted] keys" reads as NaN.
            hidden = isinstance(value.get("field"), str) and _secret_field(value["field"]) and not _is_count_row(value)
            return {k: (_REDACTED if hidden and k in ("before", "after") and v not in (None, "") else walk(v, depth + 1)) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v, depth + 1) for v in value]
        return value
    return _scrub_json(walk(data))
