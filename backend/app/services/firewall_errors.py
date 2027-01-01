"""Readable text for what a firewall answers when it refuses a change (1.47 fix A, live finding 2).

OPNsense reports a refusal in two shapes: HTTP 200 ``{"result": "failed", "validations": {"rule.trackif": "..."}}`` and HTTP 500
``{"errorTitle": "...", "errorMessage": "...", "errorLevel": "error"}``. A person must not have to read JSON (and a text cut in the middle of the
JSON says nothing), so ``readable`` turns either into one short sentence: the field and the firewall's own (English) message, joined by ``;``,
bounded, cut only between whole parts or words and closed with an ellipsis. Secrets are removed first (services/redaction.py).

``in_use_rule_names`` / ``in_use_sentence``: the refusal to delete a category that a rule still uses ("Item categories.category {x} in use by:"
with the rules in ``errorMessage``) as one German source sentence (the web interface translates it, see serverMessages.ts)."""
import json
import re
from typing import Any

from app.services import redaction

LIMIT = 240
MAX_RULE_NAMES = 3
IN_USE_PREFIX = "Kategorie wird noch von Regeln benutzt"
IN_USE_MORE = " und weitere"

# "{Filter.rules.rule.<uuid>}": the model path OPNsense appends to every object it names; no use for a person.
_MODEL_REF = re.compile(r"(?<!\s)\s*\{[A-Za-z][\w.]*\.[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}\}")
_IN_USE = re.compile(r"\bin use by\b", re.IGNORECASE)
_MODULE = re.compile(r"^[A-Za-z][\w .]{0,40}? - (?P<what>.+)$")
_SEPARATORS = " ,;:-–—"


def _flat(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return " ".join(t for t in (_flat(v) for v in value) if t)
    if isinstance(value, dict):
        return " ".join(t for t in (_flat(v) for v in value.values()) if t)
    return "" if value is None else str(value)


def clip(text: Any, limit: int = LIMIT) -> str:
    """One line of at most ``limit`` characters (plus the ellipsis): cut at a word boundary, never inside a word."""
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    cut = text[:limit]
    if text[limit] != " " and " " in cut:
        cut = cut[:cut.rfind(" ")]
    return cut.rstrip(_SEPARATORS) + "…"


def _lines(value: Any) -> list[str]:
    return [line for line in (" ".join(_MODEL_REF.sub("", raw).split()) for raw in _flat(value).splitlines()) if line]


def _parts(data: dict) -> list[str]:
    parts: list[str] = []
    validations = data.get("validations") or data.get("validation")
    if isinstance(validations, dict):
        for field, message in validations.items():
            text = " ".join(_flat(message).split())
            if text:
                parts.append(f"{str(field).rsplit('.', 1)[-1]}: {text}")
    elif validations:
        parts.append(" ".join(_flat(validations).split()))
    title = " ".join(_flat(data.get("errorTitle")).split())
    message = "; ".join(_lines(data.get("errorMessage")))
    if title and message:
        parts.append(f"{title} {message}" if title.endswith(":") else f"{title}: {message}")
    elif title or message:
        parts.append(title or message)
    if not parts:
        for key in ("message", "error", "detail"):
            text = " ".join(_flat(data.get(key)).split())
            if text:
                parts.append(text)
                break
    return parts


def _join(parts: list[str], limit: int) -> str:
    out = ""
    for part in parts:
        candidate = f"{out}; {part}" if out else part
        if len(candidate) <= limit:
            out = candidate
        elif not out:
            return clip(part, limit)
        else:
            return out + "…"          # whole parts only: what does not fit is dropped, not cut in two
    return out


def readable(data: Any, *known_secrets: str | None, limit: int = LIMIT) -> str:
    """The refusal ``data`` (parsed JSON, or its text) as one readable line, free of secrets. An answer of an unknown shape falls back to the bounded,
    scrubbed rendering of the whole answer (redaction.redact_data)."""
    if isinstance(data, str):
        if len(data) > redaction.MAX_ANSWER:       # not parsed (redaction.unshown says so)
            return clip(redaction.redact_text(data), limit)
        try:
            data = json.loads(data)
        except (ValueError, RecursionError):
            return clip(redaction.redact_text(data, *known_secrets), limit)
    if not isinstance(data, dict):
        return "" if data in (None, "", [], ()) else clip(redaction.redact_data(data, *known_secrets), limit)
    safe = redaction.scrub(data)
    text = _join(_parts(safe), limit)
    for secret in known_secrets:
        if secret and len(secret) >= 4:
            text = text.replace(secret, "[redacted]")
    return text or clip(redaction.redact_data(data, *known_secrets), limit)


def in_use_rule_names(body: Any) -> list[str] | None:
    """The descriptions of the rules that use the category when ``body`` is OPNsense's "in use by" refusal (possibly none named), else None."""
    if not isinstance(body, dict) or not _IN_USE.search(_flat(body.get("errorTitle"))):
        return None
    names: list[str] = []
    seen: set[str] = set()          # the same check as against the list, without reading the list for every line
    for line in _lines(body.get("errorMessage")):
        found = _MODULE.match(line)
        name = (found.group("what") if found else line).strip()
        name = name[:-len(" edited")].rstrip() if name.endswith(" edited") else name     # OPNsense appends " edited" to the description
        if name and name not in seen:
            names.append(clip(name, 60))
            seen.add(names[-1])
    return names


def in_use_sentence(names: list[str]) -> str:
    """"Kategorie wird noch von Regeln benutzt: a, b, c und weitere" (German source text; at most three names)."""
    if not names:
        return IN_USE_PREFIX
    return f"{IN_USE_PREFIX}: {', '.join(names[:MAX_RULE_NAMES])}{IN_USE_MORE if len(names) > MAX_RULE_NAMES else ''}"
