"""Addresses of URL aliases that carry an access token are secret (1.48, N1).

The database keeps the full address (the firewall needs it, and so does the revert). Everything that leaves OPNexus -
API answers, preview, history, audit entries, search, the configuration file, error texts - shows the masked form:
``https://***@host/path/***?token=***``. Masked is: the user part, every query value, the fragment, and a path piece
that looks like a token. A form that comes back masked (an edit, an imported file) gets the stored address again
(``unmask_content``); a changed masked line is refused, the address has to be typed anew.

OPNsense itself writes the address it fetches into its own firewall log: that is outside OPNexus (handbook).
"""
import re
from urllib.parse import urlsplit, urlunsplit

MASK = "***"
_URL = re.compile(r"(?i)\bhttps?://[^\s\"'<>\\]+")
_TOKEN_WORDS = {"token", "key", "apikey", "api_key", "auth", "secret", "access_token"}


class MaskedAddress(ValueError):
    """A masked line that stands for no stored address."""

    def __init__(self, line: str):
        super().__init__(line)
        self.line = line


def _looks_like_token(segment: str, previous: str) -> bool:
    if not segment or segment == MASK:
        return False
    if previous.lower() in _TOKEN_WORDS:
        return True
    if "." in segment:          # a file name (drop.txt, firehol_level1.netset)
        return False
    if len(segment) < 16:
        return False
    return any(c.isdigit() for c in segment) and any(c.isalpha() for c in segment)


def mask_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return MASK
    netloc = parts.netloc
    if "@" in netloc:
        netloc = f"{MASK}@{netloc.rsplit('@', 1)[1]}"
    segments, previous = [], ""
    for segment in parts.path.split("/"):
        segments.append(MASK if _looks_like_token(segment, previous) else segment)
        previous = segment
    query = "&".join(f"{piece.split('=', 1)[0]}={MASK}" if "=" in piece else MASK for piece in parts.query.split("&")) if parts.query else ""
    fragment = MASK if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, "/".join(segments), query, fragment))


def mask_text(text: str) -> str:
    """Every address inside a free text (an error message of a firewall, a list of contents)."""
    if not text or "://" not in text:
        return text
    return _URL.sub(lambda m: mask_url(m.group(0)), text)


def mask_content(content: str | None) -> str:
    """The content of an alias, line by line; lines that are no address stay as they are."""
    return mask_text(content or "")


def mask_payload(payload):
    """A payload or snapshot dict with its ``content`` masked (the input is not changed)."""
    if isinstance(payload, dict) and isinstance(payload.get("content"), str):
        return {**payload, "content": mask_content(payload["content"])}
    return payload


def is_masked(content: str) -> bool:
    return any(MASK in line and "://" in line for line in (content or "").splitlines())


def unmask_content(new: str, known: list[str]) -> str:
    """``new`` (from a form or a file) with every masked line replaced by the stored address it stands for. ``known``:
    stored contents, the current one first, then older ones. Raises :class:`MaskedAddress` for a masked line that
    matches none."""
    if not is_masked(new):
        return new
    candidates: dict[str, list[str]] = {}
    for content in known:
        for line in (content or "").splitlines():
            line = line.strip()
            masked = mask_url(line) if "://" in line else line
            if masked != line and line not in candidates.setdefault(masked, []):
                candidates[masked].append(line)
    used: dict[str, int] = {}
    out = []
    for line in new.splitlines():
        line = line.strip()
        if not (MASK in line and "://" in line):
            out.append(line)
            continue
        matches = candidates.get(line)
        if not matches:
            raise MaskedAddress(line)
        index = used.get(line, 0)
        used[line] = index + 1
        out.append(matches[min(index, len(matches) - 1)])
    return "\n".join(out)
