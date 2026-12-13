"""One way to clean text that comes from a firewall before OPNexus keeps or shows it (1.44 Phase 2, P2-01; Q7-06, Q7-13).

Names, descriptions and domains arrive from a firewall (or from a device on the network, as DHCP host names do). Two kinds of characters have no
business in them and are dropped:

* control characters (Unicode category Cc: NUL, line breaks, tabs, the C1 range), which break tables, logs and the audit view, and
* format characters (category Cf: bidirectional overrides, zero-width space and joiner, the byte order mark, soft hyphen), which let a name *look*
  like another one ("host-a" with an invisible character in it), in a table or when a value is copied into a form. The line and paragraph
  separators (Zl, Zp) and lone surrogates (Cs) go with them.

Dropped, not replaced: a name with an invisible character in it becomes the name without it. The text is stripped and cut to `limit` last, so
the limit counts what is kept (and a cut that lands behind a blank leaves no blank at the end).
"""
import unicodedata

# Categories removed from the text.
_DROPPED = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

# Limits of the fields the inventories keep (RFC 1035: a name is at most 253 characters, 255 for the text of a record and for descriptions).
NAME_LIMIT = 253
TEXT_LIMIT = 255


def text_clean(value: object, limit: int = 128) -> str:
    """`value` without control and format characters, stripped, at most `limit` characters; "" for anything that is not text."""
    if not isinstance(value, str):
        return ""
    # Cut generously first, so the work per field stays small. A field that is mostly invisible characters ends up shorter than `limit`: fine.
    head = value[: limit * 4 + 64]
    kept = "".join(ch for ch in head if unicodedata.category(ch) not in _DROPPED)
    return kept.strip()[:limit].rstrip()       # a cut that lands behind a blank leaves no trailing blank


def has_hidden(value: object, allow: str = "") -> bool:
    """True when `value` is text with a control, format, line/paragraph-separator or surrogate character in it (but for those in `allow`): the
    characters `text_clean` would drop. For input that is refused instead of cleaned (a batch row, its label and comment): what is checked is
    what would be written."""
    return isinstance(value, str) and any(unicodedata.category(ch) in _DROPPED and ch not in allow for ch in value)
