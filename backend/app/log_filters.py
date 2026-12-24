"""Log filters. Today one: the search text never reaches the access log (1.44 Phase 2, P2-11 review).

uvicorn writes one access line per request, with the whole request target. Routes that take a search text in the URL (`q`: the address overview, its
live lease search, the DNS local data, the global search) would put what somebody typed - possibly a MAC address or a device name - into the container
log, which breaks the rule of `services/dhcp_leases.py` (personal data is never logged). The filter blanks the VALUE of every `q` parameter in the
logged request target; the path and every other parameter stay, so the line is still useful for finding a problem. Nothing else is changed, the
request itself is not touched.
"""
from __future__ import annotations

import logging
import re

BLANK = "***"
# `q` as a whole parameter name (after ? or &), up to the next & or the end of the target; case sensitive like the routes.
_Q = re.compile(r"([?&])q=[^&#\s]*")
ACCESS_LOGGER = "uvicorn.access"


def blank_search_text(target: str) -> str:
    """The request target with the value of every `q` parameter replaced (`/api/addresses?q=aa%3Abb&x=1` -> `/api/addresses?q=***&x=1`)."""
    return _Q.sub(lambda m: f"{m.group(1)}q={BLANK}", target)


class SearchTextFilter(logging.Filter):
    """For uvicorn's access records: the request target is the third argument (`client - "METHOD target HTTP/x" status`)."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str) and "q=" in args[2]:
            record.args = (*args[:2], blank_search_text(args[2]), *args[3:])
        return True


# ── Firewall accounts (1.47, B-2a): what names a person or a key in a URL of the firewall API never reaches the log ─────────────────
# httpx logs every request as `HTTP Request: POST https://fw/api/auth/user/addApiKey/jdoe "HTTP/1.1 200 OK"`. The segment after set/del/addApiKey/delApiKey of
# the user endpoints is the id of an account (set, del), the NAME of an account (addApiKey) or the id of an API key (delApiKey, the Base64 of the key).
HTTPX_LOGGER = "httpx"
_ACCOUNT_PATH = re.compile(r"(/api/auth/user/(?:add|set|del|addApiKey|delApiKey|searchApiKey|get)/)[^\s/?\"]+")


def blank_account_path(text: str) -> str:
    """``text`` with the last segment of a user endpoint of the firewall replaced (`.../addApiKey/jdoe` -> `.../addApiKey/***`)."""
    return _ACCOUNT_PATH.sub(lambda m: m.group(1) + BLANK, text)


class AccountPathFilter(logging.Filter):
    """For httpx's request records: the URL is part of the message."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            return True
        if "/api/auth/user/" in message:
            record.msg, record.args = blank_account_path(message), None
        return True


def install() -> None:
    """Put the filters on their loggers once (idempotent; uvicorn has configured its loggers before the application module is imported)."""
    logger = logging.getLogger(ACCESS_LOGGER)
    if not any(isinstance(f, SearchTextFilter) for f in logger.filters):
        logger.addFilter(SearchTextFilter())
    httpx_logger = logging.getLogger(HTTPX_LOGGER)
    if not any(isinstance(f, AccountPathFilter) for f in httpx_logger.filters):
        httpx_logger.addFilter(AccountPathFilter())
