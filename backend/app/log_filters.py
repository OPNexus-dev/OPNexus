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


def install() -> None:
    """Put the filter on the access logger once (idempotent; uvicorn has configured its loggers before the application module is imported)."""
    logger = logging.getLogger(ACCESS_LOGGER)
    if not any(isinstance(f, SearchTextFilter) for f in logger.filters):
        logger.addFilter(SearchTextFilter())
