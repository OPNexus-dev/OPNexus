"""The search text of a request never reaches the access log (1.44 Phase 2, P2-11 review, Q7-10). No database: the records are made the way uvicorn
makes them (logger `uvicorn.access`, arguments client, method, target, HTTP version, status) and formatted with uvicorn's own formatter."""
import io
import logging

import pytest

from app import log_filters

MAC_TEXT = "00:00:5e:00:53:01"
MAC_QUOTED = "00%3A00%3A5e%3A00%3A53%3A01"


@pytest.mark.parametrize("target,expected", [
    (f"/api/addresses?q={MAC_QUOTED}", "/api/addresses?q=***"),
    (f"/api/addresses/leases?q={MAC_QUOTED}&host_ids=h1,h2", "/api/addresses/leases?q=***&host_ids=h1,h2"),
    ("/api/search?limit=5&q=laptop-vorname", "/api/search?limit=5&q=***"),
    ("/api/hosts/h1/dns/localdata?q=host-a", "/api/hosts/h1/dns/localdata?q=***"),
    ("/api/search?q=", "/api/search?q=***"),
    ("/api/search?q=aa&x=1&q=bb", "/api/search?q=***&x=1&q=***"),
    ("/api/hosts?query=keep&sq=keep", "/api/hosts?query=keep&sq=keep"),       # only a parameter that is called exactly q
    ("/api/hosts", "/api/hosts"),
])
def test_the_value_of_q_is_blanked_and_nothing_else(target, expected):
    assert log_filters.blank_search_text(target) == expected


def _access_log() -> tuple[logging.Logger, io.StringIO, logging.Handler]:
    from uvicorn.logging import AccessFormatter
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(AccessFormatter('%(client_addr)s - "%(request_line)s" %(status_code)s', use_colors=False))
    logger = logging.getLogger("uvicorn.access")
    logger.addHandler(handler)
    return logger, stream, handler


def test_a_request_with_a_mac_address_in_q_never_appears_in_the_access_log():
    import app.main  # noqa: F401  (installing the filter is part of starting the application)
    logger, stream, handler = _access_log()
    old_level = logger.level
    logger.setLevel(logging.INFO)
    try:
        for target in (f"/api/addresses?q={MAC_QUOTED}", f"/api/addresses/leases?q={MAC_TEXT}&host_ids=h1", f"/api/search?q={MAC_QUOTED}&limit=5"):
            logger.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5000", "GET", target, "1.1", 200)
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
    text = stream.getvalue()
    assert text.count("\n") == 3 and "q=***" in text
    for forbidden in (MAC_QUOTED, MAC_TEXT, "5e"):
        assert forbidden not in text, forbidden
    assert "GET /api/addresses?q=*** HTTP/1.1" in text and "host_ids=h1" in text and "limit=5" in text and " 200" in text


def test_the_filter_is_installed_once_when_the_application_starts():
    import app.main  # noqa: F401
    mine = lambda: [f for f in logging.getLogger("uvicorn.access").filters if isinstance(f, log_filters.SearchTextFilter)]  # noqa: E731
    assert len(mine()) == 1                  # starting the application did it
    log_filters.install()
    log_filters.install()
    assert len(mine()) == 1                  # and asking again adds none


def test_a_record_of_another_shape_passes_untouched():
    record = logging.LogRecord("uvicorn.access", logging.INFO, "x", 1, "plain message with ?q=abc", None, None)
    assert log_filters.SearchTextFilter().filter(record) is True and record.getMessage() == "plain message with ?q=abc"
