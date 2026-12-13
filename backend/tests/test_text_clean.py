"""The one way text from a firewall is cleaned before it is kept or shown (1.44 Phase 2, P2-01; Q7-06, Q7-13)."""
import pytest

from app.services.text_clean import NAME_LIMIT, TEXT_LIMIT, text_clean


@pytest.mark.parametrize("raw,expected", [
    ("host-a", "host-a"),
    ("  host-a  ", "host-a"),
    ("ho\x00st\x1f-a\x7f", "host-a"),                  # control characters (Cc)
    ("host\n-a\t", "host-a"),
    ("pr‮inter", "printer"),                      # right-to-left override (Cf): the name would be shown reversed
    ("pr⁦inter⁩", "printer"),                # isolates (Cf)
    ("host​-a‍", "host-a"),                  # zero-width space and joiner (Cf): a name that looks like another one
    ("﻿host-a", "host-a"),                        # byte order mark (Cf)
    ("host­-a", "host-a"),                        # soft hyphen (Cf)
    ("host -a ", "host-a"),                  # line and paragraph separator (Zl, Zp)
    ("​ ​", ""),                             # nothing visible is left
    ("\x00 host-a \x00", "host-a"),                    # the blanks that were behind a control character are stripped too
    ("Tür-Ärger-Größe", "Tür-Ärger-Größe"),            # letters of any language stay
    ("host-a.例え.test", "host-a.例え.test"),
    ("a b", "a b"),                                    # a plain space is kept
])
def test_what_is_removed_and_what_stays(raw, expected):
    assert text_clean(raw) == expected


@pytest.mark.parametrize("value", [None, 0, 12, True, 1.5, b"host-a", ["host-a"], {"a": 1}])
def test_anything_that_is_no_text_is_empty(value):
    assert text_clean(value) == ""


def test_the_limit_counts_what_is_kept():
    assert text_clean("x" * 400, 253) == "x" * 253 and text_clean("x" * 400, TEXT_LIMIT) == "x" * 255
    assert text_clean("​" * 50 + "x" * 300, 253) == "x" * 253          # invisible characters do not use up the limit
    assert text_clean("abcdef", 3) == "abc" and text_clean("abc  def", 4) == "abc"      # a cut that lands behind a blank leaves no blank at the end
    assert (NAME_LIMIT, TEXT_LIMIT) == (253, 255)


def test_a_hostile_field_is_cut_before_it_is_walked():
    assert text_clean("​" * 1_000_000 + "host-a", 10) == ""            # mostly invisible: short, and quick (cut to limit * 4 + 64 first)
    assert text_clean("host-a" + "​" * 1_000_000, 10) == "host-a"
