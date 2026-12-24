"""CSV export and import of reservations and host overrides (1.44 Phase 2, P2-19): the file format, the protection against formulas, the encodings, the
limits, the verdict and the line of every row, the permissions and the audit - and the way through the batch change (no second write path).

Everything is an example: 192.0.2.x, 198.51.100.x, example.test, 00:00:5e:00:53:xx. The firewall is the stateful mock of tests/network_batch_support.py.
"""
import base64
import codecs
import csv
import io
import json
import logging

import httpx
import pytest

from app.schemas.network_csv import CSV_MAX_BYTES
from app.services import dhcp_leases, network_batch_service as svc, network_csv as csvs
from tests.network_batch_support import FakeFirewall, refuse
from tests.test_address_index import _viewer
from tests.test_dhcp_leases import _dhcp_events, _everything_stored
from tests.test_network_batch import _env, _events, _plan, _run
from tests.test_network_changes import opnexus_seen  # noqa: F401 - the fixture is used implicitly

SUB = "cccccccc-0000-4000-8000-000000000001"
RES1, RES2 = "dddddddd-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000002"
DNS1, DNS2 = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"
HOST1 = "eeeeeeee-0000-4000-8000-000000000001"
MAC1, MAC2, MAC3 = "00:00:5e:00:53:21", "00:00:5e:00:53:22", "00:00:5e:00:53:23"
KEA_HEAD = "subnet,ip_address,hw_address,client_id,hostname,description"
DNS_HEAD = "hostname,domain,rr,server,mx,mxprio,txtdata,ttl,addptr,description"
HOST_HEAD = "host,domain,ip,hwaddr,client_id,lease_time,descr"


@pytest.fixture(autouse=True)
def no_throttle(monkeypatch):
    monkeypatch.setattr(svc, "PREVIEW_INTERVAL", 0)
    monkeypatch.setattr(svc, "MISMATCH_INTERVAL", 0)
    svc._display_cache.clear()
    svc._mismatch_at.clear()
    dhcp_leases._last_read.clear()
    yield
    dhcp_leases._last_read.clear()


def b64(text, encoding="utf-8") -> str:
    return base64.b64encode(text.encode(encoding) if isinstance(text, str) else text).decode()


def csv_text(head: str, *lines: str) -> str:
    return "\r\n".join([head, *lines]) + "\r\n"


# ── the world of the pure tests: the search rows of a firewall ─────────────────────────────────────────────────────────────────

SUBNET_ROWS = [{"uuid": SUB, "subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.150"}]
KEA_ROWS = [
    {"uuid": RES1, "subnet": SUB, "%subnet": "192.0.2.0/24", "ip_address": "192.0.2.50", "hw_address": MAC1, "client_id": "", "hostname": "host-a", "description": "printer"},
    {"uuid": RES2, "subnet": SUB, "%subnet": "192.0.2.0/24", "ip_address": "192.0.2.51", "hw_address": "", "client_id": "01:00:00:5e:00:53:22", "hostname": "host-b", "description": "-"},
]
DNS_ROWS = [
    {"uuid": DNS1, "hostname": "host-a", "domain": "example.test", "rr": "A", "%rr": "A (IPv4 address)", "server": "192.0.2.10", "mx": "", "mxprio": "", "txtdata": "",
     "ttl": "", "addptr": "1", "description": "web server", "isAlias": False, "_children": [{"uuid": "x", "hostname": "host-b", "isAlias": True}]},
    {"uuid": DNS2, "hostname": "host-a", "domain": "example.test", "rr": "TXT", "server": "", "mx": "", "mxprio": "", "txtdata": "v=spf1 -all", "ttl": "300", "addptr": "0", "description": ""},
]
HOST_ROWS = [{"uuid": HOST1, "host": "host-a", "domain": "example.test", "ip": "192.0.2.60", "hwaddr": MAC3, "client_id": "", "lease_time": "", "descr": "lab"}]


def plan(kind, text, rows=None, subnets=None, encoding="utf-8"):
    data = text if isinstance(text, bytes) else text.encode(encoding)
    rows = {"kea_reservation": KEA_ROWS, "dns_host": DNS_ROWS, "dhcp_host": HOST_ROWS}[kind] if rows is None else rows
    subs = SUBNET_ROWS if subnets is None else subnets
    return csvs.plan(kind, data, csvs.existing_rows(kind, rows, subs), subs)


def exported(kind, rows=None, subnets=None):
    rows = {"kea_reservation": KEA_ROWS, "dns_host": DNS_ROWS, "dhcp_host": HOST_ROWS}[kind] if rows is None else rows
    existing = csvs.existing_rows(kind, rows, SUBNET_ROWS if subnets is None else subnets)
    return csvs.write_csv(kind, [{c: e.get(c, "") for c in csvs.COLUMNS[kind]} for e in existing])


def invalid(call, *args, **kw) -> str:
    with pytest.raises(csvs.CsvInvalid) as caught:
        call(*args, **kw)
    return caught.value.reason


def verdicts(result):
    return [(r.line, r.verdict) for r in result.rows]


# ── export: the format and the protection against formulas ────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("kind", ["kea_reservation", "dns_host", "dhcp_host"])
def test_export_then_import_is_all_the_same_for_every_kind(kind):
    result = plan(kind, exported(kind))
    assert result.counts["error"] == 0 and result.counts["same"] == result.counts["rows"] > 0, [r.error for r in result.rows]
    assert result.batch is None and result.can_preview is False and result.lines == []


LONG_TXT = "v=spf1 " + " ".join(f"ip4:198.51.100.{n}" for n in range(1, 40)) + " -all"          # 418 characters: more than the export keeps


def _dirty_rows():
    kea = [dict(KEA_ROWS[0], description="a\tb"), dict(KEA_ROWS[1], description=("x" * 300))]
    dns = [dict(DNS_ROWS[0], description="web\x0bserver"), dict(DNS_ROWS[1], txtdata=LONG_TXT, description="=1+1")]
    host = [dict(HOST_ROWS[0], descr="lab\u200bnet" + "y" * 300)]
    return {"kea_reservation": kea, "dns_host": dns, "dhcp_host": host}


@pytest.mark.parametrize("kind", ["kea_reservation", "dns_host", "dhcp_host"])
def test_an_untouched_export_is_all_the_same_even_for_long_values_and_control_characters(kind):
    assert len(LONG_TXT) > 255
    rows = _dirty_rows()[kind]
    result = plan(kind, exported(kind, rows), rows=rows)
    assert [(r.verdict, r.error) for r in result.rows] == [("same", None)] * len(rows) and result.batch is None


def test_only_the_cell_that_was_changed_is_sent_not_a_value_that_differs_by_the_export_cleaning():
    rows = _dirty_rows()["dns_host"]
    text = exported("dns_host", rows).decode("utf-8-sig").replace("webserver", "webserver2")      # the cleaned form of the first description: no vertical tab
    result = plan("dns_host", text, rows=rows)
    assert [r.verdict for r in result.rows] == ["change", "same"]
    assert result.batch.items[0].fields == {"description": "webserver2"} and result.batch.items[0].uuid == DNS1
    # the long TXT row is changed in another column: its TXT is not part of the request
    text = exported("dns_host", rows).decode("utf-8-sig").replace(",300,0,", ",600,0,")
    other = plan("dns_host", text, rows=rows)
    assert other.rows[1].verdict == "change" and other.batch.items[0].fields == {"ttl": "600"}


def test_a_long_value_that_is_edited_in_the_file_is_a_change_with_what_the_file_says():
    rows = _dirty_rows()["dns_host"]
    cut = LONG_TXT[:255].rstrip()
    text = exported("dns_host", rows).decode("utf-8-sig").replace(cut, cut[:-5] + "-all")
    assert plan("dns_host", text, rows=rows).rows[1].verdict == "change"


def test_the_export_starts_with_a_byte_order_mark_uses_crlf_and_the_columns_of_the_kind():
    data = exported("kea_reservation")
    assert data.startswith(codecs.BOM_UTF8) and data[3:].decode().split("\r\n")[0] == KEA_HEAD
    assert data[3:].decode().splitlines()[1] == "192.0.2.0/24,192.0.2.50,00:00:5e:00:53:21,,host-a,printer"


@pytest.mark.parametrize("value", ["=1+1", "+49 30 1234", "-x", "@sum(a1)", "=cmd|' /c calc'!A0"])
def test_a_cell_that_starts_like_a_formula_is_protected_with_an_apostrophe(value):
    assert csvs.export_cell(value) == "'" + value
    data = csvs.write_csv("dns_host", [{"hostname": "h", "domain": "example.test", "rr": "A", "description": value}]).decode("utf-8-sig")
    assert f"'{value}" in data


def test_control_and_invisible_characters_are_dropped_in_the_export_and_a_leading_tab_does_not_reach_the_file():
    assert csvs.export_cell("\t=x") == "'=x"                         # the tab is a control character: gone, then the formula is protected
    assert csvs.export_cell("ho​st\r\nname") == "hostname"
    assert csvs.export_cell("plain text") == "plain text" and csvs.export_cell("a=b") == "a=b" and csvs.export_cell(None) == ""


def test_a_value_the_object_holds_already_survives_the_round_trip_even_if_it_starts_with_a_formula_character():
    # the existing description "-" of the second reservation is exported as "'-" and read back as the same value
    assert b"'-" in exported("kea_reservation")
    result = plan("kea_reservation", exported("kea_reservation"))
    assert [r.verdict for r in result.rows] == ["same", "same"]
    # a spreadsheet drops the apostrophe: the cell is "-" again, still the value of the object: still the same
    text = exported("kea_reservation").decode("utf-8-sig").replace("'-", "-")
    assert [r.verdict for r in plan("kea_reservation", text).rows] == ["same", "same"]


# ── import: formulas ────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("cell", ["=1+1", "+1", "-1", "@a", "'=1+1", "  =1+1"])
def test_a_new_value_that_starts_like_a_formula_is_refused_with_the_column(cell):
    result = plan("dns_host", csv_text(DNS_HEAD, f'host-z,example.test,A,192.0.2.9,,,,,,"{cell}"'))
    row = result.rows[0]
    assert row.verdict == "error" and (row.error.code, row.error.params) == ("formula", {"column": "description"}), cell
    assert result.batch is None


def test_a_changed_value_that_starts_like_a_formula_is_refused_too_but_a_tab_or_cr_at_the_start_never_passes():
    changed = plan("dns_host", csv_text(DNS_HEAD, "host-a,example.test,A,192.0.2.10,,,,,1,=HYPERLINK(1)"))
    assert changed.rows[0].error.code == "formula"
    for lead in ("\t", "\r"):
        row = plan("dns_host", csv_text(DNS_HEAD, f'host-a,example.test,A,192.0.2.10,,,,,1,"{lead}web server"')).rows[0]
        assert row.verdict == "error" and row.error.code == "formula", repr(lead)
    # an apostrophe that protects nothing is part of the value
    assert plan("dns_host", csv_text(DNS_HEAD, "host-a,example.test,A,192.0.2.10,,,,,1,'quoted")).rows[0].changes[0].after == "'quoted"


LEADING = ["\n", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029", "\xa0", "\u2003", "\u3000", " \n", "\u202f"]


@pytest.mark.parametrize("lead", LEADING)
def test_white_space_or_a_line_break_in_front_of_a_formula_does_not_hide_it(lead):
    # the stored value is the STRIPPED cell: what the eye does not see in front of "=" must not let it pass
    for text in (csv_text(DNS_HEAD, f'host-z,example.test,A,192.0.2.9,,,,,,"{lead}=HYPERLINK(1)"'),
                 csv_text(DNS_HEAD, f'"{lead}=cmd",example.test,A,192.0.2.9,,,,,,x')):
        result = plan("dns_host", text)
        assert result.rows[0].verdict == "error" and result.rows[0].error.code in ("hidden_character", "formula"), repr(lead)
        assert result.batch is None
    kea = plan("kea_reservation", csv_text(KEA_HEAD, f'192.0.2.0/24,192.0.2.70,{MAC2},,"{lead}=cmd",d'))
    assert kea.rows[0].verdict == "error" and kea.batch is None, repr(lead)


@pytest.mark.parametrize("lead", [l for l in LEADING if l != " \n"])
def test_a_leading_blank_that_is_no_plain_space_is_refused_even_before_a_harmless_value(lead):
    row = plan("dns_host", csv_text(DNS_HEAD, f'host-z,example.test,A,192.0.2.9,,,,,,"{lead}web"')).rows[0]
    assert (row.verdict, row.error.code) == ("error", "hidden_character"), repr(lead)


@pytest.mark.parametrize("tail", ["\n", "\x0b", "\x1c", "\x85", "\u2028"])
def test_an_invisible_character_behind_a_value_is_refused_too(tail):
    row = plan("dns_host", csv_text(DNS_HEAD, f'host-z,example.test,A,192.0.2.9,,,,,,"web{tail}"')).rows[0]
    assert (row.verdict, row.error.code) == ("error", "hidden_character"), repr(tail)


@pytest.mark.parametrize("fullwidth", ["＝1+1", "＋1", "－1", "＠a"])
def test_a_fullwidth_formula_character_counts_as_the_plain_one(fullwidth):
    result = plan("dns_host", csv_text(DNS_HEAD, f"host-z,example.test,A,192.0.2.9,,,,,,{fullwidth}"))
    assert (result.rows[0].verdict, result.rows[0].error.code) == ("error", "formula") and result.batch is None
    kea = plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.70,{MAC2},,{fullwidth},d"))
    assert kea.rows[0].error.code == "formula"


def test_blanks_in_front_of_a_plain_value_are_still_taken_off():
    row = plan("dns_host", csv_text(DNS_HEAD, "host-z,example.test,A,192.0.2.9,,,,,,   web")).rows[0]
    assert row.verdict == "new" and row.values["description"] == "web"


# ── import: encodings, BOM, delimiter ─────────────────────────────────────────────────────────────────────────────────────────

def test_a_byte_order_mark_is_removed_before_anything_is_read_and_the_first_row_is_fine():
    text = csv_text(KEA_HEAD, "192.0.2.0/24,192.0.2.70,00:00:5e:00:53:30,,host-n,new one")
    for data, name in ((codecs.BOM_UTF8 + text.encode(), "utf-8-bom"), (text.encode("utf-8"), "utf-8"), (text.encode("utf-16"), "utf-16")):
        result = plan("kea_reservation", data)
        assert result.encoding == name and result.counts["error"] == 0, name
        assert result.batch.items[0].fields["hostname"] == "host-n" and "﻿" not in json.dumps(result.batch.model_dump()), name
        assert result.columns[0] == "subnet", "the mark is not part of the first column name"


def test_a_doubled_mark_is_removed_too():
    text = "﻿﻿" + csv_text(KEA_HEAD, "192.0.2.0/24,192.0.2.70,00:00:5e:00:53:30,,host-n,x")
    assert plan("kea_reservation", text.encode("utf-8")).counts["error"] == 0


def test_a_windows_1252_file_with_umlauts_is_read_and_says_so():
    result = plan("dns_host", csv_text(DNS_HEAD, "host-z,example.test,A,192.0.2.9,,,,,,Büro Köln").encode("cp1252"))
    assert result.encoding == "cp1252" and result.batch.items[0].fields["description"] == "Büro Köln"


def test_a_file_that_is_no_text_is_refused():
    assert invalid(plan, "dns_host", b"\x81\x8d\x8f" + b"\x00" * 3) == "encoding"
    assert invalid(plan, "dns_host", csv_text(DNS_HEAD).encode("utf-16-le")) == "encoding"       # UTF-16 without a mark: NUL bytes
    assert invalid(plan, "dns_host", b"") == "empty" and invalid(plan, "dns_host", b"\r\n\r\n") == "empty"


@pytest.mark.parametrize("delimiter", [",", ";", "\t"])
def test_the_delimiter_is_the_one_the_header_is_written_with(delimiter):
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, delimiter=delimiter, lineterminator="\r\n")
    writer.writerow(KEA_HEAD.split(","))
    writer.writerow(["192.0.2.0/24", "192.0.2.70", "00:00:5e:00:53:30", "", "host-n", "a, b; c"])
    result = plan("kea_reservation", buffer.getvalue())
    assert result.delimiter == delimiter and result.counts["error"] == 0 and result.batch.items[0].fields["description"] == "a, b; c"


def test_header_names_may_be_in_any_order_in_any_case_with_blanks_but_must_be_exactly_the_columns():
    head = " Description , HOSTNAME,client_id,hw_address,ip_address,subnet"
    result = plan("kea_reservation", csv_text(head, "x,host-n,,00:00:5e:00:53:30,192.0.2.70,192.0.2.0/24"))
    assert result.counts["new"] == 1 and result.batch.items[0].fields["description"] == "x"
    assert invalid(plan, "kea_reservation", csv_text("subnet,ip_address,hw_address,client_id,hostname", "a,b,c,d,e")) == "header"
    with pytest.raises(csvs.CsvInvalid) as caught:
        plan("kea_reservation", csv_text(KEA_HEAD + ",extra,hostname", "1,2,3,4,5,6,7,8"))
    assert caught.value.reason == "header" and "extra" in caught.value.params["unknown"] and "hostname" in caught.value.params["duplicate"]
    with pytest.raises(csvs.CsvInvalid) as caught:
        plan("kea_reservation", csv_text("subnet,ip_address", "1,2"))
    assert "hostname" in caught.value.params["missing"]


# ── import: limits ────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _many(n):
    return csv_text(KEA_HEAD, *[f"192.0.2.0/24,192.0.2.{100 + i},00:00:5e:00:54:{i:02x},,h{i},d" for i in range(n)])


def test_a_hundred_rows_are_fine_and_a_hundred_and_one_are_refused_before_any_row_is_looked_at():
    assert plan("kea_reservation", _many(100)).counts["new"] == 100
    with pytest.raises(csvs.CsvInvalid) as caught:
        plan("kea_reservation", _many(101))
    assert (caught.value.reason, caught.value.params) == ("too_many_rows", {"limit": "100"})
    assert invalid(plan, "kea_reservation", csv_text(KEA_HEAD)) == "no_rows"


def test_a_file_over_256_kib_is_refused_and_blank_lines_do_not_count_as_rows():
    assert invalid(plan, "kea_reservation", b"x" * (CSV_MAX_BYTES + 1)) == "too_large"
    padded = csv_text(KEA_HEAD, *([""] * 150), "192.0.2.0/24,192.0.2.70,00:00:5e:00:53:30,,host-n,x", ",,,,,")
    assert plan("kea_reservation", padded).counts["rows"] == 1


def test_a_batch_that_is_too_big_for_an_approval_request_is_refused_as_the_batch_would(monkeypatch):
    from fastapi import HTTPException
    from app.services import network_batch_service
    # (the rows carry a real address now: the size comes from the other long cells, so the limit is set below what they reach)
    monkeypatch.setattr(network_batch_service, "BATCH_BODY_LIMIT", 100_000)
    long = "z" * 250
    lines = [f"{long[:240]}{i:03d},{long[:240]},A,192.0.2.1,{long},,{long},,,{long}" for i in range(100)]
    with pytest.raises(HTTPException) as caught:
        plan("dns_host", csv_text(DNS_HEAD, *lines))
    assert caught.value.detail["code"] == "NETWORK_BATCH_INVALID" and caught.value.detail["params"]["reason"] == "too_large"


# ── import: the verdict and the line of every row ─────────────────────────────────────────────────────────────────────────────

def test_new_changed_same_and_wrong_rows_get_their_verdict_and_their_line():
    text = csv_text(KEA_HEAD,
                    f"192.0.2.0/24,192.0.2.50,{MAC1},,host-a,printer",                    # line 2: same
                    f"192.0.2.0/24,192.0.2.55,{MAC1.upper()},,host-a,printer 2",          # line 3: same key (upper case MAC) twice: duplicate of line 2
                    "",                                                                   # line 4: blank
                    "192.0.2.0/24,192.0.2.51,,01:00:00:5e:00:53:22,host-b,changed",       # line 5: change (ip and description)
                    "192.0.2.0/24,192.0.2.71,00:00:5e:00:53:99,,host-n,new",              # line 6: new
                    "203.0.113.0/24,192.0.2.72,00:00:5e:00:53:98,,host-m,x")              # line 7: subnet the firewall does not have
    result = plan("kea_reservation", text)
    assert verdicts(result) == [(2, "same"), (3, "error"), (5, "change"), (6, "new"), (7, "error")]
    assert result.rows[1].error.model_dump() == {"code": "duplicate_key", "params": {"first": "2"}}
    assert result.rows[4].error.model_dump() == {"code": "subnet_unknown", "params": {"subnet": "203.0.113.0/24"}}
    assert result.counts == {"rows": 5, "new": 1, "change": 1, "same": 1, "error": 2} and result.batch is None and result.lines == []


def test_the_rows_of_the_batch_are_the_changed_and_new_ones_with_only_what_changes_and_the_lines_of_the_file():
    text = csv_text(KEA_HEAD,
                    f"192.0.2.0/24,192.0.2.50,{MAC1},,host-a,printer",                    # same: not in the batch
                    "192.0.2.0/24,192.0.2.51,,01:00:00:5E:00:53:22,host-b,changed",        # change: ip? no, same ip; description only
                    "192.0.2.0/24,192.0.2.71,00:00:5E:00:53:99,,host-n,new")
    result = plan("kea_reservation", text)
    assert result.counts == {"rows": 3, "new": 1, "change": 1, "same": 1, "error": 0} and result.can_preview is True and result.lines == [3, 4]
    batch = result.batch
    assert (batch.source, batch.label) == ("csv", "CSV kea_reservation")
    assert [(i.action, i.uuid, i.fields) for i in batch.items] == [
        ("set", RES2, {"description": "changed"}),
        ("add", None, {"subnet": SUB, "ip_address": "192.0.2.71", "hw_address": "00:00:5e:00:53:99", "hostname": "host-n", "description": "new"})]
    assert [(c.field, c.before, c.after) for c in result.rows[1].changes] == [("description", "-", "changed")]
    svc.validate_request(batch)         # what the batch routes accept


def test_the_key_of_each_kind():
    # Kea: subnet + MAC, else subnet + client id; the same MAC in another subnet is another object
    other = SUBNET_ROWS + [{"uuid": "cccccccc-0000-4000-8000-000000000002", "subnet": "198.51.100.0/24", "pools": ""}]
    result = plan("kea_reservation", csv_text(KEA_HEAD, f"198.51.100.0/24,198.51.100.5,{MAC1},,host-a,printer"), subnets=other)
    assert result.rows[0].verdict == "new"
    # dnsmasq: the MAC, else host + domain
    both = plan("dhcp_host", csv_text(HOST_HEAD, f"other,example.test,192.0.2.60,{MAC3.upper()},,,lab", "host-b,example.test,192.0.2.61,,,,", "host-b,other.test,192.0.2.62,,,,"))
    assert [(r.verdict, r.uuid) for r in both.rows] == [("change", HOST1), ("new", None), ("new", None)]
    # the name of an existing host without its MAC address is not "another host with that key": it is refused as a duplicate
    assert plan("dhcp_host", csv_text(HOST_HEAD, "host-a,example.test,192.0.2.61,,,,")).rows[0].error.code == "name_taken"
    assert [(c.field, c.after) for c in both.rows[0].changes] == [("host", "other")]
    # Unbound: host + domain + record type: an A and a TXT record of one name are two objects
    rr = plan("dns_host", csv_text(DNS_HEAD, "HOST-A,EXAMPLE.TEST,a,192.0.2.10,,,,,1,web server", "host-a,example.test,AAAA,2001:db8::1,,,,,,"))
    assert [(r.verdict, r.uuid) for r in rr.rows] == [("same", DNS1), ("new", None)]


def test_the_same_key_twice_in_a_file_and_a_subnet_the_firewall_does_not_have_are_row_problems():
    twice = plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.70,{MAC2},,h,d", f"192.0.2.0/24,192.0.2.71,{MAC2.upper()},,h2,d"))
    assert [(r.line, r.verdict) for r in twice.rows] == [(2, "new"), (3, "error")]
    assert (twice.rows[1].error.code, twice.rows[1].error.params) == ("duplicate_key", {"first": "2"}) and twice.batch is None
    unknown = plan("kea_reservation", csv_text(KEA_HEAD, f"198.51.100.0/24,198.51.100.5,{MAC2},,h,d")).rows[0]
    assert (unknown.verdict, unknown.error.code, unknown.error.params) == ("error", "subnet_unknown", {"subnet": "198.51.100.0/24"})


def test_a_kea_reservation_without_a_mac_address_is_found_by_its_client_id_and_a_mac_with_dashes_is_the_same_mac():
    by_client = plan("kea_reservation", csv_text(KEA_HEAD, "192.0.2.0/24,192.0.2.51,,01:00:00:5E:00:53:22,host-b,changed"))
    assert [(r.verdict, r.uuid) for r in by_client.rows] == [("change", RES2)]
    dashes = plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.50,{MAC1.upper().replace(':', '-')},,host-a,printer"))
    assert [(r.verdict, r.uuid) for r in dashes.rows] == [("same", RES1)]


def test_a_utf_16_file_with_a_byte_order_mark_is_read():
    text = csv_text(DNS_HEAD, "host-z,example.test,A,192.0.2.9,,,,,,Büro")
    for data in (codecs.BOM_UTF16_LE + text.encode("utf-16-le"), codecs.BOM_UTF16_BE + text.encode("utf-16-be")):
        result = plan("dns_host", data)
        assert result.encoding == "utf-16" and [(r.verdict, r.values["description"]) for r in result.rows] == [("new", "Büro")]


def test_a_mac_address_added_to_a_host_without_one_changes_that_host_and_a_second_entry_is_refused():
    rows = HOST_ROWS + [{"uuid": "eeeeeeee-0000-4000-8000-000000000002", "host": "host-d", "domain": "example.test", "ip": "192.0.2.61", "hwaddr": "", "client_id": "", "lease_time": "", "descr": ""}]
    # host-d has no MAC address on the firewall: the row with a MAC address is that host (a change), not a duplicate
    twin = plan("dhcp_host", csv_text(HOST_HEAD, f"host-d,example.test,192.0.2.61,{MAC2},,,"), rows=rows).rows[0]
    assert (twin.verdict, twin.uuid) == ("change", "eeeeeeee-0000-4000-8000-000000000002") and [(c.field, c.after) for c in twin.changes] == [("hwaddr", MAC2)]
    # the MAC address of host-a is changed in the file: that is "a new MAC address with the name of another host": refused, no duplicate
    renamed = plan("dhcp_host", csv_text(HOST_HEAD, f"host-a,example.test,192.0.2.60,{MAC2},,,lab"), rows=rows).rows[0]
    assert (renamed.verdict, renamed.error.code) == ("error", "name_taken")
    # the address of another host
    taken = plan("dhcp_host", csv_text(HOST_HEAD, f"host-n,example.test,192.0.2.60,{MAC2},,,"), rows=rows).rows[0]
    assert (taken.verdict, taken.error.code) == ("error", "ip_taken")
    taken_by_change = plan("dhcp_host", csv_text(HOST_HEAD, f"host-a,example.test,192.0.2.61,{MAC3},,,lab"), rows=rows).rows[0]
    assert (taken_by_change.verdict, taken_by_change.error.code) == ("error", "ip_taken")
    # a name the file uses twice; an address the file uses twice
    twice = plan("dhcp_host", csv_text(HOST_HEAD, f"host-n,example.test,192.0.2.70,{MAC2},,,", "host-n,example.test,192.0.2.71,00:00:5e:00:53:30,,,"), rows=rows)
    assert [(r.verdict, r.error and r.error.code, r.error and r.error.params) for r in twice.rows] == [("new", None, None), ("error", "name_twice", {"first": "2"})]
    same_ip = plan("dhcp_host", csv_text(HOST_HEAD, f"host-n,example.test,192.0.2.70,{MAC2},,,", "host-o,example.test,192.0.2.70,00:00:5e:00:53:30,,,"), rows=rows)
    assert same_ip.rows[1].error.code == "ip_twice"
    # a host that only repeats what the firewall holds is not refused, and a rename that is free is a change
    assert plan("dhcp_host", csv_text(HOST_HEAD, f"host-a,example.test,192.0.2.60,{MAC3},,,lab"), rows=rows).rows[0].verdict == "same"
    assert plan("dhcp_host", csv_text(HOST_HEAD, f"other,example.test,192.0.2.60,{MAC3},,,lab"), rows=rows).rows[0].verdict == "change"
    # two MAC-less hosts of one name on the firewall: not guessed between
    both = rows + [dict(rows[1], uuid="eeeeeeee-0000-4000-8000-000000000003")]
    assert plan("dhcp_host", csv_text(HOST_HEAD, f"host-d,example.test,192.0.2.61,{MAC2},,,"), rows=both).rows[0].error.code == "ambiguous_target"


def test_a_kea_reservation_with_an_address_that_another_reservation_holds_is_a_row_error():
    """Live 1.44 (LD-4): such a row was "new" and only the batch preview blocked it; a dnsmasq host gets `ip_taken` in the parse."""
    taken = plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.50,{MAC2},,host-n,"))
    assert (taken.rows[0].verdict, taken.rows[0].error.code) == ("error", "ip_taken") and taken.batch is None and taken.counts["error"] == 1
    moved = plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.51,{MAC1},,host-a,printer")).rows[0]
    assert (moved.verdict, moved.error.code) == ("error", "ip_taken"), "a change that moves a reservation onto the address of another one"
    # what the firewall holds already, a free address and the same address in another spelling are no problem
    assert plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.50,{MAC1},,host-a,printer")).rows[0].verdict == "same"
    assert plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.52,{MAC1},,host-a,printer")).rows[0].verdict == "change"
    assert plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.70,{MAC2},,host-n,")).rows[0].verdict == "new"
    twin = KEA_ROWS + [dict(KEA_ROWS[0], uuid="dddddddd-0000-4000-8000-000000000003", hw_address=MAC3, hostname="host-c")]       # the firewall holds .50 twice
    assert plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.50,{MAC1},,host-a,printer"), rows=twin).rows[0].verdict == "same", "a row that repeats what the firewall holds is left alone"
    v6 = [dict(KEA_ROWS[0], ip_address="2001:db8::5")]
    assert plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,2001:0db8:0:0:0:0:0:5,{MAC2},,host-n,"), rows=v6).rows[0].error.code == "ip_taken"


def test_hosts_that_share_a_name_on_the_firewall_are_left_alone_when_the_file_only_repeats_them_and_the_name_is_compared_without_case():
    twin = dict(HOST_ROWS[0], uuid="eeeeeeee-0000-4000-8000-000000000002", hwaddr=MAC2, ip="192.0.2.61")          # the firewall holds one name twice
    rows = HOST_ROWS + [twin]
    same = plan("dhcp_host", csv_text(HOST_HEAD, f"host-a,example.test,192.0.2.60,{MAC3},,,lab", f"host-a,example.test,192.0.2.61,{MAC2},,,lab"), rows=rows)
    assert [r.verdict for r in same.rows] == ["same", "same"]
    shouting = plan("dhcp_host", csv_text(HOST_HEAD, f"HOST-A,EXAMPLE.TEST,192.0.2.70,00:00:5e:00:53:30,,,"), rows=HOST_ROWS).rows[0]
    assert shouting.error.code == "name_taken"


def test_an_address_of_a_dnsmasq_host_in_another_spelling_or_in_a_list_is_the_same_address():
    """G4 fix (L-2): the addresses were compared as typed: "2001:DB8:0::1" passed as new next to "2001:db8::1"."""
    v6 = [dict(HOST_ROWS[0], ip="2001:db8::1")]
    assert plan("dhcp_host", csv_text(HOST_HEAD, f"host-n,example.test,2001:DB8:0:0::1,{MAC2},,,"), rows=v6).rows[0].error.code == "ip_taken"
    listed = [dict(HOST_ROWS[0], ip="192.0.2.60, 2001:db8::1")]
    assert plan("dhcp_host", csv_text(HOST_HEAD, f"host-n,example.test,2001:0db8::1,{MAC2},,,"), rows=listed).rows[0].error.code == "ip_taken", "one of several addresses of the entry"
    assert plan("dhcp_host", csv_text(HOST_HEAD, f"host-n,example.test,192.0.2.61,{MAC2},,,"), rows=listed).rows[0].verdict == "new"
    twice = plan("dhcp_host", csv_text(HOST_HEAD, f"host-n,example.test,2001:db8::5,{MAC2},,,", "host-o,example.test,2001:DB8:0::5,00:00:5e:00:53:30,,,"), rows=HOST_ROWS)
    assert [(r.verdict, r.error and r.error.code) for r in twice.rows] == [("new", None), ("error", "ip_twice")]
    same = plan("dhcp_host", csv_text(HOST_HEAD, f"host-a,example.test,2001:db8::1,{MAC3},,,lab"), rows=v6)
    assert same.rows[0].verdict == "same", "the entry that holds the address may repeat it in another spelling"


def test_a_check_box_value_of_the_firewall_in_another_spelling_is_the_same_value():
    rows = [dict(DNS_ROWS[0], enabled="yes")]
    assert plan("dns_host", csv_text(DNS_HEAD + ",enabled", "host-a,example.test,A,192.0.2.10,,,,,1,web server,1"), rows=rows).rows[0].verdict == "same"


def test_two_kea_subnets_with_one_network_are_not_guessed_between():
    other = SUBNET_ROWS + [{"uuid": "cccccccc-0000-4000-8000-000000000009", "subnet": "192.0.2.0/24", "pools": ""}]
    row = plan("kea_reservation", csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.70,{MAC2},,h,d"), subnets=other).rows[0]
    assert (row.verdict, row.error.code, row.error.params) == ("error", "subnet_ambiguous", {"subnet": "192.0.2.0/24"})


def test_an_object_the_firewall_names_with_a_uuid_the_batch_cannot_take_is_a_row_problem_not_a_crash():
    rows = [dict(HOST_ROWS[0], uuid="not-a-uuid")]
    row = plan("dhcp_host", csv_text(HOST_HEAD, f"host-a,example.test,192.0.2.60,{MAC3},,,changed"), rows=rows).rows[0]
    assert (row.verdict, row.error.code) == ("error", "target_invalid")


def test_the_enabled_column_of_an_unbound_override_is_exported_read_and_may_be_left_out():
    rows = [dict(DNS_ROWS[0], enabled="1"), dict(DNS_ROWS[1], enabled="0")]
    data = exported("dns_host", rows).decode("utf-8-sig")
    assert data.splitlines()[0].endswith(",enabled") and data.splitlines()[1].endswith(",1") and data.splitlines()[2].endswith(",0")
    assert [r.verdict for r in plan("dns_host", data, rows=rows).rows] == ["same", "same"]
    # a file of an older export has no such column: the setting of an existing object stays, a new one is not given a value
    old = plan("dns_host", csv_text(DNS_HEAD, "host-a,example.test,A,192.0.2.10,,,,,1,web server", "host-z,example.test,A,192.0.2.9,,,,,,"), rows=rows)
    assert [r.verdict for r in old.rows] == ["same", "new"] and "enabled" not in old.batch.items[0].fields
    switched = plan("dns_host", data.replace("web server,1", "web server,nein"), rows=rows)
    assert switched.rows[0].changes[0].field == "enabled" and switched.batch.items[0].fields == {"enabled": "0"}
    assert plan("dns_host", data.replace("web server,1", "web server,maybe"), rows=rows).rows[0].error.params == {"column": "enabled"}
    blank = plan("dns_host", data.replace("web server,1", "web server,"), rows=rows)
    assert blank.rows[0].verdict == "same"


def test_a_file_is_not_counted_beyond_the_row_limit():
    text = csv_text(DNS_HEAD, *[f"h{i},example.test,A,192.0.2.1,,,,,,"for i in range(150)])
    _, _, body = csvs.read_table(text, "dns_host")
    assert len(body) == csvs.CSV_MAX_ROWS + 1


def test_an_empty_cell_clears_a_text_but_an_empty_check_box_cell_leaves_the_setting_alone():
    result = plan("dns_host", csv_text(DNS_HEAD, "host-a,example.test,A,192.0.2.10,,,,,,"))
    assert result.rows[0].verdict == "change" and result.batch.items[0].fields == {"description": ""}


def test_the_search_rows_of_aliases_are_not_objects_of_the_file():
    rows = DNS_ROWS + [{"uuid": "ffffffff-0000-4000-8000-000000000001", "hostname": "host-b", "domain": "example.test", "rr": "A", "isAlias": True}]
    assert plan("dns_host", csv_text(DNS_HEAD, "host-b,example.test,A,192.0.2.20,,,,,,"), rows=rows).rows[0].verdict == "new"


def test_two_objects_with_one_key_on_the_firewall_are_not_guessed_between():
    rows = DNS_ROWS + [dict(DNS_ROWS[0], uuid="ffffffff-0000-4000-8000-000000000002")]
    row = plan("dns_host", csv_text(DNS_HEAD, "host-a,example.test,A,192.0.2.99,,,,,1,web server"), rows=rows).rows[0]
    assert (row.verdict, row.error.code) == ("error", "ambiguous_target")


@pytest.mark.parametrize("line,code,params", [
    ("192.0.2.0/24,192.0.2.70,not-a-mac,,h,d", "mac_invalid", {"column": "hw_address"}),
    (f"192.0.2.0/24,192.0.2.70,{MAC2},01:02,h,d", "mac_and_client_id", {}),
    ("192.0.2.0/24,192.0.2.70,,,h,d", "key_missing", {}),
    (f"192.0.2.0/24,,{MAC2},,h,d", "value_required", {"column": "ip_address"}),
    (f"192.0.2.0/24,999.1.1.1,{MAC2},,h,d", "ip_invalid", {"column": "ip_address"}),
    (f"nonsense,192.0.2.70,{MAC2},,h,d", "subnet_invalid", {}),
    (f"192.0.2.0/24,192.0.2.70,{MAC2},,h,{'d' * 256}", "field_invalid", {"column": "description"}),
    (f"192.0.2.0/24,192.0.2.70,{MAC2},,h,ab​cd", "hidden_character", {"column": "description"}),
    (f"192.0.2.0/24,192.0.2.70,{MAC2},,h", "columns_count", {"expected": "6", "found": "5"}),
])
def test_the_row_problems_name_the_line_the_code_and_the_column_never_the_value(line, code, params):
    row = plan("kea_reservation", csv_text(KEA_HEAD, line)).rows[0]
    assert row.line == 2 and row.verdict == "error" and (row.error.code, row.error.params) == (code, params)
    assert "ab​cd" not in row.model_dump_json() or code == "hidden_character"
    assert row.values == {}, "an error row echoes nothing of the file"


def test_the_row_problems_of_the_other_kinds():
    bad = plan("dns_host", csv_text(DNS_HEAD, "h,example.test,A,192.0.2.1,,,,abc,,", "h2,example.test,A b,192.0.2.1,,,,,,", "h3,example.test,A,192.0.2.1,,,,,maybe,", ",example.test,A,192.0.2.1,,,,,,"))
    assert [(r.error.code, r.error.params) for r in bad.rows] == [("field_invalid", {"column": "ttl"}), ("rr_invalid", {}), ("bool_invalid", {"column": "addptr"}), ("key_missing", {})]
    assert plan("dns_host", csv_text(DNS_HEAD, "h,example.test,A,192.0.2.1,,,,,yes,")).batch.items[0].fields["addptr"] == "1"
    assert plan("dns_host", csv_text(DNS_HEAD, "h,example.test,A,192.0.2.1,,,,,nein,")).batch.items[0].fields["addptr"] == "0"
    assert plan("dhcp_host", csv_text(HOST_HEAD, ",example.test,192.0.2.60,,,,")).rows[0].error.code == "key_missing"


@pytest.mark.parametrize("kind,head,line,code,params", [
    ("dns_host", DNS_HEAD, "h,example.test,A,198.18.30.610,,,,,,", "ip_invalid", {"column": "server"}),
    ("dns_host", DNS_HEAD, "h,example.test,QQ,192.0.2.1,,,,,,", "rr_invalid", {}),
    ("dns_host", DNS_HEAD, "h,example.test,SRV,192.0.2.1,,,,,,", "rr_invalid", {}),
    ("dns_host", DNS_HEAD, "h,example.test,A,2001:db8::1,,,,,,", "ip_family", {"column": "server", "record": "A"}),
    ("dns_host", DNS_HEAD, "h,example.test,AAAA,192.0.2.1,,,,,,", "ip_family", {"column": "server", "record": "AAAA"}),
    ("dhcp_host", HOST_HEAD, "h,example.test,198.18.30.610,,,,", "ip_invalid", {"column": "ip"}),
    ("dhcp_host", HOST_HEAD, 'h,example.test,"192.0.2.61,not-an-ip",,,,', "ip_invalid", {"column": "ip"}),
])
def test_a_host_override_and_a_dnsmasq_host_take_real_addresses_and_known_record_types_only(kind, head, line, code, params):
    """1.46 (H2): `198.18.30.610` and the type `QQ` passed the check and were refused only when the batch ran (or, for a wrong family, written)."""
    row = plan(kind, csv_text(head, line)).rows[0]
    assert (row.verdict, row.error.code, row.error.params) == ("error", code, params)


def test_the_four_record_types_and_both_families_are_taken_and_a_dnsmasq_host_may_list_several_addresses():
    for line in ("h,example.test,A,192.0.2.1,,,,,,", "h,example.test,AAAA,2001:db8::1,,,,,,", "h,example.test,aaaa,2001:db8::1,,,,,,", "h,example.test,TXT,,,,hello,,,",
                 "h,example.test,MX,,mail.example.test,10,,,,"):
        assert plan("dns_host", csv_text(DNS_HEAD, line)).rows[0].verdict == "new", line
    row = plan("dhcp_host", csv_text(HOST_HEAD, 'h,example.test,"192.0.2.61,2001:db8::61",,,,')).rows[0]
    assert row.verdict == "new", row.error


def test_a_row_starting_on_a_line_after_a_cell_that_spans_lines_is_counted_from_the_start_of_the_row():
    text = 'subnet,ip_address,hw_address,client_id,hostname,description\r\n192.0.2.0/24,192.0.2.70,00:00:5e:00:53:30,,h,"two\r\nlines"\r\n192.0.2.0/24,192.0.2.71,00:00:5e:00:53:31,,h2,ok\r\n'
    result = plan("kea_reservation", text)
    assert [(r.line, r.verdict) for r in result.rows] == [(2, "error"), (4, "new")]
    assert result.rows[0].error.code == "hidden_character"


def test_nothing_is_ever_deleted_by_an_import():
    result = plan("kea_reservation", csv_text(KEA_HEAD, "192.0.2.0/24,192.0.2.71,00:00:5e:00:53:99,,host-n,new"))
    assert {i.action for i in result.batch.items} == {"add"} and result.counts["rows"] == 1      # the two reservations that are not in the file: untouched
    assert "del" not in json.dumps(result.batch.model_dump())


def test_the_export_holds_at_most_the_limit_of_rows():
    rows = [{"hostname": f"h{i}", "domain": "example.test", "rr": "A", "server": "192.0.2.1"} for i in range(csvs.EXPORT_MAX_ROWS + 3)]
    text = csvs.write_csv("dns_host", rows).decode("utf-8-sig")
    assert len(text.splitlines()) == csvs.EXPORT_MAX_ROWS + 1


def test_a_formula_character_behind_blanks_is_a_formula_too_and_is_refused():
    result = plan("dns_host", csv_text(DNS_HEAD, "host-n,example.test,A,  =1+1,,,,,,"))
    assert [(r.verdict, r.error.code) for r in result.rows] == [("error", "formula")]


# ── routes: export ────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _world(client, respx_mock, name):
    host_id, fw = await _env(client, respx_mock, name)
    fw.seed("kea_subnet", SUB, subnet="192.0.2.0/24", pools="192.0.2.100-192.0.2.150")
    fw.seed("kea_reservation", RES1, subnet=SUB, ip_address="192.0.2.50", hw_address=MAC1, client_id="", hostname="host-a", description="printer")
    fw.seed("kea_reservation", RES2, subnet=SUB, ip_address="192.0.2.51", hw_address="", client_id="01:00:00:5e:00:53:22", hostname="host-b", description="=1+1")
    fw.seed("dns_host", DNS1, hostname="host-a", domain="example.test", rr="A", server="192.0.2.10", enabled="1", addptr="1", description="web server")
    fw.seed("dhcp_host", HOST1, host="host-c", domain="example.test", ip="192.0.2.60", hwaddr=MAC3, client_id="", lease_time="", descr="lab")
    return host_id, fw


@pytest.mark.asyncio
async def test_the_export_is_a_file_with_the_columns_the_formula_protected_and_audited_without_content(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-csv1")
    resp = await client.get(f"/api/hosts/{host_id}/csv/kea_reservation")
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("text/csv") and "no-store" in resp.headers["cache-control"]
    assert resp.headers["content-disposition"] == 'attachment; filename="fw-csv1-kea_reservation.csv"'
    text = resp.content.decode("utf-8-sig")
    assert text.splitlines() == [KEA_HEAD, f"192.0.2.0/24,192.0.2.50,{MAC1},,host-a,printer", "192.0.2.0/24,192.0.2.51,,01:00:00:5e:00:53:22,host-b,'=1+1"]
    (event,) = await _dhcp_events()
    assert (event.action, event.host_id, event.details) == ("csv.export", host_id, {"rows": 2, "services": ["kea"], "list": "kea_reservation"})
    assert MAC1 not in str(event.__dict__) and "host-a" not in str(event.__dict__)


@pytest.mark.asyncio
async def test_a_longer_list_is_cut_at_the_limit_and_says_so_in_a_header(client, respx_mock, monkeypatch):
    monkeypatch.setattr(csvs, "EXPORT_MAX_ROWS", 1)
    host_id, fw = await _world(client, respx_mock, "fw-csv-cut")
    fw.seed("dns_host", DNS2, hostname="host-z", domain="example.test", rr="A", server="192.0.2.11", enabled="1", addptr="1", description="")
    resp = await client.get(f"/api/hosts/{host_id}/csv/dns_host")
    assert resp.status_code == 200 and resp.headers.get("x-opnexus-truncated") == "1"
    assert len(resp.content.decode("utf-8-sig").splitlines()) == 2
    (event,) = await _dhcp_events()
    assert event.details == {"rows": 1, "list": "dns_host"}


@pytest.mark.asyncio
async def test_each_export_has_its_service_in_the_audit_and_an_unbound_export_is_audited_without_one(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-csv2")
    for kind in ("dhcp_host", "dns_host"):
        dhcp_leases._last_read.clear()
        assert (await client.get(f"/api/hosts/{host_id}/csv/{kind}")).status_code == 200
    assert [(e.action, e.details) for e in await _dhcp_events()] == [("csv.export", {"rows": 1, "services": ["dnsmasq"], "list": "dhcp_host"}), ("csv.export", {"rows": 1, "list": "dns_host"})]


@pytest.mark.asyncio
@pytest.mark.parametrize("name,filename", [("Łódź", "d-dns_host.csv"), ("фаервол", "firewall-dns_host.csv"), ("Büro Köln 1", "B-ro-K-ln-1-dns_host.csv")])
async def test_a_firewall_name_outside_latin_1_does_not_make_the_download_fail(client, respx_mock, name, filename):
    host_id, _ = await _world(client, respx_mock, name)
    resp = await client.get(f"/api/hosts/{host_id}/csv/dns_host")
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-disposition"] == f'attachment; filename="{filename}"'


@pytest.mark.asyncio
async def test_a_view_is_audited_only_when_the_file_was_built(client, respx_mock, monkeypatch):
    host_id, _ = await _world(client, respx_mock, "fw-csv-fail")

    def broken(kind, rows):
        raise RuntimeError("no file")
    monkeypatch.setattr(csvs, "write_csv", broken)
    with pytest.raises(RuntimeError):
        await client.get(f"/api/hosts/{host_id}/csv/kea_reservation")
    assert await _dhcp_events() == [], "nobody was shown anything"


@pytest.mark.asyncio
async def test_each_list_has_its_own_throttle_slot_and_a_file_that_cannot_be_read_uses_the_slot_of_the_parse(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-csv-slots")
    for kind in ("dns_host", "kea_reservation", "dhcp_host"):
        assert (await client.get(f"/api/hosts/{host_id}/csv/{kind}")).status_code == 200, kind
    assert (await client.get(f"/api/hosts/{host_id}/csv/dns_host")).status_code == 429
    assert (await _parse(client, host_id, "dns_host", b"")).status_code == 422
    again = await _parse(client, host_id, "dns_host", b"")
    assert again.status_code == 429 and again.json()["detail"]["code"] == "CSV_THROTTLED"


@pytest.mark.asyncio
async def test_the_export_of_devices_needs_hosts_leases_the_unbound_export_only_hosts_read(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-csv3")
    reader = await _viewer(client, ["hosts.read"], "Csvreader")
    try:
        for kind in ("kea_reservation", "dhcp_host", "isc_staticmap"):
            denied = await reader.get(f"/api/hosts/{host_id}/csv/{kind}")
            assert denied.status_code == 403 and denied.json()["detail"]["code"] == "PERMISSION_MISSING" and denied.json()["detail"]["params"]["permission"] == "hosts.leases", kind
        allowed = await reader.get(f"/api/hosts/{host_id}/csv/dns_host")
        assert allowed.status_code == 200 and "host-a,example.test,A" in allowed.text
    finally:
        await reader.aclose()
    nothing = await _viewer(client, ["policy.read"], "Csvnothing")
    try:
        assert (await nothing.get(f"/api/hosts/{host_id}/csv/dns_host")).status_code == 403
    finally:
        await nothing.aclose()
    assert [e.action for e in await _dhcp_events()] == ["csv.export"], "only the export that was made is in the audit; the refused ones are not"


@pytest.mark.asyncio
async def test_the_export_is_throttled_per_account_and_no_device_data_reaches_the_log(client, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    host_id, _ = await _world(client, respx_mock, "fw-csv4")
    assert (await client.get(f"/api/hosts/{host_id}/csv/dhcp_host")).status_code == 200
    again = await client.get(f"/api/hosts/{host_id}/csv/dhcp_host")
    assert again.status_code == 429 and again.json()["detail"]["code"] == "CSV_THROTTLED" and again.json()["detail"]["params"]["wait"] >= 1
    logged = "\n".join(r.getMessage() for r in caplog.records if "http://test/" not in r.getMessage())
    stored = await _everything_stored()
    for marker in (MAC3, "host-c"):
        assert marker not in logged and marker not in stored


@pytest.mark.asyncio
async def test_an_unknown_firewall_and_an_unreadable_one_are_answered(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-csv5")
    assert (await client.get("/api/hosts/00000000-0000-4000-8000-0000000000ff/csv/dns_host")).status_code == 404
    fw.hooks.append(lambda _fw, action, kind, uuid, payload: httpx.Response(500, json={"status": "error"}) if (action, kind) == ("search", "dns_host") else None)
    broken = await client.get(f"/api/hosts/{host_id}/csv/dns_host")
    assert broken.status_code == 502 and broken.json()["detail"]["code"] == "HOST_REQUEST_FAILED"
    assert await _dhcp_events() == [], "nothing was shown: nothing is audited"


@pytest.mark.asyncio
async def test_the_isc_export_lists_the_assignments_and_is_audited_with_the_service(client, respx_mock, monkeypatch):
    from app.schemas.dhcp import IscConfig, IscInterface, IscStaticMap
    host_id, _ = await _world(client, respx_mock, "fw-csv6")
    smap = IscStaticMap(mac=MAC2, ipaddr="192.0.2.80", hostname="printer-1", description="=cmd", own_dns=False)
    config = IscConfig(interfaces=[IscInterface(if_="lan", enabled=True, range_from="", range_to="", default_lease=None, max_lease=None, domain="", dns_servers=[], gateway="",
                                                staticmaps=[smap])])

    async def live(host, *, account=None):
        return config, "ok"

    monkeypatch.setattr("app.services.isc_source.live", live)
    resp = await client.get(f"/api/hosts/{host_id}/csv/isc_staticmap")
    assert resp.status_code == 200 and resp.content.decode("utf-8-sig").splitlines() == ["interface,mac,ipaddr,hostname,descr", f"lan,{MAC2},192.0.2.80,printer-1,'=cmd"]
    (event,) = await _dhcp_events()
    assert event.details == {"rows": 1, "services": ["isc"], "list": "isc_staticmap"}

    async def none(host, *, account=None):
        return None, "unavailable"

    monkeypatch.setattr("app.services.isc_source.live", none)
    dhcp_leases._last_read.clear()
    gone = await client.get(f"/api/hosts/{host_id}/csv/isc_staticmap")
    assert gone.status_code == 409 and gone.json()["detail"] == {"code": "CSV_SOURCE_UNAVAILABLE", "params": {"reason": "unavailable"}}


def test_the_mcp_tool_refuses_every_csv_path():
    from app.routers.mcp import refused
    for path in ("/api/hosts/00000000-0000-4000-8000-000000000001/csv/kea_reservation", "/api/hosts/00000000-0000-4000-8000-000000000001/csv/dns_host",
                 "/api/hosts/00000000-0000-4000-8000-000000000001/csv/dns_host/parse"):
        assert refused(path), path


# ── routes: parse ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _parse(client, host_id, kind, content, raw=False, **kw):
    body = {"content_b64": content if raw else b64(content)}
    return await client.post(f"/api/hosts/{host_id}/csv/{kind}/parse", json=body, **kw)


@pytest.mark.asyncio
async def test_parse_answers_the_rows_reads_the_firewall_and_writes_nothing(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-csv7")
    text = csv_text(KEA_HEAD, f"192.0.2.0/24,192.0.2.50,{MAC1},,host-a,printer", "192.0.2.0/24,192.0.2.71,00:00:5e:00:53:99,,host-n,new")
    resp = await _parse(client, host_id, "kea_reservation", codecs.BOM_UTF8 + text.encode())
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["counts"] == {"rows": 2, "new": 1, "change": 0, "same": 1, "error": 0} and body["lines"] == [3] and body["can_preview"] is True
    assert body["batch"]["source"] == "csv" and body["batch"]["items"][0]["fields"]["subnet"] == SUB
    assert fw.writes == [] and fw.backups == 0 and fw.reconfigured == [], "a parse only reads"
    assert {a for a, *_ in fw.log} == {"search"}


@pytest.mark.asyncio
async def test_parse_needs_hosts_prepare_and_hosts_read_and_refuses_the_isc_list_and_unknown_kinds(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-csv8")
    good = csv_text(DNS_HEAD, "host-z,example.test,A,192.0.2.9,,,,,,")
    no_read = await _viewer(client, ["hosts.prepare"], "Prepareonly")
    reader = await _viewer(client, ["hosts.read"], "Readonlyp")
    try:
        denied = await _parse(no_read, host_id, "dns_host", good)
        assert denied.status_code == 403 and denied.json()["detail"]["params"]["permission"] == "hosts.read", "the answer holds current values: hosts.read in the handler"
        assert (await _parse(reader, host_id, "dns_host", good)).status_code == 403, "the route table: hosts.prepare"
    finally:
        await no_read.aclose()
        await reader.aclose()
    assert fw.log == [] and await _dhcp_events() == []
    for kind, reason in (("isc_staticmap", "export_only"), ("vlan", "kind")):
        resp = await _parse(client, host_id, kind, good)
        assert resp.status_code == 422 and resp.json()["detail"] == {"code": "CSV_INVALID", "params": {"reason": reason}}


@pytest.mark.asyncio
async def test_a_file_that_cannot_be_read_costs_the_firewall_nothing(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-csv9")
    for content, reason in ((b"x" * (CSV_MAX_BYTES + 1), "too_large"), (b"a,b\r\n1,2\r\n", "header"), (b"\x00\x01\x02", "encoding"), (_many(101), "too_many_rows"), (b"", "empty")):
        dhcp_leases._last_read.clear()
        resp = await _parse(client, host_id, "kea_reservation", content)
        assert resp.status_code == 422 and resp.json()["detail"]["params"]["reason"] == reason, (reason, resp.text)
    bad = await _parse(client, host_id, "dns_host", "dGV*zdA==", raw=True)        # the text of a real file with one wrong character: not silently repaired
    assert bad.status_code == 422 and bad.json()["detail"]["params"]["reason"] == "encoding"
    assert (await client.post(f"/api/hosts/{host_id}/csv/dns_host/parse", json={"content_b64": "A" * 400_000})).status_code == 422       # over the size of the field itself
    assert fw.log == [], "no read of the firewall for any of them"


@pytest.mark.asyncio
async def test_parse_is_throttled_per_account(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-csv10")
    good = csv_text(DNS_HEAD, "host-z,example.test,A,192.0.2.9,,,,,,")
    assert (await _parse(client, host_id, "dns_host", good)).status_code == 200
    again = await _parse(client, host_id, "dns_host", good)
    assert again.status_code == 429 and again.json()["detail"]["code"] == "CSV_THROTTLED"


@pytest.mark.asyncio
async def test_parse_of_a_file_with_an_error_offers_no_batch_but_names_every_line(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-csv11")
    text = csv_text(DNS_HEAD, "host-z,example.test,A,192.0.2.9,,,,,,fine", "host-y,example.test,A,192.0.2.8,,,,,,=1+1", "host-x,example.test,A,192.0.2.7,,,,,,fine")
    body = (await _parse(client, host_id, "dns_host", text)).json()
    assert body["batch"] is None and body["can_preview"] is False and [(r["line"], r["verdict"]) for r in body["rows"]] == [(2, "new"), (3, "error"), (4, "new")]
    assert body["rows"][1]["error"] == {"code": "formula", "params": {"column": "description"}}


# ── the way through the batch change: no second write path ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_export_edit_import_goes_through_the_batch_preview_and_execute_and_nothing_is_deleted(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-csv12")
    exported_text = (await client.get(f"/api/hosts/{host_id}/csv/dhcp_host")).content.decode("utf-8-sig")
    assert (await _parse(client, host_id, "dhcp_host", exported_text)).json()["counts"]["same"] == 1, "the round trip is all the same"
    dhcp_leases._last_read.clear()
    edited = exported_text + f"host-new,example.test,192.0.2.61,00:00:5e:00:53:55,,,new one\r\n"
    edited = edited.replace("192.0.2.60", "192.0.2.62")
    parsed = (await _parse(client, host_id, "dhcp_host", edited)).json()
    assert parsed["counts"] == {"rows": 2, "new": 1, "change": 1, "same": 0, "error": 0} and parsed["lines"] == [2, 3]
    batch = parsed["batch"]
    plan = await _plan(client, host_id, batch["items"], source="csv", label=batch["label"])
    assert [r["verdict"] for r in plan["rows"]] == ["change", "new"] and plan["can_execute"] is True
    resp = await _run(client, host_id, batch["items"], plan["token"], source="csv", label=batch["label"])
    assert resp.status_code == 200 and resp.json()["status"] == "applied", resp.text
    assert [(a, k) for a, k, *_ in fw.writes] == [("set", "dhcp_host"), ("add", "dhcp_host")], "no delete, and the unchanged object was not written"
    assert fw.backups == 1 and fw.reconfigured == ["dnsmasq"]
    assert {v["ip"] for v in fw.state["dhcp_host"].values()} == {"192.0.2.62", "192.0.2.61"}
    (batch_event, *_) = await _events(host_id)
    assert batch_event.details["source"] == "csv"
    # after the import the file is all "same" again
    dhcp_leases._last_read.clear()
    assert (await _parse(client, host_id, "dhcp_host", edited)).json()["counts"]["same"] == 2


@pytest.mark.asyncio
async def test_a_row_the_firewall_refuses_takes_the_whole_import_back(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-csv13")
    text = csv_text(KEA_HEAD, "192.0.2.0/24,192.0.2.71,00:00:5e:00:53:98,,host-n,one", "192.0.2.0/24,192.0.2.72,00:00:5e:00:53:99,,host-m,two",
                    "192.0.2.0/24,192.0.2.51,,01:00:00:5e:00:53:22,host-b,changed")
    # the change of line 4 is a CHANGE of a value that starts with a formula character ("=1+1" -> "changed"): fine, it is not a new formula
    parsed = (await _parse(client, host_id, "kea_reservation", text)).json()
    assert parsed["counts"]["error"] == 0, parsed
    items = parsed["batch"]["items"]
    plan = await _plan(client, host_id, items, source="csv")
    fw.hooks.append(refuse("kea_reservation", "add", field="hostname", value="host-m"))
    state_before = json.dumps(fw.state["kea_reservation"], sort_keys=True)
    resp = await _run(client, host_id, items, plan["token"], source="csv")
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK"
    assert json.dumps(fw.state["kea_reservation"], sort_keys=True) == state_before, "the configuration is as it was"
    assert fw.reconfigured == []


@pytest.mark.asyncio
async def test_the_csv_routes_add_no_write_route_and_the_register_is_unchanged():
    from app.services import approval_registry
    assert len(approval_registry.ROUTES) >= 48      # the register grows with other packages; no route of THIS feature is in it (per-key checks)
    assert not any("/csv/" in route.path for route in approval_registry.ROUTES), "the parse reads; the batch execute is the write path"
