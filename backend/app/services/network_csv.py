"""CSV export and import of reservations and host overrides (1.44 Phase 2, P2-19; design: docs/PLAN-1.44-PHASE2-DNS-DHCP.md P2-19, P7).

Export: one file per kind with fixed columns (UTF-8 with a byte order mark so Excel reads umlauts, comma, CRLF). A cell that starts with a formula
character (= + - @, tab, CR) is protected with a leading apostrophe (CSV injection: a spreadsheet would run it).

Import is a PARSE: the file becomes the rows of a batch change (``NetworkBatchRequest``, source "csv") with a verdict per line (new / change / same /
error) and the line number of every problem. Nothing is written here and the firewall is only READ (the search of the kind): the batch routes of
P2-06 check and execute the rows (approval, one backup, compensation, audit) - this is no second write path. The firewall's own CSV upload is NOT used
(plan P6: it saves the valid rows and drops the others, without a preview).

Rules:
* encoding: UTF-8 (a byte order mark is removed BEFORE anything is read), UTF-16 with a BOM, else Windows-1252 (what Excel writes in a German
  installation); anything else, or a NUL, is refused. The delimiter is the one under which the header has the columns of the kind (comma, semicolon, tab).
* limits: 256 KiB, 100 data rows (the batch's own limit), the columns of the kind exactly (any order, no extras, no duplicates).
* nothing is deleted: a line that is missing from the file leaves its object alone.
* a cell whose first character (after blanks, and NFKC-normalised: a fullwidth = is a =) is a formula character is refused, unless it is exactly the
  value the object holds already (the round trip of an export: the apostrophe is taken off and the value is the same). A tab or CR at the start is
  always refused; so is any leading white space other than a plain blank, and any control or invisible character anywhere in the RAW cell.
* an unchanged export read back gives "same" for every row: the values of the firewall are compared in the form the export wrote (cleaned of control
  characters, cut at 255), never in their raw form.
* nothing from a cell ever reaches a log or an audit entry; errors name the line, the column and a code, never the value.
"""
import codecs
import csv
import io
import ipaddress
import itertools
import re
import unicodedata
from dataclasses import dataclass

from fastapi import HTTPException

from app.errors import ErrorCode, api_error
from app.schemas.network_batch import NetworkBatchItem, NetworkBatchRequest
from app.schemas.network_csv import CSV_MAX_BYTES, CSV_MAX_ROWS, CsvChange, CsvParseResult, CsvRow, CsvRowError
from app.services import network_batch_service, network_change_service as ncs
from app.services.text_clean import has_hidden, text_clean

# Importable kinds (the batch kinds) and the export-only ISC list. The names are those of the network change kinds.
IMPORT_KINDS = ("kea_reservation", "dhcp_host", "dns_host")
EXPORT_KINDS = IMPORT_KINDS + ("isc_staticmap",)
COLUMNS: dict[str, tuple[str, ...]] = {
    "kea_reservation": ("subnet", "ip_address", "hw_address", "client_id", "hostname", "description"),
    "dhcp_host": ("host", "domain", "ip", "hwaddr", "client_id", "lease_time", "descr"),
    "dns_host": ("hostname", "domain", "rr", "server", "mx", "mxprio", "txtdata", "ttl", "addptr", "description", "enabled"),
    "isc_staticmap": ("interface", "mac", "ipaddr", "hostname", "descr"),
}
# Kinds whose export carries MAC addresses and names of devices (personal data: `hosts.leases`, audited).
PERSONAL_KINDS = frozenset({"kea_reservation", "dhcp_host", "isc_staticmap"})
SERVICE_OF = {"kea_reservation": "kea", "dhcp_host": "dnsmasq", "isc_staticmap": "isc"}
MAC_COLUMNS = {"hw_address", "hwaddr"}
LOWER_COLUMNS = MAC_COLUMNS | {"client_id"}
DANGEROUS = "=+-@\t\r"
EXPORT_MAX_ROWS = 5000
DELIMITERS = (",", ";", "\t")
# Columns a file may leave out (an older export has none of them): the setting of an existing object stays as it is.
OPTIONAL = {"dns_host": ("enabled",)}
BOOL_COLUMNS = ("addptr", "enabled")
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}\Z")
# The record types of a host override: opnsense/core src/opnsense/mvc/app/models/OPNsense/Unbound/Unbound.xml, `host/rr` OptionValues (A, AAAA, MX, TXT). The
# `server` of an override is a NetworkField without a netmask (`NetMaskAllowed` N); the `ip` of a dnsmasq host (Dnsmasq.xml, `hosts/ip`) is one too, as a list.
RR_TYPES = ("A", "AAAA", "MX", "TXT")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
NEWLINES = re.compile(r"\r\n|\r|\n")
TRUE, FALSE = {"1", "true", "yes", "ja", "y"}, {"0", "false", "no", "nein", "n"}
LABEL = "CSV {kind}"


class CsvInvalid(Exception):
    """The file as a whole cannot be read (422 CSV_INVALID, ``reason`` is a code the interface translates)."""

    def __init__(self, reason: str, **params):
        super().__init__(reason)
        self.reason, self.params = reason, params

    def http(self):
        return api_error(422, ErrorCode.CSV_INVALID, reason=self.reason, **self.params)


# ── Export ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def export_cell(value) -> str:
    """The text of a cell: cleaned of control and invisible characters, and protected with an apostrophe when a spreadsheet would take it for a formula."""
    text = text_clean(value if isinstance(value, str) else ("" if value is None else str(value)), 255)
    return "'" + text if text and text[0] in DANGEROUS else text


def write_csv(kind: str, rows: list[dict]) -> bytes:
    """The file: header, one line per row, in the columns of the kind. UTF-8 with a BOM (Excel), comma, CRLF."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(COLUMNS[kind])
    for row in rows[:EXPORT_MAX_ROWS]:
        writer.writerow([export_cell(row.get(column, "")) for column in COLUMNS[kind]])
    return codecs.BOM_UTF8 + buffer.getvalue().encode("utf-8")


# ── Reading the file ────────────────────────────────────────────────────────────────────────────────────────────────────────────

def decode(data: bytes) -> tuple[str, str]:
    """(text, encoding) of the file; the byte order mark is gone. Raises CsvInvalid."""
    if len(data) > CSV_MAX_BYTES:
        raise CsvInvalid("too_large", limit=str(CSV_MAX_BYTES // 1024))
    try:
        if data.startswith(codecs.BOM_UTF8):
            text, encoding = data[len(codecs.BOM_UTF8):].decode("utf-8"), "utf-8-bom"
        elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            text, encoding = data.decode("utf-16"), "utf-16"
        else:
            try:
                text, encoding = data.decode("utf-8"), "utf-8"
            except UnicodeDecodeError:
                text, encoding = data.decode("cp1252"), "cp1252"      # undefined bytes of the code page raise and are refused
    except UnicodeDecodeError:
        raise CsvInvalid("encoding") from None
    if "\x00" in text:
        raise CsvInvalid("encoding")                                    # UTF-16 without a BOM, UTF-32, a binary file
    return text.lstrip("﻿"), encoding


def _names(record: list[str]) -> list[str]:
    return [cell.strip().lstrip("﻿").lower() for cell in record]


def _records(text: str, delimiter: str):
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    try:
        for record in reader:
            if not any(cell.strip() for cell in record):
                continue                                                # a blank line (or a line of delimiters only)
            inner = sum(len(NEWLINES.findall(cell)) for cell in record)   # a quoted cell that spans lines: the record starts above where it ends
            yield reader.line_num - inner, record
    except csv.Error:
        raise CsvInvalid("syntax") from None


def read_table(text: str, kind: str) -> tuple[str, list[str], list[tuple[int, list[str]]]]:
    """(delimiter, columns, [(line, cells)]) - the columns as the header names them, the DATA rows after it. The delimiter is the one under which the
    header has exactly the columns of the kind."""
    wanted = list(COLUMNS[kind])
    best: tuple[int, str, list[str]] | None = None
    for delimiter in DELIMITERS:
        first = next(_records(text, delimiter), None)
        if first is None:
            raise CsvInvalid("empty")
        names = _names(first[1])
        if sorted(names) == sorted(wanted) or sorted(names) == sorted(c for c in wanted if c not in OPTIONAL.get(kind, ())):
            # one more row than the limit is enough for the verdict "too many": a file of a hundred thousand lines is not counted to its end
            return delimiter, names, list(itertools.islice(_records(text, delimiter), 1, CSV_MAX_ROWS + 2))
        score = len(set(names) & set(wanted))
        if best is None or score > best[0]:
            best = (score, delimiter, names)
    names = best[2] if best else []
    missing = [c for c in wanted if c not in names and c not in OPTIONAL.get(kind, ())]
    extra = [c for c in names if c not in wanted]
    duplicate = sorted({c for c in names if names.count(c) > 1})
    named = {"missing": ", ".join(missing)[:200], "unknown": ", ".join(extra)[:200], "duplicate": ", ".join(duplicate)[:200]}
    raise CsvInvalid("header", **{k: v for k, v in named.items() if v})        # a part with nothing to say is left out of the text


# ── The rows of the file against the firewall ─────────────────────────────────────────────────────────────────────────────────

class RowError(Exception):
    def __init__(self, code: str, **params):
        super().__init__(code)
        self.code, self.params = code, {k: str(v)[:80] for k, v in params.items()}


def _s(value) -> str:
    """A value of a search row as text (a select answer: the selected options)."""
    if value is None:
        return ""
    if isinstance(value, dict):
        return ",".join(k for k, o in value.items() if isinstance(o, dict) and o.get("selected") and k != "")
    return str(value).strip()


def _mac(value: str) -> str:
    return value.strip().lower().replace("-", ":")


def _norm(column: str, value: str) -> str:
    """The form two values are compared in (not the form that is sent)."""
    value = value.strip()
    if column in MAC_COLUMNS:
        return _mac(value)
    if column == "client_id":
        return value.lower()
    if column == "rr":
        return value.upper()
    if column in BOOL_COLUMNS:
        low = value.lower()
        return "1" if low in TRUE else "0" if low in FALSE else value
    return value


def _cidr(value: str) -> str | None:
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        return None


def existing_rows(kind: str, rows: list[dict], subnet_rows: list[dict]) -> list[dict]:
    """The objects of the firewall as the columns of the kind (plus ``_uuid``, and for a reservation ``_subnet`` = the subnet's uuid)."""
    cidr_of: dict[str, str] = {}
    for sub in subnet_rows:
        if sub.get("uuid"):
            cidr_of[str(sub["uuid"])] = _s(sub.get("subnet"))
    out = []
    for row in rows:
        if not isinstance(row, dict) or row.get("isAlias") in (True, 1, "1"):
            continue
        entry = {column: text_clean(_s(row.get(column)), 255) for column in COLUMNS[kind]}      # the form the export wrote: a file read back is the same
        entry["_uuid"] = _s(row.get("uuid"))
        if kind == "kea_reservation":
            entry["_subnet"] = _s(row.get("subnet"))
            entry["subnet"] = cidr_of.get(entry["_subnet"]) or _s(row.get("%subnet")) or entry["_subnet"]
        for column in MAC_COLUMNS & set(entry):
            entry[column] = _mac(entry[column])
        out.append(entry)
    return out


def _key(kind: str, values: dict[str, str], subnet_uuid: str | None) -> tuple | None:
    if kind == "kea_reservation":
        if values["hw_address"]:
            return (subnet_uuid, "mac", _mac(values["hw_address"]))
        return (subnet_uuid, "cid", values["client_id"].lower()) if values["client_id"] else None
    if kind == "dhcp_host":
        if values["hwaddr"]:
            return ("hw", _mac(values["hwaddr"]))
        return ("host", values["host"].lower(), values["domain"].lower()) if values["host"] else None
    if not (values["hostname"] and values["domain"] and values["rr"]):
        return None
    return (values["hostname"].lower(), values["domain"].lower(), values["rr"].upper())


def _ip_text(value: str) -> str | None:
    """An address in one spelling (None for none or no address), so that two spellings of one address meet."""
    try:
        return str(ipaddress.ip_address(value.strip())) if value and value.strip() else None
    except ValueError:
        return None


def _key_columns(kind: str, values: dict[str, str]) -> set[str]:
    if kind == "kea_reservation":
        return {"subnet", "hw_address" if values["hw_address"] else "client_id"}
    if kind == "dhcp_host":
        return {"hwaddr"} if values["hwaddr"] else {"host", "domain"}
    return {"hostname", "domain", "rr"}


def _label(kind: str, values: dict[str, str]) -> str:
    if kind == "kea_reservation":
        return values["ip_address"] or values["hw_address"] or values["client_id"]
    if kind == "dhcp_host":
        return values["host"] or values["ip"] or values["hwaddr"]
    return ".".join(p for p in (values["hostname"], values["domain"]) if p) + (f" {values['rr']}" if values["rr"] else "")


@dataclass
class Planned:
    row: CsvRow
    item: NetworkBatchItem | None = None


def _plan_row(kind: str, line: int, cells: list[str], columns: list[str], index: dict[tuple, list[dict]], subnet_uuid_of: dict[str, list[str]],
              seen: dict[tuple, int], names: dict[tuple, list[dict]], addresses: dict[str, list[dict]]) -> Planned:
    """One data row of the file: its verdict and, for a new or changed one, the batch row. A problem is a RowError (the first one found)."""
    shown: dict[str, str] = {}
    try:
        if len(cells) != len(columns):
            raise RowError("columns_count", expected=len(columns), found=len(cells))
        raw: dict[str, str] = dict(zip(columns, cells))
        values: dict[str, str] = {}
        flagged: dict[str, str] = {}          # column -> the value of a cell that starts with a formula character (apostrophe taken off)
        for column in COLUMNS[kind]:
            cell = raw.get(column, "")            # a column the file may leave out is empty
            # The apostrophe an export puts in front of a formula character is taken off; every other apostrophe is part of the value.
            if len(cell) > 1 and cell[0] == "'" and cell[1] in DANGEROUS:
                cell = cell[1:]
            if cell.lstrip(" ")[:1] in ("\t", "\r"):
                raise RowError("formula", column=column)
            # What is checked is what would be written: the RAW cell has no control or invisible character, and no white space but a plain blank in front
            # (a no-break space or a line break in front of "=" is not seen by the eye, and the stored value is the stripped one).
            if has_hidden(cell) or cell[: len(cell) - len(cell.lstrip())].strip(" "):
                raise RowError("hidden_character", column=column)
            value = cell.strip()
            if unicodedata.normalize("NFKC", value[:1])[:1] in DANGEROUS and value:          # a fullwidth = + - @ counts as the plain one
                flagged[column] = value
            values[column] = value
        shown = dict(values)
        for column in MAC_COLUMNS & set(values):
            values[column] = _mac(values[column])
        if "client_id" in values:
            values["client_id"] = values["client_id"].lower() if kind == "kea_reservation" else values["client_id"]
        if kind == "dns_host":
            values["rr"] = values["rr"].upper()
            for column in BOOL_COLUMNS:
                low = values[column].lower()
                if low in TRUE or low in FALSE:
                    values[column] = "1" if low in TRUE else "0"
                elif values[column]:
                    raise RowError("bool_invalid", column=column)
            if values["rr"] and values["rr"] not in RR_TYPES:
                raise RowError("rr_invalid")
            if values["server"] and "server" not in flagged:      # (a formula character is refused below, with its own message)
                try:
                    address = ipaddress.ip_address(values["server"])
                except ValueError:
                    raise RowError("ip_invalid", column="server") from None
                # An A record holds an IPv4 address, an AAAA record an IPv6 one; the other way round Unbound cannot read its own configuration
                if (values["rr"] == "A" and address.version != 4) or (values["rr"] == "AAAA" and address.version != 6):
                    raise RowError("ip_family", column="server", record=values["rr"])
        if kind == "dhcp_host":
            for part in ([] if "ip" in flagged else values["ip"].split(",")):
                if part.strip():
                    try:
                        ipaddress.ip_address(part.strip())
                    except ValueError:
                        raise RowError("ip_invalid", column="ip") from None
        subnet_uuid: str | None = None
        if kind == "kea_reservation":
            if values["hw_address"] and values["client_id"]:
                raise RowError("mac_and_client_id")
            if values["hw_address"] and not MAC.match(values["hw_address"]):
                raise RowError("mac_invalid", column="hw_address")
            if not values["ip_address"]:
                raise RowError("value_required", column="ip_address")
            try:
                ipaddress.ip_address(values["ip_address"])
            except ValueError:
                raise RowError("ip_invalid", column="ip_address") from None
            cidr = _cidr(values["subnet"]) if values["subnet"] else None
            if cidr is None:
                raise RowError("subnet_invalid")
            candidates = subnet_uuid_of.get(cidr, [])
            if not candidates:
                raise RowError("subnet_unknown", subnet=cidr)
            if len(candidates) > 1:
                raise RowError("subnet_ambiguous", subnet=cidr)         # two subnets with one network: not guessed between
            subnet_uuid = candidates[0]
        key = _key(kind, values, subnet_uuid)
        if key is None:
            raise RowError("key_missing")
        if key in seen:
            raise RowError("duplicate_key", first=seen[key])
        seen[key] = line
        label = _label(kind, values)
        matches = index.get(key, [])
        if len(matches) > 1:
            raise RowError("ambiguous_target")
        current = matches[0] if matches else None
        own_override: set[str] | None = None
        if kind == "dhcp_host" and current is None and values["hwaddr"] and values["host"]:
            # A MAC address added to a host that has none: the same host and domain without a MAC address is that host, not a second one
            twins = [e for e in names.get((values["host"].lower(), values["domain"].lower()), []) if not e["hwaddr"]]
            if len(twins) > 1:
                raise RowError("ambiguous_target")
            if twins:
                current, own_override = twins[0], {"host", "domain"}
        if kind == "dhcp_host":
            # One name and one address belong to one host. A row that SETS a name or an address (a new host, a changed one) which another entry of the
            # firewall holds already is refused instead of making a duplicate (a MAC address changed in the file is "a new host" with the old name);
            # the same name or address set by two rows of the file likewise. A host that only repeats what the firewall holds is left alone.
            name = (values["host"].lower(), values["domain"].lower()) if values["host"] else None
            checks = [("name", name, names, (current["host"].lower(), current["domain"].lower()) if current and current["host"] else None)]
            # G4 fix (L-2): the addresses in one spelling (and a field that lists several, one by one): "2001:db8::1" and "2001:DB8:0::1" are one address
            checks += [("ip", ip, addresses, None) for ip in sorted(network_batch_service._ips_of(values["ip"]) - (network_batch_service._ips_of(current["ip"]) if current else set()))]
            for tag, token, found, held in checks:
                if token is None or token == held:
                    continue
                if [e for e in found.get(token, []) if current is None or e["_uuid"] != current["_uuid"]]:
                    raise RowError(f"{tag}_taken")
                if (tag, token) in seen:
                    raise RowError(f"{tag}_twice", first=seen[(tag, token)])
                seen[(tag, token)] = line
        if kind == "kea_reservation":
            # Live 1.44 (LD-4): an address another reservation of the firewall holds is a row error like for a dnsmasq host, not "new" (the batch blocks it later).
            ip, held = _ip_text(values["ip_address"]), _ip_text(current["ip_address"]) if current else None
            if ip != held and [e for e in addresses.get(ip, []) if current is None or e["_uuid"] != current["_uuid"]]:
                raise RowError("ip_taken")
        for column, text in flagged.items():
            if current is None or _norm(column, text) != _norm(column, current.get(column, "")):
                raise RowError("formula", column=column)
        if current is None:
            fields = {c: v for c, v in values.items() if v != ""}
            changes = [CsvChange(field=c, before=None, after=shown[c]) for c in COLUMNS[kind] if values[c] != ""]
            if kind == "kea_reservation":
                fields["subnet"] = subnet_uuid or ""
            verdict, uuid, action = "new", None, "add"
        else:
            own = own_override or _key_columns(kind, values)
            fields, changes = {}, []
            for column in COLUMNS[kind]:
                if column in own:
                    continue
                if column in BOOL_COLUMNS and values[column] == "":
                    continue                      # an empty check box cell (or a column the file left out) leaves the setting alone
                before, after = _norm(column, current.get(column, "")), _norm(column, values[column])
                if before != after:
                    fields[column] = values[column]
                    changes.append(CsvChange(field=column, before=current.get(column, ""), after=shown[column]))
            verdict, uuid, action = ("change" if fields else "same"), current["_uuid"], "set"
        if fields:
            try:
                ncs.validate_fields(kind, fields)
            except HTTPException as exc:
                detail = exc.detail if isinstance(exc.detail, dict) else {}
                raise RowError("field_invalid", column=(detail.get("params") or {}).get("field", "")) from None
        if verdict == "change" and not UUID.match(uuid or ""):
            raise RowError("target_invalid")                  # the firewall named an object in a form the batch does not take: a row problem, not a 500
        row = CsvRow(line=line, verdict=verdict, label=label, uuid=uuid, values=shown, changes=changes)
        item = NetworkBatchItem(kind=kind, action=action, uuid=uuid, fields=fields) if verdict in ("new", "change") else None
        return Planned(row, item)
    except RowError as exc:
        return Planned(CsvRow(line=line, verdict="error", label=_label(kind, {c: shown.get(c, "") for c in COLUMNS[kind]}) if shown else "",
                              values={}, error=CsvRowError(code=exc.code, params=exc.params)))


def plan(kind: str, data: bytes, existing: list[dict], subnet_rows: list[dict]) -> CsvParseResult:
    """The file against what the firewall holds. ``existing`` comes from ``existing_rows``; ``subnet_rows`` are the search rows of the Kea subnets
    (empty for the other kinds). Raises CsvInvalid when the file as a whole is unusable."""
    text, encoding = decode(data)
    delimiter, header, body = read_table(text, kind)
    if len(body) > CSV_MAX_ROWS:
        raise CsvInvalid("too_many_rows", limit=str(CSV_MAX_ROWS))
    if not body:
        raise CsvInvalid("no_rows")
    subnet_uuid_of: dict[str, list[str]] = {}
    for sub in subnet_rows:
        cidr = _cidr(_s(sub.get("subnet"))) if sub.get("uuid") else None
        if cidr:
            subnet_uuid_of.setdefault(cidr, []).append(str(sub["uuid"]))
    index: dict[tuple, list[dict]] = {}
    names: dict[tuple, list[dict]] = {}
    addresses: dict[str, list[dict]] = {}
    for entry in existing:
        key = _key(kind, entry, entry.get("_subnet") or None)
        if key is not None:
            index.setdefault(key, []).append(entry)
        if kind == "kea_reservation" and _ip_text(entry["ip_address"]):
            addresses.setdefault(_ip_text(entry["ip_address"]), []).append(entry)
        if kind == "dhcp_host":
            if entry["host"]:
                names.setdefault((entry["host"].lower(), entry["domain"].lower()), []).append(entry)
            for ip in network_batch_service._ips_of(entry["ip"]):
                addresses.setdefault(ip, []).append(entry)
    seen: dict[tuple, int] = {}
    planned = [_plan_row(kind, line, cells, header, index, subnet_uuid_of, seen, names, addresses) for line, cells in body]
    rows = [p.row for p in planned]
    counts = {"rows": len(rows), **{v: sum(r.verdict == v for r in rows) for v in ("new", "change", "same", "error")}}
    items = [p.item for p in planned if p.item is not None]
    lines = [p.row.line for p in planned if p.item is not None]
    batch = None
    if counts["error"] == 0 and items:
        batch = NetworkBatchRequest(items=items, source="csv", label=LABEL.format(kind=kind))
        network_batch_service.validate_request(batch)       # 422 NETWORK_BATCH_INVALID (too_large): the same answer the batch would give
    return CsvParseResult(kind=kind, encoding=encoding, delimiter=delimiter, columns=list(header), rows=rows, counts=counts, batch=batch,
                          lines=lines if batch else [], can_preview=batch is not None)


# ── Reading the firewall ────────────────────────────────────────────────────────────────────────────────────────────────────────

def check_file(data: bytes, kind: str) -> None:
    """The checks that need no read of the firewall (size, encoding, header, number of rows): a file that fails them costs the firewall nothing."""
    text, _ = decode(data)
    _, _, body = read_table(text, kind)
    if len(body) > CSV_MAX_ROWS:
        raise CsvInvalid("too_many_rows", limit=str(CSV_MAX_ROWS))
    if not body:
        raise CsvInvalid("no_rows")


async def load_existing(host, kind: str) -> tuple[list[dict], list[dict]]:
    """(the objects of the kind as columns, the Kea subnet rows) - two searches at most, both read only."""
    from app.services import opnsense_client
    rows = await opnsense_client.search_network_objects(host, kind)
    subnets = await opnsense_client.search_network_objects(host, "kea_subnet") if kind == "kea_reservation" else []
    return existing_rows(kind, rows, subnets), subnets


async def export_rows(host, kind: str, *, account: str | None = None) -> list[dict]:
    """The rows of the export as {column: text}, in a stable order. Raises OpnsenseAPIError (the firewall could not be read) and
    409 CSV_SOURCE_UNAVAILABLE (the ISC section could not be read)."""
    if kind == "isc_staticmap":
        from app.services import isc_source
        config, status = await isc_source.live(host, account=account)
        if config is None:
            raise api_error(409, ErrorCode.CSV_SOURCE_UNAVAILABLE, reason=status)
        rows = [{"interface": i.if_, "mac": s.mac, "ipaddr": s.ipaddr, "hostname": s.hostname, "descr": s.description}
                for i in config.interfaces for s in i.staticmaps]
    else:
        existing, _ = await load_existing(host, kind)
        rows = [{c: e.get(c, "") for c in COLUMNS[kind]} for e in existing]
    rows.sort(key=lambda r: tuple(r.get(c, "") for c in COLUMNS[kind]))
    return rows
