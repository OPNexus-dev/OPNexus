"""A fake firewall for the tests of tunables and syslog targets (1.47, B-5 and A-13): the MVC calls of `core/tunables/*` and `syslog/settings/*` served by respx,
with state, plus the backup download (a config.xml with those two sections) and the HA sync answer.

The shapes are those of the OPNsense 26.7.10 answers the P2 probe captured (a built-in tunable row has an id without dashes, an own row a UUID; `search` rows are
flat, `get` answers select fields as {option: {value, selected}}). Nothing here is a capture of a real firewall.

The kernel-TLS case is modelled: ``poison`` is a set of (name, value) pairs; once the firewall APPLIES (`reconfigure`) an own row that is in it, the large
answer (the backup download) is corrupted (`RemoteProtocolError`, like a kTLS-broken connection) and, with ``dead_when_poisoned``, EVERY call fails to connect
(the API is gone, nothing can be taken back through it). Taking the row away and applying again heals the firewall (unless it is dead).
"""
from __future__ import annotations

import uuid as uuid_mod
from xml.sax.saxutils import escape

import httpx

from tests import opnsense_fixtures as fx

TRANSPORTS = {"udp4": "UDP(4)", "tcp4": "TCP(4)", "udp6": "UDP(6)", "tcp6": "TCP(6)", "tls4": "TLS(4)", "tls6": "TLS(6)"}
SELECTS = {"transport": TRANSPORTS, "level": {"debug": "debug", "info": "info", "warn": "warn"}, "facility": {"kern": "kern", "daemon": "daemon", "local0": "local0"},
           "program": {"audit": "audit (audit)", "kernel": "kernel (kernel)"}}
DEFAULT_BUILTIN = (
    {"tunable": "net.inet.icmp.icmplim", "value": "200", "default_value": "200", "type": "w", "descr": "ICMP reply limit"},
    {"tunable": "net.inet.tcp.drop_synfin", "value": "1", "default_value": "1", "type": "w", "descr": "Drop TCP packets with SYN+FIN set"},
    {"tunable": "kern.ipc.tls.enable", "value": "1", "default_value": "1", "type": "w", "descr": "kernel TLS"},
    {"tunable": "net.inet.ip.forwarding", "value": "1", "default_value": "1", "type": "w", "descr": "forwarding"},
    {"tunable": "vm.pmap.pti", "value": "1", "default_value": "1", "type": "t", "descr": "page table isolation (boot)"},
    {"tunable": "kern.threads.max_threads_per_proc", "value": "1500", "default_value": "1500", "type": "w", "descr": "threads"},
    {"tunable": "net.inet.tcp.syncookies", "value": "1", "default_value": "1", "type": "w", "descr": "SYN cookies"},
)


def _hex_id(name: str) -> str:
    import hashlib
    return hashlib.md5(name.encode()).hexdigest()      # the built-in rows have a 32 character id without dashes


class FakeSystem:
    def __init__(self, respx_mock, base: str, *, builtin=DEFAULT_BUILTIN, own=(), destinations=(), poison=(), dead_when_poisoned: bool = False,
                 tunables_api: bool = True, syslog_api: bool = True, hasync: dict | None = None, backup_extra: str = "", reject_names=(),
                 damaged_when=None, fail_downloads=()):
        self.base = base
        self.rows: dict[str, dict] = {_hex_id(r["tunable"]): dict(r, builtin=True) for r in builtin}
        for row in own:                                  # own rows as (name, value[, descr])
            name, value, *rest = row
            self.rows[str(uuid_mod.uuid4())] = {"tunable": name, "value": value, "descr": rest[0] if rest else "", "default_value": self._default(name),
                                                "type": self._type(name), "builtin": False}
        self.dests: dict[str, dict] = {}
        for dest in destinations:
            self.dests[str(uuid_mod.uuid4())] = {"enabled": "1", "transport": "udp4", "program": "", "level": "", "facility": "", "hostname": "", "port": "514", "rfc5424": "0", "description": "", **dest}
        self.poison = set(poison)
        self.dead_when_poisoned = dead_when_poisoned
        self.poisoned = False                            # decided at an apply
        self.tunables_api, self.syslog_api = tunables_api, syslog_api
        self.hasync = hasync
        self.backup_extra = backup_extra
        self.reject_names = set(reject_names)            # a name the firewall refuses to save (validation error)
        self.damaged_when = damaged_when                 # a function of the fake: True after an apply = the API is damaged (any kind of change, not only a poisoned value)
        self.fail_downloads = set(fail_downloads)        # the n-th download of the backup (1-based) fails once (a dropped connection)
        self.calls: list[tuple[str, str]] = []
        self.applies = 0
        self.backup_downloads = 0
        self._mount(respx_mock)

    # ── model ──────────────────────────────────────────────────────────────────────────────────────────────
    def _default(self, name: str) -> str:
        return next((r["default_value"] for r in self.rows.values() if r["tunable"] == name and r.get("builtin")), "")

    def _type(self, name: str) -> str:
        return next((r["type"] for r in self.rows.values() if r["tunable"] == name), "w")

    def own_rows(self) -> list[dict]:
        return [r for r in self.rows.values() if not r.get("builtin")]

    def value_of(self, name: str) -> str | None:
        """The effective value: an own row wins over the built-in one."""
        own = [r for r in self.rows.values() if r["tunable"] == name and not r.get("builtin")]
        if own:
            return own[0]["value"]
        built = [r for r in self.rows.values() if r["tunable"] == name]
        return built[0]["value"] if built else None

    def own_uuid(self, name: str) -> str | None:
        return next((u for u, r in self.rows.items() if r["tunable"] == name and not r.get("builtin")), None)

    def dest_uuid(self, hostname: str, transport: str | None = None) -> str | None:
        return next((u for u, d in self.dests.items() if d["hostname"] == hostname and (transport is None or d["transport"] == transport)), None)

    @property
    def writes(self) -> list[str]:
        return [path for method, path in self.calls if method == "POST"]

    @property
    def item_writes(self) -> list[str]:
        return [p for p in self.writes if "/addItem" in p or "/setItem" in p or "/delItem" in p or "Destination" in p]

    # ── answers ────────────────────────────────────────────────────────────────────────────────────────────
    def _gone(self, request):
        if self.dead_when_poisoned and self.poisoned:
            raise httpx.ConnectError("API is gone", request=request)

    def _search(self, request):
        self._gone(request)
        self.calls.append(("GET", request.url.path))
        if not self.tunables_api:
            return httpx.Response(404, json={"errorMessage": "Endpoint not found"})
        rows = [{"uuid": u, **{k: v for k, v in r.items() if k != "builtin"}} for u, r in self.rows.items()]
        return httpx.Response(200, json={"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})

    def _get(self, request):
        self._gone(request)
        self.calls.append(("GET", request.url.path))
        row = self.rows.get(request.url.path.rsplit("/", 1)[-1])
        node = {"tunable": row["tunable"], "value": row["value"], "descr": row["descr"]} if row else {"tunable": "", "value": "", "descr": ""}
        return httpx.Response(200, json={"sysctl": node})

    def _add(self, request):
        self._gone(request)
        self.calls.append(("POST", request.url.path))
        import json
        body = json.loads(request.content)["sysctl"]
        if body.get("tunable") in self.reject_names:
            return httpx.Response(200, json={"result": "failed", "validations": {"sysctl.tunable": "not allowed"}})
        new = str(uuid_mod.uuid4())
        self.rows[new] = {"tunable": body.get("tunable", ""), "value": body.get("value", ""), "descr": body.get("descr", ""),
                          "default_value": self._default(body.get("tunable", "")), "type": self._type(body.get("tunable", "")), "builtin": False}
        return httpx.Response(200, json={"result": "saved", "uuid": new})

    def _set(self, request):
        self._gone(request)
        self.calls.append(("POST", request.url.path))
        import json
        row = self.rows.get(request.url.path.rsplit("/", 1)[-1])
        if row is None:
            return httpx.Response(200, json={"result": "failed", "validations": {"sysctl.tunable": "unknown item"}})
        row.update({k: v for k, v in json.loads(request.content)["sysctl"].items() if k in ("tunable", "value", "descr")})
        return httpx.Response(200, json={"result": "saved"})

    def _del(self, request):
        self._gone(request)
        self.calls.append(("POST", request.url.path))
        found = self.rows.pop(request.url.path.rsplit("/", 1)[-1], None)
        return httpx.Response(200, json={"result": "deleted" if found else "not found"})

    def _reconfigure(self, request):
        self._gone(request)
        self.calls.append(("POST", request.url.path))
        self.applies += 1
        self.poisoned = any((r["tunable"], r["value"]) in self.poison for r in self.own_rows()) or bool(self.damaged_when and self.damaged_when(self))
        return httpx.Response(200, json={"status": "ok"})

    # syslog
    def _d_search(self, request):
        self._gone(request)
        self.calls.append(("GET", request.url.path))
        if not self.syslog_api:
            return httpx.Response(404, json={"errorMessage": "Endpoint not found"})
        rows = [{"uuid": u, **d} for u, d in self.dests.items()]
        return httpx.Response(200, json={"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})

    def _d_get(self, request):
        self._gone(request)
        self.calls.append(("GET", request.url.path))
        row = self.dests.get(request.url.path.rsplit("/", 1)[-1])
        node: dict = {}
        for field in ("enabled", "hostname", "port", "rfc5424", "description"):
            node[field] = row[field] if row else ""
        for field, options in SELECTS.items():
            current = row[field] if row else ""
            node[field] = {"": {"value": "", "selected": 0 if current else 1}, **{k: {"value": v, "selected": 1 if k == current else 0} for k, v in options.items()}}
        return httpx.Response(200, json={"destination": node})

    def _d_add(self, request):
        self._gone(request)
        self.calls.append(("POST", request.url.path))
        import json
        body = json.loads(request.content)["destination"]
        new = str(uuid_mod.uuid4())
        self.dests[new] = {"enabled": "1", "transport": "udp4", "program": "", "level": "", "facility": "", "hostname": "", "port": "514", "rfc5424": "0", "description": "", **body}
        return httpx.Response(200, json={"result": "saved", "uuid": new})

    def _d_set(self, request):
        self._gone(request)
        self.calls.append(("POST", request.url.path))
        import json
        row = self.dests.get(request.url.path.rsplit("/", 1)[-1])
        if row is None:
            return httpx.Response(200, json={"result": "failed", "validations": {"destination.hostname": "unknown item"}})
        row.update(json.loads(request.content)["destination"])
        return httpx.Response(200, json={"result": "saved"})

    def _d_del(self, request):
        self._gone(request)
        self.calls.append(("POST", request.url.path))
        found = self.dests.pop(request.url.path.rsplit("/", 1)[-1], None)
        return httpx.Response(200, json={"result": "deleted" if found else "not found"})

    def _d_reconfigure(self, request):
        self._gone(request)
        self.calls.append(("POST", request.url.path))
        self.applies += 1
        self.poisoned = bool(self.damaged_when and self.damaged_when(self))
        return httpx.Response(200, json={"status": "ok"})

    def config_xml(self) -> bytes:
        items = "".join(f"<item uuid=\"{u}\"><tunable>{escape(r['tunable'])}</tunable><value>{escape(r['value'])}</value><descr>{escape(r['descr'])}</descr></item>"
                        for u, r in self.rows.items() if not r.get("builtin"))
        dests = "".join(f"<destination uuid=\"{u}\"><enabled>{d['enabled']}</enabled><transport>{d['transport']}</transport><hostname>{escape(d['hostname'])}</hostname>"
                        f"<port>{d['port']}</port><description>{escape(d['description'])}</description></destination>" for u, d in self.dests.items())
        return (f"<?xml version=\"1.0\"?><opnsense><system><hostname>fw</hostname><domain>example.test</domain></system><sysctl>{items}</sysctl>"
                f"<OPNsense><Syslog><destinations>{dests}</destinations></Syslog></OPNsense>{self.backup_extra}</opnsense>").encode()

    def _backup(self, request):
        self._gone(request)
        self.calls.append(("GET", request.url.path))
        self.backup_downloads += 1
        if self.backup_downloads in self.fail_downloads:
            raise httpx.RemoteProtocolError("peer closed connection without sending complete message body", request=request)
        if self.poisoned:
            raise httpx.RemoteProtocolError("peer closed connection without sending complete message body (incomplete chunked read)", request=request)
        return httpx.Response(200, content=self.config_xml())

    def _hasync(self, request):
        self._gone(request)
        return httpx.Response(200, json=self.hasync if self.hasync is not None else {"hasync": {"synchronizetoip": "", "syncitems": {}}})

    def _mount(self, respx_mock) -> None:
        b = self.base
        respx_mock.get(f"{b}/api/core/tunables/searchItem").mock(side_effect=self._search)
        respx_mock.get(url__regex=rf"^{b}/api/core/tunables/getItem/.*").mock(side_effect=self._get)
        respx_mock.post(f"{b}/api/core/tunables/addItem").mock(side_effect=self._add)
        respx_mock.post(url__regex=rf"^{b}/api/core/tunables/setItem/.*").mock(side_effect=self._set)
        respx_mock.post(url__regex=rf"^{b}/api/core/tunables/delItem/.*").mock(side_effect=self._del)
        respx_mock.post(f"{b}/api/core/tunables/reconfigure").mock(side_effect=self._reconfigure)
        respx_mock.get(f"{b}/api/syslog/settings/searchDestinations").mock(side_effect=self._d_search)
        respx_mock.get(url__regex=rf"^{b}/api/syslog/settings/getDestination.*").mock(side_effect=self._d_get)
        respx_mock.post(f"{b}/api/syslog/settings/addDestination").mock(side_effect=self._d_add)
        respx_mock.post(url__regex=rf"^{b}/api/syslog/settings/setDestination/.*").mock(side_effect=self._d_set)
        respx_mock.post(url__regex=rf"^{b}/api/syslog/settings/delDestination/.*").mock(side_effect=self._d_del)
        respx_mock.post(f"{b}/api/syslog/service/reconfigure").mock(side_effect=self._d_reconfigure)
        respx_mock.get(f"{b}/api/core/backup/download/this").mock(side_effect=self._backup)
        respx_mock.get(f"{b}/api/core/hasync/get").mock(side_effect=self._hasync)


def source_answer(to_base: str, *items: str) -> dict:
    """The HA answer of a sync SOURCE that syncs exactly ``items`` to the node at ``to_base`` (a copy of the live fixture)."""
    answer = fx.load("core_hasync_get_source")
    answer["hasync"]["synchronizetoip"] = to_base.removeprefix("https://")
    for key, option in answer["hasync"]["syncitems"].items():
        option["selected"] = int(key in items)
    for key in items:
        answer["hasync"]["syncitems"].setdefault(key, {"value": key, "selected": 1})
        answer["hasync"]["syncitems"][key]["selected"] = 1
    return answer
