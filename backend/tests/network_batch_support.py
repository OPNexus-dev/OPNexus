"""A small stateful firewall for the tests of the batch change (1.44 Phase 2, P2-06): the table kinds of a batch, the backup, the three services
(1.45 K2: with ``settings=True`` also the three settings objects, kept as dotted paths).

The tests of the single change mock one answer per call; a batch writes up to a hundred rows and reads them back, so the answers must follow
what was written. Everything here is a mock answer in the shapes the firewall gives (see tests/fixtures/opnsense_26_7); no real address appears.
``fw.hooks`` (callables ``hook(fw, action, kind, uuid, payload)`` returning a response or None) inject refusals, lost answers and the like.
"""
import json
import re

import httpx

from app.services.network_batch_service import BATCH_SETTINGS_KINDS, BATCH_TABLE_KINDS
from app.services.opnsense_client import NETWORK_ITEM_APIS

SERVICES = {"unbound": "/unbound/service", "dnsmasq": "/dnsmasq/service", "kea": "/kea/service"}


def _explode(node: dict) -> dict:
    out: dict = {}
    for key, value in node.items():
        if key == "option_data" and isinstance(value, dict):
            out.update({f"option_data.{k}": v for k, v in value.items()})
        else:
            out[key] = value
    return out


class FakeFirewall:
    def __init__(self, respx_mock, base: str, extra_kinds=(), settings: bool = False):
        """``extra_kinds``: more object kinds (not settings objects) that the fake keeps, for the tests of single changes of P2-14/P2-16 kinds.
        ``settings``: also answer `get` and `set` of the three settings objects (``self.settings[kind]``: dotted path -> text; ``self.settings_writes``). Opt-in: the
        routes would win over the answers of the tests that mock those two calls themselves."""
        self.base = base
        # a kind that is written through the routes of another kind (`kea_subnet_ddns` through those of `kea_subnet`, one URL pattern for both) is not kept by the fake: it would shadow the other
        self.kinds = sorted((set(BATCH_TABLE_KINDS) | set(extra_kinds)) - {"kea_subnet_ddns"})
        self.settings: dict[str, dict[str, str]] = {kind: {} for kind in sorted(BATCH_SETTINGS_KINDS)}
        self.settings_writes: list[tuple[str, dict]] = []
        self.settings_hooks: list = []
        self.state: dict[str, dict[str, dict]] = {kind: {} for kind in self.kinds}
        self.row_extra: dict[str, dict] = {}            # uuid -> extra keys of its search row (e.g. "_children")
        self.log: list[tuple[str, str, str | None, dict]] = []     # every table call: (action, kind, uuid, payload)
        self.writes: list[tuple[str, str, str | None, dict]] = []  # the POSTs among them
        self.hooks: list = []
        self.reconfigured: list[str] = []
        self.reconfigure_answer: dict[str, httpx.Response] = {}
        self.status = {name: "running" for name in SERVICES}       # a service's answer; None: the firewall has no such status call (404)
        self.backups = 0
        self.counter = 0
        self.regex: dict[str, re.Pattern] = {}
        self.action_of: dict[str, dict[str, str]] = {}
        for kind in self.kinds:
            api = NETWORK_ITEM_APIS[kind]
            names: dict[str, str] = {}
            for action in ("add", "set", "del", "get", "search"):
                names[api[action]] = action
                if api.get("acl_names") and action in api["acl_names"]:
                    names[api["acl_names"][action]] = action
            self.action_of[kind] = names
            alternatives = "|".join(sorted((re.escape(n) for n in names), key=len, reverse=True))
            pattern = rf"^{re.escape(base)}/api{re.escape(api['base'])}/(?P<name>{alternatives})(?:/(?P<uuid>[^/?]+))?/?(?:\?.*)?$"
            self.regex[kind] = re.compile(pattern)
            respx_mock.route(url__regex=pattern).mock(side_effect=lambda request, kind=kind, **_groups: self._table(kind, request))
        if settings:
            for kind in sorted(BATCH_SETTINGS_KINDS):
                api = NETWORK_ITEM_APIS[kind]
                respx_mock.get(f"{base}/api{api['get_path']}").mock(side_effect=lambda request, kind=kind: self._settings_get(kind))
                respx_mock.post(f"{base}/api{api['set_path']}").mock(side_effect=lambda request, kind=kind: self._settings_set(kind, request))
        respx_mock.get(f"{base}/api/core/backup/download/this").mock(side_effect=self._backup)
        for name, prefix in SERVICES.items():
            respx_mock.post(f"{base}/api{prefix}/reconfigure").mock(side_effect=lambda request, name=name: self._reconfigure(name))
            respx_mock.get(f"{base}/api{prefix}/status").mock(side_effect=lambda request, name=name: httpx.Response(200, json={"status": self.status[name]}) if self.status[name] is not None else httpx.Response(404, json={"errorMessage": "not found"}))

    # ── seeding and reading what is there ────────────────────────────────────────────────────────────────────────────────────
    def seed(self, kind: str, uuid: str, **fields) -> str:
        self.state[kind][uuid] = _explode(dict(fields))
        return uuid

    def uuids(self, kind: str) -> list[str]:
        return list(self.state[kind])

    def posts(self, action: str | None = None, kind: str | None = None) -> list[tuple[str, str, str | None, dict]]:
        return [w for w in self.writes if (action is None or w[0] == action) and (kind is None or w[1] == kind)]

    # ── the answers ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
    def _backup(self, request):
        self.backups += 1
        return httpx.Response(200, content=b"<opnsense/>")

    def _settings_get(self, kind: str):
        out: dict = {}
        for path, value in self.settings[kind].items():
            *parents, leaf = path.split(".")
            node = out
            for part in parents:
                node = node.setdefault(part, {})
            node[leaf] = value
        return httpx.Response(200, json={NETWORK_ITEM_APIS[kind]["root"]: out})

    def _settings_set(self, kind: str, request):
        body = json.loads(request.content)[NETWORK_ITEM_APIS[kind]["root"]]
        flat: dict[str, str] = {}

        def walk(node: dict, prefix: str) -> None:
            for key, value in node.items():
                walk(value, f"{prefix}{key}.") if isinstance(value, dict) else flat.__setitem__(f"{prefix}{key}", str(value))
        walk(body, "")
        self.settings_writes.append((kind, flat))
        for hook in self.settings_hooks:
            answer = hook(self, kind, flat)
            if answer is not None:
                return answer
        self.settings[kind].update(flat)
        return httpx.Response(200, json={"result": "saved"})

    def _reconfigure(self, name: str):
        self.reconfigured.append(name)
        return self.reconfigure_answer.get(name) or httpx.Response(200, json={"status": "ok"})

    def _table(self, kind: str, request):
        match = self.regex[kind].match(str(request.url))
        action = self.action_of[kind][match["name"]]
        uuid = match["uuid"]
        body = json.loads(request.content) if request.content else {}
        payload = _explode(body.get(NETWORK_ITEM_APIS[kind]["body_key"]) or {})
        self.log.append((action, kind, uuid, payload))
        if action in ("add", "set", "del"):
            self.writes.append((action, kind, uuid, payload))
        for hook in self.hooks:
            answer = hook(self, action, kind, uuid, payload)
            if answer is not None:
                return answer
        return self.do(action, kind, uuid, payload)

    def do(self, action: str, kind: str, uuid: str | None, payload: dict) -> httpx.Response:
        api = NETWORK_ITEM_APIS[kind]
        table = self.state[kind]
        if action == "add":
            self.counter += 1
            new = f"00000000-0000-4000-8000-{self.counter:012d}"
            table[new] = dict(payload)
            return httpx.Response(200, json={"result": "saved", "uuid": new})
        if action == "set":
            if uuid not in table:
                return httpx.Response(200, json={"result": "failed", "validations": {"uuid": "unknown"}})
            table[uuid].update(payload)
            return httpx.Response(200, json={"result": "saved"})
        if action == "del":
            if uuid not in table:
                return httpx.Response(200, json={"result": "not found"})
            del table[uuid]
            return httpx.Response(200, json={"result": "deleted"})
        if action == "get":
            if uuid is None:
                blank = {key: "" for key in self._whitelist(kind)}
                if kind == "kea_subnet":
                    blank["option_data_autocollect"] = "1"
                return httpx.Response(200, json={api["body_key"]: blank})
            return httpx.Response(200, json={api["body_key"]: dict(table[uuid])} if uuid in table else {api["body_key"]: {}})
        rows = []
        for row_uuid, node in table.items():
            row = {"uuid": row_uuid, **node, **self.row_extra.get(row_uuid, {})}
            if kind == "kea_reservation":
                subnet = self.state["kea_subnet"].get(node.get("subnet", ""))
                row["%subnet"] = subnet["subnet"] if subnet else node.get("subnet", "")
            rows.append(row)
        return httpx.Response(200, json={"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})

    @staticmethod
    def _whitelist(kind: str) -> set[str]:
        from app.services import network_change_service as ncs
        return set(ncs.FIELDS[kind])


def lost_answer(kind: str, action: str, *, written: bool, nth: int = 1, field: str | None = None, value: str | None = None):
    """A hook: the ``nth`` matching write ends in a 500 (an unclear answer). ``written``: the firewall did it before the answer was lost."""
    seen = {"n": 0}

    def hook(fw, act, knd, uuid, payload):
        if (act, knd) != (action, kind) or (field is not None and payload.get(field) != value):
            return None
        seen["n"] += 1
        if seen["n"] != nth:
            return None
        if written:
            fw.do(act, knd, uuid, payload)
        return httpx.Response(500, json={"status": "error"})
    return hook


def refuse(kind: str, action: str, *, field: str | None = None, value: str | None = None):
    """A hook: the matching write is refused by the firewall's own validation (HTTP 200 with ``validations``)."""
    def hook(fw, act, knd, uuid, payload):
        if (act, knd) == (action, kind) and (field is None or payload.get(field) == value):
            return httpx.Response(200, json={"result": "failed", "validations": {f"{kind}.{field or 'x'}": "refused in the test"}})
        return None
    return hook
