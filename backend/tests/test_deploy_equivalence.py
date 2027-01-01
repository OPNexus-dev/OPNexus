"""R22-0 / R20 WP3: the checked deploy of one object is one shared path - and moving it changed nothing.

Per kind (rule, alias, port forward, 1:1 NAT, outbound NAT, hierarchy rule) and per scenario this test drives the real HTTP route and
records, in order: the answer, the way through the checks (every function the deploy path calls, with its arguments and outcome,
interleaved with the calls to the firewall), the calls to the firewall, the audit entries and every table of the database. The record
is compared with ``golden/deploy_equivalence.json``, which was taken from the code BEFORE the checks were moved out of the routers
(``RECORD_DEPLOY_EQUIVALENCE=1`` writes it). A difference in a single answer, call, order, audit field or row fails the test.

Volatile values (ids, times, tokens) are replaced by stable labels; everything else is compared as it is."""
import json
import os
import pathlib
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select, text

from app.config import settings
from app.database import Base, SessionLocal, engine
from app.errors import ErrorCode, api_error
from app.models.host_operation import HostOperation
from app.services import (alias_service, approval_gate, capacity_check, host_maintenance_service, interface_service, management_guard,
                          outbound_nat_mode, rule_management_guard_service)
from tests import test_aliases, test_one_to_one, test_outbound_nat, test_policy_hierarchy, test_port_forward, test_rules

GOLDEN = pathlib.Path(__file__).parent / "golden" / "deploy_equivalence.json"
RECORD = os.environ.get("RECORD_DEPLOY_EQUIVALENCE") == "1"
ZERO = "0" * 64
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
HEX64_RE = re.compile(r"\b[0-9a-f]{64}\b")
CONFIG_KEY_RE = re.compile(r"\b[a-z][a-z0-9]{0,5}-[0-9a-f]{12}\b")
DATETIME_RE = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?([+-]\d\d:\d\d|Z)?")
SKIP_TABLES = {"admin_users", "auth_sessions", "user_sessions", "login_attempts"}
# Fields that 1.47 (B-1b) ADDED to the answers and rows of rules and aliases (categories). The record below was taken before they existed; everything else - the
# answers, the calls to the firewall, the audit entries, every other column and row - must still be byte for byte what it was.
# 1.48 (N1) added "proto" and "update_days" to aliases; both are empty for the types of this record.
ADDED_KEYS = {"categories_managed", "category_ids", "proto", "update_days"}
VOLATILE_COLUMNS = {"duration_ms", "duration", "latency_ms", "created_at", "updated_at", "revert_deadline", "last_login_at", "last_seen_at"}


@pytest.fixture(autouse=True)
def _one_firewall_after_the_other(monkeypatch):
    """The record is the behaviour of one firewall after the other. 1.48 writes several at once for rules and aliases unless the setting says 1: with 1
    it must still be exactly this record. The parallel way is compared with this one in tests/test_deploy_parallel.py."""
    monkeypatch.setattr(settings, "deploy_parallel_firewalls", 1)


# ── the six kinds ────────────────────────────────────────────────────────────────────────────────────────────────────────

class Kind:
    def __init__(self, name, base, create, guard, deploy_fn, preview_path="{id}/preview", deploy_path="{id}/deploy", hierarchy=False):
        self.name, self.base, self.create, self.guard, self.deploy_fn = name, base, create, guard, deploy_fn
        self.preview_path, self.deploy_path, self.hierarchy = preview_path, deploy_path, hierarchy

    def url(self, template, object_id):
        return f"{self.base}/{template.format(id=object_id)}"


async def _post(client, url, payload):
    resp = await client.post(url, json=payload)
    assert resp.status_code == 201, (url, resp.text)
    return resp.json()["id"]


KINDS = {
    "rule": Kind("rule", "/api/rules", lambda c, ids, g: _post(c, "/api/rules", test_rules._rule_payload(ids)),
                 "check_rule", "deploy_rule"),
    "alias": Kind("alias", "/api/aliases", lambda c, ids, g: _post(c, "/api/aliases", test_aliases._alias_payload(ids)),
                  "check_alias", "deploy_alias"),
    "port_forward": Kind("port_forward", "/api/port-forward", lambda c, ids, g: _post(c, "/api/port-forward", test_port_forward._pf_payload(ids)),
                         "check_port_forward", "deploy_port_forward"),
    "one_to_one": Kind("one_to_one", "/api/one-to-one", lambda c, ids, g: _post(c, "/api/one-to-one", test_one_to_one._nat_payload(ids)),
                       "check_one_to_one", "deploy_one_to_one"),
    "outbound_nat": Kind("outbound_nat", "/api/outbound-nat", lambda c, ids, g: _post(c, "/api/outbound-nat", test_outbound_nat._nat_payload(ids)),
                         None, "deploy_outbound_nat"),
    "hierarchy": Kind("hierarchy", "/api/policy-hierarchy/rules",
                      lambda c, ids, g: _post(c, "/api/policy-hierarchy/rules", test_policy_hierarchy._hrule_payload(g)),
                      "check_hierarchy_rule", "deploy_hierarchy_rule", hierarchy=True),
}


# ── the firewalls ────────────────────────────────────────────────────────────────────────────────────────────────────────

class Firewalls:
    """One catch-all route per firewall: plausible answers by path, the calls kept in order."""

    def __init__(self, respx_mock, bases, *, snat="hybrid", add_status=200):
        self.calls, self.counter, self.snat, self.add_status = [], 0, snat, add_status
        for base in bases:
            respx_mock.route(url__startswith=base).mock(side_effect=self.answer)

    def answer(self, request):
        path, method = request.url.path, request.method
        if path.endswith("/api/guardedchange/service/info"):
            # Guarded Change (Beta 1.5): the read-only cross-installation lock check before a write. The golden record was taken
            # before Guarded Change existed - answer like a firewall without the plugin and keep the check out of the record.
            return httpx.Response(404, json={"errorMessage": "Endpoint not found"})
        body = request.content.decode() if request.content else ""
        self.calls.append([method, str(request.url).split("//", 1)[1], json.loads(body) if body.startswith(("{", "[")) else body])
        if path.endswith("get_vip_status"):
            return httpx.Response(200, json={"rows": []})
        if path.endswith("/source_nat/get"):
            return httpx.Response(200, json={"filter": {"general": {"snat_mode": {self.snat: {"selected": 1}}}}})
        if method == "POST" and "/add" in path:
            if self.add_status != 200:
                return httpx.Response(self.add_status, json={"result": "failed", "message": "refused by the firewall"})
            self.counter += 1
            return httpx.Response(200, json={"result": "saved", "uuid": f"fw-uuid-{self.counter}"})
        if method == "POST" and path.endswith(("/apply", "/reconfigure")):
            return httpx.Response(200, json={"status": "ok"})
        if method == "POST":
            return httpx.Response(200, json={"result": "saved"})
        return httpx.Response(200, json={"rows": [], "total": 0})


# ── the trace: every function of the deploy path, in order, between the calls to the firewall ───────────────────────────────

def _describe(value):
    if isinstance(value, (list, tuple)):
        return [_describe(v) for v in value]
    if isinstance(value, dict):
        return {k: _describe(v) for k, v in value.items()}
    if hasattr(value, "name") and hasattr(value, "base_url"):
        return f"host:{value.name}"
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if callable(value):
        return "<callable>"
    return f"<{type(value).__name__}>"


class Trace:
    def __init__(self, firewalls):
        self.events, self.firewalls = [], firewalls

    def wrap(self, monkeypatch, module, attr, canned=None, *, label=None, skip_kwargs=()):
        """Replace every binding of module.attr (the module's own and every ``from x import attr`` of it) by a recorder."""
        original = getattr(module, attr)
        label = label or attr
        trace = self

        async def recorder(*args, **kwargs):
            shown = [_describe(a) for a in args if not _is_db(a)]
            shown_kwargs = {k: _describe(v) for k, v in kwargs.items() if k not in skip_kwargs and not (k in ("strict", "unavailable_is_risky") and v is False)}
            event = {"call": label, "args": shown, "kwargs": shown_kwargs, "http": len(trace.firewalls.calls)}
            trace.events.append(event)
            try:
                if canned is not None:
                    result = canned(*args, **kwargs)
                    if hasattr(result, "__await__"):
                        result = await result
                else:
                    result = await original(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001
                event["outcome"] = f"raised {type(exc).__name__}: {getattr(exc, 'detail', exc)}"
                raise
            event["outcome"] = "ok"
            return result

        for mod in list(sys.modules.values()):
            if mod is None or not getattr(mod, "__name__", "").startswith("app."):
                continue
            for name, value in list(vars(mod).items()):
                if value is original:
                    monkeypatch.setattr(mod, name, recorder)

    def wrap_sync(self, monkeypatch, module, attr, label=None):
        original = getattr(module, attr)
        trace = self

        def recorder(*args, **kwargs):
            trace.events.append({"call": label or attr, "args": [_describe(a) for a in args if not _is_db(a)], "kwargs": {}, "http": len(trace.firewalls.calls)})
            return original(*args, **kwargs)
        for mod in list(sys.modules.values()):
            if mod is not None and getattr(mod, "__name__", "").startswith("app."):
                for name, value in list(vars(mod).items()):
                    if value is original:
                        monkeypatch.setattr(mod, name, recorder)


def _is_db(value):
    return type(value).__name__ in ("AsyncSession", "AppSession", "Session")


def install_trace(monkeypatch, firewalls, kind, *, canned=None):
    """The functions the deploy path calls, recorded; ``canned`` maps a label to an answer (a function) replacing the real one."""
    from app.services import (alias_deploy_service, one_to_one_deploy_service, outbound_nat_deploy_service, policy_hierarchy_deploy_service,
                              port_forward_deploy_service, rule_deploy_service)
    canned = canned or {}
    trace = Trace(firewalls)
    wrap = trace.wrap
    wrap(monkeypatch, approval_gate, "enforce", canned.get("gate"))
    wrap(monkeypatch, interface_service, "role_targets", canned.get("role_targets"))
    wrap(monkeypatch, interface_service, "check_interface_consistency", canned.get("check_interface_consistency"))
    wrap(monkeypatch, alias_service, "check_alias_consistency", canned.get("check_alias_consistency"))
    wrap(monkeypatch, alias_service, "ensure_aliases_settled", canned.get("ensure_aliases_settled"))
    wrap(monkeypatch, outbound_nat_mode, "require_manual_mode", canned.get("require_manual_mode"))
    wrap(monkeypatch, capacity_check, "enforce_alias", canned.get("enforce_alias"))
    for guard in ("check_rule", "check_alias", "check_port_forward", "check_one_to_one", "check_hierarchy_rule"):
        wrap(monkeypatch, rule_management_guard_service, guard, canned.get(guard))
    wrap(monkeypatch, management_guard, "checked", None)
    wrap(monkeypatch, host_maintenance_service, "ensure_no_maintenance", canned.get("ensure_no_maintenance"))
    for module, name in ((rule_deploy_service, "deploy_rule"), (alias_deploy_service, "deploy_alias"), (port_forward_deploy_service, "deploy_port_forward"),
                         (one_to_one_deploy_service, "deploy_one_to_one"), (outbound_nat_deploy_service, "deploy_outbound_nat"),
                         (policy_hierarchy_deploy_service, "deploy_hierarchy_rule")):
        wrap(monkeypatch, module, name, canned.get(name))
    trace.wrap_sync(monkeypatch, management_guard, "clear_ack")
    return trace


# ── normalising ──────────────────────────────────────────────────────────────────────────────────────────────────────────

class Labels:
    """uuid -> stable label. ``peek`` (no new labels) is for sorting rows before the labels of unknown ids are handed out."""

    def __init__(self):
        self.known, self.count, self.peek = {}, 0, False

    def add(self, value, label):
        self.known[str(value)] = label

    def get(self, value):
        value = str(value)
        if value not in self.known:
            if self.peek:
                return "<uuid>"
            self.count += 1
            self.known[value] = f"<id{self.count}>"
        return self.known[value]


def _host_key(item):
    if isinstance(item, str):
        return item
    for key in ("host_id", "host_name", "host"):
        if isinstance(item, dict) and key in item:
            return f"{item[key]}"
    return None


def norm(value, labels, key=None):
    if isinstance(value, dict):
        return {k: norm(v, labels, k) for k, v in sorted(value.items()) if k not in VOLATILE_COLUMNS and k not in ADDED_KEYS}
    if isinstance(value, (list, tuple)):
        items = [norm(v, labels, key) for v in value]
        # The order in which a list names several firewalls follows their (random) ids: it is not part of the behaviour.
        keys = [_host_key(i) for i in items]
        if items and all(k is not None for k in keys) and (all(isinstance(i, str) and i.startswith("host:") for i in items)
                                                            or all(isinstance(i, dict) for i in items)):
            items = [i for _k, i in sorted(zip(keys, items), key=lambda pair: pair[0])]
        return items
    if isinstance(value, uuid.UUID):
        return labels.get(value)
    if isinstance(value, datetime):
        return "<datetime>"
    if isinstance(value, str):
        out = UUID_RE.sub(lambda m: labels.get(m.group(0)), value)
        out = CONFIG_KEY_RE.sub("<config-key>", HEX64_RE.sub("<hex64>", out))
        return DATETIME_RE.sub("<datetime>", out)
    return value


def by_firewall(calls):
    """The calls to the firewalls, grouped by firewall (the order of the firewalls is random), the order within one firewall kept."""
    return sorted(calls, key=lambda c: c[1].split("/", 1)[0]) if calls else calls


async def dump_tables(labels):
    out = {}
    async with engine.connect() as conn:
        for table in Base.metadata.sorted_tables:
            if table.name in SKIP_TABLES or table.name.startswith("guarded_change_"):     # Guarded Change's own tables: newer than the record
                continue
            rows = [dict(r) for r in (await conn.execute(select(table))).mappings().all()]
            if table.name == "audit_events":     # 1.48 (security review, OPX-06): a hierarchy request has an entry of its own; checked in test_secreview_audit.py.
                rows = [r for r in rows if not str((r["details"] or {}).get("path", "")).startswith("/api/policy-hierarchy/")]   # left out before labels are handed out
            if table.name == "governance_settings":                       # Guarded Change's switches: newer than the record,
                rows = [{k: v for k, v in r.items() if not k.startswith("guarded_change_")} for r in rows]   # not part of any deploy
            if not rows:
                continue
            labels.peek = True
            rows.sort(key=lambda r: json.dumps(norm(r, labels), sort_keys=True, default=str))
            labels.peek = False
            out[table.name] = [norm(r, labels) for r in rows]
    return out


# ── the scenarios ────────────────────────────────────────────────────────────────────────────────────────────────────────

def _blocks(host="fw1"):
    return lambda *a, **k: {"hosts": [{"host_id": "x", "host_name": host, "status": "ok", "risk": "blocks", "opnexus_address_known": True,
                                       "findings": [{"sure": True, "who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "reason": "rule"}]}],
                            "risk": "blocks"}


def _unknown(host="fw1"):
    return lambda *a, **k: {"hosts": [{"host_id": "x", "host_name": host, "status": "ok", "risk": "unknown", "opnexus_address_known": False,
                                       "findings": [{"sure": False, "who": "opnexus", "reason": "no_source"}]}], "risk": "unknown"}


def _raises(code, status=409, **params):
    def raiser(*a, **k):
        raise api_error(status, code, **params)
    return raiser


class Scenario:
    def __init__(self, name, *, hosts=1, body="none", canned=None, kinds=None, setup=None, snat="hybrid", add_status=200, twice=False, disable=False):
        self.name, self.hosts, self.body, self.canned, self.kinds = name, hosts, body, canned or {}, kinds
        self.setup, self.snat, self.add_status, self.twice, self.disable = setup, snat, add_status, twice, disable


def _guard_label(kind):
    return KINDS[kind].guard


def scenarios():
    S = Scenario
    out = [
        S("plain"),
        S("token_ok", body="token"),
        S("token_stale", body="stale"),
        S("token_ack_ok", body="token_ack"),
        S("pending_open_second_deploy", twice=True),
        S("no_target_enabled", disable=True),
        S("two_hosts", hosts=2),
        S("two_hosts_token", hosts=2, body="token"),
        S("two_hosts_interface_differs", hosts=2, canned={"check_interface_consistency": lambda *a, **k: {"fw1": "LAN", "fw2": "DMZ"}}),
        S("two_hosts_alias_differs", hosts=2, canned={"check_alias_consistency": lambda *a, **k: {"fw1": "10.0.0.1", "fw2": "10.0.0.2"}}),
        S("aliases_not_settled", canned={"ensure_aliases_settled": _raises(ErrorCode.UPSTREAM_REJECTED, status=409, reason="alias pending")}),
        S("gate_refuses", canned={"gate": _raises(ErrorCode.UPSTREAM_REJECTED, status=409, reason="approval")}),
        S("gate_refuses_stale_token", body="stale", canned={"gate": _raises(ErrorCode.UPSTREAM_REJECTED, status=409, reason="approval")}),
        S("firewall_refuses_the_write", add_status=500),
        S("maintenance_blocks", setup="maintenance"),
        S("unknown_object", setup="ghost"),
    ]
    return out


GUARD_SCENARIOS = [("guard_blocks", _blocks, "none"), ("guard_blocks_acknowledged", _blocks, "ack"), ("guard_unknown", _unknown, "none"),
                   ("guard_unknown_acknowledged", _unknown, "ack"), ("guard_blocks_with_token_ack", _blocks, "token_ack")]


def cases():
    keys = []
    for name in KINDS:
        for sc in scenarios():
            keys.append((name, sc.name))
        for label, _maker, _b in GUARD_SCENARIOS:
            keys.append((name, label))
        if name == "alias":
            keys += [("alias", "capacity_exceeds"), ("alias", "capacity_ok"), ("alias", "capacity_then_guard_blocks")]
        if name == "outbound_nat":
            keys += [("outbound_nat", "snat_automatic")]
        if name == "rule":
            keys += [("rule", "comment_required"), ("rule", "comment_given"), ("rule", "comment_blank_required"), ("rule", "comment_given_guard_acknowledged"),
                     ("rule", "comment_given_firewall_refuses")]
    return keys


def _scenario_for(name, key):
    for sc in scenarios():
        if sc.name == key:
            return sc
    for label, maker, body in GUARD_SCENARIOS:
        if label == key:
            guard = _guard_label(name)
            return Scenario(label, body=body, canned={guard: maker()} if guard else {})
    kind = KINDS[name]
    if key == "capacity_exceeds":
        return Scenario(key, canned={"enforce_alias": _raises(ErrorCode.CAPACITY_EXCEEDED, host="fw1", limit=3000, after=3001)})
    if key == "capacity_ok":
        return Scenario(key, canned={"enforce_alias": lambda *a, **k: {"hosts": [], "risk": "none"}})
    if key == "capacity_then_guard_blocks":
        return Scenario(key, canned={"enforce_alias": _raises(ErrorCode.CAPACITY_EXCEEDED, host="fw1", limit=3000, after=3001), "check_alias": _blocks()})
    if key == "snat_automatic":
        return Scenario(key, snat="automatic")
    if key == "comment_required":
        return Scenario(key, setup="require_comment")
    if key == "comment_blank_required":
        return Scenario(key, setup="require_comment", body="blank_comment")
    if key == "comment_given":
        return Scenario(key, setup="require_comment", body="comment")
    if key == "comment_given_guard_acknowledged":
        return Scenario(key, body="comment_ack", canned={kind.guard: _blocks()})
    if key == "comment_given_firewall_refuses":
        return Scenario(key, body="comment", add_status=500)
    raise KeyError(key)


def _body(sc, token):
    return {"none": None,
            "token": {"preview_token": token},
            "stale": {"preview_token": ZERO},
            "token_ack": {"preview_token": token, "acknowledge_management_risk": True},
            "ack": {"preview_token": token, "acknowledge_management_risk": True},
            "comment": {"preview_token": token, "comment": "  planned change #42  "},
            "comment_ack": {"preview_token": token, "acknowledge_management_risk": True, "comment": "planned change #43"},
            "blank_comment": {"preview_token": token, "comment": "   "}}[sc.body]


async def run_case(client, respx_mock, monkeypatch, name, key):
    kind, sc = KINDS[name], _scenario_for(name, key)
    labels = Labels()
    bases = [f"https://fw{i + 1}.test" for i in range(sc.hosts)]
    firewalls = Firewalls(respx_mock, bases, snat=sc.snat, add_status=sc.add_status)
    group_id = None
    if kind.hierarchy:
        group = await test_policy_hierarchy._create_group(client, "Root")
        group_id = group["id"]
        hosts = [await test_policy_hierarchy._create_host_in_group(client, f"fw{i + 1}", base, group_id) for i, base in enumerate(bases)]
    else:
        hosts = [await test_rules._create_host(client, f"fw{i + 1}", base) for i, base in enumerate(bases)]
    for host in hosts:
        labels.add(host["id"], f"host:{host['name']}")
    object_id = await kind.create(client, [h["id"] for h in hosts], group_id)
    labels.add(object_id, "object")
    if sc.disable:
        for host in hosts:
            assert (await client.patch(f"/api/hosts/{host['id']}", json={"enabled": False})).status_code == 200
    if sc.setup == "maintenance":
        async with SessionLocal() as db:
            db.add(HostOperation(host_id=uuid.UUID(hosts[0]["id"]), host_name="fw1", actor="someone", action="reboot", status="submitted",
                                 expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="f" * 64, snapshot={}))
            await db.commit()
    if sc.setup == "require_comment":
        assert (await client.put("/api/settings/governance", json={"require_deploy_comment": True})).status_code == 200
    target_id = uuid.uuid4() if sc.setup == "ghost" else object_id
    token = (await client.get(kind.url(kind.preview_path, object_id))).json()["token"]

    trace = install_trace(monkeypatch, firewalls, kind, canned=sc.canned)
    start = len(firewalls.calls)
    answers = []
    for _ in range(2 if sc.twice else 1):
        resp = await client.post(kind.url(kind.deploy_path, target_id), json=_body(sc, token))
        answers.append({"status": resp.status_code, "body": norm(resp.json() if resp.content else None, labels)})
    record = {"answers": answers, "trace": norm(trace.events, labels), "firewall_calls": by_firewall(norm(firewalls.calls[start:], labels))}
    record["tables"] = await dump_tables(labels)
    return record


def first_difference(a, b, path=""):
    """Where two records first differ, as a readable path (a failing equivalence test must say WHAT changed)."""
    if type(a) is not type(b):
        return f"{path}: {a!r} != {b!r}"
    if isinstance(a, dict):
        for key in sorted(set(a) | set(b)):
            if key not in a or key not in b:
                return f"{path}/{key}: only in {'new' if key in a else 'golden'}: {(a if key in a else b)[key]!r}"
            found = first_difference(a[key], b[key], f"{path}/{key}")
            if found:
                return found
        return None
    if isinstance(a, list):
        for i, (x, y) in enumerate(zip(a, b)):
            found = first_difference(x, y, f"{path}[{i}]")
            if found:
                return found
        return None if len(a) == len(b) else f"{path}: length {len(a)} != {len(b)}; extra: {(a if len(a) > len(b) else b)[min(len(a), len(b))]!r}"
    return None if a == b else f"{path}: {a!r} != {b!r}"


# ── the golden record ────────────────────────────────────────────────────────────────────────────────────────────────────

def _load_golden():
    return json.loads(GOLDEN.read_text()) if GOLDEN.exists() else {}


def _without_created(record):
    """RV18b O1: the audit entry of a deploy that created the object on the firewall carries ``created: true`` (new after the golden record was taken; it changes nothing on
    the deploy path itself). The flag is checked in tests/test_aliases.py; here it is left out so that the record still proves the path is unchanged."""
    for row in (record.get("tables") or {}).get("audit_events") or []:
        if isinstance(row.get("details"), dict):
            row["details"].pop("created", None)
    return record


@pytest.mark.parametrize("name,key", cases())
@pytest.mark.asyncio
async def test_the_deploy_path_is_unchanged(client, respx_mock, monkeypatch, name, key):
    record = await run_case(client, respx_mock, monkeypatch, name, key)
    record = _without_created(json.loads(json.dumps(record, default=str)))
    if RECORD:
        golden = _load_golden()
        golden[f"{name}/{key}"] = record
        GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN.write_text(json.dumps(golden, indent=1, sort_keys=True) + "\n")
        return
    expected = _load_golden().get(f"{name}/{key}")
    assert expected is not None, f"no golden record for {name}/{key}: record it with RECORD_DEPLOY_EQUIVALENCE=1 on the parent commit"
    for part in ("answers", "trace", "firewall_calls", "tables"):
        assert record[part] == expected[part], first_difference(record[part], expected[part], part)


# ── the bulk deploy of rules (the loop around the same path) ─────────────────────────────────────────────────────────────────

BULK_CASES = ["bulk_two_rules", "bulk_stale_token_and_unknown_rule", "bulk_gate_refuses_one", "bulk_guard_blocks_second_acknowledged",
              "bulk_firewall_refuses", "bulk_duplicate_items_and_comment", "bulk_unexpected_error_stops"]


async def run_bulk(client, respx_mock, monkeypatch, key):
    labels = Labels()
    firewalls = Firewalls(respx_mock, ["https://fw1.test"], add_status=500 if key == "bulk_firewall_refuses" else 200)
    host = await test_rules._create_host(client, "fw1", "https://fw1.test")
    labels.add(host["id"], "host:fw1")
    first = await _post(client, "/api/rules", test_rules._rule_payload([host["id"]], description="first"))
    second = await _post(client, "/api/rules", test_rules._rule_payload([host["id"]], description="second", destination_port="443"))
    labels.add(first, "rule:first")
    labels.add(second, "rule:second")
    tokens = {rid: (await client.get(f"/api/rules/{rid}/preview")).json()["token"] for rid in (first, second)}
    ghost = str(uuid.uuid4())
    canned = {}
    items = [{"rule_id": first, "preview_token": tokens[first]}, {"rule_id": second, "preview_token": tokens[second]}]
    body = {"items": items}
    if key == "bulk_stale_token_and_unknown_rule":
        body = {"items": [{"rule_id": first, "preview_token": ZERO}, {"rule_id": ghost, "preview_token": ZERO}, items[1]]}
    elif key == "bulk_gate_refuses_one":
        calls = {"n": 0}

        def gate(key_, db, obj, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise api_error(409, ErrorCode.UPSTREAM_REJECTED, reason="approval")
        canned = {"gate": gate}
    elif key == "bulk_guard_blocks_second_acknowledged":
        def check(db, rule, hosts, **k):      # by rule, not by call: the guard is asked twice per deploy (1.48 review E4)
            return _blocks()() if rule.description == "second" else {"hosts": [], "risk": "none"}
        canned = {"check_rule": check}
        body = {"items": [items[0], {**items[1], "acknowledge_management_risk": True}]}
    elif key == "bulk_duplicate_items_and_comment":
        body = {"items": [items[0], items[0], items[1]], "comment": " bulk change "}
    elif key == "bulk_unexpected_error_stops":
        canned = {"deploy_rule": _raises_plain(RuntimeError("boom"))}
    trace = install_trace(monkeypatch, firewalls, KINDS["rule"], canned=canned)
    resp = await client.post("/api/rules/bulk/deploy", json=body)
    record = {"answers": [{"status": resp.status_code, "body": norm(resp.json(), labels)}], "trace": norm(trace.events, labels),
              "firewall_calls": by_firewall(norm(firewalls.calls, labels))}
    record["tables"] = await dump_tables(labels)
    return record


def _raises_plain(exc):
    def raiser(*a, **k):
        raise exc
    return raiser


@pytest.mark.parametrize("key", BULK_CASES)
@pytest.mark.asyncio
async def test_the_bulk_deploy_is_unchanged(client, respx_mock, monkeypatch, key):
    record = _without_created(json.loads(json.dumps(await run_bulk(client, respx_mock, monkeypatch, key), default=str)))
    if RECORD:
        golden = _load_golden()
        golden[f"bulk/{key}"] = record
        GOLDEN.write_text(json.dumps(golden, indent=1, sort_keys=True) + "\n")
        return
    expected = _load_golden().get(f"bulk/{key}")
    assert expected is not None, f"no golden record for bulk/{key}"
    for part in ("answers", "trace", "firewall_calls", "tables"):
        assert record[part] == expected[part], first_difference(record[part], expected[part], part)
