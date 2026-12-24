"""Validation of an IDS/IPS profile (1.47 B-3): everything that can be decided without a firewall. The answer to a bad value is 422 IDS_PROFILE_INVALID with the field
and a short reason word (``required``, ``too_many``, ``not_allowed``, ``duplicate``, ``out_of_range``, ``format``); what needs a firewall (does it offer the rule set, is the
interface there) is the target check. Returns the normalized fields (sorted lists, stripped text), ready to be stored."""
from __future__ import annotations

import ipaddress
import re
import uuid
from typing import Any

from app.errors import ErrorCode, api_error
from app.services import ids_download_plan
from app.services import ids_wire as w
from app.services import variables_service

MAX_POLICIES = 200
MAX_USER_RULES = 200
MAX_OVERRIDES = 100
MAX_RULESETS = 200
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}\Z")
WORD_RE = re.compile(r"^[A-Za-z0-9_.-]{0,32}\Z")
FINGERPRINT_RE = re.compile(r"^([0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2}\Z")
PROBE_KINDS = ("ping", "tcp")
ALIAS_RE = re.compile(r"^[!$]?[A-Za-z_][A-Za-z0-9_-]{0,63}\Z")          # the name of an alias or a Suricata variable ($HOME_NET), nothing that looks like an address
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def bad(field: str, reason: str):
    return api_error(422, ErrorCode.IDS_PROFILE_INVALID, field=field, reason=reason)


def _text(field: str, value: Any, *, limit: int, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str) or CONTROL.search(value):
        raise bad(field, "format")
    value = value.strip()
    if required and not value:
        raise bad(field, "required")
    if len(value) > limit:
        raise bad(field, "too_long")
    return value


def _flag(field: str, value: Any, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise bad(field, "format")
    return value


def _int(field: str, value: Any, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) and not (isinstance(value, str) and value.strip().lstrip("-").isdigit()):
        raise bad(field, "format")
    number = int(value)
    if not low <= number <= high:
        raise bad(field, "out_of_range")
    return number


def _list(field: str, value: Any, limit: int) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise bad(field, "format")
    if len(value) > limit:
        raise bad(field, "too_many")
    return value


def interfaces(value: Any, *, required: bool) -> list[str]:
    out: list[str] = []
    for raw in _list("interfaces", value, 32):
        item = _text("interfaces", raw, limit=64, required=True)
        if "{{" in item or "}}" in item:
            try:
                item = variables_service.validate_interface_field(item)
            except ValueError:
                raise bad("interfaces", "format") from None
        elif not variables_service.INTERFACE_RE.match(item):
            raise bad("interfaces", "format")
        if item not in out:
            out.append(item)
    if required and not out:
        raise bad("interfaces", "required")
    return sorted(out)


def homenet(value: Any) -> list[str]:
    out = []
    for raw in _list("homenet", value, 64):
        try:
            net = str(ipaddress.ip_network(_text("homenet", raw, limit=64, required=True), strict=False))
        except ValueError:
            raise bad("homenet", "format") from None
        if net not in out:
            out.append(net)
    return sorted(out)


def logging(value: Any) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict) or set(value) - set(w.LOGGING_KEYS):
        raise bad("logging", "not_allowed")
    out: dict = {}
    for name in ("syslog", "syslog_eve", "log_payload"):
        if value.get(name) is not None:
            out[name] = _flag(f"logging.{name}", value[name], False)
    if value.get("alert_logrotate") not in (None, ""):
        out["alert_logrotate"] = _text("logging.alert_logrotate", value["alert_logrotate"], limit=16)
        if not re.fullmatch(r"[A-Za-z0-9]{1,16}", out["alert_logrotate"]):
            raise bad("logging.alert_logrotate", "format")
    if value.get("alert_save_logs") is not None:
        out["alert_save_logs"] = _int("logging.alert_save_logs", value["alert_save_logs"], 1, 99)
    return out


def rulesets(value: Any) -> list[str]:
    out = []
    for raw in _list("rulesets", value, MAX_RULESETS):
        name = _text("rulesets", raw, limit=120, required=True)
        if "," in name or "/" in name or "\\" in name:
            raise bad("rulesets", "not_allowed")
        if name not in out:
            out.append(name)
    return sorted(out)


def _keyed(field: str, rows: list, build) -> list[dict]:
    seen: set[str] = set()
    out = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise bad(f"{field}[{index}]", "format")
        key = _text(f"{field}[{index}].key", row.get("key"), limit=40, required=True)
        if not KEY_RE.match(key):
            raise bad(f"{field}[{index}].key", "format")
        if key in seen:
            raise bad(f"{field}[{index}].key", "duplicate")
        seen.add(key)
        out.append({"key": key, **build(f"{field}[{index}]", row)})
    return sorted(out, key=lambda i: i["key"])


def policies(value: Any, sets: list[str]) -> list[dict]:
    def build(at: str, row: dict) -> dict:
        action = sorted({a for a in _list(f"{at}.action", row.get("action"), 3)})
        if set(action) - set(w.POLICY_ACTIONS):
            raise bad(f"{at}.action", "not_allowed")
        files = sorted({_text(f"{at}.rulesets", f, limit=120, required=True) for f in _list(f"{at}.rulesets", row.get("rulesets"), MAX_RULESETS)})
        if set(files) - set(sets):
            raise bad(f"{at}.rulesets", "not_in_profile")
        content = sorted({_text(f"{at}.content", c, limit=200, required=True) for c in _list(f"{at}.content", row.get("content"), 50)})
        if any("," in c for c in content):
            raise bad(f"{at}.content", "not_allowed")
        new_action = _text(f"{at}.new_action", row.get("new_action") or "alert", limit=16)
        if new_action not in w.NEW_ACTIONS:
            raise bad(f"{at}.new_action", "not_allowed")
        return {"description": _text(f"{at}.description", row.get("description"), limit=255), "enabled": _flag(f"{at}.enabled", row.get("enabled"), True),
                "prio": _int(f"{at}.prio", row.get("prio", 0), 0, 9999), "action": action, "rulesets": files, "content": content, "new_action": new_action}
    return _keyed("policies", _list("policies", value, MAX_POLICIES), build)


def _network_ok(item: str) -> bool:
    try:
        ipaddress.ip_network(item, strict=False)
        return True
    except ValueError:
        return False


def rule_address(field: str, value: Any) -> str:
    """The source or destination of a user rule: empty (any), ``any``, addresses or networks (a list is allowed) or the name of an alias. A value that looks like an address and
    is none (``999.1.1.1/99``) is refused here, not first by the firewall after it was touched (UI acceptance U2 U11)."""
    text = _text(field, value, limit=200)
    if text == "" or text.lower() == "any":
        return text
    for item in re.split(r"[\s,]+", text):
        if item and not (_network_ok(item) or ALIAS_RE.match(item)):
            raise bad(field, "address")
    return text


def probe_target(field: str, value: Any) -> str:
    """The address of a watch check: an IP address or a host name."""
    text = _text(field, value, limit=255, required=True)
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        pass
    if not HOSTNAME_RE.match(text) or re.fullmatch(r"[\d.]+", text):
        raise bad(field, "address")
    return text


def user_rules(value: Any) -> list[dict]:
    def build(at: str, row: dict) -> dict:
        action = _text(f"{at}.action", row.get("action") or "alert", limit=8)
        if action not in w.USER_ACTIONS:
            raise bad(f"{at}.action", "not_allowed")
        fingerprint = _text(f"{at}.fingerprint", row.get("fingerprint"), limit=59)
        if fingerprint and not FINGERPRINT_RE.match(fingerprint):
            raise bad(f"{at}.fingerprint", "format")
        return {"description": _text(f"{at}.description", row.get("description"), limit=255, required=True), "enabled": _flag(f"{at}.enabled", row.get("enabled"), True),
                "source": rule_address(f"{at}.source", row.get("source")), "destination": rule_address(f"{at}.destination", row.get("destination")),
                "fingerprint": fingerprint, "action": action, "bypass": _flag(f"{at}.bypass", row.get("bypass"), False)}
    return _keyed("user_rules", _list("user_rules", value, MAX_USER_RULES), build)


def overrides(value: Any) -> list[dict]:
    seen: set[int] = set()
    out = []
    for index, row in enumerate(_list("overrides", value, MAX_OVERRIDES)):
        at = f"overrides[{index}]"
        if not isinstance(row, dict):
            raise bad(at, "format")
        sid = _int(f"{at}.sid", row.get("sid"), 1, 4294967295)
        if sid in seen:
            raise bad(f"{at}.sid", "duplicate")
        seen.add(sid)
        action = _text(f"{at}.action", row.get("action") or "alert", limit=8)
        if action not in w.OVERRIDE_ACTIONS:
            raise bad(f"{at}.action", "not_allowed")
        out.append({"sid": sid, "action": action})
    return sorted(out, key=lambda i: i["sid"])


def probes(value: Any) -> list[dict]:
    out = []
    for index, row in enumerate(_list("probes", value, 10)):
        at = f"probes[{index}]"
        if not isinstance(row, dict) or row.get("type") not in PROBE_KINDS:
            raise bad(at, "format")
        # Only a tcp check has a port. A ping check carries none: a stale port left over from switching the type is dropped, not validated.
        port = None
        if row["type"] == "tcp":
            if row.get("port") in (None, ""):
                raise bad(f"{at}.port", "required")
            port = _int(f"{at}.port", row["port"], 1, 65535)
        out.append({"type": row["type"], "target": probe_target(f"{at}.target", row.get("target")), "port": port})
    return out


def download_schedule(value: Any) -> dict:
    """The rule update plan (ids_download_plan): empty = the profile does not manage the update job of the firewall."""
    if value is None or value == {}:
        return {}
    try:
        return ids_download_plan.validate(value)
    except ValueError as exc:
        field = str(exc)
        raise bad(field, "format" if field == "schedule" or field.endswith("token_property") or field.endswith("enabled") else "out_of_range") from exc


def wave_list(value: Any) -> list[dict]:
    """The waves of a roll-out over several firewalls: ``[{"label", "host_ids": [...], "group_ids": [...], "soak_minutes"}]``, at most 10, no firewall twice. An empty list means
    "OPNexus plans the waves" (canary first); the ids are checked against the targets when the roll-out is planned, not here."""
    if value in (None, ""):
        return []
    if not isinstance(value, list) or len(value) > 10:
        raise bad("waves", "too_many" if isinstance(value, list) else "format")
    out: list[dict] = []
    seen: set[str] = set()
    for index, row in enumerate(value):
        at = f"waves[{index}]"
        if not isinstance(row, dict):
            raise bad(at, "format")
        ids: dict[str, list[str]] = {}
        for key in ("host_ids", "group_ids"):
            items = row.get(key) or []
            if not isinstance(items, list) or len(items) > 500:
                raise bad(f"{at}.{key}", "format")
            clean = []
            for item in items:
                try:
                    clean.append(str(uuid.UUID(str(item))))
                except ValueError as exc:
                    raise bad(f"{at}.{key}", "format") from exc
            if len(set(clean)) != len(clean):
                raise bad(f"{at}.{key}", "duplicate")
            ids[key] = sorted(clean)
        for host_id in ids["host_ids"]:
            if host_id in seen:
                raise bad(f"{at}.host_ids", "duplicate")
            seen.add(host_id)
        if not ids["host_ids"] and not ids["group_ids"]:
            raise bad(at, "required")
        out.append({"label": _text(f"{at}.label", row.get("label"), limit=60), **ids, "soak_minutes": _int(f"{at}.soak_minutes", row.get("soak_minutes", 0), 0, 1440)})
    return out


def normalize(data: dict) -> dict:
    """The stored fields of a profile out of a request body (create and edit have the same fields)."""
    mode = data.get("mode") or "ids"
    if mode not in ("ids", "ips"):
        raise bad("mode", "not_allowed")
    engine = data.get("ips_engine") or "netmap"
    if engine not in ("netmap", "divert"):
        raise bad("ips_engine", "not_allowed")
    enabled = _flag("enabled", data.get("enabled"), True)
    sets = rulesets(data.get("rulesets"))
    mpm = _text("mpm_algo", data.get("mpm_algo"), limit=32)
    detect = _text("detect_profile", data.get("detect_profile"), limit=32)
    if not WORD_RE.match(mpm):
        raise bad("mpm_algo", "format")
    if not WORD_RE.match(detect):
        raise bad("detect_profile", "format")
    schedule = download_schedule(data.get("schedule"))
    waves = wave_list(data.get("waves"))
    return {
        "name": _text("name", data.get("name"), limit=120, required=True), "description": _text("description", data.get("description"), limit=2000),
        "enabled": enabled, "mode": mode, "ips_engine": engine if mode == "ips" else "netmap",
        "interfaces": interfaces(data.get("interfaces"), required=enabled), "promisc": _flag("promisc", data.get("promisc"), False), "homenet": homenet(data.get("homenet")),
        "mpm_algo": mpm, "detect_profile": detect, "logging": logging(data.get("logging")), "rulesets": sets,
        "policies": policies(data.get("policies"), sets), "user_rules": user_rules(data.get("user_rules")), "overrides": overrides(data.get("overrides")),
        "probes": probes(data.get("probes")), "observe_seconds": _int("observe_seconds", data.get("observe_seconds", 180), 60, 900),
        "schedule": schedule, "waves": waves,
    }
