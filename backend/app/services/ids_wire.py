"""IDS/IPS profile payload <-> OPNsense calls (1.47, B-3, S2). Pure functions: no database, no network, no clock.

The PAYLOAD is the version-independent form of the IDS state that OPNexus manages (``last_payload``, ``previous_payload``, the desired state built from a
profile)::

    {"enabled": bool, "mode": "ids"|"ips", "ips_engine": "netmap"|"divert", "interfaces": [str], "promisc": bool, "homenet": [str],
     "mpm_algo": str, "detect_profile": str,
     "logging": {"syslog": bool, "syslog_eve": bool, "alert_logrotate": str, "alert_save_logs": int, "log_payload": bool},
     "rulesets": [file name], "policies": [{"key", "description", "enabled", "prio", "action": [str], "rulesets": [file name], "content": [str], "new_action"}],
     "user_rules": [{"key", "description", "enabled", "source", "destination", "fingerprint", "action", "bypass"}],
     "overrides": [{"sid", "action": "alert"|"drop"|"disable"}]}

A value of ``None`` / an empty string / an empty list in the DESIRED general settings means "keep what the firewall has" (the field is never sent): that holds for
``homenet``, ``mpm_algo``, ``detect_profile`` and every key left out of ``logging``. The performance fields (``divert_listeners``, ``defaultPacketSize``,
``detect.toclient_groups/toserver_groups``) and ``eveLog.*`` are never part of the payload, so OPNexus never sends them.

Field form (S0, read from the source of opnsense/core 23.7, 24.7, 25.7, 26.1 and master): up to 25.7 the IDS mode is the switch ``general.ips`` (0/1, netmap), from 26.1 on
``general.mode`` = ``pcap`` | ``netmap`` | ``divert`` (migration M1_1_2: ``ips=1`` becomes ``mode=netmap``). The form is found in the ANSWER (``mode`` or ``ips`` in
``general``), not in a version number, and a firewall is never written with both. Policies point at the UUID of a rule set node, never at the file name; the UUIDs differ
on every firewall, so OPNexus keeps file names and translates when it writes (``to_wire_policy``).

Ownership: OPNexus manages only the policies and user rules IT created (``item_uuids`` of the deployment: key -> uuid on that firewall). Local ones stay untouched. Per-signature
adjustments (``overrides``) belong to the profile for the SIDs it lists; other SIDs stay.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SHAPE_MODE = "mode"
SHAPE_IPS = "ips"
MODES = ("pcap", "netmap", "divert")
LOGGING_KEYS = ("syslog", "syslog_eve", "alert_logrotate", "alert_save_logs", "log_payload")
OVERRIDE_ACTIONS = ("alert", "drop", "disable")
POLICY_ACTIONS = ("disable", "alert", "drop")
NEW_ACTIONS = ("default", "alert", "drop", "disable")
USER_ACTIONS = ("alert", "drop", "pass")
GROUPS = ("policies", "user_rules", "overrides")


def flag(value: Any) -> bool:
    return str(value).strip().lower() in ("1", "yes", "true")


def _text(value: Any, limit: int = 255) -> str:
    return "" if value is None else str(value).strip()[:limit]


def selected(options: Any) -> list[str]:
    """The keys the firewall marks as selected in an option field ``{key: {"value": label, "selected": 0|1}}``; the empty key is no choice."""
    if not isinstance(options, dict):
        return []
    return [str(k) for k, v in options.items() if k not in ("", None) and isinstance(v, dict) and flag(v.get("selected"))]


def keys(options: Any) -> list[str]:
    """Every choice an option field offers."""
    return [str(k) for k in options if k not in ("", None)] if isinstance(options, dict) else []


def _list(value: Any) -> list[str]:
    """A list field as a plain comma list (``a,b``), as an option field, or as a list."""
    if isinstance(value, dict):
        picked = selected(value)
        return picked if picked or not any(isinstance(v, dict) for v in value.values()) else picked
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [part.strip() for part in str(value or "").split(",") if part.strip()]


# ── reading the general settings ─────────────────────────────────────────────────────────────────────────────────────────────────

def detect_shape(general: Any) -> str | None:
    """"mode" (26.1 and later), "ips" (up to 25.7) or None (neither field: not a form OPNexus knows, nothing is written)."""
    if not isinstance(general, dict):
        return None
    if "mode" in general:
        return SHAPE_MODE
    if "ips" in general:
        return SHAPE_IPS
    return None


def parse_general(answer: Any) -> dict | None:
    """``{"shape", "general": normalized general part of the payload, "choices": what this firewall offers}`` out of `ids/settings/get`; None when the answer has no `general`
    or no known field form. A field the answer lacks stays ``None`` in ``general`` (kept on write)."""
    general = (answer.get("ids") or {}).get("general") if isinstance(answer, dict) and isinstance(answer.get("ids"), dict) else None
    shape = detect_shape(general)
    if shape is None:
        return None
    if shape == SHAPE_MODE:
        picked = selected(general.get("mode"))
        mode_name = picked[0] if picked else ""
        mode = "ips" if mode_name in ("netmap", "divert") else "ids"
        engine = mode_name if mode_name in ("netmap", "divert") else "netmap"
        mode_choices = keys(general.get("mode"))
    else:
        mode = "ips" if flag(general.get("ips")) else "ids"
        engine = "netmap"
        mode_choices = ["pcap", "netmap"]
    detect = general.get("detect") if isinstance(general.get("detect"), dict) else {}
    profile = selected(detect.get("Profile"))
    mpm = selected(general.get("MPMAlgo"))
    rotate = selected(general.get("AlertLogrotate"))
    homenet = general.get("homenet")

    def opt_flag(name: str) -> bool | None:
        return flag(general[name]) if name in general else None

    def opt_int(name: str) -> int | None:
        try:
            return int(str(general[name]).strip()) if name in general and str(general[name]).strip() != "" else None
        except ValueError:
            return None

    update_cron = selected(general.get("UpdateCron")) if "UpdateCron" in general else []
    return {
        "shape": shape,
        "update_cron": update_cron[0] if update_cron else None,
        "general": {
            "enabled": flag(general.get("enabled")), "mode": mode, "ips_engine": engine, "interfaces": sorted(selected(general.get("interfaces"))),
            "promisc": flag(general.get("promisc")), "homenet": sorted(_list(homenet)) if homenet is not None else None,
            "mpm_algo": mpm[0] if mpm else ("" if "MPMAlgo" in general else None), "detect_profile": profile[0] if profile else ("" if "Profile" in detect else None),
            "logging": {"syslog": opt_flag("syslog"), "syslog_eve": opt_flag("syslog_eve"), "alert_logrotate": rotate[0] if rotate else None,
                        "alert_save_logs": opt_int("AlertSaveLogs"), "log_payload": opt_flag("LogPayload")},
        },
        "choices": {"modes": mode_choices, "interfaces": keys(general.get("interfaces")), "mpm_algo": keys(general.get("MPMAlgo")),
                    "detect_profile": keys(detect.get("Profile")), "alert_logrotate": keys(general.get("AlertLogrotate"))},
    }


# ── the rule update schedule (the cron job `general.UpdateCron` links) ─────────────────────────────────────────────────────────────

SCHEDULE_FIELDS = ("enabled", "hour", "minute")


def _digits(value: Any) -> int | None:
    text = str(value).strip() if value is not None else ""
    return int(text) if text.isdigit() else None


def parse_schedule(answer: Any, job: str | None) -> dict | None:
    """The row of the cron job ``job`` out of `cron/settings/searchJobs`: ``{"uuid", "enabled", "hour", "minute", "origin", "command", "parameters", ...}``. ``hour`` and ``minute``
    are ``None`` for anything but a plain number ("*/6"): OPNexus only manages a daily job at a fixed time and treats the rest as "different". None: no such job (yet)."""
    rows = answer.get("rows") if isinstance(answer, dict) else None
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and job and str(row.get("uuid")) == job:
            return {"uuid": job, "enabled": flag(row.get("enabled")), "hour": _digits(row.get("hours")), "minute": _digits(row.get("minutes")), "raw": f"{_text(row.get('minutes')) or '*'} {_text(row.get('hours')) or '*'} * * *", "origin": _text(row.get("origin")),
                    "command": _text(row.get("command")), "parameters": _text(row.get("parameters"), 255), "description": _text(row.get("description")),
                    "days": _text(row.get("days")) or "*", "months": _text(row.get("months")) or "*", "weekdays": _text(row.get("weekdays")) or "*", "who": _text(row.get("who")) or "root"}
    return None


def update_job_uuid(answer: Any, linked: str | None) -> str | None:
    """The cron job of the rule update ON THIS FIREWALL. ``general.UpdateCron`` links it, but after an HA sync the receiver's setting points at the job of the SOURCE (another
    uuid, not in this firewall's list): then the one job this firewall has that runs ``ids update`` (the one the IDS service registered) is the one. None when there is none, or
    more than one candidate (nothing is guessed)."""
    rows = answer.get("rows") if isinstance(answer, dict) else None
    rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    if linked and any(str(r.get("uuid")) == linked for r in rows):
        return linked
    found = [str(r.get("uuid")) for r in rows if _text(r.get("command")).strip() == "ids update" and r.get("uuid")]
    return found[0] if len(found) == 1 else linked


def cron_body(job: dict, *, enabled: bool, hour: int, minute: int) -> dict:
    """The body of `cron/settings/setJob/{uuid}`: the WHOLE job again with the new time and switch. A job another service registered refuses a body whose command or
    parameters differ from what it has (SettingsController::setJobAction), and an absent value counts as different, so they are always sent as they are."""
    return {"enabled": "1" if enabled else "0", "minutes": str(minute), "hours": str(hour), "days": job.get("days") or "*", "months": job.get("months") or "*",
            "weekdays": job.get("weekdays") or "*", "who": job.get("who") or "root", "command": job.get("command") or "", "parameters": job.get("parameters") or "",
            "description": job.get("description") or ""}


# ── reading the lists ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

def parse_rulesets(answer: Any) -> dict[str, dict]:
    """`listRulesets` -> ``{file name: {"enabled": bool, "downloaded": bool}}`` (``modified_local`` is null until the set was downloaded)."""
    rows = answer.get("rows") if isinstance(answer, dict) else None
    out: dict[str, dict] = {}
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and _text(row.get("filename")):
            out[_text(row.get("filename"))] = {"enabled": flag(row.get("enabled")), "downloaded": bool(row.get("modified_local"))}
    return out


def parse_policy_form(answer: Any) -> dict:
    """`getPolicy` (blank form): ``{"uuid_by_file": {file: uuid of its node}, "content": [every `key.value` filter offered]}``. Only SWITCHED ON rule sets have a uuid here."""
    policy = answer.get("policy") if isinstance(answer, dict) and isinstance(answer.get("policy"), dict) else {}
    options = policy.get("rulesets") if isinstance(policy.get("rulesets"), dict) else {}
    uuid_by_file = {_text(v.get("value")): str(k) for k, v in options.items() if k not in ("", None) and isinstance(v, dict) and _text(v.get("value"))}
    return {"uuid_by_file": uuid_by_file, "content": keys(policy.get("content"))}


def _rows(answer: Any) -> list[dict]:
    rows = answer.get("rows") if isinstance(answer, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def parse_policies(answer: Any, file_by_uuid: dict[str, str]) -> list[dict]:
    """`searchPolicy` rows -> items with their firewall ``uuid`` and the rule sets as FILE NAMES (a uuid that is no longer offered keeps its row text, then ``?<uuid>``)."""
    out = []
    for row in _rows(answer):
        uuid = _text(row.get("uuid"))
        if not uuid:
            continue
        uuids, names = _list(row.get("rulesets")), _list(row.get("%rulesets"))
        files = [file_by_uuid.get(u) or (names[i] if len(names) == len(uuids) and i < len(names) else f"?{u}") for i, u in enumerate(uuids)]
        out.append({"uuid": uuid, "description": _text(row.get("description")), "enabled": flag(row.get("enabled")), "prio": _int(row.get("prio"), 0),
                    "action": sorted(a.lower() for a in _list(row.get("action"))), "rulesets": sorted(files), "content": sorted(_list(row.get("content"))),
                    "new_action": (_text(row.get("new_action")) or "alert").lower()})
    return out


def parse_user_rules(answer: Any) -> list[dict]:
    out = []
    for row in _rows(answer):
        uuid = _text(row.get("uuid"))
        if uuid:
            out.append({"uuid": uuid, "description": _text(row.get("description")), "enabled": flag(row.get("enabled")), "source": _text(row.get("source")),
                        "destination": _text(row.get("destination")), "fingerprint": _text(row.get("fingerprint")),
                        "action": (_text(row.get("action")) or "alert").lower(), "bypass": flag(row.get("bypass"))})
    return out


def parse_overrides(answer: Any) -> list[dict]:
    out = []
    for row in _rows(answer):
        uuid, sid = _text(row.get("uuid")), _text(row.get("sid"))
        if uuid and sid.isdigit():
            out.append({"uuid": uuid, "sid": int(sid), "action": "disable" if not flag(row.get("enabled", "1")) else (_text(row.get("action")) or "alert").lower()})
    return out


def _int(value: Any, default: int) -> int:
    try:
        return int(str(value).strip())
    except ValueError:
        return default


# ── the state of one firewall, as the write path reads it ────────────────────────────────────────────────────────────────────────

@dataclass
class Live:
    """Everything the diff needs from one firewall. ``general`` None: the form is not known (nothing may be written)."""
    shape: str | None
    general: dict | None
    choices: dict
    rulesets: dict[str, dict]
    uuid_by_file: dict[str, str]
    content_options: list[str]
    policies: list[dict]
    user_rules: list[dict]
    overrides: list[dict]
    update_cron: str | None = None                        # uuid of the cron job `general.UpdateCron` links (None until the first reconfigure)
    schedule: dict | None = None                          # that job as `parse_schedule` reads it (None: no job, or the cron list is not readable)
    schedule_readable: bool = True                        # False: the API user lacks `page-system-cron` (or the read failed): the schedule is neither read nor written
    properties: dict | None = None                        # rule set properties by name -> sha256 of the value ("" = empty); NEVER the value (a token is a secret); None: not readable

    @property
    def file_by_uuid(self) -> dict[str, str]:
        return {u: f for f, u in self.uuid_by_file.items()}


def build_live(general: Any, rulesets: Any, form: Any, policies: Any, user_rules: Any, overrides: Any, *, cron: Any = None, cron_readable: bool = True,
               properties: dict | None = None) -> Live:
    parsed = parse_general(general) or {}
    if cron_readable:
        # after an HA sync the link names the source's job (live test D3), and the receiver's own list then shows NO selected option, so the link reads as empty (live test D4):
        # in both cases the one `ids update` job of this firewall is the one
        parsed["update_cron"] = update_job_uuid(cron, parsed.get("update_cron"))
    sets = parse_rulesets(rulesets)
    pform = parse_policy_form(form)
    by_uuid = {u: f for f, u in pform["uuid_by_file"].items()}
    return Live(shape=parsed.get("shape"), general=parsed.get("general"), choices=parsed.get("choices") or {}, rulesets=sets, uuid_by_file=pform["uuid_by_file"],
                content_options=pform["content"], policies=parse_policies(policies, by_uuid), user_rules=parse_user_rules(user_rules), overrides=parse_overrides(overrides),
                update_cron=parsed.get("update_cron"), schedule=parse_schedule(cron, parsed.get("update_cron")) if cron_readable else None, schedule_readable=cron_readable,
                properties=properties)


def managed_state(live: Live, owned: dict | None, sids: set[int] | None = None) -> dict:
    """The payload of what OPNexus manages on this firewall RIGHT NOW: the general part, the enabled rule sets, the policies and user rules it owns (``owned``:
    ``{"policies": {key: uuid}, ...}``) and the adjustments of the SIDs in ``sids`` plus the ones it owns. This is what the way back writes. An adjustment it does not own
    carries ``owned: False``: after the way back it stays a plain local adjustment of the firewall."""
    owned = owned or {}
    out: dict = {**(live.general or {}), "rulesets": sorted(f for f, s in live.rulesets.items() if s["enabled"])}
    for group, rows in (("policies", live.policies), ("user_rules", live.user_rules)):
        by_uuid = {u: k for k, u in (owned.get(group) or {}).items()}
        out[group] = sorted(({"key": by_uuid[r["uuid"]], **{k: v for k, v in r.items() if k != "uuid"}} for r in rows if r["uuid"] in by_uuid), key=lambda i: i["key"])
    owned_sids = {int(k) for k in (owned.get("overrides") or {})}
    wanted = (sids or set()) | owned_sids
    out["overrides"] = sorted(({"sid": r["sid"], "action": r["action"], "owned": r["sid"] in owned_sids} for r in live.overrides if r["sid"] in wanted), key=lambda i: i["sid"])
    if live.schedule is not None and live.schedule["hour"] is not None and live.schedule["minute"] is not None:
        out["schedule"] = {k: live.schedule[k] for k in SCHEDULE_FIELDS}        # the way back writes it again
    elif live.schedule is None and live.schedule_readable and live.update_cron is None:
        out["schedule"] = {"enabled": False, "hour": 0, "minute": 0}            # no job yet: the first reconfigure makes it switched OFF, so that is what the way back returns to
    return out


# ── the diff ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass
class Op:
    group: str                # "policies" | "user_rules" | "overrides"
    kind: str                 # "add" | "set" | "del"
    key: str
    uuid: str | None          # the item on the firewall (set, del)
    item: dict | None         # the desired item (add, set): payload form, rule sets as file names
    changes: list[str] = field(default_factory=list)      # the fields that differ (set)


@dataclass
class Plan:
    general: dict                                         # the fields to send (wire names, shape applied): empty = nothing to change
    general_changes: list[str]                            # payload names of the general fields that differ
    rulesets_on: list[str]
    rulesets_off: list[str]
    ops: list[Op]
    download: list[str]                                   # rule sets that are to be on and were never downloaded
    schedule: dict | None = None                          # {"enabled", "hour", "minute", "uuid"} to write to the update job (uuid None: the job does not exist yet, the first reconfigure makes it)
    properties: list[str] = field(default_factory=list)   # names of the rule set properties (a token) to write; the VALUES are not part of a plan

    @property
    def empty(self) -> bool:
        return not (self.general or self.rulesets_on or self.rulesets_off or self.ops or self.schedule or self.properties)


def _norm_policy(item: dict) -> dict:
    return {"description": _text(item.get("description")), "enabled": bool(item.get("enabled", True)), "prio": int(item.get("prio", 0)),
            "action": sorted(item.get("action") or []), "rulesets": sorted(item.get("rulesets") or []), "content": sorted(item.get("content") or []),
            "new_action": item.get("new_action") or "alert"}


def _norm_user(item: dict) -> dict:
    return {"description": _text(item.get("description")), "enabled": bool(item.get("enabled", True)), "source": _text(item.get("source")), "destination": _text(item.get("destination")),
            "fingerprint": _text(item.get("fingerprint")), "action": item.get("action") or "alert", "bypass": bool(item.get("bypass", False))}


_NORM = {"policies": _norm_policy, "user_rules": _norm_user, "overrides": lambda i: {"action": i["action"]}}


def _general_differences(desired: dict, live: dict) -> dict[str, Any]:
    """payload field -> desired value, for the fields the desired state names and the firewall has differently."""
    out: dict[str, Any] = {}
    for name in ("enabled", "promisc"):
        if desired.get(name) is not None and bool(desired[name]) != bool(live.get(name)):
            out[name] = bool(desired[name])
    if desired.get("mode") is not None and (desired["mode"] != live.get("mode") or (desired["mode"] == "ips" and desired.get("ips_engine") != live.get("ips_engine"))):
        out["mode"] = desired["mode"]
        out["ips_engine"] = desired.get("ips_engine") or "netmap"
    if desired.get("interfaces") is not None and sorted(desired["interfaces"]) != sorted(live.get("interfaces") or []):
        out["interfaces"] = sorted(desired["interfaces"])
    if desired.get("homenet") and sorted(desired["homenet"]) != sorted(live.get("homenet") or []):
        out["homenet"] = sorted(desired["homenet"])
    for name in ("mpm_algo", "detect_profile"):
        if desired.get(name) and desired[name] != live.get(name):
            out[name] = desired[name]
    wanted = desired.get("logging") or {}
    current = live.get("logging") or {}
    for name in LOGGING_KEYS:
        if wanted.get(name) is not None and wanted[name] != current.get(name):
            out.setdefault("logging", {})[name] = wanted[name]
    return out


def general_body(changes: dict[str, Any], shape: str) -> dict:
    """The part of `ids/settings/set` for the changed general fields, in the field form of the firewall. Never both ``mode`` and ``ips``; ``divert`` on the old form is a
    ValueError (the target check refuses it before, this is the last line of defence)."""
    body: dict[str, Any] = {}
    if "enabled" in changes:
        body["enabled"] = "1" if changes["enabled"] else "0"
    if "mode" in changes:
        if shape == SHAPE_MODE:
            body["mode"] = "pcap" if changes["mode"] == "ids" else changes["ips_engine"]
        elif changes["mode"] == "ips" and changes.get("ips_engine") == "divert":
            raise ValueError("divert needs OPNsense 26.1 or later")
        else:
            body["ips"] = "1" if changes["mode"] == "ips" else "0"
    if "promisc" in changes:
        body["promisc"] = "1" if changes["promisc"] else "0"
    if "interfaces" in changes:
        body["interfaces"] = ",".join(changes["interfaces"])
    if "homenet" in changes:
        body["homenet"] = ",".join(changes["homenet"])
    if "mpm_algo" in changes:
        body["MPMAlgo"] = changes["mpm_algo"]
    if "detect_profile" in changes:
        body["detect"] = {"Profile": changes["detect_profile"]}
    log = changes.get("logging") or {}
    for name, wire in (("syslog", "syslog"), ("syslog_eve", "syslog_eve"), ("log_payload", "LogPayload")):
        if name in log:
            body[wire] = "1" if log[name] else "0"
    if "alert_logrotate" in log:
        body["AlertLogrotate"] = log["alert_logrotate"]
    if "alert_save_logs" in log:
        body["AlertSaveLogs"] = str(log["alert_save_logs"])
    return body


def plan(desired: dict, live: Live, owned: dict | None, *, delete_unlisted: bool = True, token_digests: dict[str, str] | None = None, force_download: bool = False) -> Plan:
    """What has to be written so that ``live`` becomes ``desired``. ``owned``: the items OPNexus owns on this firewall (key -> uuid per group). Items the firewall has that OPNexus
    does not own are never touched, except an adjustment of a SID the desired state lists (it is taken over). The rule sets the desired state does not list are switched off.
    ``delete_unlisted``: delete the owned items that the desired state no longer has (False: only a partial desired state is applied)."""
    owned = owned or {}
    shape = live.shape or SHAPE_MODE
    changes = _general_differences(desired, live.general or {})
    want_sets = set(desired.get("rulesets") or [])
    have_sets = {f for f, s in live.rulesets.items() if s["enabled"]}
    on = sorted(want_sets - have_sets)
    off = sorted(have_sets - want_sets)
    ops: list[Op] = []
    live_by_uuid = {"policies": {r["uuid"]: r for r in live.policies}, "user_rules": {r["uuid"]: r for r in live.user_rules}}
    live_override_by_sid = {r["sid"]: r for r in live.overrides}
    for group in GROUPS:
        norm = _NORM[group]
        wanted = {str(i["sid"] if group == "overrides" else i["key"]): i for i in desired.get(group) or []}
        mine = dict(owned.get(group) or {})
        for key, item in wanted.items():
            if group == "overrides":
                current = live_override_by_sid.get(int(key))
                uuid = current["uuid"] if current else None
            else:
                uuid = mine.get(key)
                current = live_by_uuid[group].get(uuid) if uuid else None
                uuid = uuid if current else None
            if current is None:
                ops.append(Op(group, "add", key, None, item))
                continue
            a, b = norm(item), norm(current)
            differing = sorted(k for k in a if a[k] != b.get(k))
            if differing:
                ops.append(Op(group, "set", key, uuid, item, differing))
        if delete_unlisted:
            for key, uuid in sorted(mine.items()):
                if key in wanted:
                    continue
                if group == "overrides":
                    still = live_override_by_sid.get(int(key))
                    uuid = still["uuid"] if still else None
                elif uuid not in live_by_uuid[group]:
                    uuid = None
                if uuid:
                    ops.append(Op(group, "del", key, uuid, None))
    # ``force_download``: a retry after a roll-out that was taken back loads every wanted rule set again; a file the firewall already holds may be the broken one (live test D2)
    download = sorted(f for f in want_sets if f in live.rulesets and (force_download or not live.rulesets[f]["downloaded"]))
    body = general_body(changes, shape) if changes else {}
    return Plan(general=body, general_changes=sorted(k for k in changes if k != "ips_engine"), rulesets_on=on, rulesets_off=off, ops=ops, download=download,
                schedule=_schedule_change(desired.get("schedule"), live),
                properties=sorted(name for name, digest in (token_digests or {}).items() if live.properties is not None and name in live.properties and live.properties[name] != digest))


def _schedule_change(wanted: dict | None, live: Live) -> dict | None:
    """The write that makes the update job look like ``wanted`` ({"enabled", "hour", "minute"}), or None. A desired state without a schedule keeps whatever the firewall has; a
    firewall whose cron list cannot be read is left alone (the target check says so); a job that does not exist yet is made by the first reconfigure and written after it."""
    if not wanted or not live.schedule_readable:
        return None
    current = live.schedule
    if current is None:
        return {**{k: wanted[k] for k in SCHEDULE_FIELDS}, "uuid": None} if wanted.get("enabled") else None
    if all(current.get(k) == wanted[k] for k in SCHEDULE_FIELDS):
        return None
    return {**{k: wanted[k] for k in SCHEDULE_FIELDS}, "uuid": current["uuid"]}


def relink(owned: dict | None, desired: dict, live: Live) -> tuple[dict, list[tuple[str, str]]]:
    """After an HA sync the receiver holds the rows of the source under THEIR uuids: an owned policy or user rule whose uuid is gone is looked for under the same description
    (exactly one candidate that nobody owns) and linked again, instead of being written a second time. Returns (the ownership, [(group, key)] that were renewed). Items that were
    never owned, and ambiguous ones, are left to the plan (it adds them)."""
    result = {g: dict((owned or {}).get(g) or {}) for g in GROUPS}
    renewed: list[tuple[str, str]] = []
    for group, rows in (("policies", live.policies), ("user_rules", live.user_rules)):
        by_uuid = {r["uuid"]: r for r in rows}
        taken = {u for u in result[group].values() if u in by_uuid}
        for item in desired.get(group) or []:
            key = str(item["key"])
            old = result[group].get(key)
            if old is None or old in by_uuid:
                continue
            found = [r for r in rows if r["uuid"] not in taken and r["description"] == str(item.get("description") or "")]
            if len(found) == 1:
                result[group][key] = found[0]["uuid"]
                taken.add(found[0]["uuid"])
                renewed.append((group, key))
    return result, renewed


def next_ownership(owned: dict | None, ops: list[Op], created: dict[tuple[str, str], str], desired: dict) -> dict:
    """The ``item_uuids`` after the ops: created items added, deleted ones removed. An adjustment that was only taken over (set on an existing uuid) is owned from now on when
    the desired state lists it with ``owned`` not False (the way back writes ``owned: False`` for the ones that were local before)."""
    result = {g: dict((owned or {}).get(g) or {}) for g in GROUPS}
    for op in ops:
        if op.kind == "del":
            result[op.group].pop(op.key, None)
        elif op.kind == "add":
            result[op.group][op.key] = created[(op.group, op.key)]
    for item in desired.get("overrides") or []:
        sid = str(item["sid"])
        if item.get("owned") is False:
            result["overrides"].pop(sid, None)
    return result


def to_wire_policy(item: dict, uuid_by_file: dict[str, str]) -> dict:
    """The body of `addPolicy` / `setPolicy`: the rule sets as uuids of this firewall. A file name without a node (set not switched on, not offered) is a ValueError."""
    missing = [f for f in item.get("rulesets") or [] if f not in uuid_by_file]
    if missing:
        raise ValueError("rule set not switched on here: " + ", ".join(missing))
    return {"enabled": "1" if item.get("enabled", True) else "0", "prio": str(int(item.get("prio", 0))), "action": ",".join(item.get("action") or []),
            "rulesets": ",".join(uuid_by_file[f] for f in item.get("rulesets") or []), "content": ",".join(item.get("content") or []),
            "new_action": item.get("new_action") or "alert", "description": _text(item.get("description"))}


def to_wire_user_rule(item: dict) -> dict:
    return {"enabled": "1" if item.get("enabled", True) else "0", "source": _text(item.get("source")), "destination": _text(item.get("destination")),
            "fingerprint": _text(item.get("fingerprint")), "description": _text(item.get("description")), "action": item.get("action") or "alert",
            "bypass": "1" if item.get("bypass") else "0"}


def to_wire_override(item: dict) -> dict:
    disabled = item["action"] == "disable"
    return {"sid": str(int(item["sid"])), "enabled": "0" if disabled else "1", "action": "alert" if disabled else item["action"]}


def to_wire(op: Op, uuid_by_file: dict[str, str]) -> dict:
    assert op.item is not None
    if op.group == "policies":
        return to_wire_policy(op.item, uuid_by_file)
    return to_wire_user_rule(op.item) if op.group == "user_rules" else to_wire_override(op.item)


def drops(state: dict) -> bool:
    """Does this payload make Suricata drop anything (in IPS mode)? A drop policy, a drop adjustment, a drop user rule that is not a pass."""
    return any(i.get("enabled", True) and (i.get("new_action") == "drop" or "drop" in (i.get("action") or [])) for i in state.get("policies") or []) or any(
        i.get("action") == "drop" for i in state.get("overrides") or []) or any(i.get("enabled", True) and i.get("action") == "drop" for i in state.get("user_rules") or [])
