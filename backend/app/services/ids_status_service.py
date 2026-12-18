"""IDS/IPS (Suricata) status of the firewalls and its comparison inside an HA pair (1.46, package P2, A6b). Read only.

The calls are in services/ids_client.py (paths and the privilege `page-services-ids` are documented there, taken from the OPNsense core source).
Every part is read on its own and carries a state: a part the API user may not read is "forbidden" (shown as "right missing" with the privilege name),
never silently left out, and one unreadable part never hides the others. Only named fields are kept. Alert contents are never read.

* Mode: `general.mode` is `pcap` (IDS, live mode), `netmap` or `divert` (both IPS, IDS.xml). OPNexus only reports it.
* Rule sets: the rows of `listRulesets`; the time of the last download of a set is `modified_local`, written by OPNsense as "Y/m/d G:i" in the
  firewall's own time zone, so the age in days is exact to a day only.
* The number of enabled rules is one extra search (see ids_client) and is asked only while IDS is on and a rule set is enabled.

Cached in the process like the plugin inventory (300 s, 60 s after a failure, refresh at most every 30 s). UNCHECKED live: the row shape of
`searchPolicy` (the field `new_action`) and of `listRulesets` on 26.7, and the content of `general` with `detect`.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.schemas.plugin_inventory import IdsFinding, IdsFleet, IdsRuleset, IdsState, ReadReason, ReadStatus, SectionState
from app.services import ids_client
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError
from app.services.plugin_inventory_service import _locks as plugin_inventory_service_locks, claim_fresh, enabled_hosts, gather_limited, read_reason, single_flight_read
from app.services.text_clean import text_clean

PRIVILEGE = "page-services-ids"
IDS_STALE_DAYS = 7
CACHE_SECONDS = 300
CACHE_SECONDS_FAILED = 60
MAX_ROWS = 200
MAX_RULESETS_SHOWN = 80
SERVICE_STATES = ("running", "stopped", "disabled")


def _flag(value) -> bool:
    return str(value).strip().lower() in ("1", "yes", "true")


def _t(value, limit: int = 128) -> str:
    return text_clean(value, limit)


def _chosen(options) -> list[tuple[str, str]]:
    """The selected entries of an OPNsense option field ({key: {"value": label, "selected": 0|1}}) as (key, label); the empty key is no choice."""
    if not isinstance(options, dict):
        return []
    return [(str(k), _t(v.get("value")) or str(k)) for k, v in options.items() if k and isinstance(v, dict) and _flag(v.get("selected"))]


def _rows(answer) -> list[dict]:
    rows = answer.get("rows") if isinstance(answer, dict) else None
    return [r for r in rows if isinstance(r, dict)][:MAX_ROWS] if isinstance(rows, list) else []


def parse_updated(text) -> datetime | None:
    """`modified_local` as OPNsense writes it ("2026/12/15 3:07"); None for null or anything else."""
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text.strip(), "%Y/%m/%d %H:%M")
    except ValueError:
        return None


def parse_service(answer) -> str | None:
    status = answer.get("status") if isinstance(answer, dict) else None
    if not isinstance(status, str):
        return None
    return status if status in SERVICE_STATES else "unknown"


def parse_general(answer) -> dict | None:
    """The `general` container out of `ids/settings/get`; None when the answer has none."""
    general = (answer.get("ids") or {}).get("general") if isinstance(answer, dict) and isinstance(answer.get("ids"), dict) else None
    if not isinstance(general, dict):
        return None
    mode = _chosen(general.get("mode"))
    mode_name = mode[0][0] if mode else ""
    detect = general.get("detect")
    profile = _chosen(detect.get("Profile")) if isinstance(detect, dict) else []
    matcher = _chosen(general.get("MPMAlgo"))
    update_job = _chosen(general.get("UpdateCron"))
    return {
        "enabled": _flag(general.get("enabled")), "mode_name": mode_name if mode_name in ("pcap", "netmap", "divert") else "",
        "mode": "ids" if mode_name == "pcap" else "ips" if mode_name in ("netmap", "divert") else "unknown",
        "interfaces": [label for _, label in _chosen(general.get("interfaces"))][:30], "promiscuous": _flag(general.get("promisc")),
        "pattern_matcher": matcher[0][1] if matcher else "", "detect_profile": profile[0][1] if profile else "",
        # F-C3: a linked cron job is no schedule (the first `reconfigure` links the job "ids rule updates" and leaves it switched OFF): with a job the answer
        # waits for `parse_update_job`; no job linked is a plain "no schedule"; no such field at all is not known.
        "update_job": update_job[0][0] if update_job else None,
        "update_scheduled": (None if update_job else False) if "UpdateCron" in general else None,
    }


def parse_update_job(answer, job: str) -> bool | None:
    """Whether the cron job ``job`` (the one `general.UpdateCron` links) is switched on, from the rows of `cron/settings/searchJobs`; None when the answer has no
    row list or not that job (the schedule is then not known, never "scheduled")."""
    if not isinstance(answer, dict) or not isinstance(answer.get("rows"), list):
        return None
    for row in _rows(answer):
        if str(row.get("uuid")) == job:
            return _flag(row.get("enabled"))
    return None


def parse_rulesets(answer) -> list[IdsRuleset]:
    out = []
    for r in _rows(answer):
        filename = _t(r.get("filename"), 255)
        if not filename:
            continue
        when = parse_updated(r.get("modified_local"))
        out.append(IdsRuleset(name=_t(r.get("description"), 160) or filename, filename=filename, enabled=_flag(r.get("enabled")),
                              updated=when.strftime("%Y-%m-%d %H:%M") if when else None))
    return out


def parse_policies(answer) -> tuple[int, int, int] | None:
    """(all, enabled, enabled ones that drop) of the rows of `searchPolicy`; None when the answer has no row list."""
    if not isinstance(answer, dict) or not isinstance(answer.get("rows"), list):
        return None
    rows = _rows(answer)
    enabled = [r for r in rows if _flag(r.get("enabled"))]
    drop = [r for r in enabled if str(r.get("new_action") or "").strip().lower() == "drop" or "drop" in str(r.get("%new_action") or "").strip().lower()]
    return len(rows), len(enabled), len(drop)


def parse_total(answer) -> int | None:
    total = answer.get("total") if isinstance(answer, dict) else None
    return total if isinstance(total, int) and not isinstance(total, bool) and total >= 0 else None


# ── reading ──────────────────────────────────────────────────────────────────────────────────────────────────────

async def _try(call) -> tuple[object, SectionState, ReadReason | None]:
    """(answer, state of the part, why it could not be read: only for "unavailable"). The reason is the one the plugin list uses (`read_reason`)."""
    try:
        return await call, "ok", None
    except OpnsenseForbiddenError:
        return None, "forbidden", None
    except OpnsenseAPIError as exc:
        return None, "unavailable", read_reason(exc)


_cache: dict[str, tuple[float, IdsState]] = {}


async def read_host(host: OpnsenseHost, fresh: bool = False) -> IdsState:
    """One read per firewall at a time, however many ask (its 4 GET calls and the one POST `searchInstalledRules`, see ids_client): see single_flight_read."""
    return await single_flight_read(_cache, "ids", host, fresh, _read)


async def _read(host: OpnsenseHost) -> IdsState:
    (svc, s_svc, r_svc), (gen, s_gen, r_gen), (sets, s_sets, r_sets), (pols, s_pols, r_pols) = (
        await _try(ids_client.service_status(host)), await _try(ids_client.general_settings(host)),
        await _try(ids_client.list_rulesets(host)), await _try(ids_client.search_policies(host)))
    state = IdsState(host_id=str(host.id), host_name=host.name, cluster_name=host.cluster_name, status="unavailable",
                     fetched_at=datetime.now(timezone.utc))
    reasons: dict[str, ReadReason | None] = {}
    sections: dict[str, SectionState] = {"service": s_svc, "settings": s_gen, "rulesets": s_sets, "policies": s_pols, "rules": "skipped"}

    service = parse_service(svc) if s_svc == "ok" else None
    if s_svc == "ok" and service is None:
        sections["service"] = "unavailable"
    state.service = service

    general = parse_general(gen) if s_gen == "ok" else None
    if s_gen == "ok" and general is None:
        sections["settings"] = "unavailable"
    if general:
        state.enabled, state.mode, state.mode_name = general["enabled"], general["mode"], general["mode_name"]
        state.interfaces, state.promiscuous = general["interfaces"], general["promiscuous"]
        state.pattern_matcher, state.detect_profile, state.update_scheduled = general["pattern_matcher"], general["detect_profile"], general["update_scheduled"]
        if general["update_job"]:
            # Only a job that is switched on is a schedule. The cron list has its own privilege (`page-system-cron`): without it the schedule stays unknown (None) and
            # no section changes, the part is an extra of the rule date, not a section of its own.
            jobs, s_jobs, _why = await _try(ids_client.search_cron_jobs(host))
            state.update_scheduled = parse_update_job(jobs, general["update_job"]) if s_jobs == "ok" else None

    if s_sets == "ok" and not isinstance(sets, dict):
        sections["rulesets"] = "unavailable"
    if sections["rulesets"] == "ok":
        sets_all = parse_rulesets(sets)
        on = [r for r in sets_all if r.enabled]
        state.rulesets = sorted(sets_all, key=lambda r: (not r.enabled, r.name.casefold()))[:MAX_RULESETS_SHOWN]
        state.rulesets_total, state.rulesets_enabled = len(sets_all), len(on)
        state.rulesets_not_downloaded = sum(1 for r in on if r.updated is None)
        newest = max((r.updated for r in on if r.updated), default=None)
        state.rules_updated = newest
        if newest:
            state.rules_age_days = max(0, (datetime.now(timezone.utc).replace(tzinfo=None) - datetime.strptime(newest, "%Y-%m-%d %H:%M")).days)

    if s_pols == "ok":
        counts = parse_policies(pols)
        if counts is None:
            sections["policies"] = "unavailable"
        else:
            state.policies_total, state.policies_enabled, state.policies_drop = counts

    if state.enabled and state.rulesets_enabled:
        total, s_rules, r_rules = await _try(ids_client.count_enabled_rules(host))
        sections["rules"] = s_rules
        reasons["rules"] = r_rules
        if s_rules == "ok":
            state.rules_enabled = parse_total(total)
            if state.rules_enabled is None:
                sections["rules"] = "unavailable"

    state.sections = sections
    states = set(sections.values())
    status: ReadStatus = "ok" if "ok" in states else "forbidden" if "forbidden" in states else "unavailable"
    state.status = status
    # F-C4: a part that did not answer is said so, with the reason, and the answer is "partial". Live 1.46 C: after the rule files had changed, the firewall rebuilt its
    # rule cache (18 s with 51 000 rules) inside `settings/get`, the time limit of 10 s struck, and the page showed empty fields under a state that said "ok".
    reasons = {"service": r_svc, "settings": r_gen, "rulesets": r_sets, "policies": r_pols, "rules": reasons.get("rules")}
    state.reasons = {name: reasons.get(name) or "unusable" for name, found in sections.items() if found == "unavailable"}
    state.partial = status == "ok" and bool(state.reasons)
    if "forbidden" in states:
        state.privilege = PRIVILEGE
    if status != "ok":
        state.fetched_at = None
    return state


def forget(host_id) -> None:
    _cache.pop(str(host_id), None)
    plugin_inventory_service_locks.pop(f"ids:{host_id}", None)


# ── comparison (pure) ────────────────────────────────────────────────────────────────────────────────────────────

def findings(states: list[IdsState]) -> list[IdsFinding]:
    out: list[IdsFinding] = []
    for s in states:
        if s.status != "ok":
            continue
        if s.enabled and s.service in ("stopped", "disabled"):
            out.append(IdsFinding(kind="not_running", cluster_name=s.cluster_name, host_ids=[s.host_id], host_names=[s.host_name]))
        if s.enabled and s.sections.get("rulesets") == "ok":
            if not s.rulesets_enabled or s.rulesets_not_downloaded:
                out.append(IdsFinding(kind="rules_missing", cluster_name=s.cluster_name, host_ids=[s.host_id], host_names=[s.host_name]))
            elif s.rules_age_days is not None and s.rules_age_days > IDS_STALE_DAYS:
                out.append(IdsFinding(kind="rules_stale", cluster_name=s.cluster_name, host_ids=[s.host_id], host_names=[s.host_name]))
    clusters: dict[str, list[IdsState]] = {}
    for s in states:
        if s.cluster_name:
            clusters.setdefault(s.cluster_name, []).append(s)
    for cluster, members in sorted(clusters.items()):
        if len(members) < 2:
            continue
        bad = [m for m in members if m.status != "ok" or m.enabled is None]
        if bad:
            out.append(IdsFinding(kind="not_comparable", cluster_name=cluster, host_ids=[m.host_id for m in bad], host_names=[m.host_name for m in bad]))
        ok = [m for m in members if m not in bad]
        if len(ok) < 2:
            continue
        names = [m.host_name for m in ok]
        ids = [m.host_id for m in ok]
        if len({bool(m.enabled) for m in ok}) > 1:
            out.append(IdsFinding(kind="enabled_differs", cluster_name=cluster, host_ids=ids, host_names=names))
            continue
        on = [m for m in ok if m.enabled]
        if len(on) < 2:
            continue
        if len({m.mode for m in on}) > 1:
            out.append(IdsFinding(kind="mode_differs", cluster_name=cluster, host_ids=[m.host_id for m in on], host_names=[m.host_name for m in on]))
        comparable = [m for m in on if m.sections.get("rulesets") == "ok"]
        if len(comparable) > 1 and len({frozenset(r.filename for r in m.rulesets if r.enabled) for m in comparable}) > 1:
            out.append(IdsFinding(kind="rulesets_differ", cluster_name=cluster, host_ids=[m.host_id for m in comparable], host_names=[m.host_name for m in comparable]))
    return out


async def fleet(db: AsyncSession, cluster: str | None = None, fresh: bool = False) -> IdsFleet:
    hosts = await enabled_hosts(db, cluster)
    if fresh and (not hosts or not claim_fresh(f"ids:{cluster or '*'}")):
        fresh = False
    states = list(await gather_limited(hosts, lambda h: read_host(h, fresh=fresh)))
    return IdsFleet(hosts=states, findings=findings(states), privilege=PRIVILEGE, stale_days=IDS_STALE_DAYS)
