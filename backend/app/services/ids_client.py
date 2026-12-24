"""Read-only calls to the IDS/IPS (Suricata) of a firewall (1.46, P2 "plugins and IDS"). Nothing here writes.

Every path is taken from the OPNsense core source (src/opnsense/mvc/app/controllers/OPNsense/IDS/Api/, master, read 2026-12-16); all of them
sit under the one privilege "Services: Intrusion Detection" (`page-services-ids`, pattern `api/ids/*`, models/OPNsense/IDS/ACL/ACL.xml):

* `GET ids/service/status`            ServiceController (inherited ApiMutableServiceControllerBase::statusAction): {"status": "running"|"stopped"|"disabled"|"unknown"}.
* `GET ids/settings/get`              SettingsController::getAction with getModelNodes() = only the `general` container: {"ids": {"general": {...}}}.
* `GET ids/settings/listRulesets`     SettingsController::listRulesetsAction -> searchRecordsetBase over listInstallableRules(): rows
                                      {description, filename, documentation_url, modified_local ("Y/m/d G:i" or null), enabled ("0"|"1")}.
* `GET ids/settings/searchPolicy`     SettingsController::searchPolicyAction -> searchBase("policies.policy"): rows of the policy model.
* `POST ids/settings/searchInstalledRules`  SettingsController::searchInstalledRulesAction: a search (isPost() is required), {"rows", "total", ...};
                                      with `rowCount=1` and the metadata filter `status=enabled` only `total` (the number of enabled rules) is used.
                                      UNCHECKED live: the call runs `ids query rules` on the firewall, which rebuilds the rule cache when the rule files
                                      changed (rulecache.py, `rc.create()`), so it is only asked while IDS is on and a rule set is enabled.

* `GET cron/settings/searchJobs`      only for the schedule of the rule update: whether the cron job that `general.UpdateCron` links is switched on (F-C3). It needs
                                      the privilege "System: Settings: Cron" (`page-system-cron`); without it the schedule is "not known".

Not used on purpose: `queryAlerts` (alert content). The calls that WRITE live in ids_write_client.py; the reads below that start with `read_` are the ones the
write path needs (1.47 B-3) and carry the 40 s time class of `ids/settings/get` (the rule cache is rebuilt there, 18 s measured with 51 000 rules).
"""
from __future__ import annotations

import hashlib

import httpx

from app import runtime_settings
from app.models.host import OpnsenseHost
from app.services import opnsense_client

READ_TIMEOUT = 40.0       # `ids/settings/get` rebuilds the rule cache when the rule files changed (Live C F-C4)


def _long(read: float = READ_TIMEOUT) -> httpx.Timeout:
    return httpx.Timeout(runtime_settings.value("opnsense_timeout"), read=read)


async def service_status(host: OpnsenseHost) -> dict:
    return await opnsense_client._request(host, "GET", "/ids/service/status")


async def general_settings(host: OpnsenseHost) -> dict:
    return await opnsense_client._request(host, "GET", "/ids/settings/get")


async def list_rulesets(host: OpnsenseHost) -> dict:
    return await opnsense_client._request(host, "GET", "/ids/settings/listRulesets", params={"rowCount": -1})


async def search_policies(host: OpnsenseHost) -> dict:
    return await opnsense_client._search_all(host, "/ids/settings/searchPolicy")


async def search_cron_jobs(host: OpnsenseHost) -> dict:
    """`GET cron/settings/searchJobs` (Cron SettingsController): the rows {uuid, enabled ("0"|"1"), description, command, ...}. Only to see whether the job that
    `general.UpdateCron` links is switched on. Its own privilege (`page-system-cron`), not the IDS one. Live 1.46 C: the job is created by the first
    `reconfigure` and is OFF."""
    return await opnsense_client._search_all(host, "/cron/settings/searchJobs")


async def count_enabled_rules(host: OpnsenseHost) -> dict:
    """A search that asks for one row only: the answer carries `total`, the number of installed rules whose effective state is enabled."""
    return await opnsense_client._request(
        host, "POST", "/ids/settings/searchInstalledRules", json={"current": 1, "rowCount": 1, "status": "enabled"})


# ── reads of the write path (1.47 B-3) ────────────────────────────────────────────────────────────────────────────────────────────

async def read_general(host: OpnsenseHost) -> dict:
    """`ids/settings/get` with the long read time of the write path."""
    return await opnsense_client._request(host, "GET", "/ids/settings/get", timeout=_long())


async def read_rulesets(host: OpnsenseHost) -> dict:
    return await opnsense_client._request(host, "GET", "/ids/settings/listRulesets", params={"rowCount": -1}, timeout=_long())


async def read_policies(host: OpnsenseHost) -> dict:
    return await opnsense_client._search_all(host, "/ids/settings/searchPolicy")


async def read_policy_form(host: OpnsenseHost) -> dict:
    """`ids/settings/getPolicy` without a uuid: the blank form with its OPTIONS. `policy.rulesets` is `{UUID: {value: file name, selected}}` for the rule sets that are
    SWITCHED ON (the policy points at the uuid of the set, never at the file name, live 1.47 fw-3) and `policy.content` the `key.value` filters of the metadata of the
    DOWNLOADED rules."""
    return await opnsense_client._request(host, "GET", "/ids/settings/getPolicy", timeout=_long())


async def read_user_rules(host: OpnsenseHost) -> dict:
    return await opnsense_client._search_all(host, "/ids/settings/searchUserRule")


async def read_overrides(host: OpnsenseHost) -> dict:
    """`ids/settings/searchPolicyRule`: the per-signature adjustments (`rules.rule`: uuid, sid, enabled, action alert|drop; S0 IDS.xml, 1.47)."""
    return await opnsense_client._search_all(host, "/ids/settings/searchPolicyRule")


async def read_log(host: OpnsenseHost, phrase: str = "", rows: int = 50) -> dict:
    """The Suricata log (`diagnostics/log/core/suricata`, the same privilege): lines with their severity. Used for the markers of a bad start only, never for alerts."""
    return await opnsense_client._request(host, "POST", "/diagnostics/log/core/suricata", json={"current": 1, "rowCount": rows, "searchPhrase": phrase}, timeout=_long(20.0))


def log_key(row: dict) -> str:
    """A short fingerprint of one log row (time and text). The firewall's log API answers timestamps WITHOUT a time zone, so "older than the start" cannot be told by
    the clock; what was already in the log when a roll-out began is told by this key instead (live test D2)."""
    text = f"{row.get('timestamp')}|{row.get('line') or row.get('message') or ''}"
    return hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest()[:12]


async def read_system_log(host: OpnsenseHost, phrase: str = "rule-updater", rows: int = 50) -> dict:
    """The general system log filtered by a phrase (`diagnostics/log/core/system`). The rule updater of the firewall writes a line for every download it completes
    (`rule-updater.py ... download completed for <url>`), also when the files did not change (live test D4)."""
    return await opnsense_client._request(host, "POST", "/diagnostics/log/core/system", json={"current": 1, "rowCount": rows, "searchPhrase": phrase}, timeout=_long(20.0))


async def system_log_marker(host: OpnsenseHost) -> list[str]:
    """Keys of the rule updater lines in the system log right now. Empty when the log cannot be read (a user without the right to read it)."""
    try:
        data = await read_system_log(host)
    except OpnsenseAPIError:
        return []
    return [log_key(r) for r in (data or {}).get("rows") or [] if isinstance(r, dict)]


async def log_marker(host: OpnsenseHost) -> list[str]:
    """The keys of the newest rows of the Suricata log right now: the lines a later observation must not count. Empty when the log cannot be read."""
    try:
        data = await read_log(host, "", 50)
    except OpnsenseAPIError:
        return []
    return [log_key(r) for r in (data or {}).get("rows") or [] if isinstance(r, dict)]


async def read_cron_jobs(host: OpnsenseHost) -> dict:
    """`cron/settings/searchJobs` with the long read time of the write path: the rows hold every field of a job (schedule, command, parameters, origin). Needs `page-system-cron`
    (OpnsenseForbiddenError without it: the caller then leaves the schedule alone)."""
    return await opnsense_client._search_all(host, "/cron/settings/searchJobs")


async def read_ruleset_properties(host: OpnsenseHost) -> dict[str, str]:
    """`ids/settings/getRulesetproperties`: the settable properties of the rule set sources (a source that needs an access token has one, S0: `fileTags.tag` of the model).
    The firewall answers the stored VALUES; they are a secret and never leave this function: the answer is ``{name: sha256 of the value, "" when it is empty}``, enough to see
    whether a value is set and whether it is the one OPNexus holds."""
    data = await opnsense_client._request(host, "GET", "/ids/settings/getRulesetproperties", timeout=_long(20.0))
    props = data.get("properties") if isinstance(data, dict) else None
    if not isinstance(props, dict):
        return {}
    return {str(name): (hashlib.sha256(str(value).encode()).hexdigest() if str(value or "").strip() else "") for name, value in props.items()}
