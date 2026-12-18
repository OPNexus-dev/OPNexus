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

Not used on purpose: `queryAlerts` (alert content), `reconfigure`, `updateRules`, `reloadRules`, every `set*`/`add*`/`del*`/`toggle*`.
"""
from __future__ import annotations

from app.models.host import OpnsenseHost
from app.services import opnsense_client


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
