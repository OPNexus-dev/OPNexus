"""The calls that WRITE the IDS/IPS (Suricata) of a firewall (1.47, B-3). Only this module writes; reading stays in ids_client.py.

Paths, bodies and answers: docs/PLAN-1.47-DESIGN-B3.md 3.1 (live on 26.7.10, fw-3: 0.2 to 0.4 s per call, `reconfigure` 1.8 to 3.3 s with 368 rules and 25.5 to 28 s with 51 497 rules)
and the source of opnsense/core (IDS/Api/SettingsController.php, models/OPNsense/IDS/IDS.xml, read for 23.7 to master, S0 of B-3):

* `POST ids/settings/set`                {"ids": {"general": {...}}}, a part is enough, answer {"result": "saved"}; a refusal is {"result": "failed", "validations": ...}.
* `POST ids/settings/toggleRuleset/{f1,f2}/{0|1}`   answer {"status": "1"|"0"}; "error" as soon as ONE name is unknown (the known ones are still saved), so the names are checked first.
* `POST ids/settings/addPolicy|setPolicy/{uuid}|delPolicy/{uuid}`        body {"policy": {...}}; `rulesets` are uuids of the rule set nodes, not file names ("Related ruleset not found.").
* `POST ids/settings/addUserRule|setUserRule/{uuid}|delUserRule/{uuid}`  body {"rule": {...}}.
* `POST ids/settings/addPolicyRule|setPolicyRule/{uuid}|delPolicyRule/{uuid}`   body {"rule": {sid, enabled, action}}: the per-signature adjustment (`rules.rule`); `delPolicyRule` removes
  it cleanly (S0 source), so the way back never has to guess a default state.
* `POST ids/settings/setRulesetproperties`   body {"properties": {name: value}}: only names the installed rule set sources define are taken (the others are ignored); a SECRET (an
  access token), so nothing here logs it or puts it into an error text.
* `POST cron/settings/setJob/{uuid}` body {"job": {...whole job...}} and `POST cron/service/reconfigure`: the schedule of the rule update (the job `general.UpdateCron` links).
* `POST ids/service/reconfigure`         answer {"status": "OK"}; writes the configuration files, installs the rules and (re)starts Suricata. It answers OK even when Suricata starts WITHOUT rules.
* `POST ids/service/updateRules`         downloads the rule files; without a parameter the call waits (4 s for one set, up to 40 s for 46 sets).

Time classes: apply (`reconfigure`) 180 s of read time, download (`updateRules`) 300 s, every other write the normal one. A timeout is an ambiguous answer
(OpnsenseAmbiguousError): the caller keeps its record armed and never repeats the call blindly.

Secrets: the download token of the rule sets (`setRulesetproperties`) is NOT written here (S12); nothing in this module takes or returns a secret.
"""
from __future__ import annotations

import httpx

from app import runtime_settings
from app.models.host import OpnsenseHost
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError, _mutation_result

APPLY_TIMEOUT = 180.0
DOWNLOAD_TIMEOUT = 300.0


def _timeout(read: float) -> httpx.Timeout:
    return httpx.Timeout(runtime_settings.value("opnsense_timeout"), read=read)


def _uuid_path(value: str) -> str:
    return opnsense_client._rule_uuid_path(value)


async def set_general(host: OpnsenseHost, general: dict) -> dict:
    """Only the fields named in ``general`` change (the others stay on the firewall)."""
    return _mutation_result(await opnsense_client._request(host, "POST", "/ids/settings/set", json={"ids": {"general": general}}), "IDS: change settings", {"saved"})


async def toggle_rulesets(host: OpnsenseHost, filenames: list[str], enabled: bool) -> None:
    if not filenames:
        return
    if any("," in name or "/" in name or not name.strip() for name in filenames):
        raise OpnsenseAPIError("IDS: rule set file name not allowed")
    state = "1" if enabled else "0"
    path = "/ids/settings/toggleRuleset/" + ",".join(filenames) + "/" + state
    data = await opnsense_client._request(host, "POST", path)
    if not isinstance(data, dict) or str(data.get("status")) != state:
        raise OpnsenseAPIError(f"IDS: switching rule sets was not confirmed by the firewall: {opnsense_client.redact_data(data)}")


async def add_policy(host: OpnsenseHost, body: dict) -> dict:
    data = _mutation_result(await opnsense_client._request(host, "POST", "/ids/settings/addPolicy", json={"policy": body}), "IDS: create policy", {"saved"})
    if not data.get("uuid"):
        raise opnsense_client.OpnsenseAmbiguousError("The firewall returned no policy UUID; check its state by hand")
    return data


async def set_policy(host: OpnsenseHost, uuid: str, body: dict) -> dict:
    return _mutation_result(await opnsense_client._request(host, "POST", f"/ids/settings/setPolicy/{_uuid_path(uuid)}", json={"policy": body}), "IDS: change policy", {"saved"})


async def del_policy(host: OpnsenseHost, uuid: str) -> dict:
    return _mutation_result(await opnsense_client._request(host, "POST", f"/ids/settings/delPolicy/{_uuid_path(uuid)}"), "IDS: remove policy", {"deleted", "not found"})


async def add_user_rule(host: OpnsenseHost, body: dict) -> dict:
    data = _mutation_result(await opnsense_client._request(host, "POST", "/ids/settings/addUserRule", json={"rule": body}), "IDS: create user rule", {"saved"})
    if not data.get("uuid"):
        raise opnsense_client.OpnsenseAmbiguousError("The firewall returned no user rule UUID; check its state by hand")
    return data


async def set_user_rule(host: OpnsenseHost, uuid: str, body: dict) -> dict:
    return _mutation_result(await opnsense_client._request(host, "POST", f"/ids/settings/setUserRule/{_uuid_path(uuid)}", json={"rule": body}), "IDS: change user rule", {"saved"})


async def del_user_rule(host: OpnsenseHost, uuid: str) -> dict:
    return _mutation_result(await opnsense_client._request(host, "POST", f"/ids/settings/delUserRule/{_uuid_path(uuid)}"), "IDS: remove user rule", {"deleted", "not found"})


async def add_override(host: OpnsenseHost, body: dict) -> dict:
    data = _mutation_result(await opnsense_client._request(host, "POST", "/ids/settings/addPolicyRule", json={"rule": body}), "IDS: create signature adjustment", {"saved"})
    if not data.get("uuid"):
        raise opnsense_client.OpnsenseAmbiguousError("The firewall returned no UUID for the signature adjustment; check its state by hand")
    return data


async def set_override(host: OpnsenseHost, uuid: str, body: dict) -> dict:
    return _mutation_result(await opnsense_client._request(host, "POST", f"/ids/settings/setPolicyRule/{_uuid_path(uuid)}", json={"rule": body}), "IDS: change signature adjustment", {"saved"})


async def del_override(host: OpnsenseHost, uuid: str) -> dict:
    return _mutation_result(await opnsense_client._request(host, "POST", f"/ids/settings/delPolicyRule/{_uuid_path(uuid)}"), "IDS: remove signature adjustment", {"deleted", "not found"})


async def reconfigure(host: OpnsenseHost) -> dict:
    """Make the saved settings real (templates, rules, restart of Suricata). Read time 180 s."""
    return _mutation_result(await opnsense_client._request(host, "POST", "/ids/service/reconfigure", timeout=_timeout(APPLY_TIMEOUT)), "IDS: apply", set())


async def update_rules(host: OpnsenseHost) -> dict:
    """Download the rule files (waits for the end). A rule update is never undoable: the old files are overwritten. Read time 300 s."""
    return _mutation_result(await opnsense_client._request(host, "POST", "/ids/service/updateRules", timeout=_timeout(DOWNLOAD_TIMEOUT)), "IDS: download rules", set())


async def set_ruleset_properties(host: OpnsenseHost, properties: dict[str, str]) -> None:
    """Write the properties (an access token). The values are secrets: an error of the firewall is read with them blanked, and the message names the properties only."""
    if not properties:
        return
    try:
        _mutation_result(await opnsense_client._request(host, "POST", "/ids/settings/setRulesetproperties", json={"properties": dict(properties)}), "IDS: set rule set properties",
                         {"saved"}, secrets=tuple(v for v in properties.values() if v))
    except OpnsenseAPIError as exc:
        raise OpnsenseAPIError(f"IDS: the firewall did not accept the rule set properties ({', '.join(sorted(properties))})") from None


async def set_cron_job(host: OpnsenseHost, uuid: str, body: dict) -> dict:
    return _mutation_result(await opnsense_client._request(host, "POST", f"/cron/settings/setJob/{_uuid_path(uuid)}", json={"job": body}), "IDS: change the update schedule", {"saved"})


async def reconfigure_cron(host: OpnsenseHost) -> dict:
    return _mutation_result(await opnsense_client._request(host, "POST", "/cron/service/reconfigure"), "IDS: apply the update schedule", set())
