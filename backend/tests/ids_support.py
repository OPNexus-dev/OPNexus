"""A stateful mock of the IDS/IPS (Suricata) API of one OPNsense firewall (1.47 B-3). Everything the profile write path reads and writes, with the answer shapes of the live
firewalls (26.7: `mode`; older: `ips`). Addresses only from the reserved test ranges. ``calls`` is the ordered list of the WRITE calls (name, argument)."""
from __future__ import annotations

import json
import re
from urllib.parse import unquote

import httpx


def _opts(choices: dict, picked: list[str]) -> dict:
    return {k: {"value": v, "selected": 1 if k in picked else 0} for k, v in choices.items()}


class FakeIds:
    def __init__(self, base: str = "https://fw1.test", *, shape: str = "mode", mode: str = "pcap", enabled: bool = False, interfaces=("wan", "lan"),
                 offered=("wan", "lan", "opt1"), rulesets=None, running: bool = True):
        self.base = base
        self.shape = shape
        self.mode = mode                      # pcap | netmap | divert (shape "mode"); "pcap" | "netmap" mapped to ips 0/1 on the old shape
        self.general = {"enabled": "1" if enabled else "0", "promisc": "0", "homenet": "192.0.2.0/24,198.51.100.0/24", "MPMAlgo": "hs", "Profile": "medium",
                        "AlertLogrotate": "W0D23", "AlertSaveLogs": "4", "syslog": "0", "syslog_eve": "0", "LogPayload": "0"}
        self.interfaces = list(interfaces)
        self.offered = list(offered)
        # filename -> [enabled, downloaded]
        self.rulesets = {k: list(v) for k, v in (rulesets or {"abuse.ch.sslbl.rules": (False, True), "emerging-scan.rules": (False, True), "emerging-malware.rules": (False, False)}).items()}
        self.policies: dict[str, dict] = {}
        self.user_rules: dict[str, dict] = {}
        self.overrides: dict[str, dict] = {}
        self.running = running
        self.log_rows: list[dict] = []
        self.system_log_rows: list[dict] = []            # the general system log (the rule updater writes `download completed` lines there)
        self.system_log_on_update: list[dict] = []
        self.log_on_update: list[dict] = []              # rows the log gets while the rules are loaded
        self.update_downloads = True                     # False: `ids update` answers OK but keeps the old files (no internet)
        self.mtimes: dict[str, int] = {}
        self.stamp_moves = True                          # False: the time of a file keeps its minute (a second download in the same minute)
        self.rule_total_on_update = 0                    # how many rules a real download adds
        self.rule_total = 1200
        self.calls: list[tuple] = []
        self.fail: dict[str, httpx.Response | Exception] = {}       # call name -> answer or exception, once per entry (popped)
        self.fail_always: dict[str, httpx.Response | Exception] = {}
        self.backup_ok = True
        self.update_cron_unlisted = False               # True: the stored link names a job that is not in this firewall's list, so the answer shows NO selected option (receiver after an HA sync, live test D4)
        self.update_cron: str | None = None             # uuid of the job `general.UpdateCron` links; the first reconfigure makes it (like the real firewall)
        self.cron_jobs: dict[str, dict] = {}
        self.cron_allowed = True                        # False: the API user lacks `page-system-cron` (403 on the cron calls)
        self.properties: dict[str, str] = {}            # rule set properties by name -> value on the firewall (a token); empty: no source defines one
        self.property_names: set[str] = set()           # the names the installed sources define (setRulesetproperties ignores any other)
        self._n = 0

    # ── the picture the firewall gives ──────────────────────────────────────────────────────────────────────────────────────────
    def _uuid(self, prefix: str) -> str:
        self._n += 1
        return f"{prefix}-{self._n:04d}"

    def node_uuid(self, filename: str) -> str:
        return f"rs-{filename}"

    def general_answer(self) -> dict:
        g = dict(self.general)
        out = {"enabled": g["enabled"], "promisc": g["promisc"], "homenet": g["homenet"], "interfaces": _opts({i: i for i in self.offered}, self.interfaces),
               "MPMAlgo": _opts({"ac": "ac", "hs": "hs"}, [g["MPMAlgo"]]), "detect": {"Profile": _opts({"low": "low", "medium": "medium", "high": "high"}, [g["Profile"]])},
               "AlertLogrotate": _opts({"W0D23": "weekly", "D1": "daily"}, [g["AlertLogrotate"]]), "AlertSaveLogs": g["AlertSaveLogs"], "syslog": g["syslog"],
               "syslog_eve": g["syslog_eve"], "LogPayload": g["LogPayload"]}
        if self.update_cron_unlisted:
            out["UpdateCron"] = _opts({u: "ids rule updates" for u, j in self.cron_jobs.items() if j.get("command") == "ids update"}, [])
        else:
            out["UpdateCron"] = _opts({self.update_cron: "ids rule updates"} if self.update_cron else {}, [self.update_cron] if self.update_cron else [])
        if self.shape == "mode":
            out["mode"] = _opts({"pcap": "PCAP live mode", "netmap": "Netmap", "divert": "Divert"}, [self.mode])
        else:
            out["ips"] = "1" if self.mode == "netmap" else "0"
        return {"ids": {"general": out}}

    def rulesets_answer(self) -> dict:
        return {"rows": [{"uuid": self.node_uuid(f), "filename": f, "enabled": "1" if en else "0", "modified_local": self.mtimes.get(f, 1700000000) if dl else None} for f, (en, dl) in self.rulesets.items()]}

    def form_answer(self) -> dict:
        sets = {"": {"value": "none", "selected": 0}, **{self.node_uuid(f): {"value": f, "selected": 0} for f, (en, _dl) in self.rulesets.items() if en}}
        return {"policy": {"rulesets": sets, "content": _opts({"affected_product.windows": "Windows", "attack_target.server": "Server"}, [])}}

    # ── seeding ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
    def add_local_policy(self, description="local", action="alert", new_action="alert", enabled=True, rulesets=()) -> str:
        uuid = self._uuid("pol")
        self.policies[uuid] = {"uuid": uuid, "description": description, "enabled": "1" if enabled else "0", "prio": "9", "action": action,
                               "rulesets": ",".join(self.node_uuid(r) for r in rulesets), "content": "", "new_action": new_action}
        return uuid

    def add_local_override(self, sid: int, action="drop", enabled=True) -> str:
        uuid = self._uuid("ovr")
        self.overrides[uuid] = {"uuid": uuid, "sid": str(sid), "enabled": "1" if enabled else "0", "action": action}
        return uuid

    # ── the calls ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
    def _maybe_fail(self, name: str):
        answer = self.fail.pop(name, None) or self.fail_always.get(name)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def dispatch(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.split("/api/", 1)[1]
        body = json.loads(request.content) if request.content else {}
        name = path.split("/")[2] if path.startswith("ids/") and len(path.split("/")) > 2 else path
        if path.startswith("ids/settings/") or path.startswith("ids/service/"):
            name = path.split("/")[2]
        forced = self._maybe_fail(name)
        if forced is not None:
            return forced
        if path == "ids/settings/get":
            return httpx.Response(200, json=self.general_answer())
        if path == "ids/settings/listRulesets":
            return httpx.Response(200, json=self.rulesets_answer())
        if path == "ids/settings/getPolicy":
            return httpx.Response(200, json=self.form_answer())
        if path == "ids/settings/searchPolicy":
            return httpx.Response(200, json={"rows": list(self.policies.values()), "total": len(self.policies)})
        if path == "ids/settings/searchUserRule":
            return httpx.Response(200, json={"rows": list(self.user_rules.values()), "total": len(self.user_rules)})
        if path == "ids/settings/searchPolicyRule":
            return httpx.Response(200, json={"rows": list(self.overrides.values()), "total": len(self.overrides)})
        if path == "ids/settings/searchInstalledRules":
            return httpx.Response(200, json={"rows": [], "total": self.rule_total})
        if path == "ids/service/status":
            return httpx.Response(200, json={"status": "running" if self.running else "stopped"})
        if path == "diagnostics/log/core/suricata":
            return httpx.Response(200, json={"rows": self.log_rows})
        if path == "diagnostics/log/core/system":
            return httpx.Response(200, json={"rows": self.system_log_rows})
        if path.startswith("core/backup/download/this"):
            return httpx.Response(200, content=b"<opnsense/>") if self.backup_ok else httpx.Response(500, text="boom")
        if path == "ids/settings/set":
            return self._set(body["ids"]["general"])
        if path.startswith("ids/settings/toggleRuleset/"):
            return self._toggle(path)
        for kind, store, key in (("Policy", self.policies, "policy"), ("UserRule", self.user_rules, "rule"), ("PolicyRule", self.overrides, "rule")):
            if path == f"ids/settings/add{kind}":
                return self._add(kind, store, body[key])
            if path.startswith(f"ids/settings/set{kind}/"):
                return self._edit(kind, store, path.rsplit("/", 1)[1], body[key])
            if path.startswith(f"ids/settings/del{kind}/"):
                return self._del(kind, store, path.rsplit("/", 1)[1])
        if path == "ids/service/reconfigure":
            self.calls.append(("reconfigure", None))
            self.running = self.general["enabled"] == "1"
            if self.update_cron is None:                 # the first reconfigure registers the daily job, switched OFF (live 1.46 C)
                self.update_cron = self._uuid("cron")
                self.cron_jobs[self.update_cron] = {"uuid": self.update_cron, "origin": "IDS", "enabled": "0", "minutes": "0", "hours": "0", "days": "*", "months": "*",
                                                    "weekdays": "*", "who": "root", "command": "ids update", "parameters": "", "description": "ids rule updates"}
            return httpx.Response(200, json={"status": "OK"})
        if path == "ids/settings/getRulesetproperties":
            return httpx.Response(200, json={"properties": {n: self.properties.get(n, "") for n in sorted(self.property_names)}})
        if path == "ids/settings/setRulesetproperties":
            self.calls.append(("setRulesetproperties", sorted(body["properties"])))
            for name, value in body["properties"].items():
                if name in self.property_names:
                    self.properties[name] = value
            return httpx.Response(200, json={"result": "saved", "fields": sorted(n for n in body["properties"] if n in self.property_names)})
        if path.startswith("cron/"):
            if not self.cron_allowed:
                return httpx.Response(403, json={"status": 403, "message": "Forbidden"})
            if path == "cron/settings/searchJobs":
                return httpx.Response(200, json={"rows": list(self.cron_jobs.values()), "total": len(self.cron_jobs)})
            if path.startswith("cron/settings/setJob/"):
                job = self.cron_jobs.get(path.rsplit("/", 1)[1])
                sent = body["job"]
                if job is None:
                    return httpx.Response(200, json={"result": "failed"})
                if job["origin"] != "cron" and (sent.get("command") != job["command"] or sent.get("parameters") != job["parameters"]):
                    return httpx.Response(200, json={"result": "failed", "validations": {"job.command": "This item has been created by another service, command and parameter may not be changed."}})
                self.calls.append(("set_cron", {k: sent[k] for k in ("enabled", "minutes", "hours") if k in sent}))
                job.update({k: v for k, v in sent.items()})
                return httpx.Response(200, json={"result": "saved"})
            if path == "cron/service/reconfigure":
                self.calls.append(("cron_reconfigure", None))
                return httpx.Response(200, json={"status": "OK"})
        if path == "ids/service/updateRules":
            self.calls.append(("updateRules", None))
            self.log_rows = [*self.log_rows, *self.log_on_update]
            self.system_log_rows = [*self.system_log_rows, *self.system_log_on_update]
            for name, state in self.rulesets.items():
                if self.update_downloads and state[0]:               # only the rule sets that are switched on are downloaded
                    state[1] = True
                    if self.stamp_moves:
                        self.mtimes[name] = self.mtimes.get(name, 1700000000) + 60
            if self.update_downloads:
                self.rule_total += self.rule_total_on_update
            return httpx.Response(200, json={"status": "OK"})
        return httpx.Response(404, json={"message": f"unknown {path}"})

    def _set(self, g: dict) -> httpx.Response:
        self.calls.append(("set_general", json.loads(json.dumps(g))))
        if "mode" in g and "ips" in g:
            return httpx.Response(200, json={"result": "failed", "validations": {"ids.general.mode": "both"}})
        for k, v in g.items():
            if k == "mode":
                if self.shape != "mode":
                    return httpx.Response(200, json={"result": "failed", "validations": {"ids.general.mode": "unknown field"}})
                self.mode = v
            elif k == "ips":
                if self.shape != "ips":
                    return httpx.Response(200, json={"result": "failed", "validations": {"ids.general.ips": "unknown field"}})
                self.mode = "netmap" if v == "1" else "pcap"
            elif k == "interfaces":
                self.interfaces = [i for i in v.split(",") if i]
            elif k == "detect":
                self.general["Profile"] = v["Profile"]
            else:
                self.general[k] = v
        return httpx.Response(200, json={"result": "saved"})

    def _toggle(self, path: str) -> httpx.Response:
        names, state = unquote(path.split("toggleRuleset/", 1)[1]).rsplit("/", 1)
        self.calls.append(("toggleRuleset", (names, state)))
        status = state
        for n in names.split(","):
            if n in self.rulesets:
                self.rulesets[n][0] = state == "1"
            else:
                status = "error"
        return httpx.Response(200, json={"status": status})

    def _add(self, kind: str, store: dict, fields: dict) -> httpx.Response:
        self.calls.append((f"add{kind}", dict(fields)))
        problem = self._validate(kind, fields)
        if problem:
            return httpx.Response(200, json={"result": "failed", "validations": problem})
        uuid = self._uuid({"Policy": "pol", "UserRule": "usr", "PolicyRule": "ovr"}[kind])
        store[uuid] = {"uuid": uuid, **fields}
        return httpx.Response(200, json={"result": "saved", "uuid": uuid})

    def _edit(self, kind: str, store: dict, uuid: str, fields: dict) -> httpx.Response:
        self.calls.append((f"set{kind}", (uuid, dict(fields))))
        if uuid not in store:
            return httpx.Response(200, json={"result": "failed", "validations": {"x": "not found"}})
        problem = self._validate(kind, fields)
        if problem:
            return httpx.Response(200, json={"result": "failed", "validations": problem})
        store[uuid].update(fields)
        return httpx.Response(200, json={"result": "saved"})

    def _del(self, kind: str, store: dict, uuid: str) -> httpx.Response:
        self.calls.append((f"del{kind}", uuid))
        if uuid in store:
            del store[uuid]
            return httpx.Response(200, json={"result": "deleted"})
        return httpx.Response(200, json={"result": "not found"})

    def _validate(self, kind: str, fields: dict) -> dict | None:
        if kind == "Policy":
            known = {self.node_uuid(f) for f, (en, _d) in self.rulesets.items() if en}
            bad = [u for u in str(fields.get("rulesets", "")).split(",") if u and u not in known]
            if bad:
                return {"policy.rulesets": "Related ruleset not found."}
        return None

    # ── installing it ───────────────────────────────────────────────────────────────────────────────────────────────────────────
    def install(self, respx_mock) -> "FakeIds":
        pattern = re.escape(self.base) + r"/api/(ids/.*|cron/.*|diagnostics/log/core/(suricata|system)|core/backup/download/this.*)"
        respx_mock.route(url__regex=pattern).mock(side_effect=self.dispatch)
        respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
        return self

    def names(self) -> list[str]:
        return [c[0] for c in self.calls]
