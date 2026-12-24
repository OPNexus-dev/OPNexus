"""A replica of the user API of one OPNsense firewall for the tests of the firewall accounts (1.47, B-2a): stateful (add, set, del change what search answers),
the answers carry every secret marker the way the real firewall does (password hash, API key hashes, OTP seed), and every call is recorded.
Shapes from the P2 probe (26.7.10); ``set`` is a partial update; ``group_memberships`` of a user is recalculated on the ``member`` lists of the groups."""
import base64
import json
import re
import uuid

import httpx

from tests.fw_account_marks import APIKEY_HASH_MARK, APIKEY_SECRET_MARK, ED25519_KEY, HASH_MARK, OTP_SEED_MARK, OTP_URI_MARK, PW_MARK

MGMT = "svc-opnexus"


class Replica:
    def __init__(self, respx_mock, base_url: str, *, api_key: str = "key", with_management: bool = True, version_ok: bool = True, forbidden: bool = False):
        self.base = base_url
        self.users: dict[str, dict] = {}
        self.groups: dict[str, dict] = {}
        self.calls: list[tuple[str, str, dict | None]] = []
        self.fail_set = False
        self.echo = None                          # B-2b: "validation" | "400" | "500": a refusal that repeats the secret it was sent (the worst a firewall can do)
        self.passwords: dict[str, str] = {}       # what the tests ask: the clear password last set per user (the replica itself "hashes" it)
        self.new_keys: list[tuple[str, str]] = []  # (user, key) of every key made by addApiKey
        self.key_fails = False
        self.key_answer = None                    # L1: "garbage" (200, no JSON) | "empty" (200, no body) | "short" (JSON of the right shape, a key of 3 characters) | "shape" (200, other JSON)
        self.set_ambiguous = False                # a set that is answered with a server error: the outcome is not known
        self.next_uid = 2001
        self.next_gid = 1999
        self.forbidden = forbidden
        self.unsupported = not version_ok
        self.api_key = api_key
        self.with_management = with_management
        self.privs = [("page-all", "All pages", "unrestricted"), ("page-system-usermanager", "System: User Manager", "unrestricted"), ("page-dashboard-all", "Dashboard", "limited"),
                      ("page-firewall-rules", "Firewall: Rules", "administrative"), ("page-system-firmware", "System: Firmware", "administrative")]
        self.add_group("admins", scope="system", priv=["page-all"], gid="1999")
        self.add_user("root", scope="system", priv=[], uid="0", member_of=["admins"])
        if with_management:
            self.add_user(MGMT, priv=["page-system-usermanager", "page-firewall-rules", "page-system-firmware"])
        self.add_user("kai", priv=["page-dashboard-all"], member_of=[])
        self._mock(respx_mock)

    # ── the state ──
    def add_group(self, name, *, scope="user", priv=(), gid=None, members=(), source_networks=()):
        gid = gid or str(self.next_gid + len(self.groups) + 1)
        self.groups[name] = {"uuid": str(uuid.uuid4()), "gid": gid, "name": name, "scope": scope, "description": "", "priv": ",".join(priv), "member": ",".join(members),
                             "source_networks": ",".join(source_networks)}
        return self.groups[name]

    def add_user(self, name, *, scope="user", priv=(), uid=None, member_of=(), **over):
        uid = uid or str(self.next_uid)
        self.next_uid += 1
        row = {"uuid": str(uuid.uuid4()), "uid": uid, "name": name, "disabled": "0", "scope": scope, "expires": "", "%authorizedkeys": "", "shell": "", "password": HASH_MARK,
               "scrambled_password": PW_MARK, "comment": "", "email": "", "apikeys": "", "priv": ",".join(priv), "descr": "", "otp_seed": "", "otp_uri": "", "is_admin": "0",
               "webauthn_credential": "FUTURE-SECRET-MARK-b2"}
        row.update(over)
        self.users[name] = row
        for group in member_of:
            self._member(group, uid, True)
        return row

    def _member(self, group_name: str, uid: str, present: bool):
        group = self.groups.get(group_name)
        if group is None:
            return
        members = [m for m in group["member"].split(",") if m]
        if present and uid not in members:
            members.append(uid)
        if not present and uid in members:
            members.remove(uid)
        group["member"] = ",".join(members)

    def memberships_of(self, user: dict) -> list[str]:
        return sorted(g["name"] for g in self.groups.values() if user["uid"] in g["member"].split(","))

    def user_rows(self) -> list[dict]:
        out = []
        for user in self.users.values():
            gids = [g["gid"] for g in self.groups.values() if user["uid"] in g["member"].split(",")]
            row = {**user, "group_memberships": ",".join(gids), "is_admin": "1" if "page-all" in user["priv"] else "0", "otp_seed": user["otp_seed"], "otp_uri": user["otp_uri"]}
            out.append(row)
        return out

    def api_key_rows(self) -> list[dict]:
        rows = [{"username": MGMT, "key": self.api_key, "id": self.api_key and __import__("base64").b64encode(self.api_key.encode()).decode(), "created": "1700000000", "descr": "opnexus"}] \
            if self.with_management else []      # no management account: the key of OPNexus belongs to nobody the list shows
        for name, user in self.users.items():
            if user["apikeys"]:
                for line in user["apikeys"].splitlines():
                    key = line.split("|")[0]
                    rows.append({"username": name, "key": key, "id": __import__("base64").b64encode(key.encode()).decode(), "created": "1700000001", "descr": ""})
        return rows

    # ── the calls ──
    def _record(self, request: httpx.Request):
        body = None
        if request.content:
            try:
                body = json.loads(request.content)
            except ValueError:
                body = None
        self.calls.append((request.method, request.url.path.split("/api", 1)[-1], body))
        return body

    def _gate(self, request):
        self._record(request)
        if self.forbidden:
            return httpx.Response(403, json={"status": 403, "message": "Forbidden"})
        if self.unsupported:
            return httpx.Response(404, text="Not Found")
        return None

    def _search(self, rows_fn):
        def handler(request):
            early = self._gate(request)
            return early or httpx.Response(200, json={"rows": rows_fn(), "rowCount": len(rows_fn()), "total": len(rows_fn()), "current": 1})
        return handler

    def _apply_user(self, user: dict, fields: dict):
        for key, value in fields.items():
            if key == "group_memberships":
                wanted = {g["name"] for g in self.groups.values() if g["gid"] in [x for x in str(value).split(",") if x]}
                for name in self.groups:
                    self._member(name, user["uid"], name in wanted)
            elif key == "authorizedkeys":
                user["%authorizedkeys"] = value
            elif key == "scrambled_password":
                user["password"] = "HASH-OF-SCRAMBLED"
            elif key == "password":
                self.passwords[user["name"]] = value
                user["password"] = "HASH-OF-SET-PASSWORD"
            elif key == "priv":
                user["priv"] = value
            elif key in user or key in ("descr", "email", "comment", "shell", "expires", "disabled", "otp_seed"):
                user[key] = value

    def _user_add(self, request):
        early = self._gate(request)
        if early:
            return early
        body = json.loads(request.content)["user"]
        if body["name"] in self.users:
            return httpx.Response(200, json={"result": "failed", "validations": {"user.name": "duplicate"}})
        row = self.add_user(body["name"])
        self._apply_user(row, {k: v for k, v in body.items() if k != "name"})
        return httpx.Response(200, json={"result": "saved", "uuid": row["uuid"]})

    def _user_set(self, request):
        early = self._gate(request)
        if early:
            return early
        sent = json.loads(request.content)["user"]
        secret = sent.get("password") or sent.get("otp_seed") or ""
        if self.echo == "validation" and secret:
            return httpx.Response(200, json={"result": "failed", "validations": {"user.password": f"rejected value {secret}"}})
        if self.echo == "400" and secret:
            return httpx.Response(400, json={"message": f"bad request, got {secret}", "otp_seed": secret})
        if self.echo == "500" and secret:
            return httpx.Response(500, text=f"Traceback ... password={secret} ...")
        if self.fail_set:
            return httpx.Response(200, json={"result": "failed", "validations": {"user.priv": "rejected"}})
        if self.set_ambiguous:
            return httpx.Response(500, text="internal error")
        uid = request.url.path.rsplit("/", 1)[-1]
        user = next((u for u in self.users.values() if u["uuid"] == uid), None)
        if user is None:
            return httpx.Response(200, json={"result": "failed"})
        self._apply_user(user, json.loads(request.content)["user"])
        return httpx.Response(200, json={"result": "saved"})

    def _user_del(self, request):
        early = self._gate(request)
        if early:
            return early
        uid = request.url.path.rsplit("/", 1)[-1]
        name = next((n for n, u in self.users.items() if u["uuid"] == uid), None)
        if name is None:
            return httpx.Response(200, json={"result": "not found"})
        for g in self.groups:
            self._member(g, self.users[name]["uid"], False)
        del self.users[name]
        return httpx.Response(200, json={"result": "deleted"})

    def _group_add(self, request):
        early = self._gate(request)
        if early:
            return early
        body = json.loads(request.content)["group"]
        row = self.add_group(body["name"], priv=[p for p in body.get("priv", "").split(",") if p], source_networks=[n for n in body.get("source_networks", "").split(",") if n])
        row["description"] = body.get("description", "")
        return httpx.Response(200, json={"result": "saved", "uuid": row["uuid"]})

    def _group_set(self, request):
        early = self._gate(request)
        if early:
            return early
        uid = request.url.path.rsplit("/", 1)[-1]
        group = next((g for g in self.groups.values() if g["uuid"] == uid), None)
        if group is None:
            return httpx.Response(200, json={"result": "failed"})
        for key, value in json.loads(request.content)["group"].items():
            if key in ("description", "priv", "source_networks"):
                group[key] = value
        return httpx.Response(200, json={"result": "saved"})

    def _group_del(self, request):
        early = self._gate(request)
        if early:
            return early
        uid = request.url.path.rsplit("/", 1)[-1]
        name = next((n for n, g in self.groups.items() if g["uuid"] == uid), None)
        if name is None:
            return httpx.Response(200, json={"result": "not found"})
        del self.groups[name]
        return httpx.Response(200, json={"result": "deleted"})

    def _mock(self, m):
        base = f"{self.base}/api/auth"
        m.get(f"{base}/user/search").mock(side_effect=self._search(self.user_rows))
        m.get(f"{base}/group/search").mock(side_effect=self._search(lambda: list(self.groups.values())))
        m.get(f"{base}/priv/search").mock(side_effect=self._search(lambda: [{"id": i, "name": n, "authority": a, "users": "x", "groups": "y"} for i, n, a in self.privs]))
        m.get(f"{base}/user/searchApiKey").mock(side_effect=self._search(self.api_key_rows))
        m.post(f"{base}/user/add").mock(side_effect=self._user_add)
        m.post(url__regex=re.escape(base) + r"/user/set/[^/]+$").mock(side_effect=self._user_set)
        m.post(url__regex=re.escape(base) + r"/user/del/[^/]+$").mock(side_effect=self._user_del)
        m.post(f"{base}/group/add").mock(side_effect=self._group_add)
        m.post(url__regex=re.escape(base) + r"/group/set/[^/]+$").mock(side_effect=self._group_set)
        m.post(url__regex=re.escape(base) + r"/group/del/[^/]+$").mock(side_effect=self._group_del)
        m.post(url__regex=re.escape(base) + r"/user/delApiKey/.+$").mock(side_effect=self._del_key)
        m.post(url__regex=re.escape(base) + r"/user/addApiKey/[^/]+$").mock(side_effect=self._add_key)
        m.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))

    def _add_key(self, request):
        early = self._gate(request)
        if early:
            return early
        if self.key_fails:
            return httpx.Response(200, json={"result": "failed"})
        if self.key_answer == "garbage":
            return httpx.Response(200, text="<html>proxy error</html>")
        if self.key_answer == "empty":
            return httpx.Response(200, content=b"")
        if self.key_answer == "short":
            return httpx.Response(200, json={"result": "ok", "key": "k", "secret": APIKEY_SECRET_MARK[:3]})
        if self.key_answer == "shape":
            return httpx.Response(200, json={"status": "created"})
        name = request.url.path.rsplit("/", 1)[-1]
        user = self.users.get(name)
        if user is None:
            return httpx.Response(200, json={"result": "failed"})
        key = f"NEWKEY{len(self.new_keys):02d}" + "x" * 40
        line = f"{key}|{APIKEY_HASH_MARK}"
        user["apikeys"] = f"{user['apikeys']}\n{line}".strip("\n")
        self.new_keys.append((name, key))
        return httpx.Response(200, json={"result": "ok", "hostname": "fw.test", "key": key, "secret": APIKEY_SECRET_MARK + f"-{len(self.new_keys):02d}"})

    def _del_key(self, request):
        early = self._gate(request)
        if early:
            return early
        import base64
        from urllib.parse import unquote
        key = base64.b64decode(unquote(request.url.path.rsplit("/", 1)[-1])).decode()
        for user in self.users.values():
            user["apikeys"] = "\n".join(line for line in user["apikeys"].splitlines() if line.split("|")[0] != key)
        return httpx.Response(200, json={"result": "deleted"})

    # ── what the tests ask ──
    def sent(self, suffix: str) -> list[dict]:
        return [body for method, path, body in self.calls if method == "POST" and path.endswith(suffix) or (method == "POST" and re.search(suffix, path))]

    def writes(self) -> list[tuple[str, str, dict | None]]:
        return [c for c in self.calls if c[0] == "POST"]
