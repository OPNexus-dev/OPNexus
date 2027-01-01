"""Shared pieces of the tests of categories on rules and aliases (1.47, B-1b): a firewall that remembers its categories, and helpers that roll a category out."""
import json

import httpx

from tests.test_rules import _create_host


class Firewall:
    """One mocked firewall: its category list (rows with uuid, name, color, auto), the answers to rule and alias writes, and the bodies it received."""

    def __init__(self, respx_mock, base: str, *, uuid_prefix: str):
        self.base, self.prefix, self.rows, self.count = base, uuid_prefix, [], 0
        self.respx = respx_mock
        respx_mock.get(f"{base}/api/firewall/alias/searchItem").mock(return_value=httpx.Response(200, json={"rows": [], "total": 0}))
        respx_mock.get(f"{base}/api/firewall/filter/getRule").mock(return_value=httpx.Response(200, json={"rule": {
            "interface": {"lan": {"value": "LAN", "selected": 1}, "wan": {"value": "WAN", "selected": 0}}, "protocol": {"tcp": {"value": "TCP", "selected": 1}}}}))
        respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
        self.list_route = respx_mock.get(f"{base}/api/firewall/category/search_item").mock(side_effect=lambda req: httpx.Response(200, json={"rows": self.rows}))
        respx_mock.post(f"{base}/api/firewall/category/addItem").mock(side_effect=self._add_category)
        respx_mock.post(url__regex=rf"{base}/api/firewall/category/setItem/.*").mock(side_effect=self._set_category)
        respx_mock.post(url__regex=rf"{base}/api/firewall/category/delItem/.*").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
        self.add_rule = respx_mock.post(f"{base}/api/firewall/filter/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": f"{uuid_prefix}-rule"}))
        self.set_rule = respx_mock.post(url__regex=rf"{base}/api/firewall/filter/setRule/.*").mock(return_value=httpx.Response(200, json={"result": "saved"}))
        respx_mock.post(f"{base}/api/firewall/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        # a rollback looks for the rule before it writes it back
        respx_mock.get(f"{base}/api/firewall/filter/searchRule").mock(side_effect=lambda req: httpx.Response(200, json={
            "rows": [{"uuid": f"{uuid_prefix}-rule"}] if self.add_rule.called else []}))
        self.add_alias = respx_mock.post(f"{base}/api/firewall/alias/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": f"{uuid_prefix}-alias"}))
        self.set_alias = respx_mock.post(url__regex=rf"{base}/api/firewall/alias/setItem/.*").mock(return_value=httpx.Response(200, json={"result": "saved"}))
        respx_mock.post(f"{base}/api/firewall/alias/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))

    def _add_category(self, request):
        body = json.loads(request.content)["category"]
        self.count += 1
        uuid_ = f"{self.prefix}-cat{self.count}"
        self.rows.append({"uuid": uuid_, "name": body["name"], "color": body.get("color", ""), "auto": "0"})
        return httpx.Response(200, json={"result": "saved", "uuid": uuid_})

    def _set_category(self, request):
        uuid_ = str(request.url).rsplit("/", 1)[1]
        body = json.loads(request.content)["category"]
        for row in self.rows:
            if row["uuid"] == uuid_:
                row.update(name=body["name"], color=body.get("color", ""))
        return httpx.Response(200, json={"result": "saved"})

    def uuid_of(self, name: str) -> str:
        return next(r["uuid"] for r in self.rows if r["name"] == name)

    @staticmethod
    def body(call) -> dict:
        return json.loads(call.request.content)

    def rule_bodies(self) -> list[dict]:
        return [self.body(c)["rule"] for c in self.add_rule.calls] + [self.body(c)["rule"] for c in self.set_rule.calls]

    def alias_bodies(self) -> list[dict]:
        return [self.body(c)["alias"] for c in self.add_alias.calls] + [self.body(c)["alias"] for c in self.set_alias.calls]


async def host(client, name: str, base: str) -> dict:
    return await _create_host(client, name, base)


async def rolled_out_category(client, name: str, host_ids: list[str], color: str = "3366ff") -> dict:
    """A central category that is rolled out to ``host_ids`` and confirmed (the mocks of those firewalls must exist)."""
    resp = await client.post("/api/categories", json={"name": name, "color": color, "target_host_ids": host_ids})
    assert resp.status_code == 201, resp.text
    category = resp.json()
    deployed = await client.post(f"/api/categories/{category['id']}/deploy")
    assert deployed.status_code == 200, deployed.text
    confirmed = await client.post(f"/api/categories/{category['id']}/confirm")
    assert confirmed.status_code == 200 and all(d["status"] == "success" for d in confirmed.json()["deployments"]), confirmed.text
    return category
