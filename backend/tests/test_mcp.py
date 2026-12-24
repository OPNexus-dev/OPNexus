"""Read-only MCP endpoint: protocol basics, tools, and that it cannot be used to escalate."""
import pytest

from tests.test_api_tokens import _bearer, _make


def _rpc(method, params=None, id_=1):
    message = {"jsonrpc": "2.0", "method": method}
    if id_ is not None:
        message["id"] = id_
    if params is not None:
        message["params"] = params
    return message


async def _call(api, name, **arguments):
    resp = await api.post("/api/mcp", json=_rpc("tools/call", {"name": name, "arguments": arguments}))
    assert resp.status_code == 200, resp.text
    return resp.json()["result"]


@pytest.mark.asyncio
async def test_requires_authentication(anon_client):
    assert (await anon_client.post("/api/mcp", json=_rpc("ping"))).status_code == 401


@pytest.mark.asyncio
async def test_handshake_and_tool_list_with_a_read_token(client):
    token = await _make(client, "read")
    async with _bearer(token["token"]) as api:
        init = (await api.post("/api/mcp", json=_rpc("initialize", {"protocolVersion": "2025-06-18"}))).json()["result"]
        assert init["protocolVersion"] == "2025-06-18"
        assert init["serverInfo"]["name"] == "opnexus" and "tools" in init["capabilities"]
        # Unknown future version: answer with one we speak.
        other = (await api.post("/api/mcp", json=_rpc("initialize", {"protocolVersion": "2099-01-01"}))).json()["result"]
        assert other["protocolVersion"] == "2025-06-18"
        # A notification gets no body.
        note = await api.post("/api/mcp", json=_rpc("notifications/initialized", id_=None))
        assert note.status_code == 202 and note.content == b""
        tools = (await api.post("/api/mcp", json=_rpc("tools/list"))).json()["result"]["tools"]
        assert {"fleet_overview", "list_hosts", "recent_audit", "change_report", "search", "api_get"} <= {t["name"] for t in tools}
        assert all("inputSchema" in t and "path" not in t for t in tools)
        assert (await api.post("/api/mcp", json=_rpc("ping"))).json()["result"] == {}
        unknown = (await api.post("/api/mcp", json=_rpc("resources/list"))).json()
        assert unknown["error"]["code"] == -32601


@pytest.mark.asyncio
async def test_get_is_405_and_bad_json_is_a_parse_error(client):
    assert (await client.get("/api/mcp")).status_code == 405
    bad = await client.post("/api/mcp", content=b"{nope", headers={"Content-Type": "application/json"})
    assert bad.status_code == 400 and bad.json()["error"]["code"] == -32700


@pytest.mark.asyncio
async def test_tools_read_through_the_callers_own_permissions(client):
    await client.post("/api/groups", json={"name": "findable-group"})
    token = await _make(client, "read")
    async with _bearer(token["token"]) as api:
        hosts = await _call(api, "list_hosts")
        assert hosts["isError"] is False and hosts["content"][0]["text"] == "[]"
        found = await _call(api, "search", q="findable")
        assert "findable-group" in found["content"][0]["text"]
        audit = await _call(api, "recent_audit", limit=5)
        assert audit["isError"] is False
        report = await _call(api, "change_report", since="2020-01-01T00:00:00Z", include_refused=False)
        assert report["isError"] is False and '"items"' in report["content"][0]["text"]
        assert (await _call(api, "change_report"))["isError"] is True      # a date is required
        overview = await _call(api, "fleet_overview")
        assert "pending_actions" in overview["content"][0]["text"]


@pytest.mark.asyncio
async def test_generic_reader_cannot_reach_credentials_or_secrets_and_never_writes(client):
    token = await _make(client, "read")
    async with _bearer(token["token"]) as api:
        for path in ("/api/tokens", "/api/auth/me", "/api/mcp", "/etc/passwd", "/api/../x", "/api/hosts?x=1", "relative"):
            result = await _call(api, "api_get", path=path)
            assert result["isError"] is True, path
        # Secret-bearing endpoint: refused by the caller's own (read) scope, not by the tool.
        denied = await _call(api, "api_get", path="/api/notifications/settings")
        assert denied["isError"] is True and "API_TOKEN_SCOPE_FORBIDDEN" in denied["content"][0]["text"]
        # api_get is GET-only by construction: there is no way to name another method.
        tools = (await api.post("/api/mcp", json=_rpc("tools/list"))).json()["result"]["tools"]
        schema = next(t for t in tools if t["name"] == "api_get")["inputSchema"]
        assert set(schema["properties"]) == {"path", "query"}


@pytest.mark.asyncio
async def test_unknown_tool_and_bad_arguments_are_tool_errors(client):
    token = await _make(client, "read")
    async with _bearer(token["token"]) as api:
        assert (await _call(api, "delete_everything"))["isError"] is True
        assert (await _call(api, "host_resources"))["isError"] is True
        bad = await api.post("/api/mcp", json=_rpc("tools/call", {"arguments": {}}))
        assert bad.json()["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_read_only_users_session_can_use_it_too(client):
    resp = await client.post("/api/users", json={"username": "mcpviewer", "password": "viewer-password-123", "role": "read_only"})
    assert resp.status_code == 201
    from tests.test_api_tokens import _login
    viewer = await _login("mcpviewer", "viewer-password-123")
    try:
        assert (await viewer.post("/api/mcp", json=_rpc("ping"))).status_code == 200
    finally:
        await viewer.aclose()


@pytest.mark.asyncio
async def test_tool_texts_do_not_mislead_about_alarms_paths_and_the_version_field(client, respx_mock):
    """Live trial with a real assistant (1.46): it took pending actions for alarms, read `version` as a configuration state and did not know
    the paths of the plugin inventory and the HA differences. The texts say it, and every path they name is readable with a read token."""
    import httpx
    from app import permissions
    from app.route_permissions import ROUTES
    from tests.test_search import _create_host

    token = await _make(client, "read")
    async with _bearer(token["token"]) as api:
        tools = {t["name"]: t["description"] for t in (await api.post("/api/mcp", json=_rpc("tools/list"))).json()["result"]["tools"]}
        assert "NOT the open alarms" in tools["fleet_overview"] and "pending actions" in tools["fleet_overview"]
        assert "/api/plugins/fleet" in tools["api_get"] and "/api/network/drift" in tools["api_get"] and "60000" in tools["api_get"]
        assert "API_TOKEN_SCOPE_FORBIDDEN" in tools["api_get"] and "/api/notifications/problems" in tools["api_get"]
        held = permissions.scope_permissions("read")
        needed = {(m, p): perm for m, p, perm, _flags in ROUTES}
        for path in ("/api/plugins/fleet", "/api/ids/fleet", "/api/network/drift"):
            assert needed[("GET", path)] in held, path
        # what the text says about alarms is what happens: the token, not the role, is the reason
        alarms = await _call(api, "api_get", path="/api/notifications/problems")
        assert alarms["isError"] is True and "API_TOKEN_SCOPE_FORBIDDEN" in alarms["content"][0]["text"]
        # the row save token is not part of the host list of the tool
        respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
        await _create_host(client, "version-fw", "https://fw-v.test")
        listed = await _call(api, "list_hosts")
        assert "version-fw" in listed["content"][0]["text"] and '"version"' not in listed["content"][0]["text"]


@pytest.mark.asyncio
async def test_mcp_search_leaves_out_the_dns_group_the_browser_search_has(client, respx_mock):
    import httpx
    from tests.test_search import _create_host, _override, _store_dns

    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = (await _create_host(client, "host-a-fw", "https://fw-a.test"))["id"]
    await _store_dns(host, _override("host-a"))
    # the browser search: firewall group and DNS group
    browser = (await client.get("/api/search", params={"q": "host-a"})).json()
    assert {"hosts", "dns"} <= {h["category"] for h in browser}
    token = await _make(client, "read")
    async with _bearer(token["token"]) as api:
        result = await _call(api, "search", q="host-a")
        assert result["isError"] is False
        text = result["content"][0]["text"]
        assert "host-a-fw" in text                                        # the other groups are still there
        assert '"dns"' not in text and "host-a.example.test" not in text and "/network/dns" not in text
        # the whitelist is the only way in: the caller cannot widen it, and the tool takes no such argument
        assert "host-a.example.test" not in (await _call(api, "search", q="host-a", categories="dns"))["content"][0]["text"]
        tools = (await api.post("/api/mcp", json=_rpc("tools/list"))).json()["result"]["tools"]
        assert set(next(t for t in tools if t["name"] == "search")["inputSchema"]["properties"]) == {"q"}


def test_every_search_category_is_a_conscious_mcp_decision():
    from app.routers.mcp import MCP_SEARCH_CATEGORIES
    from app.routers.search import CATEGORY_PERMISSION
    # a category added to the browser search must be either listed for MCP or named here as left out
    assert set(MCP_SEARCH_CATEGORIES) | {"dns", "addresses", "plugin-jobs", "accounts", "ids"} == set(CATEGORY_PERMISSION)
    assert not {"dns", "addresses", "accounts"} & set(MCP_SEARCH_CATEGORIES)      # addresses (P2-11) and the names of firewall accounts (1.47 B-2a): personal data stays away from the assistant


# ── 1.44 Phase 2, P2-04 (Q7-09): personal data does not go through the generic reader ───────────────────────────────────

HOST = "00000000-0000-4000-8000-0000000000aa"          # no such firewall: a path that is not refused ends in the router's own 404
REFUSED = "This path cannot be read through MCP."

PERSONAL = {
    "leases": f"/api/hosts/{HOST}/dhcp/leases",
    "migration": f"/api/hosts/{HOST}/dhcp/migration",           # P2-13: the move report lists the static assignments
    "csv": f"/api/hosts/{HOST}/csv/reservations",
    "addresses": "/api/addresses/search",
    "localdata": f"/api/hosts/{HOST}/dns/localdata",
    "undo": f"/api/hosts/{HOST}/network/undo/{HOST}",         # P2-21: the history values next to the live object
    "baseline_diff": f"/api/hosts/{HOST}/baseline/diff",       # 1.47 A-5: the values of a stored configuration against its baseline
    "fleet_accounts": "/api/fleet-settings/accounts",         # 1.47 A-7: the user and group names of every firewall
    "fw_accounts": "/api/fw-accounts",                          # 1.47 B-2: the accounts of the firewalls (names, e-mail, SSH key fingerprints)
    "fw_accounts_fleet": "/api/fw-accounts/fleet",
    "fw_groups": f"/api/fw-groups/{HOST}",
    "fw_accounts_live": f"/api/hosts/{HOST}/accounts/live",
    "blocklist_item": f"/api/hosts/{HOST}/network/item/dns_dnsbl/bl-1",      # P2-18: one blocklist policy with its list URLs (they can carry a token)
}


@pytest.mark.asyncio
@pytest.mark.parametrize("name", list(PERSONAL))
async def test_mcp_api_get_refuses_personal_routes(client, name):
    token = await _make(client, "admin")          # the strongest token: the refusal is the tool's, not the caller's missing right
    path = PERSONAL[name]
    async with _bearer(token["token"]) as api:
        result = await _call(api, "api_get", path=path)
        assert result["isError"] is True and result["content"][0]["text"] == REFUSED, path
        assert (await _call(api, "api_get", path=path, query={"x": "1"}))["content"][0]["text"] == REFUSED
        # the same path in disguise: a trailing part, a trailing slash, a letter percent-encoded once or twice (also inside the path, behind /api/), a dot segment
        for disguised in (path + "/", path + "/x", path.replace("/dhcp/", "/dh%63p/").replace("/csv/", "/c%73v/").replace("/addresses", "/addr%65sses")
                          .replace("/dns/localdata", "/dns/local%64ata").replace("/network/undo/", "/network/un%64o/"), path.replace("/api/", "/api/%2e/"), path.replace("/api/", "/%61pi/"),
                          path.replace("/api/", "/%2561pi/"), path.replace("/dhcp/", "/dh%2563p/").replace("/csv/", "/c%2573v/")
                          .replace("/addresses", "/addr%2565sses").replace("/dns/localdata", "/dns/local%2564ata").replace("/network/undo/", "/network/un%2564o/")):
            assert (await _call(api, "api_get", path=disguised))["content"][0]["text"] == REFUSED, disguised
        # a neighbour that is no personal data is read as before (the router's answer, here a 404: there is no such firewall)
        neighbour = await _call(api, "api_get", path=f"/api/hosts/{HOST}/dhcp/checks")
        assert neighbour["content"][0]["text"] != REFUSED and "HOST_NICHT_GEFUNDEN" in neighbour["content"][0]["text"]
        records = await _call(api, "api_get", path="/api/dns/records")
        assert records["isError"] is False                                # DNS names are no personal data: unchanged (the handbook says so)


@pytest.mark.asyncio
async def test_mcp_refuses_credential_paths_also_when_a_letter_is_percent_encoded(client):
    token = await _make(client, "admin")
    async with _bearer(token["token"]) as api:
        for path in ("/api/%74okens", "/api/tok%65ns/x", "/api/%61uth/me", "/api/m%63p", "/api/hosts%3Fx=1", "/api/hosts%23x", "/api/hosts/%2e%2e/x"):
            assert (await _call(api, "api_get", path=path))["content"][0]["text"] == REFUSED, path


@pytest.mark.asyncio
async def test_mcp_api_get_refuses_the_dhcp_overview_with_the_isc_assignments(client):
    """G4 fix (A M-4 / B M-2): GET /api/hosts/{id}/dhcp lists the ISC static assignments (MAC, name) for a hosts.leases caller."""
    token = await _make(client, "admin")
    async with _bearer(token["token"]) as api:
        for path in (f"/api/hosts/{HOST}/dhcp", f"/api/hosts/{HOST}/dhcp/", f"/api/hosts/{HOST}/dh%63p", f"/api/hosts/{HOST}/dh%2563p/"):
            assert (await _call(api, "api_get", path=path))["content"][0]["text"] == REFUSED, path
            assert (await _call(api, "api_get", path=path, query={"fresh": "1"}))["content"][0]["text"] == REFUSED, path
        for neighbour in (f"/api/hosts/{HOST}/dhcp/checks", f"/api/hosts/{HOST}/dhcp-x", f"/api/hosts/{HOST}/dhcpx"):       # only the overview itself is personal
            assert (await _call(api, "api_get", path=neighbour))["content"][0]["text"] != REFUSED, neighbour


def test_the_personal_patterns_are_the_documented_sixteen():
    from app.routers.mcp import _PERSONAL_PATTERNS
    assert [p.pattern for p in _PERSONAL_PATTERNS] == [
        r"^/api/hosts/[^/]+/dhcp/leases(?:/|$)", r"^/api/hosts/[^/]+/dhcp/migration(?:/|$)", r"^/api/hosts/[^/]+/dhcp/?$", r"^/api/hosts/[^/]+/csv(?:/|$)", r"^/api/addresses",
        r"^/api/hosts/[^/]+/dns/localdata", r"^/api/hosts/[^/]+/network/undo(?:/|$)", r"^/api/hosts/[^/]+/backup-diff(?:/|$)", r"^/api/hosts/[^/]+/baseline/diff(?:/|$)", r"^/api/hosts/[^/]+/backups/[^/]+",
        r"^/api/fw-accounts(?:/|$)", r"^/api/fw-groups(?:/|$)", r"^/api/hosts/[^/]+/accounts(?:/|$)", r"^/api/approvals(?:/|$)",
        r"^/api/fleet-settings/accounts(?:/|$)", r"^/api/hosts/[^/]+/network/item/dns_dnsbl(?:/|$)"]
