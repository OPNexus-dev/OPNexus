"""Read-only MCP server (Model Context Protocol, streamable HTTP transport).

Lets an AI assistant (Claude Code, Claude Desktop, ...) look at the fleet:

    claude mcp add --transport http opnexus https://<opnexus>/api/mcp \
        --header "Authorization: Bearer opx_..."

Stateless JSON-RPC over POST (the spec allows plain ``application/json``
replies; there is no server-initiated stream, GET answers 405). Every tool is a
GET against OPNexus' own API, sent through the app itself with the caller's own
credentials, so exactly the caller's permissions apply: a ``read`` token sees
what a ``read`` token sees, secret-bearing endpoints stay closed. Nothing here
can change state.
"""
import json
import re
from urllib.parse import unquote, urlencode

import httpx
from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from app.version import APP_VERSION

router = APIRouter(tags=["mcp"])

SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_RESULT_CHARS = 60_000
# Result groups of the tool `search`. `dns` (WP-13) is left out on purpose: plan 1.44 U7 adds nothing for MCP.
MCP_SEARCH_CATEGORIES = ("hosts", "rules", "aliases", "nat", "vpn", "certificates", "groups", "policy-hierarchy")
# Not reachable through the generic reader (credentials management, the MCP endpoint itself).
_BLOCKED_PREFIXES = ("/api/tokens", "/api/auth", "/api/mcp")
# Not reachable either: personal data of the devices on a network (P2-04, Q7-09). What `api_get` returns goes to the AI provider of the person who
# asked, and the lease table, an export with MAC addresses, the address search (it also finds MAC addresses) and the local data of a resolver say
# which device sits where. A caller who may see them (`hosts.leases`) sees them in OPNexus, not through the assistant. Matched against the DECODED
# path (a percent-encoded letter must not get around it). The routes of the CSV export and the address search arrive with later packages of 1.44;
# the patterns are here already so they are never reachable through the tool, not even for a moment.
_PERSONAL_PATTERNS = tuple(re.compile(pattern) for pattern in (
    r"^/api/hosts/[^/]+/dhcp/leases(?:/|$)",
    r"^/api/hosts/[^/]+/dhcp/migration(?:/|$)",       # P2-13: the report lists the static assignments (MAC addresses, names)
    r"^/api/hosts/[^/]+/dhcp/?$",                      # G4 fix: the DHCP overview carries the ISC static assignments (MAC addresses, names) for a `hosts.leases` caller
    r"^/api/hosts/[^/]+/csv(?:/|$)",
    r"^/api/addresses",
    r"^/api/hosts/[^/]+/dns/localdata",
    r"^/api/hosts/[^/]+/network/undo(?:/|$)",          # P2-21: stored history values (MAC addresses, names) next to the live object
    r"^/api/hosts/[^/]+/backup-diff(?:/|$)",       # P2-18: a diff of two stored configurations: the list addresses of a blocklist policy (they can carry a token) are in them
    r"^/api/hosts/[^/]+/baseline/diff(?:/|$)",      # 1.47 A-5: the difference of a stored configuration from its baseline: values of the configuration (the user and group names with hosts.accounts)
    r"^/api/hosts/[^/]+/backups/[^/]+",           # P2-18: one stored configuration, whole (every secret of the firewall; the listing `/backups` stays readable)
    r"^/api/fw-accounts(?:/|$)",                       # 1.47 B-2: firewall accounts (names, e-mail, SSH key fingerprints) are personal data
    r"^/api/fw-groups(?:/|$)",
    r"^/api/hosts/[^/]+/accounts(?:/|$)",
    r"^/api/approvals(?:/|$)",                         # late review L5: the request of an account change carries the e-mail address and the note of the person in its field table, the list the names
    r"^/api/fleet-settings/accounts(?:/|$)",           # 1.47 A-7: the user and group names of every firewall (the rest of the fleet matrix holds no personal data)
    r"^/api/hosts/[^/]+/network/item/dns_dnsbl(?:/|$)",       # P2-18: one blocklist policy as the firewall holds it, with the list URLs (they can carry a token)
))

TOOLS = [
    {
        "name": "fleet_overview",
        "description": "Fleet status at a glance: every firewall with online state and CARP role, the pending actions "
                       "(failed or unconfirmed deployments, stuck maintenance) and the latest activity. These are NOT the open alarms: "
                       "alarms are not readable with a read or deploy token (see api_get).",
        "inputSchema": {"type": "object", "properties": {}},
        "path": "/api/dashboard",
    },
    {
        "name": "list_hosts",
        "description": "All managed firewalls with name, URL, cluster and whether monitoring is enabled. Says nothing about "
                       "the configuration state or differences between the nodes of a pair (see api_get: /api/network/drift).",
        "drop": ("version",),   # M3: the opaque save token of a row (R23); a model read it as a configuration state
        "inputSchema": {"type": "object", "properties": {}},
        "path": "/api/hosts",
    },
    {
        "name": "host_resources",
        "description": "Recent CPU load, memory and disk usage samples of one firewall (a sample per minute).",
        "inputSchema": {
            "type": "object", "required": ["host_id"],
            "properties": {
                "host_id": {"type": "string", "description": "Firewall id from list_hosts"},
                "since_hours": {"type": "integer", "minimum": 1, "maximum": 720, "default": 1},
            },
        },
        "path": "/api/hosts/{host_id}/resource-samples",
        "query": ("since_hours",),
        # The raw per-sample payload (every interface counter) would drown the useful numbers.
        "drop": ("raw",),
    },
    {
        "name": "carp_events",
        "description": "History of CARP role changes (MASTER/BACKUP) across the clusters.",
        "inputSchema": {"type": "object", "properties": {}},
        "path": "/api/cluster/carp-events",
    },
    {
        "name": "recent_audit",
        "description": "The audit trail: who changed or deployed what, newest first.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25},
                "kind": {"type": "string", "description": "e.g. rule, alias, host, user"},
                "status": {"type": "string", "description": "e.g. accepted, rejected, denied"},
                "q": {"type": "string", "description": "free-text filter"},
            },
        },
        "path": "/api/audit",
        "query": ("limit", "kind", "status", "q"),
    },
    {
        "name": "change_report",
        "description": "Every change since a date (R13): one entry per operation with who, what, which firewalls, result and comment. "
                       "Sign-ins and refused attempts are left out unless include_refused is true. The answer says when it was cut.",
        "inputSchema": {
            "type": "object", "required": ["since"],
            "properties": {
                "since": {"type": "string", "description": "start of the period, ISO 8601, e.g. 2026-11-01T00:00:00Z"},
                "until": {"type": "string", "description": "end of the period, ISO 8601 (default: now)"},
                "host_id": {"type": "string", "description": "only operations that touched this firewall (id from list_hosts)"},
                "actor": {"type": "string", "description": "only this user name"},
                "kind": {"type": "string", "description": "e.g. rule, alias, host, user"},
                "include_refused": {"type": "boolean", "default": False},
            },
        },
        "path": "/api/audit/changes",
        "query": ("since", "until", "host_id", "actor", "kind", "include_refused"),
    },
    {
        "name": "search",
        "description": "Search rules, aliases, NAT, VPN, certificates, groups and hosts by text.",
        "inputSchema": {
            "type": "object", "required": ["q"],
            "properties": {"q": {"type": "string", "description": "at least 2 characters"}},
        },
        "path": "/api/search",
        "query": ("q",),
        # Whitelist, not a block list: a category added to the browser search later stays out of MCP until it is listed here (1.44: no DNS in MCP).
        "fixed_query": {"categories": ",".join(MCP_SEARCH_CATEGORIES)},
    },
    {
        "name": "rule_match",
        "description": "Which firewall rule decides a packet (first packet of a new connection), per firewall, "
                       "with the verdict (pass/block/reject), the deciding rule and an honest confidence "
                       "(sure/probable/unknown plus reason codes). Reads only; nothing is changed.",
        "inputSchema": {
            "type": "object", "required": ["src", "dst"],
            "properties": {
                "src": {"type": "string", "description": "source IP address"},
                "dst": {"type": "string", "description": "destination IP address"},
                "proto": {"type": "string", "description": "tcp, udp, icmp, ipv6-icmp or a protocol number", "default": "tcp"},
                "dport": {"type": "integer", "minimum": 0, "maximum": 65535},
                "sport": {"type": "integer", "minimum": 0, "maximum": 65535, "description": "default: any ephemeral port"},
                "icmptype": {"type": "string", "description": "e.g. echoreq or 8"},
                "iface": {"type": "string", "description": "ingress interface identifier (e.g. lan); default: guessed per firewall"},
                "egress": {"type": "string", "description": "also check the outgoing side: auto or an interface identifier"},
                "host_ids": {"type": "string", "description": "comma separated firewall ids (default: all)"},
                "group_id": {"type": "string", "description": "device group id instead of host_ids"},
            },
        },
        "path": "/api/rule-analysis/match",
        "query": ("src", "dst", "proto", "dport", "sport", "icmptype", "iface", "egress", "host_ids", "group_id"),
        # The per-rule trace is for the UI; the verdict, deciding rule and reasons are what matters here.
        "drop": ("trace",),
    },
    {
        "name": "rule_cleanup_candidates",
        "description": "Cleanup candidates of one firewall: rules that are unused (no hit for N days), shadowed or "
                       "duplicate (an earlier quick rule already decides everything they match), or disabled for a "
                       "long time. Each with its confidence (sure/probable/unknown), the last observed hit and "
                       "whether it could be removed (not for automatic, legacy or OPNexus-managed rules). Reads only.",
        "inputSchema": {
            "type": "object", "required": ["host_id"],
            "properties": {
                "host_id": {"type": "string", "description": "Firewall id from list_hosts"},
                "unused_days": {"type": "integer", "minimum": 1, "maximum": 3650, "default": 30,
                                "description": "observation window for unused / disabled rules"},
            },
        },
        "path": "/api/hosts/{host_id}/rule-analysis/cleanup",
        "query": ("unused_days",),
    },
    {
        "name": "api_get",
        "description": "Read any other OPNexus API endpoint (GET only). Useful paths: /api/rules, /api/aliases, /api/logs, "
                       "/api/plugins/fleet (installed plugins per firewall), /api/ids/fleet (IDS/IPS state per firewall), "
                       "/api/network/drift (network configuration differences between the nodes of an HA pair), "
                       "(CARP role changes: tool carp_events). Use these paths: the schema at /api/openapi.json is "
                       "cut off at 60000 characters and is too large to read. Not readable with a read or deploy token: open "
                       "alarms (/api/notifications/problems, error API_TOKEN_SCOPE_FORBIDDEN); look at the wallboard instead. "
                       "A field called version is a save token of the row, not a configuration state.",
        "inputSchema": {
            "type": "object", "required": ["path"],
            "properties": {
                "path": {"type": "string", "description": "Starts with /api/"},
                "query": {"type": "object", "description": "Query parameters", "additionalProperties": {"type": "string"}},
            },
        },
    },
]


def _tool_list() -> list[dict]:
    return [{k: v for k, v in tool.items() if k in ("name", "description", "inputSchema")} for tool in TOOLS]


def _text(text: str, is_error: bool = False) -> dict:
    if len(text) > MAX_RESULT_CHARS:
        text = text[:MAX_RESULT_CHARS] + f"\n… truncated ({len(text)} characters in total); narrow the request."
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _decoded(path: str) -> str:
    """The path as the router will see it: percent-encoding resolved (repeatedly: a double-encoded letter is decoded by a proxy in front of us)."""
    for _ in range(3):
        plain = unquote(path)
        if plain == path:
            break
        path = plain
    return path


def refused(path: str) -> bool:
    """May `api_get` not read this path? Anything that is not a plain /api/ path, the credentials and MCP prefixes, the personal-data routes."""
    plain = _decoded(path)
    if not plain.startswith("/api/") or "?" in plain or "#" in plain or ".." in plain or "\\" in plain or "." in plain.split("/"):
        return True
    return plain.startswith(_BLOCKED_PREFIXES) or any(pattern.search(plain) for pattern in _PERSONAL_PATTERNS)


async def _get(request: Request, path: str, query: dict, drop: tuple = ()) -> dict:
    if refused(path):
        return _text("This path cannot be read through MCP.", True)
    headers = {k: v for k in ("authorization", "cookie") if (v := request.headers.get(k))}
    url = path + (("?" + urlencode(query)) if query else "")
    transport = httpx.ASGITransport(app=request.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://opnexus", headers=headers, timeout=30) as client:
        response = await client.get(url)
    body = response.text
    try:
        data = response.json()
        if drop and isinstance(data, list):
            data = [{k: v for k, v in item.items() if k not in drop} if isinstance(item, dict) else item for item in data]
        body = json.dumps(data, ensure_ascii=False, indent=1)
    except ValueError:
        pass
    return _text(body, response.status_code >= 400)


async def _call_tool(request: Request, name: str, arguments: dict) -> dict:
    tool = next((t for t in TOOLS if t["name"] == name), None)
    if tool is None:
        return _text(f"Unknown tool: {name}", True)
    if name == "api_get":
        query = arguments.get("query") or {}
        if not isinstance(arguments.get("path"), str) or not isinstance(query, dict):
            return _text("path (string) is required.", True)
        return await _get(request, arguments["path"], {str(k): str(v) for k, v in query.items()})
    path = tool["path"]
    if "{host_id}" in path:
        host_id = str(arguments.get("host_id", ""))
        if not host_id.replace("-", "").isalnum():
            return _text("host_id is required (see list_hosts).", True)
        path = path.format(host_id=host_id)
    query = {key: arguments[key] for key in tool.get("query", ()) if arguments.get(key) not in (None, "")}
    query.update(tool.get("fixed_query", {}))
    return await _get(request, path, query, tool.get("drop", ()))


def _error(request_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


async def _handle(request: Request, message: dict) -> dict | None:
    """The JSON-RPC response for one message, None for a notification."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or "method" not in message:
        return _error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid request")
    method, request_id = message["method"], message.get("id")
    params = message.get("params") or {}
    if "id" not in message:  # notification (e.g. notifications/initialized): nothing to answer
        return None
    if method == "initialize":
        requested = params.get("protocolVersion")
        return {"jsonrpc": "2.0", "id": request_id, "result": {
            "protocolVersion": requested if requested in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0],
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "opnexus", "version": APP_VERSION},
            "instructions": "Read-only access to an OPNsense fleet managed by OPNexus.",
        }}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": _tool_list()}}
    if method == "tools/call":
        arguments = params.get("arguments") or {}
        if not isinstance(params.get("name"), str) or not isinstance(arguments, dict):
            return _error(request_id, -32602, "name (string) and arguments (object) are required")
        return {"jsonrpc": "2.0", "id": request_id, "result": await _call_tool(request, params["name"], arguments)}
    return _error(request_id, -32601, f"Method not found: {method}")


@router.post("/mcp")
async def mcp_endpoint(request: Request):
    try:
        payload = await request.json()
    except ValueError:
        return JSONResponse(_error(None, -32700, "Parse error"), status_code=400)
    if isinstance(payload, list):
        replies = [reply for message in payload if (reply := await _handle(request, message)) is not None]
        return JSONResponse(replies) if replies else Response(status_code=202)
    reply = await _handle(request, payload)
    return JSONResponse(reply) if reply is not None else Response(status_code=202)


@router.get("/mcp")
async def mcp_no_stream():
    # No server-initiated messages: tell clients not to expect an SSE stream.
    return Response(status_code=405, headers={"Allow": "POST"})
