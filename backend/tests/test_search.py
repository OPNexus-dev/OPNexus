import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import update

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.network_inventory import NetworkInventory
from app.routers import search as search_router
from app.schemas.dns import DnsHostAlias, DnsOverride, HostDnsData
from tests.test_api_tokens import _login


async def _create_host(client: AsyncClient, name: str, base_url: str) -> dict:
    resp = await client.post(
        "/api/hosts",
        json={
            "name": name,
            "base_url": base_url,
            "api_key": "key",
            "api_secret": "secret",
            "verify_tls": False,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_search_too_short_returns_empty(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _create_host(client, "fw1", "https://fw1.test")

    resp = await client.get("/api/search", params={"q": "f"})
    assert resp.status_code == 200, resp.text
    assert resp.json() == []


@pytest.mark.asyncio
async def test_search_matches_host_by_name(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "edge-fw1", "https://fw1.test")
    await _create_host(client, "core-fw2", "https://fw2.test")

    resp = await client.get("/api/search", params={"q": "edge"})
    assert resp.status_code == 200, resp.text
    hits = resp.json()
    assert [h["id"] for h in hits if h["category"] == "hosts"] == [host["id"]]


@pytest.mark.asyncio
async def test_search_matches_rule_by_description_and_net(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")

    resp = await client.post(
        "/api/rules",
        json={
            "description": "Allow SSH to jump host",
            "interface": "lan",
            "direction": "in",
            "protocol": "tcp",
            "action": "pass",
            "source_net": "any",
            "destination_net": "10.10.10.5",
            "destination_port": "22",
            "target_host_ids": [host["id"]],
        },
    )
    assert resp.status_code == 201, resp.text
    rule_id = resp.json()["id"]

    by_description = await client.get("/api/search", params={"q": "jump host"})
    assert [h["id"] for h in by_description.json() if h["category"] == "rules"] == [rule_id]

    by_destination = await client.get("/api/search", params={"q": "10.10.10.5"})
    assert [h["id"] for h in by_destination.json() if h["category"] == "rules"] == [rule_id]
    assert by_destination.json()[0]["href"] == f"/rules?rule={rule_id}"


@pytest.mark.asyncio
async def test_search_matches_alias_by_name_and_content(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")

    resp = await client.post(
        "/api/aliases",
        json={
            "name": "Web_Backends",
            "type": "host",
            "content": "10.0.1.10\n10.0.1.11",
            "description": "Webserver Backends",
            "target_host_ids": [host["id"]],
        },
    )
    assert resp.status_code == 201, resp.text
    alias_id = resp.json()["id"]

    by_name = await client.get("/api/search", params={"q": "Web_Backends"})
    assert [h["id"] for h in by_name.json() if h["category"] == "aliases"] == [alias_id]
    assert by_name.json()[0]["href"] == f"/aliases?alias={alias_id}"

    by_content = await client.get("/api/search", params={"q": "10.0.1.10"})
    assert [h["id"] for h in by_content.json() if h["category"] == "aliases"] == [alias_id]


@pytest.mark.asyncio
async def test_search_matches_port_forward_as_nat_category(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")

    resp = await client.post(
        "/api/port-forward",
        json={
            "description": "Web to internal server",
            "interface": "wan",
            "protocol": "tcp",
            "source_net": "any",
            "destination_net": "wan_address",
            "destination_port": "443",
            "target": "10.0.1.20",
            "local_port": "8443",
            "target_host_ids": [host["id"]],
        },
    )
    assert resp.status_code == 201, resp.text
    pf_id = resp.json()["id"]

    result = await client.get("/api/search", params={"q": "internal server"})
    nat_hits = [h for h in result.json() if h["category"] == "nat"]
    assert [h["id"] for h in nat_hits] == [pf_id]
    assert nat_hits[0]["href"] == f"/nat?type=port-forward&rule={pf_id}"


@pytest.mark.asyncio
async def test_search_matches_group_by_name(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")

    resp = await client.post("/api/groups", json={"name": "Branch-Offices", "host_ids": [host["id"]]})
    assert resp.status_code == 201, resp.text
    group_id = resp.json()["id"]

    result = await client.get("/api/search", params={"q": "Branch-Offices"})
    hits = [h for h in result.json() if h["category"] == "groups"]
    assert [h["id"] for h in hits] == [group_id]
    assert hits[0]["href"] == f"/groups?group={group_id}"


@pytest.mark.asyncio
async def test_search_matches_ipsec_tunnel_with_deep_link(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))

    resp = await client.post(
        "/api/ipsec/tunnels",
        json={
            "description": "S2S to branch office",
            "local_address": "203.0.113.1",
            "remote_address": "198.51.100.1",
            "ike_version": "ikev2",
            "proposal": "default",
            "local_identity": "203.0.113.1",
            "remote_identity": "198.51.100.1",
            "local_networks": "10.10.0.0/24",
            "remote_networks": "10.20.0.0/24",
            "esp_proposal": "default",
            "enabled": True,
            "target_host_ids": [],
            "target_group_ids": [],
            "pre_shared_key": "correct-horse-battery-staple",
        },
    )
    assert resp.status_code == 201, resp.text
    tunnel_id = resp.json()["id"]

    result = await client.get("/api/search", params={"q": "branch office"})
    hits = [h for h in result.json() if h["category"] == "vpn"]
    assert [h["id"] for h in hits] == [tunnel_id]
    assert hits[0]["href"] == f"/ipsec?tunnel={tunnel_id}"


@pytest.mark.asyncio
async def test_search_matches_openvpn_instance_with_deep_link(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))

    resp = await client.post(
        "/api/openvpn/instances",
        json={
            "description": "Road-warrior server",
            "role": "server",
            "proto": "udp",
            "port": "1194",
            "local": "",
            "remote": "",
            "server_network": "10.8.0.0/24",
            "cert_refs": {},
            "ca_refs": {},
            "tls_key_enabled": False,
            "tls_key_mode": "crypt",
            "enabled": True,
            "target_host_ids": [],
            "target_group_ids": [],
        },
    )
    assert resp.status_code == 201, resp.text
    instance_id = resp.json()["id"]

    result = await client.get("/api/search", params={"q": "Road-warrior"})
    hits = [h for h in result.json() if h["category"] == "vpn"]
    assert [h["id"] for h in hits] == [instance_id]
    assert hits[0]["href"] == f"/openvpn?instance={instance_id}"


@pytest.mark.asyncio
async def test_search_matches_wireguard_tunnel_with_deep_link(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))

    resp = await client.post(
        "/api/wireguard/tunnels",
        json={
            "server_name": "fw1-wg0",
            "server_public_key": "s" * 43 + "=",
            "server_private_key": "p" * 43 + "=",
            "listen_port": "51820",
            "server_tunnel_address": "10.9.0.1/24",
            "dns": "",
            "mtu": "",
            "peer_name": "fw2-peer",
            "peer_public_key": "c" * 43 + "=",
            "peer_psk_enabled": False,
            "peer_allowed_ips": "10.9.0.2/32",
            "peer_endpoint_address": "",
            "peer_endpoint_port": "",
            "peer_keepalive": "",
            "enabled": True,
            "target_host_ids": [],
            "target_group_ids": [],
        },
    )
    assert resp.status_code == 201, resp.text
    tunnel_id = resp.json()["id"]

    result = await client.get("/api/search", params={"q": "fw2-peer"})
    hits = [h for h in result.json() if h["category"] == "vpn"]
    assert [h["id"] for h in hits] == [tunnel_id]
    assert hits[0]["href"] == f"/wireguard?tunnel={tunnel_id}"


@pytest.mark.asyncio
async def test_search_matches_managed_certificate_with_deep_link(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")

    resp = await client.post(
        "/api/certificates/managed",
        json={
            "host_id": host["id"],
            "action": "import",
            "description": "PLAYWRIGHT web cert",
            "commonname": "",
            "country": "DE",
            "state": "",
            "city": "",
            "organization": "",
            "email": "",
            "key_type": "2048",
            "digest": "sha256",
            "cert_type": "server_cert",
            "lifetime": 397,
            "caref": None,
            "csr_payload": None,
            "crt_payload": "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----",
            "private_key": "FAKE-PRIVATE-KEY",
        },
    )
    assert resp.status_code == 201, resp.text
    cert_id = resp.json()["id"]

    result = await client.get("/api/search", params={"q": "PLAYWRIGHT web cert"})
    hits = [h for h in result.json() if h["category"] == "certificates"]
    assert [h["id"] for h in hits] == [cert_id]
    assert hits[0]["href"] == f"/certificates?cert={cert_id}"


@pytest.mark.asyncio
async def test_search_policy_hierarchy_rule_links_to_its_group(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))

    group_resp = await client.post("/api/policy-hierarchy/groups", json={"name": "Root", "description": "", "parent_id": None})
    assert group_resp.status_code == 201, group_resp.text
    group_id = group_resp.json()["id"]

    rule_resp = await client.post(
        "/api/policy-hierarchy/rules",
        json={
            "hierarchy_group_id": group_id,
            "rulebase": "pre",
            "description": "Block guest wifi to core",
            "interface": "lan",
            "direction": "in",
            "protocol": "any",
            "action": "block",
            "source_net": "any",
            "destination_net": "any",
        },
    )
    assert rule_resp.status_code == 201, rule_resp.text
    rule_id = rule_resp.json()["id"]

    result = await client.get("/api/search", params={"q": "guest wifi"})
    hits = [h for h in result.json() if h["category"] == "policy-hierarchy"]
    assert [h["id"] for h in hits] == [rule_id]
    assert hits[0]["href"] == f"/policy-hierarchy?group={group_id}"


@pytest.mark.asyncio
async def test_search_ranks_tighter_match_above_looser_one_within_a_category(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")

    # "server" only appears deep inside this rule's destination net...
    loose = await client.post(
        "/api/rules",
        json={
            "description": "Unrelated rule",
            "interface": "lan",
            "direction": "in",
            "protocol": "tcp",
            "action": "pass",
            "source_net": "any",
            "destination_net": "internal-server-subnet",
            "target_host_ids": [host["id"]],
        },
    )
    assert loose.status_code == 201, loose.text

    # ...while this one is literally titled "server", which should rank first.
    tight = await client.post(
        "/api/rules",
        json={
            "description": "server",
            "interface": "lan",
            "direction": "in",
            "protocol": "tcp",
            "action": "pass",
            "source_net": "any",
            "destination_net": "any",
            "target_host_ids": [host["id"]],
        },
    )
    assert tight.status_code == 201, tight.text

    result = await client.get("/api/search", params={"q": "server"})
    rule_ids = [h["id"] for h in result.json() if h["category"] == "rules"]
    assert rule_ids == [tight.json()["id"], loose.json()["id"]]


@pytest.mark.asyncio
async def test_search_finds_nothing_for_unrelated_query(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _create_host(client, "fw1", "https://fw1.test")

    resp = await client.get("/api/search", params={"q": "zzz-nomatch"})
    assert resp.status_code == 200, resp.text
    assert resp.json() == []


# ── Category "dns" (1.44, WP-13): host overrides and alias names from the cache of the DNS page ─────────────────────────────

async def _store_dns(host_id: str, *overrides: DnsOverride, area: str = "dns") -> None:
    """What the leader job would have cached for this firewall (no firewall is asked by the search)."""
    async with SessionLocal() as db:
        db.add(NetworkInventory(host_id=uuid.UUID(host_id), area=area, data=HostDnsData(overrides=list(overrides)).model_dump(mode="json"),
                                fetched_at=datetime.now(timezone.utc)))
        await db.commit()


def _override(hostname: str, server: str = "192.0.2.10", *, domain: str = "example.test", rr: str = "A", description: str = "", aliases=(),
              uid: str | None = None, **more) -> DnsOverride:
    return DnsOverride(uuid=uid or str(uuid.uuid4()), hostname=hostname, domain=domain, rr=rr, server=server, description=description,
                       aliases=[DnsHostAlias(uuid=str(uuid.uuid4()), hostname=name, domain=domain) for name in aliases], **more)


async def _dns_hits(client, q: str, **params) -> list[dict]:
    resp = await client.get("/api/search", params={"q": q, **params})
    assert resp.status_code == 200, resp.text
    return [h for h in resp.json() if h["category"] == "dns"]


@pytest.mark.asyncio
async def test_search_finds_an_override_on_both_nodes(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    one = (await _create_host(client, "fw-a", "https://fw-a.test"))["id"]
    two = (await _create_host(client, "fw-b", "https://fw-b.test"))["id"]
    same = str(uuid.uuid4())                       # an HA pair syncs the override with the same UUID: both nodes still show up
    await _store_dns(one, _override("host-a", uid=same), _override("other"))
    await _store_dns(two, _override("host-a", uid=same))
    hits = await _dns_hits(client, "host-a")
    assert sorted(h["id"] for h in hits) == sorted([f"{one}:{same}", f"{two}:{same}"])
    by_host = {h["id"].split(":")[0]: h for h in hits}
    assert by_host[one]["title"] == "host-a.example.test"
    assert by_host[one]["subtitle"] == "fw-a · A → 192.0.2.10" and by_host[two]["subtitle"] == "fw-b · A → 192.0.2.10"
    assert by_host[one]["href"] == f"/network/dns?host={one}&q=host-a.example.test"
    assert not [h for h in hits if "other" in h["title"]]


@pytest.mark.asyncio
async def test_search_finds_an_alias_name(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = (await _create_host(client, "fw-a", "https://fw-a.test"))["id"]
    ov = _override("host-a", aliases=("web-front",))
    tie = _override("shop", "192.0.2.20", aliases=("shop-old",))
    await _store_dns(host, ov, tie)
    hits = await _dns_hits(client, "web-front")
    assert [(h["id"], h["title"]) for h in hits] == [(f"{host}:{ov.uuid}", "web-front.example.test")]
    # the subtitle names the override the alias belongs to, the link filters for the alias name
    assert hits[0]["subtitle"] == "fw-a · A → 192.0.2.10 · host-a.example.test"
    assert hits[0]["href"] == f"/network/dns?host={host}&q=web-front.example.test"
    # the override itself is found by its own name and shows its own name, not the alias
    assert [h["title"] for h in await _dns_hits(client, "host-a")] == ["host-a.example.test"]
    # a name and an alias that match equally well: the override's own name is the title
    assert [(h["title"], h["subtitle"]) for h in await _dns_hits(client, "shop")] == [("shop.example.test", "fw-a · A → 192.0.2.20")]


@pytest.mark.asyncio
async def test_search_finds_by_target_and_description_but_not_by_text_record_content(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = (await _create_host(client, "fw-a", "https://fw-a.test"))["id"]
    await _store_dns(
        host,
        _override("web", "198.51.100.7", description="customer portal"),
        _override("mail", "", rr="MX", mx="smtp.example.test", mxprio=10),
        _override("spf", "", rr="TXT", txtdata="v=spf1 secret-marker -all"),
    )
    assert [h["title"] for h in await _dns_hits(client, "198.51.100.7")] == ["web.example.test"]
    assert [h["title"] for h in await _dns_hits(client, "customer portal")] == ["web.example.test"]
    mx = await _dns_hits(client, "smtp.example")
    assert [(h["title"], h["subtitle"]) for h in mx] == [("mail.example.test", "fw-a · MX → smtp.example.test")]
    assert await _dns_hits(client, "secret-marker") == []                      # the text of a TXT record is not searched ...
    txt = await _dns_hits(client, "spf.example")
    assert [h["subtitle"] for h in txt] == ["fw-a · TXT"] and "secret-marker" not in str(txt)    # ... and not shown


@pytest.mark.asyncio
async def test_search_ranks_the_tighter_dns_match_first_and_obeys_the_limit(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = (await _create_host(client, "fw-a", "https://fw-a.test"))["id"]
    await _store_dns(host, _override("my-printer", domain="lan.test"), _override("printer", domain="lan.test"),
                     _override("printer2", domain="lan.test"), _override("zzz", domain="lan.test", description="the printer upstairs"))
    titles = [h["title"] for h in await _dns_hits(client, "printer")]
    assert titles[0] == "printer.lan.test"                                     # exact on the host name beats a prefix, a word start and a description
    assert titles[1] == "printer2.lan.test" and set(titles) == {"printer.lan.test", "printer2.lan.test", "my-printer.lan.test", "zzz.lan.test"}
    assert [h["title"] for h in await _dns_hits(client, "printer", limit=2)] == titles[:2]


@pytest.mark.asyncio
async def test_search_reads_only_the_cache_and_only_dns_rows_of_active_firewalls(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    on = (await _create_host(client, "fw-on", "https://fw-on.test"))["id"]
    off = (await _create_host(client, "fw-off", "https://fw-off.test"))["id"]
    never = (await _create_host(client, "fw-never", "https://fw-never.test"))["id"]       # no cache row: nothing, and no live read
    await _store_dns(on, _override("only-on"))
    await _store_dns(off, _override("only-off"))
    await _store_dns(on, _override("another-area"), area="dhcp")               # other areas of the table are not DNS
    async with SessionLocal() as db:
        await db.execute(update(OpnsenseHost).where(OpnsenseHost.id == uuid.UUID(off)).values(enabled=False))
        await db.commit()
    before = len(respx_mock.calls)                                             # the calls that creating the firewalls made
    assert [h["title"] for h in await _dns_hits(client, "only-")] == ["only-on.example.test"]
    assert await _dns_hits(client, "another-area") == []
    assert never and len(respx_mock.calls) == before                                # the search asked no firewall


@pytest.mark.asyncio
async def test_a_deleted_host_leaves_no_dns_hits(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = (await _create_host(client, "fw-a", "https://fw-a.test"))["id"]
    await _store_dns(host, _override("gone-soon"))
    assert len(await _dns_hits(client, "gone-soon")) == 1
    assert (await client.delete(f"/api/hosts/{host}", params={"confirm_name": "fw-a"})).status_code == 204
    assert await _dns_hits(client, "gone-soon") == []


@pytest.mark.asyncio
async def test_a_hit_carries_nothing_but_names_and_a_link(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = (await _create_host(client, "fw-a", "https://fw-a.test"))["id"]
    await _store_dns(host, _override("*", "192.0.2.10", domain="wild.test"))
    (hit,) = await _dns_hits(client, "wild.test")
    assert set(hit) == {"category", "id", "title", "subtitle", "source", "href"} and hit["source"] is None       # `source` is set by the addresses category only (P2-11)
    # a wildcard name stays one value of the query string in the link
    assert hit["title"] == "*.wild.test" and hit["href"] == f"/network/dns?host={host}&q=%2A.wild.test"


@pytest.mark.asyncio
async def test_role_without_hosts_read_sees_no_dns_hits(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = (await _create_host(client, "fw-a", "https://fw-a.test"))["id"]
    await _store_dns(host, _override("host-a"))
    resp = await client.post("/api/roles", json={"name": "nohosts", "permissions": ["audit.read"]})
    assert resp.status_code == 201, resp.text
    resp = await client.post("/api/users", json={"username": "user-nohosts", "password": "wp13-role-password-1", "role": "nohosts"})
    assert resp.status_code == 201, resp.text
    other = await _login("user-nohosts", "wp13-role-password-1")
    try:
        denied = await other.get("/api/search", params={"q": "host-a"})
        assert denied.status_code == 403 and "host-a" not in denied.text      # the route needs hosts.read, and says nothing of the hits
    finally:
        await other.aclose()
    # the category has its own gate as well: without hosts.read it is not even read (for a route that would let the account in)
    request = lambda *perms: SimpleNamespace(state=SimpleNamespace(permissions=frozenset(perms)))   # noqa: E731
    async with SessionLocal() as db:
        assert await search_router._search_dns(db, "host-a", 5, "dns", request("audit.read", "policy.read")) == []
        assert [h.title for h in await search_router._search_dns(db, "host-a", 5, "dns", request("hosts.read"))] == ["host-a.example.test"]
    assert search_router.CATEGORY_PERMISSION["dns"] == "hosts.read"


@pytest.mark.asyncio
async def test_search_categories_param_is_a_whitelist(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = (await _create_host(client, "host-a-fw", "https://fw-a.test"))["id"]
    await _store_dns(host, _override("host-a"))

    async def groups(**params):
        resp = await client.get("/api/search", params={"q": "host-a", **params})
        assert resp.status_code == 200, resp.text
        return {h["category"] for h in resp.json()}

    assert await groups() == {"hosts", "dns", "addresses"}          # the browser asks for no whitelist: every group (the DNS name is also an address)
    assert await groups(categories="hosts") == {"hosts"}
    assert await groups(categories="dns") == {"dns"}
    assert await groups(categories=" hosts , dns,unknown") == {"hosts", "dns"}
    assert await groups(categories="addresses") == {"addresses"}
    assert await groups(categories="unknown") == set()
