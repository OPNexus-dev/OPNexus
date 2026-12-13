"""A small mock world for the DHCP inventory cache and the address overview (1.44 Phase 2, P2-07 and P2-11).

Only documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and MAC addresses of the range 00:00:5e:00:53:xx. The answers of the
firewall are built from the shapes of tests/test_network.py (which come from the lab firewalls) with these values; the Kea reservation and the ISC
assignment are rows rebuilt from the OPNsense source (the lab has none): `derived`/`synthetic`, UNCHECKED live (live step L-A).
"""
import httpx

from tests import test_dhcp_service as svc
from tests.opnsense_fixtures import load, load_text
from tests.test_network import _mock as _network_mock

BACKUP = "/core/backup/download/this"
SECRET_MARKS = ("CARP-SECRET-MARK", "KEA-DDNS-SECRET-MARK")

INFO = {"total": 2, "rowCount": 2, "current": 1, "rows": [
    {"device": "vtnet0", "identifier": "wan", "description": "WAN", "status": "up", "is_physical": True, "mtu": "1500",
     "macaddr": "00:00:5e:00:53:f0", "ipv4": [{"ipaddr": "203.0.113.10/24"}], "ipv6": []},
    {"device": "vtnet1", "identifier": "lan", "description": "LAN", "status": "up", "is_physical": True, "mtu": "1500",
     "macaddr": "00:00:5e:00:53:f1", "ipv4": [{"ipaddr": "192.0.2.1/24"}, {"ipaddr": "192.0.2.2/24", "vhid": "10", "status": "MASTER"}]},
]}
ASSIGNMENTS = {"rows": [
    {"uuid": "wan", "identifier": "wan", "pending_action": "", "type4": "staticv4", "%type4": "Static IPv4", "%type6": ""},
    {"uuid": "lan", "identifier": "lan", "pending_action": "", "type4": "staticv4", "%type4": "Static IPv4", "%type6": ""}]}
VIPS = {"rows": [{"uuid": "vip1", "interface": "lan", "%interface": "LAN", "mode": "carp", "address": "192.0.2.2/24", "vhid": "10", "advbase": "1",
                  "advskew": "0", "descr": "CARP LAN", "password": "CARP-SECRET-MARK"},
                 {"uuid": "vip2", "interface": "lan", "%interface": "LAN", "mode": "ipalias", "address": "192.0.2.3/24", "descr": "alias"}]}
DNSMASQ_HOSTS = {"rows": [{"uuid": "h1", "host": "host-a", "domain": "example.test", "ip": "192.0.2.30", "hwaddr": "00:00:5E:00:53:01", "lease_time": "",
                           "descr": "Printer"}]}
KEA_SUBNETS = {"rows": [{"uuid": "s1", "subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.150", "option_data.routers": "192.0.2.1",
                          "option_data.domain_name_servers": "", "description": "lan", "ddns_domain_key_secret": "KEA-DDNS-SECRET-MARK"}]}
KEA_RESERVATIONS = {"rows": [{"uuid": "k1", "subnet": "s1", "%subnet": "192.0.2.0/24", "ip_address": "192.0.2.120", "hw_address": "00:00:5e:00:53:02",
                               "hostname": "host-b", "description": "Reservation"}]}
DNS_HOSTS = {"rows": [{"uuid": "d1", "enabled": "1", "hostname": "host-a", "domain": "example.test", "rr": "A", "server": "192.0.2.30",
                       "description": "", "isAlias": False}]}
FORBIDDEN = httpx.Response(403, json={"errorMessage": "Forbidden"})


def isc_config_xml() -> bytes:
    return load_text("config_isc_dhcp.xml").encode()


def isc_active() -> dict:
    """The answers that make the detection find the ISC plugin installed and running."""
    return {svc.ISC: svc._isc(), svc.SERVICES: svc._services(dhcpd=True)}


async def firewall(client, respx_mock, base, name, *, cluster=None, answers=None, backup=None, network=None):
    """Create a firewall in OPNexus and serve the answers of its API. `answers`: overrides of the service-detection answers (tests/test_dhcp_service);
    `backup`: the answer to the config.xml download (default: refused, so nothing but a test that wants it reads it); `network`: overrides of the network
    searches (path -> httpx.Response)."""
    host_id = await svc._host(client, name, base, cluster)
    overrides = {"/unbound/settings/search_host_override/": httpx.Response(200, json=DNS_HOSTS),
                 "/dnsmasq/settings/searchHost": httpx.Response(200, json=DNSMASQ_HOSTS),
                 "/kea/dhcpv4/searchSubnet": httpx.Response(200, json=KEA_SUBNETS),
                 "/kea/dhcpv4/searchReservation": httpx.Response(200, json=KEA_RESERVATIONS),
                 "/interfaces/vip_settings/searchItem": httpx.Response(200, json=VIPS),
                 "/interfaces/assignment/searchItem": httpx.Response(200, json=ASSIGNMENTS)}
    overrides.update(network or {})
    respx_mock.get(f"{base}/api/unbound/settings/get").mock(return_value=FORBIDDEN)
    _network_mock(respx_mock, base=base, info=INFO, **overrides)
    routes = svc._serve(respx_mock, base, svc._answers(**(answers or {})))
    routes[BACKUP] = respx_mock.get(f"{base}/api{BACKUP}").mock(return_value=backup if backup is not None else FORBIDDEN)
    return host_id, routes


async def read_dns(host_id):
    """Fill the DNS cache of a firewall made by `firewall` (the `settings/get` read is refused: the cache falls back to the searches, as for a narrow API user)."""
    import uuid

    from app.database import SessionLocal
    from app.models.host import OpnsenseHost
    from app.services import dns_inventory
    async with SessionLocal() as db:
        return await dns_inventory.refresh_host(db, await db.get(OpnsenseHost, uuid.UUID(host_id)), force=True)
