"""RV9 B1/B2: the draft forms refuse the clear-cut bad values at save time, with a sentence that names the field."""
import pytest
from pydantic import ValidationError

from app.schemas import _checks
from app.schemas.alias import AliasCreate
from app.schemas.ipsec import IpsecTunnelCreate, IpsecTunnelEdit, IpsecTunnelRead
from app.schemas.rule import RuleCreate, RuleEdit
from app.schemas.user import UserCreate
from app.schemas.wireguard import WireguardTunnelCreate, WireguardTunnelEdit, WireguardTunnelRead

KEY = "k" * 43 + "="


def messages(model, **data):
    with pytest.raises(ValidationError) as excinfo:
        model(**data)
    return [err["msg"] for err in excinfo.value.errors()]


def wg(**over):
    data = {"server_name": "wg0", "server_public_key": KEY, "server_private_key": KEY, "listen_port": "51820",
            "server_tunnel_address": "192.0.2.1/24", "peer_name": "p1", "peer_public_key": KEY, "peer_allowed_ips": "192.0.2.2/32"}
    data.update(over)
    return data


def ipsec(**over):
    data = {"description": "t", "local_address": "192.0.2.1", "remote_address": "vpn.example.com", "local_identity": "a",
            "local_networks": "192.0.2.0/24", "remote_networks": "198.51.100.0/24", "pre_shared_key": "secret"}
    data.update(over)
    return data


def rule(**over):
    data = {"description": "r", "interface": "lan"}
    data.update(over)
    return data


def test_valid_wireguard_passes_and_keeps_lists():
    ok = WireguardTunnelCreate(**wg(server_tunnel_address="192.0.2.1/24, 2001:db8::1/64", peer_allowed_ips="192.0.2.2/32,198.51.100.0/24", mtu="1420"))
    assert ok.mtu == "1420"
    assert WireguardTunnelCreate(**wg(server_tunnel_address="{{TUN_ADDR}}")).server_tunnel_address == "{{TUN_ADDR}}"


@pytest.mark.parametrize("field,value,word", [
    ("server_tunnel_address", "not-an-ip", "Tunnelnetz"),
    ("server_tunnel_address", "192.0.2.1/99", "Tunnelnetz"),
    ("peer_allowed_ips", "192.0.2.2/32,abc", "Allowed-IPs"),
    ("mtu", "abc", "MTU"),
    ("mtu", "67", "MTU"),
    ("mtu", "65536", "MTU"),
    ("server_public_key", "abc", "Server-Public-Key"),
    ("peer_public_key", "k" * 44, "Peer-Public-Key"),
    ("server_private_key", "abc", "Server-Privatschlüssel"),
    ("peer_psk_material", "short", "Peer-PSK"),
    ("peer_endpoint_address", "not an ip", "Endpoint-Adresse"),
])
def test_wireguard_bad_values_are_named(field, value, word):
    extra = {"peer_endpoint_port": "51820"} if field == "peer_endpoint_address" else {}
    found = messages(WireguardTunnelCreate, **wg(**{field: value}, **extra))
    assert any(m.startswith(f"Value error, {word}:") for m in found), found
    assert not any(value in m for m in found if "Schlüssel" in m or "Pre-Shared" in m), "a key never appears in its own error"


def test_wireguard_mtu_bounds_and_empty():
    assert WireguardTunnelCreate(**wg(mtu="68")).mtu == "68"
    assert WireguardTunnelCreate(**wg(mtu="65535")).mtu == "65535"
    assert WireguardTunnelCreate(**wg(mtu="")).mtu == ""


def test_wireguard_edit_has_the_same_checks_and_optional_secrets():
    base = wg(expected_updated_at="2026-01-01T00:00:00Z")
    base.pop("server_private_key")
    assert WireguardTunnelEdit(**base).server_private_key is None
    assert any("MTU" in m for m in messages(WireguardTunnelEdit, **base, mtu="x"))
    assert any("Server-Privatschlüssel" in m for m in messages(WireguardTunnelEdit, **base, server_private_key="abc"))


def test_wireguard_read_side_still_loads_an_old_draft():
    old = {"id": "6b8b4567-327b-23c6-643c-98694c1ec25c", "server_name": "wg0", "server_public_key": "abc", "server_tunnel_address": "not-an-ip",
           "mtu": "abc", "peer_name": "p", "peer_public_key": "abc", "peer_allowed_ips": "x", "server_private_key_set": True, "peer_psk_set": False,
           "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z", "workflow_state": "draft", "workflow_counts": {}, "deployments": []}
    assert WireguardTunnelRead(**old).server_tunnel_address == "not-an-ip"


@pytest.mark.parametrize("value", ["192.0.2.1", "vpn.example.com", "2001:db8::1", "%any", "192.0.2.1,198.51.100.1", "192.0.2.1-192.0.2.9", "{{PEER}}"])
def test_ipsec_good_addresses(value):
    assert IpsecTunnelCreate(**ipsec(remote_address=value)).remote_address == value


@pytest.mark.parametrize("field,word", [("local_address", "Lokale Adresse"), ("remote_address", "Remote-Adresse")])
@pytest.mark.parametrize("value", ["not an ip", "999.1.1.1", "a/b", "foo,,bar"])
def test_ipsec_bad_addresses_are_named(field, word, value):
    found = messages(IpsecTunnelCreate, **ipsec(**{field: value}))
    assert any(m.startswith(f"Value error, {word}:") for m in found), found
    assert any(m.startswith("Value error, ") for m in messages(IpsecTunnelEdit, **ipsec(**{field: value}), expected_updated_at="2026-01-01T00:00:00Z"))


@pytest.mark.parametrize("value", ["192.0.2.0/24", "192.0.2.1", "192.0.2.0/24,198.51.100.0/24", "192.0.2.0/24, 2001:db8::/48", "{{LOCAL_NET}}", "0.0.0.0/0"])
@pytest.mark.parametrize("field", ["local_networks", "remote_networks"])
def test_ipsec_good_networks(field, value):
    """RV10: the traffic selectors take an address or a network, several separated by commas, a {{VARIABLE}} passes."""
    assert getattr(IpsecTunnelCreate(**ipsec(**{field: value})), field) == value


@pytest.mark.parametrize("field,word", [("local_networks", "Lokales Netz"), ("remote_networks", "Remote-Netz")])
@pytest.mark.parametrize("value", ["abc", "999.1.1.1/24", "192.0.2.0/33", "192.0.2.0/24,abc", "192.0.2.0/24,,198.51.100.0/24", "a b"])
def test_ipsec_bad_networks_are_named(field, word, value):
    """RV10 (RV9-B1): "abc" as local or remote network was saved; the sentence uses the visible label of the field."""
    found = messages(IpsecTunnelCreate, **ipsec(**{field: value}))
    assert any(m.startswith(f"Value error, {word}:") for m in found), found
    assert any(m.startswith(f"Value error, {word}:") for m in messages(IpsecTunnelEdit, **ipsec(**{field: value}), expected_updated_at="2026-01-01T00:00:00Z"))


def test_ipsec_read_side_still_loads_an_old_network_value():
    row = {"id": "6b8b4567-327b-23c6-643c-98694c1ec25c", **ipsec(local_networks="abc", remote_networks="xyz"), "pre_shared_key_set": True,
           "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z", "workflow_state": "draft", "workflow_counts": {}, "deployments": []}
    row.pop("pre_shared_key")
    read = IpsecTunnelRead(**row)
    assert (read.local_networks, read.remote_networks) == ("abc", "xyz")


def test_ipsec_read_loads_old_draft():
    row = {"id": "6b8b4567-327b-23c6-643c-98694c1ec25c", **ipsec(local_address="not an ip"), "pre_shared_key_set": True,
           "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z", "workflow_state": "draft", "workflow_counts": {}, "deployments": []}
    row.pop("pre_shared_key")
    assert IpsecTunnelRead(**row).local_address == "not an ip"


@pytest.mark.parametrize("value", ["any", "(self)", "lan", "lannet", "opt1net", "Blocked_Nets", "!Blocked_Nets", "192.0.2.7", "192.0.2.0/24", "2001:db8::/48", "{{LAN_NET}}", "bogons", "internal-server-subnet", "10.1.2.3,!10.9.0.0/16", "__lan_network"])
def test_rule_good_nets(value):
    assert RuleCreate(**rule(source_net=value, destination_net=value)).source_net == value


@pytest.mark.parametrize("value", ["999.1.1.1/99", "999.1.1.1", "10.0.0.0/33", "a b", "192.0.2.0/24 ", "x/y", "ex ample.com", "10.1.2.3,", "10.1.2.3,999.1.1.1"])
def test_rule_bad_nets_are_named(value):
    if value.endswith(" "):
        assert RuleCreate(**rule(source_net=value)).source_net == value.strip()   # blanks around are trimmed as before
        return
    assert any(m.startswith("Value error, Quelle:") for m in messages(RuleCreate, **rule(source_net=value)))
    assert any(m.startswith("Value error, Ziel:") for m in messages(RuleCreate, **rule(destination_net=value)))
    assert any(m.startswith("Value error, Ziel:") for m in messages(RuleEdit, **rule(destination_net=value), expected_updated_at="2026-01-01T00:00:00Z"))


@pytest.mark.parametrize("value", [None, "", "80", "8000-8100", "8000:8100", "web_ports", "{{PORT}}"])
def test_rule_good_ports(value):
    assert RuleCreate(**rule(source_port=value, destination_port=value)).destination_port == value


@pytest.mark.parametrize("value", ["abc!", "0", "65536", "80-", "9000-8000", "1-2-3", "80 90"])
def test_rule_bad_ports_are_named(value):
    assert any(m.startswith("Value error, Quellport:") for m in messages(RuleCreate, **rule(source_port=value)))
    assert any(m.startswith("Value error, Zielport:") for m in messages(RuleCreate, **rule(destination_port=value)))


def test_alias_content_checked_by_type():
    ok = AliasCreate(name="a", type="host", content="192.0.2.1\n  foo.example.com \n!198.51.100.0/24\n192.0.2.5-192.0.2.9\n\n{{SITE_HOST}}")
    assert ok.content.splitlines()[:2] == ["192.0.2.1", "foo.example.com"]
    assert AliasCreate(name="n", type="network", content="198.51.100.0/24\n2001:db8::/32").type == "network"
    assert AliasCreate(name="p", type="port", content="80\n8000-8100\nother_ports").type == "port"
    assert AliasCreate(name="e", type="host", content="").content == ""


def test_alias_bad_lines_name_the_line():
    found = messages(AliasCreate, name="a", type="host", content="192.0.2.1\n999.999.1.1\nfoo bar")
    assert found == ["Value error, Inhalt, Zeile 2 (999.999.1.1): Kein gültiger Eintrag (IP-Adresse, Netz wie 192.0.2.0/24 oder Hostname)"]
    assert "Zeile 1 (80!)" in messages(AliasCreate, name="a", type="port", content="80!")[0]       # "80x" is no longer bad: an alias name may start with a digit (late review L2)
    assert "Zeile 2" in messages(AliasCreate, name="a", type="network", content="198.51.100.0/24\n198.51.100.0/33")[0]


@pytest.mark.parametrize("kind", ["mac", "asn", "networkgroup"])
def test_alias_types_that_are_not_checked_pass_anything(kind):
    assert AliasCreate(name="x", type=kind, content="whatever it is\nfoo bar").type == kind


def test_username_rules_and_limit():
    assert UserCreate(username="a.b-c_D9", password="x" * 12).username == "a.b-c_D9"
    assert UserCreate(username="n" * 32, password="x" * 12)
    for bad in ["a b/c<>", "a@b", "ü", "a b"]:
        assert any(m.startswith("Value error, Benutzername:") for m in messages(UserCreate, username=bad, password="x" * 12)), bad
    long = messages(UserCreate, username="n" * 200, password="x" * 12)
    assert len(long) == 1 and "32" in long[0]


def test_helpers_edge_cases():
    assert not _checks.is_hostname("999.1.1.1") and _checks.is_hostname("host-1.example.com")
    assert _checks.mtu_ok("") and not _checks.mtu_ok("0068x")
    assert _checks.key_ok(KEY) and not _checks.key_ok(KEY + "=")


# RV11 (RV10-B1/B2/U1): keepalive and DNS are checked; the port and name sentences name their field, no two alike.
@pytest.mark.parametrize("value", ["", "0", "25", "65535", "{{KA}}"])
def test_wireguard_good_keepalive(value):
    assert WireguardTunnelCreate(**wg(peer_keepalive=value)).peer_keepalive == value


@pytest.mark.parametrize("value", ["abc", "-1", "65536", "2.5", "25 s", "²"])
def test_wireguard_bad_keepalive_is_named(value):
    assert any(m.startswith("Value error, Keepalive in Sekunden:") for m in messages(WireguardTunnelCreate, **wg(peer_keepalive=value)))
    assert any(m.startswith("Value error, Keepalive in Sekunden:") for m in messages(WireguardTunnelEdit, **wg(peer_keepalive=value), expected_updated_at="2026-01-01T00:00:00Z"))


@pytest.mark.parametrize("value", ["", "192.0.2.53", "192.0.2.53,198.51.100.53", "192.0.2.53, 2001:db8::53", "192.0.2.53 198.51.100.53", "{{DNS}}", " 192.0.2.53 "])
def test_wireguard_good_dns(value):
    assert WireguardTunnelCreate(**wg(dns=value)).dns == value.strip()


@pytest.mark.parametrize("value", ["abc", "192.0.2.0/24", "192.0.2.53,abc", "999.1.1.1", "dns.example.com"])
def test_wireguard_bad_dns_is_named(value):
    assert any(m.startswith("Value error, DNS:") for m in messages(WireguardTunnelCreate, **wg(dns=value)))
    assert any(m.startswith("Value error, DNS:") for m in messages(WireguardTunnelEdit, **wg(dns=value), expected_updated_at="2026-01-01T00:00:00Z"))


def test_wireguard_read_side_still_loads_old_keepalive_and_dns():
    row = {"id": "6b8b4567-327b-23c6-643c-98694c1ec25c", **wg(peer_keepalive="abc", dns="abc"), "server_private_key_set": True, "peer_psk_set": False,
           "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z", "workflow_state": "draft", "workflow_counts": {}, "deployments": []}
    row.pop("server_private_key")
    read = WireguardTunnelRead(**row)
    assert (read.peer_keepalive, read.dns) == ("abc", "abc")


@pytest.mark.parametrize("field,word", [("listen_port", "Listen-Port:"), ("peer_endpoint_port", "Endpoint-Port:"),
                                        ("server_name", "Interface-Name:"), ("peer_name", "Peer-Name:")])
def test_wireguard_port_and_name_sentences_name_their_field(field, word):
    value = "70000" if field.endswith("port") else "bad name!"
    extra = {"peer_endpoint_address": "198.51.100.7"} if field == "peer_endpoint_port" else {}
    found = messages(WireguardTunnelCreate, **wg(**{field: value}, **extra))
    assert any(m.startswith(f"Value error, {word}") for m in found), found


def test_wireguard_port_and_name_sentences_differ():
    sentences = set()
    for field, value in (("listen_port", "x"), ("peer_endpoint_port", "x"), ("server_name", "!"), ("peer_name", "!")):
        sentences.add(messages(WireguardTunnelCreate, **wg(**{field: value}))[0])
    assert len(sentences) == 4
