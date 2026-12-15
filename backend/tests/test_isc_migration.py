"""The move ISC -> Kea / dnsmasq, stage 1: the report (1.44 Phase 2, P2-13). Table tests, one case per rule of the mapping table and per "cannot migrate" case.

Everything is synthetic: documentation addresses only (192.0.2.x, 198.51.100.x, 203.0.113.x), MAC addresses 00:00:5e:00:53:xx, names host-a.example.test. The
behaviour against a REAL ISC configuration is UNCHECKED (the capture of live step L-A0 does not exist yet)."""
import pytest

from app.schemas.network import HostNetwork, NetDhcpHost, NetDhcpRange, NetInterface, NetKeaReservation, NetKeaSubnet, NetVip
from app.services import isc_migration
from app.services.isc_dhcp_config import parse
from tests.opnsense_fixtures import load_text

MAC_A, MAC_B = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
NB = "<netboot>1</netboot>"          # "enable network booting": only then next-server, filename* and rootpath are sent
NET = "<lan><enable>1</enable><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><descr>LAN</descr></lan>"


def _cfg(body: str, key: str = "lan", nets: str = NET, enable: str = "<enable>1</enable>"):
    return parse(f"<opnsense><interfaces>{nets}</interfaces><dhcpd><{key}>{enable}{body}</{key}></dhcpd></opnsense>".encode())


def _plan(body: str, target: str = "kea", existing=None, **kw):
    return isc_migration.plan(_cfg(body, **kw), target, existing)


def _items(report, key="lan"):
    return {i.id: i for iface in report.interfaces if iface.key == key for i in iface.items}


def _check(body: str, item_id: str, verdict: str, reason: str = "", target: str = "kea", **kw):
    item = _items(_plan(body, target, **kw)).get(item_id)
    assert item is not None, f"no item {item_id}"
    assert (item.verdict, item.reason) == (verdict, reason), item
    return item


def _fields(report, ref: str, key="lan") -> dict:
    merged = {t.ref: t for t in isc_migration.merge_targets(_items(report, key).values())}
    return merged[ref].fields


def _map(mac=MAC_A, ip="192.0.2.50", host="host-a", extra="", cid="") -> str:
    return (f"<staticmap><mac>{mac}</mac>" + (f"<cid>{cid}</cid>" if cid else "") + (f"<ipaddr>{ip}</ipaddr>" if ip else "")
            + (f"<hostname>{host}</hostname>" if host else "") + f"{extra}</staticmap>")


def _existing(**kw) -> HostNetwork:
    base = dict(host_id="h", host_name="fw", interfaces=[], vlans=[], vips=[], gateways=[], routes=[], management_device=None, can_configure_interfaces=True, unavailable=[])
    base.update(kw)
    return HostNetwork(**base)


# ── network, ranges, pools ────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_interface_network_becomes_the_kea_subnet_with_its_prefix():
    report = _plan("")
    item = _items(report)["lan/network/subnet"]
    assert (item.verdict, item.reason) == ("direct", "")
    assert _fields(report, "kea_subnet:lan")["subnet"] == "192.0.2.0/24" and report.interfaces[0].network == "192.0.2.0/24"


def test_an_odd_interface_address_gives_the_network_not_the_address():
    report = _plan("", nets="<lan><ipaddr>192.0.2.77</ipaddr><subnet>26</subnet></lan>")
    assert report.interfaces[0].network == "192.0.2.64/26"


@pytest.mark.parametrize("ipaddr", ["dhcp", "pppoe", "", "192.0.2.300"])
def test_an_interface_without_a_static_ipv4_address_is_manual_with_everything_on_it(ipaddr):
    body = "<range><from>192.0.2.10</from><to>192.0.2.20</to></range><gateway>192.0.2.1</gateway>" + _map()
    report = _plan(body, nets=f"<lan><enable>1</enable><ipaddr>{ipaddr}</ipaddr><subnet>24</subnet></lan>")
    items = _items(report)
    assert (items["lan/network/interface_network"].verdict, items["lan/network/interface_network"].reason) == ("manual", "interface_without_ipv4")
    assert {i.verdict for i in items.values()} == {"manual"} and not any(i.targets for i in items.values())
    assert items["lan/range/range"].reason == "subnet_unknown" and items["lan/staticmap/staticmap/1"].reason == "subnet_unknown"
    assert report.stats.interfaces_without_ipv4 == 1


def test_an_interface_that_is_not_in_the_interfaces_section_has_no_network():
    report = parse(b"<opnsense><dhcpd><lan><enable>1</enable><range><from>192.0.2.10</from><to>192.0.2.20</to></range></lan></dhcpd></opnsense>")
    assert isc_migration.plan(report, "kea").interfaces[0].network == ""


def test_a_switched_off_isc_section_with_data_is_named_as_no_dhcp_after_the_move_not_hidden():
    """H5 (b): ISC off on an interface that holds a range and assignments: nothing moves, and the report says the network has NO DHCP afterwards (manual, a note)."""
    report = _plan("<range><from>192.0.2.10</from><to>192.0.2.20</to></range>" + _map(), enable="")
    (item,) = _items(report).values()
    assert (item.category, item.verdict, item.reason) == ("interface", "manual", "interface_disabled") and not item.targets
    assert report.interfaces[0].no_dhcp == "interface_disabled" and report.stats.interfaces_no_dhcp == 1 and "no_dhcp_after" in report.notes
    assert report.interfaces[0].staticmaps.total == 1 and report.stats.enabled_interfaces == 0


def test_a_switched_off_isc_section_without_any_data_stays_not_needed():
    report = _plan("", enable="")
    (item,) = _items(report).values()
    assert (item.verdict, item.reason) == ("not_needed", "interface_disabled") and report.interfaces[0].no_dhcp == "" and "no_dhcp_after" not in report.notes


def _nic(identifier="lan", status="up", enabled=True) -> NetInterface:
    return NetInterface(device="vtnet1", identifier=identifier, description="", status=status, enabled=enabled, is_physical=True, mtu=None, mac=None, media=None,
                        vlan_tag=None, vlan_parent=None, ipv4_type="Static IPv4", ipv6_type=None, addresses=[])


@pytest.mark.parametrize("nic,reason", [(_nic(enabled=False), "interface_off"), (_nic(status="no carrier"), "interface_down"), (_nic(status="down"), "interface_down")])
def test_an_interface_that_is_off_or_has_no_link_has_no_dhcp_after_the_move_and_nothing_of_it_is_planned(nic, reason):
    body = "<range><from>192.0.2.10</from><to>192.0.2.20</to></range>" + _map()
    report = _plan(body, existing=_existing(interfaces=[nic]))
    items = _items(report)
    assert [(i.verdict, i.reason) for i in items.values()] == [("manual", reason)], "the item says it, the rest of the section is not planned"
    assert report.interfaces[0].no_dhcp == reason and "no_dhcp_after" in report.notes and not any(i.targets for i in items.values())
    up = _plan(body, existing=_existing(interfaces=[_nic()]))
    assert up.interfaces[0].no_dhcp == "" and "no_dhcp_after" not in up.notes and "lan/network/subnet" in _items(up), "link up: planned as before"
    assert _plan(body, existing=_existing(interfaces=[_nic("opt9", status="no carrier")])).interfaces[0].no_dhcp == "", "another interface says nothing about this one"


def test_an_interface_that_config_xml_switches_off_has_no_dhcp_after_the_move():
    nets = "<lan><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>"           # no <enable>: the interface is off
    report = _plan("<range><from>192.0.2.10</from><to>192.0.2.20</to></range>", nets=nets)
    assert report.interfaces[0].no_dhcp == "interface_off" and [i.reason for i in _items(report).values()] == ["interface_off"]


def test_the_range_becomes_one_pool_a_to_b():
    report = _plan("<range><from>192.0.2.10</from><to>192.0.2.50</to></range>")
    assert _items(report)["lan/range/range"].verdict == "direct"
    assert _fields(report, "kea_subnet:lan")["pools"] == "192.0.2.10-192.0.2.50"


@pytest.mark.parametrize("rng,reason", [
    ("<from>198.51.100.10</from><to>198.51.100.20</to>", "range_outside_interface_net"),
    ("<from>192.0.2.10</from><to>198.51.100.20</to>", "range_outside_interface_net"),
    ("<from>192.0.2.10</from>", "range_incomplete"), ("<to>192.0.2.10</to>", "range_incomplete"),
    ("<from>192.0.2.50</from><to>192.0.2.10</to>", "range_invalid"), ("<from>nope</from><to>192.0.2.10</to>", "range_invalid"),
])
def test_a_range_kea_would_refuse_is_manual(rng, reason):
    item = _check(f"<range>{rng}</range>", "lan/range/range", "manual", reason)
    assert item.targets == []


def test_pools_are_added_and_merged_into_the_subnet():
    body = ("<range><from>192.0.2.10</from><to>192.0.2.50</to></range><pool><range><from>192.0.2.100</from><to>192.0.2.150</to></range></pool>"
            "<pool><range><from>192.0.2.200</from><to>192.0.2.220</to></range></pool>")
    report = _plan(body)
    assert _items(report)["lan/pool/pool/1"].verdict == "adapted" and _items(report)["lan/pool/pool/1"].reason == "pool_merged"
    assert _fields(report, "kea_subnet:lan")["pools"] == "192.0.2.10-192.0.2.50\n192.0.2.100-192.0.2.150\n192.0.2.200-192.0.2.220"


@pytest.mark.parametrize("extra", ["<gateway>192.0.2.9</gateway>", "<dnsserver>192.0.2.9</dnsserver>", "<defaultleasetime>60</defaultleasetime>", "<ignoreuids>enabled</ignoreuids>",
                                   "<ddnsupdate>1</ddnsupdate>"])
def test_a_pool_with_options_of_its_own_loses_them(extra):
    body = "<gateway>192.0.2.1</gateway><pool><range><from>192.0.2.100</from><to>192.0.2.150</to></range>" + extra + "</pool>"
    _check(body, "lan/pool/pool/1", "adapted", "pool_options_lost")


def test_a_pool_with_the_options_of_the_interface_loses_nothing():
    body = "<gateway>192.0.2.1</gateway><pool><range><from>192.0.2.100</from><to>192.0.2.150</to></range><gateway>192.0.2.1</gateway></pool>"
    _check(body, "lan/pool/pool/1", "adapted", "pool_merged")


def test_a_pool_outside_the_network_is_manual():
    _check("<pool><range><from>198.51.100.1</from><to>198.51.100.9</to></range></pool>", "lan/pool/pool/1", "manual", "range_outside_interface_net")


# ── lease times, options ──────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_default_lease_time_becomes_the_valid_lifetime():
    report = _plan("<defaultleasetime>7200</defaultleasetime>")
    assert _items(report)["lan/lease_time/defaultleasetime"].verdict == "direct" and _fields(report, "kea_subnet:lan")["valid_lifetime"] == "7200"


@pytest.mark.parametrize("value", ["abc", "0", "-5", "99999999999"])
def test_a_lease_time_that_is_no_valid_number_is_manual(value):
    _check(f"<defaultleasetime>{value}</defaultleasetime>", "lan/lease_time/defaultleasetime", "manual", "invalid_value")


def test_kea_has_no_maximum_lease_time():
    _check("<maxleasetime>86400</maxleasetime>", "lan/lease_time/maxleasetime", "manual", "kea_no_max_lifetime")


@pytest.mark.parametrize("gateway,verdict,reason,value", [
    ("192.0.2.1", "not_needed", "autocollect_same", None), ("192.0.2.9", "direct", "", "192.0.2.9"), ("none", "direct", "gateway_none", ""),
    ("None", "direct", "gateway_none", ""), ("nope", "manual", "invalid_address", None)])
def test_the_gateway_becomes_the_router_option(gateway, verdict, reason, value):
    report = _plan(f"<gateway>{gateway}</gateway>")
    item = _items(report)["lan/option/gateway"]
    assert (item.verdict, item.reason) == (verdict, reason)
    if value is not None:
        assert _fields(report, "kea_subnet:lan")["option_data.routers"] == value


@pytest.mark.parametrize("key,field", [("dnsserver", "option_data.domain_name_servers"), ("ntpserver", "option_data.ntp_servers")])
def test_dns_and_ntp_servers_become_comma_separated_option_data(key, field):
    report = _plan(f"<{key}>192.0.2.53</{key}><{key}>198.51.100.53</{key}>")
    assert _items(report)[f"lan/option/{key}"].verdict == "direct" and _fields(report, "kea_subnet:lan")[field] == "192.0.2.53,198.51.100.53"
    _check(f"<{key}>192.0.2.53</{key}><{key}>host-a.example.test</{key}>", f"lan/option/{key}", "manual", "invalid_address")


def test_the_domain_and_the_search_list_move_and_the_separator_changes():
    report = _plan("<domain>example.test</domain><domainsearchlist>a.example.test;b.example.test c.example.test</domainsearchlist>")
    fields = _fields(report, "kea_subnet:lan")
    assert fields["option_data.domain_name"] == "example.test" and fields["option_data.domain_search"] == "a.example.test,b.example.test,c.example.test"
    _check("<domain>exa mple</domain>", "lan/option/domain", "manual", "invalid_value")
    _check("<domainsearchlist>;;</domainsearchlist>", "lan/option/domainsearchlist", "manual", "invalid_value")


def test_wins_servers_become_option_44():
    report = _plan("<winsserver>192.0.2.7</winsserver><winsserver>192.0.2.8</winsserver>")
    item = _check("<winsserver>192.0.2.7</winsserver><winsserver>192.0.2.8</winsserver>", "lan/option/winsserver", "adapted", "kea_option")
    assert item.depends_on == ["lan/network/subnet"]
    option = {t.ref: t for t in isc_migration.merge_targets(_items(report).values())}["kea_option:lan:44"]
    assert option.fields == {"code": "44", "encoding": "ipv4-address", "data": "192.0.2.7,192.0.2.8", "description": "ISC lan option 44"}
    assert {t.ref: t for t in isc_migration.merge_targets(_items(report).values())}["kea_subnet:lan"].refs == {"option": ["kea_option:lan:44"]}
    _check("<winsserver>nope</winsserver>", "lan/option/winsserver", "manual", "invalid_address")


def test_boot_settings_become_option_data_and_next_server():
    report = _plan(NB + "<tftp>192.0.2.5</tftp><bootfilename>pxelinux.0</bootfilename><nextserver>192.0.2.5</nextserver>")
    fields = _fields(report, "kea_subnet:lan")
    assert (fields["option_data.tftp_server_name"], fields["option_data.boot_file_name"], fields["next_server"]) == ("192.0.2.5", "pxelinux.0", "192.0.2.5")
    assert all(_items(report)[f"lan/boot/{s}"].verdict == "direct" for s in ("tftp", "bootfilename", "nextserver"))


def test_the_filename_alone_also_becomes_the_boot_file_and_two_different_names_are_manual():
    assert _fields(_plan(NB + "<filename>boot.img</filename>"), "kea_subnet:lan")["option_data.boot_file_name"] == "boot.img"
    _check(NB + "<filename>a.img</filename><bootfilename>b.img</bootfilename>", "lan/boot/bootfilename", "manual", "boot_file_two_values")
    item = _check(NB + "<filename>a.img</filename><bootfilename>a.img</bootfilename>", "lan/boot/bootfilename", "direct")
    assert "filename_also_set" in item.hints


@pytest.mark.parametrize("key", ["tftp", "bootfilename", "filename", "rootpath", "ldap"])
def test_a_double_quote_in_a_text_option_is_manual(key):
    category = "boot" if key in ("tftp", "bootfilename", "filename") else "option"
    _check(NB + f'<{key}>a"b</{key}>', f"lan/{category}/{key}", "manual", "unsafe_characters")


def test_an_invalid_next_server_is_manual():
    _check(NB + "<nextserver>host-a.example.test</nextserver>", "lan/boot/nextserver", "manual", "invalid_address")


@pytest.mark.parametrize("key", ["filename32", "filename64", "filename32arm", "filename64arm", "filenameipxe"])
def test_boot_files_per_architecture_cannot_move(key):
    item = _check(NB + f"<{key}>x.efi</{key}>", f"lan/boot/{key}", "manual", "arch_specific_boot")
    assert item.targets == []


@pytest.mark.parametrize("key,code,encoding,value", [("rootpath", 17, "string", "/export"), ("ldap", 95, "string", "ldap://ldap.example.test"), ("interface_mtu", 26, "uint16", "1400")])
def test_rootpath_ldap_and_mtu_become_own_options(key, code, encoding, value):
    report = _plan(NB + f"<{key}>{value}</{key}>")
    _check(NB + f"<{key}>{value}</{key}>", f"lan/option/{key}", "adapted", "kea_option")
    option = {t.ref: t for t in isc_migration.merge_targets(_items(report).values())}[f"kea_option:lan:{code}"]
    assert (option.fields["code"], option.fields["encoding"], option.fields["data"]) == (str(code), encoding, value)


@pytest.mark.parametrize("mtu", ["12", "70000", "big"])
def test_an_mtu_out_of_range_is_manual(mtu):
    _check(f"<interface_mtu>{mtu}</interface_mtu>", "lan/option/interface_mtu", "manual", "invalid_value")


def test_wpad_is_a_flag_whose_value_is_not_in_the_file():
    item = _check("<wpad>yes</wpad>", "lan/option/wpad", "manual", "wpad_value_unknown")
    assert item.targets == []


def _number(kind: str, value: str, number="200") -> str:
    return f"<numberoptions><item><number>{number}</number><type>{kind}</type><value>{value}</value></item></numberoptions>"


@pytest.mark.parametrize("kind,value,verdict,reason,encoding,data", [
    ("text", "hello", "direct", "", "string", "hello"),
    ("string", '"quoted"', "direct", "", "string", "quoted"),
    ("string", "de:ad:be:ef", "adapted", "hex_encoding", "hex", "deadbeef"), ("string", "DE:AD", "adapted", "hex_encoding", "hex", "dead"),   # byte pairs, no colons (OPNsense)
    ("boolean", "true", "direct", "", "boolean", "true"), ("boolean", "false", "direct", "", "boolean", "false"),
    ("boolean", "on", "adapted", "boolean_normalised", "boolean", "true"), ("boolean", "off", "adapted", "boolean_normalised", "boolean", "false"),
    ("unsigned integer 8", "255", "direct", "", "uint8", "255"), ("unsigned integer 16", "65535", "direct", "", "uint16", "65535"),
    ("unsigned integer 32", "4294967295", "direct", "", "uint32", "4294967295"), ("signed integer 32", "-5", "direct", "", "int32", "-5"),
    ("ip-address", "192.0.2.7", "direct", "", "ipv4-address", "192.0.2.7"),
    ("unsigned integer 8", "256", "manual", "value_out_of_range", None, None), ("unsigned integer 16", "65536", "manual", "value_out_of_range", None, None),
    ("unsigned integer 32", "4294967296", "manual", "value_out_of_range", None, None), ("unsigned integer 8", "-1", "manual", "value_out_of_range", None, None),
    ("signed integer 32", "2147483648", "manual", "value_out_of_range", None, None),
    ("signed integer 8", "5", "manual", "kea_no_int8_int16", None, None), ("signed integer 16", "5", "manual", "kea_no_int8_int16", None, None),
    ("boolean", "maybe", "manual", "invalid_value", None, None), ("ip-address", "host-a.example.test", "manual", "option_value_hostname", None, None),
    ("text", 'a"b', "manual", "unsafe_characters", None, None), ("float", "1.5", "manual", "unknown_option_type", None, None),
    # S5: the type text comes from the file; only 8, 16 and 32 bits are integers, nothing else is computed with
    ("unsigned integer 64", "1", "manual", "unknown_option_type", None, None), ("unsigned integer 0", "1", "manual", "unknown_option_type", None, None),
    ("unsigned integer 08", "1", "manual", "unknown_option_type", None, None), ("unsigned integer 99999999", "1", "manual", "unknown_option_type", None, None),
    ("unsigned integer -8", "1", "manual", "unknown_option_type", None, None), ("unsigned integer x", "1", "manual", "unknown_option_type", None, None)])
def test_number_options_become_typed_kea_options(kind, value, verdict, reason, encoding, data):
    report = _plan(_number(kind, value))
    item = _items(report)["lan/option/numberoptions/1"]
    assert (item.verdict, item.reason) == (verdict, reason)
    if encoding:
        option = {t.ref: t for t in isc_migration.merge_targets(_items(report).values())}["kea_option:lan:200"]
        assert (option.fields["encoding"], option.fields["data"], option.fields["description"]) == (encoding, data, "ISC lan option 200")
    else:
        assert item.targets == []


@pytest.mark.parametrize("number", ["0", "255", "abc", ""])
def test_a_number_option_with_an_invalid_code_is_manual(number):
    _check(_number("text", "x", number), "lan/option/numberoptions/1", "manual", "invalid_option_code")


PRIVATE_NUMBER_OPTIONS = [
    ("text", "hello", "68656c6c6f"), ("string", '"abc"', "616263"), ("boolean", "true", "01"), ("boolean", "false", "00"), ("unsigned integer 8", "255", "ff"),
    ("unsigned integer 16", "4242", "1092"), ("unsigned integer 32", "4294967295", "ffffffff"), ("signed integer 32", "-2", "fffffffe"),
    ("signed integer 32", "1", "00000001"), ("ip-address", "192.0.2.7", "c0000207"), ("string", "de:ad:be:ef", "deadbeef")]


@pytest.mark.parametrize("number", ["224", "252", "254"])
@pytest.mark.parametrize("kind,value,data", PRIVATE_NUMBER_OPTIONS)
def test_a_private_option_code_is_sent_as_hex_because_opnsense_takes_nothing_else_there(kind, value, data, number):
    """Live 1.44 (LBC-2, `Q-b-kea-option-validation.txt`): code 252 with `string` or `uint16` is refused ("use hex instead"); the bytes of the typed value go as hex."""
    report = _plan(_number(kind, value, number))
    item = _items(report)["lan/option/numberoptions/1"]
    assert (item.verdict, item.reason) == ("adapted", "hex_encoding")
    option = {t.ref: t for t in isc_migration.merge_targets(_items(report).values())}[f"kea_option:lan:{number}"]
    assert (option.fields["encoding"], option.fields["data"]) == ("hex", data)


def test_a_code_below_the_private_range_keeps_its_type_and_the_edge_is_223_and_224():
    for number, encoding in (("223", "string"), ("200", "string"), ("224", "hex")):
        report = _plan(_number("text", "abc", number))
        option = {t.ref: t for t in isc_migration.merge_targets(_items(report).values())}[f"kea_option:lan:{number}"]
        assert option.fields["encoding"] == encoding, number


def test_a_number_option_with_a_code_that_another_option_already_fills_is_manual():
    _check("<gateway>192.0.2.1</gateway>" + _number("ip-address", "192.0.2.9", "3"), "lan/option/numberoptions/1", "manual", "option_code_duplicate")
    _check("<winsserver>192.0.2.7</winsserver>" + _number("ip-address", "192.0.2.9", "44"), "lan/option/numberoptions/1", "manual", "option_code_duplicate")
    two = "<numberoptions><item><number>200</number><type>text</type><value>a</value></item><item><number>200</number><type>text</type><value>b</value></item></numberoptions>"
    items = _items(_plan(two))
    assert items["lan/option/numberoptions/1"].verdict == "direct" and (items["lan/option/numberoptions/2"].verdict, items["lan/option/numberoptions/2"].reason) == (
        "manual", "option_code_duplicate")


# ── autocollect (F-5) ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _autocollect(body: str) -> str:
    return _fields(_plan(body), "kea_subnet:lan")["option_data_autocollect"]


@pytest.mark.parametrize("body", [
    "<gateway>192.0.2.1</gateway><dnsserver>192.0.2.1</dnsserver><ntpserver>192.0.2.1</ntpserver>",      # everything is the interface address
    "",                                                                                                   # B1: nothing set = the interface address in ISC
    "<gateway>192.0.2.1</gateway>", "<dnsserver>192.0.2.1</dnsserver>", "<gateway>192.0.2.1</gateway><dnsserver>192.0.2.1</dnsserver>"])
def test_autocollect_stays_on_when_every_value_is_empty_or_the_interface_address(body):
    assert _autocollect(body) == "1"


@pytest.mark.parametrize("body", [
    "<gateway>192.0.2.9</gateway><dnsserver>192.0.2.1</dnsserver><ntpserver>192.0.2.1</ntpserver>",      # a router that is not the interface
    "<gateway>192.0.2.1</gateway><dnsserver>192.0.2.9</dnsserver><ntpserver>192.0.2.1</ntpserver>",      # another DNS server
    "<gateway>192.0.2.1</gateway><dnsserver>192.0.2.1</dnsserver><ntpserver>192.0.2.9</ntpserver>",
    "<gateway>192.0.2.1</gateway><dnsserver>192.0.2.1</dnsserver><dnsserver>192.0.2.2</dnsserver><ntpserver>192.0.2.1</ntpserver>",
    "<gateway>none</gateway><dnsserver>192.0.2.1</dnsserver><ntpserver>192.0.2.1</ntpserver>",
    "<gateway>192.0.2.9</gateway>", "<dnsserver>192.0.2.9</dnsserver>", "<ntpserver>192.0.2.9</ntpserver>"])
def test_autocollect_is_off_whenever_the_firewall_would_overwrite_a_value(body):
    assert _autocollect(body) == "0"


def test_the_subnet_item_says_why_autocollect_is_off_or_what_it_adds():
    assert "autocollect_off" in _items(_plan("<gateway>192.0.2.9</gateway>"))["lan/network/subnet"].hints
    on = _items(_plan(""))["lan/network/subnet"].hints
    # L1 (live run K3): the values of an autocollect subnet stay empty until the next save of the Kea settings
    assert "autocollect_off" not in on and "autocollect_adds_ntp" in on and "autocollect_filled_on_save" in on
    assert "autocollect_adds_ntp" not in _items(_plan("<ntpserver>192.0.2.1</ntpserver>"))["lan/network/subnet"].hints
    assert "autocollect_filled_on_save" not in _items(_plan("<gateway>192.0.2.9</gateway>"))["lan/network/subnet"].hints
    assert "needs_interface" not in str(on)


def test_an_empty_dns_list_with_autocollect_on_says_that_the_isc_default_is_not_checked():
    """L2: what ISC sends for an empty DNS list (the interface address, or the DNS servers of the system) is not checked live."""
    assert "isc_default_unchecked" in _items(_plan(""))["lan/network/subnet"].hints
    assert "isc_default_unchecked" in _items(_plan("<gateway>192.0.2.1</gateway>"))["lan/network/subnet"].hints
    assert "isc_default_unchecked" not in _items(_plan("<dnsserver>192.0.2.1</dnsserver>"))["lan/network/subnet"].hints


def test_an_empty_gateway_is_filled_with_the_interface_address_when_autocollect_is_off():
    """B1: ISC sends the interface address as the router when none is set; a subnet with autocollect off and no routers would hand out no router."""
    report = _plan("<dnsserver>192.0.2.9</dnsserver>")
    assert _autocollect("<dnsserver>192.0.2.9</dnsserver>") == "0"
    item = _items(report)["lan/option/gateway"]
    assert (item.verdict, item.reason, item.hints) == ("adapted", "gateway_default_interface", ["isc_default_unchecked"])
    assert _fields(report, "kea_subnet:lan")["option_data.routers"] == "192.0.2.1"
    assert _fields(report, "kea_subnet:lan")["option_data.domain_name_servers"] == "192.0.2.9"


def test_an_empty_dns_list_is_filled_with_the_interface_address_when_autocollect_is_off():
    report = _plan("<gateway>192.0.2.9</gateway>")
    item = _items(report)["lan/option/dnsserver"]
    assert (item.verdict, item.reason, item.hints) == ("adapted", "dns_default_interface", ["isc_default_unchecked"])
    assert _fields(report, "kea_subnet:lan")["option_data.domain_name_servers"] == "192.0.2.1"
    assert "lan/option/gateway" in _items(report) and _items(report)["lan/option/gateway"].reason == ""


def test_nothing_is_filled_in_when_autocollect_stays_on_or_the_router_is_none():
    assert "lan/option/gateway" not in _items(_plan("")) and "lan/option/dnsserver" not in _items(_plan(""))
    report = _plan("<gateway>none</gateway>")
    assert "lan/option/gateway" in _items(report) and _items(report)["lan/option/gateway"].reason == "gateway_none"
    assert _fields(report, "kea_subnet:lan")["option_data.routers"] == "" and _items(report)["lan/option/dnsserver"].reason == "dns_default_interface"


def test_the_default_lease_time_of_isc_and_kea_differ_and_the_subnet_says_so():
    assert "lease_default_differs" in _items(_plan(""))["lan/network/subnet"].hints          # ISC 7200 s, Kea 4000 s (UNCHECKED)
    assert "lease_default_differs" not in _items(_plan("<defaultleasetime>7200</defaultleasetime>"))["lan/network/subnet"].hints


# ── behaviour ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_ignore_client_identifiers_becomes_match_client_id_zero():
    report = _plan("<ignoreuids>yes</ignoreuids>")
    assert _items(report)["lan/behaviour/ignoreuids"].verdict == "direct" and _fields(report, "kea_subnet:lan")["match-client-id"] == "0"
    assert "lan/behaviour/ignoreuids" not in _items(_plan(""))
    assert "lan/behaviour/ignoreuids" not in _items(_plan("<ignoreuids>0</ignoreuids>"))


@pytest.mark.parametrize("body,source,reason", [
    ("<denyunknown>enabled</denyunknown>", "denyunknown", "deny_unknown_clients"), ("<mac_allow>00:00:5e</mac_allow>", "mac_allow_deny", "mac_filter"),
    ("<mac_deny>00:00:5e</mac_deny>", "mac_allow_deny", "mac_filter"), ("<staticarp>1</staticarp>", "staticarp", "static_arp"),
    ("<minsecs>3</minsecs>", "minsecs", "min_secs"), ("<netmask>255.255.255.0</netmask>", "netmask", "netmask_override")])
def test_behaviour_without_a_counterpart_is_manual(body, source, reason):
    _check(body, f"lan/behaviour/{source}", "manual", reason)
    _check(body, f"lan/behaviour/{source}", "manual", reason, target="dnsmasq")


def test_failover_is_manual_and_the_peer_is_not_in_the_report():
    report = _plan("<failover_peerip>203.0.113.77</failover_peerip><failover_split>128</failover_split>")
    _check("<failover_peerip>203.0.113.77</failover_peerip>", "lan/failover/failover_peerip", "manual", "isc_failover")
    assert "203.0.113.77" not in report.model_dump_json() and report.stats.failover_interfaces == 1


def test_ddns_needs_a_new_key_and_the_key_is_never_read():
    body = ("<ddnsupdate>1</ddnsupdate><ddnsdomain>example.test</ddnsdomain><ddnsdomainprimary>192.0.2.53</ddnsdomainprimary>"
            "<ddnsdomainkeyname>key-a</ddnsdomainkeyname><ddnsdomainkey>CANARY-DDNS-KEY</ddnsdomainkey><ddnsdomainalgorithm>hmac-sha256</ddnsdomainalgorithm>")
    report = _plan(body)
    item = _items(report)["lan/ddns/ddns"]
    assert (item.verdict, item.reason) == ("manual", "ddns_key_required")
    assert item.params == {"enabled": True, "domain": "example.test", "primary": "192.0.2.53", "key_name_set": True, "algorithm": "hmac-sha256"}
    assert "CANARY" not in report.model_dump_json() and "key-a" not in report.model_dump_json() and report.stats.ddns_interfaces == 1
    assert _check(body, "lan/ddns/ddns", "manual", "ddns_not_supported", target="dnsmasq")


def test_omapi_is_not_needed_and_its_key_is_never_read():
    body = "<omapi>yes</omapi><omapiport>7911</omapiport><omapialgorithm>hmac-md5</omapialgorithm><omapikey>CANARY-OMAPI-KEY</omapikey>"
    report = _plan(body)
    assert (_items(report)["lan/omapi/omapi"].verdict, _items(report)["lan/omapi/omapi"].reason) == ("not_needed", "omapi_not_used")
    assert "CANARY" not in report.model_dump_json() and "CANARY" not in repr(_cfg(body))


# ── static assignments ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_an_assignment_becomes_a_reservation_in_the_subnet():
    report = _plan("<range><from>192.0.2.10</from><to>192.0.2.20</to></range>" + _map(extra="<descr>Printer</descr>"))
    item = _items(report)["lan/staticmap/staticmap/1"]
    assert (item.verdict, item.reason, item.hints) == ("direct", "", [])
    (target,) = item.targets
    assert (target.kind, target.fields, target.refs) == ("kea_reservation", {"ip_address": "192.0.2.50", "hw_address": MAC_A, "hostname": "host-a", "description": "Printer"},
                                                         {"subnet": ["kea_subnet:lan"]})
    assert item.subject.mac == MAC_A and item.depends_on == ["lan/network/subnet"]


def test_the_mac_address_is_written_in_lower_case_with_colons():
    report = _plan(_map(mac="00-00-5E-00-53-0A"))
    assert _items(report)["lan/staticmap/staticmap/1"].targets[0].fields["hw_address"] == "00:00:5e:00:53:0a"


def test_an_assignment_without_an_address_is_manual_for_kea_and_never_moved():
    """Live 1.44 (LBC-4): OPNsense 26.7.10 refuses a Kea reservation without an address, so it must never be `adapted` (it would roll a batch back)."""
    item = _check(_map(ip=""), "lan/staticmap/staticmap/1", "manual", "reservation_without_ip")
    assert item.targets == [] and _plan(_map(ip="")).stats.staticmaps_without_ip == 1
    options = _check(_map(ip="", extra="<dnsserver>192.0.2.53</dnsserver>"), "lan/staticmap_option/dnsserver/1", "manual", "reservation_without_ip")
    assert options.targets == []


def test_an_assignment_inside_the_pool_is_a_hint_not_a_problem():
    item = _check("<range><from>192.0.2.10</from><to>192.0.2.100</to></range>" + _map(ip="192.0.2.50"), "lan/staticmap/staticmap/1", "direct")
    assert item.hints == ["in_pool"]
    assert "in_pool" not in _items(_plan("<range><from>192.0.2.10</from><to>192.0.2.20</to></range>" + _map(ip="192.0.2.50")))["lan/staticmap/staticmap/1"].hints
    pool = "<pool><range><from>192.0.2.40</from><to>192.0.2.60</to></range></pool>"
    assert _items(_plan(pool + _map(ip="192.0.2.50")))["lan/staticmap/staticmap/1"].hints == ["in_pool"]


@pytest.mark.parametrize("cid", ["01:00:00:5e:00:53:01", "01:00:00:5E:00:53:01", "my-client", "0:1"])
def test_with_a_mac_address_and_a_client_identifier_kea_gets_the_mac_address_and_a_hint(cid):
    """S2: Kea takes one of the two. The MAC address wins (ISC falls back to it, UNCHECKED); the client identifier is a hint, never a reason to drop the MAC address."""
    item = _check(_map(cid=cid), "lan/staticmap/staticmap/1", "direct")
    assert item.hints == ["client_id_ignored"]
    assert {k: v for k, v in item.targets[0].fields.items() if k in ("client_id", "hw_address")} == {"hw_address": MAC_A}


@pytest.mark.parametrize("target", ["kea", "dnsmasq"])
@pytest.mark.parametrize("cid,reason", [("01:00:00:5e:00:53:01", "client_id_unverified"), ("01:00:00:5E:00:53:01", "client_id_unverified"),
                                        ("my-client", "client_id_not_hex"), ("0:1", "client_id_not_hex")])
def test_a_client_identifier_without_a_mac_address_is_manual(cid, reason, target):
    """Live L-A0/L-A3: the plugin writes the client identifier as quoted TEXT, Kea wants hex bytes: a one-to-one take-over would never match, so it is manual."""
    item = _check(f"<staticmap><cid>{cid}</cid><ipaddr>192.0.2.50</ipaddr></staticmap>", "lan/staticmap/staticmap/1", "manual", reason, target=target)
    assert item.targets == []


def test_an_invalid_mac_address_that_is_dropped_next_to_a_client_identifier_is_a_hint():
    item = _check("<staticmap><mac>not-a-mac</mac><cid>01:00:00:5e:00:53:01</cid><ipaddr>192.0.2.50</ipaddr></staticmap>", "lan/staticmap/staticmap/1", "manual", "client_id_unverified")
    assert "mac_invalid_dropped" in item.hints
    assert "mac_invalid_dropped" not in _check(_map(mac="not-a-mac"), "lan/staticmap/staticmap/1", "manual", "invalid_mac").hints


@pytest.mark.parametrize("body,reason", [
    (_map(mac="not-a-mac"), "invalid_mac"), ("<staticmap><ipaddr>192.0.2.50</ipaddr></staticmap>", "no_identifier"), (_map(ip="192.0.2.999"), "invalid_address"),
    (_map(ip="198.51.100.9"), "reservation_ip_outside_subnet"), (_map(host='ho"st'), "unsafe_characters")])
def test_an_assignment_kea_would_refuse_is_manual(body, reason):
    item = _check(body, "lan/staticmap/staticmap/1", "manual", reason)
    assert item.targets == []


def test_a_description_with_a_quote_is_dropped_not_the_reservation():
    item = _check(_map(extra='<descr>a"b</descr>'), "lan/staticmap/staticmap/1", "adapted", "description_dropped")
    assert "description" not in item.targets[0].fields


def test_the_second_assignment_of_an_address_or_a_mac_on_the_same_interface_is_manual():
    items = _items(_plan(_map(MAC_A, "192.0.2.50", "host-a") + _map(MAC_B, "192.0.2.50", "host-b") + _map(MAC_A, "192.0.2.51", "host-c")))
    assert items["lan/staticmap/staticmap/1"].verdict == "direct"
    assert (items["lan/staticmap/staticmap/2"].verdict, items["lan/staticmap/staticmap/2"].reason) == ("manual", "duplicate_ip")
    assert (items["lan/staticmap/staticmap/3"].verdict, items["lan/staticmap/staticmap/3"].reason) == ("manual", "duplicate_mac")


def test_the_same_mac_on_two_interfaces_is_two_reservations():
    nets = NET + "<opt1><enable>1</enable><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></opt1>"
    cfg = parse(("<opnsense><interfaces>" + nets + "</interfaces><dhcpd><lan><enable>1</enable>" + _map(MAC_A, "192.0.2.50") + "</lan><opt1><enable>1</enable>"
                 + _map(MAC_A, "198.51.100.50") + "</opt1></dhcpd></opnsense>").encode())
    report = isc_migration.plan(cfg, "kea")
    verdicts = [i.verdict for iface in report.interfaces for i in iface.items if i.category == "staticmap"]
    assert verdicts == ["direct", "direct"] and report.stats.macs_on_several_interfaces == 1
    assert all(iface.staticmaps.mac_on_other_interface == 1 for iface in report.interfaces)


def test_the_same_address_on_two_interfaces_is_refused_by_kea():
    nets = NET + "<opt1><enable>1</enable><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></opt1>"
    cfg = parse(("<opnsense><interfaces>" + nets + "</interfaces><dhcpd><lan><enable>1</enable>" + _map(MAC_A, "192.0.2.50") + "</lan><opt1><enable>1</enable>"
                 + _map(MAC_B, "192.0.2.50") + "</opt1></dhcpd></opnsense>").encode())
    items = [i for iface in isc_migration.plan(cfg, "kea").interfaces for i in iface.items if i.category == "staticmap"]
    assert [(i.verdict, i.reason) for i in items] == [("direct", ""), ("manual", "duplicate_ip")]


def test_own_options_of_an_assignment_become_option_data_of_the_reservation():
    extra = ("<dnsserver>198.51.100.53</dnsserver><gateway>192.0.2.9</gateway><domain>other.example.test</domain><ntpserver>192.0.2.5</ntpserver>"
             "<tftp>192.0.2.6</tftp><filename>x.img</filename><nextserver>192.0.2.6</nextserver>")
    report = _plan(_map(extra=extra))
    items = _items(report)
    for source in ("dnsserver", "gateway", "domain", "ntpserver", "tftp", "filename", "nextserver"):
        assert items[f"lan/staticmap_option/{source}/1"].verdict == "direct", source
    fields = _fields(report, "kea_reservation:lan:1")
    assert fields["option_data.domain_name_servers"] == "198.51.100.53" and fields["option_data.routers"] == "192.0.2.9" and fields["option_data.boot_file_name"] == "x.img"
    assert fields["next_server"] == "192.0.2.6" and fields["hw_address"] == MAC_A
    assert report.interfaces[0].staticmaps.with_own_options == 1


@pytest.mark.parametrize("key", ["winsserver", "rootpath", "ldap", "wpad", "interface_mtu", "defaultleasetime", "maxleasetime", "ddnsdomain"])
def test_other_options_of_an_assignment_are_manual_and_the_reservation_still_moves(key):
    value = "192.0.2.7" if key == "winsserver" else "1"
    items = _items(_plan(_map(extra=f"<{key}>{value}</{key}>")))
    assert (items[f"lan/staticmap_option/{key}/1"].verdict, items[f"lan/staticmap_option/{key}/1"].reason) == ("manual", "staticmap_option_not_mapped")
    assert items["lan/staticmap/staticmap/1"].verdict == "direct"


def test_a_static_arp_entry_has_no_counterpart():
    item = _check(_map(extra="<arp_table_static_entry>yes</arp_table_static_entry>"), "lan/staticmap_option/arp_table_static_entry/1", "manual", "static_arp_entry")
    assert item.targets == []


def test_an_option_of_an_assignment_whose_reservation_cannot_move_has_no_target():
    items = _items(_plan(_map(mac="nope", extra="<dnsserver>192.0.2.9</dnsserver>")))
    option = items["lan/staticmap_option/dnsserver/1"]
    assert (option.verdict, option.reason, option.targets) == ("manual", "invalid_mac", [])      # an option is as bad as the assignment it belongs to


# ── what the firewall already holds ──────────────────────────────────────────────────────────────────────────────────────────────

def test_an_existing_kea_subnet_is_a_conflict_and_takes_every_part_of_the_subnet_with_it():
    existing = _existing(kea_subnets=[NetKeaSubnet(uuid="u-sub", subnet="192.0.2.0/24", pools="", routers="", dns_servers="", description="")])
    body = ("<range><from>192.0.2.10</from><to>192.0.2.20</to></range><gateway>192.0.2.9</gateway><winsserver>192.0.2.7</winsserver><ignoreuids>1</ignoreuids>"
            + _map())
    items = _items(_plan(body, existing=existing))
    for item_id in ("lan/network/subnet", "lan/range/range", "lan/option/gateway", "lan/option/winsserver", "lan/behaviour/ignoreuids"):
        assert (items[item_id].verdict, items[item_id].targets) == ("conflict", []), item_id
    assert items["lan/network/subnet"].params == {"existing": "u-sub"}
    assert "lan/option/dnsserver" not in items            # nothing is filled in for a subnet that is not created
    reservation = items["lan/staticmap/staticmap/1"]
    assert reservation.verdict == "direct" and reservation.targets[0].refs == {"subnet": ["existing:u-sub"]} and reservation.depends_on == []


def test_a_conflicting_subnet_is_found_whatever_its_notation():
    existing = _existing(kea_subnets=[NetKeaSubnet(uuid="u", subnet="192.0.2.5/24", pools="", routers="", dns_servers="", description="")])
    assert _items(_plan("", existing=existing))["lan/network/subnet"].verdict == "conflict"
    other = _existing(kea_subnets=[NetKeaSubnet(uuid="u", subnet="198.51.100.0/25", pools="", routers="", dns_servers="", description="")])
    assert _items(_plan("", existing=other))["lan/network/subnet"].verdict == "direct"


@pytest.mark.parametrize("theirs", ["192.0.2.0/25", "192.0.2.128/25", "192.0.0.0/16", "192.0.2.64/26"])
def test_an_existing_kea_subnet_that_overlaps_is_a_conflict_too(theirs):
    """Kea refuses overlapping subnets; an equal network is not the only collision."""
    existing = _existing(kea_subnets=[NetKeaSubnet(uuid="u-ov", subnet=theirs, pools="", routers="", dns_servers="", description="")])
    body = "<range><from>192.0.2.10</from><to>192.0.2.20</to></range><gateway>192.0.2.9</gateway>" + _map()
    items = _items(_plan(body, existing=existing))
    assert (items["lan/network/subnet"].verdict, items["lan/network/subnet"].reason) == ("conflict", "kea_subnet_overlaps")
    assert items["lan/network/subnet"].params == {"existing": "u-ov"}
    assert (items["lan/range/range"].verdict, items["lan/range/range"].reason) == ("conflict", "kea_subnet_overlaps")
    reservation = items["lan/staticmap/staticmap/1"]       # no subnet of ours to put it in, and no right to put it into the other one
    assert (reservation.verdict, reservation.reason, reservation.targets) == ("conflict", "kea_subnet_overlaps", [])
    assert isc_migration.merge_targets(items.values()) == []


def test_an_existing_reservation_is_a_conflict_not_overwritten():
    existing = _existing(
        kea_subnets=[NetKeaSubnet(uuid="u-sub", subnet="192.0.2.0/24", pools="", routers="", dns_servers="", description="")],
        kea_reservations=[NetKeaReservation(uuid="u-r1", subnet="u-sub", ip_address="192.0.2.50", hw_address="00:00:5e:00:53:99", hostname="", description=""),
                          NetKeaReservation(uuid="u-r2", subnet="u-sub", ip_address="192.0.2.60", hw_address=MAC_B.upper(), hostname="", description="")])
    items = _items(_plan(_map(MAC_A, "192.0.2.50") + _map(MAC_B, "192.0.2.70") + _map("00:00:5e:00:53:03", "192.0.2.71"), existing=existing))
    assert (items["lan/staticmap/staticmap/1"].verdict, items["lan/staticmap/staticmap/1"].reason) == ("conflict", "reservation_exists_ip")
    assert (items["lan/staticmap/staticmap/2"].verdict, items["lan/staticmap/staticmap/2"].reason) == ("conflict", "reservation_exists_mac")
    assert items["lan/staticmap/staticmap/3"].verdict == "direct"
    assert items["lan/staticmap/staticmap/1"].targets == [] and items["lan/staticmap/staticmap/2"].targets == []


def test_conflicts_are_not_checked_without_the_firewall_data_and_the_report_says_so():
    assert "conflicts_not_checked" in _plan("").notes
    assert "conflicts_not_checked" not in _plan("", existing=_existing()).notes
    assert "conflicts_not_checked" in _plan("", existing=_existing(unavailable=["kea_subnets"])).notes
    assert "conflicts_not_checked" not in _plan("", existing=_existing(unavailable=["dhcp_ranges"])).notes      # the dnsmasq sections do not matter for Kea
    assert "conflicts_not_checked" in _plan("", "dnsmasq", existing=_existing(unavailable=["dhcp_hosts"])).notes


# ── dnsmasq (second target) ──────────────────────────────────────────────────────────────────────────────────────────────────────

def _dns(body: str, **kw):
    return _plan(body, "dnsmasq", **kw)


def _dns_fields(report, ref: str) -> dict:
    return {t.ref: t for t in isc_migration.merge_targets(_items(report).values())}[ref].fields


def test_dnsmasq_gets_a_range_per_range_and_pool_and_no_subnet_object():
    body = ("<range><from>192.0.2.10</from><to>192.0.2.50</to></range><defaultleasetime>7200</defaultleasetime><domain>example.test</domain>"
            "<pool><range><from>192.0.2.100</from><to>192.0.2.150</to></range></pool>")
    report = _dns(body)
    items = _items(report)
    assert (items["lan/network/interface_network"].verdict, items["lan/network/interface_network"].reason) == ("not_needed", "dnsmasq_no_subnet_object")
    assert items["lan/range/range"].verdict == "direct" and (items["lan/pool/pool/1"].verdict, items["lan/pool/pool/1"].reason) == ("adapted", "pool_merged")
    main, pool = _dns_fields(report, "dhcp_range:lan:0"), _dns_fields(report, "dhcp_range:lan:p1")
    assert main == {"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.50", "subnet_mask": "255.255.255.0", "domain_type": "range",
                    "lease_time": "7200", "domain": "example.test"}
    assert (pool["start_addr"], pool["lease_time"], pool["domain"]) == ("192.0.2.100", "7200", "example.test")
    assert "dnsmasq_no_lease_sync" in report.notes


def test_dnsmasq_without_a_range_cannot_take_lease_time_or_domain():
    _check("<defaultleasetime>60</defaultleasetime>", "lan/lease_time/defaultleasetime", "manual", "dnsmasq_needs_range", target="dnsmasq")
    _check("<domain>example.test</domain>", "lan/option/domain", "manual", "dnsmasq_needs_range", target="dnsmasq")
    _check("<maxleasetime>60</maxleasetime>", "lan/lease_time/maxleasetime", "manual", "dnsmasq_no_max_lifetime", target="dnsmasq")


@pytest.mark.parametrize("rng,reason", [("<from>198.51.100.10</from><to>198.51.100.20</to>", "range_outside_interface_net"), ("<from>192.0.2.10</from>", "range_incomplete")])
def test_a_dnsmasq_range_outside_the_network_is_manual(rng, reason):
    _check(f"<range>{rng}</range>", "lan/range/range", "manual", reason, target="dnsmasq")


@pytest.mark.parametrize("body,source,code,value,verdict,reason", [
    ("<gateway>192.0.2.1</gateway>", "gateway", 3, "192.0.2.1", "direct", ""), ("<gateway>none</gateway>", "gateway", 3, "", "direct", "gateway_none"),
    ("<dnsserver>192.0.2.53</dnsserver><dnsserver>192.0.2.54</dnsserver>", "dnsserver", 6, "192.0.2.53,192.0.2.54", "direct", ""),
    ("<ntpserver>192.0.2.5</ntpserver>", "ntpserver", 42, "192.0.2.5", "direct", ""), ("<winsserver>192.0.2.7</winsserver>", "winsserver", 44, "192.0.2.7", "direct", ""),
    ("<domainsearchlist>a.example.test;b.example.test</domainsearchlist>", "domainsearchlist", 119, "a.example.test,b.example.test", "adapted", "domain_search_encoding"),
    ("<rootpath>/export</rootpath>", "rootpath", 17, "/export", "adapted", "dnsmasq_option"), ("<ldap>ldap://ldap.example.test</ldap>", "ldap", 95, "ldap://ldap.example.test", "adapted", "dnsmasq_option"),
    ("<interface_mtu>1400</interface_mtu>", "interface_mtu", 26, "1400", "adapted", "dnsmasq_option")])
def test_dnsmasq_options_are_dhcp_options_with_the_option_number(body, source, code, value, verdict, reason):
    report = _dns(NB + body)
    assert (_items(report)[f"lan/option/{source}"].verdict, _items(report)[f"lan/option/{source}"].reason) == (verdict, reason)
    assert _dns_fields(report, f"dhcp_option:lan:{code}") == {"type": "set", "option": str(code), "interface": "lan", "value": value, "description": f"ISC lan option {code}"}


def test_dnsmasq_netboot_becomes_one_boot_object():
    report = _dns(NB + "<tftp>192.0.2.5</tftp><bootfilename>pxelinux.0</bootfilename><nextserver>192.0.2.6</nextserver>")
    assert _dns_fields(report, "dhcp_boot:lan") == {"interface": "lan", "filename": "pxelinux.0", "servername": "192.0.2.5", "address": "192.0.2.6"}
    _check("<tftp>192.0.2.5</tftp>", "lan/boot/tftp", "manual", "boot_filename_missing", target="dnsmasq")
    _check(NB + "<nextserver>192.0.2.5</nextserver>", "lan/boot/nextserver", "manual", "boot_filename_missing", target="dnsmasq")
    _check(NB + "<filename>a</filename><bootfilename>b</bootfilename>", "lan/boot/bootfilename", "manual", "boot_file_two_values", target="dnsmasq")
    # live L-A3 (B-8): file names are there, they only contradict each other (or cannot be written): that is not "missing"
    two = NB + "<filename>a</filename><bootfilename>b</bootfilename><tftp>192.0.2.5</tftp><nextserver>192.0.2.6</nextserver>"
    _check(two, "lan/boot/tftp", "manual", "boot_file_two_values", target="dnsmasq")
    _check(two, "lan/boot/nextserver", "manual", "boot_file_two_values", target="dnsmasq")
    quote = NB + '<bootfilename>a"b</bootfilename><tftp>192.0.2.5</tftp><nextserver>192.0.2.6</nextserver>'
    _check(quote, "lan/boot/tftp", "manual", "unsafe_characters", target="dnsmasq")
    _check(quote, "lan/boot/nextserver", "manual", "unsafe_characters", target="dnsmasq")
    _check(NB + "<filename32>x</filename32>", "lan/boot/filename32", "manual", "arch_specific_boot", target="dnsmasq")


@pytest.mark.parametrize("kind,value,verdict,reason", [("text", "hello", "direct", ""), ("string", '"hello"', "direct", ""), ("ip-address", "192.0.2.7", "direct", ""),
                                                        ("boolean", "true", "manual", "dnsmasq_option_encoding"), ("unsigned integer 8", "5", "manual", "dnsmasq_option_encoding"),
                                                        ("ip-address", "host-a.example.test", "manual", "invalid_value")])
def test_dnsmasq_takes_text_and_address_number_options_only(kind, value, verdict, reason):
    _check(_number(kind, value), "lan/option/numberoptions/1", verdict, reason, target="dnsmasq")


def test_dnsmasq_assignments_are_hosts_and_keep_mac_and_client_id():
    report = _dns(_map(cid="01:00:00:5e:00:53:01", extra="<descr>Printer</descr>"))
    item = _items(report)["lan/staticmap/staticmap/1"]
    assert (item.verdict, item.reason) == ("direct", "")
    assert item.targets[0].kind == "dhcp_host" and item.targets[0].fields == {
        "ip": "192.0.2.50", "hwaddr": MAC_A, "client_id": "01:00:00:5e:00:53:01", "host": "host-a", "descr": "Printer"}     # no `interface`: not a field of a dnsmasq host (network_kinds_dhcp.FIELDS)
    _check(_map(ip=""), "lan/staticmap/staticmap/1", "adapted", "reservation_without_ip", target="dnsmasq")
    _check(_map(cid="my-client"), "lan/staticmap/staticmap/1", "manual", "client_id_not_hex", target="dnsmasq")


def test_every_option_of_a_dnsmasq_assignment_is_manual():
    items = _items(_dns(_map(extra="<dnsserver>192.0.2.9</dnsserver><gateway>192.0.2.9</gateway>")))
    assert items["lan/staticmap_option/dnsserver/1"].reason == "staticmap_option_not_mapped" and items["lan/staticmap_option/gateway/1"].verdict == "manual"


def test_dnsmasq_has_no_per_interface_client_identifier_switch():
    _check("<ignoreuids>1</ignoreuids>", "lan/behaviour/ignoreuids", "manual", "dnsmasq_ignore_clid_global", target="dnsmasq")


def test_existing_dnsmasq_objects_are_conflicts():
    existing = _existing(dhcp_ranges=[NetDhcpRange(uuid="u-r", interface="lan", start_addr="192.0.2.40", end_addr="192.0.2.60", subnet_mask="", lease_time="", domain="", nosync=False, description="")],
                         dhcp_hosts=[NetDhcpHost(uuid="u-h1", host="x", domain="", ip="192.0.2.50", hwaddr="", lease_time="", description=""),
                                     NetDhcpHost(uuid="u-h2", host="y", domain="", ip="", hwaddr=MAC_B, lease_time="", description="")])
    items = _items(_dns("<range><from>192.0.2.10</from><to>192.0.2.50</to></range>" + _map(MAC_A, "192.0.2.50") + _map(MAC_B, "192.0.2.51") + _map("00:00:5e:00:53:03", "192.0.2.52"),
                        existing=existing))
    assert (items["lan/range/range"].verdict, items["lan/range/range"].reason, items["lan/range/range"].targets) == ("conflict", "range_exists", [])
    assert items["lan/staticmap/staticmap/1"].reason == "host_exists_ip" and items["lan/staticmap/staticmap/2"].reason == "host_exists_mac"
    assert items["lan/staticmap/staticmap/3"].verdict == "direct"
    other = _existing(dhcp_ranges=[NetDhcpRange(uuid="u-r", interface="opt1", start_addr="192.0.2.40", end_addr="192.0.2.60", subnet_mask="", lease_time="", domain="", nosync=False, description="")])
    assert _items(_dns("<range><from>192.0.2.10</from><to>192.0.2.50</to></range>", existing=other))["lan/range/range"].verdict == "direct"


# ── the whole configuration ──────────────────────────────────────────────────────────────────────────────────────────────────────

def test_an_unknown_target_is_refused():
    with pytest.raises(ValueError):
        isc_migration.plan(_cfg(""), "isc")


def test_the_report_always_names_the_end_of_isc_and_counts_every_verdict():
    report = _plan("<range><from>192.0.2.10</from><to>192.0.2.50</to></range><maxleasetime>1</maxleasetime><omapi>yes</omapi>")
    assert "isc_eol" in report.notes
    assert sum(report.summary.values()) == sum(len(i.items) for i in report.interfaces) and set(report.summary) == set(isc_migration.VERDICTS)
    assert report.summary["manual"] == 1 and report.summary["not_needed"] == 1 and report.reasons == {"kea_no_max_lifetime": 1}
    assert report.categories["lease_time"]["manual"] == 1 and report.interfaces[0].counts == report.summary


def _two_interfaces(second: str = "<enable>1</enable>", body: str = ""):
    nets = NET + "<opt1><enable>1</enable><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><descr>DMZ</descr></opt1>"
    lan = "<enable>1</enable><range><from>192.0.2.100</from><to>192.0.2.150</to></range>" + body
    opt1 = second + "<range><from>198.51.100.100</from><to>198.51.100.150</to></range>"
    return parse(f"<opnsense><interfaces>{nets}</interfaces><dhcpd><lan>{lan}</lan><opt1>{opt1}</opt1></dhcpd></opnsense>".encode())


@pytest.mark.parametrize("target", ["kea", "dnsmasq"])
def test_isc_on_more_than_one_interface_is_a_note_of_the_report(target):
    """Live 1.44 (LD-1): ISC holds UDP port 67 while it runs on ANY interface, so the target cannot start before ISC is off everywhere and an interface
    that is not moved loses its DHCP when it does."""
    assert "isc_other_interfaces" in isc_migration.plan(_two_interfaces(), target).notes
    assert "isc_other_interfaces" not in isc_migration.plan(_two_interfaces(second=""), target).notes, "the second interface is not enabled in ISC"
    assert "isc_other_interfaces" not in _plan("<range><from>192.0.2.10</from><to>192.0.2.50</to></range>", target).notes, "one interface only"


def test_own_kea_options_are_a_note_for_kea_only():
    """Live 1.44 (LD-6): an own Kea option reaches every client of the subnet unrequested, ISC sent only what was asked."""
    body = "<winsserver>192.0.2.7</winsserver>"
    report = _plan(body)
    assert any(t.kind == "kea_option" for i in _items(report).values() for t in i.targets), "the fixture moves an own Kea option"
    assert "kea_options_unrequested" in report.notes
    assert "kea_options_unrequested" not in _plan(body, "dnsmasq").notes
    assert "kea_options_unrequested" not in _plan("<range><from>192.0.2.10</from><to>192.0.2.50</to></range>").notes


def _prod_pattern():
    return parse(load_text("config_isc_dhcp_synthetic.xml").encode())


def test_prod_pattern_counts():
    """The shape of the production configuration (DESIGN-DHCP 1.4), rebuilt synthetically: only numbers are compared."""
    report = isc_migration.plan(_prod_pattern(), "kea")
    s = report.stats
    assert (s.interfaces, s.enabled_interfaces, s.ranges, s.staticmaps, s.staticmaps_without_ip, s.staticmaps_in_pool) == (5, 5, 5, 26, 2, 24)
    assert (s.macs_on_several_interfaces, s.staticmaps_with_own_options, s.interfaces_without_ipv4, s.failover_interfaces, s.ddns_interfaces) == (3, 1, 1, 0, 0)
    assert s.pools == 1 and report.interfaces[4].network == "" and report.notes == ["isc_eol", "conflicts_not_checked", "isc_other_interfaces", "kea_options_unrequested"]
    staticmaps = [i for iface in report.interfaces for i in iface.items if i.category == "staticmap"]
    assert len(staticmaps) == 26
    on_opt4 = [i for i in staticmaps if i.interface == "opt4"]
    assert {(i.verdict, i.reason) for i in on_opt4} == {("manual", "subnet_unknown")}               # the interface without a static address takes its assignments with it
    elsewhere = [i for i in staticmaps if i.interface != "opt4"]
    assert sum(i.verdict == "manual" and i.reason == "reservation_without_ip" for i in elsewhere) == 2 and sum(i.verdict == "direct" for i in elsewhere) == 22
    assert report.interfaces[3].counts["adapted"] >= 1 and report.categories["pool"]["adapted"] == 1
    assert [t.fields["pools"] for iface in report.interfaces[3:4] for item in iface.items for t in item.targets if t.kind == "kea_subnet" and "pools" in t.fields] == [
        "198.51.100.100-198.51.100.199", "198.51.100.200-198.51.100.220"]


def test_prod_pattern_for_dnsmasq():
    report = isc_migration.plan(_prod_pattern(), "dnsmasq")
    assert report.stats.staticmaps == 26 and sum(i.verdict == "direct" for iface in report.interfaces for i in iface.items if i.category == "staticmap") == 22
    assert "dnsmasq_no_lease_sync" in report.notes


def test_the_whole_report_merges_without_a_contradiction():
    for target in ("kea", "dnsmasq"):
        report = isc_migration.plan(_prod_pattern(), target)
        for iface in report.interfaces:
            isc_migration.merge_targets(iface.items)             # raises when two items set one field to two values


def test_merge_targets_joins_pools_and_refuses_a_contradiction():
    from app.schemas.dhcp_migration import MigrationItem, MigrationTarget
    def item(**fields):
        return MigrationItem(id="x", interface="lan", category="c", source="s", verdict="direct", targets=[MigrationTarget(ref="r", kind="kea_subnet", fields=fields)])
    merged = isc_migration.merge_targets([item(pools="a-b", subnet="x"), item(pools="c-d")])
    assert merged[0].fields == {"pools": "a-b\nc-d", "subnet": "x"}
    with pytest.raises(ValueError):
        isc_migration.merge_targets([item(subnet="x"), item(subnet="y")])


def test_secret_fields_are_never_read():
    body = ("<ddnsupdate>1</ddnsupdate><ddnsdomainkey>CANARY-DDNS</ddnsdomainkey><omapi>yes</omapi><omapikey>CANARY-OMAPI</omapikey>"
            "<failover_peerip>203.0.113.99</failover_peerip><mac_allow>CANARY-MAC</mac_allow>"
            + _map(extra="<ddnsdomainkey>CANARY-MAP-KEY</ddnsdomainkey>"))
    cfg = _cfg(body)
    everything = repr(cfg) + str(cfg.__dict__) + "".join(repr(i.__dict__) for i in cfg.interfaces) + cfg.model_dump_json()
    for canary in ("CANARY", "203.0.113.99"):
        assert canary not in everything
    for target in ("kea", "dnsmasq"):
        assert "CANARY" not in isc_migration.plan(cfg, target).model_dump_json()


def test_the_report_hides_macs_without_hosts_leases():
    full = _plan(_map(MAC_A, "192.0.2.50", "host-a", extra="<descr>Printer</descr><dnsserver>192.0.2.9</dnsserver>") + "<maxleasetime>5</maxleasetime>")
    shown = isc_migration.redact(full)
    dump = shown.model_dump_json()
    assert shown.details_hidden is True and full.details_hidden is False
    for secret in (MAC_A, "host-a", "Printer", "192.0.2.50", "192.0.2.9"):
        assert secret not in dump
    assert MAC_A in full.model_dump_json()
    # the numbers stay, the other items stay
    assert shown.summary == full.summary and shown.categories == full.categories and shown.reasons == full.reasons
    assert shown.interfaces[0].staticmaps.total == 1 and shown.interfaces[0].counts == full.interfaces[0].counts
    assert "lan/lease_time/maxleasetime" in {i.id for i in shown.interfaces[0].items} and not any(i.category.startswith("staticmap") for i in shown.interfaces[0].items)


def test_the_report_looks_at_a_bounded_number_of_assignments(monkeypatch):
    monkeypatch.setattr(isc_migration, "MAX_PLAN_STATICMAPS", 3)
    maps = "".join(_map(f"00:00:5e:00:53:{n:02x}", f"192.0.2.{n + 10}", f"host-{n}") for n in range(5))
    report = _plan(maps)
    assert sum(1 for i in report.interfaces[0].items if i.category == "staticmap") == 3
    assert report.stats.staticmaps == 5 and report.stats.staticmaps_skipped == 2 and "assignments_truncated" in report.notes and report.interfaces[0].staticmaps.total == 5


def test_a_limit_of_the_parser_is_named_in_the_report():
    pools = "".join(f"<pool><range><from>192.0.2.{n + 10}</from><to>192.0.2.{n + 10}</to></range></pool>" for n in range(65))
    report = _plan(pools)
    assert report.interfaces[0].counts["adapted"] == 64 and "source_truncated" in report.notes


def test_the_worst_rule_decides_and_the_other_reasons_become_hints():
    item = _check(_map(mac="nope", ip=""), "lan/staticmap/staticmap/1", "manual", "invalid_mac")
    assert "reservation_without_ip" in item.hints
    item = _check(_map(ip="", extra='<descr>a"b</descr>'), "lan/staticmap/staticmap/1", "manual", "reservation_without_ip")
    assert "description_dropped" in item.hints


# ── review fixes (Opus review of P2-13: B1, S1-S5, nits) ─────────────────────────────────────────────────────────────────────────

RANGE = "<range><from>192.0.2.10</from><to>192.0.2.50</to></range>"
POOL = "<pool><range><from>192.0.2.100</from><to>192.0.2.150</to></range>{}</pool>"


@pytest.mark.parametrize("target", ["kea", "dnsmasq"])
@pytest.mark.parametrize("flag", ["<denyunknown>enabled</denyunknown>", "<mac_allow>00:00:5e</mac_allow>", "<mac_deny>00:00:5e</mac_deny>"])
def test_access_control_on_the_interface_makes_the_range_and_every_pool_manual(flag, target):
    """S3: with "deny unknown clients" or a MAC list a migrated range would open the network to every client: no direct or adapted verdict, no target."""
    items = _items(_plan(RANGE + POOL.format("") + flag, target))
    for item_id in ("lan/range/range", "lan/pool/pool/1"):
        assert (items[item_id].verdict, items[item_id].reason, items[item_id].targets) == ("manual", "access_control_lost", []), item_id


@pytest.mark.parametrize("target", ["kea", "dnsmasq"])
@pytest.mark.parametrize("flag", ["<denyunknown>enabled</denyunknown>", "<mac_allow>00:00:5e</mac_allow>", "<mac_deny>00:00:5e</mac_deny>"])
def test_access_control_on_one_pool_makes_only_that_pool_manual(flag, target):
    items = _items(_plan(RANGE + POOL.format(flag), target))
    assert (items["lan/pool/pool/1"].verdict, items["lan/pool/pool/1"].reason) == ("manual", "access_control_lost")
    assert items["lan/range/range"].verdict == "direct" and items["lan/range/range"].reason == ""


def test_a_range_without_access_control_is_not_touched():
    assert _items(_plan(RANGE + "<denyunknown>0</denyunknown>"))["lan/range/range"].verdict == "direct"


def test_a_manual_range_leaves_a_subnet_that_hands_out_nothing_and_the_subnet_says_so():
    """S4: a Kea subnet without any pool is an outage for the clients of the interface: the subnet is manual, not direct."""
    for body in (RANGE + "<denyunknown>enabled</denyunknown>", "<range><from>198.51.100.10</from><to>198.51.100.20</to></range>",
                 "<range><from>192.0.2.50</from><to>192.0.2.10</to></range>"):
        item = _items(_plan(body))["lan/network/subnet"]
        assert (item.verdict, item.reason, item.targets) == ("manual", "subnet_without_pool", []), body
    # nothing is wrong when there is no range at all (reservations only), or when another pool can still move
    assert _items(_plan(""))["lan/network/subnet"].verdict == "direct"
    pool = "<pool><range><from>192.0.2.100</from><to>192.0.2.150</to></range></pool>"
    assert _items(_plan("<range><from>198.51.100.10</from><to>198.51.100.20</to></range>" + pool))["lan/network/subnet"].verdict == "direct"
    assert _items(_plan(RANGE + "<denyunknown>enabled</denyunknown>", "dnsmasq"))["lan/network/interface_network"].verdict == "not_needed"


@pytest.mark.parametrize("key,value", [("filename", "boot.img"), ("nextserver", "192.0.2.6"), ("rootpath", "/export"), ("filename32", "x.efi"), ("filenameipxe", "x.ipxe")])
@pytest.mark.parametrize("target", ["kea", "dnsmasq"])
def test_what_needs_network_booting_is_not_mapped_while_it_is_off(key, value, target):
    """S4: the plugin sends next-server, the boot file names of the form and the root path only with "enable network booting": no target, a reason."""
    category = "option" if key == "rootpath" else "boot"
    report = _plan(f"<{key}>{value}</{key}>", target)
    item = _items(report)[f"lan/{category}/{key}"]
    assert (item.verdict, item.reason, item.targets) == ("not_needed", "netboot_off", [])
    assert not any(t.kind in ("dhcp_boot", "kea_option") for i in _items(report).values() for t in i.targets)
    assert "next_server" not in _fields(report, "kea_subnet:lan") if target == "kea" else True


@pytest.mark.parametrize("target", ["kea", "dnsmasq"])
def test_the_tftp_server_and_the_boot_file_name_do_not_need_network_booting(target):
    report = _plan("<tftp>192.0.2.5</tftp><bootfilename>pxelinux.0</bootfilename><filename>other.img</filename>", target)
    assert _items(report)["lan/boot/bootfilename"].verdict == "direct" and _items(report)["lan/boot/filename"].reason == "netboot_off"
    if target == "kea":
        assert _fields(report, "kea_subnet:lan")["option_data.boot_file_name"] == "pxelinux.0"
    else:
        assert _dns_fields(report, "dhcp_boot:lan") == {"interface": "lan", "filename": "pxelinux.0", "servername": "192.0.2.5"}


def test_an_assignment_keeps_its_boot_options_whatever_the_interface_says():
    items = _items(_plan(_map(extra="<filename>x.img</filename>")))
    assert items["lan/staticmap_option/filename/1"].verdict == "direct"


@pytest.mark.parametrize("kind", ["unsigned integer 64", "unsigned integer 99999999999999999999", "unsigned integer " + "9" * 15, "unsigned integer"])
def test_an_odd_integer_type_is_manual_and_nothing_is_computed_with_it(kind):
    for target in ("kea", "dnsmasq"):
        item = _items(_plan(_number(kind, "1"), target))["lan/option/numberoptions/1"]
        assert item.verdict == "manual" and item.targets == []


def test_dnsmasq_keeps_both_the_mac_address_and_the_client_identifier():
    item = _check(_map(cid="01:00:00:5e:00:53:01"), "lan/staticmap/staticmap/1", "direct", target="dnsmasq")
    assert item.targets[0].fields["hwaddr"] == MAC_A and item.targets[0].fields["client_id"] == "01:00:00:5e:00:53:01"


def test_winsserver_says_that_the_node_type_is_not_moved():
    assert "wins_node_type" in _items(_plan("<winsserver>192.0.2.7</winsserver>"))["lan/option/winsserver"].hints
    assert "wins_node_type" in _items(_plan("<winsserver>192.0.2.7</winsserver>", "dnsmasq"))["lan/option/winsserver"].hints


def test_the_options_of_an_assignment_that_is_a_conflict_are_a_conflict():
    existing = _existing(kea_subnets=[NetKeaSubnet(uuid="u-sub", subnet="192.0.2.0/24", pools="", routers="", dns_servers="", description="")],
                         kea_reservations=[NetKeaReservation(uuid="u-r1", subnet="u-sub", ip_address="192.0.2.50", hw_address="00:00:5e:00:53:99", hostname="", description="")])
    items = _items(_plan(_map(MAC_A, "192.0.2.50", extra="<dnsserver>192.0.2.9</dnsserver>"), existing=existing))
    assert (items["lan/staticmap_option/dnsserver/1"].verdict, items["lan/staticmap_option/dnsserver/1"].reason) == ("conflict", "reservation_exists_ip")


def test_a_dnsmasq_host_carries_only_fields_the_network_change_flow_knows():
    from app.services.network_kinds_dhcp import FIELDS
    fields = _dns(_map(cid="01:00:00:5e:00:53:01", extra="<descr>Printer</descr>")).interfaces[0].items
    (host,) = [t for i in fields for t in i.targets if t.kind == "dhcp_host"]
    assert set(host.fields) <= FIELDS["dhcp_host"]


# ── S1: option values only for a caller who may prepare changes ──────────────────────────────────────────────────────────────────

VALUES = ("<tftp>tftp://user:CANARY-PW@198.51.100.5/boot</tftp><bootfilename>CANARY-BOOT.0</bootfilename><ldap>ldap://CANARY-LDAP@host-a.example.test</ldap>"
          "<rootpath>/CANARY-ROOT</rootpath>" + NB + _number("text", "https://CANARY-OPT:secret@host-a.example.test/x"))


def test_the_values_of_options_are_in_the_targets_of_the_full_report():
    dump = _plan(VALUES).model_dump_json()
    assert "CANARY-ROOT" in dump and "CANARY-OPT" in dump


@pytest.mark.parametrize("target", ["kea", "dnsmasq"])
def test_strip_values_leaves_no_option_value_but_keeps_the_verdicts_and_numbers(target):
    full = _plan(VALUES + _map(extra="<tftp>198.51.100.6</tftp>"), target)
    shown = isc_migration.strip_values(full)
    dump = shown.model_dump_json()
    for canary in ("CANARY-PW", "CANARY-BOOT", "CANARY-LDAP", "CANARY-ROOT", "CANARY-OPT", "198.51.100.6"):
        assert canary not in dump, canary
    assert shown.values_hidden is True and full.values_hidden is False
    assert not any(i.targets for iface in shown.interfaces for i in iface.items) and any(i.targets for iface in full.interfaces for i in iface.items)
    assert [(i.id, i.verdict, i.reason, i.hints) for iface in shown.interfaces for i in iface.items] == [
        (i.id, i.verdict, i.reason, i.hints) for iface in full.interfaces for i in iface.items]
    assert shown.summary == full.summary and shown.stats == full.stats and shown.notes == full.notes


# ── second review (M1, M2, L1-L5, nits) ──────────────────────────────────────────────────────────────────────────────────────────────

def _fifty() -> str:
    return "".join(_map(f"00:00:5e:00:53:{n:02x}", f"192.0.2.{n + 100}", f"host-{n}") for n in range(50))


def test_an_interface_with_access_control_and_50_assignments_moves_nothing_and_says_so():
    """M1: the range is manual (access control), so the subnet is without a pool, so the reservations in it and everything else that goes into it cannot move
    either: not 50 `direct`, no `kea_subnet` target without a network, and the summary does not overstate what moves."""
    body = RANGE + "<denyunknown>enabled</denyunknown><ignoreuids>1</ignoreuids><winsserver>192.0.2.7</winsserver><dnsserver>192.0.2.9</dnsserver>" + _fifty()
    report = _plan(body)
    items = _items(report)
    assert (items["lan/network/subnet"].verdict, items["lan/network/subnet"].reason) == ("manual", "subnet_without_pool")
    reservations = [i for i in items.values() if i.category == "staticmap"]
    assert len(reservations) == 50 and {(i.verdict, i.reason, len(i.targets)) for i in reservations} == {("manual", "subnet_without_pool", 0)}
    for item_id in ("lan/behaviour/ignoreuids", "lan/option/winsserver", "lan/option/dnsserver", "lan/option/gateway"):
        if item_id in items:
            assert (items[item_id].verdict, items[item_id].reason) == ("manual", "subnet_without_pool"), item_id
    assert isc_migration.merge_targets(items.values()) == []         # no object at all, in particular no subnet without a network
    assert report.summary["direct"] + report.summary["adapted"] == sum(1 for i in items.values() if i.verdict in ("direct", "adapted"))
    assert not any(t.kind.startswith("kea_") for i in items.values() if i.verdict in ("direct", "adapted") for t in i.targets)
    assert report.summary["manual"] >= 50


def test_the_same_interface_in_dnsmasq_keeps_its_assignments():
    """dnsmasq has no subnet object: a range that cannot move does not take the hosts with it."""
    report = _plan(RANGE + "<denyunknown>enabled</denyunknown>" + _fifty(), "dnsmasq")
    assert sum(1 for i in _items(report).values() if i.category == "staticmap" and i.verdict == "direct") == 50


def test_a_subnet_that_can_be_created_keeps_its_dependents():
    items = _items(_plan(RANGE + "<ignoreuids>1</ignoreuids><winsserver>192.0.2.7</winsserver>" + _map()))
    assert items["lan/network/subnet"].verdict == "direct" and items["lan/behaviour/ignoreuids"].verdict == "direct"
    assert items["lan/option/winsserver"].verdict == "adapted" and items["lan/staticmap/staticmap/1"].verdict == "direct"


# dnsmasq: an empty DNS list (M2)

def test_dnsmasq_gets_the_interface_address_as_dns_server_when_isc_sent_the_default():
    """M2: dnsmasq advertises itself as DNS server only while it listens on port 53, and next to Unbound it usually does not."""
    report = _dns("")
    item = _items(report)["lan/option/dnsserver"]
    assert (item.verdict, item.reason) == ("adapted", "dns_default_dnsmasq") and "isc_default_unchecked" in item.hints and "dnsmasq_dns_port" in item.hints
    assert _dns_fields(report, "dhcp_option:lan:6") == {"type": "set", "option": "6", "interface": "lan", "value": "192.0.2.1", "description": "ISC lan option 6"}
    own = _dns("<dnsserver>192.0.2.53</dnsserver>")
    assert _items(own)["lan/option/dnsserver"].reason == "" and _dns_fields(own, "dhcp_option:lan:6")["value"] == "192.0.2.53"


def test_dnsmasq_has_no_fill_in_without_a_network_and_none_for_kea_when_autocollect_is_on():
    report = _dns("", nets="<lan><ipaddr>dhcp</ipaddr><subnet>24</subnet></lan>")
    assert _items(report).get("lan/option/dnsserver") is None or _items(report)["lan/option/dnsserver"].verdict == "manual"
    assert "lan/option/dnsserver" not in _items(_plan(""))


def test_a_number_option_for_code_6_is_a_duplicate_of_the_filled_in_dns_option():
    items = _items(_dns(_number("ip-address", "192.0.2.9", "6")))
    assert (items["lan/option/numberoptions/1"].verdict, items["lan/option/numberoptions/1"].reason) == ("manual", "option_code_duplicate")


def test_the_signed_integer_text_check_takes_ascii_digits_only():
    _check(_number("signed integer 32", "٣"), "lan/option/numberoptions/1", "manual", "value_out_of_range")


# ── the REAL configuration of live step L-A0 (test-fw-3, OPNsense 26.7.10, os-isc-dhcp 1.0_7): the verdicts the live run confirmed ────────────────────

def _real(target: str):
    return isc_migration.plan(parse(load_text("config_isc_dhcp_full.xml").encode()), target)


def _verdicts(report) -> dict:
    return {i.id: (i.verdict, i.reason) for iface in report.interfaces for i in iface.items}


def test_the_real_configuration_moves_to_kea_with_the_verdicts_of_the_live_run():
    report = _real("kea")
    assert report.summary == {"direct": 13, "adapted": 5, "manual": 4, "conflict": 0, "not_needed": 0}
    v = _verdicts(report)
    assert v["opt1/network/subnet"] == ("direct", "") and v["opt1/range/range"] == ("direct", "")
    assert v["opt1/pool/pool/1"] == ("adapted", "pool_merged") and v["opt1/pool/pool/2"] == ("adapted", "pool_options_lost")
    assert v["opt1/lease_time/defaultleasetime"] == ("direct", "") and v["opt1/lease_time/maxleasetime"] == ("manual", "kea_no_max_lifetime")
    assert all(v[f"opt1/option/{k}"] == ("direct", "") for k in ("gateway", "dnsserver", "ntpserver", "domain", "domainsearchlist"))
    assert v["opt1/boot/tftp"] == ("direct", "") and v["opt1/boot/nextserver"] == ("direct", "")
    assert v["opt1/option/winsserver"] == ("adapted", "kea_option")
    assert v["opt1/option/numberoptions/1"] == ("adapted", "hex_encoding") and v["opt1/option/numberoptions/2"] == ("adapted", "hex_encoding")      # codes 224 and 225: private, hex only
    assert v["opt1/behaviour/ignoreuids"] == ("direct", "match_client_id_inverted")
    assert v["opt1/staticmap/staticmap/1"] == ("manual", "reservation_without_ip") and v["opt1/staticmap/staticmap/2"] == ("direct", "")
    assert v["opt1/staticmap_option/dnsserver/2"] == ("direct", "")


def test_two_different_boot_files_are_manual_because_kea_has_one_boot_file():
    """Live (L-A0/L-A3): the real form sends `bootfilename` AND (with network booting on) `filename`; two different values cannot both become the one Kea boot file."""
    for target in ("kea", "dnsmasq"):
        assert _verdicts(_real(target))["opt1/boot/bootfilename"] == ("manual", "boot_file_two_values")


def test_a_client_identifier_that_isc_writes_as_quoted_text_is_manual():
    """Live (L-A0/L-A3): the plugin writes `option dhcp-client-identifier "01:00:..."` in quotes, so ISC compares it as ASCII text; the Kea `client-id` expects hex bytes.
    Taking the text over one to one would never match: it stays manual (a hex encoding of the text is a decision for the operator)."""
    for target in ("kea", "dnsmasq"):
        report = _real(target)
        assert _verdicts(report)["opt1/staticmap/staticmap/3"] == ("manual", "client_id_unverified")
        assert not any("client" in str(t.fields) for i in report.interfaces[0].items if i.id == "opt1/staticmap/staticmap/3" for t in i.targets)


def test_the_real_configuration_moves_to_dnsmasq_with_the_verdicts_of_the_live_run():
    report = _real("dnsmasq")
    v = _verdicts(report)
    assert report.summary == {"direct": 9, "adapted": 4, "manual": 8, "conflict": 0, "not_needed": 1}
    assert v["opt1/network/interface_network"] == ("not_needed", "dnsmasq_no_subnet_object")
    assert v["opt1/range/range"] == ("direct", "") and v["opt1/pool/pool/1"] == ("adapted", "pool_merged")
    assert v["opt1/option/numberoptions/1"] == ("direct", "") and v["opt1/option/numberoptions/2"] == ("manual", "dnsmasq_option_encoding")
    assert v["opt1/behaviour/ignoreuids"] == ("manual", "dnsmasq_ignore_clid_global")
    assert v["opt1/option/domainsearchlist"] == ("adapted", "domain_search_encoding")
    assert v["opt1/staticmap_option/dnsserver/2"] == ("manual", "staticmap_option_not_mapped")
    # the boot files contradict each other: server and next-server wait for the choice (live L-A3: they said "boot file missing")
    assert v["opt1/boot/tftp"] == ("manual", "boot_file_two_values") and v["opt1/boot/nextserver"] == ("manual", "boot_file_two_values")
    assert "boot_filename_missing" not in report.reasons
    assert "dnsmasq_no_lease_sync" in report.notes


# ── H5 (d): the list of what needs a person ───────────────────────────────────────────────────────────────────────────────────────

NUMBERS = "<numberoptions><item><number></number><type>string</type><value>x</value></item></numberoptions>"


def test_the_todo_list_names_assignments_without_address_and_options_without_code_by_host_name_never_by_mac():
    report = _plan(_map(ip="", host="printer-a") + _map(mac=MAC_B, ip="", host="") + _map(mac="00:00:5e:00:53:03", ip="", host=MAC_A.replace(":", "-")) + NUMBERS)
    assert [(t.interface, t.category, t.reason, t.name, t.named) for t in report.todo] == [
        ("lan", "option", "invalid_option_code", "numberoptions #1", False),
        ("lan", "staticmap", "reservation_without_ip", "printer-a", True),
        ("lan", "staticmap", "reservation_without_ip", "staticmap #2", False),
        ("lan", "staticmap", "reservation_without_ip", "staticmap #3", False),
    ]
    assert report.todo_total == 4
    dump = report.model_dump_json(include={"todo"})
    assert not [m for m in (MAC_A, MAC_B, MAC_A.replace(":", "-"), "00:00:5e:00:53:03") if m in dump.lower()]
    assert all(t.item_id for t in report.todo)


def test_the_todo_list_keeps_its_entries_but_not_the_host_names_for_a_caller_without_hosts_leases():
    full = _plan(_map(ip="", host="printer-a") + _map(mac=MAC_B, ip="", host="") + NUMBERS)
    shown = isc_migration.redact(full)
    assert shown.details_hidden is True and not any(i.category == "staticmap" for i in shown.interfaces[0].items)
    # the host name is personal like the MAC address (P-1): source and number instead, the entry itself (and every number) stays
    assert [(t.category, t.reason, t.name, t.named, t.item_id) for t in shown.todo] == [(t.category, t.reason, t.name if not t.named else "staticmap #1", False, t.item_id) for t in full.todo]
    assert {t.name for t in full.todo} == {"printer-a", "staticmap #2", "numberoptions #1"} and {t.name for t in shown.todo} == {"staticmap #1", "staticmap #2", "numberoptions #1"}
    assert shown.todo_total == full.todo_total
    dump = shown.model_dump_json().lower()
    assert "printer-a" not in dump and MAC_A not in dump and MAC_B not in dump
    assert "printer-a" in full.model_dump_json()                  # the caller with the right still sees it


def test_an_assignment_without_address_is_no_todo_for_dnsmasq_where_it_is_valid():
    assert _plan(_map(ip="", host="printer-a"), target="dnsmasq").todo == []
