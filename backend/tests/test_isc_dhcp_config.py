"""The ISC dhcpd section of a config.xml (1.44, WP-14): ranges and static assignments, read only, whitelisted, bounded."""
import pytest

from app.services import isc_dhcp_config
from app.services.compliance_service import MAX_CONFIG_BYTES
from app.services.isc_dhcp_config import IscConfigError, parse
from tests.opnsense_fixtures import load_text


def _wrap(dhcpd: str, extra: str = "") -> bytes:
    return f"<?xml version='1.0'?><opnsense>{extra}<dhcpd>{dhcpd}</dhcpd></opnsense>".encode()


def test_isc_parser_reads_ranges_and_static_maps():
    config = parse(load_text("config_isc_dhcp.xml").encode())
    assert [i.if_ for i in config.interfaces] == ["lan"]
    lan = config.interfaces[0]
    assert (lan.enabled, lan.range_from, lan.range_to) == (True, "192.0.2.100", "192.0.2.199")
    assert (lan.default_lease, lan.max_lease, lan.domain, lan.gateway, lan.dns_servers) == (7200, 86400, "example.test", "192.0.2.1", ["192.0.2.1"])
    assert [m.model_dump() for m in lan.staticmaps] == [
        {"mac": "00:00:5e:00:53:63", "ipaddr": "192.0.2.50", "hostname": "host-d", "description": "Printer", "own_dns": False}]
    assert config.staticmaps_hidden is False


def test_isc_parser_rejects_oversized_xml():
    with pytest.raises(IscConfigError):
        parse(b"<opnsense>" + b" " * MAX_CONFIG_BYTES + b"</opnsense>")
    with pytest.raises(IscConfigError):
        parse(b"")
    with pytest.raises(IscConfigError):
        parse(b"   \n")


def test_isc_parser_refuses_entity_tricks_and_never_quotes_the_file():
    bomb = b'<?xml version="1.0"?><!DOCTYPE opnsense [<!ENTITY a "00:00:5e:00:53:99"><!ENTITY b "&a;&a;&a;&a;">]><opnsense><dhcpd>&b;</dhcpd></opnsense>'
    with pytest.raises(IscConfigError) as err:
        parse(bomb)
    assert "00:00:5e:00:53:99" not in str(err.value) and err.value.__cause__ is None
    with pytest.raises(IscConfigError) as err:
        parse(b"<opnsense><dhcpd><lan>00:00:5e:00:53:98")      # broken XML
    assert "53:98" not in str(err.value)


def test_isc_parser_only_takes_an_opnsense_config():
    with pytest.raises(IscConfigError):
        parse(b"<html><dhcpd><lan><enable>1</enable></lan></dhcpd></html>")


def test_a_file_without_the_section_has_no_interfaces():
    assert parse(b"<opnsense><system/></opnsense>").interfaces == []


def test_only_named_fields_are_taken_nothing_else_of_the_file():
    xml = _wrap("<lan><enable>1</enable><range><from>192.0.2.10</from><to>192.0.2.20</to></range><secretkey>TOPSECRET-KEY</secretkey></lan>",
                "<system><user><password>TOPSECRET-PW</password></user></system><OPNsense><Kea><dhcp4><ddns><secret>TOPSECRET-DDNS</secret></ddns></dhcp4></Kea></OPNsense>")
    dumped = parse(xml).model_dump_json()
    assert "TOPSECRET" not in dumped and "192.0.2.10" in dumped


@pytest.mark.parametrize("enable,expected", [("<enable>1</enable>", True), ("<enable/>", True), ("<enable>0</enable>", False), ("", False)])
def test_an_interface_is_on_when_it_has_an_enable_element_that_is_not_zero(enable, expected):
    assert parse(_wrap(f"<lan>{enable}</lan>")).interfaces[0].enabled is expected


def test_dns_servers_and_an_own_dns_server_of_an_assignment():
    xml = _wrap("<opt1><enable>1</enable><dnsserver>192.0.2.1</dnsserver><dnsserver>192.0.2.2</dnsserver>"
                "<staticmap><mac>00:00:5E:00:53:70</mac><ipaddr>192.0.2.70</ipaddr><hostname>host-e</hostname><dnsserver>198.51.100.9</dnsserver></staticmap></opt1>")
    opt1 = parse(xml).interfaces[0]
    assert opt1.dns_servers == ["192.0.2.1", "192.0.2.2"] and opt1.range_from == "" and opt1.default_lease is None
    assert opt1.staticmaps[0].own_dns is True and opt1.staticmaps[0].mac == "00:00:5e:00:53:70" and opt1.staticmaps[0].description == ""


def test_text_is_cleaned_and_cut():
    xml = _wrap("<lan><enable>1</enable><staticmap><mac>00:00:5e:00:53:71</mac><ipaddr>192.0.2.71</ipaddr><hostname>a\x01b</hostname>"
                f"<descr>{'x' * 400}</descr></staticmap></lan>").replace(b"\x01", b"")   # XML 1.0 cannot carry the control character at all
    m = parse(xml).interfaces[0].staticmaps[0]
    assert m.hostname == "ab" and len(m.description) == 255


def test_invisible_and_direction_characters_are_dropped_from_names_and_descriptions():
    """Q7-13: a name with a right-to-left override or a zero-width character in it must not look like another one."""
    xml = _wrap("<lan><enable>1</enable><staticmap><mac>00:00:5e:00:53:72</mac><ipaddr>192.0.2.72</ipaddr><hostname>pr\u202einter\u200b-a</hostname>"
                "<descr>\u2066office\u00ad printer</descr></staticmap></lan>")
    m = parse(xml).interfaces[0].staticmaps[0]
    assert m.hostname == "printer-a" and m.description == "office printer"


def test_lists_are_bounded():
    maps = "".join(f"<staticmap><mac>00:00:5e:00:{i // 256:02x}:{i % 256:02x}</mac><ipaddr>192.0.2.1</ipaddr></staticmap>" for i in range(isc_dhcp_config.MAX_STATICMAPS + 5))
    assert len(parse(_wrap(f"<lan><enable>1</enable>{maps}</lan>")).interfaces[0].staticmaps) == isc_dhcp_config.MAX_STATICMAPS
    many = "".join(f"<i{n}><enable>1</enable></i{n}>" for n in range(isc_dhcp_config.MAX_INTERFACES + 3))
    assert len(parse(_wrap(many)).interfaces) == isc_dhcp_config.MAX_INTERFACES


# Unicode digits and overlong numbers in a lease time must neither crash the page nor count as a number (review Q7-05)
ODD_NUMBERS = ["²", "٣", "３６００", "3 600", "-5", "1e3", "3600²", "", "abc"]


@pytest.mark.parametrize("value", ODD_NUMBERS)
def test_a_lease_time_that_is_not_plain_ascii_digits_is_unset_not_a_crash(value):
    config = parse(_wrap(f"<lan><enable>1</enable><defaultleasetime>{value}</defaultleasetime><maxleasetime>{value}</maxleasetime></lan>"))
    assert (config.interfaces[0].default_lease, config.interfaces[0].max_lease) == (None, None)


def test_a_lease_time_with_spaces_around_plain_digits_is_read_and_a_huge_one_is_cut_not_a_crash():
    config = parse(_wrap("<lan><defaultleasetime> 3600 </defaultleasetime><maxleasetime>" + "9" * 5000 + "</maxleasetime></lan>"))
    assert config.interfaces[0].default_lease == 3600
    assert config.interfaces[0].max_lease == int("9" * 12)      # the field is cut to 12 characters before it is read


def test_anything_unexpected_while_the_model_is_built_is_a_config_error_without_file_content(monkeypatch):
    def boom(key, node):
        raise ValueError("00:00:5e:00:53:97 leaked")
    monkeypatch.setattr(isc_dhcp_config, "_interface", boom)
    with pytest.raises(IscConfigError) as err:
        parse(_wrap("<lan/>"))
    assert "00:00:5e:00:53:97" not in str(err.value) and err.value.__cause__ is None


# ── P2-13: the fields the migration report needs ─────────────────────────────────────────────────────────────────────────────────

FULL = ("<lan><enable>1</enable><range><from>192.0.2.10</from><to>192.0.2.50</to></range><defaultleasetime>7200</defaultleasetime><maxleasetime>86400</maxleasetime>"
        "<gateway>192.0.2.1</gateway><domain>example.test</domain><domainsearchlist>a.example.test;b.example.test</domainsearchlist>"
        "<dnsserver>192.0.2.53</dnsserver><dnsserver>192.0.2.54</dnsserver><ntpserver>192.0.2.5</ntpserver><winsserver>192.0.2.7</winsserver>"
        "<tftp>192.0.2.6</tftp><bootfilename>pxelinux.0</bootfilename><nextserver>192.0.2.6</nextserver><filename>boot.img</filename><filename64>x64.efi</filename64>"
        "<rootpath>/export</rootpath><ldap>ldap://ldap.example.test</ldap><wpad>yes</wpad><interface_mtu>1400</interface_mtu>"
        "<denyunknown>enabled</denyunknown><ignoreuids>yes</ignoreuids><staticarp>1</staticarp><minsecs>3</minsecs><netmask>255.255.255.0</netmask>"
        "<mac_allow>00:00:5e</mac_allow><failover_peerip>203.0.113.9</failover_peerip>"
        "<ddnsupdate>1</ddnsupdate><ddnsdomain>example.test</ddnsdomain><ddnsdomainprimary>192.0.2.53</ddnsdomainprimary><ddnsdomainkeyname>key-a</ddnsdomainkeyname>"
        "<ddnsdomainkey>CANARY-DDNS</ddnsdomainkey><ddnsdomainalgorithm>hmac-sha256</ddnsdomainalgorithm>"
        "<omapi>yes</omapi><omapiport>7911</omapiport><omapikey>CANARY-OMAPI</omapikey>"
        "<pool><range><from>192.0.2.100</from><to>192.0.2.120</to></range><gateway>192.0.2.9</gateway><dnsserver>192.0.2.99</dnsserver><denyunknown>enabled</denyunknown></pool>"
        "<numberoptions><item><number>224</number><type>Text</type><value>hello</value></item><item><number>225</number><type>boolean</type><value>on</value></item></numberoptions>"
        "<staticmap><mac>00:00:5E:00:53:70</mac><cid>01:00:00:5e:00:53:70</cid><ipaddr>192.0.2.70</ipaddr><hostname>host-e</hostname><descr>Printer</descr>"
        "<arp_table_static_entry>yes</arp_table_static_entry><gateway>192.0.2.9</gateway><dnsserver>192.0.2.99</dnsserver><winsserver>192.0.2.7</winsserver>"
        "<ddnsdomainkey>CANARY-MAP</ddnsdomainkey></staticmap></lan>")


def _full():
    xml = (f"<opnsense><interfaces><lan><descr>LAN</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces><dhcpd>{FULL}</dhcpd></opnsense>").encode()
    return parse(xml).interfaces[0]


def test_the_option_keys_of_the_interface_are_read():
    lan = _full()
    o = lan.opts
    assert (o.gateway, o.domain, o.domainsearchlist, o.defaultleasetime, o.maxleasetime) == ("192.0.2.1", "example.test", "a.example.test;b.example.test", "7200", "86400")
    assert (o.dnsserver, o.ntpserver, o.winsserver) == (["192.0.2.53", "192.0.2.54"], ["192.0.2.5"], ["192.0.2.7"])
    assert (o.tftp, o.bootfilename, o.nextserver, o.filename, o.filename64, o.rootpath, o.ldap, o.wpad, o.interface_mtu) == (
        "192.0.2.6", "pxelinux.0", "192.0.2.6", "boot.img", "x64.efi", "/export", "ldap://ldap.example.test", "yes", "1400")


def test_the_behaviour_flags_and_the_network_of_the_interface_are_read():
    lan = _full()
    assert (lan.denyunknown, lan.ignoreuids, lan.staticarp, lan.mac_filter, lan.minsecs, lan.netmask, lan.failover) == (True, True, True, True, "3", "255.255.255.0", True)
    assert (lan.net_ip, lan.net_prefix, lan.label, lan.omapi, lan.truncated) == ("192.0.2.1", 24, "LAN", True, [])
    assert (lan.ddns_enabled, lan.ddns_domain, lan.ddns_primary, lan.ddns_keyname, lan.ddns_algorithm) == (True, "example.test", "192.0.2.53", "key-a", "hmac-sha256")


def test_pools_number_options_and_assignment_fields_are_read():
    lan = _full()
    (pool,) = lan.pools
    assert (pool.range_from, pool.range_to, pool.opts.gateway, pool.opts.dnsserver, pool.other_settings) == ("192.0.2.100", "192.0.2.120", "192.0.2.9", ["192.0.2.99"], True)
    assert [(n.number, n.type, n.value) for n in lan.numberoptions] == [("224", "text", "hello"), ("225", "boolean", "on")]
    (m,) = lan.staticmaps
    assert (m.mac, m.cid, m.arp_static, m.opts.gateway, m.opts.dnsserver, m.opts.winsserver) == ("00:00:5e:00:53:70", "01:00:00:5e:00:53:70", True, "192.0.2.9", ["192.0.2.99"], ["192.0.2.7"])


def test_the_extra_fields_are_in_no_api_answer():
    config = parse((f"<opnsense><dhcpd>{FULL}</dhcpd></opnsense>").encode())
    dumped = config.model_dump()
    assert set(dumped["interfaces"][0]) == {"if_", "enabled", "range_from", "range_to", "default_lease", "max_lease", "domain", "dns_servers", "gateway", "staticmaps"}
    assert set(dumped["interfaces"][0]["staticmaps"][0]) == {"mac", "ipaddr", "hostname", "description", "own_dns"}
    assert "pools" not in config.model_dump_json() and "tftp" not in config.model_dump_json()


def test_keys_and_peers_are_never_read():
    config = parse((f"<opnsense><dhcpd>{FULL}</dhcpd></opnsense>").encode())
    everything = repr(config) + config.model_dump_json() + str([i.__dict__ for i in config.interfaces]) + str([m.__dict__ for i in config.interfaces for m in i.staticmaps])
    for canary in ("CANARY", "203.0.113.9", "00:00:5e</"):
        assert canary not in everything
    assert "7911" not in everything                    # not even the other OMAPI settings: the fact that OMAPI exists is all


@pytest.mark.parametrize("ipaddr,subnet,expected", [("192.0.2.1", "24", ("192.0.2.1", 24)), ("dhcp", "24", ("", None)), ("192.0.2.1", "", ("", None)),
                                                    ("192.0.2.1", "33", ("", None)), ("192.0.2.1", "²", ("", None)), ("2001:db8::1", "64", ("", None))])
def test_the_interface_network_is_a_static_ipv4_address_with_a_prefix(ipaddr, subnet, expected):
    xml = (f"<opnsense><interfaces><lan><ipaddr>{ipaddr}</ipaddr><subnet>{subnet}</subnet></lan></interfaces><dhcpd><lan><enable>1</enable></lan></dhcpd></opnsense>").encode()
    lan = parse(xml).interfaces[0]
    assert (lan.net_ip, lan.net_prefix) == expected


def test_the_new_lists_have_limits_and_say_when_they_cut():
    pools = "".join("<pool><range><from>192.0.2.1</from><to>192.0.2.2</to></range></pool>" for _ in range(70))
    items = "".join(f"<item><number>{n + 100}</number><type>text</type><value>x</value></item>" for n in range(70))
    lan = parse(_wrap(f"<lan><enable>1</enable>{pools}<numberoptions>{items}</numberoptions></lan>")).interfaces[0]
    assert (len(lan.pools), len(lan.numberoptions), sorted(lan.truncated)) == (64, 64, ["numberoptions", "pools"])


def test_a_flag_is_set_by_an_element_that_is_not_an_off_word():
    def flags(text):
        lan = parse(_wrap(f"<lan><enable>1</enable>{text}</lan>")).interfaces[0]
        return (lan.denyunknown, lan.ignoreuids, lan.staticarp)
    assert flags("<denyunknown>enabled</denyunknown><ignoreuids>0</ignoreuids>") == (True, False, False)
    assert flags("<ignoreuids/><staticarp>no</staticarp>") == (False, True, False)       # UNCHECKED: an empty element is taken as set, like <enable/>
    assert flags("") == (False, False, False)


def test_all_interfaces_together_have_a_limit_on_the_assignments_and_say_when_they_cut(monkeypatch):
    """S6: every assignment carries a whole options object; the total over all interfaces is bounded (the rest is dropped and named in `truncated`)."""
    monkeypatch.setattr(isc_dhcp_config, "MAX_STATICMAPS_TOTAL", 6)
    maps = "".join(f"<staticmap><mac>00:00:5e:00:53:{i:02x}</mac><ipaddr>192.0.2.{i + 10}</ipaddr></staticmap>" for i in range(4))
    config = parse(_wrap("".join(f"<{k}><enable>1</enable>{maps}</{k}>" for k in ("lan", "opt1", "opt2"))))
    assert [len(i.staticmaps) for i in config.interfaces] == [4, 2, 0]
    assert [i.truncated for i in config.interfaces] == [[], ["staticmaps"], ["staticmaps"]]
    assert isc_dhcp_config.MAX_STATICMAPS_TOTAL == 6 and isc_dhcp_config.MAX_STATICMAPS > 0


def test_the_real_total_limit_is_larger_than_one_interface_and_smaller_than_all_of_them():
    assert isc_dhcp_config.MAX_STATICMAPS < isc_dhcp_config.MAX_STATICMAPS_TOTAL < isc_dhcp_config.MAX_STATICMAPS * isc_dhcp_config.MAX_INTERFACES


def test_network_booting_and_the_access_control_of_a_pool_are_read_as_flags():
    lan = parse(_wrap("<lan><enable>1</enable><netboot>1</netboot><pool><range><from>192.0.2.1</from><to>192.0.2.2</to></range><mac_deny>00:00:5e</mac_deny></pool>"
                      "<pool><range><from>192.0.2.3</from><to>192.0.2.4</to></range><ignoreuids>1</ignoreuids></pool></lan>")).interfaces[0]
    assert lan.netboot is True and [(p.access_control, p.other_settings) for p in lan.pools] == [(True, True), (False, True)]
    assert parse(_wrap("<lan><enable>1</enable></lan>")).interfaces[0].netboot is False
    assert parse(_wrap("<lan><enable>1</enable><netboot>0</netboot></lan>")).interfaces[0].netboot is False
    assert "netboot" not in parse(_wrap("<lan><enable>1</enable><netboot>1</netboot></lan>")).model_dump()["interfaces"][0]        # not part of any API answer


# ── a REAL configuration: written by the plugin's own forms on test-fw-3 (OPNsense 26.7.10, os-isc-dhcp 1.0_7), live step L-A0 ──────────────────────

def test_the_real_isc_configuration_is_read_field_by_field():
    """The field names of the real config.xml are the ones the parser reads (1.44 L-A0): every value comes out as the form wrote it."""
    config = parse(load_text("config_isc_dhcp_full.xml").encode())
    (opt1,) = config.interfaces
    assert (opt1.if_, opt1.enabled, opt1.label, opt1.net_ip, opt1.net_prefix) == ("opt1", True, "opnexus_test_v3999", "198.18.30.1", 24)
    assert (opt1.range_from, opt1.range_to, opt1.default_lease, opt1.max_lease) == ("198.18.30.100", "198.18.30.150", 7200, 86400)
    assert (opt1.gateway, opt1.domain, opt1.dns_servers) == ("198.18.30.1", "opnexus-test.example", ["198.18.30.1"])
    o = opt1.opts
    assert (o.domainsearchlist, o.ntpserver, o.winsserver) == ("opnexus-test.example;lab.opnexus-test.example", ["198.18.30.123"], ["192.0.2.44"])
    assert (o.tftp, o.bootfilename, o.nextserver, o.filename) == ("198.18.30.69", "opnexus-test.pxe", "198.18.30.69", "opnexus-test.efi")
    # an absent boolean is false (a false checkbox writes no element), a true one is 1
    assert (opt1.netboot, opt1.ignoreuids, opt1.denyunknown, opt1.staticarp, opt1.ddns_enabled, opt1.failover, opt1.omapi) == (True, True, False, False, False, False, False)
    assert [(n.number, n.type, n.value) for n in opt1.numberoptions] == [("224", "string", '"opnexus-test-s"'), ("225", "unsigned integer 16", "4242")]
    assert [(p.range_from, p.range_to, p.opts.domain, p.opts.dnsserver) for p in opt1.pools] == [
        ("198.18.30.160", "198.18.30.169", "", []), ("198.18.30.180", "198.18.30.189", "pool2.opnexus-test.example", ["198.18.30.1"])]
    assert opt1.truncated == []


def test_the_real_assignments_without_an_ip_and_without_a_mac_are_kept():
    """A mapping without IP has no <ipaddr>, a client-identifier-only mapping has no <mac> (both written by the real form)."""
    (opt1,) = parse(load_text("config_isc_dhcp_full.xml").encode()).interfaces
    assert [(m.mac, m.ipaddr, m.cid, m.hostname, m.own_dns, m.opts.dnsserver) for m in opt1.staticmaps] == [
        ("00:00:5e:00:53:31", "", "", "opnexus-test-noip", False, []),
        ("00:00:5e:00:53:32", "198.18.30.20", "", "opnexus-test-dns", True, ["198.18.30.53"]),
        ("", "198.18.30.21", "01:00:00:5e:00:53:33", "opnexus-test-cid", False, [])]
    assert all("00:00:5e:00:53" in m.mac or m.mac == "" for m in opt1.staticmaps)


def test_the_real_file_has_no_secret_and_only_test_networks():
    """The fixture is a public test asset: only documentation/test networks, only 00:00:5e:00:53:xx, nothing secret."""
    import re
    text = re.sub(r"<cid>.*?</cid>", "", re.sub(r"<!--.*?-->", "", load_text("config_isc_dhcp_full.xml"), flags=re.S))      # the comment tells where it comes from
    assert not any(word in text.lower() for word in ("password", "secret", "token", "apikey", "ddnsdomainkey", "omapi"))
    assert {m for m in re.findall(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", text.lower())} <= {f"00:00:5e:00:53:{n}" for n in ("31", "32")}
    assert all(a.startswith(("198.18.", "192.0.2.")) for a in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))
