"""1.47 A-1: config.xml -> fixed areas (`config_sections`): the table, the split into areas and the per-area diff.

Pure functions, no database. Every fixture is built here with made-up values (addresses only from 192.0.2.x / 198.51.100.x / 203.0.113.x / 2001:db8::);
no real configuration file belongs in the repository. The structure (top-level nodes, plugin models below <OPNsense>) follows OPNsense 26.7."""
import warnings

import pytest

from app.services import backup_diff_service, config_sections as cs

SECRET_PW = "$2y$11$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123456"
SECRET_PW_NEW = "$2y$11$ZZZZZZZZZZZZZZZZZZZZZZuuvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"
SECRET_PSK = "PlainTextPsk-4711"
SECRET_API = "ApiSecretValue-0815"
SECRET_OTP = "OtpSeedValue-1234"
PEM = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t" + "QUJD" * 40

AREAS = {"system", "interfaces", "rules", "nat", "aliases", "unbound", "dnsmasq", "kea", "isc", "ipsec", "openvpn", "wireguard", "certs", "users",
         "hasync", "ids", "other"}


def _config(*, hostname="fw-a", descr="allow web", rule_extra="", users=None, alias_extra="", ipsec_psk=SECRET_PSK, jobs="<jobs/>",
            extra_top="", extra_plugin="", pw=SECRET_PW, nat_descr="web in"):
    users = users if users is not None else [("admin", pw), ("ops", SECRET_PW)]
    user_xml = "".join(f"<user><uid>{i}</uid><name>{n}</name><password>{p}</password><otp_seed>{SECRET_OTP}</otp_seed>"
                       f"<apikeys><item><key>KEY{i}</key><secret>{SECRET_API}</secret></item></apikeys><descr>{n} user</descr></user>"
                       for i, (n, p) in enumerate(users))
    return f"""<?xml version="1.0"?>
<opnsense>
  <theme>opnsense</theme>
  <system>
    <hostname>{hostname}</hostname><domain>example.test</domain><timezone>Etc/UTC</timezone>
    <group><name>admins</name><gid>1999</gid><member>0</member><priv>page-all</priv></group>
    {user_xml}
    <webgui><protocol>https</protocol><ssl-certref>cert1</ssl-certref></webgui>
    <ssh><enabled>enabled</enabled></ssh><firmware version="1.0.1"><type>opnsense</type></firmware>
    <dnsserver>192.0.2.53</dnsserver><dnsserver>192.0.2.54</dnsserver>
  </system>
  <interfaces>
    <wan><if>vtnet0</if><descr>WAN</descr><ipaddr>192.0.2.10</ipaddr><subnet>24</subnet></wan>
    <lan><if>vtnet1</if><descr>LAN</descr><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></lan>
  </interfaces>
  <dnsmasq><enable>1</enable><dhcp_ranges uuid="r1"><interface>lan</interface><start_addr>198.51.100.100</start_addr></dhcp_ranges></dnsmasq>
  <nat><outbound><mode>automatic</mode></outbound>
    <rule><descr>{nat_descr}</descr><target>198.51.100.5</target><interface>wan</interface></rule></nat>
  <filter/>
  <ntpd><prefer>0.pool.example.test</prefer></ntpd>
  <OPNsense>
    <Firewall>
      <Filter version="1.0.4" persisted_at="1700000000.1"><rules>
        <rule uuid="aaaa-1"><descr>{descr}</descr><source_net>198.51.100.0/24</source_net><action>pass</action></rule>
        <rule uuid="aaaa-2"><descr>block rest</descr><source_net>any</source_net><action>block</action></rule>{rule_extra}
      </rules></Filter>
      <Alias version="1.0.1"><aliases>
        <alias uuid="al-1"><name>web_hosts</name><type>host</type><content>203.0.113.7
203.0.113.8</content></alias>{alias_extra}
      </aliases></Alias>
      <Category><categories><category uuid="c1"><name>office</name></category></categories></Category>
      <Lvtemplate/>
    </Firewall>
    <wireguard><general><enabled>1</enabled></general><server><servers><server uuid="w1"><name>wg0</name><privkey>PrivKeyValue-777</privkey></server></servers></server></wireguard>
    <IPsec version="1.0.6"><general><enabled>1</enabled></general><preSharedKeys><preSharedKey uuid="p1"><ident>peer</ident><Key>{ipsec_psk}</Key></preSharedKey></preSharedKeys></IPsec>
    <Swanctl><Connections/></Swanctl>
    <OpenVPN><Instances><Instance uuid="o1"><description>site</description><server>203.0.113.9</server></Instance></Instances><StaticKeys/></OpenVPN>
    <OpenVPNExport><servers/></OpenVPNExport>
    <cron><jobs>{jobs[6:-7] if jobs.startswith('<jobs>') else ''}</jobs></cron>
    <DHCRelay/>
    <Netflow><capture><interfaces>lan</interfaces></capture></Netflow>
    <IDS><general><enabled>0</enabled></general></IDS>
    <Interfaces><settings><x>1</x></settings></Interfaces>
    <Kea><dhcp4><general><enabled>0</enabled></general></dhcp4></Kea>
    <monit><general><enabled>0</enabled></general></monit>
    <Gateways><gateway_item uuid="g1"><name>WANGW</name><gateway>192.0.2.1</gateway></gateway_item></Gateways>
    <Syslog><general><enabled>1</enabled></general></Syslog>
    <TrafficShaper><pipes/></TrafficShaper>
    <trust><general><store_intermediate_certs>0</store_intermediate_certs></general></trust>
    <unboundplus><general><enabled>1</enabled></general><dnsbl><lists>https://lists.example.test/x?token=abc</lists></dnsbl></unboundplus>
    <AcmeClient><settings><enabled>0</enabled></settings></AcmeClient>
    {extra_plugin}
  </OPNsense>
  <revision><username>root</username><description>made-up</description><time>1700000000.1</time></revision>
  <hasync><disablepreempt>0</disablepreempt><username>sync</username><password>{SECRET_PSK}</password><synchronizetoip>192.0.2.2</synchronizetoip></hasync>
  <sysctl><item><descr>x</descr><tunable>net.x</tunable><value>1</value></item></sysctl>
  <openvpn/>
  <virtualip><vip><mode>carp</mode><subnet>192.0.2.20</subnet><vhid>1</vhid><password>{SECRET_PSK}</password></vip></virtualip>
  <vlans><vlan><if>vtnet1</if><tag>10</tag></vlan></vlans>
  <staticroutes/>
  <cert><refid>cert1</refid><descr>web</descr><crt>{PEM}</crt><prv>{PEM}</prv></cert>
  <ca><refid>ca1</refid><descr>root ca</descr><crt>{PEM}</crt><prv>{PEM}</prv></ca>
  <syslog/>
  <ppps/><wireless/><ifgroups/><bridges/><gifs/><gres/><laggs/>
  <aliases/>
  <unbound/>
  <ipsec><enable/></ipsec>
  {extra_top}
</opnsense>""".encode()


# ── the table ──────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("path,area", [
    ("system", "system"), ("system/hostname", "system"), ("system/webgui", "system"), ("system/ssh", "system"), ("theme", "system"),
    ("ntpd", "system"), ("syslog", "system"), ("sysctl", "system"), ("OPNsense/Syslog", "system"), ("OPNsense/cron", "system"),
    ("system/user", "users"), ("system/user/password", "users"), ("system/group", "users"), ("system/authserver", "users"),
    ("interfaces", "interfaces"), ("interfaces/wan/ipaddr", "interfaces"), ("vlans", "interfaces"), ("virtualip", "interfaces"), ("bridges", "interfaces"),
    ("laggs", "interfaces"), ("gateways", "interfaces"), ("staticroutes", "interfaces"), ("OPNsense/Gateways", "interfaces"), ("OPNsense/Interfaces", "interfaces"),
    ("filter", "rules"), ("filter/rule", "rules"), ("OPNsense/Firewall/Filter", "rules"), ("OPNsense/Firewall/Filter/rules/rule", "rules"),
    ("nat", "nat"), ("nat/outbound", "nat"), ("OPNsense/Firewall/DNat", "nat"), ("OPNsense/Firewall/SourceNat", "nat"),
    ("aliases", "aliases"), ("OPNsense/Firewall/Alias", "aliases"),
    ("unbound", "unbound"), ("OPNsense/unboundplus", "unbound"), ("OPNsense/unboundplus/dnsbl", "unbound"),
    ("dnsmasq", "dnsmasq"), ("OPNsense/dnsmasq", "dnsmasq"),
    ("OPNsense/Kea", "kea"), ("OPNsense/Kea/dhcp4", "kea"),
    ("dhcpd", "isc"), ("dhcpdv6", "isc"), ("OPNsense/DHCRelay", "isc"), ("OPNsense/radvd", "isc"),
    ("ipsec", "ipsec"), ("OPNsense/IPsec", "ipsec"), ("OPNsense/Swanctl", "ipsec"),
    ("openvpn", "openvpn"), ("OPNsense/OpenVPN", "openvpn"), ("OPNsense/OpenVPNExport", "openvpn"),
    ("OPNsense/wireguard", "wireguard"),
    ("cert", "certs"), ("ca", "certs"), ("crl", "certs"), ("OPNsense/trust", "certs"), ("OPNsense/AcmeClient", "certs"),
    ("hasync", "hasync"),
    ("OPNsense/Firewall/Category", "rules"),             # 1.47 B-1: the categories belong to the rule set (the labels of rules and aliases), not to "Other"
    ("OPNsense/IDS", "ids"), ("OPNsense/IDS/general", "ids"), ("OPNsense/monit", "other"), ("OPNsense/Netflow", "other"),
    ("OPNsense/TrafficShaper", "other"), ("widgets", "other"), ("snmpd", "other"),
])
def test_the_table_maps_known_paths_to_one_area_and_calls_them_known(path, area):
    assert cs.section_of(path) == area
    assert cs.is_known(path)


def test_paths_may_carry_keys_indices_or_be_tuples():
    assert cs.section_of("system/user[admin]/password") == "users"
    assert cs.section_of("OPNsense/Firewall/Filter/rules/rule[aaaa-1]/descr") == "rules"
    assert cs.section_of(("system", "group")) == "users"
    assert cs.section_of("/system/hostname/") == "system"


def test_unknown_paths_land_in_other_and_are_not_known():
    for path in ("fancyplugin", "OPNsense/BrandNewModel", "OPNsense/Firewall/Whatever", "OPNsense/BrandNewModel/deep/er"):
        assert cs.section_of(path) == "other"
        assert not cs.is_known(path)


def test_the_longest_rule_wins_and_every_area_is_in_the_area_list():
    assert cs.section_of("system/user") != cs.section_of("system")
    assert set(cs.SECTIONS) == AREAS and len(cs.SECTIONS) == len(AREAS)
    assert {area for area in cs.TABLE.values()} <= AREAS
    # every area has a label for the UI
    assert set(cs.LABELS) == AREAS


# ── split ──────────────────────────────────────────────────────────────────────────────────────────────────────

def _leaves(root_xml: bytes):
    import xml.etree.ElementTree as ET
    root = ET.fromstring(root_xml)
    root.remove(root.find("revision"))
    return sum(1 for el in root.iter() if len(el) == 0)


def test_every_top_level_node_lands_in_exactly_one_area_and_nothing_is_lost():
    out = cs.split_sections(_config())
    assert set(out["sections"]) <= AREAS
    # nothing unknown in a configuration made of known nodes
    assert out["unknown"] == []
    # areas hold disjoint nodes: count the leaves of all areas against the original (minus the dropped revision)
    import xml.etree.ElementTree as ET
    total = 0
    for text in out["sections"].values():
        total += sum(1 for el in ET.fromstring(text).iter() if len(el) == 0 and el.tag != "section")
    assert total == _leaves(_config())


def test_system_is_split_by_child_and_plugins_by_model():
    sections = cs.split_sections(_config())["sections"]
    assert "<name>admins</name>" in sections["users"] and "<name>ops</name>" in sections["users"]
    assert "<hostname>" in sections["system"] and "<user>" not in sections["system"] and "<group>" not in sections["system"]
    assert "<descr>allow web</descr>" in sections["rules"] and "allow web" not in sections["nat"]
    assert "web_hosts" in sections["aliases"]
    assert "<descr>web in</descr>" in sections["nat"]
    assert "wg0" in sections["wireguard"] and "<Gateways>" in sections["interfaces"]
    assert "<unboundplus>" in sections["unbound"] and "<Kea>" in sections["kea"] and "<Swanctl>" in sections["ipsec"]
    assert "<cert>" in sections["certs"] and "<ca>" in sections["certs"] and "<AcmeClient>" in sections["certs"]
    assert "<IDS>" in sections["ids"] and "<IDS>" not in sections["other"] and "<Category>" not in sections["other"]      # 1.47 B-3: IDS/IPS has an area of its own
    assert "<Category>" in sections["rules"] and "<name>office</name>" in sections["rules"] and "<Lvtemplate" in sections["other"]      # 1.47 B-1: categories are part of "Firewall rules"
    # the plugin container shell is kept so that a part can be told from the same name elsewhere
    assert "<OPNsense>" in sections["rules"] and "<Firewall>" in sections["rules"]


def test_the_volatile_revision_block_is_not_part_of_any_area():
    assert all("<revision>" not in text and "made-up" not in text for text in cs.split_sections(_config())["sections"].values())


def test_no_secret_in_plain_text_and_no_password_hash_in_any_area():
    out = cs.split_sections(_config())
    blob = "\n".join(out["sections"].values())
    for secret in (SECRET_PW, SECRET_PSK, SECRET_API, SECRET_OTP, "PrivKeyValue-777", PEM, "token=abc", "lists.example.test"):
        assert secret not in blob
    assert "<hostname>fw-a</hostname>" in blob, "ordinary values stay readable"
    assert "‹" in out["sections"]["users"]


def test_a_secret_in_an_attribute_is_hidden_too():
    xml = b'<opnsense><system><user><name>a</name><apikeys><item secret="AttrSecret-99" id="x"/></apikeys></user></system></opnsense>'
    blob = "\n".join(cs.split_sections(xml)["sections"].values())
    assert "AttrSecret-99" not in blob and 'id="x"' in blob


def test_unknown_nodes_go_to_other_and_are_listed_as_a_hint():
    xml = _config(extra_top="<fancyplugin><a>1</a></fancyplugin><lone>2</lone>", extra_plugin="<BrandNewModel><x>1</x></BrandNewModel>")
    out = cs.split_sections(xml)
    assert out["unknown"] == ["OPNsense/BrandNewModel", "fancyplugin", "lone"]
    assert "<fancyplugin>" in out["sections"]["other"] and "<BrandNewModel>" in out["sections"]["other"]


def test_the_known_structure_of_a_26_7_configuration_has_no_unknown_node():
    """The hint test: when a node of a real configuration is not in the table this fails and says which one."""
    unknown = cs.split_sections(_config())["unknown"]
    if unknown:
        warnings.warn(f"unknown config.xml nodes: {unknown}")
    assert unknown == []


def test_split_is_stable_for_the_same_salt_and_differs_between_salts_only_in_the_marks():
    a = cs.split_sections(_config(), salt=b"s" * 16)
    assert a == cs.split_sections(_config(), salt=b"s" * 16)
    b = cs.split_sections(_config(), salt=b"t" * 16)
    assert a["sections"]["system"] == b["sections"]["system"], "an area without secrets does not depend on the salt"
    assert a["sections"]["users"] != b["sections"]["users"]


@pytest.mark.parametrize("bad", [b"", b"   ", b"<config/>", b"not xml", b"<opnsense><a></opnsense>"])
def test_invalid_input_raises_the_same_error_as_the_text_diff(bad):
    with pytest.raises(backup_diff_service.InvalidConfig):
        cs.split_sections(bad)
    with pytest.raises(backup_diff_service.InvalidConfig):
        cs.diff_sections(bad, _config())


def test_an_entity_bomb_is_refused_not_expanded():
    bomb = b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "aaaaaaaaaa"><!ENTITY y "&x;&x;&x;&x;&x;&x;&x;&x;">]><opnsense><theme>&y;</theme></opnsense>'
    with pytest.raises(backup_diff_service.InvalidConfig):
        cs.split_sections(bomb)


def test_text_input_is_accepted_like_bytes():
    assert cs.split_sections(_config().decode(), salt=b"s" * 16) == cs.split_sections(_config(), salt=b"s" * 16)


# ── diff ───────────────────────────────────────────────────────────────────────────────────────────────────────

def _diff(old, new, **kw):
    return cs.diff_sections(old, new, salt=b"d" * 16, **kw)


def test_identical_configurations_have_no_difference_and_the_revision_is_ignored():
    new = _config().replace(b"1700000000.1</time>", b"1800000000.9</time>")
    out = _diff(_config(), new)
    assert out["identical"] and out["sections"] == {} and out["unknown"] == []


def test_a_changed_value_shows_in_its_area_with_before_and_after():
    out = _diff(_config(), _config(descr="allow web and ssh"))
    assert list(out["sections"]) == ["rules"]
    changed = out["sections"]["rules"]["changed"]
    assert changed == [{"path": "OPNsense/Firewall/Filter/rules/rule[aaaa-1]/descr", "before": "allow web", "after": "allow web and ssh"}]
    assert not out["sections"]["rules"]["added"] and not out["sections"]["rules"]["removed"]


def test_a_changed_hostname_is_a_system_change_and_a_changed_nat_is_a_nat_change():
    out = _diff(_config(), _config(hostname="fw-b", nat_descr="web in 2"))
    assert set(out["sections"]) == {"system", "nat"}
    assert out["sections"]["system"]["changed"][0]["path"] == "system/hostname"
    assert out["sections"]["nat"]["changed"][0]["after"] == "web in 2"


def test_an_added_item_is_one_entry_with_its_values_and_a_removed_one_too():
    rule = '<rule uuid="aaaa-3"><descr>new rule</descr><action>pass</action></rule>'
    out = _diff(_config(), _config(rule_extra=rule))
    added = out["sections"]["rules"]["added"]
    assert len(added) == 1 and added[0]["path"] == "OPNsense/Firewall/Filter/rules/rule[aaaa-3]"
    assert added[0]["value"] == {"descr": "new rule", "action": "pass"}
    back = _diff(_config(rule_extra=rule), _config())
    assert back["sections"]["rules"]["removed"][0]["path"] == added[0]["path"] and not back["sections"]["rules"]["added"]


def test_a_removed_user_is_in_users_and_without_secrets():
    out = _diff(_config(), _config(users=[("admin", SECRET_PW)]))
    removed = out["sections"]["users"]["removed"]
    assert len(removed) == 1 and removed[0]["path"] == "system/user[ops]"
    assert removed[0]["value"]["name"] == "ops"
    assert SECRET_PW not in repr(out) and SECRET_API not in repr(out) and SECRET_OTP not in repr(out)


def test_a_changed_secret_is_a_change_but_never_shows_a_value():
    out = _diff(_config(), _config(pw=SECRET_PW_NEW, ipsec_psk="OtherPsk-9999"))
    users = out["sections"]["users"]["changed"]
    assert [c["path"] for c in users] == ["system/user[admin]/password"]
    assert users[0]["before"].startswith("‹") and users[0]["after"].startswith("‹") and users[0]["before"] != users[0]["after"]
    ipsec = out["sections"]["ipsec"]["changed"]
    assert ipsec and ipsec[0]["before"] != ipsec[0]["after"]
    text = repr(out)
    for secret in (SECRET_PW, SECRET_PW_NEW, SECRET_PSK, "OtherPsk-9999"):
        assert secret not in text


def test_the_same_secret_on_both_sides_is_no_change():
    assert _diff(_config(), _config())["identical"]


def test_the_default_salt_is_random_per_call_but_the_same_for_both_sides():
    out = cs.diff_sections(_config(), _config(pw=SECRET_PW_NEW))
    assert out["sections"]["users"]["changed"][0]["before"] != out["sections"]["users"]["changed"][0]["after"]
    assert cs.diff_sections(_config(), _config())["identical"]


def test_reordered_rules_are_reported_as_such_not_as_added_and_removed():
    first = '<rule uuid="aaaa-1"><descr>allow web</descr><source_net>198.51.100.0/24</source_net><action>pass</action></rule>'
    second = '<rule uuid="aaaa-2"><descr>block rest</descr><source_net>any</source_net><action>block</action></rule>'
    old, new = _config(), _config().replace((first + "\n        " + second).encode(), (second + "\n        " + first).encode())
    assert old != new
    out = _diff(old, new)
    sec = out["sections"]["rules"]
    assert sec["reordered"] == ["OPNsense/Firewall/Filter/rules/rule"] and not sec["added"] and not sec["removed"] and not sec["changed"]


def test_an_empty_element_that_gets_content_shows_the_content_as_added():
    job = "<job uuid=\"j1\"><command>cleanup</command></job>"
    out = _diff(_config(), _config(jobs=f"<jobs>{job}</jobs>"))
    assert list(out["sections"]) == ["system"]
    added = out["sections"]["system"]["added"]
    assert added and added[0]["path"].startswith("OPNsense/cron/jobs")


def test_leaf_lists_compare_by_value():
    old = _config()
    new = old.replace(b"<dnsserver>192.0.2.54</dnsserver>", b"<dnsserver>192.0.2.55</dnsserver>")
    sec = _diff(old, new)["sections"]["system"]
    assert sec["removed"] == [{"path": "system/dnsserver", "value": "192.0.2.54"}]
    assert sec["added"] == [{"path": "system/dnsserver", "value": "192.0.2.55"}]


def test_attribute_changes_are_reported_with_an_at_sign():
    old = _config()
    new = old.replace(b'persisted_at="1700000000.1"', b'persisted_at="1700000999.9"')
    sec = _diff(old, new)["sections"]["rules"]["changed"]
    assert sec == [{"path": "OPNsense/Firewall/Filter/@persisted_at", "before": "1700000000.1", "after": "1700000999.9"}]


def test_a_whole_node_that_spans_areas_is_split_by_area():
    """`<system>` removed as a whole: its users belong to users, the rest to system."""
    old, new = _config(), _config()
    start, end = new.index(b"<system>"), new.index(b"</system>") + len(b"</system>")
    new = new[:start] + new[end:]
    out = _diff(old, new)
    assert "users" in out["sections"] and "system" in out["sections"]
    assert any(e["path"].startswith("system/user") for e in out["sections"]["users"]["removed"])
    assert all(not e["path"].startswith("system/user") for e in out["sections"]["system"]["removed"])
    assert SECRET_PW not in repr(out)


def test_unknown_nodes_of_either_side_are_listed():
    out = _diff(_config(extra_top="<oldthing/>"), _config(extra_top="<newthing><v>1</v></newthing>"))
    assert out["unknown"] == ["newthing", "oldthing"]
    assert out["sections"]["other"]["added"][0]["path"] == "newthing" and out["sections"]["other"]["removed"][0]["path"] == "oldthing"


def test_a_big_added_item_is_cut_down_and_a_flood_of_entries_is_capped(monkeypatch):
    monkeypatch.setattr(cs, "MAX_VALUE_LEAVES", 3)
    leaves = "".join(f"<f{i}>v{i}</f{i}>" for i in range(10))
    out = _diff(_config(), _config(rule_extra=f'<rule uuid="aaaa-9">{leaves}</rule>'))
    value = out["sections"]["rules"]["added"][0]["value"]
    assert len(value) == 4 and value["…"] == "+7 more"
    monkeypatch.setattr(cs, "MAX_ENTRIES", 2)
    rules = "".join(f'<rule uuid="n{i}"><descr>d{i}</descr></rule>' for i in range(5))
    out = _diff(_config(), _config(rule_extra=rules))
    assert len(out["sections"]["rules"]["added"]) == 2 and out["sections"]["rules"]["truncated"] is True


def test_the_existing_text_diff_still_works_after_sharing_the_parser():
    out = backup_diff_service.diff(_config(), _config(descr="other text"))
    assert not out["identical"] and SECRET_PW not in "\n".join(out["lines"]) and "other text" in "\n".join(out["lines"])


def test_the_two_header_lines_of_the_text_diff_are_language_neutral_labels():
    """U1: the header said "älter / neuer" in an English page; the labels are fixed ASCII words and the web interface writes them in the language of the page."""
    out = backup_diff_service.diff(_config(), _config(descr="other text"))
    assert out["lines"][:2] == ["--- old", "+++ new"]
