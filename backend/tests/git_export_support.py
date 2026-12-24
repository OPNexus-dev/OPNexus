"""Synthetic configurations with embedded secrets for the Git export tests (1.47, A-11). Every value is invented; no real address."""
import base64
import re
import subprocess
from pathlib import Path

PRIVATE_KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDinventedkeybody0123456789"
PEM_KEY = f"-----BEGIN PRIVATE KEY-----\n{PRIVATE_KEY_BODY}\nQWERTYUIOPASDFGHJKLZXCVBNM1234567890abcdefgh\n-----END PRIVATE KEY-----"
SSH_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwinvented\n-----END OPENSSH PRIVATE KEY-----"
BCRYPT = "$2y$10$ABCDEFGHIJKLMNOPQRSTUuabcdefghijklmnopqrstuvwxyz01234"
SHA512 = "$6$saltsalt$" + "A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvWxYz./" * 2 + "abcdefghijklm"[:10]
API_KEY = "APIKEYVALUE0123456789abcdefghijklmnopqrstuvwxyz"
API_SECRET = "APISECRETVALUEzyxwvutsrqponmlkjihgfedcba9876543210"
OTP_SEED = "JBSWY3DPEHPK3PXPINVENTED"
SNMP_COMMUNITY = "n0t-public-community"
WG_PRIVATE = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
IPSEC_PSK = "ipsec-pre-shared-value-42"
MAIL_PASSWORD = "mail-Passw0rd-invented"
CERT_PRIV_B64 = base64.b64encode(PEM_KEY.encode()).decode()
GIT_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
AUTHORIZED_KEY = base64.b64encode(b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIinventedpublickeydata fw@example.test").decode()

# Every string that must not appear in any commit of the repository.
SECRET_VALUES = [BCRYPT, SHA512, PRIVATE_KEY_BODY, "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwinvented", API_KEY, API_SECRET, OTP_SEED,
                 SNMP_COMMUNITY, WG_PRIVATE, IPSEC_PSK, MAIL_PASSWORD, CERT_PRIV_B64, CERT_PRIV_B64[:60], GIT_TOKEN, AUTHORIZED_KEY]


def config(*, rule_descr="allow web", hostname="fw1", persisted_at="1700000000", extra_secret="", revision_time="1700000000") -> bytes:
    """A configuration with every kind of secret in the places OPNsense keeps them."""
    xml = f"""<?xml version="1.0"?>
<opnsense version="26.7">
  <revision><username>root@192.0.2.9</username><time>{revision_time}</time><description>edit</description></revision>
  <system>
    <hostname>{hostname}</hostname>
    <domain>example.test</domain>
    <user>
      <name>root</name>
      <password>{BCRYPT}</password>
      <otp_seed>{OTP_SEED}</otp_seed>
      <authorizedkeys>{AUTHORIZED_KEY}</authorizedkeys>
      <priv>page-all</priv>
      <apikeys><item><key>{API_KEY}</key><secret>{API_SECRET}</secret></item></apikeys>
    </user>
    <user>
      <name>ops</name>
      <password>{SHA512}</password>
      <sshprivate note="{SSH_KEY}"/>
    </user>
    <ssh><group>admins</group><privatekey>{SSH_KEY}</privatekey></ssh>
  </system>
  <cert><refid>c1</refid><descr>web</descr><crt>{base64.b64encode(b"-----BEGIN CERTIFICATE-----public-----END CERTIFICATE-----" * 3).decode()}</crt><prv>{CERT_PRIV_B64}</prv></cert>
  <snmpd><rocommunity>{SNMP_COMMUNITY}</rocommunity><syslocation>rack 1</syslocation></snmpd>
  <ipsec><phase1><ikeid>1</ikeid><pre-shared-key>{IPSEC_PSK}</pre-shared-key></phase1></ipsec>
  <notifications><smtp><server>192.0.2.25</server><username>alerts</username><password>{MAIL_PASSWORD}</password></smtp></notifications>
  <OPNsense>
    <wireguard><client><servers><server uuid="11111111-2222-3333-4444-555555555555" persisted_at="{persisted_at}"><name>wg0</name><privkey>{WG_PRIVATE}</privkey><pubkey>pub</pubkey></server></servers></client></wireguard>
    <Firewall><Filter><rules><rule uuid="aaaaaaaa-0000-0000-0000-000000000001"><descr>{rule_descr}</descr><action>pass</action></rule></rules></Filter></Firewall>
    <Syslog><destinations><destination uuid="bbbbbbbb-0000-0000-0000-000000000001"><hostname>198.51.100.7</hostname><token>{GIT_TOKEN}</token></destination></destinations></Syslog>
  </OPNsense>
  <filter><rule><type>pass</type><interface>lan</interface><descr>{rule_descr}</descr><source><any/></source></rule></filter>
  <interfaces><lan><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>
  {extra_secret}
</opnsense>"""
    return xml.encode()


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


def everything_ever_committed(repo: Path) -> str:
    """Every commit message, every patch and every file of every commit (all branches): what a reader of the repository can see."""
    out = [git(repo, "log", "--all", "-p", "--format=fuller", "--no-color")]
    for commit in git(repo, "rev-list", "--all").split():
        out.append(git(repo, "ls-tree", "-r", "--name-only", commit))
        for name in git(repo, "ls-tree", "-r", "--name-only", commit).splitlines():
            out.append(git(repo, "show", f"{commit}:{name}"))
    return "\n".join(out)


def leaked(text: str) -> list[str]:
    hits = [value for value in SECRET_VALUES if value in text]
    # also the private key wrapped in base64 on its own (a leaked certificate key stays a leak when it is only encoded)
    for blob in re.findall(r"[A-Za-z0-9+/=]{40,}", text):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        except ValueError:
            continue
        if b"PRIVATE KEY" in decoded:
            hits.append("base64:" + blob[:12])
    return hits
