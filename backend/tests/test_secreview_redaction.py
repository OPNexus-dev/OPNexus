"""Security review 2026-11-28, OPX-08: credentials of plugins do not appear in the backup comparison, ordinary settings stay readable.
All values are made up."""
import pytest

from app.services import backup_diff_service, backup_store
from tests.test_backups import _login
from tests.test_rules import _create_host

# name of the field -> (value in the older copy, value in the newer one). None of the names says "password" or "key".
ACME_SECRETS = ["dns_kas_authdata", "dns_netcup_pw", "dns_dp_id", "dns_infoblox_credentials", "dns_namecheap_api", "dns_aws_id", "dns_selfhost_map"]
ACCOUNT_SECRETS = ["eab_hmac"]
ACTION_SECRETS = ["acme_synology_dsm_deviceid", "acme_unifi_keystore"]
UNKNOWN_PLUGIN = {"auth": "Zk3xQ9mLp2Vb7NtR4cYw8HsJ{n}", "credential_blob": "c-{n}",
                  "client_id_value": "3f9a0c7e1b5d8a2c4e6f0b9d7a1c3e5f{n}", "bearer": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtYWRlLXVwIn0.Qm9ndXNTaWduYXR1cmUxMjM0NTY{n}"}
PLAIN = {"dns_service": "dns_cf", "dns_sleep": "120", "dns_cf_email": "admin@example.test", "dns_pdns_url": "https://pdns.example.test/api",
         "dns_nsupdate_server": "ns{n}.example.test", "dns_ovh_endpoint": "ovh-eu{n}"}


def _config(n: int) -> bytes:
    secrets = "".join(f"<{f}>CANARY{f.upper().replace('_', '')}{n}</{f}>" for f in ACME_SECRETS)
    account = "".join(f"<{f}>CANARY{f.upper().replace('_', '')}{n}</{f}>" for f in ACCOUNT_SECRETS)
    action = "".join(f"<{f}>CANARY{f.upper().replace('_', '')}{n}</{f}>" for f in ACTION_SECRETS)
    unknown = "".join(f"<{k}>{v.format(n=n)}</{k}>" for k, v in UNKNOWN_PLUGIN.items())
    plain = "".join(f"<{k}>{v.format(n=n)}</{k}>" for k, v in PLAIN.items())
    return f"""<opnsense><OPNsense>
<AcmeClient>
  <validations><validation uuid="5f0e1d2c-3b4a-4958-8776-655443322110"><name>le-dns{n}</name>{plain}{secrets}</validation></validations>
  <accounts><account><name>le-account{n}</name><eab_kid>kid-{n}</eab_kid>{account}</account></accounts>
  <actions><action><type>acme_synology_dsm{n}</type><acme_synology_dsm_hostname>nas{n}.example.test</acme_synology_dsm_hostname>{action}</action></actions>
</AcmeClient>
<someplugin>{unknown}</someplugin>
<IPsec><local><auth>pubkey{n}</auth></local></IPsec>
<Firewall><rules><rule><descr>AllowRDPToServer201{n}</descr><source_net>AllowedAdminHosts_Office_{n}</source_net>
<categories>0d9f4c1a-7b2e-4c55-9a31-2f8e6b0c4d1{n}</categories></rule></rules></Firewall>
</OPNsense></opnsense>""".encode()


def _secret_values() -> list[str]:
    values = [f"CANARY{f.upper().replace('_', '')}{n}" for f in ACME_SECRETS + ACCOUNT_SECRETS + ACTION_SECRETS for n in (1, 2)]
    return values + [v.format(n=n) for v in UNKNOWN_PLUGIN.values() for n in (1, 2)]


@pytest.mark.asyncio
async def test_a_read_only_account_sees_no_plugin_credentials_in_the_comparison(client):
    host = await _create_host(client, "fw1", "https://fw1.test")
    backup_store.save_snapshot(host["id"], _config(1))
    backup_store.save_snapshot(host["id"], _config(2))
    assert (await client.post("/api/users", json={"username": "diff-reader", "password": "reader-password-1", "role": "read_only"})).status_code == 201
    reader = await _login("diff-reader", "reader-password-1")
    try:
        resp = await reader.get(f"/api/hosts/{host['id']}/backup-diff")
    finally:
        await reader.aclose()
    assert resp.status_code == 200, resp.text
    text = "\n".join(resp.json()["lines"])
    assert [v for v in _secret_values() if v in text] == []
    for name in ACME_SECRETS + ACCOUNT_SECRETS + ACTION_SECRETS:
        assert f"+          <{name}>‹" in text, name          # a changed credential still shows as a change


def test_ordinary_settings_stay_readable():
    text = "\n".join(backup_diff_service.diff(_config(1), _config(2))["lines"])
    for value in ("<name>le-dns2</name>", "<dns_sleep>120</dns_sleep>", "admin@example.test", "https://pdns.example.test/api",
                  "ns2.example.test", "ovh-eu2", "<eab_kid>kid-2</eab_kid>", "nas2.example.test", "<auth>pubkey2</auth>",
                  "AllowRDPToServer2012", "AllowedAdminHosts_Office_2", "0d9f4c1a-7b2e-4c55-9a31-2f8e6b0c4d12", "le-account2"):
        assert value in text, value


@pytest.mark.parametrize("value,generated", [
    ("Zk3xQ9mLp2Vb7NtR4cYw8HsJ1", True),
    ("3f9a0c7e1b5d8a2c4e6f0b9d7a1c3e5f", True),
    ("AllowRDPToServer2019", False),
    ("windowsserver2019backupjobs01", False),
    ("0d9f4c1a-7b2e-4c55-9a31-2f8e6b0c4d11", False),
    ("2001:0db8:85a3:0000:0000:8a2e:0370:7334", False),
    ("Office_Printers_Floor_2_Building_B", False),
    ("123456789:AAHk3xQ9mLp2Vb7NtR4cYw8HsJ", True),                     # id:token (Telegram bot)
    ("wan,Zk3xQ9mLp2Vb7NtR4cYw8HsJ1", True),
    ("00:01:00:01:2a:3b:4c:5d:00:11:22:33:44:55", False),              # DUID
    ("0d9f4c1a-7b2e-4c55-9a31-2f8e6b0c4d11,5f0e1d2c-3b4a-4958-8776-655443322110", False),
    ("https://lists.example.test/v1/drop.txt", False),                 # addresses are masked, not hidden as a whole
    ("a sentence with Zk3xQ9mLp2Vb7NtR4cYw8HsJ inside", False),
])
def test_what_counts_as_a_generated_value(value, generated):
    assert backup_diff_service._looks_generated(value) is generated


def test_credentials_in_an_address_or_a_command_line_are_hidden_and_a_change_still_shows():
    def config(n: int) -> bytes:
        return f"""<opnsense><OPNsense><AcmeClient><actions><action><remote_ssh_command>TOKEN=CANARYcmd{n} /usr/bin/deploy</remote_ssh_command>
<remote_ssh_host>nas.example.test</remote_ssh_host></action></actions></AcmeClient>
<someplugin><server>influx://writer:CANARYinflux{n}@db.example.test:8086/metrics</server><cache>redis://:CANARYredis{n}@db.example.test</cache>
<target address="https://user:CANARYattribute{n}@db.example.test/x"/><plain>ldaps://dc{n}.example.test:636</plain></someplugin></OPNsense></opnsense>""".encode()

    lines = backup_diff_service.diff(config(1), config(2))["lines"]
    text = "\n".join(lines)
    assert "CANARY" not in text
    added = [line for line in lines if line.startswith("+") and not line.startswith("+++")]
    assert len(added) == 5 and "influx://***@db.example.test:8086/metrics ‹" in text and "ldaps://dc2.example.test:636" in text
