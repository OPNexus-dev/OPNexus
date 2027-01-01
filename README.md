# OPNexus

**All your OPNsense firewalls. One console.**
Central management for multiple [OPNsense](https://opnsense.org) firewalls: rules, aliases, NAT, VPN, certificates, logs and updates — rolled out through the OPNsense API with preview and confirmation; rules, aliases and NAT are rolled back automatically when nobody confirms.

[Website](https://opnexus.dev) · [Changelog](CHANGELOG.md) · [Handbook](docs/HANDBOOK.md) · [Deutsch](README.de.md)

![Central firewall rules](docs/screenshots/readme-rules-en.webp)

> **Status:** `1.48.0` is the current stable release. It has been developed and tested against real OPNsense instances; a clean install from the release bundle, updates and rollbacks have been verified end to end. Please report rough edges.

## What it does

- **Fleet & high availability** — live status of all hosts, CARP roles side by side, event history, alerts for split-brain or a missing MASTER, maintenance mode with an optional auto-revert timer.
- **Rules, aliases & NAT** — maintained centrally, rolled out to single hosts or device groups; port forward, 1:1 and outbound NAT with drift detection between cluster nodes.
- **Changes with a way back** — rules, aliases, NAT, categories, firewall accounts, IDS/IPS profiles and fleet-wide tunables go *preview → deploy → confirm*; without your confirmation inside the time window OPNexus rolls them back. VPN, certificates and most network changes have no automatic rollback ([limits](docs/HANDBOOK.md)).
- **Hierarchical policies** — pre/post rulebases with inheritance across group trees.
- **VPN** — IPsec site-to-site, OpenVPN and WireGuard, defined once and rolled out.
- **Network** — interfaces, VLANs, virtual IPs, gateways, routes, LAGG/bridge/GRE, DNS and DHCP per firewall, plus tunables, cron, syslog, snapshots and diagnostics (ping, traceroute, port check, DNS), a comparison of cluster nodes, with a diff preview, a backup before every change and a guard against cutting your own connection; rules, aliases and NAT rules created by hand on a firewall can be adopted.
- **Certificates** — trust store for all firewalls and ACME / Let's Encrypt issuance.
- **Alerts** — gateway/WAN outage (down, packet loss, latency), disk/memory/swap/CPU thresholds and stopped services, debounced over several measurements so spikes and flapping links stay quiet; delivered by email, webhook, ntfy, Gotify, Telegram, Microsoft Teams or Matrix, all switchable per event.
- **Firewall interface through OPNexus** — open a firewall's own web interface in a separate browser tab through OPNexus, even behind NAT; admins only, one-time ticket, isolated origin, time limits and audit (off by default).
- **Logs & audit** — central log search with correlation, dashboards and an audit trail of changes and roll-outs.
- **Update center & rollouts** — firmware updates for the fleet, aware of HA order and maintenance mode; rollouts in waves (canary → pilot → prod) with recurring maintenance windows, a health gate between the waves (including optional reachability probes run from the firewall) and an automatic stop on anything unusual. Before every update OPNexus creates a ZFS boot environment as a rollback point, and a guided "back to previous firmware" restores it.
- **Configuration as code** — export rules, aliases, NAT, groups, the policy hierarchy and site variables as one YAML file for Git and review, and import it again: a plan first (new / changed / removed / blocked), then a one-transaction apply that only changes OPNexus' drafts (never a firewall). `opnexus export` / `opnexus apply --dry-run` for the console and CI.
- **Setup assistant** — a guided first run after installation: your own password, two-factor, and connecting the first firewall.
- **Self-update** — OPNexus can update itself from its web interface, with progress and automatic rollback (opt-in).
- **Automation** — personal API tokens (read / deploy / admin), Prometheus metrics, a read-only MCP endpoint for AI assistants and an OpenAPI schema.
- **Security posture** — a 0–100 score per firewall from hardening and rule-hygiene checks (open WAN rules, weak SSH/SNMP, shadowed rules, stale backups …), read-only.
- **Rule analysis** — "Which rule matches?" for a source, destination, protocol and port: the deciding rule per firewall (or fleet/group) with an honest confidence (sure / probable / unknown) and a rule-by-rule trace, read-only. A cleanup list names unused, shadowed, duplicate and long-disabled rules (each with its confidence); an administrator can switch selected rules off (preview, then roll-out with an automatic revert unless confirmed), delete them later and restore them from a backup of their content. Every rule has a change history, including changes made outside OPNexus.
- **Backups & recovery** — scheduled config backups with retention, an encrypted offsite copy to S3-compatible storage, a redacted change view between backups, and a full encrypted backup/restore of OPNexus itself (`opnexus backup --full`).
- **Single sign-on** — sign in with your identity provider (OIDC); roles come from its groups at every login.
- **Access** — HTTPS with pinned firewall certificates, optional two-factor sign-in, roles (admin / operator / read-only), keyboard operation, dark mode, German and English UI.

![Cluster view](docs/screenshots/readme-cluster-en.webp)

All screenshots show fictitious sample data.

## Guides

- [Manage OPNsense firewalls centrally](https://opnexus.dev/en/manage-opnsense-centrally/) – when central management pays off and how it works
- [Manage OPNsense HA clusters with CARP](https://opnexus.dev/en/opnsense-ha-cluster-carp/) – roles, alerts, ordered updates, comparing both nodes
- [Roll out OPNsense rules safely](https://opnexus.dev/en/roll-out-opnsense-rules-safely/) – preview, confirmation window and automatic rollback
- [The `opnexus` command-line tool](https://opnexus.dev/en/docs/cli/) – update, roll back and back up an installation

## Quick start

Requires Docker with the Compose plugin (on Debian 13: `apt install docker.io docker-compose`). The recommended way is the **release bundle** with ready-made, signed images – nothing is built on your machine:

```bash
curl -LO https://github.com/OPNexus-dev/OPNexus/releases/latest/download/opnexus.tar.gz
tar xzf opnexus.tar.gz && cd opnexus-*
./opnexus init
```

`init` creates the `.env` with your own database password, asks which IP address or name you will open OPNexus with, starts it and shows the address, the certificate fingerprint and the admin password. Open the address shown and sign in as `admin`. To change the address later: `./opnexus address <ip-or-name>`. With `init` the manual step below is not needed.

**To open it from another machine,** tell the proxy the server's address first (replace `192.168.1.50` with yours). By default it only answers for `localhost`, and a request by IP gets an empty page:

```bash
sed -i 's|^OPNEXUS_SITES=.*|OPNEXUS_SITES=192.168.1.50|; s|^OPNEXUS_DEFAULT_SNI=.*|OPNEXUS_DEFAULT_SNI=192.168.1.50|; s|^FRONTEND_ORIGIN=.*|FRONTEND_ORIGIN=https://192.168.1.50|; s|^COOKIE_SECURE=.*|COOKIE_SECURE=true|; s|^TRUST_PROXY_HEADERS=.*|TRUST_PROXY_HEADERS=true|' .env && docker compose up -d
```

Then open `https://192.168.1.50`. The browser warns once about OPNexus' own certificate authority – the [handbook](docs/HANDBOOK.md#network-access-and-tls) shows how to trust it and how to set addresses for access from other machines.

`POSTGRES_PASSWORD` only takes effect on the **very first start** with an empty database volume. If you start again later with a different password, the backend and the backup service restart in a loop and the log says so – either put the original password back or, for an installation without data, remove the old volumes with `docker compose down -v` (this deletes the database).

Without `ADMIN_PASSWORD` in `.env` a random admin password is generated on first start and printed **once** in the backend log. Lost it, or never saw it? `./opnexus password` sets a new random one and prints it (`scripts/opnexus password` in a repo checkout).

After the first sign-in a short **setup assistant** opens on its own: set your own password, optionally enable two-factor sign-in, connect your first firewall (including how to create the API key in OPNsense). You can skip it and reopen it any time under System › Setup.

**Windows and macOS:** run it in Docker Desktop – see the installation guides for [Windows](https://opnexus.dev/en/docs/windows/) and [macOS](https://opnexus.dev/en/docs/macos/). OPNexus is developed and tested on Linux; for permanent operation a Linux server or VM is the better choice.

**Updating:** `./opnexus update` and `./opnexus rollback` (pull first, database backup before migrations, automatic rollback if the services do not become healthy). The images (amd64 and arm64) are signed with [cosign](https://github.com/sigstore/cosign) and published to the GitHub Container Registry (`ghcr.io/opnexus-dev`); the same images (identical digests and signatures) are also available as `git.opnexus.dev/opnexus`, and existing installations that use that registry keep working unchanged.

**Updating from the web interface** is available as an opt-in: set `COMPOSE_PROFILES=updater` in `.env` and an administrator can update (and roll back) under *Settings › Update OPNexus*. It runs as a separate small container that is the only one with Docker access — see the [handbook](docs/HANDBOOK.md#one-click-updates-optional) for the security model.

### Build from source

Only needed for development or if you want to build the images yourself (needs several GB of free RAM for the frontend build):

```bash
git clone https://git.opnexus.dev/opnexus/opnexus.git && cd opnexus
install -m 600 .env.example .env
sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" .env
docker compose up -d --build
scripts/opnexus password
```

The UI is then available at `http://localhost:3100`.

## Privacy

OPNexus is self-hosted and has no telemetry. OPNexus puts no agent on your firewalls. Two functions need a plugin there: ACME certificates (`os-acme-client`) and Guarded Change, an optional beta that is off by default (`os-guarded-change-alpha`, which you install yourself). The product sends nothing home. It only connects to your firewalls and to targets you configure yourself, such as notification channels, an external heartbeat monitor, backup and audit targets or a single sign-on provider. When you update, `opnexus update` pulls the images from the registry. The optional new-version notice (switch under Settings › Update OPNexus, or `UPDATE_CHECK_URL` in the `.env`) is **off** unless you turn it on. When on, it makes one plain `GET` at most once every 12 hours by default (the interval is a setting; after an error it waits at least 15 minutes before it tries again) with the user agent `OPNexus/<version>`, with no instance or user data.

This is about the product. The website opnexus.dev measures its reach with Cloudflare Web Analytics, without cookies; see its [privacy statement](https://opnexus.dev/datenschutz).

## License

OPNexus is free and open source software under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). You may download, read, modify, use and resell it — including inside a company for its own firewalls, and as a service provider for your customers' firewalls. If you distribute a modified version, or let others use one over a network (for example as a hosted service), you must offer them the source of your changes under the same license. Using it unmodified, or modified only for your own staff, creates no such duty. The license text is authoritative.

Versions up to and including 1.45.x were published under the PolyForm Shield License 1.0.0; copies you already have stay under the terms you received them with. Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and the [CLA](CLA.md). If the AGPL does not fit your use, write to **hello@opnexus.dev** about other licensing terms.

## Security

Please report vulnerabilities privately to **security@opnexus.dev**, see [SECURITY.md](SECURITY.md).

---

OPNexus is an independent project and is not affiliated with Deciso B.V. or the OPNsense® project. OPNsense® is a trademark of Deciso B.V.
