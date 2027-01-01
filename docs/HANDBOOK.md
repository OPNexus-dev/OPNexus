# OPNexus – Handbook

OPNexus manages several [OPNsense](https://opnsense.org) firewalls in one place: rules, aliases, NAT, VPN, certificates, network, logs and updates. All
changes go through the OPNsense API and follow the same flow: **preview,
roll out, confirm**. If the confirmation does not arrive, OPNexus restores the
previous state.

This handbook is for everyone who installs and operates OPNexus.
A short version is in the [README](../README.md), the changes per version in the
[changelog](../CHANGELOG.md). A German edition is available as [HANDBUCH.md](HANDBUCH.md); the English handbook is the reference.

**What runs where.** OPNexus puts no agent on the firewalls: it uses the OPNsense API that every firewall already has. Two functions need a plugin on the firewall: issuing ACME certificates (`os-acme-client`) and [Guarded Change](#guarded-change-beta), an optional beta that is off until you switch it on (`os-guarded-change-alpha`). Firewalls without a public address (behind NAT, CGNAT, a mobile router) dial in to OPNexus through a WireGuard tunnel, the [management tunnel](#firewalls-behind-nat-management-tunnel). No inbound port is needed at the firewall, it dials out over WireGuard. One UDP port at the OPNexus server has to be reachable. You set the tunnel up on each firewall yourself, in five steps.

## Contents

1. [Getting started](#getting-started)
2. [Network access and TLS](#network-access-and-tls)
3. [Configuration (`.env`)](#configuration-env)
4. [Users, roles and login](#users-roles-and-login)
5. [Connecting firewalls](#connecting-firewalls)
6. [Rolling out rules safely](#rolling-out-rules-safely)
7. [Device groups and hierarchical policies](#device-groups-and-hierarchical-policies)
8. [Aliases and NAT](#aliases-and-nat)
9. [Network and host system](#network-and-host-system)
10. [VPN: IPsec, OpenVPN, WireGuard](#vpn-ipsec-openvpn-wireguard)
11. [Certificates and ACME](#certificates-and-acme)
12. [HA clusters and CARP](#ha-clusters-and-carp)
13. [Guarded Change (beta)](#guarded-change-beta)
14. [Maintenance and firewall updates](#maintenance-and-firewall-updates)
15. [Monitoring: dashboard, logs, audit, notifications](#monitoring-dashboard-logs-audit-notifications)
16. [Automation: API tokens, Prometheus, AI assistants](#automation-api-tokens-prometheus-ai-assistants)
17. [Operating OPNexus](#operating-opnexus)
18. [Security](#security)
19. [Troubleshooting](#troubleshooting)
20. [Limits](#limits)
21. [Usage, language, accessibility](#usage-language-accessibility)
22. [License and privacy](#license-and-privacy)

---

## Getting started

### Requirements

What you need before installing: a server with Docker, network access from it to your firewalls, and an API key per firewall.

**On the server that runs OPNexus**

| What | Details |
|---|---|
| Operating system | Linux is the tested platform. Windows (Docker Desktop with WSL 2) and macOS work too, see [Installation on Windows and macOS](#installation-on-windows-and-macos). Guides for Portainer, a Synology NAS and a Raspberry Pi (arm64) are in [Installation with Portainer, on a Synology NAS and on a Raspberry Pi](#installation-with-portainer-on-a-synology-nas-and-on-a-raspberry-pi); they were not checked on real hardware |
| Software | **Docker** and the **Compose plugin** (`docker compose`, version 2). OPNexus runs as a Compose stack: database, backend, frontend and TLS proxy |
| Memory | A running instance with a few firewalls uses roughly **0.5 GB** of RAM when idle (measured on a test instance). Building the images yourself from source needs several GB more, so use the release bundle on small machines |
| Disk | About **1 GB** for the signed release images, plus the database and the backups, which grow with the number of firewalls and the retention you choose |
| Network | Outgoing HTTPS to every managed firewall. Incoming: **443** (web interface) and **80** (redirects to 443). Optional: **51820/udp** for firewalls behind NAT (see [Firewalls behind NAT](#firewalls-behind-nat-management-tunnel)), **8445** only between the nodes of an OPNexus high-availability pair |
| Browser | A current browser with JavaScript enabled |

**On the firewalls**

- **OPNsense** with the web interface reachable over HTTPS from the OPNexus server. OPNexus uses the REST API of the OPNsense core; nothing needs to be installed on
  the firewalls. Only ACME issuance needs the `os-acme-client` plugin there, and the optional [Guarded Change](#guarded-change-beta) (beta) the plugin `os-guarded-change-alpha`. OPNexus is developed and tested against the OPNsense 26.x series. Some features need a newer version and say so on their page; for example, changing interface IP addresses through the API needs OPNsense 26.7.6.
- One **API key** per firewall (see [Connecting firewalls](#connecting-firewalls)).

Ready to start? Continue with the [Quick start](#quick-start-from-zero-to-the-first-rule).

### Quick start: from zero to the first rule

This path takes you from an empty server to a rule that is live on a firewall, in about half an hour. Each step names what you should see.

1. **Install.** Follow [Installation from the release bundle](#installation-from-the-release-bundle): `./opnexus init` asks for the address, starts OPNexus and waits until everything is ready (the first start can take a few minutes).
2. **Note the address and the admin password.** `init` shows both at the end. The password appears **once**; `./opnexus password` sets a new one.
3. **Sign in.** Open the address shown. The browser warns about the certificate until you have imported the internal CA; that is expected. After signing in, the **setup assistant** opens (see [The setup assistant](#the-setup-assistant)).
4. **Create an API key on the firewall.** In OPNsense under **System › Access › Users**, create a dedicated user and click the plus under **API keys**; the browser downloads a file with the key and the secret. Give the user the privileges it needs (simplest: the group `admin`). [Creating an API key in OPNsense](#creating-an-api-key-in-opnsense) shows the steps and which privileges the user needs.
5. **Connect the firewall.** In the assistant (or under **Fleet › Firewalls**), enter name, address, key and secret, click **Fetch certificate** and confirm the fingerprint. You should see the firewall **online** right after saving. If it says offline, the message names the reason (see [Adding a host](#adding-a-host)).
6. **Create a rule.** Under **Policy › Rules**, click **New rule**, fill in interface, action, source, destination and port, and choose the firewall as target. Save as draft; no firewall is touched yet.
7. **Review and roll out.** Click **Review & roll out**. The preview shows the new rule per firewall as a field comparison. Click roll out. The rule is now active on the firewall, **on probation**.
8. **Confirm.** Within 180 seconds, click **Confirm**. The rule shows the state *Rolled out*. If you do nothing, OPNexus removes the rule again by itself: this is the safety net that keeps a wrong rule from locking you out.

**Next steps**

- Group firewalls and share rules across them: [Device groups](#device-groups).
- Let colleagues in with limited rights: [Users, roles and login](#users-roles-and-login).
- Be told when something is wrong: [Notifications](#notifications).
- Set up backups and updates: [Firewall backups](#configuration-backups-of-the-firewalls) and [Update Center](#update-center).

### Concepts and terms

A few ideas explain most of OPNexus. Read this page once; the rest of the documentation builds on it.

**Central and local.** Firewall rules, aliases and NAT entries can be maintained **centrally** in OPNexus and rolled out to many firewalls. Things that exist only on one firewall stay **local** to it (for example rules created in the firewall's own interface). You can adopt local objects into OPNexus ([Adopting hand-made rules](#adopting-hand-made-rules)) or leave them alone.

**Targets.** A central object is rolled out to its **targets**: individual firewalls, a [device group](#device-groups), or both.

**The safe path of a change.** Nothing reaches a firewall by accident:

1. **Draft:** you edit; no firewall is touched.
2. **Preview:** OPNexus shows, per firewall, what would change.
3. **Roll out:** OPNexus writes the change and applies it. It is now **on probation**.
4. **Confirm:** you confirm within the window (default 180 seconds), and the change becomes permanent.
5. **Automatic revert:** without confirmation, OPNexus puts the previous state back by itself.

Details and the exceptions are on [The flow](#the-flow).

**Drift.** The difference between what OPNexus last rolled out and what is actually on the firewall, typically because someone changed it by hand. The [live view](#live-view-and-drift) shows it; OPNexus never overwrites it silently.

**Cluster and high availability.** Two different things share the word:

- A **cluster** (CARP) is a pair of *firewalls* that take over from each other. OPNexus groups the nodes by cluster name and compares them: [HA clusters and CARP](#ha-clusters-and-carp).
- **OPNexus high availability** (warm standby) is about OPNexus *itself*: a second OPNexus instance that takes over if the first one fails: [High availability (warm standby)](#high-availability-warm-standby).

**Who may do what.** Every user has a **role**, and a role is a set of **permissions**. Three roles are built in (`admin`, `operator`, `read_only`); you can define your own. API tokens carry the rights of their user, optionally narrowed by a scope. See [Users, roles and login](#users-roles-and-login).

**Words used in this documentation**

| Term | Meaning |
|---|---|
| **Firewall**, **host** | A managed OPNsense firewall. The interface and the API say *host* in places; both mean the same thing |
| **Roll out** | Write a change to firewalls. This guide and the interface use only this word; the buttons are *Review & roll out* and *Roll out now* |
| **Probation** | The state between rolling out and confirming. A change on probation is live but will be reverted if you do not confirm |
| **Revert**, **roll back** | Undo a change. OPNexus reverts automatically after an unconfirmed roll-out; a *rollback* in the maintenance chapters means returning to an earlier firmware or configuration |
| **Preview** | The field-by-field comparison before rolling out. It is based on what OPNexus last saved, not on a live query (the live view does that) |
| **Adopt** | Take over an existing firewall object into central management |
| **Node** | One firewall of an HA pair, or one OPNexus instance of an OPNexus HA pair |
| **Scope** | The limit of an API token (for example read-only) |

### Installation from the release bundle

This is the recommended way, on Linux, macOS and Windows (WSL). The bundle
(`opnexus-<version>.tar.gz` on the release page; the same file is also published as `opnexus.tar.gz`, which the link below always points to the newest release) contains a ready-made Compose file with the
signed release images (default registry: `ghcr.io/opnexus-dev`), a template for the
`.env`, the `opnexus` tool and a short guide (`INSTALL.txt`). Nothing is built on your machine;
`docker compose up -d` pulls the images itself the first time.

```bash
curl -LO https://github.com/OPNexus-dev/OPNexus/releases/latest/download/opnexus.tar.gz
tar xzf opnexus.tar.gz && cd opnexus-*
./opnexus init
```

`opnexus init` (since 1.48) does the rest:

- creates the `.env` (readable only by you) and generates your own database password,
- asks for the IP address or name you will open OPNexus with and suggests the server's IP address,
- starts OPNexus and waits until everything is ready,
- shows the address, the fingerprint of the certificate authority and the admin password.

Open the address shown; the setup assistant guides you through the first steps. The browser warns about the certificate once, see
[Network access and TLS](#network-access-and-tls).

You can give the address directly, for example `./opnexus init 192.168.1.50` or `./opnexus init opnexus.lan 192.168.1.50`. With `--yes` the
suggested address is used without asking, `--no-start` only writes the `.env`. Running `init` again keeps the password and the address you have.

**Changing the address later:**

```bash
./opnexus address                  # show
./opnexus address 192.168.1.50     # set (more than one is possible; "localhost" = this machine only)
```

It sets `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI`, `FRONTEND_ORIGIN` and `COOKIE_SECURE`, and `TRUST_PROXY_HEADERS` only if backend and frontend can be
reached through the bundled proxy alone. If OPNexus does not answer at the new address inside the server, the previous settings are restored.

**By hand** (for example on Windows without WSL): copy `.env.example` to `.env`, enter your own `POSTGRES_PASSWORD`, set the values under
[Network access and TLS](#network-access-and-tls) for access from other machines (by default the proxy only answers for `localhost`; a request
by IP gets an empty page) and run `docker compose up -d`. The admin password is shown by `./opnexus password`. All settings are described under
[Configuration (`.env`)](#configuration-env).

> [!NOTE]
> **Good to know**
>
> - `POSTGRES_PASSWORD` (likewise `POSTGRES_DB` and `POSTGRES_USER`) applies **only on the very first start** with an empty
>   database volume. The volume keeps its password. If the password in the `.env` changes later, the database
>   rejects the backend, and backend and `postgres-backup` restart in a loop (the backend log names the reason). Either put the
>   original password back or, if there is no data yet, remove the volumes with `docker compose down -v`
>   (**deletes the database and all credentials**).
> - The Compose project name is always `opnexus`, **no matter which folder** you install in. A second folder (for example a freshly
>   unpacked bundle next to the old one) therefore uses the same containers and volumes. For a truly separate second instance
>   see [Second instance on the same machine](#second-instance-on-the-same-machine).
> - The first start creates the database schema; on slow machines (Raspberry Pi, small VM) this can take several minutes.
>   `docker compose ps` shows "starting" until the backend is healthy.

### Installation from source

Only for development or if you want to build the images yourself. Building the frontend needs several GB of free
memory and takes long on small machines.

```bash
git clone https://git.opnexus.dev/opnexus/opnexus.git && cd opnexus
install -m 600 .env.example .env
sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" .env
docker compose up -d --build
scripts/opnexus password
```

Interface: `http://localhost:3100`. You can also use the ready-made images from a checkout: in
the `.env` set `OPNEXUS_IMAGE_REPO=ghcr.io/opnexus-dev` and `OPNEXUS_VERSION=<version>`,
then `docker compose pull && docker compose up -d --no-build`.

### Installation on Windows and macOS

On Windows and macOS the same stack runs in **Docker Desktop** (Windows with WSL 2): install Docker Desktop,
unpack the release bundle, create the `.env` (enter `POSTGRES_PASSWORD` and `ADMIN_PASSWORD`)
and run `docker compose up -d`; the interface opens at
`https://localhost`. The detailed guides with certificate import, access from the network
(Windows firewall), updates and troubleshooting are on the website:
<https://opnexus.dev/en/docs/windows/> and <https://opnexus.dev/en/docs/macos/>. OPNexus is developed and tested on Linux; for
permanent operation a Linux server or a Linux VM is better, because Docker Desktop only starts after
login and pauses when the machine sleeps.

### Installation with Portainer, on a Synology NAS and on a Raspberry Pi

The stack is the same on every platform: the services `postgres`, `postgres-backup`, `backend`, `frontend` and `proxy` (plus the optional profiles `updater`, `overlay`, `gui` and `ha`) from the `docker-compose.yml` of the release bundle. The signed images exist for **amd64 and arm64**; Docker picks the right one by itself. Only the `proxy` listens on the network (443 and 80 by default); `backend` and `frontend` are bound to the loopback of the host (8100 and 3100, `BACKEND_PORT` and `FRONTEND_PORT` change them); the database, the secrets and the Caddy data live in named Docker volumes.

> [!NOTE]
> **Not checked on real hardware.** The three paths below were written from the Compose file, the `.env` and the Linux guide. They were **not** run on a Portainer instance, on a Synology NAS or on a Raspberry Pi. What follows says where a step rests on an assumption. If you try one, feedback is welcome.

#### Portainer

There are two ways. Pick the first if you want the `opnexus` tool (updates with a way back, full backup).

1. **Install as in [Installation from the release bundle](#installation-from-the-release-bundle) on the Docker host and use Portainer only to look.** Portainer lists the containers; a project that was started outside Portainer typically cannot be edited there, which is fine. Updates, backup and rollback stay `./opnexus update`, `backup` and `rollback`.
2. **Deploy the Compose file as a Portainer stack:**
   1. Unpack the release bundle on any machine and open its `docker-compose.yml`. Use this file and not the one from the source repository: only the bundle's file has the registry and the version baked in as defaults.
   2. In Portainer: **Stacks › Add stack**, name **`opnexus`** (the name of the stack becomes the Compose project name and with it the names of the volumes; `opnexus` is what a normal installation uses), build method **Web editor**, paste the file.
   3. Under **Environment variables** (advanced mode takes `NAME=…` lines) set at least `POSTGRES_PASSWORD` (required, for example the output of `openssl rand -hex 24`). Without a value the stack refuses to start. Set `ADMIN_PASSWORD` (12 or more characters are recommended; a shorter one is accepted, with a warning in the log of the `backend` container) or leave it empty and read the generated password in that log (**Containers › backend › Logs**). A stack has no `.env` file: wherever this guide says "in `.env`", set the variable here, in the stack's environment variables. To reach OPNexus from other machines also set `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI`, `FRONTEND_ORIGIN`, `COOKIE_SECURE=true` and `TRUST_PROXY_HEADERS=true` (values and meaning: [Network access and TLS](#network-access-and-tls)). Pin the version with `OPNEXUS_VERSION=<version>`.
   4. **Deploy the stack.** The first start takes several minutes (it creates the database schema); the stack is ready when `backend` and `frontend` show *healthy*. Open `https://<address>`; the [setup assistant](#the-setup-assistant) opens after the first sign-in.
   5. The certificate warning: import the root CA as described in [Network access and TLS](#network-access-and-tls). To compare the fingerprint, open the **Console** of the `proxy` container in Portainer and run `cat /data/caddy/pki/authorities/local/root.crt`.
   
   **Ports.** Portainer itself uses 9443 (and 8000 for its edge agent), not 80 or 443. OPNexus itself also holds 8100 (backend) and 3100 (frontend) on the loopback address; if they are taken (“port is already allocated”), set `BACKEND_PORT` and `FRONTEND_PORT` as variables of the stack. The optional remote GUI access (profile `gui`) would use 9441 to 9444 and therefore needs another range if Portainer sits on 9443 (`GUI_PORTS`, see [Firewall interface through OPNexus](#firewall-interface-through-opnexus)).

   **What is different in a Portainer stack.** The `opnexus` tool works in a folder with `docker-compose.yml` and `.env`; a stack has no such folder, so `opnexus update`, `rollback` and `backup --full` are **not available** to it, and neither is the one-click update (the `updater` service mounts the project folder and the Docker socket; do not set `COMPOSE_PROFILES=updater` in a stack). The nightly database dump of `postgres-backup` and the dump before every schema migration (last 5 kept) still run. To update: in **Stacks › opnexus › Editor** set `OPNEXUS_VERSION` to the new version, replace the Compose file with the one from the new bundle if the release notes ask for it, and deploy again with the option to re-pull the images switched on. To go back after a migration, put the old version back **and** restore the dump from before the update ([Backup and restore](#backup-and-restore)): an older image may not run on a newer database schema. Secrets (firewall credentials, keys) are not in the dump; with a stack there is no full backup, so back up the Docker volumes yourself or choose way 1.

   **Forgotten admin password in a stack.** `./opnexus password` does not exist there. Open **Containers › backend › Console** in Portainer (command `/bin/sh`) and run `python -m app.reset_password` (add the user name if the admin account is not the only one: `python -m app.reset_password <user>`). It prints a new random password once and ends all sessions of the account; this is what `./opnexus password` runs in a normal installation.

#### Synology NAS (Container Manager)

You need DSM 7.2 or newer with the **Container Manager** package (offered in the Package Center only on models that support it), a 64-bit CPU (x86-64 or arm64; a 32-bit ARM model cannot run the images) and, as an estimate, 2 GB of RAM or more in total: an idle instance used about 0.5 GB on a test machine, and DSM and your other packages come on top. About 1 GB of disk is needed for the images, plus the data.

1. **Prepare a folder.** In **Control Panel › Shared Folder** create a shared folder `docker` (or use one you have) and a folder `opnexus` in it. Upload `opnexus.tar.gz` from the release page with File Station.
2. **Unpack and create the `.env`.** Enable SSH (**Control Panel › Terminal & SNMP**), sign in and run (the commands are those of the Linux guide; if one of the DSM tools behaves differently, create the `.env` by hand from `.env.example`, entering `POSTGRES_PASSWORD`):

   ```bash
   cd /volume1/docker/opnexus          # the folder from step 1
   sudo tar xzf opnexus.tar.gz && cd opnexus-*
   sudo install -m 600 .env.example .env
   sudo sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" .env
   ```
3. **Ports.** The proxy wants 80 and 443. On a NAS DSM itself or **Web Station** or the reverse proxy often hold them (look under **Control Panel › Login Portal** and in Web Station). If they are taken, the project fails to start with a message that the port is already allocated (the same goes for 8100 and 3100 on the loopback: change `BACKEND_PORT` and `FRONTEND_PORT` if something else uses them). Then add to the `.env` `PROXY_HTTPS_PORT=8443` and `PROXY_HTTP_PORT=8080` (or other free ports) and set `FRONTEND_ORIGIN=https://<nas-address>:8443`. You open `https://<nas-address>:8443`; the redirect from the HTTP port leads to the address without a port, so use the HTTPS address with its port directly. If you use the DSM firewall, allow the HTTPS port. For access from other machines set `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI`, `COOKIE_SECURE=true` and `TRUST_PROXY_HEADERS=true` too ([Network access and TLS](#network-access-and-tls)).
4. **Create the project.** In **Container Manager › Project › Create**: name **`opnexus`**, path the folder with `docker-compose.yml` and `.env` (`/docker/opnexus/opnexus-<version>`), use the existing `docker-compose.yml` and skip the Web Station step. Container Manager reads the `.env` next to the file (assumption: not checked). The first start takes several minutes.
5. **Open** `https://<nas-address>` (with the port from step 3 if you changed it). The password is in the log of the `backend` container if `ADMIN_PASSWORD` was empty; then the [setup assistant](#the-setup-assistant) follows.

**Volumes and permissions.** The Compose file uses named Docker volumes, which Container Manager keeps in its own storage; they need no folder permissions. Do not replace them by bind mounts of shared folders: PostgreSQL has to own its data directory and ACLs of a shared folder can get in the way (not tried). A dump or a full backup inside Docker storage does not protect you from losing the NAS: copy the files of `./opnexus backup --full` into a shared folder that your NAS backup covers.

**Updates.** Over SSH, in the project folder, with `sudo`: `./opnexus update` (Docker commands on DSM normally need root). If the script complains about missing tools (it expects a Linux userland, not tested on DSM), run it from its image like on Windows and macOS: `sudo docker run --rm -it -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/project" ghcr.io/opnexus-dev/opnexus-updater:latest opnexus update`. The one-click update (profile `updater`) hands the Docker socket to a container; its use on DSM has **not** been checked and is not described here.

#### Raspberry Pi

The release images contain an **arm64** build of every service, so a Raspberry Pi 4 or 5 with a 64-bit system can run the stack. That the arm64 images are published and signed is checked by the release process; **running them on a real Raspberry Pi has not been tested.**

- **64-bit system.** `uname -m` must print `aarch64`. A 32-bit system (`armv7l`) cannot run the images. Use Raspberry Pi OS (64-bit) or another 64-bit Debian-based system.
- **Memory and storage.** Take a model with 4 GB or more (an estimate; an idle instance used about 0.5 GB on a test machine). Put the data on an **SSD** instead of the SD card if you can: the database, the log collection and the backups write continuously, and a card wears out. Keep an eye on [Disk space](#disk-space).
- **Time.** Keep the clock right (the time service of the system); a Pi has no battery clock, and two-factor codes and certificates depend on the time.
- **Docker.** Install Docker Engine with the Compose plugin as described by Docker for Debian ([docs.docker.com/engine/install/debian](https://docs.docker.com/engine/install/debian/)).
- **Install** exactly as in [Installation from the release bundle](#installation-from-the-release-bundle): download and unpack the bundle, create the `.env` with a database password, `docker compose up -d`, `./opnexus password`. Give the Pi a fixed address (a DHCP reservation) and enter it as `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI` and `FRONTEND_ORIGIN` for access from other machines.
- **The first start is slow.** The backend creates the database schema; the health check gives it 180 seconds before failures count, and on a Pi it can take several minutes. `docker compose ps` shows *starting* until then. If `docker compose up -d` stops with a dependency that "failed to start" before the schema is ready, run it again after a minute.
- **Updates** work as everywhere: `./opnexus update` and `./opnexus rollback`.

### Verifying images (signature)

The release images are signed with [cosign](https://github.com/sigstore/cosign) (since 1.23.9).
This lets you check that an image really comes from OPNexus and has not been
modified since it was built. The public key is in the repository and in the
release bundle as `cosign.pub`:

```bash
cosign verify --key cosign.pub --insecure-ignore-tlog=true \
  ghcr.io/opnexus-dev/opnexus-backend:<version>
```

**This needs cosign 3 or newer.** The signatures are stored in the scheme of cosign 3. With cosign 2.x the same command fails with
`no signatures found`, even for a validly signed image. Check `cosign version` first; if it shows 2.x, update cosign and run the command again.
If it shows 3.x or newer and the message stays, the image really has no valid signature: do not use it.
`opnexus update` runs the same check: with cosign 2.x installed it stops with "signature invalid or missing" and changes nothing. **Do not remove
cosign to get past the message:** without cosign the tool skips the check, which is exactly what the check is there to prevent.

The images are available in **two registries**: `ghcr.io/opnexus-dev` (default for new installations)
and `git.opnexus.dev/opnexus` (Gitea, fully supported). They are built only once and copied,
digest-identical and including the signature, into both registries; the same check with
`git.opnexus.dev/opnexus/opnexus-backend:<version>` leads to the same digest. The check applies to the
digest, not the tag, and is the same in both registries.

The same applies to `opnexus-frontend`, `opnexus-proxy` and `opnexus-updater`. A
successful check prints the signature as JSON; with a foreign or missing
key the command ends with an error. `--insecure-ignore-tlog=true` is intended here:
OPNexus does not upload signatures to the public transparency log, so that the check also works in
air-gapped networks. The signature covers the content (digest) of the image, not
the tag.

`opnexus update` verifies the signatures itself before it switches anything, as soon as `cosign` is
installed and `cosign.pub` sits next to the `docker-compose.yml` (`cosign.pub` is already in the bundle,
you have to install `cosign` yourself). The updater container for one-click updates
ships `cosign` and therefore also verifies, as long as `cosign.pub` is in the project directory. If the check fails, the
update aborts and nothing was changed. If `cosign` is missing, `opnexus update` says so and
continues without verification.

**The release bundle** (since 1.48) is signed with the same key. Each release carries `SHA256SUMS` and its signature `SHA256SUMS.sigstore.json`.
The key is also published at <https://opnexus.dev/cosign.pub>, so that it does not have to come from the same place as the download:

```bash
base=https://github.com/OPNexus-dev/OPNexus/releases/latest/download
curl -LO $base/opnexus.tar.gz
curl -LO $base/SHA256SUMS
curl -LO $base/SHA256SUMS.sigstore.json
curl -LO https://opnexus.dev/cosign.pub
cosign verify-blob --key cosign.pub --bundle SHA256SUMS.sigstore.json --insecure-ignore-tlog=true SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

`cosign` must report `Verified OK` and `sha256sum` must report `opnexus.tar.gz: OK`. Only then unpack the archive.

### First start and password

Without `ADMIN_PASSWORD` in the `.env`, OPNexus generates a
random password for the user `ADMIN_USERNAME` (default `admin`) on the first start and
writes it **once** to the backend log. Simpler:

```bash
./opnexus password        # in a repo checkout: scripts/opnexus password
```

The command sets a new random password, shows it once and ends all
sessions of the account. It also works later, if the password was forgotten.
It only asks for confirmation if someone has already logged in
(`--yes` skips the question, a user name as argument selects a different account).
An old password cannot be displayed; only an
Argon2id hash is stored.

Then open the interface: `https://localhost` on the same machine (also
`http://localhost:3100`); from another machine use the server's address once it is set in `OPNEXUS_SITES`, see the quick start above. At first the browser shows a certificate warning, see
[Network access and TLS](#network-access-and-tls).

### The setup assistant

After the first login the **setup assistant** opens by itself,
as long as no firewall is connected yet. It guides you through the essentials in four
steps:

1. **Welcome:** what the assistant does, language (German/English). It only reads
   from the firewall; nothing is changed there until you roll out something yourself later.
2. **Account:** set your own password and set up two-factor login.
   Both are optional but recommended.
3. **Firewall:** instructions for the API key in OPNsense, then enter name, address,
   key and secret, fetch the certificate and confirm the fingerprint. After creation the step
   immediately shows whether the firewall responds and, if "offline", what to check. You add further firewalls, including the
   nodes of an HA pair, one after another in the same step.
4. **Done:** summary and hints on what makes sense next.

"Skip assistant" is remembered for your user. You can reopen it at any time via **Administration › Settings › Setup assistant**, the settings or the
quick search. Read-only users are not offered it.

---

## Network access and TLS

The bundled **Caddy proxy** is the only service listening on the network
(ports 80 and 443; port 80 redirects to HTTPS). Backend and frontend are bound to
`127.0.0.1` only. Browser and API talk to the same host, so
IP address and host name work equally well.

**Certificates without DNS.** The proxy issues certificates from its own internal
CA, also for plain IP addresses. Download the root CA once from
`https://<address>/opnexus-ca.crt` (a browser saves it as `opnexus-root-ca.crt`; with
`curl` name the file yourself: `curl -k -o opnexus-root-ca.crt https://<address>/opnexus-ca.crt`,
the `-k` is for this one download, the fingerprint check below covers it) and import it into the browser or
system (Firefox: Settings › Certificates › Authorities;
Windows/macOS: install as a trusted root certification authority).
Until then the browser shows a warning; the connection is encrypted nonetheless.

**Verify the root CA before importing.** Someone sitting between browser and server could
slip in their own CA. Therefore compare the fingerprint on the server with that of the downloaded file before importing:

```bash
# on the server
docker compose exec -T proxy cat /data/caddy/pki/authorities/local/root.crt \
  | openssl x509 -noout -fingerprint -sha256
# on the client, for the downloaded file
openssl x509 -in opnexus-root-ca.crt -noout -fingerprint -sha256
```

Import only if the SHA-256 fingerprints are identical, or distribute the CA through
your company/MDM tooling.

**Setting addresses (since 1.48).** Addresses, default address, certificate mode (automatic or one certificate per address), HTTPS and HTTP port,
listen address and the HTTP redirect are set in the web interface under **Settings › Address & proxy** (needs the updater service,
see "One-click updates (optional)") or on the server with `./opnexus proxy`. Both check the values first (address syntax, port already in use,
listen address present on the server, Caddy accepts the configuration) and write them to the `.env`:

To make OPNexus answer at an address at all, `./opnexus address <ip-or-name>` is enough (see [Installation from the release bundle](#installation-from-the-release-bundle)); it also sets the
cookie and proxy settings that belong to it. For single values there is `./opnexus proxy`:

```bash
./opnexus proxy status
./opnexus proxy plan --add-site opnexus.lan --default-sni 10.0.0.5     # check only
./opnexus proxy set  --add-site opnexus.lan --https-port 8443          # apply
```

**Changing addresses and ports (with confirmation).** A change that could lock you out (removing an address, another default address, HTTPS port or
listen address) is applied on probation. Open OPNexus at the **new** address, sign in and press **Keep** in the notice at the top (on the console:
`./opnexus proxy confirm`). Without a confirmation within 5 minutes (console: `--confirm-window 120` to `900` seconds) the previous values come back.
They also come back at once if the proxy does not start, a port is not published or an address does not answer. Removing an address keeps the old one
working until the change is confirmed. A new port or address may need firewall rules in your network, and a new address means a new sign-in; with single
sign-on adjust the redirect address at the provider. On an HA pair only the certificate mode can be changed, on the primary. A value set in a compose
file of your own cannot be changed here.

**Locked out? `./opnexus proxy revert`** on the server takes back the open change, or, if none is open, undoes the last one. It needs no web
interface. Without the updater service a change made on the console is watched by the command itself; after a reboot of the server during the
confirmation window nothing runs until you call a command: the next `./opnexus proxy` command reverts the overdue change, and so does `update`,
`rollback`, `restore`, `cert install`/`remove` or an `ha` command that needs a settled configuration, before it does its own work.

While one of these commands changes the installation, another one is refused. The exception is the emergency takeover `./opnexus ha promote`: it
warns and continues, so that a hanging command on the standby cannot block it.

The values can still be edited by hand in the `.env`:

```bash
OPNEXUS_SITES=10.0.0.5, opnexus.lan     # all addresses (IP and/or names)
OPNEXUS_DEFAULT_SNI=10.0.0.5            # the primary one; browsers send no name for a plain IP
FRONTEND_ORIGIN=https://10.0.0.5,https://opnexus.lan
COOKIE_SECURE=true
TRUST_PROXY_HEADERS=true
```

Then `docker compose up -d`. A name without DNS needs an entry in the hosts file on the client. `TRUST_PROXY_HEADERS=true` may only be set if
a proxy sits in front that sets `X-Forwarded-For` itself; the bundled proxy does.
Otherwise any client could bypass the login lockout with a forged header.

**One certificate for all addresses.** The proxy issues **one** certificate that contains every address from
`OPNEXUS_SITES` (and `OPNEXUS_DEFAULT_SNI`), signed by the same internal CA. A browser that opens a plain IP address
sends no name, so a certificate per address would show the one of the default address for every address; with an HA pair
the shared address (VIP) would then show a warning even with the CA imported. The certificate is valid for two years
and renews itself 90 days before it expires (the proxy restarts for a moment). Changing `OPNEXUS_SITES` issues a new one at the next
start of the proxy. The root CA does not change, so nothing has to be imported again. On an HA pair each node issues its own
certificate for the VIP and its own address, from the CA that the sync keeps identical on both.
`OPNEXUS_WEB_CERT=internal` in the `.env` brings back one certificate per address.

**Your own certificate.** For a certificate from your company CA, or one issued elsewhere (for example by Let's Encrypt on a
different machine): in the web interface open **Settings › Web certificate** (needs the updater service, see "One-click updates (optional)"),
choose **Install own certificate**, paste or pick the certificate chain (PEM, leaf first) and the private key (PEM, **without** a passphrase) and press
**Check**. The dialog shows what it found (subject, expiry, addresses, and which of your addresses the certificate does not cover); **Install** only becomes
available for exactly what was checked. The proxy restarts for up to a minute; the page tells you when the certificate is active. A browser that does not trust the
issuer shows a warning afterwards. **Back to the internal certificate** undoes it. The private key passes through OPNexus once and is stored only in the
proxy's volume; it appears in no log and not in the audit trail. The same on the command line: put the two files on the server and run

```bash
./opnexus cert install --cert fullchain.pem --key privkey.pem
./opnexus cert status        # source, addresses, expiry, fingerprint
./opnexus cert remove        # back to the certificate of the internal CA
```

`cert install` checks the files first (readable, the key belongs to the certificate, not expired, valid for which of your addresses),
writes them into the proxy's volume, restarts the proxy and **looks at what the proxy really serves**. If it does not serve the new
certificate, everything is rolled back and the previous state is restored. A certificate that is valid for only some of your addresses
installs with a warning that names the others; one that is valid for none is refused. A custom certificate does not renew itself:
run `cert install` again before it expires (`cert status` shows the days left). On an HA pair the primary hands the certificate and the
setting to the standby with the regular sync (every 5 minutes, or at once with `./opnexus ha sync`). The installation needs
OPNexus 1.41 or newer (the command says so if the compose file is older). `OPNEXUS_WEB_CERT=custom` in the `.env` is what the command sets;
if the files are missing or invalid at start the proxy falls back to the certificate of the internal CA and says why in
`docker compose logs proxy`. On an HA pair the interface and the command work on the primary; the standby shows the certificate but leaves changes to the primary.

**Back up:** the key of the internal CA lives in the volume `caddy_data`. If it is
lost, a new CA is created and all clients have to import it again.

**Your own reverse proxy.** Instead of the bundled proxy you can use your own
(e.g. Caddy with a Let's Encrypt certificate). Backend (`127.0.0.1:8100`)
and frontend (`127.0.0.1:3100`) then stay behind it:

```
opnexus.example.com {
    reverse_proxy /api/* localhost:8100
    reverse_proxy localhost:3100
}
```

In the `.env`: `FRONTEND_ORIGIN=https://opnexus.example.com`, `COOKIE_SECURE=true`,
`TRUST_PROXY_HEADERS=true`. OPNexus takes the **last** entry of `X-Forwarded-For`, the one your proxy adds (nginx:
`$proxy_add_x_forwarded_for`); with several proxies in a row, the one next to OPNexus has to pass on the address of the client.

**The hint about `X-Forwarded-For`.** If requests arrive through a proxy that OPNexus does not trust, **Settings › Sign-in** says so: all failed
sign-ins then count on one address, the proxy's. With the bundled proxy set the address with `./opnexus address <ip-or-name>`; the command
trusts the proxy only if the bundled proxy is the only way to the backend. With a proxy of your own set `TRUST_PROXY_HEADERS=true`, but only if
OPNexus can be reached through this proxy alone.

**Without TLS (only for trusted test networks).** `BIND_ADDRESS=0.0.0.0` in the
`.env` publishes frontend (3100) and backend (8100) on the network,
`FRONTEND_ORIGIN=http://<ip>:3100` allows access. The session cookie then
travels unencrypted over the network; this is not suitable for an untrusted network or the
internet.

---

## Operating settings in the web interface

**Settings** (menu *Administration › Settings*) is an overview with a search; every task has a page of its own with its own address (since 1.48). Everybody
can change their own account; the other pages are for admins. Much of what used to require the server's `.env` is set here.

| Group | Pages |
| --- | --- |
| My account | **Password & 2FA** (see [Two-factor login](#two-factor-login)), **Appearance** (light, dark, system; language German or English). The choices are saved for your account. |
| Notifications | **Channels** (webhook, email, more channels, folded below them *External monitoring and mail*), **Events** (what is reported, check interval, language of the messages), **Thresholds** (limits, debouncing, watched services, *Alarm timing*). See [Notifications](#notifications). |
| Way of working | **Separation of duties**, **Approvals**, **Rule lifecycle** (with *Rule cleanup*), **Features** (blueprints), **Guarded Change**. |
| Server | **Sign-in** (sessions, protection against guessing), **Single sign-on**, **Address & proxy**, **Web certificate**, **Firewall web interfaces**, **Operation** (*Rollouts and firewall access*, *Sampling and retention*), **Log intake**, **Backups**, **Git export**, **Audit export**, **OPNexus update**, **High availability**. |

Roles are under *Administration › Users & roles* since 1.48. Old links to `/settings#…` lead to the new page. The *setup assistant* and *About OPNexus*
are linked at the foot of the overview.

**The numeric settings** with their default and allowed range (the field shows both):

| Setting | Page › block | Default | Allowed |
| --- | --- | --- | --- |
| Session lifetime | Sign-in | 30 days | 1–365 |
| Sign out when idle (since 1.48, see [Login](#login)) | same | 0 = off | 0 or 5–1440 min |
| Failed attempts per account | same | 5 | 3–50 |
| Failed attempts per sender | same | 20 | 5–500 |
| Window for failed attempts | same | 300 s | 60–3600 |
| Lockout duration | same | 300 s | 60–86400 |
| Confirmation window when rolling out | Operation › Rollouts and firewall access | 180 s | 60–1800 |
| Firewalls written at the same time (since 1.48) | same | 8 | 1–8 |
| Timeout for firewall requests | same | 10 s | 5–120 |
| Backups kept before updates | same | 5 | 1–50 |
| Warn when alias tables fill up (see [Capacity check](#capacity-check-before-rolling-out-an-alias-since-143)) | same | 80 % | 50–99 |
| Resource sampling interval | Operation › Sampling and retention | 60 s | 30–3600 |
| Keep resource samples | same | 30 days | 1–365 |
| Keep every sample (since 1.48) | same | 7 days | 1–365 |
| Rule history interval | same | 900 s | 60–86400 |
| Alarm: DHCP pool full from | same | 90 % | 50–99 |
| Version check interval | same | 12 h | 1–168 |
| Grace period for a pending HA sync (see [Comparing cluster nodes](#comparing-cluster-nodes)) | Thresholds › Alarm timing | 24 h | 1–168 |
| Mail timeout | Channels › External monitoring and mail | 10 s | 5–120 |

The other settings of these blocks: *Heartbeat URL* and *Mail server CA* (paste PEM) under *External monitoring and mail*; log collection, rule
cleanup, backups, audit export, SSO, roles, the web certificate and the firewall interface are described on the pages named above
and in the chapters on the respective topic ([Logs](#logs), [Cleaning up targets](#cleaning-up-targets), [Configuration backups of the firewalls](#configuration-backups-of-the-firewalls),
[Audit export](#audit-export), [Single sign-on](#single-sign-on-oidc), [Roles](#roles), [Approvals](#approvals-four-eyes-since-143), [Rule lifecycle](#rule-lifecycle-owner-ticket-review-and-expiry-since-143), [Pinning the certificate](#pinning-the-certificate) for firewalls and
[Network access and TLS](#network-access-and-tls) for OPNexus's own certificate, [Firewall interface through OPNexus](#firewall-interface-through-opnexus)).

Each field shows its default and allowed range; "Reset to default" undoes a change. Changes
apply immediately (in a second backend after 15 seconds at the latest) and appear in the audit log; the heartbeat
address and the CA only as "set". Only admins may change them.

**Save stays grey until something changed.** This holds for all settings areas and for every edit dialog in OPNexus: the Save button becomes
active after your first change and grey again if you undo it. After a failed save it stays active, so your input is not lost. Creating something new is never
held back, and an older revision you restore can be saved right away.

**Two people editing at once.** An edit dialog or settings form remembers the version it was filled from. If somebody else saved the same object in the meantime, your save is **refused** instead of overwriting theirs, with the notice *Changed in the meantime* that names who saved and when ("*X* saved this at *T*, after you opened it"). Your input stays on screen; **Reload** fetches the current values (they replace what you typed). Since 1.42 this holds for rules, aliases, NAT, VPN, certificates, firewalls, hierarchy groups, maintenance windows, host variables, notification channels and rollout plans; **since 1.43 also** for device groups, the role of an account, custom roles and the settings forms (separation of duties, notifications, single sign-on, system settings, firewall interface access, backups, audit export, log collection, the overlay network and its peers, the update check, approvals). Who and when come from the object itself or from the audit log; where neither knows (log collection, the overlay settings, hierarchy groups) the notice only says that somebody else saved. Secrets count towards the version as hashes only. A script that sends no version is not checked (see [REST API: errors and conflicts](#rest-api-errors-and-conflicts)).

If a value is **in the `.env`**, that value still applies; the field is then locked and shows "from the server". This keeps
automatically provisioned servers controllable. Addresses and ports of OPNexus have their own page with a confirmation step (see
[Network access and TLS](#network-access-and-tls)). Deliberately **only** in the `.env`: the other TLS and proxy settings, database access, the first admin account,
the additional services (`COMPOSE_PROFILES`) and the escape hatches (`ALLOW_INSECURE_*`, `OPNEXUS_RUN_AS_ROOT`).

## Configuration (`.env`)

All settings are in the `.env` next to the `docker-compose.yml`. After a
change run `docker compose up -d`.

| Variable | Meaning |
| --- | --- |
| `POSTGRES_PASSWORD` | **Required.** Database password. Startup refuses without a value. |
| `POSTGRES_DB`, `POSTGRES_USER` | Database and user name (default `opnexus`). Only effective on the very first start of an empty volume, see [Database names](#database-names). |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | First account. Without a password one is generated. Only applies when the first account is created. |
| `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI` | Addresses for the TLS proxy, see above. |
| `PROXY_BIND_ADDRESS`, `PROXY_HTTPS_PORT`, `PROXY_HTTP_PORT` | Interface and ports of the proxy (default `0.0.0.0`, 443, 80). Settable in the web interface and with `./opnexus proxy`. |
| `PROXY_HTTP_BIND_ADDRESS` | Interface of the HTTP port only; empty = like `PROXY_BIND_ADDRESS`, `127.0.0.1` switches the redirect off for the network. |
| `FRONTEND_ORIGIN` | Exact origins (`https://…`, comma-separated) from which API requests may come. Without a value the backend accepts only `localhost`. |
| `COOKIE_SECURE` | `true` as soon as OPNexus is used only over HTTPS. |
| `TRUST_PROXY_HEADERS` | `true` only behind a proxy that sets `X-Forwarded-For`. |
| `BIND_ADDRESS` | Interface for backend and frontend (default `127.0.0.1`). |
| `BACKEND_PORT`, `FRONTEND_PORT` | Host ports (default 8100 and 3100), e.g. for a second instance. |
| `OPNEXUS_IMAGE_REPO`, `OPNEXUS_VERSION` | Registry and version of the release images. `OPNEXUS_VERSION` is the "track", see [Updates](#updating-opnexus). |
| `UPDATE_CHECK_URL`, `UPDATE_CHECK_INTERVAL_HOURS` | Notice about new versions, **off** by default. Both are also available in the web interface (version check and operating settings). The address in the `.env` takes precedence; the interval there is only the default that the web interface can override. |
| `COMPOSE_PROFILES=updater` | Enables the optional updater for one-click updates. |
| `HEARTBEAT_URL` | Heartbeat address, see [Noticing an OPNexus outage](#noticing-an-opnexus-outage-heartbeat). Easier in the web interface (operating settings); a value here takes precedence. |
| `OPNEXUS_RUN_AS_ROOT` | `1` lets the backend run as root as in older versions. Normally it runs as an unprivileged user (uid 10001) and switches its data volumes to that user on start. Only for special cases, such as data directories that cannot be switched. |
| `ALLOW_INSECURE_FIREWALL_URLS` | Allows `http://` addresses for firewalls. Only for isolated labs. |
| `SMTP_CA_FILE`, `ALLOW_INSECURE_SMTP_AUTH` | Own CA for the mail server (simpler: paste the PEM in the operating settings; the file here takes precedence) or SMTP login without encryption (stays blocked by default). |

---

## Users, roles and login

Who may do what, and how people sign in: the built-in roles and your own, single sign-on, separation of duties, the approval of changes by a second person, user management, passwords and two-factor login, and what to do when access is lost.

### Roles

There are three:

| Role | May |
|---|---|
| `admin` | everything, including users, settings, creating/deleting hosts, OPNexus update, raw download of configuration backups |
| `operator` | roll out and operate: rules, aliases, NAT, VPN, certificates, maintenance, backups, security check. **Not:** users, settings (notifications, backups, audit export, logs), creating/changing/deleting hosts, OPNexus update, downloading raw backups |
| `read_only` | sees everything, changes nothing |

A read-only user cannot change anything: all write actions are disabled in the
interface and rejected by the backend with 403. An operator also gets 403 on the
admin actions ("requires the Admin role"); the attempt is recorded in the
audit log. Only your own password as well as colour scheme and language remain changeable for every role.

### Your own roles (since 1.42)

Administration › Users & roles › Roles lists the three built-in roles and lets you make more. A role is a set of
permissions; an account has exactly one role. Typical examples: an *auditor* who only reads the audit trail and the change report, a *drafter*
who prepares rules but may not roll them out, a *network team* that manages VPN and certificates but never touches rules.

- **Make one:** *New role* (or *Copy as new role* from a built-in or another custom role), name it, tick the permissions, save. The
  permissions are grouped by area and marked *look*, *prepare*, *roll out* or *administer*; *prepare* changes only drafts inside OPNexus,
  *roll out* puts changes onto firewalls, *administer* decides who may do what and where OPNexus sends data.
- **A change applies from the next request.** Everybody with that role is affected at once, no new sign-in needed. Give an account a custom role under Administration › Users & roles, or map an SSO group to it.
- **Nobody hands out more than they hold.** You can only tick permissions you hold yourself; you cannot give an account a role that holds more than you do. What a role already has stays and can be taken away, but only by someone who holds everything that role holds. The same goes for accounts: whoever may manage users can only reset the password or second factor of, change the role of, or delete an account whose role holds no more than their own (so a "helpdesk" role cannot take over an administrator), and nobody changes their own role. Changing the single sign-on settings counts as handing out every role in the group list, so it needs the same.
- **Built-in roles cannot be changed or deleted** (copy one instead). A role in use by an account or an SSO group cannot be deleted; the message says how many.
- **API tokens never do more than their account.** A token holds the permissions of its scope (*read*, *roll out*, *admin*) that the account also holds. A role without the roll-out permissions gives tokens without them too, whatever the scope says. Permissions that expose secrets (raw backups, notification settings) are never part of a token below the scope *admin*, and a few actions (managing tokens, changing your own password, confirming a cleanup) work only in a browser session.
- **Deny by default.** A request to an endpoint that has no permission assigned is refused.
- **What a role sees follows what it may read (since 1.43).** The catalogue has 64 permissions (since 1.48 also `guarded_change.read`, `guarded_change.write`, `guarded_change.operate`; custom roles receive them at the update in line with their `policy.*` permissions). The **search** returns a hit only from the areas whose read permission the role holds (firewalls and their DNS names `hosts.read`; rules, aliases, NAT, groups and hierarchy `policy.read`; VPN `vpn.read`; certificates `certificates.read`), and it does not even query the others, so neither hits nor their number tell what the role may not read; the MCP search tool and tokens follow (the MCP tool does not return DNS names). On the **dashboard** the activity from the audit trail needs `audit.read`, and each kind of open action needs the read permission of its own page (`policy.read`, `vpn.read`, `maintenance.read`); a card the role may not read is not empty but locked: it shows a lock and says which right is missing (since 1.47, see [Dashboard](#dashboard)). A **scheduled maintenance** is checked again when it is due: if the account that planned it no longer holds `maintenance.execute`, nothing is sent to the firewall, the run is marked *skipped*, the audit log records the refusal and the notification *Scheduled maintenance did not run* goes out. The built-in roles are not affected by any of this.
- **Audited.** Creating, changing and deleting a role is recorded with the permissions before and after.

The permissions and who holds them by default (¹ = the operator holds it only while *Operators may roll out changes themselves* is on):

| Permission | Kind | What it allows | `admin` | `operator` | `read_only` |
|---|---|---|---|---|---|
| `hosts.read` | look | See the firewalls, their status and their data | ✔ | ✔ | ✔ |
| `hosts.leases` | look | See the DHCP leases with MAC addresses and device names (personal data; never held by a token below scope *admin*) | ✔ | ✔ | ✔ |
| `hosts.accounts` | look | See the user and group names of the firewalls in the fleet settings matrix (personal data; never held by a token below scope *admin*; not reachable through MCP) | ✔ | ✔ | ✔ |
| `hosts.prepare` | prepare | Back up firewalls, prepare restores, run tests, and edit host variables and similar drafts | ✔ | ✔ | – |
| `hosts.operate` | roll out | Operate firewalls: services, boot environments, interface and DNS/DHCP changes | ✔ | ✔ ¹ | – |
| `hosts.manage` | administer | Register, edit and remove firewalls | ✔ | – | – |
| `hosts.gui` | administer | Open a firewall's web interface through OPNexus | ✔ | – | – |
| `accounts.write` | prepare | Create, change and adopt drafts of firewall accounts and groups (nothing is written to a firewall; personal data; never held by a token below scope *admin*) | ✔ | ✔ | – |
| `accounts.deploy` | roll out | Roll out firewall accounts and groups, remove them, set or replace a password, set up or remove a second factor, create or revoke an API key, ask for the ticket of such an action (administrators only; never held by a token below scope *admin*) | ✔ | – | – |
| `ids.write` | prepare | Create, change and adopt IDS/IPS profiles, set the download token, plan a roll-out in waves, confirm a wave and revert a roll-out now (nothing is written to a firewall until a roll-out) | ✔ | ✔ | – |
| `ids.deploy` | roll out | Roll out an IDS/IPS profile to a firewall or in waves, continue or abort a wave roll-out, load rules now, take a confirmed roll-out back, remove a profile from a firewall | ✔ | ✔ ¹ | – |
| `policy.read` | look | See rules, aliases, NAT and the rule analysis | ✔ | ✔ | ✔ |
| `policy.write` | prepare | Prepare rules, aliases, NAT and groups (nothing reaches a firewall) | ✔ | ✔ | – |
| `policy.deploy` | roll out | Roll rules, aliases and NAT out to firewalls, take them back, delete them | ✔ | ✔ ¹ | – |
| `policy.cleanup` | administer | Run and restore a rule cleanup | ✔ | – | – |
| `policy.recertify` | prepare | Mark a rule as reviewed (rule lifecycle) | ✔ | ✔ | – |
| `vpn.read` | look | See VPN tunnels and instances | ✔ | ✔ | ✔ |
| `vpn.write` | prepare | Prepare VPN tunnels and instances | ✔ | ✔ | – |
| `vpn.deploy` | roll out | Roll VPN configuration out to firewalls and remove it | ✔ | ✔ ¹ | – |
| `certificates.read` | look | See certificates and ACME accounts | ✔ | ✔ | ✔ |
| `certificates.write` | prepare | Prepare certificates and ACME accounts | ✔ | ✔ | – |
| `certificates.deploy` | roll out | Roll certificates out to firewalls, sign and renew them | ✔ | ✔ ¹ | – |
| `maintenance.read` | look | See maintenance windows, rollouts and firmware status | ✔ | ✔ | ✔ |
| `maintenance.plan` | prepare | Plan maintenance windows and firmware rollouts | ✔ | ✔ | – |
| `maintenance.execute` | roll out | Run updates, reboots, CARP switches and rollouts | ✔ | ✔ ¹ | – |
| `logs.read` | look | Read the firewall logs | ✔ | ✔ | ✔ |
| `logs.settings` | administer | Change how logs are collected and kept | ✔ | – | – |
| `audit.read` | look | Read the audit trail and the change report | ✔ | ✔ | ✔ |
| `audit.export` | administer | Set up the audit export to syslog or a webhook | ✔ | – | – |
| `security.read` | look | See security findings and compliance | ✔ | ✔ | ✔ |
| `security.check` | prepare | Start security checks and scans | ✔ | ✔ | – |
| `backups.read` | look | See the list of configuration backups | ✔ | ✔ | ✔ |
| `backups.run` | prepare | Create, compare and restore backups | ✔ | ✔ | – |
| `backups.settings` | administer | Change backup schedule and retention | ✔ | – | – |
| `backups.download` | look | Download a raw configuration backup (holds password hashes and keys) | ✔ | – | – |
| `backups.baseline` | prepare | Set or end the reference backup (baseline) of a firewall | ✔ | ✔ | – |
| `config.export` | look | Export OPNexus' configuration as code and plan an import | ✔ | ✔ | ✔ |
| `config.apply` | administer | Apply a configuration-as-code import | ✔ | – | – |
| `mcp.use` | look | Use the MCP interface (read only) | ✔ | ✔ | ✔ |
| `metrics.read` | look | Read the Prometheus metrics | ✔ | ✔ | ✔ |
| `notifications.read` | look | See notification channels and settings (they hold webhook and mail data) | ✔ | ✔ | ✔ |
| `notifications.ack` | prepare | Acknowledge alarms and mute the notifications of a firewall for a limited time | ✔ | ✔ | – |
| `reports.read` | look | See the planned report e-mails and their recipients (addresses; never held by a token below scope *admin*) | ✔ | ✔ | ✔ |
| `reports.plan` | prepare | Plan, change, send and delete scheduled reports (the read permission of the report is needed as well) | ✔ | ✔ | – |
| `governance.read` | look | See the separation-of-duties settings | ✔ | ✔ | ✔ |
| `system_settings.read` | look | See OPNexus' system settings | ✔ | ✔ | ✔ |
| `system.read` | look | See OPNexus' version and update information | ✔ | ✔ | ✔ |
| `system.status` | look | See OPNexus' internal status | ✔ | – | – |
| `system.update` | administer | Update OPNexus itself | ✔ | – | – |
| `ha.status` | look | See the OPNexus high-availability status | ✔ | – | – |
| `ha.manage` | administer | Set up and switch OPNexus high availability | ✔ | – | – |
| `settings.read` | look | See OPNexus' own settings | ✔ | ✔ | ✔ |
| `settings.view` | look | See the settings that hold secrets (SSO, e-mail, export targets) | ✔ | – | – |
| `settings.write` | administer | Change OPNexus' settings: SSO, notifications, separation of duties, certificates | ✔ | – | – |
| `users.read` | look | See the list of accounts | ✔ | ✔ | ✔ |
| `users.manage` | administer | Create, change and remove accounts and give them roles | ✔ | – | – |
| `tokens.manage` | administer | Create API tokens (everybody manages their own; this one sees all) | ✔ | – | – |
| `roles.manage` | administer | Create, change and remove roles | ✔ | – | – |
| `approvals.read` | look | See approval requests (only those of areas whose read right you hold) | ✔ | ✔ | ✔ |
| `approvals.request` | prepare | File and withdraw approval requests (with the write right of the area) | ✔ | ✔ | – |
| `approvals.decide` | administer | Approve and reject approval requests (with the permission of the call itself; browser session only) | ✔ | – | – |
| `guarded_change.read` | look | Guarded Change: see guarded changes, test profiles, alarms and locks | ✔ | ✔ | ✔ |
| `guarded_change.write` | prepare | Guarded Change: create and change test profiles, preview and pre-check (changes nothing on the firewall) | ✔ | ✔ | – |
| `guarded_change.operate` | roll out | Guarded Change: run and abort guarded changes, acknowledge or resolve alarms and conflicts. **Guarded Change never grants more:** running a change also needs the deploy right of its area | ✔ | ✔ ¹ | – |


#### Dialogs, locks and texts (since 1.47)

- **Closing a dialog with typed input.** If you have typed something into a dialog and press Esc, click the close button or click outside it, OPNexus asks *Discard changes?* first. *Keep editing* returns to the form, *Discard* closes it. Dialogs you have not changed close at once.
- **Click outside a dialog.** A click on the dark area outside a dialog closes it like Esc does: at once when nothing was typed, after *Discard changes?* otherwise. Pressing the mouse button inside the dialog and releasing it outside (for example while selecting text) does not close it.
- **Unsaved input in the settings.** Leaving a settings area, following a menu link, pressing Esc in *Customize* of the dashboard, reloading or closing the tab while a form holds input that is not saved asks *Discard your changes?* first. The *Enable version check* box under *System* is part of the form now and is saved with *Save*, like every other card.
- **Test messages use the form.** *Test webhook* and *Test email* in the notification settings send with the values you typed, saved or not (a password or signing key only when you typed one; nothing is stored or shown again). The **saved** password or signing key is used only when the test goes to exactly the saved target (webhook address; mail host, port, user name and encryption): for any other target, type the secret again - the test says so. A mail test to another host or port is checked like a webhook address (no loopback, link-local or metadata addresses) and, if it fails, only says that the message could not be delivered to this server; it takes at most five valid recipients, is limited to ten tests per account and minute, and the audit entry names the target host (no path, no secret). A failed test names the cause: connection refused, no answer in time, name does not resolve, certificate or TLS problem, HTTP status of the receiver, mail login refused.
- **Documentation.** The book icon in the menu (and in the header of the settings) opens the documentation at docs.opnexus.dev in the language of the interface. A role without the right to read a settings area sees one note naming what is locked, in words and without internal keys; a custom role is named by its name.
- **Handed over on purpose.** In the host list a firewall whose CARP maintenance mode is on shows *Handed over on purpose (CARP maintenance mode is on)* below its BACKUP badge; a firewall that is still MASTER with the mode on says that the handover has not taken effect.
- **A lock instead of a missing button.** Where your role lacks a right, the control stays visible but greyed out with a lock icon, and a short note at the top of the page says in plain words what is missing (for example "managing users"). The same applies on the rules, aliases, NAT, groups, hosts, network, system, configuration, overlay and update pages.
- **Audit texts.** Every action in the audit log has a readable name. If a new action has no text yet, the log shows a cleaned-up version of its id instead of the raw one; maintainers can run `scripts/check_audit_texts.py` to find such gaps.
- **Update status.** If a firewall does not answer, the Update Center stops waiting after 45 seconds and offers *Try again*.

### Single sign-on (OIDC)

Under Settings › Single sign-on you connect an
identity provider (Authentik, Keycloak, Entra ID, Google, …). The login page then shows an
additional button ("Sign in with …"). At the provider you need a client with the
*Authorization Code* flow (OPNexus additionally uses PKCE) and enter the displayed
redirect URI there (`https://<your-opnexus>/api/auth/oidc/callback`). In OPNexus you enter
issuer URL, client ID, client secret and the **group names** that map to the roles Admin, Operator
and Read-only. "Test provider" checks discovery and signing keys.

- **Role from groups, at every login:** the list of groups under Settings › Single sign-on (group → role, any built-in or own role) is read from top to bottom and the first row that matches applies; whoever is in none of the groups
  does not get in (and no account is created). If someone is removed from the group, access ends
  at the next login (running SSO sessions end after 12 hours at the latest; people blocked at the provider
  should therefore also be deleted in the user list).
- **Accounts:** SSO users are created at their first login (marked "SSO"). Role and password
  change only at the provider; the provider handles two-factor login. An SSO account is never linked with
  a local account of the same name: in case of a name conflict it gets a suffix (`~sso`).
- **Local accounts remain:** login with user name and password keeps working, e.g. for an
  emergency if the provider fails.
- **Verified** are the signature (asymmetric algorithms only, never `none` or HMAC), issuer, audience, expiry
  and nonce of the ID token; every login attempt (state) is valid exactly once and for 10 minutes and is bound by a cookie (with HTTPS `__Host-opnexus-oidc-state`) to the browser that started it; a call without this cookie always fails. Groups come from the
  ID token, alternatively from the userinfo endpoint. Issuer and endpoints must be `https://`. This is
  tested against an imitated provider (including forged tokens) and against real servers of Keycloak 26 and
  Authelia 4.39 (login, roles from groups, role removal, intercepted callback); other providers: report what does not work with yours.
  The default scopes are `openid profile email`; the groups must arrive as a claim in the ID token or userinfo
  (Keycloak: "Group Membership" mapper on the client; Entra ID: optional groups claim). Providers that only send groups
  on request (e.g. Okta, Authelia) additionally need the scope `groups`.

### Separation of duties

Settings › Separation of duties: if you switch off "Operators may roll out changes
themselves", operators only prepare changes (create, edit, preview), and **only an admin
roll-outs**: rolling out, removing or rolling back a roll-out, running or scheduling maintenance,
applying network changes. The rejection ("administrator only") appears in the audit log. This is a two-person step
(preparing and rolling out by different people), not an approval queue. If you want a second person to look at each single change before it
reaches a firewall, switch on the [approvals](#approvals-four-eyes-since-143).

### Approvals (four eyes, since 1.43)

With the approval duty on, nobody rolls a configuration change out to a firewall alone: whoever wants to roll out **files a request**, and a **second person** with the approval right looks at exactly what would change and approves or rejects. This goes further than [Separation of duties](#separation-of-duties), which only decides *who* may roll out; approvals add *a second pair of eyes on each single change*.

**Off by default.** With the duty switched off OPNexus behaves exactly as before: no *Approvals* entry in the menu, no extra dialog, the same answers from the API. If you run OPNexus alone (one administrator), leave it off: there would be nobody to approve. (There is a narrow exception for a single approver, see *Who may approve* below.)

#### Switching it on

Settings › **Approvals** (since 1.47 an area of its own; older links to `#approvals` still work; needs `settings.write`, so admins by default):

| Setting | Meaning | Default |
| --- | --- | --- |
| **Approval duty** | *Off*, *All firewalls*, or *Selected firewalls* (you tick them). With *Selected*, a change needs approval when it touches at least one selected firewall; **the cluster partner of a selected firewall is always included**, because the unselected node could otherwise carry the change around the pair. | Off |
| **Applies to** | *All accounts* (true four eyes, administrators file requests too) or *Only accounts without the approval right* (whoever may approve rolls out directly; the others file requests: "operator asks, admin approves"). | All accounts |
| **Allow self-approval while there is only one approver** | See *Who may approve*. | Off |
| **A request expires after** | Hours, 1 to 720. | 72 |
| **Areas under the duty** (since 1.47; folded section) | Which kinds of change need a second person: *Rules, aliases and NAT*, *VPN*, *Certificates*, *Network: interfaces, DNS, DHCP*, *Firewall accounts and groups*, *System: tunables, syslog, cron*, *Plugins* and *IDS/IPS* (the page offers an area once this release has a change that belongs to it). Ticked is under the duty; **all areas are ticked by default**, and a new area that a later version adds is under the duty at once. At least one area stays ticked (to switch the duty off, use the duty itself). A change that names several areas (a batch) needs approval if any of them is ticked. The decision is made in this order: duty on, area ticked, firewall under the duty. An area that is not ticked is rolled out directly, as with the duty off. | All |

Changes to these settings are saved with a version mark (two people editing at once get "changed in the meantime"), appear in the audit log with before and after, and are **not** part of the configuration as code. **Switching the duty off withdraws every open request**, writes the audit log and sends the notification *Approval duty switched off*. There is no second emergency path around the duty: the switch itself is the way out, and whoever holds `settings.write` can use it **in a browser session**.

**Only a person can change the duty, never a script.** Writing to the approval settings (route `settings/approvals`) answers `403` (`API_TOKEN_SCOPE_FORBIDDEN`) to an API token, whatever its scope, and that includes switching the duty **on**; reading the settings stays open to a token. While the duty is on, the same applies to what could take its protection away from the side:

- A token cannot create, change, reset or delete an **account or a role that holds `approvals.decide`**, cannot take that right away from a role and cannot point an SSO group at such a role (in the account and role routes, and in the single sign-on settings, including a change of the provider while such a mapping stays). Accounts and roles without the right stay within the reach of a token. The three built-in roles cannot be edited by anybody (`ROLE_BUILTIN`).
- The switch *New approval requests and their outcome* in the notification settings is a person's setting while the duty is on (with the duty off it is an ordinary setting).
- **Host changes that would take a firewall out of the duty** are refused for a token: removing a firewall from a cluster or giving it another cluster name when that drops the duty from it (its partner was covered only through the cluster), and deleting a firewall that is picked for the duty. A firewall with an empty cluster name has **no cluster**; the empty name is stored as "none" and never makes firewalls partners of each other.
- **The rule cleanup** (see below) cannot be started by a token while the duty applies to the firewall.

**Every weakening is audited and announced.** Switching off, lowering the mode, taking a firewall out of the selection (also an empty selection, which counts as *off*), *Only accounts without the approval right*, allowing self-approval, releasing a cluster partner and deleting a picked firewall write the audit entry *Approval duty weakened* (or *switched off*) with before and after, and send the notification **Approval duty weakened** (or *switched off*) to the shared channels. This message does **not** depend on the switch for the approval requests: whoever can mute those must not be able to weaken the duty unseen. It stays open for three days. Taking an area out while the duty stays on is a weakening too (code `areas_removed`); the message names the areas. Raising the duty, or ticking an area again, is not a weakening.

#### What needs an approval

Every action that **changes a firewall's configuration forward** (63 routes in all):

- **Rules:** roll out (also the bulk roll-out, which then needs one request for all rules), remove from one firewall, delete a rule that is rolled out.
- **Aliases, port forwards, 1:1 NAT, outbound NAT, NPTv6, categories, hierarchy rules:** roll out, remove from one firewall, delete when rolled out; for hierarchy rules also *Enforce the order again*.
- **Moving a rule in the live order view.**
- **Fix a deviation from the baseline** (writing the objects back that were changed by hand; area *Rules, aliases and NAT*, needs `backups.baseline` as well).
- **IPsec, OpenVPN and WireGuard:** roll out, remove from one firewall, delete when rolled out.
- **Certificates:** roll-out or delete a managed certificate; ACME accounts (roll-out, register, delete) and ACME certificate requests (roll-out, sign, delete). Deleting an entry that was never written to the firewall touches no firewall and needs no approval.
- **IDS/IPS (since 1.47):** roll out a profile to a firewall, undo a confirmed roll-out, let go of a firewall, and the start of a roll-out in waves (one approval covers the whole run).
- **Firewall accounts and groups (since 1.47):** roll out, remove from a firewall, replace a password by a random one, remove a second factor, revoke an API key. Setting a password, setting up a second factor and creating an API key are not approved one by one (the approver must never see a secret): a second person approves a **ticket** instead (see [Firewall accounts and groups](#firewall-accounts-and-groups-since-147)). Asking needs `accounts.write` and `hosts.accounts`. The field table of such a request shows the e-mail address and the note of an account only to readers who hold `accounts.write` (like the accounts page); for others these rows read *Hidden for your role*.
- **Plugin jobs and settings roll-outs (since 1.47):** the start of a fleet job that installs, removes, locks or unlocks a plugin (area *Plugins*; asking needs `maintenance.plan`) or rolls a tunable or log target out in waves (area *System*; asking needs `hosts.prepare`).
- **Network changes** (interface, VLAN, VIP, gateway, route, DNS, DHCP, tunables, cron, syslog, devices), also as a **batch change** of DNS and DHCP objects (one request for all rows; the CSV import and the creation of Kea objects from the migration report use it).
- **Copy configuration to partner now** and **Sync with the partner now** (the HA config sync, restarting Kea, the DHCP relay, Unbound or Dnsmasq on the partner; since 1.45, Unbound and Dnsmasq since 1.46).

A change needs approval only **when at least one firewall it touches is under the duty**. Deleting an object that is not rolled out anywhere touches no firewall and stays free.

**Not covered, on purpose:**

- **Drafts** (creating and editing rules, aliases and so on inside OPNexus), device groups, site variables, adopting objects, configuration as code: nothing is written to a firewall.
- **The ways back:** *Confirm*, *Revert*, *Retry rollback*, restoring a cleanup, cancelling a maintenance. Stopping a change must never wait for a second person. The confirmation of an approved change may be given by anybody who may prepare changes of that area (for rules `policy.write`), so by the requester as well as the approver, and an unconfirmed change is still reverted automatically.
- **Operations:** updates, reboots, CARP switches, scheduled maintenance and maintenance windows, update rollouts in waves, restarting services, snapshots. They have their own narrow flows. (The fleet jobs of 1.47, the plugin jobs, the settings roll-outs and the IDS/IPS roll-outs in waves, are different: their start is a change of the configuration and is under the duty, see above.) Whoever should not do these takes the roles `maintenance.execute` and `hosts.operate` away (see [Your own roles](#your-own-roles-since-142)).
- **The rule cleanup** (Policy › Analysis › Cleanup): it has its own five-minute preview bound to the person, needs the typed firewall name and is for admins only (`policy.cleanup`). It is the one deliberate exception, and only for a person: with the duty on for the firewall, a **token is refused** (`API_TOKEN_SCOPE_FORBIDDEN`), and the audit entries of a person's cleanup roll-out carry `details.approval_exempt = "cleanup"`.
- **OPNexus's own settings** (users, roles, notifications, hosts and the like).
- **Changes made outside OPNexus**, for example in the firewall's own web interface or on the console. OPNexus cannot stop them; [drift detection](#live-view-and-drift) shows them afterwards.

#### The flow

1. **File the request.** Roll out as usual. If the change needs approval, OPNexus does not write anything and opens the dialog **Request approval**: it names the firewalls, takes a comment for the approver (required if *Comment on roll out* is on) and files the request. The *Roll out* button of a firewall under the duty is already labelled *Request approval*. A badge *Request open* marks objects with an open request.
2. **Decide.** The page **Approvals** (menu *Fleet*, shown only while the duty is on; the counter shows what waits for *you*) lists the requests with the views *Waiting for me*, *Mine* and *All* and counters for open, waiting for me, outdated and expired. **Review** opens the request: who asked, when, the comment, the firewalls and a table of what would change (field, before, after). The table shows **the state right now**, not a copy from the time of the request: you approve exactly what you see. The actions: **Approve and roll out**, **Reject** (a reason is required, the requester sees it) and, for the requester, **Withdraw**. Approving exists only on this page, never as a row button or a single key; the list keys (`j`/`k`, `/`, Enter, `?`) never change anything.
3. **Approve = roll out, in the same step.** OPNexus rolls the change out at once, **with the approver's session**, through the same endpoint a direct roll-out uses. There is no state "approved, to be rolled out later": nothing can be redeemed afterwards. All the usual protection applies unchanged: the maintenance lock, the [management path check](#management-path-check) (the finding is shown to the approver, who ticks the confirmation; the requester's confirmation is deliberately not stored), the confirmation window (it starts now, the approver is at the screen and gets **Confirm now**) and the automatic rollback. If the approver wants a change window, they approve at the agreed time.
4. **The outcome.** *Rolled out* (per-firewall results as always), or: if a **temporary block** refuses (maintenance or restore open on that firewall, a rule cleanup or order change open, an earlier roll-out still unconfirmed, the management path check or the network confirmation not yet given), **nothing is written and the request goes back to *Open***; the attempt is in the audit log and the approver can try again after the cause is gone. Any other error ends the request as *Failed* (look at the firewall, then file a new request). If the OPNexus process dies during the call, the request stays *Approved* and after 60 minutes becomes *Failed* with "outcome unclear, check the state on the firewall". If a firewall refused the change, the result is a warning with the firewall's own message, not a success; and the page of an executed request follows the confirmation window live, so it shows per firewall whether the change is still waiting, was confirmed or was reverted (since 1.43.1).

A **bulk roll-out** is one request with all its rules. If some rules were rolled out and others refused for a temporary reason (for example maintenance on one firewall), the request counts as *Rolled out*; the per-rule results are on the request, and the refused rules need a new request. Only when *every* rule was refused for such a reason does the request return to *Open*.

#### Outdated and expired requests

A request is bound to the **content**: its fingerprint covers the draft, its targets, the site variables used, the firewall addresses and the roll-out states (the same things the roll-out preview token covers), plus, for rules, aliases, NAT and hierarchy rules, the desired order of the hierarchy rules on the affected firewalls, because every alias, NAT and hierarchy roll-out also re-establishes that order. If any of it changes between request and decision, the request is **Outdated**: it can no longer be approved, the page says so and shows the picture from the time of the request, and a new request is needed. Editing the draft of an object with an open request is allowed and makes the request outdated (the editor says so). The fingerprint is checked when somebody opens the request, at the decision, **once more inside the roll-out itself under the same lock** (so a change that slips in between cannot ride along) and in the background. A request that nobody decides **expires** after the configured hours; the status *Expired* cannot be approved either. For network changes and live rule moves the fingerprint contains what OPNexus reads from the firewall at that moment, so these are checked when somebody opens or decides the request, not in the background.

Each object can have **one open request per action and firewall** (a second one answers with the existing request), and each account at most **50 open requests**; the comment is plain text up to 2000 characters.

#### Who may approve

| Permission | Allows | Default |
| --- | --- | --- |
| `approvals.read` | See the page, the list and the details (a request is visible only with the read right of its area, for example VPN requests need `vpn.read`) | admin, operator, read_only |
| `approvals.request` | File and withdraw requests (additionally the write right of the area: `policy.write`, `vpn.write`, `certificates.write`, `hosts.prepare`, `ids.write`, `accounts.write` or, for plugin jobs, `maintenance.plan`) | admin, operator |
| `approvals.decide` | Approve and reject (additionally the permission of the call itself, for example `policy.deploy`, **and the read right of the area**; without it the button is grey with the missing right named) | admin |

- **No approving your own request.** The accounts are compared, not the tokens: a request made with your API token is yours. **One exception** (switch *Allow self-approval while there is only one approver*): while **no other account holds `approvals.decide`**, the requester may approve their own request; it is marked *self-approved* in the list and the audit log. The number of approver accounts is counted at every decision, so the ban applies again the moment a second approver exists. (This is the way for a small team with one admin to try the workflow.)
- **Approving and rejecting work only in a browser session**, never with an API token: a script is not a second pair of eyes. A token may file and withdraw requests, so scripts and CI can submit changes.
- **Accounts that change.** An open request is **withdrawn** when its requester is deleted, loses the right to file it (role changed, role edited, SSO group changed), has their password or second factor reset (a reset answers a suspicion), or when the API token it was filed with is revoked. An approver who loses the right between viewing and clicking gets a refusal and the request stays open.
- **Custom roles:** `approvals.decide` can be given to your own roles (nobody hands out more than they hold). A role with it but without the roll-out right of an area cannot approve changes in that area.
- **Approvers see and decide only what they may read.** An approver sees, approves and rejects only requests of areas whose read right they hold (for example VPN requests need `vpn.read`); the rest is neither listed nor decidable for them.
- **Honest limits of the protection.** The duty is guarded against API tokens, not against people. An **admin token can still change the notification channels** (for example redirect where the messages go), and four eyes do **not** protect against a malicious administrator who has a browser session: that person can weaken the duty, which is then audited and announced, but not prevented. Plan the accounts accordingly.

#### Using it from scripts (REST API)

Tokens meet the same duty. A roll-out call of a covered route answers `409` with the code `APPROVAL_REQUIRED` (parameters `hosts`, `route_key`, `can_request`). File the request with `POST /api/approvals` and a body `{ "call": { "method", "path", "query", "body" }, "comment" }`: only calls the register knows are accepted, unknown fields are dropped and the acknowledgements are removed (the approver gives them). `GET /api/approvals` (filters `status`, `mine`, `object_kind`, `object_id`), `GET /api/approvals/summary` and `GET /api/approvals/{id}` read; `POST /api/approvals/{id}/withdraw` withdraws. Approving and rejecting (`/approve`, `/reject`) answer `403` for a token. The other codes: `APPROVAL_STALE`, `APPROVAL_EXPIRED`, `APPROVAL_NOT_OPEN`, `APPROVAL_SELF_FORBIDDEN`, `APPROVAL_ALREADY_OPEN`, `APPROVAL_TOO_MANY_OPEN`, `APPROVAL_COMMENT_REQUIRED`, `APPROVAL_PERMISSION_MISSING`, `APPROVAL_REQUESTER_INVALID`, `APPROVAL_SECRET_MISSING` (see [REST API: errors and conflicts](#rest-api-errors-and-conflicts)).

#### Audit and notifications

Every step is in the audit log under the kind *approval* (request, withdraw, approve with started/refused/executed/failed, reject, expire, outdated, and a roll-out attempted without approval as *required*). The roll-out entries a roll-out writes carry `details.approval` (who asked, who approved, whether self-approved). **Notifications** (Settings › Events, event *New approval requests and their outcome*, on by default): one message when a request is filed, one when it ends (rolled out, rejected, withdrawn, expired, outdated, with who decided and their comment, shortened to 200 characters), and the events *Approval duty switched off* and *Approval duty weakened* (see *Switching it on*; these two do not depend on the switch). They go to the shared channels; there is no personal message to the requester.

#### Limits

- **Network secrets** (for example a CARP password in a network change) are never stored in the database. They are kept in a file of the data directory (mode 0600) until the request ends. If the file is gone when somebody approves, the request ends as *Failed* with `APPROVAL_SECRET_MISSING`: file it again. The file lies in the secrets directory that the [high-availability](#high-availability-warm-standby) secrets sync copies, but that copy runs periodically: a network request filed just before a takeover may arrive without it.
- **The hierarchy hint is not a diff.** When a roll-out also enforces the order of hierarchy rules, the decision dialog lists the firewalls and interfaces whose order will be re-established; it does **not** compare against the live order.
- **Two eyes only.** No several-stage approval, no approval "today, to be rolled out later", no scope per person or per group of firewalls (planned, not built yet).
- **Housekeeping** (expiry, outdated check, closing the requests of changed accounts) runs on the active OPNexus node only.
- **Second factor:** approving needs a session like any other action; there is no extra step-up for it.
- If a roll-out was approved but the process died, check the firewall: the state is not known to OPNexus ("outcome unclear").

### User management

In Administration › Users & roles (admins only) you can create users, change the role,
reset the password, reset another user's two-factor login,
delete. **New user** asks for the username, a password and the role (Admin, Operator, Read-only or one of your own roles). The list shows
username, role, creation date and last sign-in; your own account is marked *(you)*, an account with two-factor login carries a *2FA* badge and an account
created by single sign-on an *SSO* badge (its role and password are managed at the identity provider, so *Edit* is not offered for it).

The row menu offers
**Edit** (role, and a new password: leave the field empty to keep the old one), **Reset 2FA** (only for another account that has it switched on) and
**Delete**. You cannot delete yourself and cannot demote yourself from being the last admin. **Only accounts that hold `users.manage` (admins by default) see the user list** (`GET /api/users`); every other role,
including a token, sees only its own account.

### Login

- Several failed attempts (default: 5 in 5 minutes, per user and IP) lock the
  login for five minutes.
- **Sign out when idle (since 1.48, off by default).** Under **Settings › Sign-in** you set after how many minutes without input a browser session ends (0 = off, otherwise 5 to 1440). The sign-out can happen up to two minutes later. Pages that reload by themselves do not count as input, so an untouched wallboard is signed out too. If the page was open, the sign-in page then says that you were signed out due to inactivity. API tokens are not affected.
- A session lasts 30 days (changeable, see [Operating settings](#operating-settings-in-the-web-interface)). **Change your own password** under Settings › Password & 2FA: current password, new password, repeat. Changing the password ends all sessions of the account.
- After login a notice shows time and IP of the **previous**
  login, failed attempts since then and the end of the current session.
  If something looks wrong, change the password.

### Two-factor login

Optional, per user (since 1.48 an administrator can require it, see below): Settings › Password & 2FA › Two-factor
sign-in. With it, signing in asks for a 6-digit code from an authenticator app (for example Aegis, Google Authenticator or 1Password)
in addition to the password, so a leaked password alone is not enough.

**Switching it on**

1. Choose **Set up two-factor** and enter your current password. The password is asked again so that a stolen session alone cannot register
   someone else's authenticator.
2. Scan the QR code with the app. If you cannot scan, enter the key shown under it by hand.
3. Enter the 6-digit code the app shows and choose **Activate**. Nothing is active until this code has proven that the app works.
4. OPNexus shows **10 recovery codes** exactly once (format `xxxxx-xxxxx`). Copy them or save them as a file, keep them somewhere safe, and
   confirm that you did.

Activating ends all your other sessions, because they were opened without the second factor. The session you are working in stays.

**Signing in.** After the password, OPNexus asks for the code. Instead of the app code you can type a recovery code; each recovery code
works **once**. A code from the app can also be used only once. Wrong codes count towards the [login lockout](#operating-settings-in-the-web-interface), like wrong passwords.
The settings page shows how many recovery codes are left.

**Switching it off.** Choose **Disable** and enter the password and a code (from the app or a recovery code). This also ends your other sessions.

**Required for all local accounts (since 1.48, off by default).** An administrator can require a second factor for all local accounts under
**Settings › Sign-in**, provided they sign in with one themselves. Best set it up for all accounts before you switch this on: an account without one
is led to the set-up page at its next sign-in, where its password is enough to register one, and until then it can only set up the second factor,
change its password or sign out. While the duty is on, the second factor cannot be switched off. Existing API tokens keep working. Accounts from
single sign-on are not affected (their provider handles it), and the sign-in on an HA standby works as before.

**Device lost?** See [Lost access?](#lost-access).

### Lost access?

| Situation | What to do |
|---|---|
| Password forgotten | On the server: `./opnexus password [user]`, see [First start](#first-start-and-password). |
| Authenticator device lost, recovery codes at hand | Sign in with one recovery code instead of the app code, then set up two-factor again under Settings › Password & 2FA. |
| Authenticator device **and** recovery codes lost | Another admin resets it: **Users**, row of the person, **Reset 2FA**. The person can then sign in with the password and set it up again. |
| The last admin lost both | On the server: `docker compose exec backend python -m app.reset_2fa <username>`. |
| The second-factor duty cannot be met (wrong server clock, the two-factor secrets cannot be written) | On the server (with HA, on the primary): `docker compose exec backend python -m app.reset_2fa <username> --lift-requirement`. This switches the duty off for the whole installation, resets the second factor of this account and is recorded in the audit log. |

---

## Connecting firewalls

### Creating an API key in OPNsense

1. In OPNsense open **System › Access › Users**.
2. Create a dedicated user (e.g. `opnexus`) or edit an existing one.
3. On the user, click the plus under **API keys**. The browser downloads a file
   `apikey.txt`. The key is behind `key=` and the secret
   behind `secret=`. The secret exists only in this file.
4. Give the user sufficient privileges, most simply via the group `admin`.
   Restricted privileges work as well: which privileges each function needs is listed in
   [OPNsense privileges for the API user](API-RECHTE.md). Without a required privilege exactly that function fails.

### Adding a host

Under **Fleet › Firewalls** (or in the setup assistant) you create a
firewall: name, address (`https://…`, with the port if it differs), API key,
API secret, optionally cluster name and policy group. Since 1.48 adding a firewall
is a page of its own with three steps: **Firewall** (name, address, certificate), **API key**
(type it, or **Import apikey.txt**, the file OPNsense offers for download) and **Check and save**.

- **HA pairs:** enter both nodes with their **own management addresses**,
  not with the shared CARP address. Rules have to reach each node individually, and through the CARP address only the currently active
  master would be reachable.
  Give both nodes the same **cluster name**, then OPNexus groups them. A firewall with an empty (or blank) cluster name has **no cluster**; it is never grouped with other firewalls that have none.
- **API secrets** are never stored in the database but as a file (mode `0600`)
  in a dedicated volume.
- `http://` addresses are rejected because the credentials are sent via HTTP basic auth
  (exception: `ALLOW_INSECURE_FIREWALL_URLS=true` for labs).
- **One address, one host:** OPNexus rejects entering the same address twice
  (upper/lower case and a trailing `/` do not count); it would double every rollout,
  alert and backup.
- **Connection check:** the third step tries the firewall before anything is saved: is it
  reachable, is the certificate accepted, is the key accepted, and which of the rights for
  the core functions the API user has (virtual IP status, rules, aliases, dashboard,
  gateways, services). It only reads. If the connection fails, **nothing is saved**, and the
  message names the reason (key rejected, insufficient privileges, certificate mismatch,
  no connection). **Create anyway** saves the host without the check, for example for a
  firewall behind NAT whose tunnel is not up yet. The setup assistant has its own short form
  with the same check when saving. Through the API the check can be enabled with
  `"verify_connection": true` (off by default so that scripts can also register
  unreachable firewalls).

### New firewall from a blueprint (since 1.43)

When a branch office or a new site gets its firewall, the same objects have to reach it every time: the aliases, the NAT entries, the rules. A **blueprint** lets OPNexus do that in one guided run, stage by stage, with the usual protections at every step. It is for a firewall that is **new**: one OPNexus has not rolled anything out to yet.

**What a blueprint is.** A small object that **points at things that already exist**; it copies nothing. It names

- **device groups** (none, one or several) and at most **one hierarchy group**: the new firewall becomes a member of them when the set-up starts, and from then on gets what targets them, exactly like every other member (see [Device groups](#device-groups) and [Hierarchical policies](#hierarchical-policies));
- **notes** on the variables and interface roles the objects use;
- **options**: a *reference firewall* whose rule order the new one follows (default: the first group member that carries all the rules; without a readable one, the order the rules were created in), and up to ten **checks at the end** (ping or TCP, run from the new firewall).

The list of variables and roles is **read from the objects**, not typed in: every `{{PLACEHOLDER}}` of an object that the groups reach is listed, interface roles (`IF_…`, see [Interface roles](#interface-roles)) separately. The notes you add are a label, a help text, the kind of value (network, address, port, text, interface), an **example** and, for roles, *required*. **An example is only grey placeholder text in the field. It is never filled in and never rolled out as a value.** The values themselves are stored per firewall as [site variables](#site-variables), as always. A role that is not marked required may be left out: the objects that use it are skipped. A missing ordinary variable or required role stops the set-up before anything is written, and the message names the variable and the objects that need it.

**Switching it on.** *Settings › Features* has the checkbox *Blueprints: set up a new firewall from a blueprint*. It is **off by default**: the menu entry (*Fleet › Blueprints*), the command-palette entry and the action *From blueprint* on the hosts page appear only when it is on, so the interface for a homelab with one firewall stays unchanged. The API answers either way.

**Who may do what.**

| Action | Permission |
| --- | --- |
| Read blueprints, runs and the schema | `policy.read` |
| Create, change, delete a blueprint; create a run | `policy.write` (a blueprint cannot be deleted while a run for it is open; a device group it names cannot be deleted) |
| The preview of a run | `policy.read` (also with an API token: it only reads) |
| **Start**, **continue** (advance) and **verify** a run | `policy.deploy`; starting and continuing also `hosts.manage`, because the group membership is set |
| **Cancel** a run | `policy.deploy`; the choice *Remove everything again* also needs `hosts.manage` |
| **Confirm** a section | `policy.write` |
| Host values | `hosts.prepare`; creating the firewall needs `hosts.manage` |

Starting, continuing, confirming, verifying and cancelling need a **browser session, never an API token**: a person is at the screen for every step that writes.

#### The wizard, step by step

Start it from *Firewalls › From blueprint*, from the blueprint list (*Set up a firewall*) or from the command palette. The state of the run lives on the server: you can leave and **continue later** (the hosts list marks the firewall *Set-up open*; a draft older than 30 days is marked in the list, never deleted by itself). You can go back up to the preview at any time; once the roll-out has started, only *Cancel set-up* is left.

**Before you start, by hand, on the firewall** (the page shows this as a checklist, and OPNexus does none of it): install OPNsense and set the WAN or LAN address at the console; create an API user with key and secret; add a rule that lets OPNexus reach the web interface; if OPNexus comes in over the WAN, switch off *Block private networks* there; create VLANs, assign interfaces and set their addresses (the Network pages), because the set-up has no network stage.

1. **Firewall.** Connect a new firewall (the form of the [setup assistant](#the-setup-assistant): name, address, API key and secret, fetch the certificate and confirm its fingerprint, with the connection check) or choose one you already added. A firewall that already has **any** roll-out is refused (`BLUEPRINT_HOST_NOT_NEW`); bring such a firewall under management with adopt and link instead. A firewall without groups is harmless, so it may exist before the run.
2. **Blueprint.** The choice shows what each blueprint needs values for. This creates the run (*Draft*). There is **one open run per firewall**.
3. **Values.** A form built from the schema. For a role you choose among the interfaces **read live from the firewall**, plus *Not on this firewall* for optional roles; if an interface is missing, the page links to *Network › Interfaces*. The values are saved as host variables. Nothing is filled in for you.
4. **Preview.** See below. Without blockers the run is *Ready*.
5. **Roll-out.** Stage by stage with a confirmation after each section.
6. **Verify and finish.** See below.

#### The preview

The preview **only reads** (the database and the new firewall) and writes nothing. It shows:

- **Preconditions:** OPNexus reaches the firewall (and its version); no maintenance blocks it; the firewall is enabled; with outbound NAT objects, the outbound NAT mode allows rolling out (OPNexus never switches the mode); the firewall has no roll-out yet; the hierarchy group of the blueprint does not take the firewall out of another one (a firewall is in at most one).
- **A verdict per object**, with the resolved values of this firewall:

| Verdict | Meaning | In the run |
| --- | --- | --- |
| *Create* | Resolved, all checks green. | Rolled out. |
| *Link* | Exactly one **exactly equal** object is already on the firewall. | Linked to it, **nothing is written**. |
| *Conflict* | Something of the same name (also a system alias) or a similar object with different content is there. | Blocks. Align the firewall or rename the object. |
| *Not applicable* | An optional interface role is not assigned here. | Skipped, shown. |
| *Value missing* | A variable or required role has no value. | Blocks. |
| *Draft skipped* | The object has a draft that is not rolled out at the firewalls it already has. | Skipped with the reason: **a blueprint never rolls out an unchecked draft as a side effect.** |
| *Busy* | A roll-out of the object is open on another firewall. | Blocks until confirmed or rolled back there. |
| *Alias missing* | A rule or NAT entry names an alias that neither the run, nor the firewall, nor a literal provides. | Blocks. |
| *Outbound mode* | Outbound NAT object, but the firewall is in automatic mode. | Blocks, with instructions. |
| *Interface differs* | A plain interface name (`opt2`) means something else on this firewall than at the other targets. | Blocks; use an interface role. |
| *Manual* | VPN object. | Not part of the set-up (see Limits). |

- **The order.** Aliases (nested ones first), then NAT, then the rules (in the order of the reference firewall; rules with *top* placement as usual), then the hierarchy rules (their position is set at the end).
- **The way into the firewall.** The [management-path check](#management-path-check) asked **once for the finished set-up** (all stages together), with the rule that carries the way in today (often the automatic anti-lockout rule) when that can be found. It also lists rules that something already on the firewall makes pointless (for example a rule covered by *Default allow LAN to any*), with a suggestion (*placement top* or a hierarchy rule before the local ones). Hints only.
- **Counters:** to create, to link, skipped, conflicts, blockers.

The preview carries a **token** over the blueprint, the firewall, its values and the ordered list of objects with their resolved content and verdict. If anything of that changes, the token changes and a start with the old one is refused (`BLUEPRINT_RUN_STALE`): you start exactly what you looked at.

#### Starting the roll-out

*Roll out* does the preparation (stage 0), and **nothing is written to the firewall if any step fails**:

1. The preview is built **again, fresh**; the token must match, no blocker may be left.
2. **Protecting the way in.** A **sure** finding of the management check needs the tick *I know* **and** the **name of the firewall typed out** (`BLUEPRINT_NAME_REQUIRED`), because the way back into a new firewall is often only the console. A *doubtful* finding is shown, it does not stop you. Whatever you acknowledged is recorded in the run and in the audit log. Every roll-out afterwards is checked again, fresh, as always. **The tick and the typed name count only for the findings that were shown at the start.** If the check of a later roll-out finds something that was not among them (hours later, another object, another set-up of the firewall), the run **pauses** with `MANAGEMENT_PATH_AT_RISK` and nothing is written for that object.
3. **Approval** (see below).
4. **A backup of the firewall's configuration** is taken (it appears under [configuration backups](#configuration-backups-of-the-firewalls)). If it fails, nothing else happens (`BLUEPRINT_BACKUP_FAILED`): it is the last way back. The backup is read while the policy lock is held, and that read has **no time limit of its own** beyond the firewall connection's: a firewall that answers very slowly holds up other roll-outs for as long.
5. In one step the firewall becomes a **member** of the blueprint's device groups and hierarchy group, and the list of objects is frozen. From now on it is a normal group member: a colleague who rolls out a group object meanwhile reaches it too.

#### The roll-out in stages

| Stage | Contents |
| --- | --- |
| 1 Aliases | nested ones first |
| 2 NAT | port forwards, 1:1 NAT, outbound NAT |
| 3 Rules | the ordinary filter rules |
| 4 Hierarchy rules | before and after the local rules, then the order is set |
| Verify | see below |

Empty stages are left out. Every object goes through the **same checked write path** as a roll-out by hand (maintenance lock, interface and alias checks, management-path check, confirmation window with automatic revert); the run adds the order and the paper trail, not a shortcut. Before each object it compares the object with the snapshot of the preview: **if it changed since** (`BLUEPRINT_OBJECT_CHANGED`) it is skipped and the run pauses.

**Sections and the confirmation window.** The window of each object begins with its own roll-out (180 seconds by default, [setting](#operating-settings-in-the-web-interface)). So that the first object of a stage does not expire before the last is rolled out, a stage is cut into **sections**: a section ends when the next object belongs to the next stage, when **half of the window** has passed since its first roll-out, or at 50 objects. **No window is ever extended.** The page roll-outs at most five objects per call and keeps calling while you watch; there is no background engine, so closing the page pauses the run, and you continue where it stood.

At the end of a section the run is *Waiting for confirmation*. The page shows the **time left** and, from a fresh read, whether **OPNexus still reaches the firewall**. Check that your own access works, then **Confirm**: that is the normal confirmation of every object of the section. If the time runs out first, the firewall takes the section back by itself and the run **pauses** (`BLUEPRINT_WINDOW_EXPIRED`); *Continue* roll-outs those objects again.

**When an object fails.** A failed object gets **one** more try on the next *Continue*. If it still fails, the run stops: no later stage builds on an object that is not there. An object in the state *revert failed* (unclear outcome) is never touched by the run; handle it on its own page with *Retry rollback*.

#### Verifying and finishing

*Verify* reads the firewall fresh: OPNexus still reaches it, every confirmed and linked object is **live under its identifier**, and the **checks at the end** of the blueprint pass from the firewall. *Verify* does **not** ask the management-path check again for the end state (only the roll-outs did, one by one, and the check of the finished set-up in the preview). If something is wrong, the run stays at this step with the list of what failed; fix it and verify again. When all is well the run is *Done*, and the summary shows what was created, linked and skipped, with links to the firewall and the audit log. VPN objects are listed there for you to roll out one by one.

#### Cancelling

You can cancel at any time. **Objects that wait for their confirmation are taken back at once**, by the function the automatic revert uses; this way back is **never** checked against the management path (it restores a state OPNexus already reached). Then you choose:

- **Keep what is confirmed.** The firewall stays a member of the groups; the next roll-out of an object of a group brings the rest. A roll-out cannot be half: every object of the groups belongs to a member, the choice only decides whether the firewall stays one.
- **Remove everything again.** Each object this run created is removed from the firewall, the last stage first (a rule before the alias it names), then the membership the run added is ended. An object the run only *linked* stays on the firewall and is no longer managed; nothing foreign is deleted. **This is risky, so you are asked twice:** once whether to remove everything, and, if the check finds that removing a rule would cut the way into the firewall, once more (*Remove it anyway?*), because the automatic revert cannot take a removal back. The backup from the start remains.

  The management-path check for the removal is asked **once for all rules together** (the confirmed ones and the ones still waiting, because rules can cover for each other), and **twice in time**: first before anything is changed, and again right before the deletions, **under the policy lock**, which is then kept to the last deletion, so that two removals cannot pass the check one after the other and cut the way in together.

  **Who may end a run with the removal.** Without the approval duty everybody who may roll out. With the duty **on for the firewall**, only an approver (`approvals.decide`) may remove; for a run that was exempt at the start (*exempt_initial*), also the person who started it. *Keep what is confirmed* is never subject to this.

A cancelled run **cannot be continued**. After *Keep* the firewall has roll-outs, so a new set-up for it is refused as well: it is a normal group member now, and further changes go the usual way. After *Remove everything again* (no roll-out left) a new run is possible.

**If the way in is lost anyway.** A first roll-out is unclear until the object has its identifier on the firewall, and the automatic revert **deletes** it again. If the firewall is nevertheless unreachable, the way back is the backup from the start, restored on the console or in OPNsense's own interface.

#### Approvals

With the [approval duty](#approvals-four-eyes-since-143) on for the new firewall, **the first run on a firewall is exempt for accounts that may approve themselves** (they hold `approvals.decide`): nothing runs on a new firewall yet, and every object the blueprint rolls out was approved where it is already active (an unchecked draft is never rolled out by a run). The exemption is written to the run and the audit log (*exempt_initial*). With the duty off, nothing is asked. **Every other account gets `APPROVAL_REQUIRED` when starting**: a run is not one stored call but a series of steps with a person at the screen, so **there is no request for a whole run**. Somebody who may approve starts it. From the moment the run is *Done*, the firewall is subject to the approval duty like any other.

**The exemption needs a proof for every object.** With the duty on, a first run starts only with objects that are **already confirmed active, with exactly this content, on another firewall that stands under the duty today**. For any other object the preview shows the blocker `BLUEPRINT_OBJECT_NEVER_APPROVED` (it names the objects) and the run does not start: roll the object out to a firewall under the duty first (with its approval), then start the run. A lab firewall that the duty does not cover proves nothing. (With *Only accounts without the approval right*, an approver rolls out directly anyway and is not asked for the proof.) **Residual risk:** the check asks "under the duty *today*", not "was under the duty when it was rolled out". A proof from a firewall that came under the duty only later still counts; closing that needs a point in time per firewall and is planned for a later release.

**A run that began without the duty.** If the duty did not apply to the firewall at the start (*not_required*) and does now, the run no longer goes on for everybody: *Continue* (`advance`) is open only to an approver, and *Remove everything again* too (the starter is no exception, he never had to ask anybody). *Keep what is confirmed* stays free for everybody who may roll out. A run on a firewall the duty still does not cover is not affected.

#### Audit

Every step is in the audit log under the kinds *Blueprint* (create, change, delete) and *Blueprint run* (create, preview blocked, start, stage, confirm of a section, object skipped or failed, cancel, rollback, verify, done). **The whole run appears as one operation**, and the roll-out entries read as a normal roll-out with the comment `Blueprint <name>`.

#### Limits

- **One firewall per run, and the firewall must be new** (no roll-out). Existing firewalls are brought under management with [adopt and link](#adopting-hand-made-rules) and normal roll-outs. One open run per firewall.
- **VPN does not run along** (no variables, no rollback there): the preview lists the VPN objects, and you roll them out one by one afterwards.
- **No network stage:** VLANs, interface assignment and addresses are created beforehand on the Network pages.
- **The bootstrap stays manual** (see the checklist above).
- The firewall's own default rules stay; rules that something covers are only shown.
- Outbound NAT needs the *hybrid* or *manual* mode; OPNexus never switches it.
- A run goes on only while a person works at the page, and **only with a browser session**, never with an API token. There is no request for a run for accounts without the right to approve.
- **The backup at the start holds the policy lock** without a time limit of its own, and *Verify* does not ask the management path again (see above).
- **The proof for the first run** may come from a firewall that came under the approval duty only later (see *Approvals* above).
- A way into the firewall that leads through **another** managed firewall is not checked (as with the management-path check in general).

### Pinning the certificate

Firewalls usually have a self-signed certificate whose name does not match the
address. Instead of switching off verification, OPNexus pins the certificate:

1. When creating, or under Firewalls › Edit, click **Fetch certificate**.
2. Compare the displayed SHA-256 fingerprint with the one in OPNsense
   (System › Trust › Certificates).
3. If it matches, confirm.

From then on OPNexus trusts **only** this certificate before credentials are
sent, regardless of whether the firewall is reached by IP or name.
If the firewall renews its certificate, the host reports "Certificate does not match the
pinned one". Then fetch and confirm again. The fingerprint comparison
is the step that secures pinning.

**A new address for a firewall.** The saved API key and secret belong to the address they were saved for. If you change the
address (scheme, host, port or path) under Firewalls › Edit, enter both again, also when the certificate is pinned. The same
applies to the API (`PATCH /api/hosts/{id}` with `api_key` and `api_secret`). Addresses are saved in one spelling: lower-case
host, without the default port and a trailing slash, an international name in its ASCII form. Old and new address,
certificate check and pin are recorded in the audit log.

The shield next to a host in the list shows which of the three states applies:

| Symbol | State | What OPNexus checks |
| --- | --- | --- |
| Green shield with a check | **Pinned** | Only the pinned certificate is accepted. |
| Grey shield | **Not pinned** | The certificate is checked against the standard certificate authorities. A self-signed firewall certificate fails this check; pin it under **Edit**. |
| Orange shield | **Not verified (insecure)** | Set with **Do not verify the certificate (insecure)** in the host form. The connection stays encrypted, but OPNexus cannot tell whether the firewall is really answering. For testing only. |

### Managing

- **Firewall list** (*Fleet › Firewalls*): status (online/offline/disabled), CARP role, cluster,
  policy group. **Open in OPNsense** jumps to the firewall's web interface.
- **The pages of a firewall** (click the name): overview, rules & aliases (also the ones
  **read live from the firewall**, including hand-made ones), configuration backups,
  services, maintenance, alarms & capacity and settings.
- **Deleting** requires the **host name**: in the interface in the confirmation dialog, through
  the API as `DELETE /api/hosts/{id}?confirm_name=<name>` (otherwise `409`). When deleting,
  the stored credentials are lost immediately.
- **Disabling** takes a host out of rollouts and queries without deleting it.
  A host to which rules, aliases or NAT are still rolled out cannot be
  deleted: otherwise OPNexus would lose track of what is there. Remove
  the roll-outs first (delete the rule or clean up the former target under "Review & roll out").

### The pages of a firewall

Clicking the name of a firewall in the list opens it. Its head keeps name, CARP role (when the firewall belongs to a cluster) and cluster name, address, status,
**Open in OPNsense**, **Open interface** (see [GUI access](#firewall-interface-through-opnexus)) and **Adopt what exists**. Below it are seven pages since 1.48,
each with its own address (`/hosts/<id>/…`) that you can bookmark:

| Page | What it shows |
| --- | --- |
| Overview | Resource usage over the last 24 hours (CPU, memory and disk, measured by OPNexus), gateways with status, loss and latency (*Refresh* reads them again), the Guarded Change line and, where it applies, the note about a blueprint run. |
| Rules & aliases (`/policy`) | The centrally managed rules that reach this firewall, with their state on it (or *not deployed*); folded, the rules as they are on the firewall now, with their origin (*automatic* for rules OPNsense creates itself, *user-defined* for the others); the same two views for aliases. |
| Backups (`/backups`) | **Back up now** and the stored backups with time and size. Each backup has *Changes* (against the previous one), *Download* (not for the read-only role) and *Restore*; see [Configuration backups](#configuration-backups-of-the-firewalls). The *restore history* appears once a restore was started: **Confirmed** means you confirmed the import, **Handed over — open** means the operation is still open, **Cancelled** means you cancelled it. |
| Services (`/services`) | The firewall's services, start and stop; see [Services and system load](#services-and-system-load). |
| Maintenance (`/maintenance`) | Reboot, updates and CARP handover of this firewall; see [Host maintenance](#host-maintenance). |
| Alarms & capacity (`/alarms`) | Open alarms and mutes of this firewall; how full its alias tables and state table are, read from the firewall when you open the page (see [Capacity check](#capacity-check-before-rolling-out-an-alias-since-143)). |
| Settings (`/settings`) | The connection (address, **replace the API key**), the site variables for `{{NAME}}` placeholders and the [interface roles](#interface-roles) of this firewall. |

### Firewalls behind NAT (management tunnel)

OPNexus must be able to reach a firewall's API. If the firewall has no public address (behind NAT,
CGNAT, mobile router), you build a WireGuard hub on the OPNexus server with the **management tunnel** (Administration › Management tunnel):
the firewall dials in **outwards** there, and OPNexus reaches
its API through the tunnel. No inbound port is needed at the firewall, it dials out over WireGuard. One UDP port at the OPNexus
server has to be reachable (see the prerequisites). The tunnel is
meant only for management; user traffic does not run through it.

**Prerequisites:** the hub is an optional container. In `.env` set `COMPOSE_PROFILES=overlay` (comma-separated with
several profiles), run `docker compose up -d`, and the UDP port `OVERLAY_PORT` (default 51820)
of the server must be reachable from the internet (port forwarding on the router of the OPNexus server). The hub
runs with the backend's image and needs only the `NET_ADMIN` capability for the WireGuard interface;
the Linux kernel module `wireguard` must be present on the server (any current kernel).

**Setting up:** switch it on in the management tunnel, enter the server's public address (DNS name or IP),
save. Then per firewall **"Add a firewall"**: OPNexus assigns a tunnel address (e.g.
`10.99.0.2`) and a pre-shared key and shows instructions with copyable values:

1. In OPNsense (VPN › WireGuard) create a **local instance**, let it generate a key pair, enter the
   tunnel address.
2. Enter the **hub as peer** (public key, pre-shared key, endpoint, allowed IP
   `10.99.0.1/32`, keepalive 25).
3. A **firewall rule** on the WireGuard interface group: TCP from the hub address to "This
   firewall", port of the web interface (443).
4. Enter the new instance's **public key** under "Key / host" in OPNexus.
5. Create the firewall as a **host** as usual, but with the tunnel address (`https://10.99.0.2`). The
   status in the management tunnel changes to "connected".

From then on everything works as with any other firewall (rules, maintenance, logs, backups,
security posture). Certificate pinning also works through the tunnel.

**The settings on the page:**

| Field | Meaning |
|---|---|
| Enable the management tunnel | Switches the hub on. While the hub container is not running the page says so and **Add a firewall** stays disabled; add `COMPOSE_PROFILES=overlay` to `.env` and run `docker compose up -d`. |
| Address of this server (as the firewalls see it) | Public DNS name or IP of the OPNexus server; add `:port` if the published UDP port differs. |
| UDP port | The port the hub listens on (default 51820). |
| Tunnel network | A private network used only for these tunnels (default `10.99.0.0/24`). It cannot be changed while firewalls are registered. |

Below, the table lists each firewall with its tunnel address, status (*waiting for the firewall's key*, *not connected yet* or *connected*) and the managed host it belongs to. Per row:
**Instructions** shows the values for OPNsense again, **Key / host** stores the firewall's public key and links the managed host, and **Delete** removes the firewall from the tunnel
(it is then no longer reachable through it).

**Security:** the hub accepts **no new connections** from the firewalls (iptables `INPUT … NEW`
dropped), so a compromised remote site reaches neither OPNexus nor other remote sites. The
proxy through which OPNexus reaches the firewalls is reachable only in the Compose network and connects
only into the tunnel network. Keys are stored as files in the volume `overlay_state` (including the hub's
private key; the full backup contains it). Each firewall has its own
pre-shared key; "Delete" removes it from the hub immediately. Hosts in the tunnel network are addressed only by IP addresses
(no DNS names). Not included: OPNexus does not perform the setup on the firewall
(for a firewall behind NAT it cannot reach it, after all); for a reachable firewall you can
alternatively distribute a tunnel with the same values under VPN › WireGuard.

### Firewall interface through OPNexus

With **Open interface** on the page of a firewall you open a firewall's web interface in a new
browser tab, **through OPNexus**. This is mainly worthwhile for firewalls behind NAT that are reachable only through the
[management tunnel](#firewalls-behind-nat-management-tunnel): your browser needs no access of its own
to the tunnel network. You log in to the firewall as usual with its user and password; OPNexus
neither knows nor stores these credentials and does not log in automatically.

**The function is off by default** and secured twice: it needs a setup on the server and
a switch in the settings.

**Setting up** (in the `.env` in the OPNexus directory):

1. **HTTPS and `COOKIE_SECURE=true`** (see [Network access and TLS](#network-access-and-tls)).
   Without secure cookies the function cannot be switched on.
2. Activate the **Compose profile `gui`**: `COMPOSE_PROFILES=gui` (comma-separated with other profiles, e.g.
   `overlay,gui`). This starts the `gui-gateway` container.
3. Set the **slot addresses**: `OPNEXUS_GUI_SITES=https://10.0.0.5:9441, https://10.0.0.5:9442, https://10.0.0.5:9443, https://10.0.0.5:9444`.
   It is the same address as in `OPNEXUS_SITES`, one port per slot. These origins must **not** be in
   `FRONTEND_ORIGIN` (otherwise OPNexus does not start).
4. **Shared secret** `GUI_GATEWAY_TOKEN` (at least 32 characters, e.g. `openssl rand -hex 32`).
5. **Ports:** `GUI_PORTS=9441-9444` (the ports from `OPNEXUS_GUI_SITES`) are the slot ports on the proxy. Set the
   entry explicitly: without it Docker assigns random free ports, so that an update does not fail on ports
   that are already taken (e.g. Portainer on 9443). `GUI_BIND_ADDRESS` determines where
   they listen; the default is `127.0.0.1` (local only). For access from the network, enter the address of the
   OPNexus machine and open the ports in the machine's firewall only for administrators.
6. `docker compose up -d`, then switch it on under **Settings › Firewall web interfaces**.
   If something is missing, the settings page names exactly what.

In the settings you also define: **inactivity** (default 15 minutes, 1 to 240), **total duration**
(default 60 minutes, 5 to 720) and the number of **simultaneous slots** (default 4, 1 to 4). Switching it off
ends all open sessions (the gateway notices at the latest after 20 seconds).

**How it is secured:**

- **Own origin:** every firewall interface runs on its own port (a "slot") and thus in its
  own browser origin, separate from OPNexus. Scripts of the firewall interface cannot read OPNexus pages or
  answers, and OPNexus rejects API requests that carry the login cookie from another origin.
- **What the gateway passes on:** it does not forward your browser's cookies (including the OPNexus session) to
  the firewall, and it does not hand the cookies the firewall sends to your browser. The firewall session exists
  only in the gateway's memory. This is about what the gateway forwards; browsers do not separate cookies by port.
- **Admins only**, only with a logged-in browser session (never with an API token). The gateway re-checks every 20
  seconds: logging out, losing the admin role or switching the function off ends the session. With
  [Sign out when idle](#login) it also ends with the OPNexus session; opening pages by a click and sending changes in the firewall interface count as input.
- **One-time ticket:** the click creates a ticket that is valid for only **30 seconds** and **exactly once** and is bound to your
  session and the slot. Afterwards it disappears from the address bar.
- **Secure firewalls only:** https address and verified or pinned certificate (see pinning); otherwise
  the button stays disabled and names the reason.
- **Time limits** (inactivity and total duration) and **audit:** under **Monitoring › Audit** (kind "GUI access")
  ticket, start and end of every session appear with user, firewall, slot and client IP. What you do in the
  interface is logged by the firewall itself, but there with the address of OPNexus; the OPNexus audit
  shows who was behind it.
- **Login protection:** the gateway allows at most three failed logins per firewall in five minutes.

> [!IMPORTANT]
> **Important: enter the OPNexus address in the firewall's login protection.** Through the gateway all
> logins come from OPNexus's address (for firewalls in the tunnel, from the hub's). OPNsense's login lockout
> (sshguard) blocks this address after several failed attempts, and with it also **OPNexus's API access**.
> Therefore add it on every firewall under **System › Settings › Administration** (Login
> Protection) to the whitelist before you use the function.

**Limitations:**

- **No WebSocket** (functions that need one do not work) and **no automatic login**.
- **At most 4 slots at the same time.** A slot stays with the same firewall per OPNexus session; if all are
  taken, close an interface or wait until it expires.
- **Cool-down:** a freed slot goes to a **different** firewall only **5 minutes** after the end of the
  last session there (same user; a still-open session counts as taken). The same firewall gets
  it back immediately. Reason: a tab of the old firewall interface may still be open and shares its cookies with the
  slot. If all slots are taken or still cooling down, OPNexus names the reason; close the
  old tabs after your work.
- **Change of the firewall address:** if the address, pinned certificate or tunnel path of a firewall changes
  while its interface is open, the session ends at the next check at the latest (20 seconds).
- **At most 64 sessions** run at the same time. A running session is never displaced by a new one; once the
  limit is reached, the new one is rejected until one ends.
- After a **restart of the wg-hub** the management tunnel needs 2 to 4 minutes until the firewalls
  have reconnected; until then the interface cannot be opened.
- With `COOKIE_SECURE=false` the function is not available.

> [!NOTE]
> **Note for operators with their own scripts:** since this function the session cookie is called
> `__Host-opnexus-session` with HTTPS, and requests to `/api` with a cookie
> and `Sec-Fetch-Site: same-site` or `cross-site` are rejected. Since 1.29 the old cookie `opnexus-session`
> is **no longer accepted** with HTTPS: whoever has not logged in again since the change has to do so once
> (scripts with a raw session cookie must use the new name; without HTTPS `opnexus-session` remains the
> normal name). Scripts with an API token (`Authorization: Bearer`)
> are not affected.

**Alternative without this function:** you set up your own WireGuard access into the firewalls' network
(e.g. at the site or on the firewall itself) and open the interface directly. This is independent of
OPNexus, but has no role check and no audit by OPNexus.

---

## Rolling out rules safely

### The flow

Centrally maintained rules (**Policy › Rules**) always follow the same path:

1. **Save draft.** This changes no firewall.
2. **Preview:** per target host the preview shows new, changed and unchanged
   rules with a field comparison. The basis is the state last saved by OPNexus.
   For rules, hierarchy rules and aliases OPNexus also reads the firewalls they are
   rolled out to (since 1.48) and shows what was changed by hand or is missing there,
   whether the roll-out writes there, and what the automatic revert restores. The revert
   restores the state OPNexus rolled out last, not the change made by hand (exception:
   aliases with site variables).
3. **Roll out:** OPNexus writes the rule and applies it. It takes effect
   immediately, but only **on probation**.
4. **Confirm:** within the window (default 180 seconds) you click
   **Confirm**. Then the change is permanent.
5. **Automatic rollback:** if it is not confirmed, OPNexus reverts the change:
   a newly created rule is removed again, a changed one is set back to its
   previous state. Whoever locks themselves out with a rule only has to
   wait.

Further rules:

- **Waiting for confirmation (since 1.48):** a bar on every page lists the changes
  that wait, with the remaining time (also in the title of the browser tab), **Confirm** and
  **Roll back**. It shows only what your account may see and offers the buttons only for what
  it may decide.
- **Several firewalls at once (since 1.48):** OPNexus writes to up to eight firewalls at the
  same time and starts their confirmation windows together when the last one is done. Every
  firewall is checked before the first one is written. The number is the setting *Firewalls
  written at the same time* (see [Operating settings](#operating-settings-in-the-web-interface));
  1 writes them one after the other as before. This covers rules, aliases, NAT, hierarchy
  rules and categories; VPN is unchanged.
- Rolling out a confirmed rule again with **unchanged** content makes
  no firewall calls. While a roll-out is open, rolling out again and
  editing are blocked.
- **After an error while applying** (configuration written, but applying not confirmed) you may
  roll out again. The way back remains the **original** state before the first attempt: a new rule is
  removed when the window expires, a changed one is reset to the confirmed state.
- If the rollback itself fails (host not reachable), the rule is shown with the
  status "Rollback failed" and needs attention. In the preview
  it can be retried specifically. A notification reports this as well.
- **Deleting** is a deliberate, immediately effective action without automatic rollback.
- If someone changes the draft, the targets or a
  roll-out between preview and roll-out, OPNexus rejects the roll-out and demands a new preview. Simultaneous
  editing of the same rule is detected (409).
- Every rule has a **history**: every change is an immutable state
  that can be loaded into the form and saved as a new draft. The history dialog starts with two blocks: the draft
  **against what is rolled out** (which fields would change on which firewall, the same table as in the preview; or the note
  that nothing is to roll out) and **what happened to this rule** (the last operations from the audit: who, what, result,
  comment, with a link to the whole audit).

### Rule fields

The form **Policy › Rules › New rule** (and the edit form) has these fields. The presets are what a new rule starts with.

| Field | What it means |
| --- | --- |
| Description | Name of the rule in the list and on the firewall. Required. |
| Interface | The firewall interface the rule belongs to (preset `lan`). The list shows the interfaces of the chosen target firewalls; you can also enter an [interface role](#interface-roles) so that the same rule means the right network on firewalls with different interface names. If an interface means a different network on the targets, the roll-out is blocked until you adjust the rule or the targets. |
| Direction | **In** (preset) or **Out**: the direction in which the traffic passes the interface. |
| IP version | **IPv4** (preset) or **IPv6**. |
| Protocol | Preset `TCP`. The list offers the protocols of the target firewalls (`any`, `UDP`, `ICMP` and others). |
| Action | **Allow** (preset), **Block** (drops silently) or **Reject** (answers the sender with an error). |
| Source, Destination | `any`, an address or network in CIDR notation, or the name of an alias. Since 1.48 a new rule presets neither: both have to be chosen, and a rule that allows everything from anywhere to anywhere says so. |
| Source port, Destination port | Optional. A port number, a range (`1024:65535`) or the name of a port alias. The field suggests well-known services by name and always inserts the number. Without an entry every port matches. |
| Rule active | Off writes the rule to the firewall switched off. |
| Log matching packets | Off by default. On writes every match to the firewall's log. |
| Position in the rule list | **At the end** (preset) or **At the very top**; see *Position in the rule list*. For a rule that is already rolled out the position is changed in the live view. |
| Device groups, Additional target hosts | The firewalls the rule is rolled out to. A group and single hosts can be combined; a firewall that is both counts once. |

A rule has no priority field: rules are checked from top to bottom and the first match wins.

### Table view, usage and overlaps

The rule list has two views (switch at the top right, your choice is remembered in the browser): **Cards** and the compact
**Table** (the default). The table shows one line per rule: action (green pass, red block, amber reject), name with
interface, direction, protocol and number of targets, source, destination, status per target and **Last hit**. Click a column header to sort;
the **Usage** filter limits the list to rules in use, unused, still collecting data or unknown.

- **Last hit** comes from the pf counters that OPNexus samples regularly (see "Rule usage"). Times are shown, not counters: every apply
  resets pf's counters. A rule that was never hit is **Collecting data** until it has been watched for 30 days, and only then **Unused**.
  For a rule on both firewalls of a pair the newest hit of any node counts, because the CARP master sees the traffic; if one node has
  no data, the rule is never called unused. Rules that are not rolled out yet show "—".
- **Overlap check:** the preview (and the dialog for several rules, see below) asks the target firewalls whether the rule would be
  **shadowed** by an earlier rule (it would never take effect) or **duplicate** one, and which later rules it would **make pointless** (for example
  a block-all on top). The check is a hint: it reads the firewalls, writes nothing, never blocks the roll-out and does not change the
  preview token. A rule that is not rolled out yet is judged by the position it would land in (end of its priority group, or the front for
  "Very top") and is therefore at most "probably"; if a firewall cannot be read the preview says so.

### Rolling out several rules at once

The list shows 50 rules at a time; search, filters and sorting cover all of them. Tick rules (the checkbox **Select all shown rules** takes the page on screen, **Select all N rules** in the selection bar the whole filtered list) and click **Review and roll out (N)**, at most 50 per run. The dialog loads
the preview of every rule; rules with nothing to roll out or with an open confirmation are listed as not rollable.

**One operation (since 1.48).** Each rule is checked on its own with the approval shown in the dialog (a changed rule is refused); a refused rule does not stop the others. The check of the management path looks at the changes of a firewall together, because they become active together. Then each firewall gets its rules one after another and applies **once**; the firewalls are written at the same time. Each rule keeps its own confirmation window and its own automatic rollback. If the joint apply fails, every rule written to that firewall is marked as failed and reverts. With the setting *Firewalls written at the same time* at 1, the rules are rolled out one after the other, each exactly like a single roll-out.

The result lists
every rule as rolled out, needs attention (written, but a target reported an error), not rolled out or skipped.
Afterwards **Confirm all rolled out** (or **Confirm all pending** in the bar above the list) confirms every open roll-out at once.

Rolling out in bulk is a roll-out in the sense of the separation of duties: operators may only do it if they may roll out at all.

### Deleting several rules at once

**Delete (N)** in the selection bar (at most 50) asks the same question as deleting one rule: keep the rules on the firewalls and only stop managing them, or delete them everywhere. Deleting everywhere removes them with one apply per firewall and **has no automatic rollback**. A rule disappears from OPNexus only after every one of its firewalls has confirmed; what could not be deleted stays and is named with the reason.

### Keyboard and bulk changes on the rules page

With the table or the cards shown, the list can be used without the mouse. **j** / **k** (or the arrow keys once a row is marked) move a cursor
through the rules that are shown (and turns the page with them); **x** selects or unselects the marked rule; **/** jumps to the search field; **e** edits, **c** clones and **d**
disables (or enables again) the marked rule; **?** shows the list (also the *Keyboard shortcuts* button above the list).

The shortcuts are off while
you type in a field, while a menu is open and while any dialog is open, and they never take Ctrl, Cmd or Alt combinations. A held key does not repeat a
change. A read only account can move and search but changes nothing.

**d** and the bulk buttons next to *Review and roll out* (**Disable**, **Enable**, **Clone**) only change the **drafts**: nothing is rolled out and no
firewall changes until you review and roll out. Each selected rule goes through the normal single-rule change, one after the other, with the version
the page loaded (a rule someone else changed meanwhile is refused and listed). A rule with a change waiting for confirmation is skipped and named.
Disable and Enable ask once for all selected rules; Clone creates a copy of each with the same targets, as a new draft.

### Management path check

The automatic rollback runs inside OPNexus and needs the way from OPNexus to the firewall's API. A rule that blocks
exactly that way cannot be taken back automatically. So the preview (and the dialog for several rules) now asks every
target firewall, read-only: for the packets OPNexus itself sends (its own address as the firewall sees it) and for
every **management source** you configured under *Settings* (the same list the rule cleanup uses), what is the verdict
before and what after this rule?

A rule that would turn a passing management packet into a block is shown with a red
warning and has to be acknowledged explicitly; without the acknowledgement the roll-out is refused (this also holds for the
API and for every rule of a bulk roll-out). The check compares the whole list, so a default-deny at the end does not
warn while an earlier rule still lets the management traffic through.

If OPNexus's own address cannot be determined
and no management source is set, the preview says it could not check (a hint, no stop). The check covers rule
roll-outs, hierarchy rules, **alias roll-outs**, taking a rule off a firewall and moving a rule, port forwards, 1:1 NAT, outbound NAT
and VPN tunnels (WireGuard, OpenVPN, IPsec).

**Removing, deleting and moving** ask the same question:

- Taking a rule off a firewall (*Remove from this host* on a former target, or deleting the central rule, which removes it from every firewall it is rolled out to) and moving a rule in the order view are refused with "would block the way OPNexus reaches the firewall" when the rule is what lets that traffic through (or the new place puts a block rule in front of it).
- An **alias** roll-out is checked against every rule on the firewall that names the alias (also through other aliases that hold it, and also rules OPNexus does not manage). An alias that drops the address OPNexus uses from a rule that lets it in is refused until acknowledged.
- Content only the firewall can resolve (URL tables, GeoIP, host names) is shown as a hint, never as a stop.
- When something is refused, the dialog names the firewalls and asks once more; "yes" repeats the action with the acknowledgement (API: `acknowledge_management_risk`, for delete as a query parameter).
- Taking a change back (rollback, *Roll back again*, confirming, taking a move back) is never checked: it only restores a state through which OPNexus already reached the firewall.
- **Reassert ordering** of a hierarchy group moves the group's rules back in front of and behind the local rules and is checked the same way (the picture after is the live list in that order). The order enforcement a hierarchy roll-out does itself is covered by the roll-out's own check.
- Where the firewall's NAT list cannot be read, or OPNexus's own address cannot be told for a VPN change, the answer is "cannot tell" (a hint for NAT, an acknowledgement for VPN, which has no way back).

Two details: the check before a real roll-out **reads the firewall again** (it does not use the one-minute copy the preview may
use), and the copy is thrown away whenever OPNexus writes to that firewall, so the second rule of a bulk run is checked
against the state the first one left. In the dialog for several rules the selected rules are also checked **together**,
one after the other as they will be written: every rule can be harmless alone and still block in combination. The server
still checks every rule on its own when it is written; acknowledging the combined warning acknowledges it for all of them.

### Comment on roll out

Every roll out (single and bulk) takes an optional **comment** (why does this go out now? ticket number). It is kept in
the audit entries of the roll-out and shown in the audit list. An administrator can make the comment mandatory
under *Settings › Separation of duties* ("Require a comment when rolling out", off by default); a roll-out without one is then
refused.

### Position in the rule list

Firewalls evaluate rules from top to bottom; the first match wins. OPNsense puts new rules **at the end**; a block rule behind a matching allow rule therefore never takes effect.
In the rule form you choose the **position** for a **new** (not yet rolled out) rule; for an already rolled out rule the field does not appear, you change its position in the "Live across all firewalls" view (see below):

- **At the end** (default, the previous behaviour): behind all existing rules.
- **Very top**: on roll-out OPNexus moves the rule before the first rule of its priority group (OPNsense only knows "before rule X" for this). Rules from the
  policy hierarchy (pre-rules) stay above. The position is set on creation and when you change it, not on every roll-out: a rule that you move later (see below) stays there.

A new block or reject rule suggests "Very top"; if it is set to "At the end", the form points this out. If only the position changes, this counts as a change in the preview (field "Position").
If the firewall rejects the move, OPNexus reports an error; the window for the automatic rollback stays armed. The rollback restores the content of the rule, **not** its position.
In configuration as code the field is called `placement` (`end` or `top`).

**Protocol "TCP/UDP":** for services that need both (e.g. DNS on port 53), choose **TCP/UDP** in the protocol field. The option is always available in rules, port forwards, outbound NAT and hierarchy rules.

### Viewing the order, moving and editing rules

The **Live across all firewalls** page shows per firewall (an HA pair together, single firewalls on their own) all rules **in the order in which the firewall evaluates them**. A badge says where the rule comes from:
**Central** (managed by OPNexus), **Local only** (created by hand on the firewall), **Hierarchy** (set by the policy hierarchy) or **System** (built in, visible only on request). For a pair, checkmarks show on which firewall the rule exists.

- **Moving:** with the arrows (to the very top, one place up/down, to the end) or by dragging onto another rule (it lands before it; the "Drop here" area at the end of the table puts it at the end). Moving happens within a priority group
  (floating rules, rules per interface, interface groups); hierarchy rules and system rules cannot be moved. For a pair the move is applied on both firewalls.
- **On probation:** the new order is live immediately but applies only on probation. A yellow notice shows the remaining time; **Confirm** makes it permanent (in the browser only, never via API token), **Revert** restores the old one immediately. Without confirmation
  OPNexus reverts it itself after the window (default 180 seconds, as with rolling out). Several moves in a row count as one series: each new one renews the window, and the whole series is confirmed or reverted together, newest first.
  If reverting fails (e.g. firewall not reachable), OPNexus reports it as a notification; until it is resolved (revert again), further moves and rolling out on this host are blocked.
- **Editing:** a central rule opens the normal editor (preview, confirm, automatic rollback). A **local-only** rule is first adopted centrally for this (only an entry in OPNexus, nothing is written; for a pair it is linked on the second firewall)
  and then edited in the same way.
- Identical rules on the firewalls of a pair are recognised by their content (description, interface, direction, protocol, source, destination, action), not by their ID.
- **Deleting a rule that is rolled out:** the dialog asks what should happen. *Stop managing, keep on the firewalls* removes the rule from OPNexus only (neither answer is preselected); nothing is sent to a firewall and the rule stays there as a local rule. *Delete everywhere* also deletes it on every firewall that has it (with the usual check and, under the approval duty, a request). The dialog lists what happens per firewall, and the approval request names the choice.
- **Tags:** the column **Managed by** shows who owns a rule: **Central** (OPNexus), **Local only** (created by hand, nothing wrong with that; adopt it to manage it centrally), **Hierarchy** or **System**. A small warning icon next to **Central** means that on a firewall of the pair OPNexus does not recognise the rule as its own: the rule ID it stored there is outdated. This typically happens when the primary pushes its rules to the secondary with OPNsense's own config sync (System › High Availability, item "Firewall rules"). The rule is in place; only the record is stale. A notice above the table offers **Check and repair**: the dialog lists what would change and whether it is certain (same rule ID as on the partner) or by content (same description and values); repairing changes OPNexus's own records only and never writes to a firewall. Certain cases are repaired automatically by the regular observation, each as an audit entry "Link repaired". A rule that carries the partner's rule ID but differs from the central rule (changed by hand on the primary and copied by the sync) is offered in the dialog as "content differs" with the differing fields; it is only repaired on request, and deploying the central rule later overwrites the changes on the firewall.

### Rules that exist only on individual firewalls

Below the list of central rules, the collapsible section **Only on individual firewalls** shows the rules that were created by hand directly on a firewall and are not centrally managed
(built-in system rules do not appear). They are grouped by firewall; an HA pair appears once because both firewalls have the same configuration. For each rule a note shows whether it exists **only there** or
**also on** other firewalls (then a central rule is usually worthwhile).

The firewalls are queried live when the section is opened, not with the page; if one does not respond, the rest stays visible.
**Adopt …** opens the adopt dialog (see "Adopting hand-made rules") on that firewall. The section is read-only: OPNexus does not change these rules.

### States of a rule

Every central rule has exactly one state, which OPNexus computes from the rule's targets and its saved roll-outs (not by querying the
firewalls). If several apply, the first one in this table wins, so a rule with an error always shows *Check errors*, however many
other things are open:

| # | State | Meaning | What to do |
|---|---|---|---|
| 1 | **Check errors** | A roll-out on at least one firewall failed or could not be reverted | Check that firewall's state, then roll out again |
| 2 | **Confirmation pending** | A roll-out is running on probation and waits for your confirmation | Confirm within the window, or let it revert |
| 3 | **Review former targets** | The rule still exists on firewalls that are no longer targets | Remove it there on purpose, or add the firewall back (see [Cleaning up targets](#cleaning-up-targets)) |
| 4 | **Targets missing** | The rule has no target firewall or group | Choose targets |
| 5 | **Target hosts disabled** | All target firewalls are disabled | Enable a firewall, or change the targets |
| 6 | **Changes pending** | At least one active target does not yet have the current version of the rule | Review and roll out |
| 7 | **Rolled out** | All active targets have the saved version | Nothing |

"Rolled out" refers to the state OPNexus saved; manual changes on the firewall are shown by the [live view](#live-view-and-drift).
A target that skips the rule (an interface role or variable that does not apply there) does not count as a change.

### Cleaning up targets

A **former target** is a firewall that was once a target of the rule and has since been taken out of its target list (or whose group no longer contains it).
OPNexus does not delete anything there on its own: the rule stays on that firewall.

- **Where you see it.** The rule list shows "· N former targets" under the rule and the status "Review former targets". In "Review & roll out" the line of such a host
  reads "Former target · stays in place".
- **Removing it.** Under "Review & roll out" a former target can be removed individually: OPNexus deletes the rule only on that host; the central rule and its other
  roll-outs remain. This takes effect immediately and **without automatic rollback**, so check the host name first.
- **Leaving it.** If you do nothing, the rule keeps working on that firewall exactly as before; it simply is no longer managed by later roll-outs.

Taking a target out of the target list on its own does not delete anything on the firewall.

### Rule lifecycle: owner, ticket, review and expiry (since 1.43)

Rules that nobody owns stay for years. The rule lifecycle puts four pieces of information on every **central filter rule** and gives you a report of what needs attention:

| Field | Meaning |
| --- | --- |
| **Owner** | A person or a team, free text up to 150 characters (owners are often not OPNexus accounts). |
| **Ticket** | Free text up to 100 characters, for example the change number that asked for the rule. |
| **Review by** | The date by which somebody has to confirm that the rule is still needed. |
| **Expires** | Date and time at which the rule is meant to end, for example a temporary access. Without the switch below it is only a reminder in the report. |

**Off by default.** Settings › **Rule lifecycle** (admins) has the switch *Switch on the rule lifecycle* and three numbers: **Review interval** (default 365 days, 30 to 1095), **Warn before review** (14 days, 0 to 90) and **Warn before expiry** (7 days, 0 to 30). While it is off, nothing of it is visible: no tab, no badges, no fields in the rule editor, no column in the API answers (`lifecycle` on a rule is empty), and every lifecycle route answers `409` with `RULE_LIFECYCLE_DISABLED`.

**Where you find it, once on.** On the rules page:

- the rule editor has a section **Lifecycle (owner, ticket, review, expiry)**; the row menu of a rule has **Lifecycle …** (also while a change of the rule waits for confirmation: the lifecycle data does not touch the draft);
- the list shows badges (*Review due*, *Review overdue*, *Expires …*, *Expiry problem*) and the chips *Review due*, *Expires soon*, *Expiry problem* that filter the list;
- the tab **Lifecycle** is the report.

**Recertification.** *Mark as reviewed* means "I looked at this rule, it is still needed". It records who and when, optionally with a comment, and moves *Review by* forward by the review interval. It is available per rule and as a bulk action on the selection, and it needs the right `policy.recertify` (held by admins and operators, also while operators may not roll out; read-only users do not have it). Setting a *new* review date in the past is refused.

**The report** (page *Lifecycle*) lists every central rule with owner, ticket, review date, last review, expiry and the state of the expiry, sorted by review date. Filters: *All rules*, *Review due* (within the warning days), *Review overdue*, *Expires soon*, *Expired*, *Expiry problem*, *Without owner*. **CSV** downloads the shown filter (`opnexus-rule-lifecycle.csv`: UTF-8 with a byte-order mark so Excel reads umlauts, comma separated, cells protected against spreadsheet formulas); the same data is in the API as `GET /api/rules/lifecycle` (`filter`, `format=csv`).

**What may be set by whom.**

| Action | Permission |
| --- | --- |
| Owner, ticket, review date | `policy.write` |
| Mark as reviewed | `policy.recertify` |
| Set, move or remove an **expiry** | `policy.deploy` |
| Remove all lifecycle data of a rule | `policy.write` (and `policy.deploy` if an automatic expiry is set) |
| Read data and report | `policy.read` |

An expiry must lie at least 5 minutes ahead and at most ten years; in the API it is an ISO 8601 time with a time zone offset. The form checks the limit while you type: because the field holds whole minutes and the request takes a moment, it asks for one more minute of room, names the earliest time it accepts, moves on with the clock and checks again when you click Save (since 1.43.1). With the [approval duty](#approvals-four-eyes-since-143) on for a firewall of the rule, an **automatic** expiry may be set, moved or removed only by somebody who may roll out *without* an approval (otherwise `RULE_EXPIRY_NEEDS_APPROVER`): an expiry puts a write on a timetable, so it needs the same freedom as the roll-out it will perform. The editor reminds you that a **block rule is lifted** at expiry.

**Where the data lives.** In a table of its own: it is never sent to a firewall, is not part of the roll-out preview or the revisions of the rule, and is not exported by the configuration as code. Changing it does not make a concurrent edit of the rule's draft conflict; it has its own version mark (`expected_updated_at`), so two people changing the lifecycle of the same rule get "changed in the meantime". Every change is in the audit log (kind *Rule lifecycle*).

With **Switch the rule off automatically at expiry** set, OPNexus does not just remind but switches the rule off through the normal roll-out, with all the usual checks.

**The automatic switch-off in detail.** A job on the OPNexus server looks once a minute for rules that have an expiry in the past **and** the switch *Switch the rule off automatically at expiry*. It acts only while the rule lifecycle is on; for every other rule the expiry stays a reminder. The first attempt is due at the expiry itself, never earlier. The job takes one rule at a time:

1. **Read-only checks first.** If any of them fails, the job writes nothing to any firewall and records the reason (table below).
2. **The management-path check, strict.** The same [check](#management-path-check) a person's roll-out goes through, with two differences: a *doubtful* answer counts as a finding like a sure one, and a firewall that cannot be read is a reason to wait. Nobody is there to tick "I know", so the job never acknowledges anything.
3. **The switch-off through the normal roll-out.** The draft of the rule is set to *off* (revision note *Expiry: switched off automatically*), then the same checked roll-out as for a person runs: maintenance lock, interface and alias checks, management-path check, confirmation window with automatic revert. It passes no [approval](#approvals-four-eyes-since-143): the decision was taken when the expiry was set, and that is where the approval duty guards it (see above).
4. **A machine check instead of "I still have access".** After the firewalls have had a few seconds to load the new rules, OPNexus reads the rule back from **every** firewall it was switched off on: the firewall answers and reports the rule as off. Only if all of them do, the job closes the confirmation window itself. If any firewall does not, nothing is confirmed and the normal automatic revert takes the change back after the window (the rule is active again, which is the safe side for access); the expiry is then *failed*. A window that would end within five seconds is not confirmed either.

The roll-out is logged under the actor **`system:rule-lifecycle`**, with the comment *Automatic expiry (rule lifecycle), set by …* naming **the person who set the expiry** (taken from the audit log; a later change of the owner or a retry does not change it). A rule that was never rolled out to a firewall is only switched off in the draft (reason *never rolled out*); a rule that is off everywhere already counts as done.

**What the job never does.** It writes the switch of this one rule and nothing else: it does **not** re-establish the order of hierarchy rules after the roll-out (an order change that nobody released would otherwise go out with it). The confirmation is **all or nothing across the firewalls**: the confirmation windows are looked at again under lock after the reads, and only if every one is still open and every firewall reports the rule off are they all confirmed; otherwise none is, and the revert takes the change back. **A firewall that is switched off in OPNexus** cannot be written to: if the rule stays active there, the expiry is *Done* with the warning *Still active on a firewall that is disabled in OPNexus* (`disabled_host`), it is listed under the expiry problems and the alarm *Rule expiry not carried out* stays until somebody deals with that firewall.

**States of the expiry.** The *Lifecycle* page and the rule's dialog show *Automatic expiry:* with one of these:

| State | Meaning |
| --- | --- |
| *Scheduled* | Waiting for the expiry (or for the next attempt). |
| *Running* / *Checking* | The job is switching the rule off, or verifying it. While it is, the expiry cannot be changed (`RULE_EXPIRY_RUNNING`). |
| *Done* | The rule is off on every firewall and the change is confirmed. |
| *Skipped* | A check said no; nothing was written. The job **tries again every 15 minutes**; after **24 hours** from the first attempt it gives up and the state becomes *Failed* (*given up*). |
| *Failed* | A write or the machine check went wrong, the job was interrupted, or it gave up. A run that died is started again by itself, but **after 3 restarts in a row, or 24 hours since the first attempt, it is *Failed*** too. There is **no new attempt on its own**; **Try again** schedules it once more. |
| *Missed* | The job saw the expiry **for the first time more than 24 hours after its date** (an outage, an old database restored), or the date fell in a time when the rule lifecycle was switched off (it is older than the moment the lifecycle was last switched on). The rule is **not switched off**, so that neither a long outage nor turning the feature on releases a wave of old switch-offs. *Try again* does not apply to this state; set a new expiry (at least 5 minutes ahead) or switch the rule off yourself. |

**Why a rule is skipped.** Each reason is shown next to the state, with the firewalls it concerns:

| Reason | What to do |
| --- | --- |
| A change of the rule waits for confirmation or rollback | Confirm or roll it back; the job comes back by itself. |
| The draft differs from what is on the firewalls | Only the off switch may differ: an unreviewed edit must not ride along. Roll the draft out or discard it. |
| Still active on a firewall that is no longer a target | Remove that target or switch the rule off there by hand. |
| A variable has no value on a firewall | Set it under the host's variables. |
| A maintenance is running (also a cluster node in a maintenance window) | Wait; the job comes back. |
| A rule cleanup is open | Finish or abort the cleanup. |
| A firewall could not be reached or read, is disabled, or the rule has no target | Fix the connection. |
| Switching off could cut the way OPNexus or an administrator reaches the firewall (also when this is only *unclear*) | Move or remove the expiry, or switch the rule off yourself while you watch. |
| Interface or alias differ between the firewalls | Align them or use an interface role. |

Failures that end in *Failed* are: the write on a firewall failed, the check afterwards was not clean, or the run was interrupted (OPNexus was stopped or switched over) and could not be finished safely. A restart or a switch to the other node loses nothing: the state is in the database, and a run that died is found again after a few minutes. What the firewalls hold decides: a change that is still armed and shows the rule off is verified and confirmed as usual; one that can no longer be confirmed is *failed*; if nothing had been written, the attempt starts again.

**Who may do what with it.** With the [approval duty](#approvals-four-eyes-since-143) on, only somebody who may roll out without approval may set, move or remove an *automatic* expiry (`RULE_EXPIRY_NEEDS_APPROVER`; this includes removing all lifecycle data of such a rule). **Try again** needs the same freedom as setting the expiry: `policy.deploy`, and with the duty on for a firewall of the rule only somebody who may roll out without approval (`RULE_EXPIRY_NEEDS_APPROVER`), because it puts the same write on the timetable again. It is offered for *Skipped* and *Failed*; a retry starts a new 24 hours of trying and an old date is no longer judged as *Missed*. In a [high-availability pair](#high-availability-warm-standby) the job runs only on the active node.

**Notifications.** Settings › Events has the switch *Rule reviews due and rule expiry problems* (on by default; shown only while the lifecycle is on). It covers three messages to the shared channels, each with a "resolved" message when the cause is gone:

- *Rule review due*: **one** summary for all rules whose review date has come (the count and the first ten with owner and date); it closes when no rule is due.
- *Rule expiring*: one per rule whose expiry is within the warning days or past and not dealt with; it says whether the rule is switched off automatically or the expiry is only a reminder. It closes when the expiry is done, moved or removed.
- *Rule expiry not carried out*: one per rule whose expiry is *skipped*, *failed* or *missed*, with the reason and the firewalls. For reasons that are normal for a while (an open change, a maintenance, a cleanup, a firewall not answering) it speaks up only after the job has tried for an hour.

The audit log (kind *Rule lifecycle*) records every outcome (done, skipped, failed, missed); a skip that repeats for the same reason every 15 minutes is written once.

**What the automatic switch-off does not prove.** The machine check proves one thing: that the firewall answers OPNexus and reports the rule as off. It does **not** prove that **an administrator** can still reach the firewall. The management-path check knows the way OPNexus itself comes in and the *management sources* you configured; it cannot know a route nobody told it about. Keep the management sources up to date, and do not use an automatic expiry on a rule your own access hangs on. The job only switches a rule off: it never deletes it and never switches it on again. A **block rule is lifted** when it expires, which may open something; the failure message and the notification are how you learn that this did not happen as planned.

**Limits.** Only central **filter rules**; not NAT, aliases, VPN or hierarchy rules. Cloning a rule does not copy its lifecycle data. A *Review by* date that nobody confirms is shown, nothing more happens to the rule.

### Live view and drift

The live views read what the firewalls hold **right now**, not what OPNexus last wrote, and compare the nodes of a cluster. They exist for rules
(**Policy › Rules › Live across all firewalls**), aliases (**Policy › Aliases › Live across all firewalls**) and NAT (**Policy › NAT › Live drift**).

- **One block per cluster**, and one for every firewall that is not in a cluster (*No cluster*). The header says how many rules there are and whether they
  are "all identical on all hosts" or how many differ. Without a second node there is nothing to compare ("No drift detection without a comparison host"),
  and the entries are shown individually.
- **Rules:** a table with description, *Managed by* (Central, Local only, Hierarchy or System; see [Viewing the order](#viewing-the-order-moving-and-editing-rules)),
  interface, source → destination and action, and for a cluster one checkmark column per node. The rules are grouped as the firewall evaluates them
  (floating rules, interface groups, rules per interface). *Show differences only* hides what is identical everywhere, *Show system rules* adds the rules
  OPNsense generates itself, *Reload* reads the firewalls again. The row actions (move, edit) are described under *Viewing the order*.
- **Aliases:** name, type and content per node; the header counts "n of m aliases identical on all hosts".
- **NAT:** the same comparison per kind (port forward, 1:1 NAT, outbound NAT), each with "n of m identical on all hosts".
- The comparison uses a fingerprint of description, interface, direction, protocol, source, destination and action; a difference in another field is not
  noticed.
- The cluster view and the dashboard point out drift; optionally a notification reports it (*Rule drift in the cluster*, *NAT drift in the cluster*).

### Adopting hand-made rules

**Rules › Adopt from firewall** captures rules that were created by hand in OPNsense
as a managed rule with its existing UUID. Adopting only reads and writes nothing to the firewall; only the first change runs through
the normal flow with confirmation and automatic rollback. Fields that OPNexus does not
know (gateway, state options, schedules) remain unchanged.

Rules that the model would distort are not adopted: inverted
interface, source or destination, several or no interface, "received on",
non-quick rule, direction neither in nor out, IPv4+IPv6 with a fixed address in source
or destination, the protocol `IPV6-ICMP` in a rule that is not IPv6 only, missing description and system rules. The interface
names the reason per rule.

> **IPv4+IPv6.** A filter rule (also a hierarchy rule) can cover both IP versions: one rule with one UUID, loaded by the
> firewall as one line per version, with common hit counters. Source and destination must then be `any`, an alias or an
> interface. Fixed addresses and networks are refused, also when a site variable turns into one on a firewall. For ICMP
> choose `ICMP`, which is ICMPv6 on IPv6. A gateway set
> by hand on the firewall limits the rule to the gateway's IP version. NAT rules stay IPv4 or IPv6, and Guarded Change
> cannot test such a rule yet (see [Deploy guarded](#deploy-guarded-from-the-rules-page)).

> **ICMPv6.** The protocol `IPV6-ICMP` is only possible with the IP version IPv6, for every rule (also port forwards and
> outbound NAT): in a filter rule with IPv4 the firewall could no longer load its ruleset. A filter rule that was saved that
> way by an older version is not rolled out; change it, or switch it off or remove it.
> If a rollback would restore such a rule, OPNexus writes it switched off and says so.

> **Order:** OPNexus sets every rule with `quick`, so the firewall evaluates
> strictly "first match wins". The order is therefore
> security-relevant, see [hierarchical policies](#device-groups-and-hierarchical-policies).

### Adopting aliases and NAT from the firewall

Like rules, **aliases** and **NAT rules** (port forward, 1:1, outbound) that were created by hand
in OPNsense can be adopted: on the respective page **Adopt from firewall**, choose the firewall, then either an
object with **Adopt** or all of them at once with **Adopt all adoptable**. This brings an existing firewall
under central management without retyping.

Adopting **writes nothing to the firewall**. OPNexus reads the object fresh from the firewall, creates it centrally
(target: exactly this firewall) and remembers the UUID from OPNsense. That is why the preview shows "no change" right afterwards,
and the next rollout after a change updates the same object instead of creating a second one. Adopting appears in the
audit log; operators may adopt (it only creates central entries), read-only users may not.

What would distort the model is not adopted. The interface names the reason per object:

| Object | Not adoptable because … |
|---|---|
| Aliases | OPNsense-internal (`bogons`, `sshlockout`, `__lan_network` …); type unknown to OPNexus (dynamic IPv6 hosts, OpenVPN group, "External"); a URL or URL table alias that needs a login; the name already exists in OPNexus; name with special characters; reference to an alias that has not been adopted |
| Port forward | several or no interface; IP version neither IPv4 nor IPv6; protocol "any"; "No redirect"; no target; linked filter rule; inverted source or destination; unknown NAT reflection value; description missing |
| 1:1 NAT | several or no interface; unknown type or NAT reflection value; mandatory fields or description missing |
| Outbound NAT | several or no interface; "No NAT" rule (`nonat`); IP version neither IPv4 nor IPv6; description missing |

Automatically generated NAT rules (anti-lockout, "Auto created rule") never appear in the list. **Nested aliases:**
an alias that contains another, not yet adopted alias waits for it; "Adopt all adoptable"
adopts both in the right order, individually the contained alias first. If it refers to an alias that can never be
adopted (e.g. of type "External"), it stays behind with that reason. **Outbound NAT** can only be adopted
if the firewall's outbound mode is hybrid or manual; in automatic mode OPNsense does not show manual rules at all,
OPNexus then points this out and does not change the mode.

Settings that OPNexus does not manage (logging and pool options on port forwards, tags, categories, static
NAT port) are never overwritten and are shown in the dialog as "Stays unchanged on the firewall".

#### Same object on several firewalls: link instead of adopting twice

If the same rule, alias or NAT rule exists on several firewalls (typically: both nodes of an
HA cluster, several sites with the same policy), you adopt it **once** and **link** it on the other
firewalls to the central object. This applies to rules, aliases, port forwards, 1:1 NAT and outbound NAT.

1. Adopt normally on the first firewall.
2. In the dialog choose the second firewall. For every entry that matches a central object **exactly**, it says
   "Already exists centrally" and offers the action **Link** (next to **Adopt as own object**). Linking adds the
   firewall as a further target to the object and remembers the UUID there. Nothing is changed on the firewall.
3. The preview then shows "no change" for this firewall. You roll out a later change to the object as usual for
   all targets together; no duplicate is created.

**What "exactly" means:** all fields managed by OPNexus are equal after the `{{VARIABLES}}` of the central object have been replaced with
the values of **this** firewall (so an alias `{{LAN_NET}}` matches `192.168.2.0/24` if that is the variable
of this firewall). For aliases, name, type, content including references to other aliases, description and
active status must match. If a variable value is missing for the firewall, the object does not match; the dialog names the variable.

**An alias that exists on a firewall already (since 1.48).** The *New alias* form says so and offers to adopt the existing one. If only the description or the categories differ, the alias can be linked and you choose which side counts; the order of the entries never counts as a difference. An alias that was never rolled out can be deleted although rules use it, when every firewall concerned already holds an alias of that name; only the entry in OPNexus goes, the firewalls stay as they are.

**Rules with other categories (since 1.48):** if a hand-made filter rule differs from the central rule only in its categories, you can link it
and choose whether the categories of the firewall or of OPNexus apply. Nothing is written to the firewall at that moment. A category may then
have to be rolled out to a firewall before the next roll-out of the rule succeeds.

**Deviations:** if there is an object with the same name (alias) or the same description (rules, NAT) whose content
differs, the dialog shows "Similar" with the differing fields (central versus firewall). Apart from the choices above (description, categories) it is then
**never** linked, not even automatically. Either align the firewall or the central object, or adopt the object separately (for aliases
this works only after a rename, because the name is unique centrally).

**Adopt all adoptable:** the dialog shows beforehand what will happen ("3 link, 2 adopt as new, 1 not adoptable"), and you
confirm. Linking happens only if exactly **one** central object matches exactly; if there are several identical ones (legacy from earlier
individual adoptions), you decide at the entry itself, and "All" adopts it as a new object. A central object is linked at most once
per run.

**Safety:** when linking, the firewall is read fresh and compared exactly once more; if something changed between display and click,
nothing is linked and the message names the fields. A second click changes nothing. The action appears in the
audit log and in the object's revisions ("Linked with <firewall>"). Roles as for adopting: operators may, read-only users
may not. If the central object has an open confirmation or an open rollback, linking happens only after it is resolved.
"Adopt all adoptable" then skips such entries (note in the result). **Important:** a linked object is treated like any managed object: if the central object is deleted or the firewall is removed from its targets, the next rollout deletes the object on this firewall as well.

#### The assistant "Take over existing objects"

Instead of going page by page you can take over everything that is already set up on a firewall in one pass: **Take over
existing objects** on the page of the firewall. The hosts page offers the same button after you added a firewall (with a successful
connection check). It needs the right to change the policy (`policy.write`).

The assistant reads the firewall and lists every object that is not managed yet, in the order in which it is taken over:
categories, aliases, port forwards, 1:1 NAT, outbound NAT, NPTv6, rules. For each object you choose **Adopt as new** (with a
matching interface variable also as a role), **Link** to an existing central object, or **Leave out**. Preselected is:

- **Link** when exactly one central object matches. If several are equal, the one that has the same UUID on the cluster
  partner wins; if that does not decide it, nothing is preselected.
- **Adopt as new** when there is nothing equal or similar.
- **Leave out** for similar but different objects (the difference is shown below), when only the description differs, when
  the matching object waits for a confirmation, when a needed alias is not selected, and for everything that cannot be
  taken over.

**Many aliases, only the description different:** from two such aliases on, a choice for all of them sits above the
list: link and keep the descriptions from OPNexus, link and take those of the firewall, or leave all out. Single rows can
still be changed afterwards. Nothing is written to a firewall by this.

**Second node of a CARP pair:** give both nodes the same cluster name and take over one first, then the other. The equal
objects of the second are preselected for linking, so no duplicates are created.

After **Take over selection** and the confirmation OPNexus works through the selection in the right order. If one object
fails (for example because it changed in the meantime), the others are still taken over. The summary names what did not work
and why, what cannot be taken over at all and what you left out. If one kind of object cannot be read (for example outbound
NAT in automatic mode), the reason is shown and the other kinds stay usable.

The assistant **writes only to the OPNexus database, never to the firewall**. The same rules apply as for the single
take-over. Firewall accounts, IDS profiles and VPN are not part of it; they have their own pages.

---

## Device groups and hierarchical policies

Two ways to say **which firewalls a central object applies to**, so that you do not have to pick hosts one by one:

| | [Device groups](#device-groups) | [Hierarchical policies](#hierarchical-policies) |
|---|---|---|
| What it is | A flat list of hosts, for example *Branch offices* | A tree of groups, for example *Company › Region › Site* |
| A host can be in | Several groups | At most one hierarchy group |
| Used by | Rules, aliases, NAT, VPN objects and rollout waves choose groups (and single hosts) as targets | Rules with a **pre** or **post** position inside the tree; aliases and NAT can target a subtree |
| Order | Does not matter | Matters: top group first for pre rules, most specific first for post rules |
| Where | **Policy › Groups** | **Policy › Groups › Policy hierarchy** |

Use groups when you simply want to address a set of firewalls (and to build rollout waves). Use the hierarchy when rules should be inherited down an organisation and the order between levels
matters. Both are independent of [HA clusters](#ha-clusters-and-carp): a cluster is two nodes of one firewall, a group is a set of firewalls.

### Device groups

**Policy › Groups** bundle hosts for targeted roll-out. A host can belong to
several groups; groups are independent of HA clusters. A rule
can have several groups **and** individual hosts as targets. On roll-out the
current members are merged and deduplicated, disabled hosts
skipped. New members receive a rule only at the next roll-out.

- The group form (**New group**) asks for a *Name*, a *Description* and the *Members*, chosen from your firewalls. Saving changes no firewall; the new members receive the group's rules at the next roll-out.
- Before saving an existing group, the interface shows the effects:
  new and removed members and targets per rule.
- Groups that are still in use (by rules, aliases, NAT, **VPN objects** or
  rollout waves) cannot be deleted.
- "Create rule for this group" opens the rule form with the group
  preselected.

### Hierarchical policies

**Policy › Groups › Policy hierarchy** is a group tree with **pre** and
**post rulebases**. A rule attached to a parent group is
automatically rolled out to all hosts of the group and its subgroups, in
the correct order:

- **Pre rules:** the top group first. An organisation-wide pre rule
  wins over anything more specific.
- **Post rules:** the most specific group first, close to the host-local default deny.

A host belongs to **at most one** hierarchy group (set in the host form). Aliases and all NAT kinds can likewise target a subtree,
but deliberately have no pre/post. The order is changed by drag and drop or
with the arrows. **Re-establish order** then brings already rolled out rules
onto the firewall; after normal rule, alias and NAT roll-outs
this happens automatically. OPNexus rejects cycles in the tree and the deletion of referenced groups.

If sorting fails after a successful roll-out, the roll-out shows
**error** instead of "open": a rule that is live but sorted wrongly is
wrong in a security-relevant way, not just unconfirmed. OPNsense does not move legacy and automatic rules,
and OPNexus does not touch them.

---

## Aliases and NAT

**Aliases** (host, network, port, group, MAC, ASN, GeoIP, URL, URL table) are maintained centrally and
follow the same flow with preview, confirmation and rollback as rules.

**Used by.** The button *Used by …* on an alias lists the centrally managed rules, port forwards, 1:1 and outbound NAT entries,
hierarchy rules and other aliases that refer to it (rules that only exist on a firewall are not included). An alias that is still
used cannot be deleted; the refusal names what uses it.

**NAT** (Policy › NAT) comprises **port forward**, **1:1 NAT**, **outbound NAT** and **NPTv6**
with separate forms. All of them have draft, preview, roll-out, confirmation,
history, duplicate, targets (groups, hosts, hierarchy), rollback retry and
a live view of the entries active on the firewall, separated into
automatic and configured ones.

- **Port forward** does not create a filter rule: a matching rule must exist
  separately.
- **Outbound mode:** OPNexus reads the global mode and checks it before every roll-out.
  Only `hybrid` or `advanced` (manual) allow manual rules; with `automatic`,
  `disabled` or an unknown mode the roll-out aborts with
  `OUTBOUND_MODE_BLOCKS_PUSH`. OPNexus never changes the global mode. Set it
  in OPNsense under Firewall › NAT › Outbound to "Hybrid".
- NAT drift detection compares the nodes of a cluster and reports
  deviations.

### Alias fields

The form **Policy › Aliases › New alias**:

| Field | What it means |
| --- | --- |
| Name | Letters, digits and underscores only, up to 64 characters. Rules, NAT entries and other aliases refer to the alias by this name. Required. |
| Type | **Host(s)**, **Network(s)**, **Port(s)**, **Network group**, **MAC address(es)**, **BGP ASN(s)**, **GeoIP (countries)**, **URL (address list)** or **URL table**. The type decides which fields the form shows and what the content may contain. |
| Content | One entry per line (empty lines are dropped): hosts as IP address, address range or host name (without `/32` or `/128`; use the type **Network(s)** for networks), networks as CIDR (`10.10.120.0/24`), ports as number or range (`8080`, `8000:8100`), a network group as alias names that it combines, MAC addresses (`00:11:22:33:44:55`), ASNs as number (`64512`). |
| Description | Optional text. |
| Alias active | Off writes the alias disabled. |
| Policy hierarchy | Optional. Rolls the alias out additionally to all current and future firewalls in this subtree of the hierarchy (see *Hierarchical policies*). |
| Device groups, Additional target hosts | The firewalls the alias is rolled out to. |

**BGP ASN and IP version (since 1.48).** For a BGP ASN alias you can choose IPv4 only or IPv6 only. Without a choice OPNexus sets no restriction;
what the firewall loads then depends on its own setting.

### GeoIP, URL and URL table aliases (since 1.48)

| Type | Content | Extra fields |
| --- | --- | --- |
| GeoIP (countries) | Countries, picked by search or as a whole region | IPv4, IPv6 |
| URL (address list) | One `http(s)` address per line; the firewall loads the list on roll-out | – |
| URL table | As URL | *Reload*: hourly to weekly |

**GeoIP needs a database on every target firewall** (Firewall › Aliases › GeoIP settings, enter a download address there, e.g. from MaxMind). Without it the firewall
loads the alias empty and reports no error. OPNexus shows the state per target in the form and in the preview and **does not roll out** while a target lacks the database
(`409 GEOIP_NOT_CONFIGURED`). If the state cannot be read (missing privilege), a note is shown and the roll-out stays possible.

**Check after the roll-out.** Only the firewall knows what is in the table: a list that cannot be reached gives an **empty table without an error**, and a list can
contain addresses you need yourself. While the change waits for its confirmation, OPNexus reads the number of entries per firewall and asks whether the address of
OPNexus, your own address or a single configured management address is in the table. If it is: **do not confirm**, and the change is taken back. Later the check can be
repeated with *Check the loaded table*. Whole management networks are not checked here.

**Addresses with access tokens are secret.** OPNexus stores them in full (the firewall needs them) but shows them only masked (`?token=***`) everywhere: interface,
API, preview, history, search, audit, error texts, configuration export and backup comparison. A masked line that is saved or imported unchanged keeps the stored
address; if it is changed, the full address has to be entered again. An alias with a masked address therefore cannot be duplicated without typing the address again.
**Outside OPNexus:** OPNsense writes the address it fetches, token included, into its own firewall log.

A URL list that needs its own login (Basic/Bearer) is not adopted from a firewall. In *configuration as code* the fields are `proto` (GeoIP) and `update_hours` (URL
table, whole hours).

### Block list: block an address on all firewalls (since 1.48)

**Set up once** (Policy › Block list › *Set up the block list*): pick firewalls or device groups and the interface (usually `wan`; a role such as `{{WAN}}` works too).
OPNexus creates the alias `OPNexus_Blocklist` and two block rules (IPv4, IPv6) that stand **at the top** of their interface and log. Rolling out works as always: first
the list, then the two rules under *Firewalls*, each with preview and confirmation.

**Blocking.** *Block an address* (or the block symbol on a log line and under *Top blocked sources*): IP address or network, reason, duration (24 hours by default,
also permanent). The entry changes only the draft; it takes effect when the list is rolled out on the *Block list* page, with approval duty, capacity and access checks
like every alias roll-out.

Removing an entry by hand changes only the draft as well: the block is gone once the list has been rolled out again. The list holds
up to 500 entries (and at most 8000 characters).

**Refused** are addresses that hit your own address, OPNexus (as the firewall sees it), an address of a firewall, the standby server, the management overlay or the
management sources, as well as local and special addresses and networks wider than `/8` (IPv4) or `/16` (IPv6). **To be confirmed** are private addresses, directly
connected networks and firewalls that could not be checked.

**Open connections carry on.** A block stops new connections. *End connections* removes, on request, the open states from and to the address on the firewalls that hold
the block (permission `policy.deploy`, API privilege *Diagnostics: Show States*).

**Rules evaluated before.** OPNsense evaluates *floating* and interface group rules before interface rules. If one of them allows the traffic, the blocked address gets
through anyway. The *Firewalls* page names such rules per firewall.

**Expiry.** OPNexus removes expired entries itself, lifts the block on the firewalls without an approval, reads the result back and confirms. Each firewall gets only
what was rolled out there last, minus the expired addresses: changes of the list nobody has rolled out do not go with it. An address that somebody has taken off the
alias on the firewall itself is not written back (the audit log names it); one that was added there by hand is replaced. An address counts as lifted only when the
firewall bears that out: if you confirm a rollout of the list while an entry has expired, OPNexus writes that state once more and reads it back, because *Confirm*
alone does not prove that the write arrived. Every firewall is handled on its own. If
one cannot be reached, the block stays lifted on the others, and OPNexus tries that one again every 15 minutes. After three tries a notification is sent (*Expired
block not lifted*). A failed rollback of the block list on a firewall has to be settled by a person (*retry rollback* at the alias); then OPNexus lifts the expired
block there too.

The job looks for expired entries every minute (in a high-availability pair only on the active node) and records what it does in
the audit log under `system:blocklist-expiry`. A firewall in maintenance or locked by Guarded Change is tried again like an
unreachable one. While a roll-out of the list still waits for its confirmation on a firewall, that firewall is handled after it.
Disabled firewalls are not written.

While the block list is set up, the content of the alias belongs to it: it cannot be changed by hand, by import or by deleting (targets and description can).
*Dissolve the block list* forgets the entries; alias and rules stay as ordinary objects.

### Capacity check before rolling out an alias (since 1.43)

The packet filter of a firewall has one hard limit that an OPNexus change can hit: **the number of table entries over all alias tables together**. Every alias except a port alias is a pf table, and an alias that contains another alias is loaded into that alias's table too. When the limit is exceeded, the firewall refuses to load the table; OPNexus would roll the change out, get an error and roll it back. The capacity check warns before that.

**Where you see it.** In the preview of an alias roll-out, for each target firewall (an HA pair is read node by node, because the limit and the built-in tables differ):

| Verdict | Meaning | Effect |
| --- | --- | --- |
| *(nothing)* | Plenty of room. | No hint; the dialog looks as before. |
| **Tight** | After the roll-out about N of the limit's entries (more than the warning share, default 80 %) would be in use; the hint shows the numbers and what the firewall holds today. | A hint only; never blocks. |
| **Not exactly countable** | Parts of the alias cannot be counted (host names, lists from the internet such as URL tables, GeoIP, ASN) **and** even the entries that are certain already reach the warning share. | A hint with the certain minimum. With plenty of room it stays silent, otherwise every alias with one host name would warn. |
| **Exceeds** | The entries that are **certain** (literals and fully resolvable nested aliases) already lie above the limit. | **The roll-out is refused** (`409 CAPACITY_EXCEEDED`); there is no confirmation to override it, because the firewall would not load the table anyway. Reduce the alias or make room first. |
| **Could not be checked** | The firewall did not answer, the API key may not read it, the answer was unusable or the firewall reports no limit. | A quiet note; **never blocks**, OPNexus does not guess. |

The hint stands at the top of the preview, above the list of changes. A long alias (more than nine lines) shows its first eight lines in the preview and on the alias card, with *Show all N entries* to open the rest (since 1.43.1). The roll-out reads the firewall afresh before it writes; the preview may use a copy up to a minute old. An alias that is already on the firewall with exactly this content is not checked. When a roll-out is refused or has the verdict *tight*, the numbers are recorded in `details.capacity` of the audit entry of the request.

**Setting.** Settings › Operation › Rollouts and firewall access › **Warn when tables fill up**: the warning share, default **80 %**, 50 to 99. It is a hint threshold only; the refusal on a certain overflow does not depend on it, and there is no switch to turn the check off (below the threshold it is invisible).

**The Capacity card on the page *Alarms & capacity* of the firewall.** Table entries used and limit (with percent), firewall states current and limit, and the five largest tables. It is read from the firewall when you open the page, nothing is stored. Rules and memory are not shown because the firewall gives no limit that can be read for them.

**What it needs from OPNsense.** No new right: reading the table limit uses the right OPNexus already needs for aliases (*Firewall: Aliases* or *Firewall: Alias: Edit*), the number of states the dashboard right (*Lobby: Dashboard*). See [OPNsense privileges for the API user](API-RECHTE.md).

**Limits, honestly.**

- **Only aliases.** Rules add no table entries, and pf has no limit on the number of rules that could be read, so there is no check for rules, and none for memory.
- **A conservative minimum, an estimate for the rest.** Entries are counted as the firewall counts them: unique strings (`10.0.0.1` and `10.0.0.1/32` are two). Content OPNexus cannot resolve (host names, URL tables, GeoIP, ASN, MAC) is estimated from the table sizes the firewall reports today, and counts only towards the hint, never towards a refusal. How much room pf needs briefly while it replaces a table is not readable and is not counted; the warning share leaves room for it.
- **The benefit is modest for hand-kept aliases.** The content of an alias is limited to 8000 characters in OPNexus, so one alias adds about a thousand entries at most (with nested aliases a multiple of that), against a limit that by default starts at 1 million entries on a small firewall and is 10 million from about 7 GB of memory. The check therefore matters mainly on firewalls whose tables are already nearly full (large URL, GeoIP or ASN lists, little memory), and it helps most by **showing the numbers** and sparing you the write-error-rollback round.

### NAT fields

**Policy › NAT** has three forms. In all of them *Interface*, *Description*, *Enabled*, the targets (device groups and additional hosts)
and the optional *Policy hierarchy* work as for rules and aliases. Source and destination take `any`, an address or network in CIDR
notation, or an alias name.

**Port forward** (redirects traffic that arrives at an address and port to a host inside):

| Field | What it means |
| --- | --- |
| IP version, Protocol | IPv4 or IPv6; protocol preset `TCP`. |
| Source, Source port | Who the traffic comes from. The port is optional. |
| Destination, Destination port | What the traffic is addressed to, usually the firewall's WAN address and the public port. The port is optional. |
| Translation target | The internal address (or alias) the traffic is redirected to. Required. |
| Translated port | The port on the internal host, if it differs. |
| NAT reflection | **System default**, **Enabled** or **Disabled**: whether internal clients that use the public address reach the redirect too. |

A port forward does not create a filter rule. A matching rule has to exist separately; the form says so.

**1:1 NAT** (maps a whole external address or network to an internal one):

| Field | What it means |
| --- | --- |
| NAT type | **BINAT (bidirectional)** or **NAT (outbound)**. |
| External network | The public address or network (IP/CIDR). Required. |
| Source, Destination, Invert source, Invert destination | Which traffic is mapped; *Invert* means "everything except". |
| NAT reflection | **System default**, **Enabled** or **Disabled**. |
| Log | Writes matches to the firewall's log. |

**NPTv6** (page of its own *NPTv6* under *Policy › NAT*; IPv6-to-IPv6 prefix translation, RFC 6296; OPNsense 24.1 or newer): translates an **internal prefix** (for example a private range such as `fd00:1234:5678::/48`) one to one into an **external prefix of the same length** (`2001:db8:abcd::/48`), without keeping state. The firewall does not change the lower bits, so the translation can be undone without a table.

| Field | What it means |
| --- | --- |
| Interface | The interface the translation sits on (an interface role such as `{{IF_WAN}}` is allowed). |
| Internal prefix | IPv6 prefix as used inside. Required; a site variable `{{NAME}}` is allowed. |
| External prefix | Optional, same length as the internal prefix. |
| Track interface | Optional: takes the external prefix from this interface (DHCPv6 prefix delegation). **Not together with an external prefix**: OPNexus refuses that already when you save (error `NPT_TRACKIF_AND_DESTINATION`), as the firewall would. The interface needs a prefix ID (it must get its prefix by DHCPv6 prefix delegation): without one the firewall refuses the rule when it is rolled out ("The rule interface requires a prefix ID for association"), which the preview announces with the warning *A track interface only works if …* (`trackif_needs_pd`). |
| Log, enabled | As with 1:1 NAT. |

Leaving **both** empty is allowed: OPNexus does not refuse it, the firewall decides. It then uses the address of the rule's interface; newer OPNsense versions accept that only for an interface with an automatic (SLAAC) or static IPv6 address, so the preview says so. What the firewall refuses at the roll-out appears on the firewall's line as one readable sentence (field and the firewall's own message), not as raw data. The flow is the same as for 1:1 NAT (draft, preview, roll-out with automatic revert, confirm; adopt, live view and live drift; configuration as code section `npt`; approvals `npt.deploy`, `npt.delete`, `npt.remove`). Before the roll-out the preview also reads each target: does it have NPTv6, may the API user use it, does it only **receive** the HA sync item *NAT* from its partner (then a rule written there would be overwritten by the next sync: the roll-out is refused, roll it out to the partner or to both) and does the rule overlap another one on the same interface. If the HA sync replaced the rule by its copy from the partner, OPNexus finds it again under the partner's identifier before it writes and records that as *Link repaired* in the audit trail (since 1.48 also for 1:1 NAT, outbound NAT, port forwards and aliases; for these the two firewalls need the same cluster name). The order of NPTv6 rules and their categories stay as they are on the firewall. Required OPNsense right: *Firewall: NAT: NPTv6* (`page-firewall-nat-npt`). **U2 fixes:** the open tab is in the address (`/nat?type=npt`), so a link or a reload lands on the same tab. The review names the fields in words (*Track interface*), shows the switches as Yes/No and says what happens on that firewall (*Will be created on this firewall*). A roll-out that was not confirmed in time is taken back, and the card of the rule keeps saying so (*taken back automatically*) until the next roll-out, also when nothing is left on the firewall; the history of the rule lists the roll-outs, confirmations and roll-backs with time and firewall (`GET /api/npt/{id}/events`, right `policy.read`).

**Outbound NAT** (rewrites the source address of traffic that leaves a network):

| Field | What it means |
| --- | --- |
| IP version, Protocol | IPv4 or IPv6; protocol preset `any`. |
| Source, Source port, Invert source | Which traffic is translated. |
| Destination, Destination port, Invert destination | Where that traffic goes. |
| Translation target | The address the source is changed to. **Empty means the interface address.** |
| Translated port | Optional port after translation. |

Manual outbound entries only work while the firewall's global outbound mode is `hybrid` or `advanced`; see above.

### Categories (since 1.47)

**Categories** (Policy › Groups › Categories) are the labels OPNsense lets you put on firewall rules. OPNexus keeps their **name** and **colour** once and rolls them out to your firewalls, so the same category exists everywhere with the same name and colour.

| Field | What it means |
| --- | --- |
| Name | 1 to 64 characters, no comma. The name identifies the category on every firewall (the firewalls give it different internal identifiers); names are compared without regard to case. |
| Colour | Optional, six hex digits (for example `3366ff`) or empty. The editor offers a colour picker and a text field. |
| Targets | Device groups and single firewalls, as for aliases. |

The flow is the one of an alias: draft, preview, roll-out with automatic revert and confirmation, history, delete (also off the firewalls), adopt (take over categories a firewall has already), configuration as code (section `categories`) and approvals (`categories.deploy`, `categories.delete`, `categories.remove`; they belong to the area *policy*). A category needs no *apply* on the firewall and changes no traffic.

**Taken over, not overwritten.** If a firewall already has a category of that name, the roll-out takes it over: no second category is created, only its colour is set; the preview says so beforehand. If OPNexus has no colour for the category and never set one there, the colour on the firewall stays. A rollback puts the old colour back and **never deletes** a category OPNexus did not create. Taking a category off a firewall (remove, delete) deletes it there only if OPNexus created it; a category that was there before is only let go of. OPNsense also refuses to delete a category a rule still uses; the message is shown. A category OPNsense made by itself from a rule (marked *automatic*, it deletes it again when no rule uses it) is not offered for adopting; rolling out a central category of the same name takes it over and removes the mark.

**HA pairs.** The sync item *Firewall Categories* is separate from *Firewall Rules*. A firewall that only **receives** that item from its partner is refused (a category written there would be overwritten by the next sync): roll out to the partner or to both. If a pair syncs rules, aliases or NAT but **not** the categories, the preview warns that copied rules then point at a category the partner does not have. If the sync replaced the categories, OPNexus finds the category again by its name before it writes and records *Link repaired* in the audit trail. Required OPNsense right: *Firewall: Categories* (`page-firewall-categories`).

**Permissions.** Reading needs `policy.read`, creating and changing drafts and confirming `policy.write`, rolling out, removing and deleting `policy.deploy` (the same rights as for aliases). A role without one of them sees the control greyed out, with a lock and the name of the missing right.

**Deleting is checked first.** Before a category is deleted, OPNexus reads on every firewall where it would delete it whether a rule still uses it. If one does, **nothing is deleted anywhere** and the message names the firewall and the number of rules: take the category off those rules first. If the check cannot be read, nothing is deleted either (try again when the firewall is reachable). A category that a rule or alias in OPNexus still carries cannot be deleted either.

**Putting categories on rules and aliases.** The editor of a central rule or alias has the field **Categories**, with the colour of each category, and a switch **Manage categories with OPNexus**. Switched off (the default for everything that exists), OPNexus never sends categories: what the firewall has stays as it is. Switched on, exactly the selection is written with the rule or alias, and an **empty selection removes all categories** there. A category can only be put on an object where the category itself has been rolled out: the preview says so for every firewall that lacks it, and nothing is written until you roll the category out there first. Each firewall has its own internal identifier for a category, so OPNexus writes the one of that firewall; after an HA sync replaced the categories it finds the category again by its name. The rule list and the alias list show the categories as small coloured tags and can be **filtered by category**. Configuration as code has the field `categories` (names) on rules and aliases. *Adopting* a hand-made rule or alias takes its categories over by name and creates a missing category centrally (nothing is written to the firewall); categories that cannot be matched (for example the same name in another spelling) stay as they are on the firewall, and the object is then taken over without managing its categories. The same applies if the colour of a category cannot be read from the category list of the firewall (a link is then refused). You need `policy.write` to change the field. Several categories on one rule are written as a comma-separated list of the firewall's identifiers; one category as a single identifier has been verified on a firewall (OPNsense 26.7); the list for several categories follows the way OPNsense writes every multi-select field but has not been tried on a firewall yet.

### Site variables

With **variables** you maintain an object once and roll it out to firewalls with different networks.
Write `{{NAME}}` (capital letters, digits and `_`, starting with a letter) in a field of a
**rule** (also a hierarchy rule, since 1.48), an **alias**, a **port forward**, a **1:1 NAT** or **outbound NAT rule**, for example as
source `{{LAN_NET}}` or as description `Access {{SITE}}`. You set the value per firewall on its *Settings* page
under **Site variables** (`192.168.7.0/24`, `Branch North`, …). The page automatically lists all
placeholders used by the objects destined for this host and shows which ones still have no value.

- **Resolved per host:** preview, roll-out, the change counters and the audit see the real values of the
  respective host; if a value changes, a change appears only for that host. The centrally stored
  object keeps its placeholders.
- **If a value is missing, nothing is sent:** the preview marks the host with "Variable missing", the roll-out
  is rejected before any host has been touched, and as a last safeguard OPNexus sends no request
  to a firewall that still contains a placeholder.
- **Names** in `{{…}}` consist of capital letters, digits and `_`. OPNexus refuses anything else in a filter or hierarchy rule when you save.
- **Values** may contain letters, digits and `. : / , @ + - _` as well as spaces (at most 255 characters);
  they are inserted literally, never evaluated as a pattern or as a further placeholder.
- **Lists in aliases:** if a variable in the **content of an alias** has a comma separated list as its value, each item becomes
  an entry of its own. `{{CHROMECAST_STREAMERS}}` with the value `192.0.2.110, 192.0.2.111` becomes two entries,
  `!{{CHROMECAST_STREAMERS}}` two exclusions: what stands around the placeholder in that line applies to every item. Spaces around
  items and empty items are dropped. If **one line** holds two variables with a list value, nothing is guessed: the preview marks
  the firewall and the roll-out is refused before anything is written. This does not apply to the alias types **URL** and
  **URL table** (a comma can be part of an address), and only to values from variables: lines you write into the alias yourself
  are never split. The limit of 255 characters per value stays.
- **One rule for several sites:** if a rule or NAT entry has more than one target firewall and names an alias, that
  alias has to have the same content on all targets. The exception is an alias managed in OPNexus with a site variable in
  its content: it may differ per site. Such an alias is compared with its definition on every target that can be read, also
  when all targets show the same entries, and so are the aliases nested in it (an alias made by hand in there has to be the
  same everywhere). A rule or NAT entry that is switched off matches no traffic: rolling it out does not compare aliases,
  so an expired rule is switched off even while an alias is not rolled out. For that, **roll it out to all targets first and confirm the roll-out**, then roll
  out the rule. Every firewall has to hold exactly what the current definition gives for it (type, enabled, entries). The
  rule is still refused when the alias was changed by hand on a firewall, when a changed value or content has not been
  rolled out yet, when a variable is missing or when a firewall cannot be read. Aliases without a variable and aliases made
  by hand have to be the same everywhere.
  Rolling such an alias out again **writes the definition back** (since 1.48): the preview and the roll-out compare a
  centrally managed alias with site variables with what the firewall holds, show the difference and, unconfirmed, put the
  hand change back like any other roll-out. A firewall that cannot be read is named and not written. An alias **without**
  variables is different: rolling it out again does not overwrite a change made by hand while nothing has changed in
  OPNexus. The preview shows the change (undo it on the firewall, or with [Baselines](#baselines), if you have set one).
- **Not** supported: placeholders in VPN tunnels (there the values go directly into the
  object); variables for device groups (default values) do not exist, every host has its own. Operators may
  maintain variables; whether they may also roll out is governed by [separation of duties](#users-roles-and-login).

### Interface roles

Two firewalls do not always have the same interfaces: one has a guest VLAN as `opt3`, the other none at all, or the same VLAN
is called `opt5` there. Because the OPNsense identifier (`opt3`) is only a number from the assignment order, a central rule with
`opt3` could hit the wrong network on the second firewall. OPNexus rejects this ("Interface … does not mean the same
network on all targets"). With **roles** you do not need dummy VLANs for this.

1. On the *Settings* page of the firewall under **Interface roles** create a role (name e.g. `GUEST`) and choose the interface of **this** firewall.
   Each firewall does this for itself: `fw-1` assigns `opt3`, `fw-2` assigns `vlan0.20`, `fw-3` assigns nothing.
2. In the rule (or port forward, 1:1, outbound NAT) choose the role in the **Interface** field. `{{IF_GUEST}}` is stored.
3. The preview shows the real interface per firewall. `fw-3` appears as **"Role not assigned · skipped"** and is not
   touched; this is not an error.

- **Nothing is guessed:** a role only takes effect where you assigned it. Without an assignment the firewall does not get the rule.
  If all targets lack the role, nothing is rolled out (message "Role … is not assigned on any target").
- **Checked live:** when saving the assignment and once more before rolling out, the interface must exist on the firewall.
  If it has been removed there in the meantime, the request is rejected before anything is written.
- **Adopting and linking:** this is how you gather existing, hand-made rules centrally: first assign the
  role on every firewall. When **adopting** the rule on the first firewall, the dialog offers, next to "Adopt", the button **"Adopt as role GUEST"**
  (only if this firewall has assigned the role to exactly this interface; rules, port forwards, 1:1 and
  outbound NAT). The central rule then carries `{{IF_GUEST}}`. On the further firewalls the equivalent rule appears as
  **"Link"**: it matches if `GUEST` points there to the interface on which the rule sits (exact comparison after resolution,
  as with [site variables](#site-variables)). Without an assignment or with a different interface only the difference is
  shown, never linked. Adopting and linking write nothing to the firewall.
- **Optional:** plain identifiers (`lan`, `wan`, `opt3`) work as before, including the check for the same meaning.
  The interface field contains either an identifier or exactly one role, never a mixture.
- **Config as code:** roles are stored like other variables in the `variables` section (`IF_GUEST: opt3`) and as `{{IF_GUEST}}` in the
  interface of the objects.
- **Policy hierarchy:** hierarchy rules can also carry a role as interface. The order of inherited rules (pre/post) is established per
  firewall on the actual interface; a host without the role does not get this rule and does not carry it in
  its order. The other fields of a hierarchy rule can hold placeholders too (since 1.48); if a target firewall lacks a value, nothing is
  rolled out.
- **Not** supported: roles for device groups (each firewall assigns for itself).

---

## Network and host system

### Network (per firewall)

The **Network** area manages **interfaces**, **VLANs**, **virtual IPs**,
**gateways** (including gateway groups), **routes**, **DNS** (Unbound entries,
forwards and DNS over TLS), **DHCP** (dnsmasq hosts and ranges, Kea subnets and
reservations) and **devices** (LAGG, bridge, loopback, GRE, GIF, VXLAN). These
objects are firewall-specific, so there is no central copy and no
multi-host roll-out: the firewall is the source of truth. The DNS and DHCP pages also
show things that OPNexus only reads and does not manage: the whole Unbound of all
firewalls, the ISC DHCP configuration, leases and checks (see below).

**Flow of a change:**

1. **Preview:** OPNexus reads the live state and shows differences, risks,
   warnings and blocks.
2. **Execute:** OPNexus reads the state again and refuses if it has changed
   in the meantime. Risky changes additionally require the
   entry of the firewall name. Then: save a configuration backup (if this
   fails, nothing is changed), write, apply, read back and compare with the
   desired state.
3. Every step ends up in the audit log.

**Protection against cutting your own connection.** OPNexus determines through which
interface the firewall is reachable at the stored address. These
changes require explicit confirmation: changing or deleting this
interface, its VLAN or gateway, changing the default gateway, a
default route or a route that covers the firewall address, and any change to
existing objects if the connection path cannot be determined.

> **No automatic rollback.** Unlike with rules, OPNexus cannot revert a change
> that cuts its own connection. The way back is the
> backup taken before the change. If the firewall is then not reachable at the old address
> ("applied, cannot be verified"), enter the
> new address under Firewalls › Edit.

Further notes:

- **Interface assignment** is two-stage: changes are first staged,
  then applied. OPNexus blocks new changes while something is already
  staged there, so that nothing foreign goes along. When deleting, OPNsense removes all
  rules and NAT entries of the interface; the preview lists them.
- IP configuration of interfaces is possible via API **only from OPNsense 26.7.6**.
  On older versions OPNexus blocks this change and gives the reason.
- Secrets (CARP password, DDNS key) are never displayed, stored or
  audited.
- **Transfer to the partner:** after creating an object on one
  cluster node, OPNexus offers to transfer it to the partner with its own preview.
  Recommended: the backup node first, then the master.
- **Compare** (Network › Compare) compares the nodes of a cluster. Addresses,
  CARP advskew and password as well as the active default gateway differ per node
  and are not compared. A deviation optionally triggers the alert
  "Network differences in the cluster", which resolves itself after the correction.
  The rows are shown in plain words (for example "host.example.com (type A)" or "192.0.2.10, MAC 00:11:22:33:44:55" instead
  of the raw keys with a vertical bar); it is the same information as before, never
  passwords or other configuration values.

### Interfaces

**Network › Interfaces** lists every interface of the firewall as OPNsense reports it: device and identifier (`wan`, `lan`, `opt1` …),
description, status, MAC address, MTU, media, VLAN tag and parent, IPv4/IPv6 type and addresses, and whether the interface is
assigned. The interface OPNexus uses to reach the firewall is marked **Management**. An interface with a change waiting to be applied
on the firewall shows its pending action. A click on a column header sorts the table, and *Hide unassigned interfaces* (remembered in the browser) hides devices without an assignment and says how many; the interface OPNexus uses is never hidden.

What you can do (all through [preview and apply](#network-per-firewall)):

- **Edit an interface:** description, enabled, IPv4 type and address/prefix, gateway, IPv6 type, address and gateway, MTU, *Block private
  networks*, *Block bogon networks* and *Lock* (prevents removal). The description may contain only letters, digits and underscores.
- **Assign or delete an interface:** deleting makes OPNsense remove every rule and NAT entry that uses it; the preview lists them. A DHCP section of the old ISC that belongs to the interface stays behind (OPNsense does not remove it): the preview warns about it with the number of ranges and assignments (it reads the configuration of the firewall for this; a read that fails gives no warning), and an interface assigned under the same name later may take it over. The check `dhcp.orphan_config` (*Entries without effect*) names such sections of interfaces that no longer exist, with their old names, whether ISC is on or off.

Good to know:

- **Version:** changing interface IPs through the API works from **OPNsense 26.7.6**. On older firewalls the page is read-only and says so.
- **Two-stage on the firewall:** interface changes are staged and then applied. While something is already staged there, OPNexus
  blocks new changes ("Interface changes are already staged"), so nothing foreign is applied along with yours. Check and apply or discard
  the staged change on the firewall first.
- **Locked interfaces** cannot be deleted; remove the lock first.
- **Management interface:** editing or deleting it, or changing the address OPNexus uses, needs the extra confirmation described
  under [Network](#network-per-firewall). Changes to `wan` or `lan` that are not the management interface only get a warning.
- **Who:** previewing needs *prepare* (`hosts.prepare`), applying needs `hosts.operate`.

### VLANs

**Network › Interfaces › VLANs** manages 802.1Q VLAN devices: **parent interface**, **VLAN tag** (1–4094), **priority (PCP)** (0–7) and description. The
resulting device (e.g. `igb0_vlan10`) appears under Interfaces, where you assign it and give it an address.

- A wrong number is refused with the field name before anything is sent to the firewall.
- Editing or deleting a VLAN whose device is the management interface needs the extra confirmation.

### Virtual IPs and CARP

**Network › Virtual IPs** manages the virtual addresses of a firewall: IP aliases and **CARP** addresses.

| Field | Meaning |
|---|---|
| Interface, Mode | where the address lives and its kind (CARP, IP alias, …) |
| Address / prefix | for example `192.168.1.50/24` |
| VHID | the CARP group number (1–255); must be unique on the network segment |
| Advbase, Advskew | CARP advertisement interval (1–254) and skew (0–254); a higher skew makes the node less likely to be master |
| CARP password | shared secret of the CARP group. **Never shown, stored or written to the audit log**; leave the field empty on edit to keep it |
| Do not sync, Peer, Peer (IPv6) | the firewall's options for excluding the VIP from configuration sync and for unicast CARP peer addresses |

- Changes to a CARP VIP carry the warning "CARP changes can trigger a switch between master and backup".
- After applying a CARP VIP OPNexus checks that it is active on the firewall (state MASTER or BACKUP). If not, the result says so; look at
  **Firewalls › Status** immediately and apply the VIP again.
- **VIPs are not synchronised automatically between cluster nodes.** After creating one, OPNexus offers to apply it to the partner with
  its own preview; do the backup node first, then the master.
- A VIP whose address is the one OPNexus uses to reach the firewall needs the extra confirmation.

### Gateways and gateway groups

**Network › Routing › Gateways** lists gateways with their live status and manages them, and the **Gateway groups** section manages groups.

- **Gateway fields:** name, interface, IP version, address, description, *Default gateway*, *Far gateway*, *Disable gateway monitoring*, **monitor IP**,
  **priority**, **weight** and *Disabled*. The status is read live from the firewall.
- **Gateway groups:** name, up to five tiers of member gateways, the *trigger* (when a member counts as down) and pool options (e.g. round robin).
- Deleting a gateway group warns that rules which use it lose their target.
- These changes need the extra confirmation: changing or deleting the **default gateway**, making a gateway the default, and any change to a
  gateway on the **management interface**.
- OPNexus's own gateway monitoring and the alerts built on it are described under [Notifications](#notifications).

### Static routes

**Network › Routing › Routes** manages static routes: **network** (CIDR), **gateway**, description and *enabled*.

- A **default route** (`0.0.0.0/0` or `::/0`) changes the path of almost all traffic and needs the extra confirmation.
- A route that **covers the firewall's own address** needs it too, because replies to OPNexus might then take another path.
- You can disable a route instead of deleting it; the list shows disabled routes.

### DNS and DHCP at a glance

DNS and DHCP sit on three places: **Network › DNS** (Unbound and the DNS side of dnsmasq, of one firewall or of all firewalls), **Network › DHCP** (the DHCP service of one firewall with its leases and checks; **Network › DHCP › Migration** moves ISC to Kea) and **Addresses** in the menu (one search over the stored DNS and DHCP data of all firewalls). The sections below describe every part; this table says what OPNexus reads and what it can change.

| Part | Read | Changed from OPNexus |
| --- | --- | --- |
| Unbound: host overrides, host aliases, forwards, DNS over TLS | yes | add, change, delete |
| Unbound: access lists (ACL) and blocklist policies | yes | add, change, delete (of the blocklists only the policies, never the lists themselves) |
| dnsmasq: hosts, ranges (since 1.46 with their IPv6 and RA fields), domain overrides, options, boot entries, tags | yes | add, change, delete |
| Kea: subnets, reservations, own options | yes | add, change, delete |
| Settings of Unbound, dnsmasq and Kea | yes | change only. Unbound and dnsmasq: not the switches of the service itself (on or off, port, interface); Kea: its four general settings and, since 1.45, the three HA fields |
| Kea high availability | configuration, checks and the state of the pair (from the Kea log) | since 1.45: the HA fields of the Kea settings and the peers; the assistant *Set up HA*; *Copy configuration to partner now* |
| ISC DHCP (plugin) | ranges, assignments and leases | no (move to Kea instead) |
| Router advertisements, Kea DHCPv6 | yes | no |
| Kea DDNS (the agent and the DDNS fields of a subnet) | yes | since 1.46: change (DHCPv4 subnets; the TSIG secret is write-only; not in a batch) |
| IPv6 and RA ranges of dnsmasq | yes | since 1.46: in the range dialog |
| DHCP relay (destinations and relays) | yes | since 1.46: add, change, delete (IPv4 only; not in a batch) |
| DHCP leases | live, never stored | no deletion; *Take over as reservation* opens the normal change dialog |
| Pool usage and DNS counters | numbers over 24 hours | not applicable |

Everything you change goes through the same change dialog as the other network objects: preview with a token, blocks and risks that need an extra confirmation, the [approval duty](#approvals-four-eyes-since-143) if it is switched on, one configuration backup before anything is written, a read-back after applying, an audit entry and *Undo*. There is no automatic rollback of a single network change; the ways back are *Undo* (a counter-change) and the backup. Several changes at once are the **batch change** (up to 100 rows of one firewall, all or nothing, with a taking back of what was written when a write fails); the screens that use it are the CSV import and the move from ISC to Kea.

### DNS (Unbound)

**Network › DNS** manages Unbound's **host overrides** (hostname, domain, record type, target address, MX server and priority, the **text content** for type TXT, **TTL** in seconds, *create the
matching PTR record*, description, enabled) and two lists for the forwarding servers: **DNS forwards** (domain, server, port, *TCP to upstream*, *forward first*, description) and
**DNS over TLS** (the same fields plus the **certificate name**, the name in the server's certificate). The list decides which kind an entry is:
a forward cannot be turned into a DoT entry or the other way round, and an entry that belongs to the other list is not touched.

- **Name lookups that the firewall answers itself:** if the firewall is entered in OPNexus **by name** and this firewall's own Unbound
  answers that name, a change here can break the way OPNexus reaches it. For that case the preview asks for the extra confirmation.
- DNS changes cannot cut the connection by themselves, so they do not trigger the interface checks.
- **TXT records and TTL:** for type *TXT* you give the text in the *Text content* field (without it the firewall rejects the entry); the *TTL* must consist of
  digits, OPNexus does not check which upper limit the firewall allows (the firewall reports a value that does not fit).
- **Deleting with alias names:** if a host entry has additional alias names in OPNsense, OPNsense deletes them together with the entry. The preview then shows the
  notice “deletes n alias name(s) that belong to it”. OPNexus does not create aliases itself and does not show them as rows of their own.
- **Right to apply:** every DNS change ends by applying Unbound. If the API user only holds the narrow OPNsense privilege “Services: Unbound DNS: Edit
  Host and Domain Override”, it can save entries but not apply them. OPNexus checks this in the preview, shows the “not allowed to apply” notice
  and writes nothing, instead of leaving a change that is saved but has no effect. With the privilege “Services: Unbound” it works
  (see [API permissions](API-RECHTE.md)). If the firewall cannot answer the question (older version, no answer), the normal flow applies.
- **HA pairs:** if a pair has the configuration sync set up in OPNsense under *System ▸ High Availability ▸ Settings* with **Unbound DNS** (`dnsresolver`)
  ticked, OPNsense copies the whole Unbound section from the sync source node to the receiver. Whatever you change on the receiver is lost at the next
  sync. OPNexus recognises this from the HA settings of both nodes: on the **receiver** the preview blocks (“This firewall receives Unbound through the HA
  sync from …”); changes belong on the **sync source**. There, the “Transfer to partner” button is not offered after adding, because the sync distributes the
  entry itself; **when** OPNsense synchronises is up to OPNsense, and **saving starts no sync**: a new DNS entry stays on the source until somebody syncs (since 1.46 OPNexus says so after applying, shows a line with the button *Sync with the partner now* on the DNS page and in the comparison, and starts the sync of Unbound on a click, see *Sync with the partner now* below). If OPNexus cannot read the HA settings of a partner (missing
  privilege, no answer), the preview shows a notice instead of a block. **The block needs a cluster name:** OPNexus recognises a pair only by the same cluster name on both firewalls. Without a cluster name (empty or not entered) there is no pair for OPNexus, the role is "none", and there is neither a block nor a notice; enter the name on both nodes before you rely on the protection. Without a sync of Unbound the previous flow applies, with both nodes on their own.
  The sync password is never read, stored or shown. This block does not cover dnsmasq; for DHCP there is only a notice (see *DHCP* below).
- **Undo:** after an applied change to DNS entries or forwards the result offers *Undo* (a counter-change through the same change dialog, described under *DHCP* below).
- **Cache for the fleet and the search:** every 15 minutes OPNexus reads the Unbound of every active firewall (read-only, one call per firewall plus a small one for the DNS side of dnsmasq) and stores the result in the database: host overrides with their alias names, forwards and DNS over TLS, access lists, blocklists and some settings. Of a blocklist policy OPNexus stores the counts, the ids of the selected predefined lists, the description and the client networks it applies to, **never** the list URLs or the domains in them; passwords and keys are not read. If the API user may not read the settings (only the narrow right for host overrides), OPNexus reads the host overrides and marks the rest as not available. A read token can fetch the result through the API and ask for a new reading (at most once a minute per firewall; this changes nothing on the firewall).
- **The view:** *Network › DNS* shows the selected firewall on **sub-pages**: a row of links under the title. *Entries* (the default: *DNS entries*, *Host aliases*, *CSV export and import*), *Forwarding* (*Forwards*, *DNS over TLS*, *dnsmasq domain overrides*), *Access and blocklists* (*Access lists (ACL)* and *Access lists (edit)*, *Blocklists* and *Blocklist policies*), *Settings* (*Settings*, the buttons that change them and *Who uses this firewall as DNS?*), *Diagnostics* (the diagnosis with the name and forwarding tests, the 24-hour course, *Upstreams and effective names*) and *All firewalls* (below). Each sub-page has an address of its own (for example `/network/dns/diagnostics`; the default has the address of the page, `/network/dns`), so you can bookmark it, and the browser title names it. The firewall you chose, the age of the cache and an open change dialog stay when you step from one sub-page to another; the row is a navigation, so you reach it with the `Tab` key and open a sub-page with `Enter`. Quick search (`Ctrl`/`⌘` + `K`) finds the sub-pages by their own words, for example *Forwarding* or *Diagnostics*. A bookmark of the earlier long page (`/network/dns#dns-forwards`) opens the sub-page that holds that card. The entries and the two forwarding lists are read from the firewall directly when the page opens; only there can you change anything. Alias names appear under the entry they belong to. Access lists and settings come from the cache (managing them is described below); for blocklists the table shows counts only, and the policies are managed in the card *Blocklist policies* (1.44). The header tells you how old the cache is (it is read again every 15 minutes). *Refresh now* reads the firewall again at once, also with an account that may only read; if the last reading is less than a minute old, the stored copy stays and the page tells you how long to wait. If a firewall does not deliver a section (missing right of the API user, older version), the section says “This firewall does not deliver this (permission or version)” instead of showing an empty list. The sub-page *All firewalls* shows a table with the numbers per firewall (entries, aliases, forwards, DNS over TLS, access lists, blocklists, age of the cache) and below it the entries of all firewalls with a search over name, alias name, address, description and the text of TXT records (at most 500 hits, sorted by name). This applies to this table and the field *Filter entries* only; quick search does not search the text of TXT records. This view asks no firewall, it only reads the cache. Both views need the right to read hosts.
- **Search (`Ctrl`/`⌘` + `K`):** Quick search finds host overrides and alias names of all active firewalls (group "DNS records") by name, target (address, or the mail server of an MX record) and description. A hit opens *Network › DNS* of the firewall that holds it; an HA pair shows both nodes. The search reads only the cache and asks no firewall: it shows the state of the last refresh, and a firewall that could never be read is missing. It needs the same permission as the page (`hosts.read`). The text of TXT records is neither searched nor shown. A hit opens the page with the name already in the filter above the *DNS entries* (field *Filter entries*): it matches name, address, description and alias names, and you can change it or clear it with *Reset*. The address bar does not change.
- **Diagnostics:** The *Diagnostics* card at the end of the page shows the firewall's **Unbound statistics** (queries, cache hits, cache misses and the hit ratio; sums only, the counters are not reset) and three tests. **Resolve a name:** the selected firewalls (up to 20 per test) ask their own DNS service (127.0.0.1) for the name, never one of the upstream servers in their resolver list; the table shows the answers side by side and points out when they differ (a split view, or a sync that did not run). **Test a forward:** the firewall asks the server of a plain forward directly, on port 53, for the name; DNS over TLS and forwards on other ports cannot be tested this way. OPNexus only asks servers that the cache lists as an active forward of that firewall, never a freely typed address. **Blocklist test** (only with an active blocklist policy): checks whether the firewall's blocklists would block a name, without resolving it. The tests need the `hosts.prepare` permission, like the diagnostics under *Host system*; the statistics only `hosts.read`. They change nothing on the firewall, are written to the audit log and are limited (ten name tests per minute, ten blocklist tests per firewall and minute; after that OPNexus says how long to wait). Results are shown only, never stored.
- **Consistency (hints only):** In the *All firewalls* view the *Consistency* card compares the cached DNS entries of all active firewalls and names six things: (1) **the same name with different targets** on firewalls that are not partners of one cluster (same name and type, another address; the name has to exist on at least two sites, a site without the name says nothing); (2) **duplicate entries** (the same name, type and target twice on one firewall; several *different* targets for one name are fine, Unbound answers all of them); (3) **ambiguous PTR** (two names with a PTR record for the same address on one firewall); (4) **an entry under a forwarded domain** (local entries win over the forward, which is sometimes the point); (5) **a forward to the local dnsmasq port although dnsmasq answers no DNS** (service off or DNS port 0); (6) **an entry that hits a central host alias** (a name that a central host alias holds as a FQDN: a DNS change can then change what the rules using that alias allow). They are **hints, never blocks**: a difference can be intended (for example a name that answers differently per site), and OPNexus cannot tell from the outside. The card changes nothing and calls no firewall, it only reads the cache (the state of the last refresh); it needs `hosts.read`. Check (6) names central aliases and needs `policy.read` in addition: an account with `hosts.read` but without it gets the other five checks and the note “Not checked: whether an entry hits a central host alias” (no error, nothing about the aliases is sent). The two nodes of a cluster are **never compared with each other**; a cluster whose nodes disagree about a name is not compared with other sites for that name either (the cluster comparison shows that). Firewalls without data read are listed under the card as "not checked". **Limitation:** check (6) knows only the **central** host aliases of OPNexus (enabled, type *Host*, content with domain names); aliases created directly on a firewall are invisible to it. Whether the firewall resolves alias names through its own Unbound is unchecked. Deliberately not checked: targets outside the connected networks (routed networks are normal) and whether a target answers (that would be a scan).
- **Host aliases (1.44):** the card *Host aliases* lists the extra names of host overrides (host name, domain, the entry it points to, description, enabled) and adds, changes and deletes them. An alias always belongs to a host override: you pick the entry from the firewall's own list, and an entry that does not exist is refused before anything is written. After the change was applied, OPNexus asks the firewall's own Unbound for the alias name (like for an A or AAAA entry: *Works*, *Answer differs*, *Not checked*); the check takes at most 4 seconds in total (the read of the parent and the lookup share them) and never changes the result of the change. With only the narrow privilege “Edit Host and Domain Override” the alias calls are sent under the narrow names first; that this privilege covers them on every OPNsense version has not been checked live (if the firewall refuses, give the API user “Services: Unbound”).
- **Access lists (ACL) (1.44):** the card *Access lists (edit)* adds, changes and deletes the access lists of Unbound: name, action (*allow*, *deny*, *refuse*, *allow snoop*, *deny non-local*, *refuse non-local*), networks (CIDR, separated by commas, at most 200), description, enabled. A wrong list can cut clients off from name resolution, so the preview works out first what Unbound answers for every network that is directly connected to the firewall: the **most specific** network wins, and the default action decides where no list matches. If the change takes away the answer from a network, or from more of its clients than before, the preview shows the risk `dns_acl_cuts_networks` and names the networks; it needs the extra confirmation. That is the case when the network goes from *answered* to *blocked* as a whole (a new default action, a rule for the whole network) and when the blocked parts inside it grow (one more blocked device, a wider part). A network that already has one blocked device is therefore reported when the whole of it is cut. If the firewall is entered **by name** and the address OPNexus asks from would be cut off, the risk `dns_acl_cuts_opnexus` is added. A network that was blocked as a whole before is not reported again. A network that is only partly answered counts as well: if a list allows part of its addresses (an allow island inside a blocked network), taking that part away is reported too, because it is judged by the addresses and not by the network as a whole. Interfaces without a fixed address cannot be judged (a notice names them), overlapping networks with different actions give a notice (the order of the lists does not decide), and if the access lists cannot be read the preview asks for confirmation instead of guessing. The default action never counts for the loopback networks (127.0.0.0/8 and ::1), but a rule you add that blocks them is judged; how the firewall's own resolution behaves when the default is *deny* has not been checked live. After applying, OPNexus asks whether Unbound still runs; if it does not, the result says *not confirmed* with `unbound_not_running` (the settings and access lists can stop Unbound from starting). Lists such as the networks may be much longer than 255 characters (up to 4000).
- **dnsmasq domain overrides and settings (1.44):** the card *dnsmasq domain overrides* manages the domain forwards of dnsmasq (domain, server address, port, source address, description; the *ipset* field is offered since 1.46, see below). The preview warns when the target is an address of this firewall on port 53 (dnsmasq would ask itself) and when names of Unbound's entries fall under the domain. The button *Change dnsmasq settings* offers *Domain needed*, *Private reverse lookups*, *Server order*, *DNSSEC*, *DHCP leases / static mappings as names*, the domain for DHCP names, and under DHCP the default domain, *Authoritative* and *Fully qualified names*. The switches of the service itself (on/off, port, DNS port, interface) are **not** offered on purpose: they are the quickest way to a DNS outage. On the receiving node of an HA pair with dnsmasq in the sync the preview shows a notice (it has not been verified how the sync treats entries marked as not synchronised); applying dnsmasq is announced as a short pause of its answers.
- **The name rule is precise now (1.44):** the extra confirmation `hostname_dns` (the firewall is entered by name and its own DNS could answer that name) is only asked for when the change concerns **that name**: a host override or alias with that name (also a wildcard whose domain contains it, and a host override that **has an alias** with that name: changing, switching off or deleting the override changes what the alias answers), a forward or domain forward whose domain contains it, a dnsmasq host with that name. A change elsewhere in DNS no longer asks. A name without a dot (for example `fw1`) matches on its host label alone, because the search domain of the firewall is not known. For dnsmasq the rule only applies when dnsmasq answers DNS on port 53 (read from its settings; an empty port is the default 53; unreadable counts as yes). Changes whose effect on a name cannot be told from their fields (access lists, settings) ask for the confirmation `hostname_dns_unclear` on a firewall entered by name; an address entry never asks.
- **Unbound settings (1.44):** the button *Change Unbound settings* opens the settings of the resolver (one set per firewall; only *change*, nothing is added or deleted): DNSSEC, registering DHCP leases and static mappings as names (and the domain for them), hiding identity and version, prefetch (also of the DNSKEY records), stripping DNSSEC records, the private ranges (rebind protection), private domains, domains without DNSSEC, logging of queries and replies, the default action for clients without an access list and the switch *Forwarding* (ask the system name servers). The service switches (on/off, port, interfaces) are **not** offered: they are the quickest way to a DNS outage. The preview names what a switch can break: emptying the private ranges is a risk (`dns_rebind_off`: answers from outside that name an address inside your network are no longer dropped); switching DNSSEC on warns that the upstream servers must pass the signatures on (names then fail with SERVFAIL), and is a **risk** that needs the confirmation when every name goes to one upstream (*Forwarding* is on, or a forward or DNS-over-TLS row has no domain; rows that cannot be read count as yes); adding a range to the private ranges that is not private (`0.0.0.0/0`, `::/0`, a public network) is a risk too (`dns_private_range_public`: Unbound would drop every answer that names an address in it); domain fields take proper DNS names only (labels of at most 63 characters, no empty label, `*` only as the whole first label); switching query or reply logging on warns about data protection (OPNexus never reads these logs); switching *Forwarding* is a risk (resolution then depends on the name servers the firewall itself is given); adding a domain to the private domains (`dns_rebind_exempt_domains`: rebind protection no longer applies to it) or to the domains without DNSSEC (`dns_dnssec_exempt_domains`: its answers are no longer checked), and switching DNSSEC or the stripping of DNSSEC records from on to off (`dns_dnssec_weakened`), are risks too; registering static mappings says that new reservations only resolve after Unbound has been applied. A change of the default action goes through the protection of the access lists (see above). Every change says that applying restarts Unbound. On a firewall entered by name every settings change asks for `hostname_dns_unclear`; on the receiving node of an Unbound sync the change is blocked. Whether applying with `unbound/service/reconfigure` is enough for every one of these fields has not been checked live.
- **All Unbound and dnsmasq settings (1.46):** the two settings dialogs now offer 56 of the 60 settings of Unbound and 32 of the 37 settings of dnsmasq, under the headings *General* and *Advanced* (dnsmasq also *DHCP*); *Advanced* starts folded and opens by itself when a preset or an undo names a field in it. **Unbound, new:** statistics, DNS64 (with its prefix) and *AAAA-only mode*, not registering the firewall's own A/AAAA records and IPv6 link-local addresses, TXT comments, flushing the cache at every reload, forced SafeSearch, the *local zone type* of the system domain, WPAD records; and under *Advanced* the hardening switches (*below NXDOMAIN*, *aggressive NSEC*, strict QNAME minimisation), serving expired answers (with its four times), extended statistics, the extra log switches, the log level and the validation log level, the sizes of the two caches, the TCP buffers, queries per thread, the outgoing range, the jostle and discard timeouts, the cache times (minimum, maximum, negative maximum, host cache) and the host cache size, and the *unwanted reply threshold*. **dnsmasq, new:** *Prefer DHCP*, *do not forward to the system's DNS servers*, query log, hosts file switches, strict interface binding, the number of concurrent queries, cache size, TTL of local entries, adding the client MAC address or subnet to forwarded queries (and stripping a subnet), *no ident*; and under DHCP *local domain*, maximum leases, the automatic firewall rules, the reply delay, router advertisements, the ICMP ping check, *HA sync*, and the two DHCP log switches. **Still not offered, on purpose:** the switches of the services themselves: Unbound *enabled*, *port*, *network interfaces*, *outgoing interfaces*; dnsmasq *enable*, *port*, *DNS port*, *interface* and *interface [no DHCP]*. They are the quickest way to a DNS outage and need a lock-out calculation of their own; a change that names one is refused (`NETWORK_FIELD_INVALID`) before anything is read or written, also inside a batch. **What the preview says:** numbers are checked before the firewall is asked (digits only, no leading zero; OPNexus's own lower bounds where Unbound's manual needs one: *outgoing range* at least 1, *queries per thread* at least 1, maximum cache time at least 1; the firewall's own model gives these fields no bounds, so these limits are OPNexus's and stricter than the firewall's); sizes are bytes or a number with `k`, `m` or `g`. **Risks** (extra confirmation): a *local zone type* that stops names of the own domain from being looked up (`dns_local_zone_restrictive`), DNS64 (`dns_dns64_on`) and AAAA-only mode with DNS64 (`dns_noarecords_on`), WPAD (`dns_wpad_on`), not registering the own records (`dns_own_records_off`), strict QNAME minimisation (`dns_qname_strict`), 0 TCP buffers (`dns_tcp_disabled`), a very low limit (`dns_capacity_low`), a cache of 1 GiB or more (`dns_cache_memory_large`), a minimum cache time above an hour (`dns_cache_min_ttl_high`); for dnsmasq no forwarding to the system's servers (`dnsmasq_no_resolv`), strict binding (`dnsmasq_strictbind`), no automatic DHCP firewall rules (`dnsmasq_default_fw_rules_off`), router advertisements (`dnsmasq_enable_ra`), client information sent upstream (`dnsmasq_client_info_forwarded`), a reply delay of 10 seconds or more and fewer than 20 leases. **Blocked:** a minimum cache time above the maximum (`dns_cache_ttl_inverted`), *log DHCP options* together with *quiet log* (`dnsmasq_log_exclusive`). **Warnings:** serving expired answers, flushing the cache, SafeSearch, TXT comments, switching a hardening switch off, a low unwanted-reply threshold, *AAAA-only mode* without DNS64 (it changes nothing), log level 4 or 5, and everything that logs (data protection). On the receiving node of an Unbound sync every change of these settings is blocked as before (`dns_ha_sync_target`); on the receiving node of a dnsmasq sync it is a notice (`dhcp_ha_sync_target`), and switching *HA sync* on (settings, DHCP section, or a range) says that the entry then leaves the OPNsense sync (`dnsmasq_nosync_dhcp`, `dnsmasq_nosync_range`) when the firewall takes part in it. The log level and the validation log level are selects whose option keys are 0 to 5 and 0 to 2: the firewall sends them as a list, which OPNexus reads by position. Every change goes through the usual preview, confirmation, approval, audit and undo (the old values are set back).
- **New fields of dnsmasq hosts, domain overrides and ranges (1.46):** a *host* has *CNAMEs* and *aliases* (comma separated names; the preview normalises the list, refuses `*`, a trailing dot, a name twice and more than 100 names; a CNAME that is the name of a host entry is blocked before the firewall refuses it, `dnsmasq_cname_is_host`; aliases on a host without an address warn, `dnsmasq_aliases_need_ip`), a *tag to set* (a choice from the tags the firewall has) and a *comment*. A *domain override* has a *firewall alias* (*ipset*): every address a client resolves for the domain is added to that alias (warning `dnsmasq_ipset_effect`; for the domain `*` the firewall refuses it and so does the preview, `dnsmasq_ipset_wildcard`; an alias that the firewall does not offer, because it does not exist or is not of type *External*, is blocked in the preview as well, `dnsmasq_ipset_unknown_alias`). A *range* has a *tag to set* and the switch *HA sync* (*do not sync*).
- **IPv6 and router advertisement (RA) fields of a dnsmasq range (1.46):** the range dialog now has all 18 fields of the firewall's model. New: *Mode* (*static*: only the start address is handed out; valid for IPv4 ranges as well), and, once the start address holds a colon, the section *IPv6* (*Prefix from interface*, *Prefix length*) and the section *Router advertisements (RA)* (*RA mode*, and once a mode is chosen *RA priority*, *RA MTU*, *RA interval* and *RA router lifetime*). A *constructor range* is a partial address like `::1000` to `::2000` to which dnsmasq adds the prefix of the chosen interface; the list column *RA mode* shows what a range sends. The rules of the firewall are checked before it is asked (a 422 with the field name, in a single change and in a batch alike): a constructor only for IPv6 with partial start and end address, a prefix length 1 to 64 (and exactly 64 with an RA mode), an RA mode needs an interface, the modes `slaac`, `ra-names` and `ra-stateless` combine in pairs or all three and every other mode only alone, `static` takes no end address and no subnet mask, and an IPv4 range without `static` needs an end address. The three numbers have OPNexus's own bounds, stricter than the firewall's model (it gives them none) and taken from the RFCs: MTU 1280 to 65535, interval 4 to 1800 seconds, router lifetime 0 or from the interval up to 9000 seconds (an empty interval counts as 60 and an empty lifetime as 1200, as the firewall writes them). **Blocked:** a new IPv6 range while Kea DHCPv6 is switched on (`dnsmasq_v6_with_kea6`): both want UDP port 547, and for IPv4 it is proven that dnsmasq then leaves Kea without a socket; for IPv6 this is blocked until it has been measured. **Risks** (extra confirmation): a router lifetime of 0, which makes the IPv6 clients drop this firewall as their default router (`dnsmasq_ra_router_lifetime_zero`); a change of the RA mode of an existing range (`dnsmasq_ra_mode_change`); a second RA source on the interface, an enabled radvd entry (`dnsmasq_ra_with_radvd`) or an interface that follows a delegated prefix (`dnsmasq_ra_with_track6`); ISC DHCPv6 running (`dnsmasq_v6_with_isc6`; a listed but stopped `dhcpd6` does not count: OPNsense lists it for every interface that follows a delegated prefix); Kea DHCPv6 or ISC DHCPv6 not readable (`dnsmasq_v6_state_unknown`); a range, IPv4 or IPv6, on an interface that is not in the interface list of the dnsmasq settings (`dnsmasq_range_interface_not_listened`: dnsmasq does not listen there, so the range hands out nothing and sends no router advertisement; an empty list means every interface, and the list can only be changed in OPNsense under *Services › Dnsmasq DNS & DHCP › General*). **Warnings:** a long lifetime on an interface with a CARP address (`dnsmasq_ra_lifetime_ha`; with a pair, about three times the interval is better), an RA mode while router advertisements are switched off in the dnsmasq settings (`dnsmasq_ra_without_enable`), router advertisements that start without an own DHCP option 23, so that the clients take the firewall as their DNS server (`dnsmasq_ra_rdnss_firewall`), radvd not readable (`dnsmasq_ra_radvd_unknown`), RA fields on an IPv4 range or parameters without a mode (`dnsmasq_ra_fields_ignored_v4`, `dnsmasq_ra_params_need_mode`: the firewall writes them only for IPv6 and only with a mode). The **lock-out protection** now knows constructor ranges: the real span is the partial address inside every global prefix of the chosen interface, so an IPv6 address of OPNexus or of another registered firewall in it asks for the usual confirmation; if the interface has no readable prefix and OPNexus reaches the firewall over IPv6, the strict side applies (`dhcp_opnexus_address_unknown`). The IPv6 and RA fields are changed through the usual preview, confirmation, approval, batch, audit and undo; the two list fields are compared as sets, in whatever order the firewall reads them back. The DHCP checks still cover IPv4 only.
- **Blocklist policies (1.44):** the card *Blocklist policies* manages the policies of the Unbound blocklist (kind `dns_dnsbl`): enabled, description, type (the ids of the lists the firewall offers), *Blocklist addresses (URLs)*, *Allowed domains*, *Blocked domains*, *Blocked domains with all subdomains*, *Client networks*, the answer address, NXDOMAIN and the cache time. The list fields are comma separated text: no line breaks, at most 200 entries per field, no entry twice; an address must be an `http://` or `https://` address with a valid host and port (a login in front of the host is allowed for a private list), the domains must be proper DNS names. An empty *Client networks* means **all clients** (the preview says so). **The addresses stay secret:** an address can carry a token, so OPNexus never shows it in the preview, the audit log, an error message (the sent and the stored addresses are removed from texts of the firewall, also in the escaped form `https:\/\/`), an approval or the log; there you see the number of entries and the host names only, and the table of policies shows numbers only. The backup comparison hides the addresses as well (by their place in the configuration). What does contain them: the stored configuration itself, like every OPNsense configuration file (download needs the right `backups.download`, is audited and is refused to the AI assistant) and the encrypted full backup. The restore preview and the change report show no list content. When you edit a policy the dialog reads the addresses from the firewall for you, which needs the right to prepare changes (`hosts.prepare`); the AI assistant cannot read them. Applying downloads the lists of **all** active policies (warning `dns_dnsbl_download`, up to 5 minutes, Unbound can pause meanwhile). OPNexus saves the change first (backup, write, audit) and then applies it under a lock of this firewall only: changes of other firewalls and rollbacks are not held up, while a second change of the same firewall (also in a batch) during that time is refused with a message that a change is running. Two warnings point at weak list addresses: `dns_dnsbl_plain_http` (an `http://` address, the list can be changed on the way) and `dns_dnsbl_private_list_host` (a list host on a loopback or private address). Single-label names such as `com` or `lan` are refused as blocked or allowed domains and wildcards. So the result says *applied, lists requested* (`applied_loading`) and not *applied and checked*: OPNexus has read the configuration back, but does not know whether the download has finished, whether it worked, or what the lists contain. **A failed download is not reported:** live on OPNsense 26.7.10 `unbound/service/dnsbl` answers HTTP 200 `{"status": "OK"}` after the download time-out (about 30 seconds per unreachable address) exactly as it does on success; only the firewall's own log says "unable to download blocklist". If names are not blocked, look at the log and run the blocklist test. Also, Unbound reloads its list at most once a minute, when a name is asked, and does not touch answers that are already cached: a name that was resolved just before stays answered from the cache until its time to live runs out. The risk `dns_dnsbl_hits_known_name` asks for the extra confirmation when the policy, as it is after the change, blocks a name the firewall needs (the name by which OPNexus reaches the firewall, a host override or an alias name of it, a forward or DNS-over-TLS domain, the firewall's own host and domain name, the hosts of the list addresses, and `localhost` when no client network is set; by a blocked domain or a wildcard) that it did not block before **or** blocked for fewer clients (a wider scope is a new cut, "already blocked" does not hide it); `dns_dnsbl_names_unknown` asks when the host overrides cannot be read (unreadable counts as risk). After the apply Unbound must run (OPNexus waits briefly for it to come back after the download), and a **blocklist test** asks the firewall whether the first own blocked name is blocked now; *Not blocked yet* can simply mean that the lists are still loading, and the check is skipped for a policy that is switched off, limited to client networks or without entries of its own. The change cannot be undone with one click (the lists are not kept). On the receiving node of an Unbound sync the change is blocked. Duration live: about 6 to 9 seconds without list addresses, about 30 seconds more per unreachable address.
- **Blocklist catalog (1.47 B-7):** in the dialog of a blocklist policy, under the field *Blocklist addresses (URLs)*, the button *Add from catalog* opens a choice of well-known DNS blocklists (the HaGeZi family from Light to Ultimate and the threat feeds, StevenBlack Unified Hosts and Phishing Army). Tick one or several (a search over name and description helps), then *Add n lists*: the addresses are written into the field as if you had typed them, lists that the policy already holds are shown as chosen and cannot be ticked again. Each entry names the **license of the list** (name and a link to its text) and a link to the project; Phishing Army is marked *Check the license* because its publisher allows non-commercial use only. **OPNexus never downloads, stores or passes on a list:** the catalog is a fixed table in the program (needs the right to read hosts, no firewall is asked) with the address, a short text in English and German, the license name and two links. It is not part of the configuration (not exported, not in the configuration as code) and none of its addresses carries a token. A chosen address goes through exactly the checks of a typed one (address check, no duplicates, at most 200 entries, preview, risks, approval); the catalog is only a pick-list. Addresses you type yourself behave as before. The catalog is a statement of what the publishers state, not legal advice: the license of a list is the publisher's, check it for your use (company, customers).
- **Fix in OPNexus (1.44):** the security posture offers the link *Fix in OPNexus* for the four findings that are Unbound settings (*DNSSEC on*, *identity hidden*, *rebind protection*, *queries not logged*) when your role may prepare changes. It opens *Network › DNS › Settings* of that firewall with the change dialog already filled in (DNSSEC on; identity and version hidden; the usual private ranges; query and reply logging off). Nothing is written until you confirm; the dialog shows the preview and risks like for any other change.

### Who uses this firewall as DNS? (1.46)

The card **Who uses this firewall as DNS?** on *Network › DNS › Settings* answers a question you should ask **before** you switch Unbound or dnsmasq off, move one of them to another port or limit it to some interfaces: who would notice? It only **reads**; nothing on a firewall is changed, nothing is stored (the result is kept in the server for 30 seconds). The calculation runs when you press **Calculate**, not when the page opens, because it reads about thirty things from the firewall.

What the card shows:

- **Per network (interface):** its addresses (fixed, dynamic, virtual), which service answers DNS on port 53 there (Unbound, dnsmasq, or neither), and what the DHCP and router advertisement services of this firewall **tell clients** to use as DNS server: dnsmasq (IPv4 and IPv6), Kea DHCPv4 and DHCPv6, ISC DHCP, router advertisements (radvd). For every entry it says whether that is this firewall, another firewall, the system DNS, nothing or not known. A network that is told to use this firewall but where nothing answers DNS on port 53 is marked in red and counted in the summary; these are the networks that would lose name resolution.
- **The two services:** Unbound (on or off, port, interfaces it listens on, interfaces it asks upstream from) and dnsmasq (on or off, port, the interfaces, the interfaces without DHCP). The *DNS port* of dnsmasq is **shown only**: OPNsense computes it from the port (empty means 53, `0` means no DNS); it is not a switch.
- **Forwards to the firewall itself:** a forward of Unbound to `127.0.0.1` or another own address (and the same for dnsmasq domain overrides), and whether the service behind that address and port is on.
- **Other firewalls:** managed firewalls whose cached DNS forwards point to an address of this firewall (the HA partner is marked), and whether this firewall answers on that address. Firewalls that OPNexus could not read are only counted.
- **This firewall itself:** the DNS servers of the system (from the newest stored backup) and whether the firewall asks its own resolver first.
- **How OPNexus reaches it:** by name or by address; if by name, whether this firewall's own resolver knows that name; and from which network OPNexus comes, and whether that network is told to use this firewall.
- **What could not be read** is listed by name, so a gap in the picture is visible.

**What the card does not see.** The card says this at the top and it is no fine print: it is **not a guarantee**. It does not see (1) clients in other networks that reach this firewall through a router and use it as DNS, (2) devices with a DNS server entered by hand, (3) DNS servers handed to VPN clients (OpenVPN, IPsec, WireGuard), (4) firewalls and other servers that OPNexus does not manage, (5) ISC DHCPv6 and the DNS option of Kea DHCPv6, (6) virtual IPs that are set to not bind, (7) the resolver of the OPNexus server itself, and (8) whether a service is running at this moment: the card reads the configuration, and the test below is what asks the firewall. "Nobody uses it" in the card therefore means "nobody that OPNexus can see".

**The test that the firewall answers** (button *Test DNS reachability*, needs the permission to prepare changes, `hosts.prepare`): the firewall asks **its own DNS** on port 53 for **one of its own names**, on the loopback address and on up to three of its interface addresses (the networks that are told to use the firewall come first), one after the other with 10 seconds at most per question and 45 seconds in total. It shows per address whether there was an answer, whether the answer holds a record and the time. The name is the firewall's own `hostname.domain` from its newest stored backup, otherwise the first enabled A or AAAA host override; **without such a name nothing is asked** and the card says so. **No public name is ever asked and nothing is sent to third parties.** The test can only prove that something answers on port 53 of that address; it does not prove that a client network can reach it (a firewall rule can still block it). It uses the DNS lookup of the firewall (privilege *Interfaces: Diagnostics: DNS Lookup*, see [API permissions](API-RECHTE.md)); without it the test says "not checked". The button may be pressed once every 10 seconds per firewall and account; each press writes one entry to the audit log (*Diagnostics: DNS reachability test*).

### DHCP (dnsmasq and Kea)

**Network › DHCP** shows what the firewall's DHCP service holds. Which parts are available depends on the DHCP service the firewall runs. The page has four **sub-pages** (a row of links under the title; each has an address of its own): *Overview* (the default: *Checks*, *Move from ISC*, *Pool usage*, *Leases*), *Assignments* (the dnsmasq hosts and ranges, the Kea subnets and reservations, the ISC configuration and the CSV export and import; `/network/dhcp/assignments`), *Service* (the Kea settings, the DHCP options and network boot, the relay, the Kea Control Agent and DDNS agent and *More services*; `/network/dhcp/service`) and *High availability* (the Kea HA card with the state of the pair, and the list of the Kea HA peers; `/network/dhcp/ha`. Without Kea the page only says that high availability needs Kea). The bar *Active DHCP service* stays on top of every sub-page. *Migration* is a page of its own and not part of the row. The button *Show* of a check leads to the row it names, on the right sub-page: it moves there, scrolls to the row, marks it for four seconds and puts the keyboard focus on it; the browser's Back key returns to the overview. Quick search finds the sub-pages by their own words (*Relay*, *Reservation*, *High availability*).

- **dnsmasq:** *Hosts* (static DHCP and DNS: host, domain, IP address(es), MAC address(es), client ID, lease time, *Local*, *Ignore*, description) and
  *Ranges* (interface, start and end address, subnet mask, lease time, domain).
- **Kea:** *Subnets* (subnet, address pool such as `192.168.1.100-192.168.1.200`, lease validity, next server for TFTP, and the options
  gateway, DNS servers, domain name, NTP servers) and *Reservations* (subnet, IP address, MAC address, client ID, hostname, next server).
- The Kea DDNS key is never read or shown.
- **Check before the preview (Kea):** OPNexus rejects obviously wrong input before it asks the firewall, naming the field instead of showing a general error:
  a reservation needs **either** a MAC address **or** a client ID (not both, not neither), its IP address must lie inside the reservation's subnet, and every
  address pool of a subnet (a from-to range or CIDR; several separated by comma or line break) must lie completely inside the subnet; the last address of
  the subnet counts as inside. When you edit, OPNexus only checks what you change: you can still change the description of an older reservation that is already
  faulty. Deleting is not checked. If the subnet is unknown or a value is no address, the firewall decides.
- **Restart notice:** the preview of every DHCP change (hosts, ranges, subnets, reservations, also when editing and deleting) says that applying restarts the DHCP
  service; devices without a valid lease then wait a few seconds. With dnsmasq, DNS and the packet filter are reloaded as well. It is a notice, not an extra
  confirmation.
- **HA pairs:** if the configuration sync of a pair (*System ▸ High Availability ▸ Settings*) includes **Dnsmasq DNS/DHCP** (`dnsforwarder`) or **Kea DHCP** (`kea`), a DHCP change
  on the **receiving** node can be overwritten at the next sync, so make it on the sync source. For **dnsmasq** the preview shows a notice (“This firewall receives … settings
  through the HA sync from …”) and does not block, because it has not been verified how the sync treats entries marked `nosync`. For **Kea** the preview **blocks** the change and
  names the source: Kea has no “do not synchronise” setting and the whole Kea section is copied from the source. If the HA settings of a partner cannot be read, there is no
  notice for dnsmasq; for Kea the preview warns that it is not known whether Kea is synchronised to this firewall. Without a cluster name OPNexus recognises no pair and shows none either. OPNexus does not trigger the sync by itself (except with the setting *Sync with the partner automatically after changes*, since 1.46, off by default); since 1.45 the card *Kea high availability* has a button for it, and since 1.46 there is one for Unbound and Dnsmasq too (see *Copy configuration to partner now* and *Sync with the partner now* below).
- **Kea: “Collect options automatically”:** if the option is switched on for a subnet, the firewall resets gateway, DNS servers and NTP servers to its own
  address in that network each time the Kea settings are saved (the domain name stays as it is). In OPNsense 26.7 new subnets have the option switched on
  unless you say otherwise. OPNexus locks the three fields in the form while the option is on and sends nothing for them. If you pass values anyway through
  the API, also for a new subnet that does not say anything about the option, the preview blocks and says why. For every change to such a subnet a notice says
  that the firewall sets the values itself. If you switch the option off in the same change, you can set the values.
- **Active DHCP service:** The top of the page says which service hands out addresses. dnsmasq counts as active when it is switched on and has at least one range, Kea when it is
  switched on. The ISC DHCP server (plugin `os-isc-dhcp`) counts as present when the plugin answers the lease query and as active when the service `dhcpd` runs; OPNexus only reads it,
  the ISC settings cannot be managed through the API. The sections of a switched-off service stay visible and carry the note "Service off: these entries have no effect". If a part
  cannot be read (for example the API user lacks a privilege), the page says "Partly unreadable" and OPNexus gives no verdict on that service. The result is cached per firewall for
  five minutes, an incomplete one for one minute only.
- **Checks:** The card *Checks* at the top of the page runs what OPNsense does not check itself, over everything that is configured for dnsmasq, Kea and ISC, and reads nothing more than the configuration (leases only if you hold `hosts.leases`, see below). Each check is an *error* (the setting cannot work as intended), a *warning* (probably a mistake) or a *note* (no action needed). Found: a range or Kea subnet outside the network of its interface (warning); a Kea pool outside its subnet (error); two ranges or pools that overlap, also across services (error); a dnsmasq or ISC reservation outside every network of the firewall (warning); the same MAC address twice in one network (error; the same address in two networks is a device in two networks and is not reported); the same address reserved twice (error); a reservation or range that contains an address or virtual IP of the firewall itself (error); Kea and dnsmasq both switched on, or ISC running next to Kea or dnsmasq (error: all of them need UDP port 67, so only one of them can run on a firewall; see *One DHCP service per firewall* below); a reservation whose address is already leased to a device with another MAC address (warning, needs `hosts.leases`); and, as notes only, a device with a reservation that holds a lease for a different address of the same network (normal for a while after the reservation was made: the device keeps its address until its next renewal; needs `hosts.leases`), reservations inside the dynamic range (many installations do this on purpose, so it is never more than a note), reservations without an address, entries of a switched-off service, and Kea subnets that collect options automatically. Entries of a switched-off service are named once and are not checked. Only IPv4 is checked. A check whose data could not be read (a section the API user may not read, or the ISC configuration within its 15-second pause) says *open* with the reason instead of passing. Each entry has *Show*, which scrolls to its row. A finding names the object (address, range, interface) and never a MAC address, a name or a lease; for ISC assignments the finding names only the interface unless you hold `hosts.leases`. Without that permission the lease check stays open and no lease is read for you. The card reads the configuration again whenever the page does and at most once per ten seconds the leases.
- **Leases (permission `hosts.leases`):** The card *Leases* at the top of the page lists the leases of every DHCP service that is installed and switched on (dnsmasq, Kea, ISC): interface, address, MAC address, vendor, name, expiry, kind (dynamic or static) and, for ISC, whether the device is online. ISC lists its configured static assignments in the same table (kind *static*, no expiry): they are shown, but they are no leases, so they are not counted in the pool use and in the metric of active leases, and an assignment without an address is not shown at all (and is not reported as an unreadable row). You filter by interface, kind or free text; the filter works in your browser, so no name is sent anywhere. Of Kea only the active leases (state 0) are listed. At most 2,000 leases are shown, and the page says when more exist. OPNexus reads a firewall's leases at most once every 10 seconds per account and at most once every 4 seconds for all accounts together; whoever asks sooner is told how many seconds to wait. An account that asks often does not lock out all the others for the whole time. A service that cannot be read (for example the API user lacks its read privilege) is named, the others still show. OPNexus cannot delete leases.
- **ISC DHCP (read only):** If the ISC plugin is installed, the section *ISC DHCP (read only)* at the bottom of the page shows, per interface, the range, the lease times, the domain, the gateway, the DNS servers and the static assignments. They come from the configuration backup (config.xml) of the firewall, so the API user needs the privilege to download backups; OPNexus reads only the DHCP section, keeps nothing on disk and downloads the file at most once every 15 seconds per firewall (per account; at most once every 5 seconds for all together). Within that time the overview and the checks of the page answer from the same evaluated copy in memory, so the page downloads the file only once; only after a failed download does a second call within that time show the note "throttled". Additional pools are not shown. The static assignments (MAC addresses, names) are shown only to accounts that hold `hosts.leases`; everyone else sees the ranges. The plugin shows an end-of-life notice for OPNsense 27.7.
- **Kea high availability (read and checked):** If Kea is installed, the card *Kea high availability* (on *Network › DHCP › High availability*) shows whether HA is switched on, the name this node uses in the pair (the field *This server name*, or the host name of the firewall when it is empty) and the peers with role and the host and port of their URL. Only the host and port of the URL are shown; whatever else is in it never leaves the server. OPNsense offers **no call for the running state** of a Kea pair. This bullet is about what is configured and the checks that it fits together; the state comes from the Kea log (*State of the Kea pair*, below), and changing the configuration is described under *Changing Kea high availability*. Checks of this node (only while HA is on): *only one peer*, *roles do not fit* (exactly one primary and one standby are needed), *own name is no peer name*, *HA on but Kea off* and, since 1.45, *a peer URL uses the Control Agent port* (a warning and no error: the port of a peer URL is the port the Kea Control Agent listens on; in the lab HA ran with the agent on 127.0.0.1 only). Across the nodes of a cluster (line *Kea high availability across the nodes* under *Network › Compare*, route `GET /api/clusters/{cluster}/dhcp/ha`): *both nodes use the same name* (an empty name falls back to the host name, and with the config sync both nodes easily end up with the same one), *peer lists differ* (only between nodes with HA switched on; when it is off on one node the check stays *open*, and *HA on one node only* reports the difference), *HA on one node only*, *peer address is no node* (compared with the interface addresses of the nodes like the HA sync target; a host name in the URL cannot be compared and stays open), *leases differ a lot* (only a hint; stays open until the sampler of the pool usage delivers lease counts), *Kea is not in the config sync* (the peer lists differ and *Kea DHCP* is not ticked in the HA sync) and, since 1.45, *Control Agent not on loopback* (a warning, only while Kea is in the config sync: the address of the Control Agent is copied to the partner, where it does not belong to the firewall; the HA traffic uses the peer URL, so 127.0.0.1 is enough) and *Kea is not running on a node* (an error: HA is on, but Kea is stopped or switched off on a node, so the primary stays in the waiting state and answers no DHCP). The text of *both nodes use the same name* names the cause and what to do about it. A check that cannot be decided says *open* with the reason. When the peer list or the HA switch differs between the nodes, *Network › Compare* and the alarm *Network deviation in the cluster* show it as the object *Kea HA / peers*; if Kea is part of the HA sync, the difference on the receiving node counts as *waiting for the sync* like every other Kea object. A peer URL with an `@` (user info) counts as unusable and is not shown. The *DHCP* page reads the HA settings of a firewall at most every 15 seconds, the cluster comparison always reads fresh; when HA is off on every node it reads neither the addresses nor the sync. The API user needs the Kea read privilege (the same one as for the subnets) and, for the sync check, *System: High Availability*. The new checks also read `kea/ctrl_agent/get` and `kea/service/status`; they are assumed to need a Kea read privilege ("Services: DHCP: Kea(v4)"; the Control Agent may have a privilege of its own: not checked live). Without it the checks that need them say *open*.
- **Changing Kea high availability (since 1.45; Kea only, hot standby only):** The card *Kea settings* has the row *High availability*, and its *Change* dialog holds the three HA fields: *High availability on*, *Name of this node* and *Unanswered clients before the takeover* (0 to 65535, default 2); they are the fields `enabled`, `this_server_name` and `max_unacked_clients` of the group `ha` in the API. The peers are a list of their own on the same sub-page, *Kea HA peer* (name, role *primary* or *standby*, and the URL with address and port the peer's HA listener answers on, for example `http://192.0.2.2:8001/`). Both go through the usual change dialog: preview, confirmations, approval duty, a backup before anything is written, the audit entry and *Undo*. OPNsense does not check the HA fields against each other: a wrong peer list or a wrong name is saved and applied, and Kea then waits for a partner that never comes or does not start at all, although `kea/service/reconfigure` answers *ok*. So the preview checks, and it **blocks**: HA switched on without exactly one primary and one standby peer (also a peer change that would break a valid pair while HA is on; a pair that was wrong before can still be edited); a name of this node or of the partner that is none of the peer names (while the name field is empty, Kea takes the **host name** of the firewall, so the peer names have to be the host names); deleting a peer while HA is on (switch HA off first); and an **explicit name** while Kea is part of the OPNsense config sync (the sync copies the name, the partner then takes the address of the primary and its Kea does not start; leave the name empty so that every node takes its own host name). It asks for a **confirmation** when the port of a peer URL is the port of the Control Agent; when HA is switched on, because Kea restarts and the pair has to find each other first (DHCP is unavailable for about 25 seconds, even in the best order); when dnsmasq hands out addresses on the same firewall (Kea then gets no socket, although the service says *running*); when the partner runs no Kea, Kea is not in the sync from this firewall, or OPNexus knows no partner (the primary answers no DHCP until the partner is there); when the address of a peer belongs to none of the cluster's firewalls; when the two firewalls run different OPNsense versions; and when HA or Kea is switched **off** while Kea is in the sync to a partner (see *Limits* below: the partner's Kea service can keep running). OPNsense answers a call for a peer with an unknown id without an error, so OPNexus checks that the peer exists. Change peers on the firewall that syncs Kea to its partner; on the receiving node of a Kea sync the change is blocked, like every Kea change. Measured in the lab (OPNsense 26.7.10, Kea 3.0.5, test firewalls, no production pair): Kea high availability is a **hot standby** of one primary and one standby; switching HA on in one step left the clients without DHCP for 66 seconds (most of it waiting for the partner), in three steps (save, copy the configuration to the partner, apply) for 21 seconds. **Assistant *Set up HA* (since 1.45):** The card *Kea high availability* has the button *Set up HA*. It is shown only while HA is off, when the cluster of the firewall holds exactly one other firewall (the partner) and to accounts with `hosts.operate`. The assistant first reads both nodes and checks: same firmware version, same interface names, Kea installed, Kea in the config sync with this firewall as the source, peer names are the host names (the server name stays empty), the peer port differs from the Control Agent port, dnsmasq DHCP is off, and HA is not set up yet. What cannot be read is shown as *unknown*; the server judges it again when you save. It proposes the two peers from the **real host names** of the firewalls, the names Kea itself uses while the server name is empty and the preview of the server judges (not the names OPNexus shows them under; the assistant says when they differ). A host name that cannot be read is shown as *unknown*, never as *OK*, and two firewalls with the same host name stop the assistant. OPNexus never sets a host name on the firewall. This firewall becomes the primary, the partner the standby; port 8001. The order is *save* (the peers and the HA switch are written to this firewall and read back; Kea is **not** reconfigured, the state is *Saved, not applied yet*), then *Copy configuration to partner now*, then *apply* (HA goes live on this firewall). Afterwards the assistant shows the checks and the state of the pair (see below). DHCP is unavailable for about 25 seconds in this order, instead of about 66 seconds when HA is switched on in one step. The assistant leads the order; the backend does not enforce it (saving, the copy and the apply are separate calls). **Limits:** only a new pair (a firewall that already has HA on is refused). Peers saved on this firewall from an earlier setup are read even while HA is off and shown ("Peers are already saved on ..."): a stored peer with the same name as a proposed one is **changed** instead of added a second time, a stored peer with another name has to be deleted first (allowed while HA is off); the partner receives the configuration by the copy; the server name stays empty; an open intermediate state can be continued: while a saved change is waiting, the card says *Saved, not applied* instead of *HA on* (what it shows is what is saved, not what runs) and offers *Continue the setup*, which opens the assistant at *Copy to partner* with that batch; the assistant also stays open when the card reads *HA on* right after the save. There is no button that discards a saved change: apply it, or switch HA off and delete the two peers (allowed while HA is off); any apply of Kea on this firewall by anyone puts the saved rows live (see *Batch change*); the address OPNexus proposes for each peer is an own (non-CARP) address of the node on the interface Kea serves, and where Kea is not set up on the partner yet the interface of this firewall is used (the configuration is copied, so both nodes serve the same interfaces); where no such address can be found nothing is proposed (the field stays empty and the check *The peer addresses are own addresses of the nodes on the Kea network* says so), and OPNexus never falls back to the address it manages the firewall by; the check *peer port differs from the Control Agent port* now reads the port of the Control Agent on both nodes while HA is still off (one more read on the HA card); in the audit the apply of the saved change reads *Saved batch applied* with the object kinds in words, and the copy to the partner reads *Config sync triggered* · Kea; **rule drift after the setup (seen in the live test):** the rule drift then listed the automatic rules *allow access to DHCP server* (OPNsense creates them for Kea while the setting *Firewall rules for DHCP* is on) as a rule that exists on one firewall only; that is expected, check that the rules exist on both nodes; not checked live, only against mocks. **Taking HA down (live test 2026-12-15, not checked whether this is the 26.7 behaviour or the order of the sync):** after HA and Kea were switched off on the partner by the config sync, its Kea daemon kept running although `kea/service/status` said *disabled*; `kea/service/stop`, `restart` and `core/service/stop` did not stop it, dnsmasq could not start (DHCP port in use), and only a restart of that firewall helped. OPNexus cannot repair this, so the preview of the switch-off **asks for a confirmation** that names the partner, and the state *disabled* of a partner (`partner_state`) mirrors the configuration, not the process. Check the service on the partner afterwards. Kea is also missing from the services list while it is disabled.
- **Copy configuration to partner now (since 1.45):** The card *Kea high availability* has the button *Copy configuration to partner now*. It is offered only on the firewall that is the **source** of the OPNsense config sync (you pick the target) and starts OPNsense's own sync from there: the whole Kea section **and every other item that is ticked in the sync (Unbound included)** is copied, and Kea (`kea-dhcp`) is restarted on the partner. That takes about 10 seconds (time limit 60). The dialog says that the partner's configuration is overwritten and Kea restarted there, and asks for the confirmation; a configuration backup of the partner is taken first. On a firewall that is not the source (it does not sync Kea to a partner, or it receives it) the dialog only says so and offers no confirmation. Afterwards OPNexus reads whether Kea runs on the partner (*Kea runs on the partner* or *Copied, but Kea is not running on the partner*). A result that stays unclear is **never repeated** by OPNexus; it is written to the audit log (kind *Network*, action *Config sync triggered*, `ha_sync.restart`). The route is under the approval duty (the register entry `ha_sync.restart`; with the duty on, the button files a request) and needs `hosts.operate` (an administrator, or an operator while *Operators may roll out changes themselves* is on); the preview needs `hosts.prepare`. OPNsense rights of the API user: `page-status-habackup` on the source (broad: with it the user can restart any service of the partner) and `page-xmlrpclibrary` on the partner. The partner lists `kea-dhcp` only once Kea is switched on there; until then OPNexus makes a harmless first call (it restarts the time service `ntpd` there, which also syncs).
- **Sync with the partner now (since 1.46; Unbound and Dnsmasq):** Saving on the sync source starts no sync, and OPNsense copies the Unbound section only when somebody syncs: a DNS entry that you create on the source is missing on the partner until that happens (on a production pair, for days). OPNexus makes it visible in four places. **After applying** a DNS, Kea or DHCP change on a source that has a receiver, the result shows the note *The partner does not have this change yet* with the button *Sync with the partner now*. **On the DNS page** and under *Network › Compare* a line with the same button stays while rows wait for the sync (red when one is overdue). **The alert** "Network deviation in the cluster" names the way in its hint when it says *Sync overdue*. The button opens the same dialog as for Kea (same route and approval duty, `ha_sync.restart`, no new permission): it calls `restart/unbound` (or `restart/dnsmasq`) on the source, which syncs first and then **restarts only that service on the partner**; name resolution there is interrupted for a few seconds. **Important:** the sync copies **every ticked item**, not only DNS (rules, NAT, Kea reservations and so on); so the preview lists, per area, what is waiting (keys and counts only, never values, for reservations only the address) and names ticked areas that OPNexus does not compare. A configuration backup of the receiver is taken first. **Then OPNexus checks the effect:** it reads the comparison again, and for host overrides it asks the partner's own Unbound for the new names (for Dnsmasq, the partner's own Dnsmasq when it listens on port 53; if it listens on another port or DNS is off there, the result says "not checked" and "arrived" then rests on the comparison of the nodes alone). The result reads *The partner has the change* or *The change did not arrive on the partner* (with the rows that still differ, or the names that are not answered); it is also in the audit entry (counters only, no values). The check can turn "applied" into "not verified", but never stops the sync. **Automatically after every change (since 1.46, off by default):** under *Settings › Operation* the setting *Sync with the partner automatically after changes* has one tick per cluster. When it is on, OPNexus starts the sync itself as soon as a DNS, Kea or DHCP change is applied **and verified** on the source (an unverified change, a batch that was only saved and a change on the receiver start nothing). The way is the button's: backup of the partner, sync, effect check; the risks count as acknowledged because the setting is the consent, and the audit trail says *Automatically after a change*. The result is in the dialog of the change, green when it arrived. It does **not** start while a maintenance, restore or cleanup of the pair is open or a rule order change still waits for confirmation, while another change or sync of this firewall is running, when the preview shows a block, when the sync needs an approval (the approval duty is never bypassed), and when the sync would remove or overwrite something that nobody has looked at (reason *needs review*: a relay that keeps running on the partner because it was switched off or deleted here, or rows that exist only on the partner or differ there). Then the dialog shows the reason, the same warnings and the same list *What the sync carries along* as the button, the change stays applied, and the note with the button and the line on the DNS page stay. If the sync runs and goes wrong, that is shown there too (a timeout with the backup of the partner); a closed browser tab does not cut it short, it runs to the end like the change itself; a timeout counts as unclear and is never repeated by itself. **Mind this:** the sync copies every ticked area of the source, including changes that somebody made directly in OPNsense on the source and that nobody has checked; for Kea the Kea service restarts on the partner, for Unbound the resolver. Two changes in quick succession start two syncs; the second can be stopped by the "running" lock and then stays with you. Two limits: OPNsense does not remove the **last** dnsmasq entries of a kind (hosts, DHCP ranges) from the partner when the source has none left; OPNexus warns about it, reports the result as not verified and says what to do (delete the entry on the partner explicitly). And the automatic sync does not start ("needs review") when you delete an entry that had been the same on both nodes for only about two minutes: OPNexus knows an entry as deleted on the source only after it has seen it on both nodes. The button then syncs it. **IDs of the DHCP ranges:** the sync of Dnsmasq replaces the IDs (UUIDs) of the DHCP ranges on the partner with those of the source; the IDs of the DHCP ranges on the partner change, the content does not. OPNexus compares ranges by interface, start and end, not by ID; if you noted the IDs on the partner somewhere, read them again afterwards.
- **State of the Kea pair (since 1.45):** The card *State of the Kea pair* (on *Network › DHCP › High availability* under the HA card, and for each HA node in the line *Kea high availability across the nodes* under *Network › Compare*) shows the state of this node (*waiting*, *syncing*, *ready*, *hot standby* or *partner down*), the partner **at the last change of this node**, the time of the last change, *Partner cut off since*, whether the node **answers DHCP** and the last changes. The times are the clock of the firewall. Kea writes the partner state only when its own state changes; the partner can change afterwards without the node logging it, so the value is labelled and can be out of date, and the row under *Network › Compare* shows the state of the other node from its own log next to it (*Partner now, by the log of …*). When the log says the HA configuration failed (for example because no peer is configured for the name of this node) and no later line says it succeeded, the state stays *unknown* and the card says: *The HA configuration failed*. **The only source is the Kea log** (right `page-diagnostics-logs-kea`, "Services: DHCP: Kea Log File"; without it the state is *unknown* and the card says why). Kea writes a line only when something changes, so a pair that has run quietly for a long time can have no line left: then the state is *unknown*, **never "in order"**. No log line, MAC address or client ID is stored, logged or shown: the log also holds lines per client, and OPNexus throws them away; only the normalised state stays (30 seconds in memory). Limits: the roughly 10 seconds of silence of the primary when the standby returns, outages that write no HA line (a peer port that cannot be bound, a taken socket) and the leases per server are not visible. The check *Only this node serves DHCP* (`dhcp.kea_single_node`) says when HA is on and the partner is cut off or has not come up. The route is `GET /api/hosts/{id}/dhcp/ha/state` (`hosts.read`).
- **Alarm "Kea HA: partner not reachable" (since 1.45):** raised when a node of a Kea HA pair has been cut off from its partner for the set time (*Settings › Thresholds*; default 5 minutes; the switch *Alarm: Kea HA partner not reachable* turns it off, and the state on the DHCP page stays). The takeover itself takes about a minute (measured on test firewalls: 58 to 59 seconds until "communication interrupted"; then the partner takes over once at least three devices have waited 15 seconds or more with *Unanswered clients before the takeover* at 2; a device that sends a waiting time of 0 never triggers it). Only firewalls of a cluster with Kea HA switched on and Kea running are looked at; the time is measured with the times in the firewall's own Kea log. It needs the same right as the card: without it an open alarm stays as it is and no new one opens.
- **Failover test by hand (since 1.45):** to see a takeover, stop Kea on the primary (the service list in OPNsense or the service control of OPNexus) and watch the card *State of the Kea pair* on the standby: about a minute later it shows *Partner cut off*, and the standby answers DHCP after the takeover (only for devices that really ask: a single test device is not enough, see above). DHCP is interrupted meanwhile, so announce it and do not test on a busy network. Start Kea on the primary again afterwards: it waits for its partner, syncs, and both nodes return to *hot standby*; expect another pause of some ten seconds before the primary answers again (about 14 seconds in the lab).
- **More Kea settings and subnet fields (since 1.46):** The card *Kea settings* now also holds the socket and timing fields of the group `general` (*Socket retries*, *Wait between retries* in milliseconds, *Decline probation period* in seconds, *DHCP socket type* `raw` or `udp`, *Compatibility*, a multi-choice of four Kea flags) and the six `lexpire` fields of the lease expiry (reclaim wait time, flush interval, hold time, maximum number of leases and others; the dialog names each unit). An empty field means the OPNsense default. They go through the usual change dialog (preview, approval duty, backup, audit, *Undo*). The preview asks for a confirmation when the socket type is set to `udp` (clients without an address then can no longer be answered on every interface), when a timing field changes (the lease expiry works differently afterwards) and when a compatibility flag changes. The Kea **subnet** form has these fields since 1.46: *Interface* (a subnet on an interface that Kea does not serve is **blocked**; several subnets on one interface become one shared network in Kea, which is a confirmation), *Match code*, *Match encoding* and *Match data* (client classification; the three belong together, and *Interface* needs a match code: OPNsense's model says so, and OPNexus refuses it in the preview; a subnet with a match code answers only the clients that match, which is a confirmation), *Allocator* (empty, `iterative`, `random`, `flq`; `flq` is a warning), *Option 108* (`v6_only_preferred`, at least 300 seconds; clients that support IPv6-only then give up IPv4, confirmation) and *Option 162* (`v4_dnr`: Kea reads the text when it loads its configuration and **stops for every subnet** if it cannot, so the preview refuses a text in the wrong form; write it comma separated as *service priority*, *name of the DNS server* (a final dot is allowed) and, optional, *IPv4 addresses* separated by blanks, for example `100, dns.example.test., 192.0.2.53`; several entries are separated by `|`, and Kea's service parameters `alpn`, `port` and `dohpath` may follow as a fourth field). The preview also refuses a *lease time* above 4294967295 and, in a subnet or a reservation, an IPv6 address in *static routes* (Kea takes IPv4 only there). A change of the Kea settings or subnets on a new interface can leave clients without an address until the packet filter is reloaded (*Firewall › Reload*; OPNsense does not reload it together with Kea, seen in the live test), and an ISC `dhcpd` process that is still running after its section was removed is not seen by the service detection: stop it before you switch Kea on. Field names and limits come from the OPNsense model of 26.7.10; writing them has not been tried on a firewall yet.
- **Kea Control Agent (since 1.46):** The card *Kea Control Agent* under the Kea settings shows whether the agent is on and where it listens, and its *Change* dialog sets *On/off*, *Address* and *Port* (the object `ctrlagent` of OPNsense; `kea/ctrl_agent/get` and `kea/ctrl_agent/set`, applied with `kea/service/reconfigure`). The agent is the control API of Kea and OPNsense gives it **no login**. Therefore OPNexus **blocks every address other than 127.0.0.1** while the agent is on or is being switched on (message: *The Control Agent would answer without a login on a non-loopback address*); the kea HA pair does not need it, since it talks over the peer URLs. A peer port that equals the agent port is a confirmation, as with the HA fields. OPNsense needs its own privilege for these calls (*Services: DHCP: Kea Ctrl Agent*), which the Kea privilege does not cover. OPNexus itself never calls the Kea control API. The preview **blocks** a port that is the port of the web interface of the firewall (taken from the address OPNexus uses, usually 443: the agent would then sit on 127.0.0.1 next to the web interface and answer what the firewall sends to itself), and asks for a **confirmation** for a port that another standard service of OPNsense listens on (22, 53, 80, 443, 953).
- **Kea DDNS: the agent and the DDNS fields of a subnet (since 1.46):** Kea sends DNS updates in two steps. The DHCP server hands every lease change to the **DDNS agent** (D2), and the agent sends it to the DNS server of the zone, signed with a TSIG key. The card *Kea DDNS agent* (next to the Control Agent) shows whether the agent is on and where it listens; *Change* sets *On/off*, *Address* and *Port* (the object `ddns` of OPNsense; `kea/ddns/get` and `kea/ddns/set`, applied with `kea/service/reconfigure`; default 127.0.0.1, UDP port 53001). The agent has **no login**, so OPNexus blocks every address other than 127.0.0.1 (*The DDNS agent would listen on ...*), and it blocks a change while the agent is set to a hand-written configuration on the firewall. A port that Unbound or dnsmasq already uses on this firewall is a confirmation. The twelve DDNS fields of a **subnet** are changed with the row action *DDNS* of the Kea subnet table (an edit of an existing subnet only; they are not part of the normal subnet form and not part of a batch change): *Forward zone*, *Reverse zone*, *Qualifying suffix*, *DNS server*, *DNS server port*, *TSIG key name*, *TSIG secret*, *TSIG algorithm*, the three switches *Override "no update"*, *Override client update* and *Update on renew*, and *Conflict resolution*. Forward zone and DNS server belong together, key name and secret belong together, and a secret needs an algorithm; the secret has to be Base64. **The TSIG secret is write-only:** it is never shown, never pre-filled and kept out of the preview, the history, the log, the approval request and the take-back data (the dialog only says *A secret is stored* or *No secret is stored*; leave the field empty to keep it). *Remove the key* clears name, secret and algorithm together; a change that holds a secret or removes one cannot be taken back from the history, enter it again instead. OPNexus **blocks** a DNS server that is Unbound or dnsmasq of this firewall (address 127.0.0.1 or an own address and the port of the running resolver: they cannot take DNS updates). It asks for a **confirmation** when (a) the DNS server is set although reservations with a host name exist in the subnet: OPNsense then **no longer registers the names of the reservations of that subnet in Unbound or dnsmasq** (`kea.inc`, even while the agent is off), so those names stop resolving on the firewall until the DNS server has them; (b) another subnet (DHCPv4 or DHCPv6) already uses the same key name (OPNsense keeps only the first entry of a name; OPNexus does not read or compare the secrets of other subnets); (c) deleting a subnet that holds DDNS fields (taking the delete back restores the subnet without them). It **warns** when the DNS server is taken away again (the names return to the local resolver), when the agent is off, and when Unbound has no forward for the zone. Where the API user may not read DHCPv6 (*Services: DHCP: Kea(v6)*), the key-name check covers DHCPv4 only. The API user needs *Services: DHCP: Kea DDNS Agent* (`page-dhcp-kea-ddns`) for the agent and *Services: DHCP: Kea(v4)* for the subnet fields. **Recipe: Kea DDNS against BIND on the firewall.** (1) Install the BIND plugin, create the primary zone (for example `lab.example`) and let it accept updates with a TSIG key; BIND answers on UDP port 53530 so that Unbound keeps port 53. The plugin's key is called `rndc-key` with algorithm `hmac-sha256`; **change its secret first**, the plugin ships a fixed default that everybody knows. (2) *Network > DHCP > Kea DDNS agent > Change*: on, address `127.0.0.1`, port `53001`. (3) On the subnet row *DDNS*: forward zone `lab.example.`, DNS server `127.0.0.1`, DNS server port `53530`, key name `rndc-key`, the secret from the plugin and the algorithm. Preview, confirm the loss of the reservation names if the preview names it, apply. (4) Give Unbound a query forward for `lab.example` to `127.0.0.1` port `53530`, so that the firewall's own clients find the names the agent registers (the warning *Unbound has no forward* reminds you). Not checked on a real firewall yet: see the changelog, *Not yet verified*.
- **Forget a Kea lease (since 1.46):** In the lease table of a Kea server the row menu *Forget lease* removes one single lease (`POST kea/leases4/delLease`, one IPv4 address) so that the address can be handed out again; the client is not told and keeps using the address until it renews. The button needs `hosts.operate` and `hosts.leases` (the preview, `POST /api/hosts/{id}/dhcp/leases/delete/preview`, needs `hosts.leases`), and the step is under the approval duty (the register has 42 routes since then). The **approval request** needs `hosts.leases` as well (besides `hosts.operate`), because the stored picture contains the address, the MAC address and the host name: whoever lacks the right can neither ask nor see the request's picture, and a request is withdrawn when its author loses the right. Asking is limited to one request per account every 5 seconds, the preview to one every 2 seconds, and the execution to one every 3 seconds per firewall; a wrong or stale confirmation is refused before anything is read from the firewall. The dialog shows the preview and **says that this cannot be undone**: the lease is stored nowhere, there is no backup and no *Undo*; a client that is still online simply gets an address again (often the same one). You must type the host name. The preview checks the table fresh and **blocks** when the lease is gone, when the table cannot be read or when the server is not Kea; it asks for a confirmation always, and especially when the lease belongs to the address OPNexus manages the firewall by (the client may be the management access), to a managed host or to a static reservation, and treats a Kea HA pair as a risk you confirm: measured on a pair (hot standby, Kea 3.0.5), the removal is **not** passed on to the partner. The partner keeps the lease and hands it back at the next sync (for example after a restart of Kea), so a lease forgotten on one firewall only comes back. Forget it on **both** firewalls: after the first deletion OPNexus reads the table of the partner (a firewall of the same cluster); if the lease is still there the answer says *not verified* and the button *Forget on the partner as well* opens the same dialog on the partner for the same address, as a second call with its own confirmation, audit entry and approval. If the partner cannot be read, or Kea is not running there, the answer says that the partner was not checked. If the partner holds the same address for **another** device (another MAC address), the forgotten lease is not there, but the address is not free in the pair: the answer is *not verified* with a note, and OPNexus offers no second call for it. When Kea is stopped on the firewall, the preview says so instead of reporting no lease. The audit entry *Lease forgotten* holds only the subnet, the interface, the kind of lease and the confirmed risks, **never** the address, the MAC address or the host name. ISC and dnsmasq leases cannot be forgotten.
- **More DHCP services (read only):** the card *More services* on *Network › DHCP › Service* lists what OPNexus does not manage, so that you see it in one place: *router advertisements* (radvd: interface, mode, RDNSS, DNSSL, preference, intervals; only the entries of the radvd settings: the automatic radvd of an interface that tracks an IPv6 prefix, `track6`, is not listed because the firewall API does not show it), the *DHCP relay* (interface, destination and the destinations with their servers), *Kea DHCPv6* (on or off, interfaces, subnets with pools and the DDNS zone), the *Kea DDNS daemon* (on or off and the address the DHCP servers send their updates to), the *DDNS zones of the Kea IPv4 subnets* (only subnets that have one) and the *IPv6 and RA ranges of dnsmasq*. The card is closed until you click *Show*; then OPNexus asks the firewall once. Every section has its own state: one that the firewall does not deliver (the API user lacks the privilege, the service is not part of this OPNsense) says *Not available* and the others still show. Nothing is changed and no key is read: the TSIG key of the DDNS (name, algorithm, secret) is never part of any answer. Change these services in OPNsense (only the DHCP relay has its own card to change it, see below). `UNCHECKED` against a real firewall: the relay destinations (the lab has no relay) and the DDNS fields of the Kea IPv4 subnets.
- **DHCP relay (since 1.46; IPv4 only):** The card *DHCP relay* on *Network › DHCP › Service* (it is shown whatever DHCP service runs) holds two lists: the *DHCP relay destinations* (a name and one or more IPv4 addresses of the DHCP server, separated by commas) and the *DHCP relays* (*Enabled*, *Interface*, *Destination*, *Add relay agent information (option 82)* with *Circuit ID* and *Remote ID*, and optionally *Run only while this CARP address is master*). Add the destination first, then the relay that names it. A relay forwards the DHCP requests of one interface to a server somewhere else; the clients on that interface get their address from there. The changes use the normal flow (preview, confirmation, approval, audit, undo) and are **not part of a batch or the CSV import**. **Deleting a relay that is switched on** first switches it off and applies that (OPNsense does not stop the process of a deleted relay), then deletes it; if the deletion is refused after that, or its apply is unclear, the answer says that the relay is now off and still exists (history entry *Partly*, no undo): delete it again or switch it on. The preview **blocks**: a relay on an interface that Kea, dnsmasq (an interface or a range without an interface in that network) or ISC DHCP serves already, because both would answer the same request on UDP port 67 (the other way round, switching on a local server for an interface that has a relay, is not checked yet); a second IPv4 destination on one interface (OPNsense allows one, also for a relay that is switched off); an IPv6 destination or a relay that uses one (IPv6 relays are planned for a later version; an existing one can still be switched off or deleted); a relay whose destination does not exist (`dhcrelay_dest_missing`); a destination that a relay still uses (delete); and a change on the **receiving** node of an HA pair that syncs the DHCP relay (*System ▸ High Availability*: item *DHCP relay*), because the whole section is copied from the source. It asks for a **confirmation** when ISC is set up for the interface but stopped, when a local DHCP server could not be read, when dnsmasq DHCP runs without strict interface binding (it then holds port 67 on every address), and when OPNexus reaches the firewall through the network of the relay. It **warns** when a firewall of a cluster has a relay without a CARP address (both nodes would relay and the server sees every request twice), when the destination is another firewall of OPNexus whose Kea has no subnet for the relay's network (Kea picks the subnet by the address of the relay's interface), and when you change the addresses of a destination that relays use. A relay on an interface without an address of its own is skipped silently by OPNsense: after the apply OPNexus looks at the status of the relays and says so if one that should run does not. On a cluster firewall the card also has the button *Copy DHCP relay to partner now* (same dialog as for Kea: backup of the partner, confirmation, audit): OPNsense's own sync copies every ticked item and OPNexus then restarts each switched-on relay of this firewall on the partner, one call per relay. Relays that are switched off or deleted here keep running on the partner until they are restarted there (OPNsense does not stop them); the preview counts them, and the result then reads "not verified" with the note that the process may still run on the partner. OPNexus does not stop it itself, because the partner is the sync target and OPNexus writes nothing there; apply the DHCP relay settings on the partner or restart the service there. Deleting a relay that is switched on is done in two steps: OPNsense stops the `dhcrelay` daemon only for relays that still exist, so OPNexus switches the relay off and applies that first, then deletes it (one history entry; the preview says so, and if the switch-off fails nothing is deleted). A restricted API user needs *Services: DHCRelay* (`page-services-dhcprelay`), see `docs/API-RECHTE.md`. Checked on a test firewall: add, change and delete with a running `dhcrelay`, and the warning for a destination whose Kea has no subnet for the relay. `UNCHECKED` against a real firewall: the status of the relays, the restart of one relay by its id on the partner and the two-step delete (made after the test).
- **DNS: does a change work, do the upstreams answer (read only):** after you apply a host override with record type A or AAAA, the result shows a line from a lookup on the firewall itself (its Unbound, `127.0.0.1`): *Works* (it answers the new address), *Answers differently* (it answers something else or nothing; a cache or another entry can be the reason) or *Not checked* (the lookup did not work, took longer than 4 seconds, or every probe slot of the firewall diagnostics was busy: the check does not wait, because it runs while the change is still locked). That line is extra information and never changes the check *Applied and checked*; it is shown only for host overrides that are switched on and are no wildcard. The card *Upstreams and effective names* on *Network › DNS › Diagnostics* lists the forwards and DNS-over-TLS servers the firewall is configured with and what the infra cache of Unbound measured for them: *Answers*, *Lame*, *No answer*, round-trip time and TTL (*Lame* only when Unbound itself flagged the server: no DNSSEC, no recursion, or lame for A or other queries; the flag OPNsense adds to every row is not used; *No answer* when Unbound's queries to the server time out and it backs off from it, with the number of timed-out queries). A forward with its own port and a DNS-over-TLS server are found by address and port. A server the cache does not list is shown as *Not seen* (for DNS over TLS with a hint): Unbound has not talked to it yet, which is no proof that it is down. Servers in the cache that are not configured are not shown; at most 50 servers, and the card reads the cache of a firewall at most every 30 seconds (a failure is remembered for that time too). If you hold the permission *Read leases* (`hosts.leases`), the card also searches the *effective names* (what Unbound really answers, including host names registered from DHCP leases): type a name or address and click *Search*; at most 200 rows, one search per firewall every 10 seconds, nothing is stored, and the search is recorded in the audit log without the rows and without your search text. The OPNexus assistant (MCP) cannot read it. The API user needs the Unbound read privilege (*Services: Unbound*, the same as for the other diagnostics); `UNCHECKED` against a real DNS-over-TLS upstream.
- **Migration report ISC to Kea or dnsmasq (read only):** If the ISC plugin is installed, the card *Move from ISC* on *Network › DHCP* opens *Network › DHCP › Migration* (needs `hosts.read`). There you pick the firewall and the target service (Kea, the recommended one, or dnsmasq) and get a report on what becomes of every interface, range, extra pool, lease time, option, boot setting and static assignment of the ISC configuration: **direct** (maps one to one), **adapted** (maps with a change, the reason is named), **manual** (cannot be taken over, someone has to decide), **conflict** (the target service already holds a subnet or an address that collides) or **not needed** (for example an interface where ISC is switched off). The report **only reads**: it changes nothing on the firewall. For the target Kea the objects can be created from it as a change you approve (next entry); for dnsmasq not yet. Below the table the page lists the reasons why elements need a person and an eight-step checklist for the switch. What it cannot migrate and shows as *manual*: failover between two ISC servers (Kea needs its own HA setup), DDNS and OMAPI (secrets such as the DDNS key are never read), per-interface behaviour without a counterpart in the target (static ARP, minimum seconds), **access control** (*Deny unknown clients*, MAC allow and deny lists: neither Kea nor dnsmasq can limit a range that way, so the range and the pools are *manual*, never moved open to every client), option values that the target cannot express, and an interface without a static IPv4 address (no subnet can be derived). A range that cannot move leaves a Kea subnet without a pool: the subnet is then *manual* too. The boot file, next server and root path only count while *network booting* is switched on for the interface, as in ISC; with it off they are listed as not needed. A Kea subnet that only *overlaps* one the firewall already holds is a conflict, like an equal one. Kea overwrites gateway, DNS and NTP of a subnet with the interface address while *collect options automatically* is on. In ISC an empty gateway or DNS list means the interface address; the report keeps *collect options automatically* on when every one of the three is empty or the interface address, and otherwise switches it off and writes the empty router or DNS server explicitly (marked as not checked against a live ISC). With the automatic collection on, router, DNS and NTP of the subnet stay empty until the Kea settings are saved once more (live check), so the settings have to be saved before the service is switched on. For dnsmasq an empty DNS list becomes option 6 with the interface address (dnsmasq advertises itself as DNS server only while it listens on port 53; not checked live). Where an assignment has both a MAC address and a client identifier, the MAC address is used and the identifier is only a hint; a client identifier without a MAC address is *manual*: the plugin writes the identifier as quoted text, so ISC compares it as text, while Kea expects the bytes in hex, and taking the text over unchanged would never match (checked live). Two different boot file names (*Boot file name* and the file name of *Network booting*) are *manual* too, because the target knows one boot file; the server and next-server entries wait for that decision. The setting names and the verdicts of this report were checked against a real ISC configuration (OPNsense 26.7.10, os-isc-dhcp 1.0_7, a test firewall); which behaviour of the target service exactly matches an ISC setting was checked against the OPNsense documentation and the code, and the creation of objects from the report (stage 2, below) is tested against a simulated firewall only, not yet live: treat the report as a checklist and read each *adapted* line. The proposed objects hold option values (boot file, TFTP server, root path, LDAP URL, free-text options; a URL there can carry credentials), so the API gives them only to accounts with `hosts.prepare` (the page itself never shows values: take them from the ISC configuration); without that right the report keeps verdicts, reasons and numbers. The static assignments (names, MAC addresses) are listed only for accounts with `hosts.leases`; every other account sees only counts, and every view with assignments is an audit entry *migration.view* (account, firewall, time, number of rows, never a row or a name). The AI assistant (MCP) does not see the report. Like the ISC overview, the report reads the configuration backup, so it needs the same API privilege and the same pause between downloads. Over all interfaces together at most 5000 static assignments are read (at most 2000 per interface); the rest is cut and the report says so. The checklist adapts to a single firewall or a pair and to the target: only Kea has a high availability to set up and to check; for a pair on dnsmasq it says to split the range between the nodes or to serve DHCP from one node, because dnsmasq does not synchronise leases.
- **What the move now tells you (since 1.45):** On the report page for the target Kea (and dnsmasq, where it applies):
  - **Networks with no DHCP after the move.** The card *n network(s) will have no DHCP after the move* lists interfaces that have ISC settings but are not served by ISC: ISC is switched off there, the interface itself is off, or it has no link. Nothing of them is moved or planned, so when you switch ISC off and Kea on, the clients of these networks get no addresses; decide what is to happen to them. The filter *only attention* does not hide the card.
  - **To do by hand.** The card *To do by hand* (printable with *Print the list*) lists what the assistant cannot move: static assignments without an IP address (Kea needs one) and options with an invalid number. It shows the **host name from the ISC configuration**, never a MAC address, and only **with `hosts.leases`** (a host name is personal data like the MAC address); without a name, or without that right, you see the kind of entry and its number ("source #n"). Accounts without `hosts.leases` see the card itself as well.
  - **DNS and router on a virtual IP.** For each network that is newly created in Kea you can choose, as DNS server and as router for the clients, *Interface address* or a **virtual IP** of that interface (CARP or IP alias). On a firewall pair a virtual IP is the better choice: the clients keep both when the other node takes over. The choice is offered only where ISC sends the interface address today; the subnet then no longer collects its values from the interface by itself, and the other values (router or DNS, time server) are written out as ISC sent them. An address that is no address of that network is refused with 422 `MIGRATION_OVERRIDE_INVALID`.
  - **Step *ISC is off, go on*.** After you switched ISC off in OPNsense, the button reads the firewall right now (the services and the ISC configuration, interface names only; changes nothing) and says: ISC is **off**; **stopped but still switched on** for some interfaces (it takes port 67 again when it restarts, so switch it off there too); **still running** (Kea cannot get its socket, OPNexus blocks switching it on); or **cannot be read**. Route `GET /api/hosts/{id}/dhcp/migration/isc-state` (`hosts.read`); it reads the firewall afresh, so it is limited to one call every 3 seconds per account (`MIGRATION_THROTTLED` says how long to wait).
- **Create the Kea objects from the report (stage 2, needs `hosts.prepare`):** On the report for the target Kea, the card *Create the Kea objects* prepares the objects of **one interface** as one change: own options first, then the subnet (its ranges and options), then the reservations. You tick what is wanted (the subnet with ranges and options; the static assignments as reservations; an assignment without an address is never moved, because OPNsense refuses a Kea reservation without an address: the report calls it *manual*, give it an address in ISC or create it by hand) and press *Prepare the change*. The server reads the ISC configuration and the Kea objects again and answers the rows; they open in the usual change dialog (preview with every value, risks, approval duty, one backup, taking back on failure, one Kea apply). Only elements the report calls *direct* or *adapted* go in, never *manual* or *conflict*; an element whose dependency is missing is dropped with it (reasons are listed, counted). More than 100 objects become several changes of the same interface: apply one, then prepare the next. The plan is made again on every call, so a second run plans only what is missing: reservations that exist already (same address and MAC) are counted as *already on Kea*, and a second run after the subnet exists attaches new reservations to that subnet. **Prerequisites** (anything open blocks the preparation; a state that cannot be read counts as open): the Kea plugin is installed and its settings and objects are readable; Kea does not yet serve the interface; Kea is not set to a manual configuration file; the firewall is not the receiver of a Kea configuration sync (create the objects on the sending firewall); the ISC configuration is read fresh, and a plan older than 5 minutes is refused by the server, when you preview it and when you apply it (also an approval used later: plan again). Every one of these prerequisites is checked again when the change is previewed and applied (Kea has been switched on for the interface or switched to a manual file in the meantime, the sync partner cannot be read, the new subnet overlaps one that exists), and your selection only holds for the report it was made on: if the report changed meanwhile (the item numbers count the assignments of the file), the plan asks you to read it again. If Kea runs for other interfaces, the change needs an acknowledgement (a configuration Kea cannot load stops DHCP on all of them). A Kea service that is switched off and stopped is the normal state before the switch-over and no failure. Ranges that together do not fit into the 255 characters of the field are left out of the plan (move them by hand). OPNexus switches **nothing** on and runs none of the checklist steps: after the objects exist, the checklist on the same page (backup, lease time, ISC off on all interfaces, dnsmasq DHCP off if it is active, **save the Kea settings once**, then Kea on, check, way back) is done by a person. The objects can be created while dnsmasq DHCP is active, but Kea cannot be switched on then (see *One DHCP service per firewall*). **Taking it back** is *Undo* on the entry of the change in the change history: one counter-change deletes the reservations, then the subnet, then the options (an option is deleted only after the subnet and reservations of the same change that use it; one that something else still uses stops the undo). Delete leftover options before you prepare the same interface again, otherwise they are refused as duplicates (`dhcp_option_duplicate`); if the subnet exists but its options do not, the plan says so and leaves the subnet alone. Reservations and their MAC addresses are part of the plan only with `hosts.leases` (without it the plan has none); the audit entry *migration.batch* holds counts only, never values or MAC addresses. The AI assistant (MCP) cannot use the route. **Switch Kea on in the same change (since 1.45):** a tick box in this card adds a last row that switches Kea on for this interface, so the subnets and the Kea switch are created in **one** approval. If the objects of the interface are split into several changes (more than 100 objects), only the last one switches Kea on. Do not tick it while ISC still runs on another interface.
- **What device data OPNexus shows and stores.** Leases and the ISC assignments contain MAC addresses and device names, which can point to people. OPNexus reads them from the firewall when you open the page, passes them on and does not keep them: they are not written to the database, the server log or the metrics, and no error message contains them; the ISC assignments are held for at most 15 seconds in the memory of the server (never on disk), so that one page downloads the configuration only once. Your browser holds them only while the page is open. **The audit log records that somebody looked:** every view of the lease table is an entry of the kind *dhcp* (action `leases.view`) with the account, the firewall, the time, the number of rows and the services read, never a row, a name, a MAC address or a filter text. This lets you answer a data-subject request: who saw which device list, and when. The same holds for the CSV export of reservations and assignments (action `csv.export`, only the number of rows and the service, never a row); the same holds for the address search, the live lease search and the free-address search with leases (actions `addresses.search`, `addresses.lease_search`, `addresses.free`: firewall and number of rows, never what you typed), for the migration report with assignments (`migration.view`), the DHCP overview with the ISC assignments (`isc.view`) and for the effective names of the resolver (`localdata.view`). **The AI assistant (MCP) does not see this data:** the tool `api_get` refuses the lease table, the DHCP overview of a firewall (`GET /api/hosts/{id}/dhcp`, which lists the ISC assignments), CSV exports, the address search and the local data of the resolver, even with a token that may read them in OPNexus, because the answers of the tool go to the provider of the assistant. DNS records (`/api/dns/records`) stay readable through `api_get`; they hold no personal data. The permission `hosts.leases` decides who sees them: the built-in roles administrator, operator and read only hold it; **custom roles do not get it automatically** and need it ticked in the role; an API token holds it only with the scope *admin*, so a monitoring token with the scope *read* or *roll out* cannot read your device list. What OPNexus stores as before: the audit entry of a *change* to a reservation contains the MAC address of that reservation, because that is what was changed. **Please note:** the reservations themselves (Kea, dnsmasq) are shown by the network inventory with their MAC address already with the permission `hosts.read`; that has been so since 1.0 and monitoring tokens read it that way; whoever should not see reservations does not get `hosts.read`. New outputs with MAC addresses (the CSV export of Kea reservations, dnsmasq hosts and ISC assignments, the address search) require `hosts.leases` instead.
- **Lock-out protection:** If the address of OPNexus (or of another firewall registered in OPNexus) is handed out by DHCP, a DHCP change can cut the connection. So, as for interfaces and routes, the preview asks for the extra confirmation (tick the box and type the firewall's name; through the API `acknowledge`) when a reservation (dnsmasq host, Kea reservation) concerns the address OPNexus reaches this firewall from or carries the MAC address of its lease, when a dnsmasq range or a Kea pool contains that address, or when the change concerns the address of another registered firewall. The old and the new state both count: deleting, moving a reservation or a range away from the address, and adding a new reservation or range over the own address all ask as well. OPNexus asks the firewall which address it has there (the state table). If that cannot be told (NAT, a tunnel, a missing right), every change to a range or pool needs the confirmation; for reservations only a notice appears. OPNexus reads the MAC address of its own lease for this check only; it is never shown, stored or logged. The lease table is read at most once every 10 seconds per firewall and at most 500 rows (like the lease list, only the time of the last read is kept); a preview that comes too soon, a table that does not answer or a table longer than that cannot tell the MAC address, and then only a notice appears for a reservation whose address does not match (open the preview again after a few seconds). The final check is made again when you apply and is not throttled, so the confirmation is never skipped because of the throttle. Not checked are reservations by client ID instead of a MAC address and the deletion of a Kea subnet whose pools do not contain the address.
- **Confirmation per risk:** What you confirm applies to the risks that were on screen. The dialog sends the codes of those risks with the apply call (`acknowledged_risks`); if the change shows other risks when it is applied (for example "the address of OPNexus is unknown" was confirmed and the check then finds that the address lies inside the range), nothing is written and the answer is `NETWORK_ACK_STALE` with the risks that apply now: open the preview again and confirm again. Through the API the field is optional: without it the plain `acknowledge` decides as before, so existing scripts keep working; with it the list must equal the risks of the change exactly (an empty list for a change without a risk). An approval keeps its content: the list does not change it, and the person who approves confirms the risks the change shows at that moment. The preview names a Kea reservation's subnet by its network (the UUID is the tooltip), and the notes call the services *Kea* and *dnsmasq*.
- **Undo:** After an applied change to DNS entries, forwards, DHCP hosts, ranges, Kea subnets or reservations, the result offers *Undo*. That is not a restore but a **counter-change**: a created object is deleted, an edit gives the changed fields their old values back, a deleted object is created again with its old values. It opens the same change dialog with its own preview, the same confirmations (the lock-out protection too), the approval duty and an audit entry of its own; OPNexus never writes by itself. What the firewall deleted along with an object does not come back: for a host override with alias names the result says so. If the object has changed in the meantime, the preview shows today's state. For everything else the backup taken before the change (its number is in the result) remains the way back.
- **Batch change (API; the screen is the CSV import below):** Up to 100 changes to DNS host overrides, forwards, DNS over TLS, dnsmasq hosts and ranges, Kea subnets, reservations and own options of **one** firewall can be checked and applied together with `POST /api/hosts/{id}/network/batches/preview` and `POST /api/hosts/{id}/network/batches` (the interface opens the dialog for it from the CSV import, see the next entry). The preview checks every row like a single change, plus what the rows do to each other (the same address or MAC address reserved twice, the same subnet twice, deleting a subnet that reservations still use, deleting a host override together with its alias names, and the same name or address on two dnsmasq hosts: `batch_duplicate_dhcp_host`), and returns one token for the whole batch. Applying needs the same confirmations as a single change (the risks of all rows are shown together; confirm them with the firewall's name) and the approval duty if it is switched on. All or nothing is decided **before** the first write: a block or an error in any row refuses the whole batch. Then OPNexus saves one backup, writes the rows in order (a Kea reservation may point to the subnet an earlier row adds), applies each service once and reads every row back. If a write fails, everything written before it is taken back in reverse order and **nothing is applied**, so the running configuration stays as it was; if even that fails in part, the answer is `NETWORK_BATCH_PARTIAL`, an alert is raised and the history says which objects are left. The whole batch holds the global policy lock (restores and roll-outs wait) and takes at most about 270 seconds. Deleting an object whose values OPNexus does not read (shown as a risk) cannot bring those values back if the batch has to be taken back. Reading the firewall again before the first write is limited to 60 seconds (nothing is written if it takes longer: `NETWORK_BATCH_PLAN_TIMEOUT`), and the time of about 270 seconds is counted from the start of the call. After a request with a wrong token the same firewall refuses the next call for 5 seconds. With risks the call must name the confirmed risks (`acknowledged_risks`); the approval request shows how many risks there are to confirm. Labels, comments and values with control or invisible characters (such as bidirectional overrides or zero-width spaces) are refused. **Data protection:** the entry of the batch in the history holds only codes and row numbers (never the firewall's own error text, which may contain values); the per-object entries hold the values before and after the change, exactly like those of a single change. **Settings as the last rows (since 1.45).** A batch can also change the settings of a service: the kinds `kea_settings`, `unbound_settings` and `dnsmasq_settings`, at most one row each, always the **last** rows of the batch. A settings row can only change (`set`), never add or delete, carries no UUID and no `$ref`. The kind `kea_peer` (the Kea HA peers) is a batch kind too, so a batch holds 9 table kinds and 3 settings kinds. The preview refuses a batch with a settings row whose action is not `set` (`settings_action`), with a UUID (`settings_uuid`), twice for the same kind (`settings_twice`), anywhere but at the end (`settings_not_last`) or with a `$ref` (`settings_ref`); two rows that add a Kea peer with the same name or the same URL are a block. The guards of the single change apply to the settings row too (for example the Kea high availability blocks, judged against the peers the same batch adds). **Save without applying (since 1.45).** A batch that holds Kea rows only can set `defer_apply`: the rows are written and read back, but Kea is not reconfigured, and the state is *Saved, not applied yet* (any other row with `defer_apply` is refused: `defer_kea_only`). The batch is applied later with `POST /api/hosts/{id}/network/batches/{batch_id}/apply` (`hosts.operate`; no approval of its own, the approved step is the save, so the register stays at 41 routes). A saved batch cannot be taken back before it is applied. After one hour it counts as unfinished, and the next batch change on that firewall shows a notice about it. **Undo (since 1.45).** The counter-batch of an undo puts the settings rows back as the last row. The interface offers the batch from the CSV import, from the move from ISC to Kea (tick box *Switch Kea on in the same change*, see above) and from the assistant *Set up HA*.
- **CSV export and import (DNS and DHCP).** The card *CSV export and import* on the DNS page (host overrides of Unbound) and the same card on the DHCP page (Kea reservations, dnsmasq hosts, and, as export only, the assignments of the ISC plugin) download the objects of **one** firewall as a CSV file and read a changed file back in. *Export:* the file is UTF-8 with a byte order mark, separated by commas, with Windows line ends, so that Excel opens it with umlauts; columns are `hostname, domain, rr, server, mx, mxprio, txtdata, ttl, addptr, description, enabled` (DNS; `enabled` is 1 or 0, and a file may leave the column out, as the files of an earlier export do: the setting of an existing entry then stays, so a file copied to another firewall brings disabled entries over as disabled), `subnet, ip_address, hw_address, client_id, hostname, description` (Kea; `subnet` is the network such as `192.0.2.0/24`), `host, domain, ip, hwaddr, client_id, lease_time, descr` (dnsmasq) and `interface, mac, ipaddr, hostname, descr` (ISC). It holds at most 5000 rows (a longer list is cut; the screen then warns that the file is not complete, and the answer carries the header `X-OPNexus-Truncated: 1`). Exporting DNS entries needs `hosts.read`; the three lists with devices (MAC addresses and names) need `hosts.leases` and are written to the audit log as a view (kind *dhcp*, action `csv.export`: account, firewall, number of rows and service, **never** a row), at most one per 5 seconds per account and firewall. The AI assistant (MCP) cannot download them. *Formula protection:* a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return would be run as a formula by Excel; the export puts an apostrophe in front of it. The export writes every value as plain text without control characters and cut at 255 characters (what OPNexus itself can write); a longer value on the firewall (a long TXT record) is therefore shown cut, and **an unchanged file read back says "unchanged" for every row**, because the firewall's values are compared in that same form. A cell you edit is written as you typed it (at most 255 characters). *Import:* choose the file on the card; OPNexus reads it, **writes nothing** and shows one line per row: *new*, *change* (with the old and the new value), *unchanged* or *error* (with the line number in your file and the reason, for example *line 7: the MAC address is not valid*). The file may be UTF-8 (with or without byte order mark), UTF-16 with a byte order mark, or Windows-1252 (the old Excel format); the separator (comma, semicolon or tab) is found from the header line; the header must contain exactly the columns of the kind (order free, none missing, none unknown, none twice). At most 256 KiB and 100 data rows per file; a file with a NUL byte is refused. Only then *Check and apply* hands the rows to the **batch change** (the same preview with the checks of every row, the same confirmations, the approval duty, one backup, all or nothing); a file with an error row cannot be applied, fix the line and read it again. A row is matched to an existing object by its key: DNS entries by `hostname`, `domain` and `rr`; Kea reservations by `subnet` and MAC address (or client ID if the MAC address is empty); dnsmasq hosts by MAC address (or `host` and `domain` if it is empty). A MAC address added to a host that has none on the firewall (same `host` and `domain`) changes that host instead of making a second one. A row that would give a dnsmasq host a name or an address that **another** host of the firewall holds, or that another row of the file uses too, is refused (so a MAC address changed in the file does not create a duplicate; to move a name to another MAC address, change the host in OPNsense). Two Kea subnets with the same network are refused as ambiguous (the row says so). A Kea reservation that holds both a MAC address and a client ID on the firewall cannot make the round trip: its row in the file names both, and the import refuses such a row, so use one of the two. A row whose key exists changes only the cells that differ; an empty cell is a value (it empties the field), except an empty `addptr`, which leaves the setting alone. **The import never deletes:** an object that is not in the file stays. *Formula protection on import:* a cell whose first character is `=`, `+`, `-` or `@` (the full-width forms count too) is refused (a copy of an exported file keeps working, because a cell equal to the value the firewall already holds is accepted); a cell that starts with a tab or a carriage return is always refused, as are cells with a control or invisible character anywhere in them (a line break, a vertical tab, a next-line character and the like) and cells that start with white space other than a plain blank (a no-break space is not seen by the eye and would hide a formula). **Data protection:** neither the log nor the audit log holds a cell value of the file; the audit entries of the applied rows are those of the batch change (values before and after, like a single change). The import is no new write path: it uses the batch change and its rights (*prepare* for the preview, *operate* to apply).
- **Own DHCP options, network boot (PXE) and tags:** The card *DHCP options and network boot* on *Network › DHCP › Service* lists, for each DHCP service that is installed, the objects that carry what a client is told beyond address and gateway: for Kea the **own options** (code, encoding, value, description), for dnsmasq the **options** (a number or name, the interface or tag they apply to, the value or a tag to set), the **boot entries** (file name, server name, server address, interface, tag) and the **tags**. Add, change and delete work like every DHCP change: preview, restart notice, approval duty, backup and audit entry, and the result offers *Undo*. A Kea subnet and a Kea reservation have more fields now: the search domains, the time servers, the TFTP server name (`option_data.tftp_server_name`), the boot file name (`option_data.boot_file_name`), the classless static routes, the static routes, *Match client ID*, the ping check (subnet) and a list of own options that the entry sends in addition (*Own options*, picked from the options of the firewall). The preview names the object and stops in these cases: **deleting an option or a tag that a subnet, a reservation or a dnsmasq option still refers to** (a block: OPNsense is expected to fail applying its configuration, `UNCHECKED` live until the live step; the fields that name the users were derived from the firewall's model; OPNexus reads the users first, one by one where the list does not name them, at most 150 reads; if it cannot read all of them and finds none, the preview asks for an extra confirmation instead); **a second Kea option with the same description, or a second dnsmasq tag with the same name** (a block; the firewall would refuse it with a bare error); a required value that is missing; a quote or a backslash in a Kea text field (search domain, TFTP server name, boot file name, domain name, option value), because it is expected to break the generated Kea configuration so that Kea does not start (not yet proven live); the data of an own Kea option that does not fit its encoding (a number outside the range of `uint8`, `uint16`, `uint32` or `int32`, an address list with a bad address, a boolean that is not true/false/0/1, odd or non-hex digits, a host name with a bad label, a text over 255 bytes; OPNexus judges the option as it will be after the change, so an edit of only the data or only the encoding is checked too, and an add without an encoding is checked against the firewall's default; hex integers (`0x1F`), lists of host names and hex octets of one digit are accepted but not yet tried on a live firewall); and a comma or a blank in a dnsmasq tag name, in the tag an option sets, and in a boot file or server name (error `NETWORK_FIELD_INVALID` for all of these; a dnsmasq option value may hold commas and blanks). After a change to Kea, or to a dnsmasq option, boot entry or tag, OPNexus looks for up to about six seconds whether the service still runs; if it is switched on but stopped, the result says the change is not verified (not running yet, or stopped). Changing a boot value (a boot entry, the boot file name, the TFTP server name or the next server) shows a warning: clients take the new values at their next lease renewal or boot, and wrong values stop a client from booting over the network. It says whether OPNexus saw an active lease in that network; it reads the leases by the rules of the lock-out protection (addresses only, at most every 10 seconds, at most 500 rows, nothing shown, stored or logged) and says that it could not check when it cannot read them. On the receiving node of a Kea sync pair these changes are blocked, on a dnsmasq pair they only warn, as for every other object of the service; the lock-out protection does not apply (the objects carry no address). The card *Checks* has two more checks, both only notes: **Own option without use** (a Kea option that no subnet and no reservation lists, so it is never sent) and **Boot file without server** (a Kea subnet or reservation with a boot file name but neither a TFTP server name nor a next server; a reservation inherits both from its subnet). They are skipped while Kea is switched off and stay undecided, with the reason, when the objects could not all be read. These objects are not part of *Compare*. Own Kea options can be part of a batch change (a migration creates them that way); dnsmasq options, boot entries and tags cannot. The API user needs the privileges the DHCP objects need already (*Services: Dnsmasq DNS/DHCP: Settings* and *Services: DHCP: Kea(v4)*); there is no new permission.
- **One DHCP service per firewall:** Kea, dnsmasq and ISC cannot hand out addresses together on one firewall: all need UDP port 67 (dnsmasq and ISC bind it on every address, Kea on its interface address), so the one that starts second has no socket. Live on OPNsense 26.7.10, Kea then runs without answering anyone, or dnsmasq stays down (and with it DNS, where dnsmasq answers it). OPNexus therefore **blocks** switching Kea on while a dnsmasq DHCP range is active, and **blocks** adding a dnsmasq DHCP range while Kea is switched on (whatever the interface; the dnsmasq setting that would allow separate interfaces is not read). **ISC counts on every interface**, not only on the one it serves: ISC dhcpd holds the port on all addresses, so while it runs anywhere (live on OPNsense 26.7.10: Kea ran without a socket on another interface, dnsmasq stayed down) OPNexus blocks switching Kea on and adding a dnsmasq range (`kea_blocked_by_isc`, `dnsmasq_blocked_by_isc`); an ISC on the very interface of Kea is the usual interface conflict, shown once. An ISC that is installed and switched off but still set up for the interface (or for any interface, when you add a dnsmasq range or switch Kea on) is a risk to confirm (`dhcp_isc_configured_inactive`): switching it on again would take UDP port 67 as well. The tick boxes of interfaces that are switched off do not count for this (since 1.45). A Kea or ISC whose state cannot be read makes the change a risk to confirm. The preview of switching Kea on asks the firewall which services run at that moment (a service you switched off a minute ago no longer blocks), and after OPNexus has changed DHCP data it reads the DHCP side of the firewall again at once, so the pool usage and the pool alarm follow a new Kea pool without waiting for the 15-minute job. After a change of a dnsmasq range or host, OPNexus looks again whether dnsmasq runs: a dnsmasq that did not come back makes the change *unverified* (`dnsmasq_not_running`) instead of verified. The DHCP checks list *Kea and dnsmasq both switched on* and *ISC and Kea or dnsmasq both hand out addresses* as errors. Switch the other service off first: remove or disable its ranges (dnsmasq), or switch Kea off in the Kea settings. When you move from ISC to Kea you can create the Kea objects while dnsmasq DHCP or ISC is active, but switch dnsmasq DHCP off, and ISC off **on all interfaces of the firewall**, before you switch Kea on. If ISC serves more than one interface, move them all first (the report and the batch say so with a note): an interface that stays with ISC loses its DHCP when Kea starts. Also note that an own Kea option reaches **every** client of its subnet, also a client that did not ask for it, while ISC sent an option only when the client asked; after the move clients can receive more than before (the report says so with a note when options are moved).
- **Kea settings:** The card *Kea settings* on *Network › DHCP › Service* (shown when Kea is installed) lists the four general settings of Kea: whether it is switched on, the networks it serves, the lease time in seconds and whether OPNsense creates the firewall rules for DHCP, and, since 1.45, the row *High availability*. *Change* opens the usual change dialog (preview, restart notice, approval duty, backup, audit entry, *Undo*); since 1.45 it also holds the three HA fields (see *Changing Kea high availability*); nothing else of Kea's configuration can be changed here. The preview protects against the changes that cut a network off. It **blocks** the change while Kea is configured by hand on the firewall (OPNexus does not touch a hand-written configuration; the same block applies to every Kea subnet, reservation and option, because Kea ignores objects saved in OPNsense then), while dnsmasq hands out addresses at all, or ISC runs on any interface, when Kea would be switched on (see *One DHCP service per firewall*) and while dnsmasq or ISC already hands out addresses on a network that Kea would take over (two DHCP servers on one network give clients conflicting answers; a dnsmasq range set to *Any* interface counts for the network its addresses lie in); switch the other service off first. An ISC that is installed but not running, yet set up for the network, is not a block but has to be confirmed (starting it later would make two servers). It **asks for confirmation** when DHCP would stop for a network that has reservations or leases (Kea off: every network, also one behind a relay that no interface address shows; a network taken out of the list: its networks and, because nothing says where they are served, the ones without a known interface; leases that cannot be counted count as leases; so does a Kea whose subnets or reservations could not be read), when the firewall rules are switched off (without rules of your own clients then get no address), and when the address OPNexus uses to reach the firewall lies in a network that loses its DHCP service. It **warns** that every save of the Kea settings makes the firewall set router, DNS and NTP servers of the networks that collect their options automatically to its own address there, and names each network with the old and the new value. On the receiving node of a Kea HA sync the change is blocked, like every Kea change.
- **Undo from the history:** *Audit* and the change report show *Undo this change* on a finished change to a DNS or DHCP object and on a finished batch (for accounts that may prepare changes, `hosts.prepare`). Unlike *Undo* in the result it works at any time later, so OPNexus first compares the firewall with the history: the object must still hold what that change left (an edit: the fields the change set; a created object: the values it was created with; a deleted object: it must still be gone). If somebody changed it since, nothing is prepared and the message names the fields that differ (never their values), because taking it back could overwrite a newer change. Otherwise the counter-change opens in the normal dialog, with the same preview, confirmations, approval duty and an audit entry of its own; for a batch it opens the batch dialog with the rows in reverse order (a subnet that comes back is added before the reservations that named it). Single changes of host aliases, access lists, domain overrides, own DHCP options, boot entries, tags and Kea HA peers can be taken back as well, and a change of the Unbound, dnsmasq or Kea settings is taken back by setting the old values back (only while the settings still hold what the change left). An object that refers to another one (the host override of an alias, the tag of an option, the options of a subnet) is only brought back while that object exists (`parent_gone`), and an own option or tag that something still uses is not deleted (`referenced`). Not offered: entries that did not end as applied, changes with secret values, single rows of a batch (take back the batch), other kinds of objects (interfaces, VLANs and so on), and a created object from before this version (its entry does not name the object). It is refused as well when the change was already taken back (the counter-change leaves a marker in its own entry, so a second *Undo* is not possible, unless the counter-change was itself taken back), when re-creating would make a duplicate (an object with the same address, MAC address or name exists again), when setting a value back would collide with another object that now holds it, when a subnet that would be deleted still has reservations, and when the object was changed again in between and back to the old state. When something is lost for good (DNS aliases of a deleted host are not restored) the dialog says so. The check is made when the dialog opens; the preview shows the change as it is when you apply it. The result of a batch lists every row with what was read back and has *Undo this batch*. The route behind it is `GET /api/hosts/{id}/network/undo/{entry}` (`audit.read`, `hosts.read` and `hosts.prepare`, and it is limited like preparing a change; it is not offered to MCP clients): it only reads; a refusal is `NETWORK_UNDO_REFUSED` with a `reason`. The dialog it opens carries a marker with the entry that is taken back, and OPNexus checks again when you apply (and when an approval is requested) that what is applied is exactly the counter-change of that entry; if you changed a field in the dialog, the marker is dropped and the change is applied as an ordinary one, and a request that still names it is refused with `marker_mismatch`.
- **Taking over a lease:** In the *Leases* card every dynamic lease of dnsmasq and Kea has the row action *Take over as reservation* (only with the right to prepare changes). It opens the normal change dialog with the lease's address, MAC address and name, and for Kea the subnet the address lies in. If it lies in no Kea subnet, or the lease has no MAC address, the action is not offered; ISC leases cannot be taken over, ISC is read only. Nothing is written before the preview and Apply, with all confirmations and approvals.
- **Stored copy of the DHCP configuration:** every 15 minutes OPNexus keeps a copy of each active firewall's DHCP *configuration* (interfaces, virtual IPs, dnsmasq hosts and ranges, Kea subnets and reservations, which service runs; for ISC the ranges and static assignments from the newest backup OPNexus holds, if it is at most 7 days old; it never downloads the config for this). The copy contains **no leases** and no secrets (no CARP password, no Kea DDNS key, no ISC DDNS or OMAPI key). It is what the address overview and conflict hints work from; the DHCP page itself still reads the firewall live. If an ISC firewall has no backup younger than 7 days, its ISC addresses are missing from the overview until a backup exists. The copy is refreshed every 15 minutes, so after you change something (a reservation, a pool) the overview can still show the old state for up to 15 minutes; the DHCP page itself always reads the firewall live.
- **Address overview (menu *Addresses*):** One search field over all firewalls you may see. Type an address (`192.0.2.20`), a network (`192.0.2.0/24`), a name or part of it, or, with the right to see leases (`hosts.leases`), a MAC address (any notation). The search runs only after you submit it and needs at least 2 characters; it shows at most 500 hits. Each hit names the firewall, the source (interface, virtual IP, DNS host, dnsmasq host or range, Kea subnet or reservation, ISC range or assignment, port forward, 1:1 NAT), the address and the name. Port forward and 1:1 NAT targets are shown only with `policy.read`. The row action *Open* leads to the page that holds the object. The overview works on the stored copies (at most about 15 minutes old, the age is shown per firewall) and asks no firewall.
  - **Personal data:** MAC addresses and ISC static assignments are shown only with `hosts.leases`. Without it they are missing from the table and from the conflict hints, and the command palette never shows them. Each search that shows such data is entered in the audit log (firewall and number of rows, never what you typed). The row action *Search lease live* (with `hosts.leases`) asks the firewalls of the hits for their active leases right now, for at most 10 firewalls at a time and throttled like the lease table; the result stays on the screen and is neither stored nor logged. The text you search for is also blanked in the server's request log (`q=***`), so a MAC address or device name you type never ends up in the container log.
  - **Conflicts:** The card lists *the same address reserved for two MAC addresses* (within one cluster, or on one firewall that has no cluster; firewalls are never compared with a firewall of another cluster or site), *two DHCP servers with overlapping pools* on the same network (Kea and dnsmasq only; if Kea HA runs on both nodes of a cluster it is no finding; ISC is not judged), *a reservation on a firewall's own address* and *one name with two addresses*. These are hints, not errors: OPNexus does not change anything.
  - **Free addresses:** You choose one of the networks your firewalls are in (the list is built from their interfaces; no firewall to pick). The card lists the next free addresses of that network (at most 50), skipping the network and broadcast address. All firewalls are judged together: an address is taken when any firewall uses it (interface, virtual IP, management address, reservation, DNS entry, NAT target) or hands it out from a DHCP pool. With `hosts.leases` the active leases of the firewalls in that network count as taken as well; if they cannot be read right now the answer says it is based on the configuration only. Note that for an account with `hosts.leases` this search reads the lease tables of those firewalls live (throttled like the lease table) and is entered in the audit log like any other view of leases.
- **Pool usage and DNS counters over time (since 1.44):** Every five minutes OPNexus counts, for each active firewall, how many addresses of each DHCP pool are leased and reads the totals of Unbound (queries, cache hits). Pools come from the stored copy of the DHCP configuration (Kea pools per subnet, dnsmasq ranges, the first range of an ISC interface); a pool that is not an IPv4 range of a known size is not measured. The leases are read once, reduced to a count and dropped: **only numbers are stored** (pool, size, used, time; Unbound totals), never a lease, a MAC address, a name or an address, and neither the log nor the metrics contain them. The card *Pool usage* on *Network › DHCP › Overview* shows a bar and a 24-hour curve per pool and says when the measurement is older than 15 minutes or switched off; *Network › DNS* shows the queries per 15 minutes and the cache hit ratio (a restart of Unbound leaves a gap instead of a false peak). The measurement runs only on the leader of an HA pair and is switched with *Settings › Operation › Sampling and retention › Measure DHCP pool usage and DNS counters* (on by default; off: nothing is asked or stored, the alarm stays quiet and an open alarm is closed without a *resolved* message). The values are kept as long as the resource samples (*Keep resource samples*, 30 days by default). Routes `GET /api/hosts/{id}/dhcp/usage` and `…/dns/usage` need `hosts.read`. At most 2,000 leases are read per DHCP service; when one service holds more, only the pools of that service are shown as unknown (not as a wrong number), the other services are still counted. A failing Unbound statistics call only leaves the DNS numbers out; the DHCP pools are measured anyway. **Not measured, `UNCHECKED`:** additional `pool` sections of an ISC interface (only the first range is held), and the whole feature against a real firewall with many leases.
- **Alarm "DHCP pool almost full" (since 1.44):** always active while the measurement is switched on (it has no switch of its own; the channels and the language are those of the other alarms). It opens for a pool that is at or above *Alarm: DHCP pool full from* (90 % by default, 50 to 99, *Settings › Operation › Sampling and retention*) in two measurements in a row, and closes when the pool is five points below that value or when it no longer exists. The message names the firewall, the pool, the numbers and the hint "The address pool is almost full: new devices will soon get no address. Enlarge the pool, add another one or check the old leases.". A measurement older than 20 minutes does not open or close anything. Prometheus: `opnexus_host_dhcp_pool_size`, `…_used`, `…_used_ratio` `{host,service,pool}`, `opnexus_host_dhcp_leases_active{host,service}`, `opnexus_host_dns_queries{host}` and `opnexus_host_dns_cache_hit_ratio{host}`, each only while the measurement is at most 15 minutes old; the Grafana dashboard has a row *DHCP and DNS* with two tiles.
- A section that the firewall's version offers no API for is shown as unavailable instead of failing the page.

### DNS and DHCP: permissions, assistant, privacy and limits

**Permissions in OPNexus.** The functions above need no permission of their own except `hosts.leases`; the route decides which one counts.

| Permission | What it opens |
| --- | --- |
| `hosts.read` | the pages *Network › DNS*, *Network › DHCP* and *Addresses*, the fleet view, the DNS records and the consistency report, the DNS and DHCP checks, the pool usage, Kea HA and the state of the Kea pair (also across a cluster), the check *ISC is off, go on*, *More services*, the migration report (without assignments and values), the address conflicts, free addresses (without leases), and the CSV export of the Unbound host overrides |
| `hosts.leases` | the lease table, the live lease search of the address overview, the effective names of the resolver, and the CSV export of Kea reservations, dnsmasq hosts and ISC assignments. It also adds the MAC addresses and ISC assignments to the address search, the assignments to the migration report and the leases to the DHCP checks and the free-address search |
| `hosts.prepare` | the preview of every change (single and batch), the preview of *Copy configuration to partner now*, the name test across firewalls, the forward test and the blocklist test, the check of a CSV file, the plan for the Kea objects of a migration, the list addresses of a blocklist policy for the edit dialog, and the proposed objects of the migration report (they carry option values) |
| `hosts.operate` | applying a change (`POST /api/hosts/{id}/network/changes`), a batch change (`POST /api/hosts/{id}/network/batches`) and, since 1.45, the sync trigger *Copy configuration to partner now* (`POST /api/hosts/{id}/ha-sync/restart`); these three are under the approval duty. The same right applies a saved batch (`POST /api/hosts/{id}/network/batches/{batch_id}/apply`), which needs no approval of its own |
| `audit.read`, `hosts.read` and `hosts.prepare` | the check behind *Undo this change* from the history (`GET /api/hosts/{id}/network/undo/{entry}`) |

`hosts.leases` is held by the built-in roles; a custom role does not get it by itself, and an API token holds it only with the scope *admin*. There is no new write permission, and the register of routes under the approval duty grew by one in 1.44 (the batch change) and by one in 1.45 (*Copy configuration to partner now*), to 41 now. The OPNsense privileges the API user needs are in [API permissions](API-RECHTE.md).

**What the AI assistant (MCP) cannot read.** MCP only reads, so none of the write routes can be reached through it. Because what `api_get` returns goes to the provider of the assistant, it also refuses everything that shows which device sits where or that can hold a secret: the lease table, the DHCP overview, the migration report, the CSV exports, the address search, the effective names of the resolver, the check behind *Undo* from the history, the comparison of two stored configurations, a single stored configuration (the list of backups stays readable) and a single blocklist policy (its list addresses can carry a token). The path is judged after percent-decoding. The tool `search` returns neither DNS names nor addresses. The DNS records (`/api/dns/records`) and the other read routes stay readable.

**Privacy.** Leases, ISC assignments and CSV files hold MAC addresses and device names. OPNexus reads them when you ask, passes them on and stores none of it: not in the database, the server log or the metrics (the one exception is the audit entry of a change you make to a reservation, which holds the values changed). Every view is an entry in the audit log that names the account, the firewall and the number of rows, never a row or what you typed (see *What device data OPNexus shows and stores* above). The sampler of the pool usage stores numbers only.

**What is not built.**

- **ISC DHCP** is read only: no change to its settings or assignments. The report to Kea or dnsmasq and the creation of the objects for **Kea** (not for dnsmasq) are the way to move; OPNexus never switches a service on or off for you.
- **Deleting leases** works for single Kea leases only (since 1.46, cannot be undone); ISC and dnsmasq leases cannot be deleted.
- **Kea high availability:** only the peers and the three HA fields can be changed (hot standby; no other mode; the Control Agent only on and off, address 127.0.0.1 and port), and OPNsense gives no running state of a Kea pair: the state shown comes from the Kea log and says *unknown* where the log says nothing. The lease sync and the leases per server are not visible.
- **Router advertisements and Kea DHCPv6** are shown, not changed (Kea DDNS can be changed since 1.46, see above); the IPv6 and RA ranges of dnsmasq are shown and, since 1.46, changed in the range dialog, and the DHCP relay can be changed since 1.46 (IPv4 only). The DHCP checks cover IPv4 only.
- **Only one DHCP service per firewall:** Kea, dnsmasq and ISC cannot run together (see *One DHCP service per firewall*); OPNexus blocks the changes that would start a second one.
- **Batch change and CSV:** only the nine table kinds named above (including the Kea HA peers) and, since 1.45, the three settings kinds `kea_settings`, `unbound_settings` and `dnsmasq_settings` (change only, one row each, as the last rows) can be part of a batch (not aliases, access lists, blocklist policies, dnsmasq options, boot entries or tags), the CSV import never deletes, a batch has at most 100 rows, and only a batch of Kea rows can be saved without applying.
- **Blocklists:** the lists and their content stay in OPNsense; a failed download is not reported by the firewall; a change of a blocklist policy cannot be taken back with *Undo*.
- **Undo from the history** is not offered for changes with secret values, single rows of a batch, entries from before 1.44 that created an object, and kinds that wire the network (interfaces, VLANs and so on).

### Devices

**Network › Interfaces › Devices** manages the virtual network devices below the interfaces.

| Device | Fields |
|---|---|
| LAGG (link aggregation) | members, primary member, protocol, hash algorithm, LACP fast timeout, flow ID, strict LACP, MTU, description |
| Bridge | members, protocol, STP, link-local address, description |
| Loopback | device number, description |
| GRE and GIF tunnels | local and remote address, tunnel addresses, tunnel prefix, description |
| VXLAN | device number, VNI, local and remote address and port, multicast group, device |

If the interface OPNexus uses to reach the firewall is a **member of a LAGG or bridge** you change or delete, the preview asks for the extra confirmation.

### Comparing cluster nodes

**Network › Compare** lines up the network objects of the nodes of an HA pair (interfaces, VLANs, virtual IPs, gateways, routes, DNS
entries, DHCP hosts, subnets, reservations and dnsmasq ranges) and shows what differs or is missing on one node. Only clusters with at least two hosts
appear; unreachable nodes are listed. Addresses, CARP advskew, CARP password and the active default gateway differ by design and are not compared.
A dnsmasq range is matched by interface, start and end address and compared on lease time and domain. A range with `nosync` set is meant to be specific to
one node and is never compared, not even when it exists on one node only. If a node cannot deliver the ranges (for example without dnsmasq), OPNexus skips that
category instead of reporting it as a difference.
OPNexus also compares the **DHCP service** itself (installed and switched on): if one node has the same ISC configuration but the plugin is missing there or the service is not running,
the comparison and the alert "Network differences in the cluster" report it as "DHCP service". A service whose state a node cannot deliver is not compared.
Unbound's **DNS forwards** (forward and DNS over TLS) are compared too: an entry is matched by kind, domain, server and port and compared on "enabled" and the verify name (DNS over TLS).
The alert "Network differences in the cluster" (see [Notifications](#notifications)) fires on a deviation and resolves itself once the nodes agree.

**Sync pending.** When OPNsense's HA sync copies a section to the second node (*System › High Availability › Settings*, item "Unbound DNS", "Dnsmasq DNS/DHCP" or "Kea DHCP"),
the second node is the **receiver**: whatever differs there is overwritten by the next sync. A difference that lies only on the receiver (the entry is missing there, or it differs while the other nodes agree)
is shown as **Sync pending** (neutral, not red) and the alert does **not** fire for it. This applies to DNS entries and DNS forwards (Unbound), DHCP hosts and dnsmasq ranges (dnsmasq), and Kea subnets and reservations (Kea).
An entry that exists only on the receiver stays an ordinary difference ("missing"): somebody made it there by hand. The one exception is an entry that you **delete on the source**. Until the sync has removed it on the receiver, it looks exactly like one made by hand, so OPNexus remembers which entries it has seen identical on all nodes (a small table of names and times in the database, never of values; the periodic check keeps it, so it needs the alert "Network deviation in the cluster" switched on). An entry that was identical before and now exists only on the receiver is shown as **Sync pending (deleted on the source)** and raises no alarm. One that OPNexus never saw identical stays "missing".

**Sync overdue.** OPNexus starts the sync only when you click *Sync with the partner now* or have switched on the setting *Sync with the partner automatically after changes* for the pair (the alert names the button in its hint since 1.46), and a sync that never runs would keep the difference silent for ever. A "Sync pending" row (also the deleted one) that has been waiting longer than the **grace period** becomes **Sync overdue**: it is counted as a difference and the alert "Network deviation in the cluster" opens with the text "Sync pending for over N h". The grace period is 24 hours; you change it under *Settings › Thresholds › Alarm timing* ("Grace period for a pending sync", 1 to 168 hours). When the sync has run, the row and the alert disappear by themselves.

**Which node receives.** The receiver is the node that owns the address the source names as the target of the sync (*System › High Availability › Settings* of the source). OPNexus compares that address with the interface addresses of the nodes (and the address it reaches them by); the address itself is never stored or shown. With three nodes only the one the source syncs to is a receiver. If the address belongs to none of the nodes, OPNexus does not know the receiver: the comparison reports every difference as it is, and the preview of a DNS change on a node of the pair shows a warning instead of the block. If OPNexus cannot read a node's HA settings (for example because the API user lacks the privilege), it does not know the receiver either and reports every difference as before.

### Firewall system

The **Host system** pages manage the firewall's own system settings. They follow the same preview-and-apply flow as the network
pages, including the configuration backup beforehand and the audit entry; applying needs `hosts.operate`. *Basic settings* has the pages [Comparison](#fleet-settings), [Tunables](#tunables), [Cron](#cron), [Syslog](#syslog) and *Rollouts*; next to it are [Accounts](#firewall-accounts-and-groups-since-147), Plugins, [Snapshots](#snapshots) and [Diagnostics](#diagnostics), each on a page of its own.

### Fleet settings

**Firewall system › Basic settings** (since 1.47) shows what every firewall has set, side by side: one column per firewall, one row per setting. It only looks; nothing on this page changes a firewall.

- **Where the values come from.** From the **newest stored configuration backup** of each firewall (the one the nightly backup keeps). Nothing is asked of the firewalls, so the page needs no extra permission on the firewall and puts no load on it. Each column says how old its backup is (a note appears when it is older than two days); a firewall without a usable backup has an empty column that says *no backup* or *unreadable*. The two nodes of an HA pair are two columns under one header.
- **The rows.** *System:* host name, domain, time zone, language, DNS servers (and whether DHCP/PPP may override them), NTP servers, firmware type. *Management access:* web interface protocol, port and certificate (by its name), SSH server, port, root login, password login. *Remote logging:* one row per syslog target. *Tunables:* one row per tunable the firewall sets itself (a firewall that does not set it shows *default*; the stored configuration holds only your own entries). *Cron jobs* and *Categories* (names only): one row each. *Users and groups:* see below.
- **Differences.** A marked cell (with the sign ≠ and the word *differs* for screen readers, not only a color) differs from the **reference firewall** if you pick one in the toolbar (a hint for the target value; nothing is written), otherwise from the value most firewalls have. Where no value has a majority, every cell of the row is marked. The host name is never marked (it is different on every firewall by nature). *Only differences* hides the rows that are the same everywhere.
- **Many firewalls.** The first column stays in place while the matrix scrolls sideways. *Firewalls* limits the view to one HA pair or one group; the search field finds settings by name; *Area* shows one block of rows.
- **Display only, with a reason.** Rows marked *Display only* explain why: host name, domain, time zone and NTP servers are not changed by OPNexus, not through Guarded Change either (OPNsense has no single-field interface for them, and a wrong value can lock you out); web interface and SSH settings are not changed by OPNexus because a change could cut it off from the firewall.
- **Rolling out a tunable or a log target (since 1.47, permission `hosts.prepare` to prepare, `hosts.operate` to start).** A row of a tunable or a log target has the actions *Roll out to firewalls* and *Remove everywhere*. A short dialog asks for the value (copied from a firewall that has it, or typed in), the firewalls, an optional **test firewall first** (alone in the first wave), the number of firewalls per wave and the minutes you have to confirm a wave. The check shows, per firewall, the value now and after, the wave and the risks you must confirm; looking writes nothing. The roll-out is a fleet job: the two nodes of an HA pair are written one after the other, a node that only receives the setting by HA sync is written after its source, and every write goes through the same single path as a change on one firewall (backup, checks, health check, automatic way back). **After each wave the job waits for you:** *Confirm wave*, or *Take wave back*. If you do nothing, OPNexus takes the whole wave back when the time is up. A boot-only tunable asks you to restart the first firewall yourself (Update Center) and look at it before you confirm. If a firewall fails, the job stops and says why; *Carry on* looks at the firewall again (a firewall that changed since the check is never overwritten blindly). A finished roll-out can be taken back with a new draft (*Take back*), which leaves out firewalls that changed since. The list of roll-outs is on the page *Rollouts* next to it (`/hostsystem/rollouts`). Host name, domain, time zone and NTP servers stay *Display only*; so do cron jobs, users, groups and categories (their own pages). **Starting a draft (U2 fixes):** *Take back* of a finished roll-out and a draft whose request was withdrawn both end as a draft card on the page *Rollouts*. The card has *Check and start*: the same check as the wizard (value per firewall, risks to tick, boot note), then the start; the server compares again, a check that is no longer current is shown again and never started unseen. *Delete draft* asks first. The dialog starts with **no firewall chosen** (buttons *Choose all*, *Choose those that have it*, *Choose none*); the same risk or warning of several firewalls is shown once with the firewalls in brackets. **Protected setting (R2 fixes):** `kern.ipc.tls.enable` is only ever written as 0 and its 0 row is never removed, so a roll-out of it has no *Take back* (the button is off with the reason, and the server refuses with `SETTING_ROLLOUT_PROTECTED`; nothing is prepared that could never start). A draft that cannot be started says why next to the disabled *Start roll-out* (a block, nothing to change, boxes not yet ticked); a draft card shows the value the firewall holds now. The cluster hint for a tunable or a log target does not mention VIPs and gateways and is left out when the partner is in the same roll-out. **Test firewall already as wanted (S2 fixes):** if the firewall you chose to go first already has the wanted value, it is left out like any other and the check says so ("{name} is left out (already as wanted); the test firewall is now {other}"); the server takes the first firewall that changes, it does not refuse the start. The note "belongs to an HA pair" appears only when the test firewall really is in a pair. A refusal of the server when you click *Start roll-out* is always shown as a line next to the button. On a phone the first column (*Setting*) of the matrix is narrow (about 140 px, the text wraps) so the firewall columns can be reached by scrolling sideways. **Second re-test (T2 fixes):** a long setting name wraps inside that column instead of running over the first firewall column; the footer of the check step (buttons, reasons and the refusal of the server) stays at the bottom of the scrolled dialog and a refusal is scrolled into view; when another roll-out wrote the same firewalls between your check and the start, the line says so ("Nothing is left to write ...") instead of the generic "not possible"; *Copy from* starts empty (*Choose a firewall*) unless the matrix has a reference firewall or only one firewall has the setting; the same holds for the firewall select of the host system pages (Tunables, Cron jobs, Remote logging, Snapshots, Diagnostics) when several firewalls exist and none was chosen before in this session. The firewall accounts comparison and the plugin matrix show their "scroll sideways" line above the table, and a read of the settings matrix with accounts is listed in the audit under the kind *Fleet settings* (before: *Backup export*); the audit entry of a baseline comparison with account names is *Baseline comparison viewed (with account names)*.
- **Users and groups (permission `hosts.accounts`).** User names and group names are personal data, so they have a permission of their own, and the server does not send these rows at all to an account without it. The rows show only the **name**, whether the account is **disabled** and whether it has a **second factor** (yes/no); groups show their members by name. Password hashes, API keys, SSH keys, the one-time-password seed, mail addresses and full names are never read from the backup. Users and groups are matched by **name** between firewalls. Without the permission, the matrix shows a lock row with the reason and the name of the missing permission instead. Each time the rows are loaded, the audit trail records who looked (number of firewalls and rows, no names). The rows are not reachable through MCP, and API tokens below the scope *admin* never hold the permission.

### Tunables

**Firewall system › Basic settings › Tunables** manages kernel and system parameters (sysctl): tunable name, value and description; the list also shows the
firewall's built-in default value.

- Every change needs the extra confirmation: tunables change how the whole system behaves, some apply only after a reboot and some can make the
  firewall unusable.
- **Built-in defaults cannot be edited.** To change one, create an entry of your own with **Override**; to go back, delete your entry.
- **Protection (since 1.47).** OPNexus never writes the tunables that can lock you out or cut off the firewall (forwarding, CARP, `kern.securelevel` and similar: the preview says so and offers no write); `kern.ipc.tls.enable = 0` protects the firewall's API against damaged answers and can only be written as 0, never removed. Tunables in risky areas (kernel IPC, TCP, CARP, pf, link, hardware, memory) and tunables that only count after a restart are risks you must confirm. A row marked *Boot* only counts after a restart of the firewall; OPNexus never restarts a firewall itself, it says *Restart needed* after writing.
- **Health check with an automatic way back.** After a tunable is written, OPNexus reads the tunable list and downloads the firewall's configuration once more (a large answer, which is the first thing a damaged connection corrupts); it tries twice before it counts as damage. If the API does not answer properly, OPNexus takes the value back at once, by itself, and says so in the result. If taking it back fails as well, the result names the backup and the firewall console as the way back, and the alarm *Setting API damaged* is raised (it cannot be muted).
- **HA pairs.** A node that only receives the sync item *System Tunables* from its partner is not written (the next sync would overwrite it): change the source, or roll it out to both. The same holds for *System logging* and the log targets.
- **Take back.** An entry of the history can be undone like any other network change; the undo checks that the row has not changed since.
- **Roll out from the fleet.** In [Fleet settings](#fleet-settings) a tunable row has the actions *Roll out* and *Remove everywhere* (see there).

### Cron

**Firewall system › Basic settings › Cron** manages the firewall's scheduled tasks. The list shows *enabled*, the five time fields, the command and the description.

| Field | Meaning |
|---|---|
| Minute, Hour, Day, Month, Weekday | When the task runs. `*` means every value; the firewall checks the other notations and rejects an invalid entry with its own message. |
| User | The account the command runs as. |
| Command | Chosen from the list of commands **the firewall itself offers**, so you cannot enter an arbitrary shell command here. |
| Parameters | Arguments for the chosen command. |
| Description | Free text, shown in the list. |
| Enabled | A disabled job stays in the list but does not run. |

Creating, changing and deleting follow the usual [preview-and-apply flow](#firewall-system): you see what changes, the configuration is backed up first and
the change is written to the audit log. Tasks that OPNsense creates itself, for example for updates or ACME renewals, appear in the same list.

### Syslog

**Firewall system › Basic settings › Syslog** manages the firewall's remote log targets, the servers its own log messages are sent to. The list shows *enabled*, transport,
host name, port, programs, level and description.

| Field | Meaning |
|---|---|
| Hostname | Name or address of the syslog server. |
| Port | Port of the server. |
| Transport | Chosen from the transports the firewall offers. |
| Programs | Which programs' messages are sent (the firewall's own program names). |
| Level | The lowest severity that is sent. |
| Facility | The syslog facility to send. |
| RFC 5424 | Use the newer message format. Switch it on only if your server understands it. |
| Description, Enabled | Free text; a disabled target stays in the list but receives nothing. |

Changes go through the usual [preview-and-apply flow](#firewall-system). To put the same log target on **many firewalls** use the action *Roll out to firewalls* (or *Remove everywhere*) on its row in [Fleet settings](#fleet-settings): waves, a test firewall first and a confirmation after each wave (since 1.47). The [security posture](#security-posture) check "Logs are kept elsewhere too" is satisfied once a remote syslog target is configured.

This page is about the firewall's own logging. The export of OPNexus's audit trail is configured under [Audit export](#audit-export).

### Firewall accounts and groups (since 1.47)

**Firewall system › Accounts** (`/accounts`) keeps the **user accounts and groups of your firewalls** (the ones you sign in with on OPNsense, not OPNexus users) as central objects: you describe a person or a group once, choose the firewalls, preview, roll out with automatic revert and confirm, exactly like an alias. The **name is the identity**: the same user name on several firewalls is one object, even though every firewall has its own internal numbers for it.

**Secrets (since package B-2b/B-2c).** A new account is created with a **random password nobody knows**. Three actions on the tab *Sign-in* and *API keys* handle a secret, and only these: *Set password* (you type it twice or let the browser generate one; it is sent to the firewalls you tick, once), *Set up second factor* (OPNexus makes a seed and writes it to the firewalls; the QR code and the seed are shown **once**) and *Create API key* (key and secret of one firewall are shown **once**, with *Copy* and *Download as file*). OPNexus **never stores, logs or reads back** any of them: not in the database, not in the audit trail, not in an error text or an approval. The one place a new key or seed is on screen is the reveal dialog; it closes only after you tick *I have saved it* (or confirm the question), and what you saw cannot be shown again: if it is lost, revoke the key or set up a new second factor. A password you set cannot be undone (the old one is not written back). What the actions need: the right *accounts.roll out* (administrators, or a role that was given it), **your own OPNexus password again** (if you sign in with single sign-on, a sign-in younger than 10 minutes), a session in the browser (**never an API token**, never MCP), the account rolled out and confirmed on the firewall, and a **verified certificate** of the firewall (a CA or a pinned fingerprint; otherwise the action is blocked, because a secret must not cross an unverified connection). On a firewall that gets its accounts by the HA sync, a password and a second factor are blocked unless the sync source is chosen with it; an API key is always blocked there (create it on the source). If OPNexus cannot tell the role (the sync settings of a partner cannot be read), an API key is blocked too, and a password or a second factor needs your explicit confirmation of that risk. A "verified certificate" means the connection really checks it: *Verify TLS* must be on (a stored pin counts only together with it; turning verification off removes the pin). If a second-factor write gets no answer, the seed is still shown once and the firewall is marked *no answer*: check it or set up again. A password must have at least 12 characters, at most 72 bytes, no control characters and not contain the account name.

**Four eyes for secret actions.** Where the approval duty applies to the area *Accounts*, a person who may not roll out freely cannot run these actions directly. The button *Ask for permission* files a normal request for a **ticket**: one action, the firewalls named, valid for one hour and for one use. The approver sees only the action and the firewalls; neither the request nor the ticket holds a secret. The ticket belongs to the person who **asked**, not to the approver: that person then runs the action. A ticket that led to nothing (refused before anything was written) can be used again; one that may have written something (a lost answer) is used up. Under the tab *Sign-in* you see the tickets you hold. What exists besides: the account, its groups, rights, e-mail, full name, SSH keys, expiry date and disabling. A normal edit **never reads, shows or changes** the password, the API keys or the second factor of an existing account. OPNexus only learns the facts *a password is set*, *number of API keys*, *a second factor is set*.

**Pages.** *Accounts* (list, create), *Groups* (rights, members, the "only from these networks" restriction), *Fleet* (every account against every firewall: present, differs, missing, and which firewalls get theirs by the HA sync), *Adopt* (accounts and groups found on firewalls that OPNexus did not create). One account has the tabs *Overview*, *Rights and groups*, *Sign-in* (password state, second factor), *API keys* (with *Revoke*), *History* and *Roll-out*.

**Rolling out** works in waves like every other roll-out. The preview shows per firewall what is created, changed or taken over and which **findings** apply; it returns a token, and the roll-out only starts with the token of the preview you saw. There are three kinds of findings:

- **Blocks** cannot be confirmed away: the roll-out is refused on all chosen firewalls before anything is written. Examples: the change would cut OPNexus off (it would delete or disable the account its API key belongs to, or take away rights it needs), no person with full access would remain, the group *admins* would lose rights, the account *root* would be removed or disabled, a system account is touched, a group does not exist on that firewall, the API user of OPNexus may not manage users, or the firewall receives its accounts by the HA sync from its partner (roll out to the sender instead).
- **Risks** have to be confirmed one by one (you tick them in the preview): an existing account is taken over, unrestricted rights are granted, SSH keys are added, an account is disabled (its API keys stop working too), deleting cannot be undone completely, a group restricts rights to some networks, the account *root* changes, or an adopted account was not reviewed yet.
- **Warnings** only inform.

The guard runs again, fresh, **immediately before every write** and again before the confirmation, because accounts can change on the firewall in between.

**Deleting.** A draft can be deleted. An account that is on firewalls is removed by setting it to *absent* and rolling that out (*Remove from this firewall* for a single one). The way back after a deletion creates the account again **without** its password, API keys and second factor; the risk says so beforehand.

**Deviations (since 1.47).** When a person changes an account on a firewall by hand after OPNexus rolled it out, the status of that account reads *Deviates* (amber) in the list, on the *Roll-out* tab and next to the firewall, not *rolled out*. The *Check* button (and the *Comparison* tab) read the firewall and store which fields differ; rolling out again clears the mark, and so does a reading that finds the change undone. The preview then shows such a firewall as *update*. The mark is a record of the last reading, not a live view: use *Check* to refresh it. When the account was rolled out to a firewall and is gone from it (removed by hand), the *Comparison* page says *Missing on the firewall (removed by hand)* there instead of showing an empty cell, and the account counts as one that needs a look. The field table of a roll-out (and of the request an approver reads) names rights as the firewall does, for example *Diagnostics: Ping*, and falls back to the id for a right the firewall does not list. The table holds e-mail addresses and notes of people, so a reader sees it only with `hosts.accounts`, and each time it is shown the audit trail records the firewall and the number of rows (never a value). The firewalls are read three at a time and each for a few seconds at most; a firewall that does not answer in time keeps its row without the table.

**Receiver of an HA sync.** *Set password*, *Set up second factor* and *Create API key* are refused on a firewall that only receives its accounts from the HA partner (the next sync would overwrite the change, and an API key would not exist on the sender). The message names the firewall and the sender, and it comes **before** the question for a four-eyes ticket, so nobody asks for an approval that could never be used. Set the password on the sending firewall, or switch *Users and groups* off in the HA sync. The same refusal, with the same order, applies to *Replace password by a random one*, *Remove second factor* and *Revoke API key* (a key revoked on a receiver would be back after the next sync).

**Recipe: a person leaves.** (1) *Accounts › the person › Roll-out*: set *Disabled*, preview on all firewalls; the preview names every API key that stops working. (2) Roll out and confirm. (3) *Sign-in*: **Replace password by a random one** and **Remove second factor** on the firewalls you want to make sure of; *API keys* shows the keys per firewall, **Revoke** removes one (never the key OPNexus itself uses). (4) After the notice period set the account to *absent* and roll that out. All of this needs the permission `accounts.deploy` (administrators only) and the four-eyes area *Accounts* applies if you turned it on.

**HA pairs.** If the HA sync of the firewall includes *Users and groups*, the partner copies everything, including password hashes. OPNexus recognises this: it refuses to write to the receiver (block) and warns when a roll-out to the sender also reaches the partner. The sync itself is never switched on or off by OPNexus. Triggering the sync now asks for an extra acknowledgement while *Users and groups* is part of the sync, because it then also copies all accounts with their password hashes and API keys and removes accounts that exist only on the partner.

**Adopting.** *Adopt* lists accounts and groups on the firewalls that are not known to OPNexus. System accounts, the account OPNexus works as and names that do not fit the rules are listed with the reason and cannot be adopted. An adopted account is created as a central object from what the firewall has and starts as *not reviewed* if it has full access, an SSH key or administrator rights. Its SSH keys are not taken over into the draft (they stay as they are on the firewall until you edit them).

**Permissions.** Reading the names needs `hosts.accounts`. Creating drafts, editing and adopting needs `accounts.write` (operators and administrators may prepare). Rolling out, removing, confirming, setting or replacing a password, setting up or removing a second factor, creating or revoking an API key and asking for the ticket of such an action need `accounts.deploy` (administrators only). The OPNsense API user needs *System: Access: Users* and *Groups* (`page-system-usermanager`), which is **effectively full access** to the firewall: whoever can manage users can give themselves any right. See [API-RECHTE.md](API-RECHTE.md). Needs OPNsense 25.1 or newer; older firewalls are shown as *not supported* and nothing is written. The e-mail address and the note of an account are personal data of the person behind it: a role that may only read (`hosts.accounts` without `accounts.write`, for example *read-only*) sees names, rights and states but gets those two fields empty. The API key list shows only the last six characters of each key (`key_hint`) and an opaque reference; revoking takes that reference, the whole public part of a key never leaves the server.

**Protected names.** Besides the system accounts, the setting `FW_ACCOUNTS_PROTECTED` (comma-separated names, `.env`) lists accounts that are never changed from here.

### Snapshots

**Firewall system › Snapshots** creates and deletes ZFS snapshots (boot environments) on firewalls that use ZFS.

- The **active boot environment cannot be deleted**.
- Activating a snapshot (which needs a reboot) is deliberately **not offered**. Use the firewall itself for that, or [Back to the previous firmware](#back-to-the-previous-firmware) for the update case.
- A snapshot before risky work is cheap insurance; the [configuration backups](#configuration-backups-of-the-firewalls) are separate and are taken automatically before each change.

### Diagnostics

**Firewall system › Diagnostics** runs four tests **from the firewall**: **Ping**, **Traceroute**, **Port check** and **DNS lookup**.

- **Who:** everybody who may prepare changes (`hosts.prepare`: administrators and operators by default); read-only users cannot run tests. Input is
  strictly validated, and every run appears in the audit log. Results are not stored.
- Ping: count 1–10, optional packet size and source address. Traceroute: ICMP or UDP. Port check: one TCP port (1–65535); it **never passes on
  the remote side's banner**. DNS lookup: a name and optionally a server.
- A test against a closed or blocked port takes about 10 seconds on OPNsense. Hops that do not answer traceroute appear as "* no response".
- **Packet capture is deliberately not offered**: captures contain other people's payload data and credentials.

---

## VPN: IPsec, OpenVPN, WireGuard

VPN objects (VPN › IPsec, OpenVPN, WireGuard) are defined centrally and rolled out to
hosts or device groups, for example the same tunnel on both nodes of an
HA pair. The flow is draft → preview → roll-out; history and deleting work
as with rules.

> **No automatic rollback for VPN.** Reloading the VPN service can cut
> exactly the connection through which OPNexus reaches the firewall, and an
> automatic rollback could then no longer reach it. Instead of a deceptive
> safety net, OPNexus shows a clear warning before **every** roll-out and
> requires two steps ("Warning understood", then "Yes, roll out now").
> If a step fails, the partial state already written remains, and the
> roll-out shows "Error" with a plain-text message. If only the
> reload fails, the message reads: "Configuration was written, but service reload was
> not confirmed — check reachability manually."

Key material (pre-shared keys, static keys, WireGuard keys) is never stored in
the database but as a file in dedicated volumes. When editing, leave the
field empty to keep the existing key.

| | IPsec | OpenVPN | WireGuard |
| --- | --- | --- | --- |
| Scope | site-to-site tunnel | server and client instances | one server and one peer per tunnel |
| Authentication | pre-shared key | certificate and CA per target host, optional TLS auth/crypt key | key pair, optional peer PSK |
| Not included | certificate/EAP, several child SAs, pools | `crypt-v2`, authentication servers | multi-peer hub, key generator, live status |

Notes:

- **OpenVPN:** you choose certificate and CA per target host from its own
  trust store (the UUIDs are host-local). If the choice is missing for a target, the
  roll-out aborts without writing anything.
- **WireGuard:** you supply the server private key, server public key and peer public key
  yourself. In OPNsense enable **VPN › WireGuard ›
  General** once before you rely on rolled out tunnels.

Test VPN rollouts first on a non-production firewall.

If a roll-out breaks off midway (network gone, OPNexus restart), an entry with the status "Error" and
the note "Roll-out interrupted" remains, together with all identifiers that the firewall had assigned up to then. Rolling out
again continues from there instead of creating objects twice. Per VPN only one roll-out or
removal runs at a time; a second one is rejected with "already running".

### VPN overview (since 1.47)

**VPN › Overview** (`/vpn/overview`) shows every tunnel OPNexus manages as one picture, so that you see at a glance which firewall is connected to what. The picture shows what is **configured**, not whether a tunnel is up: it holds no live state, asks no firewall and writes nothing.

- **How to read it.** Three columns. In the middle are the **firewalls** (boxes with a heavy outline, ordered by device group and name); on the right the **counterparts** (dashed boxes): the remote gateway of an IPsec tunnel, the peer of a WireGuard tunnel, the remote server of an OpenVPN client, and the client network of an OpenVPN server (marked *OpenVPN clients*). Each tunnel is a **line** between a firewall and its counterpart, drawn differently per kind (the legend above the picture names the kinds; the kind is never shown by colour alone). A tunnel that is switched off is drawn thinner and its label says *off*. If the management tunnel has peers, OPNexus itself stands on the left as a hub with one line to every firewall (or *management-tunnel device* that is not linked to a firewall yet): the star of the [management tunnel](#firewalls-behind-nat-management-tunnel).
- **Everything is a link.** A firewall box opens the firewall, a line opens that tunnel on its own page (IPsec, OpenVPN or WireGuard). With the keyboard, Tab moves along the lines and boxes; the names of the lines appear when you point at a line or move the focus to it (up to 14 lines they are always visible).
- **Large fleets.** With more than 24 boxes the groups start **folded**: a group becomes one bar that says how many boxes and tunnels it holds, and a line then stands for several tunnels. *Unfold all* and *Fold all* switch every group; a click on a bar unfolds that group.
- **Table.** The same tunnels as a table (type, name, firewall, counterpart, details, on or off), sortable, for screen readers, for the keyboard and for large fleets. The switch *Diagram / Table* is above the page. A tunnel that is **not assigned to any firewall** has no picture; it is only in the table, and a note says how many there are. With no tunnel at all the page says so.
- **Permissions.** `vpn.read` (all three tunnel lists; operators, read only and administrators have it). What the account may not read is left out without an error: the firewall names then come from the roll-out results (or the short id), the grouping by device group needs `policy.read`, and the management-tunnel star needs `settings.read`.
- **What it does not do.** No state of a tunnel (up, down, traffic), no editing in the picture, and only tunnels OPNexus manages; tunnels you made by hand on a firewall do not appear. Create and change tunnels on the pages IPsec, OpenVPN and WireGuard.

### IPsec tunnel fields

The form **VPN › IPsec › New tunnel** describes one site-to-site tunnel with a pre-shared key: one connection, one pair of
identities and one phase 2 (one local and one remote network). OPNexus writes these objects on every target firewall:
the connection, the local and remote identity, the child (phase 2) and the pre-shared key.

| Field | What it means |
| --- | --- |
| Description | Name of the tunnel in the list and on the firewall. Required. |
| Local address | This firewall's own end of the tunnel: an IP address, a host name or `%any`. |
| Remote address | The address of the peer. |
| IKE version | **IKEv2** (default), **IKEv1** or **IKEv1+IKEv2**. |
| Proposal (phase 1) | Ciphers for the key exchange. `default` (preset) uses the firewall's own default list; you can enter a suite such as `aes256-sha256-modp2048`. |
| ESP proposal (phase 2) | Ciphers for the data traffic, same notation. `default` is preset. |
| Local identity | The IKE identity this side presents, for example its public IP. Required. It is also the identifier of the pre-shared key, so it must match what the peer expects as the remote identity. |
| Remote identity | The identity expected from the peer (optional). It has to match the peer's local identity. |
| Local network, Remote network | The networks the tunnel carries, in CIDR notation (several, comma-separated). Required. |
| Pre-shared key | The shared secret. Required when you create the tunnel. When you edit, leave it empty to keep the stored key. |
| Tunnel active | Off writes the tunnel to the firewall but disabled. |
| Device groups, Additional target hosts | Where the tunnel is rolled out. A group and a single host can be combined; a firewall that is both counts once. |

The pre-shared key is stored as a file in its own volume, never in the database. OPNsense matches the key to the tunnel by the two
identities, not by a link, so give every tunnel its own identity pair. **Delete** removes connection, identities,
phase 2 and key from all target firewalls and reloads the IPsec service. Not covered: certificate or EAP authentication, several
phase 2 entries per tunnel, address pools (see the table above).

### OpenVPN instance fields

The form **VPN › OpenVPN › New instance** creates a server or client instance on the target firewalls.

| Field | What it means |
| --- | --- |
| Description | Name of the instance. Required. |
| Role | **Server** or **Client**. The role decides which of the next fields apply. |
| Protocol | **UDP** (default) or **TCP**. |
| Port | 1 to 65535, preset `1194`. |
| Bind address | Server role only, optional: the local address to listen on. Empty means all addresses. |
| Remote | Client role only, required: the server to connect to, as `host` or `host:port`. |
| Tunnel network | Server role only, required: the network of the tunnel in CIDR notation, for example `10.8.0.0/24`. |
| Certificate and CA for each target host | You pick them from the firewall's own trust store for every target, because the identifiers are local to each firewall. If a target has no selection, the roll-out stops before it writes anything. |
| TLS hardening (additional static key) | Optional. Adds a static key for `tls-crypt` (default) or `tls-auth` and asks for the key material. When you edit, leave the key empty to keep it. |
| Instance active, Device groups, Additional target hosts | As for IPsec. |

Certificates and CAs have to exist on the firewall already (create or import them under **Certificates**, see the certificates chapter).
OPNexus does not generate keys. Not covered: `crypt-v2` static keys and authentication servers.

### WireGuard tunnel fields

The form **VPN › WireGuard › New tunnel** creates a WireGuard instance (the "server", i.e. the local interface) with exactly one peer.
Both parts are on the form.

| Field | What it means |
| --- | --- |
| Interface name | Name of the WireGuard instance on the firewall: letters, digits, `.`, `-`, `_`, up to 64 characters. |
| Listen port | Preset `51820`. |
| Tunnel network | The address of the firewall's WireGuard interface in CIDR notation. Required. |
| DNS, MTU | Optional. |
| Server public key | The public key of the local instance. Required. |
| Server private key | The private key of the local instance. Required when you create the tunnel; when you edit, leave it empty to keep the stored key. It is stored as a file in its own volume. |
| Peer name | Name of the peer, same character rules as the interface name. |
| Allowed IPs | The networks that are routed to this peer, in CIDR notation. Required. |
| Peer public key | The public key of the peer. Required. |
| Endpoint address, Endpoint port | Where this firewall dials the peer. Leave both empty if the peer only ever connects in; the port is required as soon as an address is set. |
| Keepalive | Seconds, optional (useful behind NAT). |
| Extra pre-shared key | WireGuard's own pre-shared key for this peer, optional (not the IPsec key). |
| Tunnel active, Device groups, Additional target hosts | As for IPsec. |

OPNexus does not generate WireGuard keys: create the pair where the peer is configured and enter the public keys here. Switch
WireGuard on once in OPNsense under **VPN › WireGuard › General** before you rely on a rolled out tunnel.

---

## Certificates and ACME

**Certificates** shows live the certificates of all firewalls (expiry, status) and
manages the trust store as well as ACME issuance. Everything is modelled **per host**,
because certificate and CA UUIDs are host-local; there is no
multi-host roll-out. **The target host is fixed after the first roll-out** (certificate, ACME account and
ACME request): for a different host you delete the entry and create it anew. An ACME account that
certificate requests use cannot be moved to another host beforehand either.

**Trust store** (certificates and CAs): create (import, issue internally,
reissue), edit, roll out, delete. This is a single,
immediately effective step without a service restart and without lockout risk. The
certificate of the firewall's web interface cannot be switched via the API, and therefore
not by accident either. An imported private key exists only as a file
in a dedicated volume. OPNsense does not allow deleting a certificate that is still in use;
OPNexus passes the message through.

**ACME / Let's Encrypt** (plugin `os-acme-client` on the firewall): create and roll out accounts and
certificate requests. Creating, changing and rolling out are pure
configuration. Two actions **really** contact the certificate authority over
the internet, count against its rate limits and are therefore behind a
two-step warning: **Register** (account) and **Sign** (certificate).

- **Signing runs asynchronously.** The message "triggered" is **not** a success. You fetch the
  result with **Status**.
- Use the staging CA (`letsencrypt_test`) for first attempts.
- **Renewal interval** counts days since the last issuance, not days before
  expiry.
- You set up DNS providers and validation methods in OPNsense itself;
  OPNexus references them via the UUID. OPNsense handles automatic renewal,
  OPNexus offers the manual immediate trigger.
- The EAB HMAC key of an ACME account exists only as a file in a dedicated volume.

### Trust-store certificate fields

**VPN › Certificates › Manage trust store › New certificate** works per host. First pick the **Host**, then the **Action**; the fields below the action depend on it.

| Action | What it does | Fields it asks for |
| --- | --- | --- |
| Import (certificate + optional key) | Puts a certificate you already have into the firewall's trust store. | Certificate (PEM), private key (PEM, optional) |
| Create internally (self-signed or CA-signed) | The firewall creates a key and a certificate. | Subject fields, key type, digest, validity, and the CA reference (empty means **self-signed**) |
| Create CSR (to be signed externally) | The firewall creates a key and a signing request; you take the request to a CA. | Subject fields, key type, digest |
| Sign CSR with an existing internal CA | The firewall's own CA signs a request you paste. | CSR (PEM), **CA reference (required)**, validity |
| Import signed certificate | Adds the CA's answer to a CSR you created before. | Certificate (PEM) |
| Reissue (no service restart) | Creates the certificate again with new values, without restarting a service. | Subject fields, key type, digest, validity |
| Manual (paste text only) | Stores pasted text as it is. | Certificate (PEM) |

| Field | What it means |
| --- | --- |
| Description | Name of the certificate in the list and on the firewall. Required. |
| Common name | The main name, normally the host name the certificate is for. |
| Country (ISO code), State / province, City, Organization, Email | The remaining subject fields (country is preset to `DE`). |
| Key type, Digest | Key algorithm and size (preset `2048`) and the hash (preset `sha256`). |
| Validity (days) | How long the certificate is valid. |
| CA reference | The identifier (refid) of an existing internal CA **on this firewall**. The form lists the CAs of the chosen host. |
| Private key (PEM) | Optional on import. Stored only as a file on the OPNexus server (mode `0600`), never in the database. When you edit, leave it empty to keep the stored key. |

**Roll out** sends the entry to the firewall; nothing is written there before. **Delete** removes it from OPNexus and, if it was rolled out, from the firewall as well
(unless the firewall uses it). The status of an entry is *Draft (not rolled out yet)*, *Rolled out successfully* or *Error*.

### ACME fields

**VPN › Certificates › ACME / Let's Encrypt** has two lists: accounts and certificate requests. Both belong to one host, which cannot be changed after the first roll-out.

**ACME account**

| Field | What it means |
| --- | --- |
| Name, Description | Names for the account in OPNexus and on the firewall. |
| Email | The contact address the certificate authority knows you by. |
| Certificate authority | Let's Encrypt, Let's Encrypt (staging/test; the preset), ZeroSSL, Buypass (and its test), Google (and its test), SSL.com or **Custom CA URL**, for which you enter the address. |
| EAB key ID, EAB HMAC | For authorities that demand external account binding; both optional. The HMAC key is stored only as a file; when you edit, leave it empty to keep it. |
| Account active | Off writes the account disabled. |

After **Roll out** the card shows *Registration: …*. **Register** is the action that contacts the authority (behind a two-step warning).

**ACME certificate request**

| Field | What it means |
| --- | --- |
| ACME account | One of this host's accounts. If there is none, create one first. |
| Common name / FQDN | The name the certificate is issued for. |
| Alternative names | More names, comma-separated, optional. |
| Validation method | The **UUID** of a validation method that you set up in OPNsense under ACME Client › Validation. |
| Key length | Size of the key. |
| Renewal after (days since last issuance) | Counts from the **last issuance**, not back from the expiry date. |
| OCSP Must-Staple | Asks for the OCSP Must-Staple extension. |
| Automatic renewal | Lets the firewall's own cron job renew the certificate. |
| Active | Off writes the request disabled. |

**Issue now** contacts the authority and counts against its rate limits (two-step warning); the message "triggered" is not yet the result, **Status** fetches it.

---

## HA clusters and CARP

> [!NOTE]
> **Two different kinds of high availability.** This chapter is about the **firewalls**: pairs of OPNsense firewalls that run CARP, which OPNexus
> shows and manages. Making **OPNexus itself** fail-safe with a second server is something else and is described under
> [High availability (warm standby)](#high-availability-warm-standby).

Hosts with the same **cluster name** form a cluster. **Fleet › Cluster**
shows the nodes side by side with MASTER/BACKUP role, rule count, rule and
NAT drift and a collapsible **CARP history**.

- **CARP history:** role changes are detected at the pace of the notification check
  (Settings › Events). A change that is reversed between two
  runs does not appear; the first run after
  creation only records the initial state.
- **Alerts:** *split brain* (several MASTERs) and *no master* report through the
  configured channels and resolve themselves.
- **Maintenance mode:** a node can be put into CARP maintenance mode in a controlled way
  so that the partner takes over. Optionally with an **auto-revert timer**
  (15, 30, 60 minutes or permanent). The timer restores normal operation
  by itself; if that fails, the alert
  "CARP auto-revert failed" reports it.
- **The handover closes itself (since 1.45):** after *Switch CARP to partner* and after *Restore normal operation*, OPNexus waits about 5 seconds, reads the CARP roles (up to three tries, 2.5 seconds apart) and closes the operation itself when they are as expected: for the handover, maintenance mode is on, this node is BACKUP and an online partner is MASTER; for normal operation, maintenance mode is off and an online MASTER and an online BACKUP exist. The history says *confirmed automatically*, and the audit entry holds the roles that were observed. If the roles are not there yet, the operation stays open, and you confirm it or cancel it by hand, as before. A role that was not observed is never assumed.
- **Lock against double demotion:** if a node is already in maintenance mode,
  OPNexus blocks demoting the partner and names the host that first
  needs "Restore normal operation".
- If a role swap is not triggered despite maintenance mode (a known
  OPNsense bug), **Cancel operation** helps: it closes the operation with a
  reason, without claiming a success.

---

## Guarded Change (beta)

With Guarded Change, a change **only stays on the firewall if it provably works**. Every change runs inside a
**window**: the firewall itself keeps a rollback guard ready, independent of OPNexus. OPNexus tests from a client's point
of view before and after the change and confirms only when everything is right. Without a confirmation the firewall
rolls the change back on its own – even if OPNexus fails or the connection drops. If the firewall restarts during the
window, its boot scripts take the unconfirmed change back while it starts (shown in the lab with planned restarts).
There is **no promise** for a start with a completely full disk (after a power loss, a crash or a restart): OPNsense
itself may then not boot; free space at the console and restart.

> [!IMPORTANT]
> Guarded Change is a **beta** and needs the plugin `os-guarded-change-alpha` on the firewall. It is hidden in OPNexus until you
> switch it on: *Settings › Guarded Change* → **Show Guarded Change (beta)**. Then the menu entry
> *Policy › Guarded Change (beta)*, *Deploy guarded* on the rules page and the Guarded Change line on the pages of the firewalls appear.

### How Guarded Change works

Every operation runs the same steps. If one fails, Guarded Change takes back what it changed and proves that.
Two cases end differently. **Conflict:** somebody else changed the same object during the window. Nothing is
overwritten and nothing of this operation is taken back (a new rule that somebody else edited is switched off, not
deleted); you decide in OPNsense. **Rollback not proven:** the unconfirmed change may still be active. In both cases
an alarm stays and OPNexus writes nothing else to the firewall until it is resolved.

| Step | What happens |
| --- | --- |
| Pre-check | The firewall checks the test perspective (source interface, test IP) and that nothing unapplied waits in OPNsense. |
| Pre-test | The probes of the test profile run from the injected test client and record the starting state. |
| Guard armed | The firewall writes a journal and starts two independent dead-man timers for the window. |
| Change | The change is written and applied like OPNsense's own *Apply*. |
| Effect proof | The firewall proves that the change is **active**: the expected line in the loaded pf rule set (and its position), the route in the kernel routing table, the address on the device. |
| Post-test | The probes run again. A rule change also gets a **behaviour test** of its own when it can be derived safely (the rule itself must decide the test flow). |
| Confirmation | Only now does OPNexus confirm. Without it the firewall rolls back at the end of the window and proves the rollback. |

The **test client** is not a device on your network: the firewall injects packets on the source interface as if they
came from the test IP and catches the answers. Nothing is put on the wire of the source network.

### Installing the Guarded Change plugin

The plugin is an OPNsense package. If it is missing on a firewall, setting up Guarded Change in OPNexus shows **one line to copy**
(with version and checksum). Run it as root in the shell of the firewall, over SSH or on the console (menu item 8). It downloads the
package from the release on GitHub, checks the checksum and installs it; if the checksum does not match, nothing is installed. The
firewall has to reach `github.com` for this; otherwise download the package on another machine, copy it to the firewall and install
it there with `pkg add -f <file>`. Under *System › Firmware › Plugins* it is then listed as *orphaned*: that is normal for a package
without a repository. The page in OPNexus notices by itself when the plugin is there. The API user OPNexus uses needs the privilege
*Guarded Change: write access to firewall rules and network settings* (see [OPNsense API permissions](/opnsense-api-permissions/)). With it, rules and network settings can be changed even
without the matching OPNsense privileges, so protect this API key like an administrator login.
OPNexus checks what the plugin can do before every operation and refuses an operation an older plugin cannot carry out,
naming the plugin version.

Tested versions: OPNsense 26.7.10, 26.7.10p2 and 26.7.11p3. On 26.7.11p3, rules, alias contents, static routes and change sets were run
on test firewalls; the experimental change types and IPv6 were not repeated there. On another version, run **Self-test of the firewall** first: it creates
16 rules with documentation addresses, checks that the plugin reads every pf form correctly and removes them again. While it runs, OPNexus writes nothing else to
this firewall; automatic rollbacks of unconfirmed changes go on. It does not start while a confirmation, a rollback or a maintenance is open on the firewall or its
cluster.

A version admitted by the self-test takes **single firewall rules only** (with either protection): the self-test checks how
rules are read, nothing else. Aliases, routes, gateways, change sets and every other kind of change stay refused on such a
firewall until a plugin lists that OPNsense version as tested; *New change* then offers rules only. To update the plugin,
copy the newer package to the firewall and run `pkg add -f os-guarded-change-alpha-<version>.pkg` there as root (an open
operation is rolled back first).

### Basic protection

**Basic protection** needs no test profile. The firewall applies the change with the same journal and the same two dead-man
timers as a tested change and waits. Press **Keep** within the time (3 minutes by default, 2 to 30) and OPNexus first proves
that it still reaches the firewall on a new connection, then confirms; press **Undo**, or nothing at all, and the firewall
takes the change back by itself. *Keep* is offered on the page of the operation and in the confirmation bar on every page.

Basic protection **checks your access, not your services**: a change that cuts off a web server but not OPNexus can be kept.
Use *With tests* (a test profile) where services matter. It is preselected where a firewall has no test profile.

In a rollout over two or more firewalls, *Continue without "Keep" once access is checked* keeps each firewall by itself
after the access check. Under the [four-eyes approval](#approvals-four-eyes-since-143) the approver starts the change and
someone still has to press *Keep* in time. A linked CARP pair always needs tests. It exists for filter rules only (the server refuses it for every other kind of
change). It is not offered, and the server refuses it, when a rule of the rollout may affect management access (or that cannot be ruled out): OPNexus proves only its own connection, so a person has to press *Keep*. This covers, for example, an alias or a service name instead of a port number, a block on all ports, and a block that can hit a common VPN port (UDP 500, 4500, 1194, 51820, or UDP on all ports). Enter a moved SSH, GUI or VPN port as a further management port under Settings › Rule lifecycle › Rule cleanup. A rule that blocks ESP, AH or GRE as its protocol is not recognised (for example IPsec without NAT-T).

### Guarded Change pages

*Policy ▸ Guarded Change (beta)* has three places: **Firewalls** (the state of each firewall and what to do, for example
*Set up* when the plugin is missing), **Tests** (test profiles, a new one in three steps) and **History** (every operation
with its own address; evidence, test runs and timeline on a page of their own). A new change that has no page of its own
(alias, route, ...) runs in four steps: type, change, protection, review.

### Guarded Change test profiles

A **test profile** describes the test perspective of a firewall and the success criteria:

- **Source interface** and **test IP**: the spot where the firewall imitates a client. *Suggest* (and *Suggest IPv6*)
  finds a free address outside DHCP ranges that nothing answers.
- **Probes**: TCP, UDP, DNS (UDP and TCP) and ICMP, each with an expectation – *answered*, *drop*, *reject* or *blocked*,
  optionally an expectation for the pre-test. A probe can expect that **the changed rule itself** decides it.
- **Window**: how long the firewall waits for the confirmation before it rolls back on its own.

Profiles belong to one firewall. They are part of [configuration as code](#configuration-as-code-yaml-git-ci) (section
`guarded_change_profiles`) and of the full backup.

### Making a guarded change

On *Policy › Guarded Change (beta)*, press **Guarded change** and pick the firewall. A new change and the test profiles preselect the first firewall
in the list that is ready (at most 12 are checked); if none of them is ready, pick one yourself. The Guarded Change overview shows what is missing.

1. Pick the type (see the change types below). Rules come from the rules page (see below).
2. Describe the change.
3. Pick the protection: *Basic protection* or *With tests* with a test profile. **Show impact** (with tests, recommended): from its loaded rule set and state table the firewall works out what changes – which
   rule takes traffic over, which rule decides afterwards, how many running connections are in range – and suggests a
   matching post-test (*Add to profile*). Nothing is changed.
4. **Apply guarded**. With [four-eyes approvals](#approvals-four-eyes-since-143) switched on, the button reads *Request approval*;
   the approver then starts exactly this change.

**History** lists every operation with its steps, the evidence of every probe, the effect proof and, for a
conflict, a three-column comparison (before / Guarded Change / now).

### Change types

Rules, alias content and static routes (and change sets made only of these) are available as soon as Guarded Change is on.
Gateway, WireGuard peer, interface address, virtual IP/CARP, VLAN network and linked rollouts are **experimental**: they
are off until an administrator switches them on under *Settings › Guarded Change* (*Allow experimental change types*).

| Type | Operations | Proof on the firewall |
| --- | --- | --- |
| Firewall rule | OPNexus rules: create and change via *Deploy guarded* on the rules page; rules only on the firewall: change, delete; also floating and outbound | rule line(s) in the loaded rule set at the right position; shadow check |
| Alias content | hosts and networks | pf table |
| Static route | create, change, delete; IPv4 and IPv6 | kernel routing table |
| Gateway | create, change, delete; IPv4 and IPv6 | default route and routes via the gateway, predicted before the change |
| WireGuard peer | create, change, delete | device, routes, handshake |
| Interface address | set or remove a static IPv4 address | address on the device |
| Virtual IP | IP alias or CARP: create, change, delete | address, mask, VHID, `advbase`/`advskew` on the device |
| VLAN network | create (VLAN + assignment + address) or delete | device, VLAN tag and address – or everything gone |
| Change set | 2 to 6 of the above in one operation | every part on its own |

**Rules in detail.** An inbound rule must see the test traffic: on the profile's interface or floating on all
interfaces. Outbound rules and rules for both directions may be on any interface – but the post-tests show their effect
only if the test traffic leaves the firewall there. pf checks outbound rules **after** NAT: a WAN outbound rule with a
LAN source never matches NAT'ed traffic; the form warns, and the post-test would show it. A change that another rule
decides before it can act is refused before anything is applied, naming that rule.

**Rollback never overwrites.** It restores only what still carries Guarded Change's values. If somebody changed the object
during the window, nothing is overwritten: the operation ends as a **conflict** with the comparison, you decide in
OPNsense and resolve it here. A deleted object is restored exactly, with its original identity.

### Deploy guarded from the rules page

**Rules are always created and changed on the rules page.** With Guarded Change switched on, *Review & roll out* of a rule shows
**Deploy guarded** as the first way. You pick the protection (*With tests* or [*Basic protection*](#basic-protection); basic
is preselected when none of the firewalls has a test profile): every firewall the deploy would change and that has the plugin
– for *With tests* also a **default test profile** – gets the rule through Guarded Change – one operation for one firewall,
a rollout one firewall after the other for several (it stops at the first one that does not confirm). Guarded Change writes
exactly what the normal deploy would write (variables resolved), proves it (tests, or with basic protection only your
access), and confirms or rolls back. Once confirmed, the rule counts as deployed in OPNexus – no
drift. Firewalls without Guarded Change are listed; deploy them afterwards with **Deploy without Guarded Change** (the guarded
ones already count as deployed then). *Deploy guarded individually …* at a firewall lets you pick another profile, the
position and look at the impact first.

**Not for IPv4+IPv6 rules.** Guarded Change cannot prove a rule that covers both IP versions yet, neither its deployment nor its
removal (also not a change from IPv4+IPv6 to one version). Such firewalls show *IPv4+IPv6: only without Guarded Change*. Deploy
the rule the normal way; the management access check and the automatic revert apply there. A normal removal asks the management
access check but has no confirmation window.

The same applies to a rule that was changed to IPv4+IPv6 by hand on the firewall: before the start OPNexus reads the rule there and refuses the
guarded deploy. It also refuses if the firewall cannot be read, and a guarded rollout is then refused as a whole. This is checked at the start,
not again before a later step of a rollout.

The **default test profile** of a firewall is marked on the *Tests* page (*Make default*); the first profile of a
firewall is its default.

On the Guarded Change page itself, *New rule* only points to the rules page, and a rule OPNexus manages cannot be changed or
deleted there (OPNexus refuses it too) – that would leave its central rule behind. Rules that exist only on the firewall
can still be changed or deleted there.

**Delete guarded.** While Guarded Change is on, the row menu of a rolled-out rule offers **Delete guarded …**: Guarded Change takes the rule off its firewalls one after the other, and OPNexus deletes the rule itself only after the last one has confirmed. If one firewall does not confirm, the rest stops and the rule stays in OPNexus. A rule can also be removed from a single firewall that way; it then stays in OPNexus.

### Change sets, rollouts and CARP pairs

- **Change set**: *Add to change set* collects 2 to 6 changes into one operation – one window, one confirmation, one
  rollback of all parts in reverse order.
- **Rollout**: the same change on several firewalls one after the other; it stops at the first firewall that does not
  confirm.
- **CARP VIP on both nodes**: one *linked* operation on both firewalls, each with its own guard. It is confirmed only when
  both post-tests passed **and** exactly one node per VHID is MASTER, stable for two advertisement intervals. A pass
  rule for CARP on the VIP's interface is needed; without it both nodes become MASTER and Guarded Change names the missing
  rule. If the two confirmations end differently, the rollout is marked *not uniform* and an alarm is raised.
- **HA sync**: during the window the sync target (*Synchronize config to IP*) is held empty, so nothing unconfirmed
  reaches the partner.

### Guarded Change and the management path

A change of **routing, addresses or tunnels** that concerns the way OPNexus reaches the firewall (a route into the
management network, the default gateway, the overlay tunnel, the address OPNexus arrives on) is refused at first. This
covers static routes, gateways, interface addresses, virtual IPs, VLAN networks, WireGuard peers and change sets that
contain them. With **Acknowledge management path** it runs – and is confirmed only if OPNexus reaches the firewall
afterwards over a **newly opened** connection; otherwise the firewall rolls back on its own at the deadline. If the
management address changes, OPNexus switches over only after the confirmation.

**Firewall rules and aliases are not refused up front**, and the *Management path* check of ordinary roll-outs does not run
for guarded changes. A rule that cuts OPNexus off cannot be confirmed, so the firewall takes it back; a note before the
start says when a rule may take away the admin interface, SSH or VPN access. OPNexus proves only **its own** connection:
a rule that locks out your browser or your SSH session can still be kept, so check that before you press *Keep*.

### Guarded Change alarms, locks and conflicts

While an operation is open or a blocking alarm is present, OPNexus writes nothing to the firewall (also not with the
normal deploy). An alarm is not clicked away: **Have the firewall verify** asks the firewall to check that no unconfirmed
value is active any more, and only then the lock goes. Changes that were saved in OPNsense but not applied yet are never
activated along with a guarded change – Guarded Change refuses until they are applied or reverted.

One exception: a change that was already written and is still waiting for its confirmation is taken back as usual
(automatically at the deadline or with rollback) when a blocking alarm arrives meanwhile. An open operation still
holds it back.

### Guarded Change rights and approvals

| Right | Tier | Allows |
| --- | --- | --- |
| `guarded_change.read` | read | see operations, profiles, alarms and locks |
| `guarded_change.write` | prepare | create and change test profiles, show impact, pre-checks |
| `guarded_change.operate` | deploy | run, abort, acknowledge and resolve operations |

Guarded Change never grants more than the normal way: running a change also needs the deploy right of its area – rules and
aliases `policy.deploy`; routes, gateways, addresses, VLAN networks and virtual IPs `hosts.operate`; WireGuard
`vpn.deploy`. Starting an operation is part of the four-eyes approval; a rollout (several firewalls) is refused while
the duty applies and is started step by step.

### Limits of Guarded Change

- Beta: tested on OPNsense 26.7.10, 26.7.10p2 and 26.7.11p3; IPv6 is marked beta.
- Not guarded yet: NAT (port forward, outbound, 1:1), alias types other than hosts and networks, gateway groups and
  policy routing, IPsec and OpenVPN, DNS and DHCP services, static IPv6 interface addresses, editing a VLAN network.
- Rules on interface groups or with an inverted interface, and port aliases in a rule, are refused.
- On an OPNsense version admitted by the self-test only, single rules are the one kind of change.
- Changes saved but not applied on OPNsense's newer (MVC) pages leave no marker and cannot be detected.
- *Deploy guarded* exists for rules; aliases, NAT and bulk deploys go the normal way.
- If a **UDP service on the firewall itself** (for example DNS) answers only after the test has given up, the firewall asks
  the source LAN for the test address. The run is then *inconclusive* (isolation violated), and the next run can be refused
  for a short while. Run the test again, or choose a destination that answers in time.
- **Rolling back aliases and rules.** The firewall then ends connections that were opened during the window and that the restored rules block. If it cannot decide this with certainty, it ends the connection as well. When a changed pass rule is rolled back, the connections it allowed during the window end too. Connections that existed before the change stay.

---

## Maintenance and firewall updates

### Host maintenance

On the *Maintenance* page of the firewall: update status, update check, **reboot**, **stable
updates** and **major upgrades**. Every action runs through the same protective steps:

The card reads the installed version from the package list of the firewall; if that list does not answer in time (for example because the package repository of the firewall is broken), the version of the update status is used and the card still loads. Only when no version can be read are the update actions locked (reboot and CARP stay available). A connection error always says why (a timeout names the call and the seconds waited).

- A **preview**, valid for five minutes and usable only once.
- Entering the **host name** and confirming the possible **downtime**.
- A **local configuration backup**, at most 24 hours old.
- Blocked as long as roll-outs, rollbacks, restores or other
  maintenance are open.

**Way-back point:** before every stable update and major upgrade (manual, scheduled, in a
rollout and during CARP handover) OPNexus creates a **way-back point** on the firewall:
a ZFS boot environment of the running system, named
`opnexus-pre-<version>-<time>`. If this fails, the update does **not** start. If the
firewall has no ZFS (UFS installation), the update runs, and the message says that there is
no way back. Per firewall the two newest points created by OPNexus are kept;
boot environments created by hand are never touched. Snapshots you create manually must not carry the
prefix `opnexus-pre-`.

"Handed over to the firewall" only confirms acceptance. After a timeout the
outcome remains unclear and is **never** retried automatically. Check reachability,
version and services and document the completion. If an operation hangs,
**Cancel operation** closes it with a reason. Open maintenance blocks new roll-outs on the
affected host or cluster.

**The open action is named (since 1.45).** The notice that an earlier maintenance blocks the next one names the action and the firewall: "An earlier maintenance must be completed first: CARP handover on fw-a. Check its result and finish it on the page of the firewall." If several are open, they are listed one after the other.

**Try again (since 1.45).** If the firewall does not answer in time (for example right after its partner restarted) and reading the preview or the completion ends in a single 502, the panel and the Update Center offer *Try again*. Reading is safe to repeat. The button is never offered for *performing* the CARP switch itself: OPNexus does not repeat that.

**Notice "DHCP will be down" (since 1.45).** For a reboot, an update, the CARP maintenance mode and the CARP handover, the panel shows a notice when this firewall serves DHCP (dnsmasq, Kea or ISC, switched on and running) and the partner of its cluster has no running DHCP service: while this firewall restarts or is in maintenance mode, nobody hands out addresses. The notice never blocks anything. It uses the cached detection of the DHCP service (up to 5 minutes old) and stays out when the partner's service list cannot be read. Not done: the same warning in the resolution of a rollout.

#### The maintenance panel

The *Maintenance* page of the firewall (`/hosts/<id>/maintenance`) shows the installed version, the state of the firmware job, the
available updates, the time of the last update check and of the newest backup. Then the buttons:

| Button | What it does |
|---|---|
| **Check for updates** | Asks the firewall for updates; nothing is installed. |
| **Review reboot**, **Review update**, **Review major upgrade** | Open the preview of that action: host name and version, the warning that the host may be unreachable, *Preview valid until* (five minutes, one use), the host name to type and the tick box that a maintenance window and console access are ready. The last button then reads *Run … now*. A button is locked while the protective steps are not met; the panel's *Notes* say why. |
| **Back to previous firmware** | The preview shows the target version and the way-back point, that the configuration is rolled back as well, how many OPNexus roll-outs since the point are lost, and that OPNexus saves the current configuration first. See [Back to the previous firmware](#back-to-the-previous-firmware). |
| **Run later…** | Schedules the action once. Choose the *action* (reboot, firmware update or major upgrade) and the *time*, decide whether OPNexus should *check the result automatically and close the operation*, and tick that nobody will be present when it runs; **Schedule maintenance** saves it. For clusters see [Scheduled maintenance](#scheduled-maintenance). |
| **Refresh status** | Reads the status from the firewall again. |

Below the buttons, *Scheduled maintenance* lists planned and past jobs (with a link to the rollout when a rollout started one), *History* lists the finished operations with who completed them and the automatic check's result, and
**Read update log** shows the log of the last update. While an operation is open, **Confirm completion** and **Cancel operation** appear here too.

### Back to the previous firmware

**To previous firmware** (host maintenance) undoes an update: OPNexus
activates the newest way-back point and reboots the firewall. The action runs through
the same protective steps as a reboot (preview, host name, downtime confirmation, in a
cluster only on the BACKUP, blocked when operations are open). The preview shows the
target version, the point and **what will be lost**.

> [!IMPORTANT]
> **Important:** a boot environment also contains the configuration (`/conf`). The way back
> therefore resets firmware **and all configuration changes since the point**, including
> those made by hand. Therefore:

- Before the way back, OPNexus saves the current configuration locally (if that fails, it does not
  start).
- All OPNexus roll-outs to this firewall since the point (rules, aliases,
  NAT, VPN) are marked as "unclear". The next roll-out really rewrites them
  instead of assuming "unchanged". Afterwards roll the central objects out again via preview → roll out
  → confirm.
- OPNexus activates the point, checks that it is staged for the next boot, and
  only then follows the reboot. If one of these fails, OPNexus re-enables the previous
  boot environment so that no old state waits for the next unplanned reboot.
- After startup check the version and close the maintenance. A rollout **never**
  performs a way back by itself; on a failed host it stops, and you decide.
- The abandoned boot environment (the state after the update) is kept so that you can also
  go forward again. If you no longer need it, delete it under Firewall system › Snapshots.
  The firewall then runs from the boot environment named after the way-back point.
- In a cluster the same applies as for a reboot: only on the BACKUP. For the MASTER, run the
  CARP handover first.

### Update Center

**Fleet › Updates** shows the whole fleet: installed and available
versions, stable updates, major upgrades, reboot requirement, age of the local
backup, package changes, check log and open jobs. When it is opened, an update check starts by itself on the suitable hosts
for admins, but only on a firewall that OPNexus has not asked (and that did not check itself) in the last 30 minutes and that is not busy: a firewall
without internet access, whose check hangs, is not asked again and again. *Check again* always asks. A check that is already running is not started a second time.

- **HA updates** run guided: updates only on the BACKUP node (on the MASTER
  OPNexus refuses them). The MASTER is put into maintenance mode after its own preview and
  double confirmation so that the updated partner
  takes over, and returns to normal operation afterwards. Every step is completed and audited only
  after healthy roles have been observed. There are no
  unattended update chains and no automatic role switches.
- **Major upgrades** (e.g. 25.7 → 26.1) are enabled only if OPNsense
  itself reports an upgrade, so never while a stable package update
  is still pending. They have an additional red warning (takes longer, no
  automatic rollback in OPNexus).

#### What the page shows

At the top four counters: **Managed hosts**, **Stable updates**, **Major upgrades** and **Not evaluable** (hosts whose state could not be read).
**Check for updates again** asks all suitable firewalls; **Refresh view** only reloads the last known state without contacting any firewall.
Nothing is installed by either.

Every firewall has a card with:

| Element | Meaning |
|---|---|
| Badges | *Update available*, the CARP role, *CARP maintenance mode* while a handover is open, *Reboot required* when the firewall needs a reboot after the update. |
| Installed / Available | The installed version and the newest one the last check found; *Available* names the kind (package updates or major upgrade). |
| Last check | When this firewall was last asked. |
| Local backup | Time of the newest configuration backup, with *fresh* (green) or *older than 24 h* (red) or *Missing*. Updates need a backup of at most 24 hours; **Create backup now** appears under it when the backup is too old. |
| N package changes | Opens the list of packages that the next update changes. |
| Update log | The log of the last update on the firewall. OPNsense clears it on reboot, so after a successful update it is usually empty; what counts is the status shown on the page. |
| **Check** | Asks this firewall for updates. Nothing is installed. |
| **Switch CARP to partner** | Only on the MASTER of a cluster: the safeguarded handover (see [Host maintenance](#host-maintenance)). The dialog shows both nodes with their roles before and after, *Preview valid until*, *Switch back automatically after* (15, 30 or 60 minutes, or *Never (permanent, as before)*), the host name to confirm and a tick box that the partner is updated and tested and that console access and a brief interruption are planned for. **Perform role switch now** does it. When the roles prove the switch after about 5 seconds, the operation closes itself (see [HA clusters and CARP](#ha-clusters-and-carp)); otherwise it stays open for *Review completion*. When the firewall took the maintenance flag but its demotion counter is 0, the answer says so at once (an amber line under the button: the firewall does not lower its priority, so the partner does not take over) and names the way out: *Restore CARP normal operation* ends the flag. That button is also available when this firewall is itself the MASTER with demotion 0, **also while that failed handover is still open**: the restore closes the open handover with a note (*cancelled*, "Ended by Restore CARP normal operation") so that no second state lingers. The restore closes only a handover whose switch the firewall has answered and that is at least five seconds old; while the switch of a handover is still on its way, the restore waits (the page names that action). A handover you close by hand while its switch is in flight stays closed. Any other open maintenance action still blocks the switch, and the page says so in words under the button. The line is shown in the language of the interface. |
| **Prepare update** / **Prepare major upgrade** | Opens the preview. Nothing is installed until you confirm. The major upgrade button is red. A padlock on the button means the action is blocked; hover over it to see why: no fresh backup, no update (or no major upgrade) available, an earlier maintenance action still open, an open confirmation or rollback, a running rollout, in a cluster the host is not the BACKUP, or no reachable cluster partner. |
| **View** | Reloads this host's state. |
| **Review completion**, **Cancel operation** | Only while an operation is open: document the checked result, or close a stuck operation without confirming success. |

Accounts with the read-only role see everything, but cannot start checks or updates; the page shows a *Read-only* badge.

#### The update dialog

**Prepare update** opens the preview for exactly this firewall:

1. A warning that the host may be unreachable during the installation; connections can drop and there is no automatic rollback. For a major upgrade there is an additional red notice
   that it takes longer and is riskier.
2. The installed version, the **CARP role** (or *Standalone*) and *Preview valid until*: the preview expires after five minutes and can be used once.
3. **Enter the host name to confirm**: type the name of the firewall exactly. This prevents updating the wrong host.
4. A tick box: the maintenance window and console access are ready and you accept the interruption.
5. **Run update now** (or **Run major upgrade now**). The button stays disabled until the name matches and the box is ticked.

After you start, OPNexus creates the way-back point and hands the job to the firewall; progress shows on the card and in the audit log. If the preview has expired, close the dialog and prepare again.

### Scheduled maintenance

Reboot, update or major upgrade can be set for a **one-time**
future point in time. This is explicitly "runs unattended" and
requires confirmation. At the trigger time OPNexus checks the locks and the
fresh backup again. A blocked action is marked "failed"
and **not** retried. It appears in the status of the scheduled maintenance and additionally reports
via notification ("Scheduled maintenance did not run", can be switched
individually), so that you do not only notice it the next morning when you look.
Recurring appointments and whole fleets run via [rollouts](#rollouts-in-waves).

**Check and complete the result automatically** (preselected in the dialog): after the job
OPNexus waits until the firmware job has finished and then checks itself: firmware
ready for at least one minute in a row, an expected reboot really took place
(host seen offline or new boot time), version readable. Only then is the maintenance action
marked completed and no longer blocks host and cluster. If this does not succeed within
20 minutes, it stays "unclear" (blocked, with notification). Without the option
it stays "handed over", as before, until someone completes it by hand.

In a cluster, unattended maintenance runs by default **only on the
CARP BACKUP**. If the host is currently MASTER when scheduling, OPNexus rejects this immediately with
a reason instead of failing only at the scheduled time.

**With automatic CARP switchover** (option in the scheduling dialog, only for cluster nodes,
off by default) the MASTER may be scheduled as well. At the time the following runs:

1. Check prerequisites (partner reachable and BACKUP, no open maintenance, for
   updates a fresh backup). If something is not met, **nothing** is changed.
2. Switch on CARP maintenance mode on the host. OPNexus waits up to 3 minutes until the
   partner is actually MASTER. If it does not become so, OPNexus switches back and
   updates nothing.
3. Only then the action starts (reboot/update/major upgrade).
4. OPNexus waits until the host is reachable again and the firmware job has finished
   (for a reboot the host must first have been observed as down).
5. Leave maintenance mode and check that both nodes are reachable again and have exactly
   one MASTER. Depending on the CARP settings the host takes the MASTER role
   back (a brief second switch).

If something fails after step 3 (timeout, unclear response, host does not come
back), the host **deliberately stays in maintenance mode** and the partner remains MASTER;
the plan shows "failed", the maintenance action "unclear", and the
notification is sent. The CARP switch is never blindly repeated. If you end the
maintenance action by hand, the flow stops and touches nothing further.

On success
OPNexus completes the maintenance action itself. It also continues through a restart of the OPNexus backend
in the middle of the flow (the state is in the database). With "Check result
automatically" the check comes **before** leaving maintenance mode: the host only gets
traffic back once it is demonstrably finished.

### Rollouts in waves

**Fleet › Updates › Rollouts** distributes a firmware update (stable update or major upgrade) in
waves across the fleet. The waves consist of [device groups](#device-groups), which you create
as rings, for example `ring-canary` (one unimportant firewall), `ring-pilot`
(a few) and `ring-prod` (the rest). If a host is in several waves, the earliest applies.

**Flow per wave:**

1. **Pre-check:** update check on the hosts of the wave, then take inventory (version,
   gateways, running services, security score). Hosts without a matching update are
   skipped. The version installed in the first wave is the
   **target version**; if a host of a later wave offers a different one, the rollout stops
   (OPNsense always installs the newest, otherwise "prod" would get a version that never ran in the
   canary ring).
2. **Hosts one after another:** every host runs as [scheduled maintenance](#scheduled-maintenance) with
   automatic checking (backup before the update, locks, audit). Always only one host,
   always only one rollout at a time. In a cluster first the BACKUP, then the MASTER;
   the MASTER only if the wave allows CARP handover, otherwise the rollout stops.
   Before the second node of a cluster, the cluster (all nodes reachable,
   exactly one MASTER per VHID, no maintenance mode) and the already updated node are
   checked again.
3. **Observation time** (adjustable per wave), then the **health check** of the
   updated hosts: reachable and firmware ready, target version installed, CARP
   healthy, gateways and services that ran before are running again (those already faulty before
   only as a note), no open locks, optionally security score not dropped
   (note or stop) and optionally the plan's **reachability probes**. If something is red, OPNexus checks again two minutes later
   (slow start after the reboot) and then stops.
4. **Release** (optional per wave): the wave only begins when someone clicks "Release
   wave".

**Reachability probes:** in the plan you can enter up to ten probes (ping or TCP
to a port, target as IP or name), for example the uplink, a DNS server or an
internal server. The **firewall itself** runs them: once before the wave (baseline)
and after the observation time. A probe that worked before and no longer does stops the
rollout; one that already failed before is only a note. To be honest: this
checks reachability **from the firewall**, not the traffic that passes
through it. Every probe appears in the audit log (actor `system:rollout`). Before every update
OPNexus also creates the [way-back point](#host-maintenance) here.

**It stops** at any uncertainty, and nothing is ever repeated by itself: gate red,
host failed or unusually long in progress, host not ready in the pre-check,
differing target version, MASTER without handover, a foreign open maintenance in the cluster for longer
than 15 minutes, the responsible person is no longer allowed to roll out, the window was
deleted, the run is older than 14 days. The notification "Rollout
stopped" is sent. **Resume** first re-checks all hosts updated so far; whoever
resumes is responsible from then on. A failed host must be explicitly
**skipped** beforehand (its maintenance action stays "unclear" until you complete it on the
maintenance page of the firewall). **Cancel** discards everything that has not begun yet; an
action that is already running on a firewall is brought to an end in a guided way. **Stopping**
is allowed to anyone with write permission, everything else needs the permission to roll out.

**Maintenance windows** (tab "Maintenance windows"): weekly on certain days or
monthly (first…fourth or last weekday, or a fixed day 1–28), start in a
time zone, duration and cut-off time: after the first N minutes no new host begins,
running updates finish, and the rollout waits for the next slot (then
what was done so far is checked again first). Daylight saving time: a time that does not exist on that day
moves forward (02:30 → 03:30); a duplicate time counts the first time. Individual slots can be
skipped or postponed. A window that a plan uses cannot be deleted.

**Automatic start:** a plan with a window and stable update can start by itself at every slot.
For this someone with roll out permission must **activate** it after the preview.
OPNexus remembers a fingerprint of the plan, resolved hosts and window
(**including skipped or postponed slots**); if any of it changes
(including the members of a group), nothing starts, and "Rollout not
started automatically" is sent. Every edit of the plan deactivates it. This way nobody can
change the targets of an activated plan unnoticed. Whoever skips or
postpones a slot must activate an automatic plan again afterwards. The activating person
is additionally identified by their account ID: if their account is deleted and a new one with the
same name is created, the plan no longer starts. If two slots of a
window overlap (e.g. a postponed one with the regular one), the one begun last counts.

The **Update Center** shows the running rollout as a banner; hosts it is still working on
are blocked there for manual firmware actions. Restarting or updating OPNexus
during a rollout is safe (the state is in the database), but pauses it for
that time.

#### The plan form

**Plans › New plan** (or edit an existing plan):

| Field | Meaning |
|---|---|
| Name, Description | Free text. The name is what you type to start the plan. |
| Action | *Stable update* or *Major upgrade*. |
| Maintenance window | Optional. *none (hosts start right away)* means hosts start one after the other; otherwise new hosts begin only inside a window. |
| Start automatically at every window occurrence | Only for stable updates and only with a window. It takes effect after **Activate** and only while plan, groups and window stay unchanged. |
| Wave: Label | Name of the wave, for example *canary*. |
| Wave: Soak time (min) | How long to wait after the last host of the wave before the health check. |
| Wave: Device groups | The groups that make up the wave. A host in several waves counts in the earliest one. |
| Wave: CARP handover for MASTER nodes | Lets the rollout switch the CARP roles itself for a cluster MASTER in this wave. Without it the rollout stops at the MASTER. |
| Wave: Wait for release before this wave | The wave only starts once someone clicks **Release wave**. |
| **Add wave** | Adds a further wave; waves run in the order shown. |
| Health gate | Which comparisons with the state before the wave are made after the soak time: *CARP*, *Gateways*, *Services* and *Compliance*. For compliance, *Lower security score* is set to *hint only* or *stops*. Reachability, version and open locks are always checked. Red stops the rollout, yellow is only a note. |
| Reachability probes | Up to ten probes, each with a type (ping or TCP), a target (IP or name) and for TCP a port; the firewall itself runs them, see above. |

The preview points out problems before anything starts, for example a cluster whose nodes sit in different waves (for a major upgrade all nodes must be in the same wave), a wave with a cluster but no CARP handover,
hosts in several waves, disabled hosts that will be skipped, a window that is switched off, or another rollout that is already running.

#### Preview and start

**Preview & start** on a plan shows the resolved waves with their hosts, soak times and CARP handovers. To start, type the plan name and tick the box that the firewalls
will be updated and rebooted without further confirmation and that the rollout stops by itself on anything unusual. **Start rollout** is the last step.

#### The window form

**Maintenance windows › New window:**

| Field | Meaning |
|---|---|
| Name | Free text. |
| Time zone | The zone the start time is read in; the default is UTC. |
| Recurrence | *weekly* (choose the weekdays) or *monthly*. For monthly, *Monthly on* is either the *nth weekday* (first, second, third, fourth or last, for example the first Sunday) or a *day of month* (1–28). |
| Start (local time), Duration (min) | When the window opens and how long it is open. |
| New hosts only in the first … min | After this many minutes no new host starts; running updates finish, so an update including the reboot fits into the window. |
| enabled | A window that is switched off lets nothing start. |

Daylight saving: a time that does not exist that day moves forward; a time that exists twice counts the first time.

Each window in the list shows its *next occurrences* and whether it is *open now* or *switched off*, and which plans use it. **Skip** drops a single slot, **Move** postpones it to a *new start*; both appear under *Exceptions* and can be removed there.

### Services and system load

- **Services** (the *Services* page of the firewall): all services reported by OPNsense with their description and status (*running* /
  *stopped*), plus **Start**, **Stop** and **Restart**. Viewing needs `hosts.read`, controlling needs `hosts.operate`.
  There is no selection list, so any service can be controlled; each action therefore asks for confirmation first
  ("this may briefly affect connectivity or other functions of this host"). Services that OPNsense reports as
  **locked** cannot be controlled; their buttons are disabled, and the API refuses the request as well.
- **System load:** time series of the last 24 hours for CPU load,
  memory and disk usage per host. Sampling happens every 60 seconds, retention
  is 30 days.

### Configuration backups of the firewalls

On the *Backups* page of the firewall you back up a firewall's configuration
(**Back up now**) and see the locally stored backups. This is not
the backup of OPNexus itself, see [Backup and restore](#backup-and-restore).

**Scheduled and offsite** (Settings › Backups): OPNexus backs up every firewall
automatically (default: daily) and keeps the newest ones (default 30 per firewall). Optionally every
backup is **encrypted on your server with a passphrase** (AES-256-GCM, key derived with scrypt
from the passphrase) and uploaded to **S3-compatible storage** (AWS S3, MinIO, Backblaze B2,
Wasabi, Cloudflare R2, Hetzner Object Storage …; endpoint must be `https://`). "Test target"
writes, reads and deletes a test object. Each backup is uploaded only once, and nothing is ever deleted
offsite (use the bucket's lifecycle rules for that). **Without the passphrase an
offsite copy is unreadable** – keep it outside OPNexus. Decrypting:

```bash
docker compose exec -T -e BACKUP_PASSPHRASE='…' backend python -m app.backup_decrypt < file.opxbak > config.xml
```

The notification "No recent backup / offsite copy failed" fires when a host has been without a backup for three intervals (at least
6 hours), "No recent backup / offsite copy failed" on problems with the target. The
offsite integration is tested against the official AWS signature examples and against running S3 servers with real
signature verification (Garage, MinIO, RustFS and Versity S3 Gateway: upload, download, delete, 20 MB object, special characters in the
key, wrong secret is rejected); for AWS itself, Backblaze, Wasabi & co. "Test target" shows you immediately whether your provider works.

**Git export** (Settings › Git export, off by default, administrators only): after each backup OPNexus
writes the **cleaned** configuration of every firewall to a Git repository on the server, one commit per change and
firewall. The commit message names the firewall and the areas that changed (for example `fw-berlin: Firewall rules, Aliases`),
the author is `OPNexus`, and the files are one per area (`<firewall>-<id>/rules.xml`, `nat.xml`, …). Nothing else is written:

- The text comes from the same normaliser that hides secrets in the backup comparison. Passwords, password hashes, keys, tokens,
  PSKs, SNMP communities, OTP seeds, mail passwords, certificates and every long blob (leaves and XML attributes) are replaced by a short
  mark such as `‹0123456789ab›`. A changed secret shows up as a changed mark; the value cannot be recovered from the repository (the marks
  are keyed with a salt that never leaves the server and differs per firewall). The revision block and the save stamps of the models
  are left out, so a night without a real change makes no commit.
- **The raw backups are never written to Git.** As a second line of defence a scanner looks at every file before it is written: password
  hashes, private keys (also base64-encoded), well-known token formats, and any field whose name says "secret" with a value that is not a mark.
  If it finds something, **nothing is written or committed for that firewall**, the other firewalls go on, the page shows *Stopped: something
  still looked like a secret* and the alarm *Git export failed* opens (it follows the switch of the backup alarms). Details never appear in a message.
- Optional **push** to a remote: an `https://` or `ssh://` address (or `user@host:path`). Use an **empty** repository; the push never forces anything, and
  a remote that holds other commits is reported as *refused*. Sign in with an access token (user name and token) or a private SSH key. Both
  are stored on the server like the S3 secret and the SMTP password, are never shown again, never logged and never put into the audit trail.
  A failed roll-out never stops the export: it is shown on the page and as an alarm and tried again with the next run. Redirects are not followed
  (the token never travels to another address); an SSH host key is accepted the first time and pinned from then on.
- The repository lives in the backup volume (`/data/opnsense-backups/_git-export/repo`) and is part of a full OPNexus backup. If you lose it,
  the next run builds a new one from the newest backups (the old history is then only on the remote; point the export at a new, empty remote).
- *Export now* runs the export at once. Each run is audited with counts only (firewalls, commits, failures), never with content.
- The backend image contains `git` and an SSH client for this. It works only on the leader of an HA pair, like the backups.

**Viewing changes:** the "Changes" button next to a backup shows what changed compared with the
previous one. Secrets (passwords, keys, tokens, certificates) appear only as a
hash: a changed secret shows up as a changed hash, the value never leaves the server.

**Restoring** checks a stored backup as a preview (format,
metadata, secret fields are masked) and then hands over to the
OPNsense web interface. **OPNexus writes nothing to the firewall in the process.** You
import the backup into OPNsense yourself. While the operation is open,
OPNexus blocks rule, alias, NAT and maintenance roll-outs on this host; confirm
or cancel the operation. In case of deviations (such as a different host name in the
backup), the preview shows a warning.

---

## Monitoring: dashboard, logs, audit, notifications

### Rule usage

On the **Security posture** page the "Rule usage" table shows when each rule
last matched traffic. For this OPNexus reads the firewall's packet counters. Because these
start from zero on every change and every reboot, OPNexus remembers the time at which
a counter last grew (resolution: one observation, every 15 minutes). Immediately before every apply that OPNexus triggers
on a firewall (rules, NAT, aliases, VPN, network), OPNexus additionally reads the counters, because every apply resets them;
this way no hits are lost.

The counters come from the firewall's `ruleStats` (already summed per rule; on older OPNsense versions from the loaded rule set). A rule counts
as **unused** if OPNexus has observed it for at least 30 days without seeing a hit;
until then it shows "Collecting data" (the observation period restarts when the rule is enabled or changed, and after a pf reload with a long gap in the counters), so that a new installation does not raise a false
alarm.

Rules from the rule editor or the API are recorded, as well as not yet migrated rules in the legacy format (OPNsense's
automatic rules are not). Unused rules feed into the security posture as the finding "Rules in use".

### Dashboard

The start page (**Fleet › Dashboard**) answers "does anything need me right now?". It reads only; every entry links to the page where
you act on it. Without any firewall it offers **Go to hosts** and **Start the setup assistant** instead.

**The four tiles** at the top: *Managed hosts*, *Online*, *Pending actions* and *Security warnings* (a fifth, *Approvals*, can be added, see *Customize*).

**Pending actions** lists everything that was started in OPNexus and is not finished cleanly. Each entry shows the kind, the object,
the firewall and a status:

| Status | Meaning |
|---|---|
| Confirmation pending | a roll-out is on probation and waits for your *Confirm* (then it rolls back automatically) |
| Error | the call to the firewall failed |
| Rollback failed | the automatic rollback did not work (firewall not reachable); needs a look, see [The flow](#the-flow) |
| Submitting / Submitted to firewall / Outcome unclear | a maintenance action was started and its result is not known yet |
| Window active | a CARP maintenance window is running and will revert on its own |

The kinds are firewall rules, port forwards, 1:1 NAT, outbound NAT, policy hierarchy rules, aliases, IPsec tunnels, OpenVPN instances, WireGuard
tunnels (these three only ever appear as *Error*), host maintenance (reboot, firmware update, major upgrade, CARP handover or return to normal
operation) and CARP auto-revert. When nothing is pending the card says so.

**Security & expiry warnings** collect what will become a problem if nobody reacts:

- hosts that are **offline**, and certificates that are **expired** or **expire** soon;
- **rule drift** between the nodes of a cluster ("{cluster}: n rule(s) drift between the nodes");
- available firmware updates, shown as *Stable update available* or *Major upgrade available*;
- **gateways** that are down, **resource** thresholds that are exceeded and **services** that are down (the alerts described under [Notifications](#notifications));
- a firewall whose **API user lacks a right** OPNexus needs (the line names the missing right; see [OPNsense API permissions](/opnsense-api-permissions/));
- the **disk of the OPNexus server** filling up;
- **high availability** of OPNexus itself: standby no longer replicating, replication lag, replication slot filling up or missing, secrets
  sync stale, two primaries (split brain) or an agent that does not answer (see [High availability (warm standby)](#high-availability-warm-standby)).

**Fleet/CARP health** shows each firewall's reachability and, for HA pairs, which node is master or backup.

**Gateways** shows status, packet loss and latency of the gateways, measured by OPNexus about once a minute. The card lists the first gateways;
the rest are on the firewall's own page, and a link points to gateways that are not monitored. Until the first measurements are in, the card says so.

**Security posture** shows the result of the last security check in a line with a link to the full page ([Security posture](#security-posture));
before the first check it says that none has run.

**Activity** lists the latest audit events ("just now", "n min ago") with a link to the complete [Audit](#audit).

**Locked cards (since 1.47).** A card whose right your role does not hold is not hidden: it shows a lock, says in plain words which right is missing (and its name, for the person who has to find it in the role editor), and who can change that: a person with administrator rights, or, for a custom role, the role settings. A locked card asks the server for nothing. The same lock replaces a page you open by a direct link (a bookmark, a link in a mail) when you lack its right: the page shows the lock, the right and a way back instead of an error; the menu still hides such pages.

**Customize (since 1.47).** *Customize* on the dashboard shows each tile and card as a row: *Move up*, *Move down*, *Hide* (on the handle, the arrow keys, *Home* and *End* do the same; each change is announced), and under *Add tiles* / *Add cards* what is off. *Done* saves, *Cancel* discards, *Restore default* removes your own arrangement. The arrangement is yours alone. Out of the box the dashboard is quiet: the four tiles and the six cards above; **new cards are off until somebody turns them on, and an update never changes an arrangement that exists**. Cards you can add: *Approvals* (open requests; needs `approvals.read`), *Baseline deviations* (the firewalls that deviate from their baseline, worst first; needs `backups.read`) and *Reports due* (needs `reports.read`). A card that is off asks the server for nothing. With the right *Change OPNexus' settings* (`settings.write`) the list *Save for* sets the default of a role or for everyone instead of your own: it applies to accounts that never customized their own dashboard (a card the role cannot open will show as locked for them; the dialog names those cards). The order of precedence is own arrangement, default of the role, default for everyone, factory default.

### Wallboard (since 1.46)

The **Wallboard** (button on the dashboard, address `/wallboard`) is a full-screen view for a wall display or a second monitor. It has no menu and no buttons that change anything: it only reads, with the same rights as the dashboard, and refreshes itself.

**The tiles:** *Firewalls* (how many are online and offline, the offline ones by name, gateways with problems), *Open alarms* (counted by level *Critical*, *Warning* and *Notice*, with the worst first), *High availability (CARP)* (each pair with its two roles and a verdict: *OK*, *Member down*, *No master*, *Two masters*), *Pending updates* (firewalls with a stable update or a major upgrade) and *Latest changes* (from the audit trail). A tile the account may not read says so instead of showing zero. The levels are sorted by OPNexus, not set by the alarm: traffic or a safety net at risk (offline firewall, split brain, failed rollback, gateway down, disk almost full) is *Critical*, drift, backups and thresholds are *Warning*, reminders such as a review that is due are *Notice*.

**Refresh.** The summary and the alarms are read every 20 seconds. The firmware state asks every firewall itself, so it is read every 10 minutes, one firewall after the other. The header shows the time of the last complete read. When reads fail, the numbers stay on screen and OPNexus retries with growing pauses (up to one minute); after three missed refreshes a red banner across the whole screen says *Data is old: last update …* and the tiles are dimmed, so an old all-clear is never mistaken for a current one. A read that does not answer within 15 seconds is cancelled and counts as failed, like an error. Screen readers are told once when the data becomes old and once when it is current again, not with every refresh. A screen that was asleep reads again as soon as it is shown.

**Signing in.** The wallboard needs a signed-in session like every other page; there is no public link and no token in the address. Create **an account of its own** for the display (Users, role *Read-only*, or an own role with *Read hosts*, *Read notifications*, *Read maintenance* and *Read audit* as far as the tiles should show), sign in once on the display and leave it. The session ends after its lifetime (Settings › Sign-in); the wallboard then goes to the sign-in page and returns to itself after the sign-in. With [Sign out when idle](#login) switched on, a wallboard without any input is signed out after that time too. It does not show a stream of errors.

**Look.** *Theme* switches between light and dark, the arrow button at the end leaves for the dashboard, *Full screen* uses the browser's full screen. From 1024 px wide the wallboard is exactly as high as the screen and never scrolls: the text grows with the screen (16 px at 1920x1080, about 21 px at 2560x1440, 32 px at 3840x2160, never below 14 px) and the whole width is used. A list shows as many rows as fit and ends with *+ N more* for the rest; the worst come first (offline firewalls, critical alarms, pairs with a problem, major upgrades), so what is cut is the least important. Tested at 1366x768, 1920x1080, 2560x1440 and 3840x2160 with up to 20 firewalls. On a phone the tiles stack in one column and the page scrolls.

**What counts as a gateway problem.** *Gateways with problems* counts gateways that are down or degraded on firewalls that can be reached. A gateway that was switched off on purpose in OPNsense (*forced down*) is not counted: it is a decision, not a failure, and OPNexus raises no alarm for it either. A gateway that has not been measured yet is not counted.

### Presentation mode (since 1.46)

Presentation mode replaces what could identify a customer, so a screenshot or a shared screen is safe to show. Switch it on with the presentation button in the header (in the menu on a phone) or with `Alt+Shift+P`; the same key turns it off. A band at the top stays visible while it is on, with a button to turn it off. The choice is kept in this browser; the page is loaded again when you switch.

**What is replaced.** Firewall names (`fw-01`, `fw-02`, …), accounts and e-mail addresses (`user-01`, `user-01@example.net`), IPv4 addresses (documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, then `198.18.0.0/15`; addresses of one /24 stay together and keep their last number), IPv6 addresses (`2001:db8::/32`), MAC addresses (`00:00:5e:00:53:xx`) and domain names (`host-01.example.net`). The same real value always gets the same stand-in during the session, and two different values never share one, so relations stay readable. This works on every page, because the answers of the server are rewritten before a page sees them; free text (descriptions, comments, log lines) is scanned for the same patterns and for the firewall and account names OPNexus has seen.

**Nothing can be changed.** In this mode OPNexus sends no change at all (every write is refused with a message, buttons that change something are greyed out as for a read-only account; the buttons *Acknowledge* and *Mute* are greyed out with a hint, because they would be refused; previews, checks and lookups that only read, although they use POST, keep working) and no downloads (backups, CSV, audit export), because they would carry the real names, or a form filled with stand-ins could be saved on a firewall. Signing in and out still work.

Cluster names, the identifiers of chat clients, rooms and DHCP clients, and the query part of links are replaced as well; names learned by OPNexus are replaced only from four characters on and never when they are words such as `admin` or `root`. OPNexus reads the list of your firewalls once per session before it shows the first page, so a firewall name inside a sentence is replaced even on a page that nothing else has named yet; the firewalls an audit entry or a network list names, and the firewall and cluster names in the hints of the address overview, are replaced whether or not they are in that list (deleted firewalls included). Switching the mode in one tab takes effect in the other tabs at once, and signing out forgets the stand-ins of the session.

**Help, not a guarantee.** OPNexus cannot recognise a customer name that sits in a description, a certificate subject, a rule comment or an alias name, and it does not change the address bar of the browser or text that comes from OPNsense's own pages. Look at the screen before you share it. Typing a real address into a search field finds the real object; the result is shown with stand-ins.

### Logs

OPNexus regularly fetches the firewall logs of all hosts itself and stores them
in its own database. **Monitoring › Logs** searches them server-side:
individual hosts, whole clusters or all, free text, filters (action, interface,
protocol), time range (last hour/24 hours/7 days/all/custom range) and
a statistics panel (distribution by action and interface, most-blocked sources,
most frequent destination ports).

**Address and port filters.** Next to the free text there are fields for **source IP**, **destination IP** (one exact address each) and
**port** (matches source or destination port). Every address and port in the table is also a link: a click filters the list by it.

**From a log line to the rule.** The *Rule* column links a line to the OPNexus rule that wrote it, when the rule id in the log
line (`rid`) is a rule OPNexus rolled out on that very firewall (a rule of the hierarchy links to the hierarchy page). Lines of rules
OPNsense generates itself, rules made by hand or from before OPNexus show the text the firewall logged, without a link. Nothing is
guessed: the id is compared as it is (ignoring dashes and case) and only on the firewall that logged the line.

Settings › **Log intake**:

| Setting | Default | Meaning |
| --- | --- | --- |
| Collection active | on | switches fetching on or off |
| Fetch interval | 30 s | minimum 10 s |
| Retention | 7 days | older entries are removed |
| Max. storage | 10 GB | `0` = unlimited; when reached, the oldest entries are deleted |

**Which applies first, retention or limit (since 1.48).** One entry with its indexes takes a little under 1 KB. At 2 lines per second and firewall,
50 firewalls produce about 7.6 GB a day: the 10 GB limit then holds a bit more than one day, not the 7 days set. Log collection therefore shows what
a day needs at the current rate and warns when the limit holds less than the retention, or when the free disk space does not suffice. Entries pushed
out by the limit are gone; to keep them longer raise the limit (with enough disk) or log less on the firewall. Fixed in 1.48: after Postgres had
tidied up the table, the limit could delete further entries in every round until the table was almost empty.

**Pause when the disk is almost full (since 1.48).** Below 5 % or 1 GB of free disk space the import pauses, because a full disk stops the database; it resumes by itself above 8 % and 2 GB. *Log intake* shows the free space and says when the import is paused.

The storage figure is an **estimate** from the table size: Postgres does not return deleted
space to the file system, but reuses it for new logs. On
heavily loaded firewalls even a few days can occupy several GB; set
retention and limit accordingly. The timestamps are the firewall's clock time,
**uncorrected**: if the firewall is not set to UTC, time filters are shifted by that
offset.

### Baselines

**Monitoring › Baselines** (since 1.47) shows, for each firewall, how its newest configuration backup differs from the **baseline**: the backup you have approved as the intended state. The comparison runs every night right after the backups. It works only on files OPNexus has stored: no firewall is asked, nothing on a firewall is changed.

- **Set a baseline.** Open a firewall's baseline page and choose **Set baseline** (permission `backups.baseline`). It takes the newest backup, or another one you pick. A baseline file is kept like the backup it comes from, but it is protected from the normal clean-up. Ending a baseline puts the file back under the normal retention.
- **Overview.** One row per firewall: the state (*in line*, *deviates*, *no baseline*, *backup too old*, *no backup*, *baseline file changed*, *comparison failed*, *firewall switched off*), the areas that deviate with their level, the time of the last comparison and the acknowledge and mute marks of the alarm. The summary above counts the firewalls by their highest level.
- **Levels.** Fixed rules, no guessing: rules, NAT, users and groups, certificates, interfaces and routing, HA sync and VPN count as **high**; aliases, DNS, DHCP, IDS and general system settings as **medium**; descriptions, version numbers, time zone, time servers and logging targets as **low**. A changed web interface, SSH or console setting is always high. A rule or object that only has a new internal identifier is *low*.
- **Noise is left out.** Fields that change by themselves (time stamps, revision counters, the internal write time of a section) are not counted. So is a pure renumbering of the *sequence* of rules, port forwards and 1:1 NAT that keeps their order (OPNsense renumbers the others when a rule is rolled out at the very top); a real change of the order is still a deviation. Each area says how many entries it left out, and the tooltip names the fields. A list that had to be shortened is never reported as clean.
- **The page of one firewall.** The baseline (backup, who approved it and when, note, fingerprint of the file), the areas that differ, worst first, each folded: counts of changed, added, removed and moved entries and, opened, a table of setting, before and now. **Secrets** (passwords, keys, pre-shared keys) are shown only as *Secret changed*, never as a value. **Users and groups** show their values only to accounts with `hosts.accounts` (the view is audited without content); without it the area shows counts and a lock with the reason. Below: the earlier baselines of the firewall.
- **Actions.** *Set as new baseline* and *Choose another backup* (`backups.baseline`; while the firewall deviates, a note is required and the dialog says how many deviating areas it takes over), *Compare now*, *End baseline* (with a confirmation), and *Restore*, which opens the existing restore assistant with the baseline's backup (permission `hosts.prepare`). OPNexus restores nothing by itself: the assistant only prepares the manual restore in the OPNsense interface (see the restore plan, stage 1). Controls an account may not use stay visible, greyed out, with a lock and the name of the missing permission.
- **Fix a deviation.** Where something was changed by hand on a firewall, the page of the firewall offers to put it back. Only what OPNexus can do **reliably** is offered, and every entry says why when it is not: a rule, alias, port forward, outbound NAT, 1:1 NAT or NPTv6 object that OPNexus rolled out to this firewall (rolled out and confirmed, with the baseline saying exactly what was sent) and whose fields OPNexus sends. A box next to the entry chooses the **whole object** (half a repair is never made). *Fix chosen objects* opens the preview, which reads the firewall now and shows per object what it has and what will be written, the block that stops it (for example the object is gone, or has settings OPNexus cannot send) and the [management path check](#management-path-check) with its confirmation. The write is a normal roll-out in every respect: maintenance lock, confirmation window, automatic revert to **what the firewall had before** (not to the rolled-out state), approval duty (area *Firewall policy*) and audit entry without values. It needs `policy.deploy` and `backups.baseline`. It is never automatic and **never moves the baseline**; after your confirmation the next comparison shows whether the object matches again. Several objects are written one after the other; if one fails, the ones before stay under their own confirmation window and the answer says where it stopped. Fix one firewall at a time: the next firewall with a deviation is offered only after the fix is confirmed. **Not offered, with the reason:** objects OPNexus never rolled out, deleted objects, objects with an unconfirmed roll-out, objects OPNexus sends differently from the baseline (the object was changed in OPNexus afterwards: roll it out again or set a new baseline), fields OPNexus does not send, a changed order, interfaces, users, certificates and all other areas (use the restore). **DNS:** deviations of Unbound host overrides, forwards and DNS over TLS entries become the rows of a batch change (set to the baseline's values, delete what only the firewall has, add what only the baseline has) and open the usual review of a batch change with its own preview and approval; DHCP, Kea and the other DNS objects have no verified translation and are not offered.
- **Alarm "Baseline deviation".** One alarm per firewall for the **same set of deviations**: it is sent once, not every night. A deviation that gets smaller stays silent; a **new** deviating area is reported again, and the earlier state is replaced without a "resolved" message. The alarm closes when the firewall is in line again (*fixed*), when you set a new baseline (*new baseline set*), when you end the baseline or when the firewall is removed; the message says which. The alarm level is *Settings › Thresholds › Baseline alarm: from level* (medium by default: lower deviations are shown on the page without an alarm). Acknowledging and muting work as for every other alarm. While a firewall cannot be judged (backup unreadable or too old, firewall switched off) an open alarm stays as it is.
- **What OPNexus rolled out itself does not alarm.** A rule, alias, port forward, outbound NAT, 1:1 NAT, NPTv6 object or category that you created or changed through OPNexus (rolled out and confirmed after the baseline was approved) is listed as *Rolled out by OPNexus on …* and counts for nothing, so rolling out a change does not raise the baseline alarm. It only counts when all of this holds: the object has an identifier, a successful roll-out to **this** firewall with that identifier is on record, and the object in the newest backup says exactly what that roll-out sent. A change by hand afterwards, a field OPNexus never sends, a removed object, a roll-out that is not confirmed yet and every other kind of object (interfaces, DNS, DHCP, accounts, tunables and so on) stay a deviation. The spelling the firewall stores (for example `TCP` for a rule sent as `tcp`) and the time stamps OPNsense adds do not count as a difference. A category counts as rolled out but has no fix from the baseline page. In the deviation table a rule or alias shows its name, with the identifier as a tooltip. When a fix from the baseline page was written but is waiting for its confirmation, the baseline page says so and links to the confirmation. The baseline is never moved forward by itself: after a roll-out you take the new state over as the baseline yourself.
- **HA pairs.** An area that is the same on both nodes and that the sync source received from its partner is counted on the sync source only; the other node shows it as *received by sync*. If OPNexus cannot tell which node is the source, both alarm, with a hint in the message.
- **Privacy.** What OPNexus stores about a comparison is counts, levels, a fingerprint per area (made with a key of this installation, kept in a private file next to the other secrets) and at most three generalised paths. No value, no object name, no secret ever lands in the database, the alarm, the message or the log. The values on the page are worked out on request and not stored.
- **Metrics.** See *Prometheus*: `opnexus_baseline_state`, `opnexus_baseline_deviations`, `opnexus_baseline_compared_timestamp_seconds` and `opnexus_baseline_age_seconds`.

### Audit

**Monitoring › Audit** records requests, results per host,
confirmations, deletions, automatic and manual rollbacks, maintenance and
network actions, diagnostic runs and update requests, each with user,
time, correlation ID and content. Filters, paging and JSON export are
available. Entries remain even after a rule or a host is deleted;
a database trigger prevents changes and deletion. Passwords,
API secrets and configuration files are not logged.

**Not everything is in the audit log.** Signing in and out is not recorded there (successful and failed
sign-ins are in the backend log, `docker compose logs backend`), not every change of a setting has an entry
of its own, and changes made directly in OPNsense are not in it (the change history of a rule shows them as
*external*).

Opening an entry shows **what changed**, field by field (before and after), plus the comment given at roll-out time; the raw record stays
available under *Technical details*.

The list shows **one row per operation**: a request together with all its steps (requested, pending, accepted, rolled back, ...), with the
number of steps and the result. Open a row to see the steps one by one and what each of them changed. The filters decide which operations appear (an operation appears when any of its steps matches); JSON export and
the API (`GET /api/audit?group=operation`, and `?correlation_id=` for the steps of one operation) read the same records, so nothing is left out.

**Readable kinds, actions and states (since 1.45).** The list and the change report show kind, action and state in your language instead of raw keys. A change of a network object is named from the verb and the kind of the object: `dhcp_host.add` reads "DHCP host (dnsmasq) created", `kea_peer.del` "Kea HA peer deleted". The filter *Audit type* also offers *Network batch change*, *Network*, *DNS* and *DHCP / address data*. States carry a colour as well as the text: *Applied* is green; *Applied, not confirmed*, *Outcome unclear · check* and *Partly* are orange; *Apply failed* and *Aborted* are red. The *Firewall* column is no longer "—" when a later step of the operation knows the name. A CSV export appears as "CSV export · <list>" under *DHCP / address data*, and its details name the list, never what is in it. The button *Copy configuration to partner now* of the Kea card appears as *Network · Config sync triggered*.

### Change report

**Monitoring › Audit › Change report** answers "what was changed since a date?" for someone who has to confirm it (a reviewer, a boss, a
customer). Pick the start date (and optionally an end date) and, if you like, a firewall, a user or a type; the page lists **one row per
operation** with time, user, what was done, the firewalls and the result. A row opens to the steps and what each of them changed, like the audit list.

* **Left out on purpose:** **refused attempts** (the request failed validation or the account lacked the right:
  nothing was changed). The page says how many refused attempts are hidden; *Include refused attempts* shows them.
* **Kept on purpose:** an operation whose result is unclear (error, interrupted, rollback failed) stays in the report.
* **Cut lists say so:** a report holds at most the newest 5000 operations; if more match, a notice says so. Choose a shorter period or a filter.
* **CSV** (*Download CSV*, UTF-8 with a byte order mark so Excel reads umlauts, comma separated) and **Print** (the printed page repeats title, period and filters and
  is always black on white).
* **API and MCP:** `GET /api/audit/changes?since=<ISO date>` (optional `until`, `host_id`, `actor`, `kind`, `include_refused`, `format=csv`), and the MCP tool
  `change_report`. Every signed-in account can read it, like the audit list; it returns summaries, never raw payloads.

### Scheduled reports (since 1.47)

**Monitoring › Reports** sends four reports by e-mail on a fixed rhythm: the **change report**, the **security report**, the **rule recertification** (rules whose review is due) and the **baseline deviations**. Each mail holds the report as text and as a table (the first 100 rows; a note says when more were found) and the complete data as a **CSV file** (UTF-8 with a byte order mark, formulas protected). There is no PDF on the server: for a PDF open the print view of the report and choose *Print or save as PDF* in the print dialog of the browser. The print views are always black on white, repeat the table head on every page and say what they cover and when they were made.

- **Pages.** *Schedules* (the planned mails), *Recertification* and *Baselines* (the two print views; the change report and the security report keep their own print views under *Audit* and *Security*). A page you may not read shows a lock that names the missing permission instead of the content.
- **Plan a report.** *Plan a report* asks for a name, the report, the rhythm (every day, every week on a weekday, every month on day 1 to 28), the hour in **UTC**, the recipients, the language of the mail (English or German) and, for accounts with `settings.write`, optionally a **device group**: the report then covers only the firewalls of that group. A mail goes out within a minute of its time; a restart does not send it twice, and after a longer stop only the newest period is reported. At most 50 reports can be planned, each with up to 10 recipients.
- **Permissions.** Seeing the list needs `reports.read` (it holds recipient addresses, so no token below the admin scope has it); planning, changing, sending and deleting needs `reports.plan`. Besides that you can plan a report only if you may read what it shows: `audit.read` for the change report, `security.read` for the security report, `policy.read` for the recertification, `backups.read` for the baseline deviations. Recipients are chosen among the recipients of the notification settings; **an address that is not known there can only be entered by an account with `settings.write`**, and only such an account can set or remove the device group.
- **Checked again when it is due.** Like a scheduled maintenance, a report is checked again at send time against the account that planned or last changed it. If that account no longer exists, no longer holds `reports.plan` or the read permission of the report, or a recipient is no longer a known one (and the account may not enter new ones), or the device group is gone, **nothing is sent**: the report is marked *Skipped* with the reason, the audit trail records it, and the notification *Report not sent* goes out (switch in *Settings › Events*; it closes when the report is sent again or changed). If mail is not set up, the send fails with that reason and the same notification.
- **Send now** sends a report once, at once, with your own rights; the planned time does not change. It needs mail to be set up.
- **Audit.** Every send writes one entry with the name of the report, its kind and the recipients; the content of the report is never stored in it. An unattended send is attributed to the planning account ("name (scheduled)"), a manual one to the account that asked.
- **Dashboard.** The card *Reports due* (off by default; needs `reports.read`) shows the next planned reports and the ones whose last send did not happen, with the reason.
- **API.** `GET`/`POST /api/report-schedules`, `GET /api/report-schedules/summary`, `PUT`/`DELETE /api/report-schedules/{id}` and `POST /api/report-schedules/{id}/send`.

### Audit export

Under **Settings › Audit export** you forward the audit (who changed what, when, with which
result) to a **syslog server** (RFC 5424 over UDP, TCP or TLS; facility local0,
severity "warning" for rejected or failed actions) and/or a **webhook**
(JSON batch, optionally with an HMAC-SHA256 signature in the header `X-OPNexus-Signature`) so that it also
exists outside OPNexus.

Only new events from the moment it is switched on are sent; the
content of firewall objects (before/after data) is never included. Delivery is "at least
once": if the target fails, OPNexus tries the same events again, each carrying its ID for
deduplication. The status of the last delivery appears in the settings.

### Notifications

Settings › **Notifications**. Channels:

- **Webhook** with optional signing secret.
- **Email (SMTP)** with host, port, encryption (STARTTLS/SSL), credentials,
  sender and recipients. Certificate and host name are verified; a mail server
  with a private CA needs `SMTP_CA_FILE`. Login without encryption stays
  blocked. With **test** you check each channel.
- **Further channels** (section "Further channels", any number per type, each with **Test**):

  | Type | Settings | Credentials |
  |---|---|---|
  | **ntfy** | server address (default `https://ntfy.sh`), topic, priority 1–5 | access token, optional |
  | **Gotify** | server address, priority 0–10 | app token |
  | **Telegram** | chat ID (number or `@channel`), optionally your own API address | bot token (from @BotFather) |
  | **Microsoft Teams** | – | webhook address of a workflow ("Post to a channel when a webhook request is received") or of an incoming webhook |
  | **Matrix** | homeserver address, room ID (`!abc:example.org`, not the alias) | access token of a user who is in the room |
  | **Slack** (since 1.46) | – | address of an *Incoming Webhook* (`https://hooks.slack.com/services/…`, created in a Slack app under *Incoming Webhooks*); the message carries a title block and the details, `&`, `<` and `>` in the text are made safe |
  | **Pushover** (since 1.46) | priority −1 (quiet), 0 (normal) or 1 (high; the default), optionally device names (comma-separated) | the **API token** of your Pushover application and your **user key** (or a group key), entered in two fields and stored together |

  The credentials are kept like the SMTP password in the server's secret store, never in the
  database, are never displayed again (only "set") and do not appear in error messages or logs.
  Because for Telegram, Teams and Slack the address itself is the secret, it is treated like a token. Pushover always talks to its own service address (`api.pushover.net`); it cannot be pointed elsewhere. A *resolved* message is never sent with a higher priority than normal, and the emergency priority 2 (which needs a receipt) is not offered.
  Targets must be `http(s)`, without credentials in the address; local addresses (`localhost`, loopback,
  link-local, metadata service) are rejected, targets in your own network are allowed. The check also applies
  when the connection is established: OPNexus connects exactly to the address it checked (protection against DNS rebinding,
  message "Target address not allowed"); the same applies to the addresses of the SSO provider. Redirects are
  not followed. Webhook, email and all channels are served **simultaneously**, each with its own
  time limit (20 seconds) and at most 90 seconds in total per check run: a failed or
  hanging channel stops neither the others nor the check (the log says "timed out"). Delivery happens
  once per event, without retry. A delivery that fails because the receiver's certificate is not trusted (a self-signed or internal CA; OPNexus trusts the public CA bundle only and has no setting for an own CA for these channels) says *Certificate not trusted (a public CA is needed)* instead of a bare error name. The settings page shows under each channel when its last delivery failed and why, until a later one works; this is kept in the server's memory only, so it is empty after a restart, and the server log stays the full record.

Events (each can be switched individually; "on" is the default):

| Event | Default | Fires when |
|---|---|---|
| Host unreachable | on | a firewall does not answer OPNexus |
| Certificate expiring | on | a certificate is about to expire (see [Certificates and ACME](#certificates-and-acme)) |
| Rule drift in the cluster | on | the rules of the nodes of an HA pair differ |
| NAT drift in the cluster | on | the NAT entries of the nodes of an HA pair differ |
| Network differences in the cluster | on | the network objects of the nodes differ (see [Comparing cluster nodes](#comparing-cluster-nodes)) |
| Failed rollback | on | the automatic rollback of a roll-out did not work |
| Expired block not lifted (since 1.48) | always (no switch) | an expired entry of the [block list](#block-list-block-an-address-on-all-firewalls-since-148) could not be lifted on a firewall after three tries; one message per firewall |
| Change of addresses or ports reverted (since 1.48) | always (no switch) | an [address or port change](#network-access-and-tls) was taken back because nobody confirmed it |
| Reverting a change of addresses or ports failed (since 1.48) | always (no switch) | the way back itself failed; the web interface may be unreachable |
| Batch change did not end cleanly | on (the switch of *Failed rollback*) | a batch change of DNS or DHCP objects was written but could not be confirmed as applied, was taken back only in part (what is left goes live with the next apply of that service), or never ended; it closes by itself after three days |
| DHCP pool almost full | on while the measurement is on | a DHCP pool is at or above the set share in two measurements in a row (see *Alarm "DHCP pool almost full"* under [DNS and DHCP](#dns-and-dhcp-at-a-glance)) |
| Baseline deviation | on | a firewall deviates from its baseline at or above the alarm level (see [Baselines](#baselines)); one message per set of deviations, not every night |
| Maintenance outcome unclear | on | a reboot, update or CARP action was started and its result is not known |
| CARP state critical (split-brain / no master) | on | an HA pair has two masters or none |
| CARP auto-revert failed | on | a CARP maintenance window could not hand the master role back |
| Kea HA: partner not reachable | on (switch and time in *Settings › Thresholds*; default 5 minutes) | a node of a Kea HA pair has been cut off from its partner for the set time, according to its Kea log (see *State of the Kea pair* under [DHCP](#dhcp-dnsmasq-and-kea)); needs the right to read the Kea log |
| Scheduled maintenance did not run | on | a scheduled maintenance did not take place |
| No recent backup / offsite copy failed | on | a firewall has no current configuration backup, or the offsite copy fails (see [Configuration backups](#configuration-backups-of-the-firewalls)) |
| Git export failed | on (with the backup alarms) | the Git export could not write a firewall (unreadable backup, the secret scanner stopped it, repository not writable) or the push to the remote failed (see [Configuration backups](#configuration-backups-of-the-firewalls)) |
| Critical or high security finding | **off** | the [security posture](#security-posture) has a critical or high finding |
| Gateway failing | on | a gateway is offline or its loss or latency is over the limit |
| Resource threshold exceeded | **off** | disk, memory, swap or CPU load is over its threshold |
| Watched service stopped | **off** | a monitored service that was running no longer does |
| API rights missing | on | OPNexus's API user lacks a right it needs for the measurements |
| Rollout paused or not started automatically | on | a [rollout](#rollouts-in-waves) stopped for a problem or did not start |
| Approval requests | on | an [approval request](#approvals-four-eyes-since-143) is filed or ends, and when somebody switches the approval duty off (this one stays open for three days) |
| Rule lifecycle (reviews due, expiry problems) | on | one summary when rules are due for review, a message per rule that is about to expire, and one per rule whose [automatic expiry](#rule-lifecycle-owner-ticket-review-and-expiry-since-143) was skipped, failed or missed; only while the rule lifecycle is on |
| Disk of the OPNexus server almost full | on | the disk OPNexus runs on is filling up (see [Disk space](#disk-space)) |
| High availability: standby gone, lag, slot, sync stale, split brain | on | OPNexus's own HA has a problem (see [High availability](#high-availability-warm-standby)) |

The four gateway, resource, service and API-rights events are described below.

#### Acknowledging alarms and muting a firewall (since 1.46)

OPNexus sends one message when a problem opens and one when it is resolved; it never repeats a message while the problem stays. Two things were still missing: saying "I am on it", and silencing a firewall that is being worked on. Both need the right `notifications.ack` (operators and administrators; *read only* does not hold it) and are written to the audit log.

- **Acknowledge.** On the dashboard (*Security and expiry warnings*) and on the page of the firewall, **Acknowledge** marks an open alarm with your name, the time and an optional note (up to 500 characters); everybody sees *Acknowledged by …*. It ends when the problem is resolved (a problem that comes back starts unacknowledged), or when you **withdraw** it. An acknowledgement changes nothing about detection or about messages already sent; it only keeps a message from going out for an alarm somebody has taken over (the rare case that its first message was held back or not delivered yet). The *resolved* message is still sent.
- **Mute a firewall.** **Mute this firewall** (next to an alarm, or on the page of the firewall) stops the messages about **one firewall** for a time you choose: 1 hour, 4 hours, 24 hours, 3 days or 7 days. There is no "until further notice": a mute always ends, after at most seven days, and renewing it does not make it endless: a chain of mutes of the same firewall ends **30 days** after its first start (the dialog then says that the mute cannot be extended). The chain follows the alarms, not the exact selection: changing the scope of a running mute (all alarms, only one kind, another kind) continues the chain; only mutes that share no alarm kind are independent of each other. It covers every alarm that may be muted, or only the kind of the alarm you came from; an optional reason helps colleagues. The alarms are still detected and **stay in the list, marked *Muted until …***; only the messages stop (the opening and the resolved message alike, on every channel). Asking again for the same firewall and scope moves the end instead of adding a second mute (also when 200 mutes are running). **Who may do what:** acknowledging and muting are open to every account that holds `notifications.ack` (administrators and operators, and a custom role that was given it), by session or with an *admin* token. A **roll out token** can acknowledge an alarm and **lift** a mute, but cannot **set** one; a **read token** can do none of the three. Neither kind of token can read the alarm and mute lists (`notifications.read` is a secret right). Setting and lifting a mute sends the message **Mute changed** (who, which firewall, until when, which alarms, the reason) to the shared channels; this message cannot be muted, and a reason is cleaned of control characters. The page of the firewall lists its running mutes and can **lift** one early.
- **When a mute ends** and a problem is still open, you get **one** message about it, with the line *The mute has ended and the problem is still open.* Nothing is repeated after that. A problem that was fixed during the mute produces no message at all (nobody was told about it); a problem that was announced **before** the mute and is fixed during it still gets its *resolved* message.
- **What is never muted:** a failed rollback, a failed CARP auto-revert, two masters in a CARP pair or in OPNexus' own high availability, the approval duty being switched off, a partly applied network batch, an unknown maintenance state and the change of a mute itself. They are sent even when the firewall is muted or the alarm acknowledged, and the mute dialog says so. Alarms that name no firewall (cluster drift, disk of the OPNexus server, approval requests, rule lifecycle) cannot be muted per firewall.
- Routes: `GET /api/notifications/mutes` (`notifications.read`), `POST /api/notifications/mutes` and `DELETE /api/notifications/mutes/{id}` (`notifications.ack`), `POST` and `DELETE /api/notifications/problems/{id}/ack` (`notifications.ack`). `GET /api/notifications/problems` carries `acknowledged_by`, `acknowledged_at`, `ack_note`, `muted_until`, `mutable` and `host_id`.

Checking happens at the configured interval (default 300 s). A problem
reports once and resolves itself as soon as it is fixed; the
dashboard card "Warnings" shows the open ones. Exception "scheduled maintenance not
executed": it stays open for three days after the scheduled time and then closes
without a "resolved" message, because a missed appointment does not fix itself.

The
language of the texts is set under Settings › Events › "Language of the messages" (Automatic, Deutsch or
English; Automatic follows the language of the oldest administrator account, and English if nobody ever chose one).
The JSON object `context` of the webhook is never translated, so receivers that parse it keep working.

#### Gateway, resource and service alarms

These three events read the **minute measurement** (the same one as the load charts), so they do not query the
firewalls additionally. So that single spikes and flapping connections report nothing,
an alarm opens only when the last *N* measurements are all bad, and closes only when the last
*N* are all good again; in between the state stays as it is. *N* is adjustable (default 3 for
gateways and services, 5 for resources; the measurement runs every minute). If a firewall is currently not reporting,
OPNexus does not assess it (that is reported by "Host unreachable") and leaves open alarms standing.

- **Gateway failing** – **on by default**, because a WAN outage is what everyone wants to know about.
  - **When it fires:** one alarm per gateway if OPNsense lists it as *down*, or if packet loss (default from 20 %) or latency (default from 500 ms) is above the threshold (0 switches the respective threshold off). OPNsense itself decides on "down" according to the limits in the gateway ("Gateway monitoring" setting).
  - **When it stays silent:** gateways switched off by hand ("Disable gateway/forced down") and gateways without monitoring (no monitor IP, values "~") report nothing.
  - **Where you see it:** on the overview of the firewall (section "Gateways", read live), as a tile on the dashboard and in Prometheus.
  - **Switching off individual gateways:** a dormant second WAN or a dead IPv6 gateway permanently report "offline". On the overview of the firewall the bell behind the gateway switches the alarm off only for that gateway (tooltip "Alert for this gateway"); the gateway then carries the badge "Alert off", an open alarm resolves, and a click on the bell switches it on again. Only administrators may do this (like the other notification settings), and the change appears in the audit log. At most 200 gateways can be switched off.
- **API rights missing** – **on by default**. OPNexus's API user needs read privileges in OPNsense for the measurements on which the alarms
  are based: *System: Gateways* (gateway status), *Status: Services* (services) and *Lobby: Dashboard* (CPU, swap; the same privilege as the
  base values). If the firewall explicitly denies one of these accesses (HTTP 403), the associated alarm would never fire. Then the
  page of the firewall and the dashboard show the warning badge "API rights missing: …" (tooltip names the missing privilege), there is one alarm per firewall and
  access, and it resolves as soon as the access works again. Timeouts and server errors count only as "unknown" and neither trigger
  anything nor close the alarm. Remedy: in OPNsense under System › Access add the named
  privilege to the user or group of the API key. Prometheus: `opnexus_host_api_rights_missing{host,read}` (1, only while it is missing).
- **Resource threshold** – **off** by default: on an existing fleet switching it on would otherwise immediately report everything that has been full for a long time. Thresholds: disk from 90 % (one alarm per ZFS pool or UFS device), memory from 95 %, swap from 50 %, CPU load from 2.0 per thread
  (1-minute load divided by the number of CPU threads). Every threshold can be switched off with 0.
- **Watched service stopped** – **off** by default. OPNsense only delivers "running / not running" and "locked", but not whether someone stopped a service
  deliberately. Therefore a **list of monitored services** applies (default: unbound, dnsmasq, dhcpd, dhcpd6, kea-dhcp4, kea-dhcp6, ntpd,
  openvpn, wireguard, strongswan), and only a service that ran during roughly the last two hours and no longer does is reported. A service that
  never ran (such as DHCPv6 without a prefix) stays silent; you take a deliberately stopped service off the list. A firewall lists only services that are
  enabled in its configuration, so a service that is not set up does not appear at all.

### Rule analysis

Under **Policy › Analysis** you ask which rule applies to a connection: source and destination IP,
protocol, destination port and the ingress interface ("automatic" guesses it from the source IP and marks this as a
note). With "Check the egress side" the rules for outgoing traffic are checked as well. The first packet of a new connection is checked against
the rule set actually loaded on the firewall; it is read-only.

Per firewall a card appears with the verdict (Allowed, Blocked, Rejected), the **certainty** (certain,
probable, unknown; tooltip with the reasons) and the deciding rule. If the result is "unknown"
(for example the destination port is missing or an alias cannot be resolved), the card deliberately shows no verdict but
the open points. Under "Why?" every checked rule is listed in evaluation order with ✓/✗/? per field.
The query is in the address bar and can be shared as a link.

#### Cleanup

The **Cleanup** tab (Policy › Analysis › Cleanup) lists per firewall the rules worth a look. You choose the firewall
and the **threshold** (7, 30, 90 or 180 days); the selection is in the address bar (`?tab=cleanup&host=…&days=…`). The list itself is only read; changing goes through the selection (see below):

| Finding | Meaning |
|---|---|
| **Unused** | OPNexus has observed the rule for at least the threshold and has seen no hit during that time (see "Rule usage"). A new rule appears only after the observation period. |
| **Shadowed** | An earlier quick rule already matches everything this rule matches; the rule never decides. The shadowing rule is shown next to it. |
| **Duplicate** | Like shadowed, but the earlier rule has the same action and matches exactly the same. |
| **Disabled for a long time** | The rule is disabled and OPNexus has seen it unchanged for at least the threshold (from the change history). |

Every finding carries a **certainty**. **Certain** exists only with complete, fresh evidence: for "unused" the rule must be loaded in pf,
without a schedule, and the counters must be fresh; for "shadowed/duplicate" the order comes from the firewall, the shadowing rule is loaded
and the comparison is based on the rules themselves. **Probable** means: it rests on an assumption (the content of aliases, an estimated
order, a rule with a schedule, a missing pf rule set). **Unknown** means: there is a hint without evidence, for example because the rule is not loaded
in pf or the counters are outdated. The tooltip explains each. What is not proven is never "certain".

The **Action** column says what selecting the rule would do (**Disable** or, for an already disabled rule, **Delete**) or why
the rule is not offered: automatic rules (generated by OPNsense), rules in the legacy format (migrate in OPNsense first), rules rolled out by OPNexus
(you remove those through the normal flow of the rules page, otherwise OPNexus recreates them) and rules with the finding "unknown". The security posture links
its findings "unused", "shadowed" and "duplicate" directly into this list. Via API: `GET /api/hosts/{id}/rule-analysis/cleanup?unused_days=30`, via MCP: `rule_cleanup_candidates`.

##### Management sources (prerequisite)

Before the cleanup may change anything, you enter the **management sources**: the IP addresses or networks (CIDR, no host names) from which your firewalls are managed
(OPNexus itself, your workstation, a jump host). Until then the tab shows a notice and (for administrators only) a small form; the same is under
**Settings › Rule lifecycle › Rule cleanup**, where you also find the **limit per run** (1 to 25, default 10) and the **waiting time before deletion** (1 to 365 days, default 7).

For every selected rule OPNexus checks whether it can match a packet from a management source to an address of the firewall on a management port (API port from
the host address, 443, 80, 22 and the **further management ports** that you enter under Settings › Rule lifecycle › Rule cleanup, e.g. SSH on 2222 or the web interface
on its own port; up to 20 ports).

This is checked on every interface, also for packets over unassigned devices (WireGuard, OpenVPN, IPsec). If the rule matches or
this cannot be ruled out, it is never disabled. In addition there are cluster rules (CARP, pfsync), which are never offered. Re-enabling a block rule
that could hit management access requires explicit confirmation per rule.

> **OPNexus itself is protected automatically.** For every firewall the cleanup asks when planning from which address the firewall sees OPNexus coming (its own
> API connection in the state table, via `diagnostics/firewall/query_states`), and additionally protects that address. The preview shows it per firewall
> ("additionally protected" or "already in the management sources"). If it cannot be determined (the API key lacks the privilege **Diagnostics: States**, or the
> firewall is attached to the management tunnel), the preview says so. Then enter the address yourself (with NAT the sender address after translation, via the
> management overlay the overlay address). If it is missing, a cleanup could disable exactly the rule through which OPNexus reaches the firewall; then the
> automatic revert fails as well. Under Settings › Rule lifecycle › Rule cleanup OPNexus also suggests your browser's address (as OPNexus sees it; the
> firewalls may see it differently). A "savepoint" with reversal by the firewall itself does not exist in OPNsense 26.7 (the endpoint `firewall/filter/savepoint` answers 404);
> reverting remains OPNexus's job.
> Sources, ports and firewall addresses are visible only to administrators; everyone else only sees whether something is entered.

##### Disable, confirm, automatic revert

1. **Select.** Per run either only disable or only delete, at most as many rules as configured. For "probable" findings OPNexus asks before the preview, per rule
   with a fixed text, whether you have checked that the rule is not needed (schedule, alias content, short observation window, block rule without hits). "Unused" is at most
   "probable" under 30 days of observation and for block rules.
2. **Preview.** OPNexus computes everything fresh from the firewall (in a cluster from all nodes; the rule must have the same UUID on every node and there must be exactly one
   master). Per rule the preview shows action, finding, certainty, the protection check for management access and notes (e.g. "changed externally"). The preview is valid for 5 minutes
   and belongs to whoever created it. Open maintenance, roll-outs or another cleanup in the cluster block it.
3. **Roll out** (administrators only, with entry of the firewall name). OPNexus checks the state again and writes nothing if it deviates from the preview. Then the rules are
   disabled (in a cluster the backup first) and applied.
4. **Confirm or revert.** The box at the top of the tab shows the countdown. **Confirm** (operator or administrator, **only in a browser session, never via API token**) reads
   every firewall once more beforehand and refuses if it does not respond: that is the signal that you may have locked yourself out. If you do not confirm
   in time, OPNexus reverts automatically; with **Revert now** this happens immediately (administrator, or operator if this switch is allowed in the settings). If
   a rule failed or is unclear (status *Partial*), confirming is blocked. If the revert itself fails, **Retry reverting** helps. After a revert the
   rule's observation window starts anew.

##### Deleting and restoring

Only rules that are already disabled are deleted: a rule disabled and confirmed, after the waiting time (and only if it has been unchanged and not changed externally since)
or a rule disabled by hand with the finding "disabled for a long time" (certain). A disabled rule is not loaded in the firewall, so deleting changes nothing there
and therefore has no confirmation window.

Beforehand OPNexus saves the complete rule content including position; without a backup nothing is deleted. Under **Cleanup history**
(at the bottom of the tab) every row shows its steps; for deleted rules there is **Restore** (administrators only, with the firewall name): the rule comes back from the backup, **disabled**,
with a new UUID (in a cluster on all nodes) and, if possible, directly before its former successor.

If the position cannot be restored, the rule is placed at the end of its group and
OPNexus points this out. If the firewall in the meantime lacks an alias or a category of the rule, it refuses and its message appears unchanged in the result. To switch it on there is
**Enable again …** (also for rules disabled and confirmed): a separate run with a confirmation window, because switching on a block rule can lock you out.

Permissions at a glance: preview, cancel and confirm are allowed to operators and administrators; roll out, retry and restore only to administrators; read-only accounts see the list and the history
but no buttons. Every step appears per rule in the audit log and in the rule's change history (origin "via OPNexus").

#### History of a rule

Every 15 minutes OPNexus reads the rules of each firewall (two read accesses) and compares them with the last seen state – including rules that do not
come from OPNexus. Every change becomes an event: **created, changed** (with before/after of the affected fields), **moved** (only order or group), **enabled, disabled, removed**. The **origin**
is "via OPNexus" if the audit knows of a roll-out or reset of this rule on this firewall since the previous observation (and not yet for any other change) (with the user), otherwise "external" (in the
firewall's interface, by script or through another access).

The first observation of a firewall only stores the initial state, no
"created" events arise for existing rules; an empty or incomplete response from the firewall is discarded, and if more than half of the rules disappear at once, only the second identical observation counts; a change between two observations appears at the time of the second. Events are kept for 365 days.

The history is visible in the **live view** (Policy › Live across all firewalls) via the row action **History**, in the cleanup list at the icon next to the rule,
and via API (`GET /api/hosts/{id}/live-rules/{uuid}/history`). For a rule managed by OPNexus, the stored versions and the audit entries of the
rule are shown as well. Automatic rules are not tracked.

### Plugins (since 1.46)

**Firewall system › Plugins** (`/plugins`) answers the question *which plugins run where* without opening every firewall. Since 1.47 the plugin matrix can also **change** plugins (see *Install, remove, lock and unlock plugins* below); everything else on the page only reads. The page has the tabs *Plugins* and *Jobs*. The state of the intrusion detection (Suricata) is shown by **Policy › IDS/IPS** (see *IDS/IPS profiles (since 1.47)* below); an old link `/plugins?tab=ids` leads there.

**Tab Plugins.** A matrix with one row per plugin that is installed (or listed in the firewall's configuration) on at least one firewall and one column per firewall. A cell shows the installed version, a padlock marks a locked package, "Configured, not installed" marks a plugin the configuration lists but the package is missing (after a restore, for example). The filter **Only differences** keeps the rows that need a look; the search matches name and description.

- **Inside an HA pair** (firewalls with the same cluster name) OPNexus flags a plugin that is *missing on the partner*, installed in *different versions*, or locked on one node only. The same sentences appear in the card *HA pairs* on the page and, collapsed, under each pair on **Fleet › Cluster**. A plugin missing on the partner is exactly what stays unnoticed until a failover (the second node then has no ISC DHCP, for example).
- **Across the fleet** a different version on firewalls that are not partners is shown as information (grey), never as a pair difference.
- A node that cannot be read is named, with the reason: *did not answer in time*, *could not be reached* or *answered with an error*. A firewall without internet access or DNS usually runs into the time limit: OPNsense builds its plugin list by asking the package mirror first, and no other function lists the installed packages without that query (OPNexus does not raise the limit; fix the firewall's access to the mirror). The rest of the pair is still shown, and no plugin is called "missing" because of it. At a phone width the matrix scrolls sideways and says so under the table.

**What it needs from OPNsense.** The plugins come from `core/firmware/info` (the right *System: Firmware*, the one the firmware display already needs). When the API user lacks it the firewall shows **Right missing** with the right named, never an empty or "all fine" answer. See [OPNsense privileges for the API user](API-RECHTE.md). In OPNexus the page needs `hosts.read`; there is no new permission, no database change and nothing is stored: the answers are cached in the server for 5 minutes (1 minute after a failure), and **Read again** asks the firewalls again (at most every 30 seconds).

**Install, remove, lock and unlock plugins (since 1.47).** A change to plugins is a **fleet job**: one action on one plugin on one or more firewalls. Start it from the matrix: the row actions *Install*, *Remove*, *Lock* and *Unlock*, the button *Install plugin* (a catalogue of what the firewall offers, with search) or, where a plugin is missing on one node of an HA pair, *Install on partner*. The dialog lets you choose the firewalls (the partner of a pair is always added), shows a **preview** per firewall (installed version, lock, whether the pair has the plugin, a firewall that is busy with another maintenance or a firmware action) and lists the **risks** you confirm one by one. Options: a *canary* firewall that runs alone first, the *wave size*, and *Pause after each wave*. Planning a job needs the OPNexus permission `maintenance.plan`, starting and resuming it `maintenance.execute` (reading: `maintenance.read`), and, if the approval duty covers the area **Plugins**, an approval.

The tab **Jobs** lists the jobs with progress per wave and firewall; a job can be paused, resumed, cancelled and, when finished, **undone** (install and remove, lock and unlock are each other's inverse). Per firewall OPNexus waits until no firmware action runs, writes the audit entry **before** it sends the single call, watches the firmware status and then **reads the plugin list again to prove the result**, because OPNsense answers these calls with *ok* even when nothing happened. A call whose answer is unclear is **never repeated**: the job pauses, the firewall counts as *busy with an unclear operation* (other maintenance on it is blocked), and the alarm *Plugin job waits for a decision* appears (it uses the switch of the unknown-maintenance alarm). Look at the firewall, then resume or cancel. Running plugin jobs also show in the Update Center and on the dashboard; the search finds jobs by plugin name. OPNexus sends only the four plugin actions and never an update, upgrade or reboot. The API user needs *System: Firmware* (see [OPNsense rights](API-RECHTE.md)). The jobs were run on lab firewalls in the tests of 1.47 (the findings, for example the slow plugin list of a firewall without internet, are fixed and described below); they have not been tried on hardware. **A firewall without access to the package repository** answers the plugin list only after minutes. Locking, unlocking and removing do not need the repository, so the preview does not wait for it: it shows the last known plugin list (not older than a day) or none, says so in a warning, and the job reads the list itself, patiently (up to five minutes), before it writes anything and once more as proof. Installing needs the repository and stays blocked on such a firewall, with its own reason in the preview.

Routes: `GET /api/plugins/fleet` (optional `?cluster=NAME` and `?fresh=1`, `hosts.read`).

**Checked on test firewalls.** The plugin list matches the package list of a test firewall and the IDS state *off* was checked on three firewalls (mode, interface, 67 rule sets). The state *on* was checked on one virtual firewall: 46 rule sets, 51 497 enabled rules (`searchInstalledRules`, a search that may rebuild the rule cache on the firewall), all numbers equal to those of OPNsense; the IPS mode (netmap) ran there for under two minutes without cutting the management path. Not yet verified: IDS and IPS on hardware and with traffic under load, and the two fixes made after that test (the schedule and the parts that time out).

### IDS/IPS profiles (since 1.47)

**Policy › IDS/IPS** (`/ids`) keeps the settings of Suricata once, as a **profile**, and rolls them out to your firewalls **one firewall at a time**, like an alias or a NAT rule: draft, preview, roll-out, watching, confirm, way back. The page has two sub-pages: *Overview* (state of every firewall, rollouts that wait for a confirmation) and *Profiles* (list, *New*, *Adopt from a firewall*). A profile opens in sections: *General* (on or off, IDS or IPS, interfaces, home networks, logging), *Rule sets*, *Policies*, *Rules and exceptions* (user rules and signature adjustments), *Targets and watching* (firewalls, groups, checks, watch time) and *History*.

**State of the firewalls (Overview).** One card per firewall: whether the service runs, the mode (**IDS** = alerts only, **IPS** = netmap or divert, can block), interfaces, pattern matcher and detection profile, enabled rule sets with the time of the last download, the number of enabled rules, and the policies (how many are enabled, how many turn rules into *drop*). Hints (grey/yellow): intrusion detection on but the service does not run; rules older than 7 days; no rule set enabled or one never downloaded; and for a pair: on for one node and off for the other, IDS on one and IPS on the other, different rule sets enabled. OPNexus never reads alert contents; the page shows counts and dates only. The time of the last download is the firewall's own time, so the age is exact to a day. The hint *no scheduled update* appears when the cron job that updates the rules is missing or switched off (OPNsense links the job *IDS rule updates* at the first apply and leaves it off); to read the job OPNexus needs the optional right *System: Settings: Cron* (`page-system-cron`), without it the schedule stays unknown and nothing is said. When the rule files have changed, the firewall rebuilds its rule cache inside the answer (about 18 seconds with 51 000 rules) and a part can run into the 10 second limit: the card then names the missing parts and says that they are not zero, and the next look (after 60 seconds) reads again. It is read with the right *Services: Intrusion Detection*; when the API user lacks it (or a part of it) the part that was refused shows **Right missing** with the right named, never an empty card. Route: `GET /api/ids/fleet` (optional `?cluster=NAME` and `?fresh=1`, `hosts.read`). The same hints appear, collapsed, under each pair on **Fleet › Cluster**. Up to 1.46 this view was the tab *IDS / IPS* on the page *Plugins and IDS*; an old link `/plugins?tab=ids` leads here.

**What a profile holds.** The mode (**IDS** reports only; **IPS** with Netmap can drop traffic), the interfaces (by name or by a role such as `{{IF_NAME}}`, resolved per firewall), the rule sets that stay switched on (all others are switched off), policies, user rules and per-signature adjustments. OPNexus **only manages what it created itself**: policies and user rules that already exist on a firewall stay untouched; an adjustment of a signature that the profile lists is taken over, and put back as it was when the change is taken back. A firewall follows **one profile** only.

**The roll-out.** *Roll out* opens the review for **one** firewall: the changes, the read-only check of that firewall (blocks stop the roll-out; each risk needs a tick) and, when the firewall is switched from IDS to IPS, a step of its own: type the profile name and tick the risk. OPNexus takes a backup, writes the rule sets, policies, user rules and adjustments, the general settings **last**, and applies everything with **one** reconfigure. It then **watches** the firewall for the set time (API answers, Suricata runs, no new gateway down, your own checks) and takes the change back by itself when the firewall stops answering or a check fails; only a change whose watching has passed can be confirmed. A refusal by the firewall during the write is taken back at once; a lost answer is taken back by the sweeper after the deadline. *Take back now*, *Undo* (after the confirmation) and *Let go* (stop managing the firewall, it keeps what it has) are on the profile page. **IPS and the way back:** traffic that was dropped meanwhile is not restored, and a way back never waits for an approval. **Undo is one step.** *Undo* of a confirmed roll-out goes back one step only; it is a toggle on the firewall, so a second *Undo* would silently write the change again and OPNexus refuses it (`IDS_UNDO_USED`). The row then says *Undone*; the way further back is *Stop managing*, which asks whether the firewall keeps what it has or gets its **original state** (from before the first roll-out) back. A new roll-out makes *Undo* possible again; an undo that failed or was taken back does not count. **Checks while you type:** the profile is checked when you save it, not only when you roll out: addresses of user rules and checks, the watch time (60 to 900 seconds) and the home networks; a wrong value is named with the field. The review lists changes in words (never raw JSON), and the check of the firewall runs next to the review without holding other work up.

**Management access.** IPS on the interface that carries OPNexus' own connection (the management interface, a CARP address, a VLAN parent or the carrier of the default gateway) is **refused and cannot be acknowledged**. Where OPNexus cannot tell (a tunnel, a bridge, a lagg or a sibling VLAN) it asks you to acknowledge the risk. Divert is not rolled out by OPNexus.

**Adopt and link.** *Adopt from a firewall* reads what a firewall has now and makes a profile of it; *link* ties a firewall to an existing profile and takes over the items that match. Neither writes to the firewall. *Live view* (`GET /api/ids/hosts/{id}/live`) shows the firewall next to its profile and what a roll-out would still change.

**Rights and approvals.** `ids.write` (draft, confirm, take back now, adopt, link), `ids.deploy` (roll out, undo, let go). Roll-out (one firewall or the start of a wave roll-out), *Undo* and *Let go* go through the approval register (`ids_profile.deploy`, `ids_rollouts.start`, `ids_profile.undo`, `ids_profile.remove`, area *IDS/IPS*); *Take back now* and *Retry rollback* never do. *Undo* of a confirmed roll-out writes the old state forward, so it runs like a roll-out: preview, approval, the management-path check when the old state has IPS on, backup, watching and a window to confirm. *Let go* with *restore the original state* does the same when that state has IPS on. Needs OPNsense rights *Services: Intrusion Detection* for reading **and** writing (`page-services-ids`).

**Roll out to several firewalls, in waves (since 1.47, B-3b).** *Plan a roll-out in waves* on a profile with more than one target makes a **draft** that freezes the profile and the waves (nothing is written). The waves are the ones you set under *Targets, waves and watching* (a label, firewalls or groups, a soak time) or, when you set none, the default: a **canary** of one firewall first (a standalone firewall before the nodes of a pair; of a pair the BACKUP node), then all the rest. A profile that can drop traffic (IPS switched on, or any drop) must start with exactly **one** firewall; a first wave of two is refused (`ids_canary_required`). In a pair the **BACKUP node is written first** and the MASTER only after the BACKUP node passed its watching, never both at once. The review shows every firewall with its blocks, risks and warnings, the waves, and the download plan; **one approval** (area *IDS/IPS*, `ids_rollouts.start`) covers the whole run. After a wave is written, OPNexus watches each firewall as for a single roll-out; **Confirm wave** is possible only when every firewall of it passed. Then the job pauses (*Continue with the next wave*): the next wave is written only if the profile is unchanged (a changed profile, or a changed download token, needs a new roll-out), the soak time of the wave before is over (default 30 minutes for IPS or drops, none otherwise) and a fresh health check of the earlier firewalls is green; otherwise you see why (`IDS_WAVE_NOT_READY`). A firewall that is taken back (watching failed, nobody confirmed in time, *Take back now*) stops the job; *Try again* repeats that firewall. *Abort* takes back every firewall that is not confirmed yet; confirmed ones stay and have their own *Undo*. One firewall is held by one roll-out at a time; the single *Roll out* button of a held firewall is refused. While the soak time of the wave before runs, *Continue with the next wave* is off and says from when it can start, in your local time; a "not ready" answer goes away once that time has passed.

**Rule updates: download plan and token.** A profile can manage the time of the daily rule update (*Download plan* on the rule sets tab): hour, minute, a **stagger** (every firewall fetches a few minutes after the one before, by name, so that many firewalls do not load the same sources in the same minute), and the **canary earlier** (the firewalls of the first wave fetch some hours earlier, so a bad rule update shows there first). The review shows each firewall's time and the order of magnitude of what the site downloads per run (an estimate, counted as about 3.5 MB per rule set, firewall and run). OPNexus writes the job that *Services: Intrusion Detection* registered (*ids rule updates*, linked by the update setting), after the first apply, through the whole job; the way back puts the old time back. A job whose schedule is not one fixed daily time is replaced (warning). Without the OPNsense right *System: Settings: Cron* the schedule is left alone (warning). **Token:** some rule sources need an access token. It is **write-only**: you set it on the profile, OPNexus keeps it in a file with mode 0600 (never in the database, a log, an audit entry, an approval or an answer), compares only its digest with what the firewall holds and writes it (rule set properties) before the sets are downloaded when it differs. The property the token belongs to is chosen by name from what the firewall's rule sources define. *Forget token* removes the file; the firewalls keep the token they have. **Where the token lives:** it is part of each firewall's own configuration (the rule set property is stored in the firewall's configuration file), so it also appears in the backups of that firewall that OPNexus takes, and in nobody else's data of OPNexus; treat those backups like the firewall itself (retention removes them over time). When a roll-out is taken back, or you take the profile off a firewall with *restore the original state*, OPNexus puts the token it wrote back to empty, but only where the property was empty before and still holds OPNexus' own token (a token that was there before, or one somebody changed since, stays). What the firewall's API cannot remove stays: the cron job *ids rule updates* that the firewall registered itself (it is switched off again, but cannot be deleted), the entries of the rule sets in the configuration, and downloaded rule files; the preview says so (*removal_leftovers*). A retry of a roll-out that was taken back loads the rule files again instead of trusting the file that is on the firewall.

**Load rules now.** *Load rules now* (per firewall; for a pair also *Load rules on {partner}*, because the sync copies the settings but not the rule files) downloads the rules at once. It needs internet and DNS on the firewall and takes minutes. A rule update cannot be undone (the old files are overwritten), so nothing is taken back; the same watching as after a roll-out runs once afterwards, and when it fails you are pointed to the previous profile revision (for example a drop policy that is too eager). The firewall's own update command answers OK even when it could not reach the download servers (it keeps the old files), so OPNexus compares the times of the rule files before and after: when none changed the result is *unverified* (the rules may simply be current, or the firewall has no internet or DNS) and not *passed*. The log lines that were already in the Suricata log when the roll-out or the update began are not counted by the watching (the firewall's log has no time zone, so OPNexus remembers what was there). When the firewall's own log says *same version*, the answer is only "the firewall reports that the rules are already current"; the general text "either current or no download" is shown only when the firewall gave no such sign.

**HA pairs.** Every target node is written directly. While an IDS/IPS roll-out of a pair is open, OPNexus' own *Sync now* and the automatic sync after a change are **blocked** (`hasync_ids_pending`): the sync copies every ticked item, *Intrusion Detection* included, and would carry an unconfirmed state to the partner. A sync made by hand in the OPNsense interface is not stopped. After a sync copied the rows of the source to a node, the next roll-out finds its own policies and user rules again by their description and links them (audit entry *link renewed*) instead of writing them a second time.

**Cron job of the rule updates.** The job *ids rule updates* is registered by the IDS service itself. OPNsense refuses to delete it through its API; OPNexus' cron page therefore shows a block (*registered by a service*) instead of a preview that says it can be deleted, and a change of its command or parameters is refused the same way. The empty file entry that switching a rule set on leaves behind is harmless and cannot be removed through the API.

**Rolled back: why and when.** A rolled-back roll-out says which of four reasons applied (the confirmation window ran out, a person took it back, the check after the roll-out failed, the firewall refused a change) and when. The same distinction exists for fleet jobs: a settings or plugin job that a person stopped, one whose wave a person took back and one that nobody confirmed in time end with different reasons, and a stop request is answered at once (*cancelling* until the runner has finished its step).

**Not part of this step.** The sync of the setting between the nodes of a pair beyond the checks in the preview and the blocks above, and configuration as code for profiles. Routes: `/api/ids/profiles` and below, and the roll-out routes under `/api/ids/` (see the API list).

### Security posture

Under **Monitoring › Security posture** OPNexus checks every firewall for typical
weaknesses and assigns a score from 0 to 100 (from 90 good, from 70 medium, below that
poor). The check downloads the firewall's configuration once, read-only,
and evaluates it in memory; nothing on the firewall is changed and the
configuration is not stored. The check runs by itself every six hours;
"Check all" and "Check again" start it immediately.

Since 1.48 most failed findings link to the place where they are put right: a page in OPNexus, or the matching page in the web
interface of the firewall (in a new tab).


| Check | Weight | When a finding arises |
|---|---|---|
| No allow-all rule on the WAN | critical | An active rule on the WAN (or on an interface with an upstream gateway) allows all traffic from anywhere to anywhere |
| Web interface only over HTTPS | high | The management interface runs over HTTP |
| SSH secured | high / medium | SSH is on and allows password login (high if root may also log in by password) |
| SNMP community not "public" | high | SNMP is on and uses "public" |
| No allow-all rule with any source (internal) | medium | An internal rule allows any source to any destination (the default rule "LAN to any" does not count) |
| No shadowed rules | medium | A rule is never reached because an earlier one already covers it |
| Firmware up to date | medium | Updates are available |
| Recent backup | medium | The newest local backup is 7 days old or older |
| No duplicate rules, rules labelled, time server, external logs | low | Duplicate rule, rule without description, no time server, no syslog target |
| Intrusion detection active | note | IDS/IPS is off (costs no points) |
| DNS resolver not open to the internet | high / medium / note | Unbound is on, listens on the WAN (or on all interfaces) and answers queries from any address (default action “Allow”, or an access-list entry “Allow” for `0.0.0.0/0` or `::/0`). **High** if, in addition, an active rule on the WAN lets DNS (port 53, UDP or TCP) from any source reach the firewall; **medium** if that is not certain (such a rule uses an alias, a schedule or a negation); a **note** without point deduction if no rule on the WAN comes into question at all (the default block of the WAN holds, only Unbound itself would answer anyone: the state of every firewall with the factory settings of Unbound) |
| DNS rebind protection on | medium | Unbound is on and the list “Private Addresses” is empty |
| DNS over TLS verifies the certificate | medium | An active DNS over TLS forward has no “Verify CN” |
| DNS resolver does not reveal name and version | low | “Hide Identity” or “Hide Version” is off |
| DNSSEC on | note | DNSSEC is off (costs no points) |
| DNS queries are not logged | note | “Log Queries” is on (privacy; costs no points) |
| No DHCP server on the WAN | high | An active DHCP server (ISC, dnsmasq or Kea) hands out addresses on a WAN interface |
| DHCP lease time at most 7 days | note | A configured lease time is longer than 7 days; with dnsmasq “0” counts as unlimited (costs no points) |

A critical finding costs 30 points, a high one 15, a medium one 8, a low one 3.
Checks that cannot be decided (such as the update status of a currently unreachable
firewall) cost nothing. OPNexus reports shadowed or duplicate only when it can be
proven: rules are compared field by field in the firewall's order (floating, interface groups, interface rules),
networks and port ranges as sets; only an earlier quick rule can shadow a later one, and
rules with a schedule, tag or limits shadow nothing.

Aliases count as equal only if they have the same name; this way
no false findings arise, but an overlap across different aliases remains undetected here (the cleanup also compares
static alias contents, there as "probable"). Both rule formats (OPNsense 26.x and older installations) are read.
The values are also available as Prometheus metrics (see below).

**DNS and DHCP checks.** They appear only when the service is on: the DNS checks only with Unbound switched on, the DHCP checks only when a DHCP server (ISC, dnsmasq or Kea) is active. They read the same configuration as all other checks; no further call to the firewall is added. For the open resolver OPNexus does **not evaluate the order of the rules**: if a block rule sits in front of the pass rule, the check still reports the resolver as open. It does not take interface groups, port forwards and virtual IPs into account. On freshly installed firewalls (Unbound listens on all interfaces, default action “Allow”) and no rule on the WAN that lets DNS through, the check “DNS resolver not open to the internet” shows only a **note without point deduction**; the score drops (medium, 8 points) only when a WAN rule with an alias, a schedule or a negation might let DNS through, and (high, 15 points) when one certainly does. The note goes away as soon as the access list admits only your networks or Unbound no longer listens on the WAN. **The scores of other checks can still change after the update** (the new DNS and DHCP checks). The remedy is shown for each check on the page. The DHCP check reads the DHCPv4 settings of ISC, dnsmasq and Kea; it does not include DHCPv6.

The **dashboard** shows the firewalls with the lowest score. The **Report** button produces a printable overview
of all checked firewalls with their open findings and hints for remediation; in the browser choose "Print / Save as PDF". In Settings › Events you can switch on **"Critical or high security finding"**
(off by default, so that an existing fleet does not suddenly report all old findings at once): per
firewall and check a message is sent when it occurs, and a "resolved" message when it has disappeared after the next
check.

### About OPNexus

A click on the logo opens **About**: the product line ("Central management of multiple OPNsense firewalls."), the version of OPNexus with its release name and the maintainer
("OPNexus 1.42.3 “Dublin” · in-house development by …"), and the **fleet status**: per firewall its name, status, address, cluster,
installed OPNsense version and the number of live rules. Use it when you need to name your exact version in a bug report; the version check under
[Settings › OPNexus update](#operating-settings-in-the-web-interface) tells you whether a newer one exists. The values load per host; an
unreachable firewall shows "not available". The own version appears in the footer
of every page and in the settings.

---

## Automation: API tokens, Prometheus, AI assistants

Under **Administration › API tokens** you create personal tokens. With a token,
scripts, CI jobs, Prometheus and AI assistants talk to the OPNexus API without
logging in:

```
curl -H "Authorization: Bearer opx_…" https://opnexus.example/api/hosts
```

A token belongs to your account and never has more privileges than you. It is displayed
only once and stored only as a hash. You need your password to create one. The default
lifetime is 90 days; you can revoke any token at any time, and a
password reset of the account revokes all its tokens. At most 50 tokens per user.

| Scope | May |
|---|---|
| **Read** | View everything (GET), except things with secrets: raw download of the configuration backups and the notification settings. For dashboards, Prometheus, AI assistants. |
| **Roll out** | Additionally roll out and maintain: rules, aliases, NAT, VPN, certificates, maintenance, security check. Not: users, settings, notifications, creating or deleting hosts, OPNexus update. |
| **Admin** | Everything your account may do, including the things above. |

Plan and export of [configuration as code](#configuration-as-code-yaml-git-ci) already work
with "Read"; applying only with "Admin".

For every scope: managing tokens and your own account (password, two-factor)
works only in a normal login, never with a token. A read-only account can
create only "Read" tokens; if the account is demoted, all its tokens
immediately become read-only. In the audit log, changes made via token appear as "User (API: name)".

**API description:** the OpenAPI schema is at `/api/openapi.json` (retrievable with
login or token) and can be loaded into Postman, a code generator or
an assistant. There is no interactive page. Errors arrive as
`{"detail": {"code": "…", "params": {…}}}` with a stable `code`.

### REST API: errors and conflicts

Errors are plain HTTP status codes with a JSON body. Application errors carry a stable, language-neutral **`code`** and its parameters, so scripts can react to the code and never have to parse a message:

```json
{ "detail": { "code": "TOO_MANY_LOGIN_ATTEMPTS", "params": { "wait": 120 } } }
```

| Status | Meaning | Typical cause and what to do |
|---|---|---|
| `400` | The request is not valid for the current state | A rule that is not allowed in that place, or a missing confirmation; the `code` names it |
| `401` | Not authenticated | Missing, expired or revoked token (`NICHT_AUTHENTIFIZIERT`); send `Authorization: Bearer opx_…` |
| `403` | Authenticated, but not allowed | The role lacks the permission (`PERMISSION_MISSING`, `params.permission` names it), or the token's scope does not cover the action (`API_TOKEN_SCOPE_FORBIDDEN`). The required permission of each endpoint is shown in the [API reference](/api/) |
| `404` | The object does not exist | Wrong id, or it was deleted meanwhile |
| `409` | Conflict | The object **changed since you read it** (see below), a name is already taken, or another operation on the same firewall is still open |
| `422` | The request body or a parameter is invalid | The body is a list of `{ "loc", "msg", "type" }` entries that say where and why. Values you sent are never echoed back, so a secret does not end up in a log |
| `429` | Too many attempts | Too many failed logins (`params.wait` is the number of seconds to wait), or another operation of the same kind is already running |
| `502` | A firewall could not do it | The firewall did not answer, or it rejected the call (`UPSTREAM_REJECTED`, `params.reason` has the reason). Check the firewall and retry |
| `503` | A part of OPNexus is not available | For example the updater container for one-click updates is not running (`UPDATER_UNAVAILABLE`) |

**Conflicts on edit.** Objects that people edit concurrently (for example rules, port forwards, VPN tunnels) carry an `updated_at` timestamp. An update must send it back as **`expected_updated_at`**. If the object changed in between, OPNexus answers `409` instead of silently overwriting the other change. Read the object again, apply your change to the fresh state and resend.

Objects without an `updated_at` of their own (device groups, the role of an account, custom roles and the settings of OPNexus) carry a **`version`** in the answer and take it back as **`expected_version`**. Sending it is optional everywhere: a client that sends none is not checked, so existing scripts keep working. Where OPNexus knows who saved last, the `409` has the code `EDIT_CONFLICT_BY` with `params.by` and `params.at`; the objects of 1.42 keep their code `EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87` and carry `by` and `at` as extra parameters where the audit log knows them.

**Approvals.** With the [approval duty](#approvals-four-eyes-since-143) on, the roll-out routes it covers answer `409 APPROVAL_REQUIRED` to sessions and tokens alike; the request is filed with `POST /api/approvals`, and approving or rejecting is possible in a browser session only.

**Codes are stable, texts are not.** The web interface translates each `code` into the user's language. In scripts, test the `code`, not text, and treat unknown codes like any other error of the same status.

### Configuration as code (YAML, Git, CI)

Under **Administration › Configuration as code** (or via `opnexus export` / `opnexus apply`)
all **centrally maintained objects** can be **exported** as a single YAML file and
**imported** again: device groups, hierarchy groups, aliases, filter rules,
port forwards, 1:1 NAT, outbound NAT, hierarchy rules and the values of the
[site variables](#site-variables). For Git management, reviews, CI checks and
restoring onto a new instance.

**What is not included:** hosts themselves (address, API key, pinning), users,
tokens, SSO, settings, notifications, maintenance windows and rollouts,
network objects, VPN and certificates. The file contains no credentials, keys or
passwords; hosts appear only with their name.

**The import changes only the drafts in OPNexus.** Nothing reaches firewalls
without preview → roll out → confirm. The import code calls no firewall command
(a test enforces this) and never deletes an object that has ever been rolled out.

**In the interface** the page has two parts. **Export** has one button, **Download YAML**: the file is `opnexus-config.yaml`, sorted and without a timestamp. **Check and apply a file**:
choose a file (**Choose file**) or paste the YAML, tick **Remove objects not in the file (prune)** only if you want that, and choose **Create plan**. The plan then lists per object the *kind*, *key*, *action* and *change*
(filterable by action), with *Notes* and a summary; objects that are blocked say why, and a file without differences says so. Files over 1 MiB are refused. Applying
needs an administrator; afterwards **View drafts** leads to the new drafts. Nothing is written to a firewall at this point.

**Flow:**

1. **Plan:** OPNexus compares the file with the current state and shows per object
   *new*, *changed* (with fields before/after), *removed* or *unchanged*,
   plus notes. The plan writes nothing and may also be retrieved by read-only accounts
   and with a "Read" token (for example for a check in a pull request).
2. **Apply:** only **administrators** (session or admin token). Applying
   writes everything in **one** transaction or nothing. It requires the token of exactly this plan: if something changed
   since the plan (even just a group member or a new object in the interface),
   OPNexus answers "outdated" and you plan again. Finally OPNexus verifies that
   the database corresponds exactly to the plan; otherwise everything is reverted.
3. **Afterwards** the changes appear as drafts and are rolled out per object
   as usual. Changed objects that are already rolled out are named by the plan ("rolled out to N
   firewalls").

**Partial files:** if a section is missing in the file, that kind remains untouched. If a
section is present, even an empty one, and **prune** is on, that kind is fully
reconciled: what is missing in the file is removed from OPNexus. Without prune, objects are only
created and changed. Prune is powerful and therefore an explicit switch
(`--prune`, in the interface with confirmation).

**Blocked** (the plan cannot be applied, nothing is changed):

- An object with an **open roll-out** (waiting for confirmation or rollback) is to be
  changed or removed.
- Prune of an object that has **already been rolled out** (also rolled back or
  failed). Remove it in the interface first, where there is a preview and a way back.
- Prune of a group, an alias name or a hierarchy group that is **still in use** after the
  import (by rules, VPN, rollout waves, hosts, child groups).
- Errors in the file itself (unknown host, group or hierarchy group, duplicate
  key, cycle in the hierarchy tree, a host in two hierarchy groups) reject the plan already,
  with line and path. If OPNexus refuses a value, the plan says why.

**Keys:** aliases, groups and hierarchy groups are recognised by their **name**,
rules, NAT objects and hierarchy rules by a **`key`**
(lowercase letters, digits, `.` `_` `-`, at most 64 characters, unique per kind). Existing
objects automatically received one on update (`r-…`, `pf-…`, `nat1-…`, `out-…`, `ph-…`);
in the file you may assign your own (`allow-dns-lan`), and the import stores them. A
**rename** counts as removing and recreating; a rolled out object then blocks
with prune. The order of hierarchy rules is the order in the file.

**Notes in the plan:** a value that looks like an alias but is not a central alias in OPNexus (aliases created by hand on the firewall are fine; OPNexus queries no firewall when planning); a variable that is removed
although an object uses it (roll-out to this host then fails safely);
a disabled target host; new objects with targets without a link to objects already present on the
firewalls. The latter is important for an import into a **new
instance** with the same firewalls: rolling out creates duplicates there. Better restore a
full backup (`opnexus backup --full`) or assign the objects beforehand via
"Link with existing central object".

**Format:** one file `opnexus-config.yaml`, `opnexus_config: 1`, fixed order of the
sections, objects sorted by key, all fields always, no timestamp: Git
shows only real changes. The JSON schema is in
`backend/app/config_code/opnexus-config-v1.schema.json` (for editor validation). Descriptions
may be multi-line, names and keys may not; ports may be a number or text.
The file may be at most 1 MiB (5000 objects per kind, 200 variables per host).

**Strict validation:** the file is read only as data. Anchors and aliases (`&`, `*`),
merge keys (`<<`), explicit tags (`!!python/…`, `!!binary`), directives, multiple
documents, duplicate keys, control characters and invalid UTF-8 are rejected.
`on`, `yes`, dates and `1:30` remain text (no "YAML 1.1" behaviour). Errors
name line and path (`rules[3].destination_port`).

**On the server (CLI):**

```
opnexus export [--out DIRECTORY] [--kinds rules,aliases]
opnexus apply FILE [--dry-run] [--prune] [--yes] [--json]
```

`apply` shows the plan first and asks `[y/N]` (without a terminal only with `--yes`). With
`--dry-run` nothing is applied. Exit codes for CI: `0` applied or no
differences, `2` differences (`--dry-run` only), `3` file invalid, `4`
blocked or outdated, `1` other error. Whoever operates the server console needs
no token; the audit log shows `cli (host console)`.

**Git recipe** (cron or systemd timer on the OPNexus server):

```
opnexus export --out /srv/opnexus-config \
  && git -C /srv/opnexus-config add -A \
  && git -C /srv/opnexus-config commit -m "OPNexus state $(date -u +%F)" \
  && git -C /srv/opnexus-config push
```

OPNexus itself never connects to a Git server and needs no credentials for it.

**CI without access to the server:** via API with a token. The plan is enough for
checks in pull requests (token "Read"), applying needs "Admin":

```
curl -s -H "Authorization: Bearer opx_…" -H "Content-Type: application/json" \
  -d "$(jq -n --rawfile y opnexus-config.yaml '{yaml:$y, prune:false}')" \
  https://opnexus.example/api/config/import/plan
```

The response contains `summary`, `items`, `warnings`, `applicable` and `token`; this
token belongs to `POST /api/config/import/apply` (`{"yaml", "prune", "plan_token"}`). Export:
`GET /api/config/export` (`?kinds=rules,aliases`). In the audit log every apply leaves a
summary entry (SHA-256 of the file, counters, prune) and one entry per changed object; the content
of the file is not in it.

### Prometheus

`GET /api/metrics` delivers the state in Prometheus text format. The response comes
only from the OPNexus database (no requests to the firewalls), so frequent scraping
puts no load on anything. With a "Read" token:

```yaml
scrape_configs:
  - job_name: opnexus
    scheme: https
    metrics_path: /api/metrics
    authorization: { credentials: "opx_…" }
    static_configs: [{ targets: ["opnexus.example"] }]
```

| Metric | Meaning |
|---|---|
| `opnexus_info{version}` | Version, always 1 |
| `opnexus_hosts` | Number of firewalls |
| `opnexus_host_up{host,cluster}` | 1 if the host responded within the last 3 minutes |
| `opnexus_host_enabled`, `…_last_sample_timestamp_seconds` | Monitoring on; time of the last measurement |
| `opnexus_host_memory_used_percent`, `opnexus_host_load1`, `opnexus_host_disk_used_percent` | Last measurement |
| `opnexus_host_carp_master` | 1 = MASTER, 0 = BACKUP (missing if unknown) |
| `opnexus_host_swap_used_percent` | Swap usage of the last measurement (missing without swap) |
| `opnexus_host_gateway_up{gateway}` | 1 as long as OPNsense does not list the gateway as down |
| `opnexus_host_gateway_loss_percent`, `…_delay_seconds`, `…_stddev_seconds` `{gateway}` | Packet loss, round-trip time and deviation to the monitor (missing without measurement) |
| `opnexus_host_api_rights_missing{read}` | 1 as long as the firewall denies the read access `read` (gateways, services, swap, cpu) because of missing API privileges; otherwise the line is absent |
| `opnexus_host_service_running{service,instance}` | 1 = running, only for services on the monitoring list |
| `opnexus_host_compliance_score`, `opnexus_host_compliance_findings{severity}` | Security posture |
| `opnexus_host_dhcp_pool_size`, `…_used`, `…_used_ratio` `{host,service,pool}` | Addresses in a DHCP pool, leased now, and the share (from the last measurement, at most 15 minutes old) |
| `opnexus_host_dhcp_leases_active{host,service}` | Active leases per DHCP service (missing when unknown; ISC static assignments are not leases and not counted). After the range of a pool changed, only the pools of the newest measurement are exported |
| `opnexus_host_dns_queries{host}`, `opnexus_host_dns_cache_hit_ratio{host}` | Unbound: queries since its start and the cache hit ratio |
| `opnexus_pending_actions{kind,status}` | Open actions as on the dashboard |
| `opnexus_problems_open{type}` | Open problems of the notifications |
| `opnexus_scheduled_maintenance_pending` | Scheduled maintenance not yet run |
| `opnexus_rollout_runs{status}` | Fleet rollouts by status (waiting, running, paused, successful, …) |
| `opnexus_baseline_state{host,cluster,state}` | Baseline comparison per firewall: `clean`, `drift`, `no_baseline`, `stale`, `error`, `integrity` (always 1 for the state that applies) |
| `opnexus_baseline_deviations{host,cluster,severity}` | Areas that deviate from the baseline, by severity `high`, `medium`, `low` (only hosts with a deviation; not areas received by sync from the HA partner) |
| `opnexus_baseline_compared_timestamp_seconds{host}`, `opnexus_baseline_age_seconds{host}` | Time of the last comparison; seconds since the baseline was approved |
| `opnexus_approval_requests_open{area}` | Open approval requests by area (policy, vpn, certificates, network, accounts, system, plugins, ids) |
| `opnexus_rule_expiry_due{state}`, `opnexus_rule_review_due` | Rules with an expiry in the warning window (`due`), past (`overdue`), or whose switch-off failed (`problem`); rules with a review due |

A ready-made **Grafana dashboard** is at [`docs/grafana-opnexus.json`](grafana-opnexus.json)
(Grafana › Dashboards › Import, choose the Prometheus data source): reachable firewalls, open actions
and problems, security score and findings, load, memory, swap, disk and CARP role as well as gateways (reachable, packet loss, latency),
stopped services, missing API privileges, rollouts by status, DHCP pool usage and Unbound queries, and (since 1.47) a row *Baseline and approvals* (deviations from the baseline, firewalls without a baseline, open approval requests, rule expiry due, rule reviews due, the age of the oldest baseline comparison).

### AI assistants (MCP)

OPNexus speaks the Model Context Protocol so that an AI assistant can look at the fleet,
**read-only**: it cannot change anything. Example for Claude Code:

```
claude mcp add --transport http opnexus https://opnexus.example/api/mcp \
  --header "Authorization: Bearer opx_…"
```

The tools (ten in all). Each one is a read call to the OPNexus API; the last column is the permission the account behind the token needs for it:

| Tool | What it returns | Needs |
|---|---|---|
| `fleet_overview` | Every firewall with online state and CARP role, the pending actions (failed or unconfirmed roll-outs, stuck maintenance; **not alarms**), the latest activity | `hosts.read` (the activity: `audit.read`) |
| `list_hosts` | All firewalls with id, name, URL, cluster and whether monitoring is on (not a configuration state) | `hosts.read` |
| `host_resources` | CPU, memory and disk samples of one firewall (`host_id`, `since_hours` 1 to 720) | `hosts.read` |
| `carp_events` | History of CARP role changes | `hosts.read` |
| `recent_audit` | The audit trail, newest first (`limit` 1 to 200, `kind`, `status`, `q`) | `audit.read` |
| `change_report` | Every change since a date: who, what, which firewalls, result, comment (`since` is required; `until`, `host_id`, `actor`, `kind`, `include_refused`) | `audit.read` |
| `search` | Text search over firewalls, rules, aliases, NAT, VPN, certificates, groups and the policy hierarchy (`q`, at least 2 characters); no DNS names, no addresses | `hosts.read`, and a hit only from the areas the account may read |
| `rule_match` | Which rule decides a packet on each firewall: verdict (pass, block, reject), deciding rule and the certainty (`src` and `dst` are required; `proto`, `dport`, `sport`, `icmptype`, `iface`, `egress`, `host_ids`, `group_id`) | `policy.read` |
| `rule_cleanup_candidates` | Rules of one firewall that are unused, shadowed, duplicate or disabled for a long time, each with its certainty and whether it could be removed (`host_id`; `unused_days` 1 to 3650, default 30) | `policy.read` |
| `api_get` | Any other GET endpoint (`path` starting with `/api/`, optional `query`); useful: `/api/plugins/fleet`, `/api/ids/fleet`, `/api/network/drift` | the permission of that route |

Everything runs with the privileges of the token: a "Read" token sees no secrets here either. An answer longer than 60,000 characters is cut with a note to narrow the request.
For a worked example, with the account, the questions and the limits, see the [recipe below](#recipe-reviewing-rules-and-security-posture-with-an-ai-assistant).

`api_get` refuses a few paths even for a token that may read them in OPNexus: the token, sign-in and MCP paths, and everything that shows which device sits where or can hold a secret (lease table, ISC migration report, CSV exports, address search, effective names of the resolver, the check behind *Undo*, stored configurations and their comparison, a single blocklist policy). The list is in [DNS and DHCP: permissions, assistant, privacy and limits](#dns-and-dhcp-permissions-assistant-privacy-and-limits).

### Recipe: reviewing rules and security posture with an AI assistant

An AI assistant that is connected through MCP can read what OPNexus already knows about your firewalls and help you to read it: explain why a rule is listed for cleanup, sort the findings of the security check by what to fix first, summarise a week of changes, answer "which rule lets this through?". It decides nothing and changes nothing. OPNexus has no AI built in and sends nothing to an AI provider by itself: data leaves your server only when you connect an assistant and it asks for it.

**What this cannot do: review the configuration file.** MCP cannot read config.xml, a stored backup or the comparison of two backups (they are refused on purpose, because they hold every secret of a firewall). "Check my configuration file" is therefore not possible. What the assistant can read are the results OPNexus has already worked out: the rule analysis (which rule decides, cleanup candidates), the stored result of the [security posture](#security-posture) check, the rules, aliases and NAT entries as OPNexus holds them, the audit trail and the change report.

**Step 1: a restricted account for the assistant.** A token has the rights of its account, so give the assistant an account that can read only what the review needs.

1. **Users & roles › Roles › New role**, name it for example *AI review* and tick `mcp.use`, `hosts.read`, `policy.read`, `audit.read` and `security.read`. Leave out `audit.read` if the audit trail (it names your staff) should not go to the assistant, and `security.read` if you do not want it to see the findings. Without `mcp.use` the endpoint refuses the token; without the read permission of an area, the tools of that area return the error of OPNexus as the tool result (flagged as an error; the text is the JSON of the refusal, with the code `PERMISSION_MISSING` and the name of the missing permission). A different code appears when the token, not the role, is the reason: `API_TOKEN_SCOPE_FORBIDDEN` (see open alarms below).
2. **Administration › Users & roles:** create an account with this role. Sign in once with it in the browser.
3. **Administration › API tokens › New token:** scope **Read**, a short lifetime (a few days is enough for one review), your password for confirmation. The token starts with `opx_` and is shown **once**. When the review is done, revoke it; the token list shows when it was last used.

Your own administrator token would also work, but it hands the assistant everything your account may read. Tokens cannot be limited to individual firewalls: whatever the role may read, the token may read, on every firewall.

**A token with scope Read cannot read open alarms.** The permission `notifications.read` counts as secret (notification channels and settings can show addresses and credentials) and never belongs to a token with scope *Read* or *Roll out*, even if the role has it. `api_get` on `/api/notifications/problems` therefore answers `API_TOKEN_SCOPE_FORBIDDEN`, not `PERMISSION_MISSING`. You see the open alarms in the [wallboard](#wallboard-since-146) and on the dashboard of the interface. Only a token with scope *Admin* of an account that holds `notifications.read` can read them; for a recipe that should only read, that is not advisable, because an admin token may do elsewhere everything your account may do. The tool `fleet_overview` shows **no alarms**, only pending actions.

**Step 2: connect the client.** The endpoint is `POST https://<opnexus>/api/mcp` (streamable HTTP, plain JSON replies, no event stream; protocol versions 2025-06-18, 2025-03-26 and 2024-11-05). With Claude Code:

```
claude mcp add --transport http opnexus https://opnexus.example/api/mcp \
  --header "Authorization: Bearer opx_…"
```

The client has to trust the certificate of OPNexus: import the root CA as described under [Network access and TLS](#network-access-and-tls) (for a client built on Node.js the variable NODE_EXTRA_CA_CERTS can point to the downloaded `opnexus-root-ca.crt`; the download is `https://opnexus.example/opnexus-ca.crt`, saved under that name). The client usually keeps the token in plain text in its configuration, and some clients show it unmasked when they list the servers (Claude Code: `claude mcp get`). Keep it short-lived; after the review remove the server from the client (Claude Code: `claude mcp remove opnexus`) and revoke the token in OPNexus. If the client only says "Failed to connect" without a reason, the CA is almost always missing. If the assistant runs without an interface (in a script), allow the tools of this server in advance, otherwise the call waits silently for a confirmation that never comes (Claude Code: `claude -p … --allowedTools mcp__opnexus`). A quick check without an assistant, which lists the ten tools:

```bash
curl --cacert opnexus-root-ca.crt -s https://opnexus.example/api/mcp \
  -H "Authorization: Bearer opx_…" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

**Step 3: ask.** Questions that work well, each with the tool the assistant should reach for. Name the tool or the path if the assistant does not find it itself.

| You want | Ask |
|---|---|
| Understand cleanup candidates | "List my firewalls. For *fw-berlin* call `rule_cleanup_candidates` with `unused_days` 90 and explain every candidate: why it is listed, how certain OPNexus is, and what I should check before removing it. Leave out everything with certainty *unknown*." |
| Find the rule behind a connection | "Which rule decides a TCP connection from 192.0.2.10 to 198.51.100.20, port 443? Use `rule_match` on all firewalls and give me verdict, deciding rule and certainty per firewall." |
| Prioritise the security check | "Read `/api/compliance` with `api_get`, then `/api/hosts/<id>/compliance` for the firewalls with the lowest score. Sort the findings by what I should fix first and say why." |
| Summarise changes | "Use `change_report` since last Monday. Summarise by firewall who changed what, and point out everything that failed or was not confirmed." |
| Find where something is used | "Use `search` for *vpn-guests* and tell me which rules, aliases and NAT entries mention it." |
| Compare plugins per firewall | "Read the path `/api/plugins/fleet` with `api_get` (installed plugins per firewall and the differences in the HA pair) and `/api/ids/fleet` (IDS/IPS state). Which firewall has a plugin its partner lacks, and which one did not answer?" |
| Find differences in an HA pair | "Read the path `/api/network/drift` with `api_get`: which differences in the network configuration are there between the nodes of each cluster? Then use `carp_events`. The field `version` of a firewall is a token for saving and says nothing about the configuration." |
| Spot trouble in a cluster | "Use `carp_events`: which firewalls changed their CARP role in the last 30 days, and is there a pattern?" |

**What the recipe does not answer: open alarms.** "Which alarms are open?" does not work with a token with scope *Read* (reason and error code in step 1). Ask the assistant for what it can read (`fleet_overview`: pending actions, `carp_events`) and look at the wallboard for the alarms. If it reads `/api/openapi.json`, the answer is cut at 60,000 characters: name the paths from the table instead.

**Reading the answers.** The assistant explains; it does not prove. Keep to the **certainty** OPNexus attaches to a finding (*certain*, *probable*, *unknown*, see [Rule analysis](#rule-analysis); the tools call the first one `sure`): do not rely on an answer that sounds sure about something OPNexus marks *unknown*. Look at the rule in OPNexus (**Policy › Analysis**) before you act, and make the change the normal way, with preview, confirmation and the way back (for a cleanup: the *Cleanup* tab under [Rule analysis](#rule-analysis), which disables first, asks for confirmation and reverts by itself).

**What the assistant cannot read.** Everything MCP refuses: configuration files and their comparison, the lease table, the DHCP overview, CSV exports, the address search, local data of the resolver, the blocklist addresses, tokens and sign-in data (the full list is above). It cannot start a check, a roll-out or a cleanup: all tools are read calls.

**Privacy: what goes to the AI provider.** Every answer of a tool becomes part of the conversation with your AI provider. That includes, depending on the questions: names and management addresses of your firewalls, rule descriptions, source and destination addresses, ports and alias names, interface names, the findings of the security check, and from the audit trail the account names and comments. It does not include passwords, API keys and secrets of the firewalls, configuration files or MAC addresses and device names from DHCP. Internal IP addresses and host names do leave your network. To keep this small:

- Use the restricted account of step 1 and leave out the permissions the review does not need (above all `audit.read` if account names should stay in).
- Keep the token short-lived and revoke it afterwards.
- Ask narrow questions (one firewall with `host_id`, a period with `since`), not "read everything".
- Check the terms of your provider for how it stores and uses conversations, and consider an assistant that runs on your own hardware if internal addresses must never leave the company.
- Whoever has read the answers keeps them in their conversation history; delete conversations as your policy requires.

*Checked:* the steps above were played through against a running test instance (role, account, read token, `tools/list`, all ten tools, block lists and rights). Not yet verified: a run with a real AI assistant; the wording of the example questions is a suggestion, not a tested script.

---

## Operating OPNexus

### Data and volumes

| Volume | Content |
| --- | --- |
| `postgres_data` | the database (hosts, rules, history, audit, users) |
| `postgres_backups` | automatic and manual database backups |
| `secrets` | API secrets of the firewalls |
| `backups` | configuration backups of the firewalls (XML) |
| `ipsec_psk_secrets`, `openvpn_key_secrets`, `wireguard_key_secrets` | VPN keys |
| `cert_key_secrets`, `acme_secrets` | private certificate keys, ACME account data |
| `totp_secrets`, `notification_secrets` | two-factor secrets, webhook/SMTP credentials |
| `caddy_data`, `caddy_config` | key of the internal CA and proxy configuration |
| `updater_state` | token of the updater (only with an active updater) |

### Noticing an OPNexus outage (heartbeat)

If OPNexus fails, every alarm it would send falls silent too. An external monitor helps against this: enter
under **Settings › Channels › External monitoring and mail** the ping address of such a
service (healthchecks.io or self-hosted, a push monitor in Uptime Kuma, an ntfy topic). OPNexus calls
it with `GET` after **every successful check cycle** of the notifications, so about once a minute.
If the call stops, OPNexus has failed or can no longer reach its database; the monitor then raises the alarm. Set
its grace period to a multiple of the check interval (e.g. 5 minutes).

Only `https://` is allowed; local addresses, link-local and metadata services are excluded, as with the notifications.
The address usually contains a secret key: after saving it is no longer displayed
and never logged. Alternatively use `HEARTBEAT_URL` in the `.env` (which then takes precedence).

**Disk of the OPNexus server.** If the disk that OPNexus runs on fills up, the database stops and with it
every alarm. The alarm "Disk of the OPNexus server almost full" (Settings › Events, on by default,
from 90 %) warns beforehand; the metric `opnexus_server_disk_used_percent` shows the fill level. It measures the
file system of the Docker volumes (in a standard installation the same disk as the database).

### Several backends on one database

The background services (reverting unconfirmed changes, notifications, log fetching, measurements, scheduled
maintenance and rollouts, security posture, audit export, scheduled backups, rule history) always run in only
**one** backend process, the *leader*. It holds a lock in the database for this. A second backend on the
same database (for example during a migration or later as a reserve) answers the API normally but waits with the
background services in *standby*. If the leader fails or loses its connection to the database,
it stops its services immediately; a waiting backend takes over within half a minute. On a database that
is currently a replica, a leader never starts.

Which role a backend has is shown by `GET /api/health` (`"role": "leader"`, `"standby"`, `"takeover"`, `"replica"`)
and the metric `opnexus_leader`. For a single installation nothing changes: its only backend is the
leader; the background services start after boot with a delay of about 12 seconds.

### Backup and restore

#### Automatic

the service `postgres-backup` writes a dump to `postgres_backups` on startup and then every
24 hours and keeps 14 days. In addition a dump is created before every schema migration (the last 5 are kept).
#### Manual

`./opnexus backup` immediately writes `manual-<time>.dump`.

#### Full backup (recommended)

the dump alone is not enough to rebuild an OPNexus server,
because the secrets live in separate volumes. `./opnexus backup --full [FILE]` packs the database
and all secret volumes (firewall credentials, two-factor, VPN and certificate keys,
configuration backups) into **one file encrypted with a passphrase** (`.opxfull`). The passphrase
is asked for (or `OPNEXUS_BACKUP_PASSPHRASE`). On a fresh installation (same or
newer version) `./opnexus restore FILE` restores everything: it checks the file, asks for confirmation, stops the
services, creates a safety copy of the current state, restores database and volumes and
restarts. Not included: log collection and measurements. Keep file and passphrase apart from the server.

With `--with-env` and `--with-ca` the full backup also includes the `.env` and the proxy's internal CA
(`caddy_data`); `./opnexus restore FILE --with-env --with-ca` restores them. From the `.env` the
restore takes everything **except** the database credentials, the version and the addresses of the target server (`POSTGRES_*`,
`OPNEXUS_VERSION`, `OPNEXUS_IMAGE_REPO`, `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI`, `FRONTEND_ORIGIN`, `*_BIND_ADDRESS`,
`OPNEXUS_GUI_SITES`); it shows the adopted names and asks. The saved file then lies completely
next to it as `.env.from-backup`, the previous one as `.env.before-restore`. With the CA, browsers that already
trust it also trust the new server. `./opnexus status` shows when the last full backup was made.

#### Unattended full backup (cron)

`backup --full` runs without questions when the passphrase is in `OPNEXUS_BACKUP_PASSPHRASE`. Keep the passphrase (at least 12 characters) in a
file only root can read, and keep a second copy away from the server. The example uses `/opt/opnexus` as the installation directory:

```bash
install -d -m 700 /var/backups/opnexus
install -m 600 /dev/null /root/.opnexus-backup-passphrase   # then write the passphrase into this file
```

`/etc/cron.d/opnexus-backup` (every night at 02:30, files older than 14 days are removed):

```
30 2 * * * root OPNEXUS_BACKUP_PASSPHRASE="$(cat /root/.opnexus-backup-passphrase)" /opt/opnexus/opnexus backup --full /var/backups/opnexus/full-$(date -u +\%Y\%m\%d).opxfull --with-env --with-ca >> /var/log/opnexus-backup.log 2>&1
50 2 * * * root find /var/backups/opnexus -name 'full-*.opxfull' -mtime +14 -delete
```

The command never overwrites an existing file, and the backend has to be running. A backup on the same server does not help when the server is
lost: copy the files elsewhere, and check the log or `./opnexus status` from time to time. With HA, set this up on the primary.

#### What is not in the dump

- The tables of **log collection** and **system load** (schema only).
  After a restore they are empty and fill from the firewalls.
  Nightly dumps (`opnexus-<time>.dump`) written before 1.48 do not even hold the definition of these two tables.
  Since 1.48 the backend creates a missing one, empty, when it starts, so restoring such a dump needs no extra step.
  An older version cannot do that: restore those dumps into 1.48 or newer. If you keep your own compose file
  (customised file, Portainer stack), replace both `--exclude-table=` in the service `postgres-backup` with
  `--exclude-table-data=`.
- **Secrets** (API secrets, VPN and certificate keys, two-factor): they
  live in the separate volumes. For a complete backup use `./opnexus backup --full` (see above).

**Restoring** into an **empty** database (not with `--clean` into an
existing one):

```bash
docker compose exec postgres-backup ls /backups                    # list dumps
docker compose cp postgres-backup:/backups/<file>.dump /tmp/restore.dump
docker compose cp /tmp/restore.dump postgres:/tmp/restore.dump
docker compose stop backend frontend
docker compose exec -e PGPASSWORD=<PASSWORD> postgres \
  psql -U opnexus -d postgres -c "DROP DATABASE opnexus" -c "CREATE DATABASE opnexus OWNER opnexus"
docker compose exec -e PGPASSWORD=<PASSWORD> postgres \
  pg_restore -h localhost -U opnexus -d opnexus /tmp/restore.dump
docker compose up -d backend frontend
```

A dump can only be restored into a Postgres of the same major version
(currently 16). If you roll back after an update, it is best to use `./opnexus rollback`.

### Migration and emergency (cold standby)

If the OPNexus server fails, the firewalls keep running unchanged; only management, alarms and scheduled
maintenance stand still. For this case you keep a **cold standby**: a full backup with `.env` and CA and
a second server on which OPNexus can be installed.

#### Emergency (the old server is gone)

set up a new server following [Installation from the release bundle](#installation-from-the-release-bundle)
with the same or a newer version, then `./opnexus restore FILE --with-env --with-ca`. Afterwards point the address
(virtual IP, DNS name) to the new server. Unconfirmed changes whose window
expired during the outage are reverted by the new server immediately: when in doubt, the old state applies.

#### Planned migration (both servers running)

on the old server

```bash
./opnexus migrate-host root@new-server            # --dir PATH if OPNexus is located elsewhere there
```

Prerequisites: SSH key login to the target, OPNexus installed and started there (same or newer
version). The tool checks the target, stops the old server (no changes from then on), creates a
full backup with `.env` and CA (random passphrase that only travels over the SSH connection), restores it on the target,
compares the number of firewalls and reports the duration.

In the lab a migration with three firewalls took
**90 seconds** from the pre-check to a healthy target; the way back to the old server a good 30 seconds. The old server stays stopped, not deleted: going back works with `docker compose stop` on the
target and `docker compose up -d` on the old server.

#### To check afterwards

- Firewalls that open their API only to certain senders must allow the address of the new server.
- With the [management overlay](#firewalls-behind-nat-management-tunnel) firewalls dial in through a public
  address; it must point to the new server (the keys come with the backup).
- Open windows of the firewall interface through OPNexus break off and are reopened.

### High availability (warm standby)

> [!NOTE]
> This page is about making **OPNexus itself** fail-safe. For pairs of **firewalls** (CARP) see [HA clusters and CARP](#ha-clusters-and-carp).

For a switchover in minutes instead of hours you run **two nodes**: the **primary** (database writable, full
stack, holds the shared address, the **VIP**) and the **standby** (database as a streaming replica, only `postgres` and
`backend` run). The database is replicated over TLS and also contains the logs. Switching happens **only by hand** on the
standby (`opnexus ha promote`); there is deliberately no automatic failover, because two nodes without a third witness cannot
tell an outage from a network partition, and two primaries with access to the same firewalls do more
harm than a failed OPNexus (the firewalls keep running unchanged without OPNexus).

#### Prerequisites

two Linux servers in the same network (L2), on both OPNexus of the **same version** from the release bundle,
SSH key login from the primary to the standby (as root), `openssl`, NTP on both, a free address as VIP (`ha init` checks that nobody uses it). On the
standby enough space for the database (database plus reserve; the server's disk warning applies on both nodes). Run the connection between the two
nodes in a network that no other device can join.
The HA commands run on the host, not in the updater container (VIP and cron need the host).

#### Setting up without SSH (recommended, since 1.37)

on the **standby** run `./opnexus ha prepare`. This switches on the updater and the HA gate
(port 8445) and prints a **pairing code**, valid for 30 minutes and single use. On the **primary**:

```bash
./opnexus ha init --code 'OPNX1-…' --vip 192.168.2.22/24     # --node a --peer-node b --node-ip --vip-dev --yes
```

The command checks beforehand version, release mode, space on the partner, whether the VIP is free and whether the partner's proxy answers, then pairs both nodes (the
partner's certificate must match the pin in the code before anything is sent) and sets up the pair. Prerequisites: same version on both nodes, NTP,
port 8445 open between the nodes (access lists), `openssl` on the primary (for the replication certificate).

SSH keys, root access between the nodes and the cron are no longer needed:
fencing, takeover, resync, sync and update run through fixed verbs of the agent, the secrets sync and the VIP follow-up through its timer.
The gate listens only on the node's address (line `HA_GATE_BIND` in the `.env`, set by the tool) and runs without root. It forwards only the paths for pairing and the partner verbs to the updater; everything else answers 404, without the secret 401.

The updater thus has more tasks than
updating and is still reachable only from the Compose network (backend) and through the gate (partner). If setup fails after pairing, a new code is enough
(`ha prepare` on the standby); the half-finished pairing is discarded.

#### Setting up and operating in the interface (since 1.37)

Settings › High availability. On the future standby first log in and choose "Prepare this server as the standby": the card shows the pairing code
(30 minutes, single use). On the future primary "Set up HA": paste the code, enter the shared address (VIP) with the prefix length (name, address and interface of the node are suggested and can be adjusted under "change"),
"Check requirements" (changes nothing: version, space, VIP free, partner reachable), then "Set up now" (the page shows the log; the backend restarts in the process, the dialog stays open).

With a pair the card offers
**Sync now**, **Rebuild standby** (after a switch or if the standby is behind), **Switch to the partner** (planned, without data loss) and **Dissolve HA** (the partner is emptied and afterwards is an empty
single installation with setup assistant). Every action asks for the logged-in administrator's password. If the card shows "Agent not reachable", the updater container is not running (profile `updater`). Notification
"HA agent not responding": this node's agent has been silent for over 5 minutes (check the updater container).

#### Switching an existing SSH pair to the agent

bring both nodes to the same version with agent (`./opnexus ha update`), then on one node `./opnexus ha migrate-agent` (port 8445 open between the nodes). The command uses SSH one last time,
pairs both gates, checks them with a ping and only then removes the cron of both nodes; if anything fails, the SSH pairing stays in place. Roles, epoch and data do not change.

#### Setting up via SSH (older variant, stays for at most two minor versions)

on the future primary; the standby is overwritten in the process:

```bash
./opnexus ha init root@192.168.1.21 --vip 192.168.1.22/24     # --node-ip, --peer-ip, --vip-dev, --peer-dir, --node, --peer-node
```

`ha init` creates a cluster CA and a server certificate for the database (SAN: both nodes and the VIP), sets up on the
primary the replication role, `pg_hba.conf`, the replication slot and the cap for retained WAL (`max_slot_wal_keep_size`
= 4 GB), publishes the database port on the LAN address (file `docker-compose.ha.yml`, a short restart of the
database), creates a shared SSH key for both directions, builds the standby from a base backup, sets the VIP and
sets up the cron (`/etc/cron.d/opnexus-ha`: sync every 5 minutes, VIP after a reboot). `OPNEXUS_SITES` and
`FRONTEND_ORIGIN` then contain the VIP; the proxy CA is the same on both nodes, so browsers trust both.

#### Where the state lives

`.opnexus-ha/state` in the installation directory (role, node, addresses, VIP, replication password; readable by root only). Only the tool maintains this
file; you never have to touch the `.env` for it. The `.env` contains only `COMPOSE_FILE` (so that a `docker compose up -d` run by hand does not remove the
database port) and a derived line `HA_ROLE`, which older tools need; if they differ, the file wins. Pairs from earlier versions are migrated automatically on the
first HA command. The file does not belong in backups or migrations (`migrate-host`): a restored server is not a pair node.

#### Operation

- `./opnexus ha status` shows both nodes: role, epoch, version, replication lag, slot fill level, age of the last
  secrets sync, clock offset and whether the secret file exists for every firewall and every two-factor account.
- `./opnexus ha sync` (on the primary, otherwise from cron) transfers the secrets (they are not in the database), the overlay,
  new configuration backups of the firewalls, the proxy CA and a fixed list of shared `.env` settings (login, cookie, update check, certificate check; ports, addresses, registry and profiles stay per node). The
  secrets are therefore up to 5 minutes old; `ha promote` first checks that a file exists for everything in the database.
- **One-click updates in the web interface are blocked** as long as HA is set up, and so is `opnexus update`. Updating is done with
  `./opnexus ha update [VERSION]` on the primary: first the standby (pull images, verify signature, restart backend; it never
  migrates), then the primary as usual (backup, migration, which flows to the standby via replication), finally the check that
  both nodes have the same version and revision and the standby is streaming. An automatic rollback on the primary restores a dump;
  the standby follows by itself, the log history is empty on both afterwards.

#### Taking over in the browser (standby)

the full stack runs on the standby. Whoever opens its address (not the VIP) lands on **/standby**. There a local
administrator logs in (password and, if set up, the authenticator app code; recovery codes do not work on the standby; the login is valid for 15 minutes). The page shows the state
of the pair and the button "Take over now".

If the partner's agent is reachable, the partner is stopped first (like `ha promote`). If the pair still runs over SSH (without agent pairing), the page cannot stop the partner and does not offer takeover: then `./opnexus ha promote` in the terminal or beforehand `./opnexus ha migrate-agent`. If the partner does not answer at all, the page requires the
typed sentence **alter Primaer ist aus** ("old primary is off"); the prerequisite is that it is really switched off.

If it still answers as leader (only the connection to its agent is missing), the page refuses the
takeover. After about a minute this node is the primary; who took over appears in the audit log. The terminal (`./opnexus ha promote`) remains the equivalent way back, even if no
local administrator account with a synchronised second factor exists (pure SSO accounts cannot log in on the standby).

#### VIP and old primary

the agent follows up the VIP every minute. It belongs to the primary only as long as its backend is not blocked by the partner watchdog (`fenced`) and the partner does not answer as
leader with a **higher epoch**; an old primary after `promote --force` therefore releases it by itself as soon as the new one is reachable. A single failed query does not count as
"no leader" (it is asked twice). `ha sync` synchronises the overlay and GUI profile (`COMPOSE_PROFILES`) together with `GUI_PORTS`/`OVERLAY_PORT` to the partner, so that after a switch `wg-hub` and
`gui-gateway` run there; `updater` and `ha` remain the business of the respective node.

#### Switching (the primary has failed or is to be serviced)

on the standby

```bash
./opnexus ha promote
```

The tool checks replication state and secrets, **first stops the old primary** (fencing: stop all services, release the VIP,
`HA_ROLE=fenced`), promotes the database, increases the **epoch**, restarts the backend and the other services and
sets the VIP. If the old primary is not reachable, it aborts: then switch it off safely (power, hypervisor), verify that it is
off, and call `./opnexus ha promote --force` (requires the typed confirmation "alter Primaer ist aus" / "old primary is off").

In the lab
the VIP was reachable again after about 12 seconds, the background services (alarms, scheduled maintenance) run after about half a minute.
**The old primary** is brought back as the new standby with `./opnexus ha resync` (run there); there is no need to switch back.
After a forced switch (`--force`) `HA_ROLE=primary` is still set there; then `./opnexus ha resync --from-peer` applies.

It runs only if the
partner has a higher epoch, i.e. demonstrably took over later, and otherwise leaves everything untouched. `ha promote --force` refuses as long as the
partner still answers as leader at its address (SSH alone is then merely disturbed): switch it off safely first.

#### Alarms and metrics

the leader checks five things (a switch under Settings › Events, on by default): standby
has not been streaming for 5 minutes, replication lag over 64 MB or 60 s, replication slot retains more than 50 % of the cap or
is missing/lost ("Rebuild standby"), last secrets sync older than an hour, partner runs as a second primary
(split brain). On the dashboard they appear among the health problems. For Prometheus there are `opnexus_ha_role`, `opnexus_ha_epoch`,
`opnexus_ha_replication_lag_bytes`, `opnexus_ha_slot_retained_bytes`, `opnexus_ha_sync_age_seconds` and `opnexus_ha_split_brain` (even a
fenced node answers the scrape). Settings › High availability shows the card "High availability" with the state of the pair.

#### Protection against two primaries

every backend asks the partner (`https://PARTNER/api/health`, with its port for a different `PROXY_HTTPS_PORT`; `ha init` checks the address beforehand) for role and epoch before it starts the
background services, and then every 30 seconds. If the partner reports `leader` with the same or a higher epoch, this
node runs in the state `fenced` without background services and reports `split_brain`, and it rejects all modifying API calls with 503 (reading and logging in continue); an unreachable partner is no objection
(stopping it is the job of fencing). After a restart a primary does not set the VIP as long as the partner is leader.

#### Running work during a switch

unconfirmed changes with an expired window are reverted by the new primary. Overdue
rollout steps are **postponed** in the 10 minutes after a switch instead of being discarded as "not started". Scheduled
maintenance that was in the middle of starting at the time of the outage is closed by the new primary after 15 minutes as "interrupted" (the operation stays
blocked until someone has checked the firewall; a rollout pauses).

> [!NOTE]
> **Limits:** IPv4, one network (L2) with a shared VIP, exactly two nodes. Replication is asynchronous: the last seconds before an
> outage may be missing (drift detection finds deviations on the firewalls). If the standby is down longer than the
> retained WAL lasts (cap 4 GB, about 12 hours on average), it loses its slot; the primary keeps running, and
> `ha resync` rebuilds the standby. Firewalls that open their API only to certain senders must allow both node addresses.

### Updating OPNexus

An update replaces only the code; the data stays in the volume, the configuration in
the `.env`.

**With `opnexus`** (a single Bash file, needs only Docker; in the directory with
`docker-compose.yml` and `.env`, or set `OPNEXUS_DIR=…`):

| Command | Effect |
| --- | --- |
| `opnexus status` | version, database revision, state of the containers |
| `opnexus update [VERSION]` | pulls the new images **before** anything is touched, switches, waits until everything is "healthy", otherwise automatic rollback |
| `opnexus rollback` | restores the version and, if the update migrated the database, the database from the backup before the update |
| `opnexus backup` | immediate database backup |
| `opnexus password [USER]` | set and display a new random password |

`status`, `update` and `rollback` need release images (`OPNEXUS_IMAGE_REPO`
set); `backup` and `password` work in any installation.

The output language of the tool follows `OPNEXUS_LANG` (`de` or `en`), otherwise your locale (`LC_ALL`, `LANG`):
German with a German locale, English otherwise.

`OPNEXUS_VERSION` in the `.env` is the **track**: `1.16.0` pins exactly, `1.16` follows
patch releases, `1` follows all 1.x. Without an argument `opnexus update` fetches the newest
version of the track, with an argument the track is switched. After a rollback the
version is pinned to the old state.

#### The Compose file comes along (since 1.34)

`opnexus update` also adopts the `docker-compose.yml` of the target release
so that new service settings arrive. It comes from the signed updater image (only with `cosign` and
`cosign.pub`, like the CLI itself). The previous file stays as `docker-compose.yml.bak-<version>`, a
rollback puts it back. If you have **customised the file yourself** (it differs from the one last adopted), it stays
unchanged; the new version then lies next to it as `docker-compose.yml.new`. Your own customisations therefore belong
in a `docker-compose.override.yml` in the same directory: Compose reads it automatically, and updates can
keep replacing the main file. On the first update with this function no checksum is known yet; then
it is replaced and `diff docker-compose.yml.bak-<version> docker-compose.yml` shows what changed.
`OPNEXUS_NO_COMPOSE_REFRESH=1` switches the adoption off.

**Rollback with database restore** means: everything is back to the state before
the update, whatever was written afterwards is gone, and log history and
measurements are empty. Beforehand the tool creates a safety copy of the current
state (`pre-rollback-….dump`), checks that the backup is readable and restores
the copy on an error. If the update did not change the database,
nothing is restored. `OPNEXUS_UPDATE_TIMEOUT` (seconds, default
240) extends the waiting time for long migrations, `OPNEXUS_NO_AUTO_ROLLBACK=1`
switches off the automatic rollback.

#### Changing the registry (by hand only)

Existing installations stay with the registry that is in their `.env`
(`OPNEXUS_IMAGE_REPO`); neither `opnexus update` nor a rollback, a restore or a bundle ever changes it.
Whoever wants to switch from `git.opnexus.dev/opnexus` to `ghcr.io/opnexus-dev` (or back) does so separately from a
version update and first verifies the signature of the running version in the new registry:

```bash
opnexus status                                                  # note the running version
cosign verify --key cosign.pub --insecure-ignore-tlog=true \
  ghcr.io/opnexus-dev/opnexus-backend:<running version>         # same digest as in the old registry
sed -i 's|^OPNEXUS_IMAGE_REPO=.*|OPNEXUS_IMAGE_REPO=ghcr.io/opnexus-dev|' .env
docker compose pull && docker compose up -d --no-build         # same images; Compose may recreate backend, frontend and proxy (short interruption)
```

A rollback starts the previous version with `docker compose up --no-build`; if its image is missing locally, Compose pulls it from
the registry in the `.env`. After a switch the previous version must therefore be there too; check this with the same
`cosign verify` for the previous version before you switch. If a tag is missing, an update aborts with "Pull failed —
nothing was changed", a rollback would fail.

**Installations built from source** are updated with
`git pull && docker compose up -d --build`.

**Schema migrations** run when the backend starts: if the database is behind the
code version, a dump is created **first**; if it fails, no migration happens and
the start aborts with a clear message. Then the migration runs in one
transaction, an error rolls everything back. If a **newer** version has already migrated the
database, older code does not start (start the newer version
or restore a backup). There is no schema downgrade, the way back is
the backup. Installations up to 1.8.x go to 1.9.x first.

**Updating to 1.44** adds three small tables by itself (migrations 0044 to 0046): the stored copy of the DNS and DHCP inventory (`network_inventory`), the state of the cluster comparison (`network_drift_seen`: names and times, never values) and the numbers of the pool and DNS sampler (`naming_samples`: numbers only, never a lease). All three are purely additive and are filled by the background jobs after the first start. Two things can surprise you right after the update: *Network › Compare* and the alert "Network deviation in the cluster" watch more categories on HA pairs (DHCP ranges, DNS forwards, the DHCP service, Kea HA), so an old difference can raise an alert for the first time, and the new permission `hosts.leases` is not given to your custom roles automatically.

**Updating to 1.45** needs no migration and no new permission. The alarm *Kea HA: partner not reachable* is on by default and acts only on a firewall of a cluster where Kea HA is switched on (and only with the right to read the Kea log); the register of routes under the approval duty has one entry more (*Copy configuration to partner now*, 41 in all); and an API user with narrow rights needs `page-diagnostics-logs-kea` for the state of the Kea pair (see [API permissions](API-RECHTE.md)).

### Notice about new versions

Optionally OPNexus shows administrators a notice at the top when a newer version
has been published. It is switched on under **Settings › OPNexus update**
(switch "Enable version check", feed address `https://updates.opnexus.dev/latest.json`)
— no change to the `.env` is needed. Whoever wants to fix the check centrally can
instead write `UPDATE_CHECK_URL=https://updates.opnexus.dev/latest.json` into the `.env`;
then the switch in the web interface is locked.

By default it is **off**, and OPNexus makes no outgoing request. When switched on,
at most every 12 hours (`UPDATE_CHECK_INTERVAL_HOURS`) a single `GET` goes out with
the user agent `OPNexus/<version>`, without instance or user data. A
unreachable feed stays unobtrusive; pre-releases are never suggested. The
notice installs nothing.

### One-click updates (optional)

Instead of `opnexus update`, an admin can under **Settings › OPNexus update**
view version and release notes, update, follow progress and, if needed,
reset to the previous version. A failed update rolls back automatically.

This is **deliberately off** and must be enabled because it needs Docker access:

```bash
./opnexus updater enable
```

This writes `COMPOSE_PROFILES=updater` into the `.env`, pulls the updater image
and starts the container. Under **rootless Docker** it additionally detects the
socket path and stores it as `DOCKER_HOST_SOCKET` in the `.env` — a value already
there takes precedence and is never overwritten. By hand it still works with
`COMPOSE_PROFILES=updater` in the `.env` and
`docker compose pull && docker compose up -d --no-build`; it is switched off
with `./opnexus updater disable`.

You switch on the version check (feed) in the web interface for this, see above.

#### Security model

- The **updater** is the only container with the Docker socket, which is equivalent to
  root privileges on the host. That is why it is optional and small.
  The backend never gets the socket.
- It has no published port and is reachable only from the Compose network with a
  self-generated token.
- It can only "update to X.Y.Z", "roll back" and "status", no
  arbitrary command. The target version must be a stable, newer version with the same
  major version and the one that the release feed reports as the newest stable.
- Only admin requests are passed on, and each appears in the audit log (type
  "OPNexus system").
- **Major version jumps** (1.x → 2.0) deliberately cannot be triggered by click:
  read the release notes, then `opnexus update 2.0.0`.

Prerequisites: release images and an active release feed. An update switches the
images, **not** the Compose file; if a version needs new Compose entries,
the release notes say so.

#### What the risk really is, and how to reduce it

- Whoever takes over the updater container has **root on the Docker host**. That is not a weakness that can be filtered away: an update has to be able
  to create containers with their own mounts, and that alone is root-equivalent. A filter in front of the Docker socket (a "socket proxy") would not change
  that and is therefore not offered.
- The updater is kept as small as possible instead: no published port, only its own token, only admin requests, only the fixed operations above, and the
  container settings `no-new-privileges` and a process limit (`docker-compose.yml`). Foreign requests reach it only through the backend.
- **Leave it out:** the updater is off by default. Without it you update with `./opnexus update` from the console (same checks, same signature
  verification, same way back). Whoever does not want to hand the Docker socket on to this machine stays with that; `./opnexus updater disable` takes it away again.
- **Better: rootless Docker.** If Docker runs without root rights (socket at `/run/user/<UID>/docker.sock`, detected by `./opnexus updater enable`
  and stored as `DOCKER_HOST_SOCKET`), "root in the updater" is only the restricted user that runs Docker, not the host. This is the mode with the smallest
  damage should the updater ever be abused.

### Database names

New installations create database and user as `opnexus` (the names are set by
`POSTGRES_DB` and `POSTGRES_USER`, only on the very first start of an empty volume).
An **older** installation with different names enters them unchanged in the `.env`,
then everything runs as before (check with
`docker compose exec postgres psql -U <user> -l`). Renaming: stop the services except
`postgres`, run `ALTER DATABASE <old> RENAME TO
opnexus;` and `ALTER ROLE <old> RENAME TO opnexus;` via `psql -U <user> -d postgres`, set or remove `POSTGRES_DB` and
`POSTGRES_USER` to `opnexus` and restart. Back up beforehand with
`opnexus backup`.

### Second instance on the same machine

Put the Compose file in its own directory, with its own `.env`. An own project
name is important (`COMPOSE_PROJECT_NAME=opnexus2`): the Compose file fixes the project name to `opnexus`, and
without an own name the second folder shares containers and volumes with the first. In addition: a different `POSTGRES_PASSWORD` and `ADMIN_PASSWORD`,
different `PROXY_HTTPS_PORT` (e.g. 8443), `PROXY_HTTP_PORT`, `BACKEND_PORT`,
`FRONTEND_PORT` and a matching `FRONTEND_ORIGIN`. Browsers do not separate cookies by
port: open two instances under the same IP in separate profiles or windows.

### Uninstalling

Removing OPNexus changes nothing on your firewalls: rules, aliases, NAT, VPN and everything else you rolled out stay there and keep working, and you
manage them in OPNsense again.

1. Confirm open rollouts or let them roll back, while OPNexus is still running.
2. If you want to keep the data: `./opnexus backup --full` and copy the file elsewhere.
3. Only with a high-availability pair: `./opnexus ha dissolve` on the primary.
4. In the installation directory, remove containers, volumes and images. **This deletes the database, all stored credentials, keys and configuration backups:**

```bash
docker compose --profile updater --profile overlay --profile gui --profile ha down -v --rmi all --remove-orphans
```

5. Delete the installation directory (the `.env` in it holds the database password) and the downloaded archive.
6. On each firewall: delete the API user or API key you created for OPNexus (**System › Access › Users**). If the firewall was behind NAT, also remove
   the WireGuard peer and instance of the management tunnel. Check other things you set up through OPNexus, such as cron jobs or log targets.
7. If you imported the OPNexus certificate authority into browsers or operating systems, remove it there.

### Disk space

A full disk makes Postgres crash, and then OPNexus stops working. Keep an eye on the space on the server and know what grows:

| What | Where | Bounded by |
|---|---|---|
| Collected firewall logs | Database | Retention and limit under Settings › Log intake (see [Logs](#logs)) |
| Resource samples (CPU, memory, disk per host) | Database | *Keep resource samples* (30 days by default) and *Keep every sample* (7 days) under Operation › Sampling and retention, see below |
| Nightly dump of OPNexus's own database | Docker volume `postgres_backups` | Dumps older than 14 days are deleted automatically; the log and sample tables are not part of the dump |
| Firewall configuration backups | Docker volume `backups` | The newest backups per firewall are kept (30 by default, see [Configuration backups](#configuration-backups-of-the-firewalls)) |
| Container logs | Docker | Each container keeps at most 3 files of 10 MB |
| Old images and build caches | Docker | Not bounded: clean up from time to time with `docker image prune` and `docker builder prune` |

**Thinning of resource samples (since 1.48).** OPNexus keeps every sample for 7 days (*Keep every sample*); after that one per firewall and 15 minutes
stays (the first of the quarter hour, a measured value, not an average) until the retention ends. Short peaks are no longer visible in that older
part. The charts of the web interface (24 hours) and the alarms are not affected; `GET /api/hosts/{id}/resource-samples` over a long period is.
**The update thins nothing that was already stored:** only samples taken by the new version; the older ones leave with the retention as before. With
50 firewalls and the defaults this settles at about 0.8 GB instead of 2.6 GB (estimate from the load test). *Sampling and retention* shows what the
samples take and what the saved settings lead to. Postgres does not hand deleted space back to the file system, it reuses it.

If the disk is already full, free up space first (the Docker clean-up commands above are the safest start), then lower the log retention and limit and start
the stack again. See also [Troubleshooting](#troubleshooting).

### Versioning

OPNexus uses [Semantic Versioning](https://semver.org/) (`MAJOR.MINOR.PATCH`): a patch release fixes bugs, a minor release adds features and stays
compatible, a major release may break compatibility. Every minor version has a codename, and a patch release keeps it. Up to 1.38 the names were birds of
prey; from 1.39 on they are cities in alphabetical order (Amsterdam, Berlin, Copenhagen, Dublin, …). The running version is in the footer, in the settings and on
the About page; all changes are in the [changelog](../CHANGELOG.md). Which versions an installation follows is set by `OPNEXUS_VERSION` (see [Updating OPNexus](#updating-opnexus)).

---

## Security

- **Encryption:** HTTPS through the proxy; backend and frontend listen only
  locally. Cookie `Secure`/`HttpOnly`/`SameSite=Lax`. The backend rejects write
  requests whose `Origin`/`Referer` is not the same host or listed in `FRONTEND_ORIGIN`.
- **Headers:** HSTS, `Content-Security-Policy` (own origin only),
  `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`;
  `Server` and `X-Powered-By` removed; API responses `no-store`.
- **Firewall connections:** HTTPS only, certificate pinnable, secrets
  only as files.
- **Passwords:** Argon2id; login lockout; changing the password ends all sessions. Optional: [sign-out when idle](#login) and a [required second factor](#two-factor-login).
- **Secrets outside the database:** API secrets, VPN keys,
  certificate keys, ACME account data, two-factor, webhook/SMTP credentials.
  Plain-text secrets never appear in history or audit log.
- **Audit:** entries are protected against change and deletion by a database trigger; what is not recorded is listed under [Audit](#audit).
- **Roles:** the read-only protection applies server-side, not only in the interface.
- **Foreign files:** the import of configuration files reads YAML only as data
  (no anchors, tags, merge keys or multiple documents), limits size and
  depth, validates every field strictly and is reserved for admins.
- **No telemetry.** OPNexus connects only to your firewalls and to the
  notification targets you set up; the version notice is optional.
- **Error details:** raw response texts of the firewalls on connection errors are not
  passed on to users, not even to read-only accounts.

You report security vulnerabilities confidentially to **security@opnexus.dev**
(see [SECURITY.md](../SECURITY.md)).

---

## Troubleshooting

| Symptom | Cause and solution |
| --- | --- |
| A page says that OPNexus is not available, and reloads by itself (since 1.48) | The proxy is up, but the backend or its database is not (restart, update, full disk). Wait; if it stays, check `docker compose ps`, the logs and the free disk space. `GET /api/health` reports `db` as `ok` or `down`. |
| Browser warns about the certificate | The internal CA is not imported yet, see [Network access and TLS](#network-access-and-tls). |
| Login fails despite the correct password, the network tab shows a CORS error | `FRONTEND_ORIGIN` does not match the address you opened. Enter the exact origin (`https://…`, without a trailing slash). |
| Forgot password | `./opnexus password` |
| Two-factor device and recovery codes lost | Another admin resets it, otherwise `docker compose exec backend python -m app.reset_2fa <user>`. |
| Host "offline", detail names connection/certificate | Check address, API key and privileges; the firewall must allow the web interface from the OPNexus server. If the host reports "Certificate does not match the pinned one", the firewall renewed its certificate: fetch and confirm again under Firewalls › Edit. |
| Firewall online, but firmware info or log collection fail, the log says "corrupted HTTP response" / `malformed chunk footer` | See [kTLS on OPNsense 26.x](#ktls-on-opnsense-26x). |
| Outbound NAT roll-out is rejected with `OUTBOUND_MODE_BLOCKS_PUSH` | Intended: the firewall is set to "Automatic". In OPNsense under Firewall › NAT › Outbound set it to "Hybrid". |
| Change to the interface IP is blocked | IP configuration via API exists only from OPNsense 26.7.6. |
| After a network change the firewall is no longer reachable ("applied, cannot be verified") | Enter the new address under Firewalls › Edit. If necessary use the backup from before the change. |
| Action blocked, message names open maintenance, restore or open roll-out | First confirm, complete or cancel the open operation. |
| Both nodes are in CARP maintenance mode | On the node that was demoted first, "Restore normal operation"; if the operation hangs, "Cancel operation". |
| Backend does not start, message about the database revision | The database was migrated by a newer version. Start the newer version or restore a backup. |
| Backend does not start, migration backup failed | Check space on `postgres_backups` and the Postgres server version (dump and server need the same major version). |
| `docker compose up -d` aborts ("dependency failed to start"); backend and `postgres-backup` restart in a loop, the log says "password authentication failed" | The database volume comes from an earlier attempt and has a different password (`POSTGRES_PASSWORD` applies only on the first start; the project name `opnexus` is the same for every folder). Enter the original password in the `.env` or, without data, `docker compose down -v` and restart (deletes the database). |
| Backend does not start, log: database host cannot be resolved | `POSTGRES_PASSWORD` contains special characters that interfere in the connection address (newer versions encode the password themselves, older ones do not). Letters and digits are safe, e.g. `openssl rand -hex 24`. |
| Everything becomes slow or Postgres restarts | Disk full: free up space, lower log retention and limit. |
| Time filters in the logs are shifted | The firewall is not set to UTC, the timestamps are uncorrected. |

### kTLS on OPNsense 26.x

**Symptom:** firmware info and log collection fail although the firewall is online
and small queries work; the backend log says `malformed chunk footer`
or "corrupted HTTP response", the interface shows a 502.

**Cause:** OPNsense 26.7 encrypts TLS in the kernel (kTLS,
`kern.ipc.tls.enable=1`). In some environments (e.g. Proxmox/virtio) this corrupts
responses from about 64 KiB when fetched from a *different* machine. This is
not a bug in OPNexus.

**Solution:** on the firewall under *System › Settings › Tunables* create the entry
`kern.ipc.tls.enable` with value `0` and apply it. It takes effect immediately and is kept
after a reboot. Alternatively OPNexus creates it under
*Firewall system › Basic settings › Tunables*.

---

## Limits

- **No multi-tenancy**, no organisations.
- **No IP allowlisting, no passkeys/WebAuthn;** the session lifetime is 30 days by default.
- **Rules:** export and import as YAML exist for the central objects
  ([configuration as code](#configuration-as-code-yaml-git-ci)); not included are
  hosts, VPN, network objects and certificates. No configuration templates or
  policy bundles with an atomic commit on the firewalls. The rule drift comparison uses
  a fingerprint and is not a complete field-by-field comparison.
- **Automatic rollback** (a confirmation window) exists for the roll-outs of rules (also
  hierarchy rules, order changes and the rule cleanup), aliases, categories, port forwards,
  1:1, outbound and NPTv6 NAT, firewall accounts and groups, IDS/IPS profiles, and tunables and
  log targets rolled out to several firewalls; blueprints and baseline fixes use the same windows.
  A runtime tunable that leaves the firewall unhealthy is put back at once. With
  [Guarded Change](#guarded-change-beta) (beta) also for its change types. Without it there is
  **no automatic rollback** for deleting a rule, alias or NAT entry, for VPN, certificates, the
  other network, DNS and DHCP changes, plugin jobs and firmware updates.
- **Restoring** a firewall backup is a guided handover to
  OPNsense, not an execution by OPNexus.
- **Logs:** no live streaming (polling in the range of seconds), the free-text search is
  a simple substring search without an index.
- **Scheduled maintenance and rollouts:** rollouts have no target version "from outside"
  (OPNsense always installs the newest offered). The way back to the old version exists
  only on firewalls with ZFS and only guided by hand ([way back](#back-to-the-previous-firmware)),
  and it also resets the configuration; a rollout never does it by itself.
  Major-upgrade rollouts have been tested only against a simulated firewall. The
  health check sees the firewall from the management point of view; the optional
  reachability probes check what the firewall itself reaches, not the traffic
  through it.
- **Services:** no selection list, all services are controllable.
- **VPN:** scope per method see [VPN](#vpn-ipsec-openvpn-wireguard).
- **Certificates:** no roll-out to several hosts, no management of DNS providers
  and post-processing actions, no own renewal scheduler.
- **Network:** no templates across several firewalls (none for DNS and DHCP
  either), no automatic rolling apply on CARP pairs (only transferring to the
  partner by click; on the sync source of a synchronised Unbound the OPNsense sync
  does it), no Kea DHCPv6 changes (the Kea DDNS agent and the DDNS fields of DHCPv4 subnets can be changed since 1.46, not in a batch), and of the Kea high availability only the peers and the three HA fields. **DNS:** host aliases (alias names of an entry),
  access lists, blocklist policies and the Unbound settings are managed from 1.44 on
  (the blocklists themselves, their content and the type list, stay in OPNsense), and the forward test covers plain forwards on port 53
  only, not DNS over TLS. **DHCP:** the ISC server is shown read-only (no changes),
  single leases can be forgotten on Kea only (since 1.46, not on ISC or dnsmasq), the checks cover IPv4 only, and the lease
  table shows at most 2,000 leases. The MCP tool `search` does not return DNS names. The full list of what is not built is in [DNS and DHCP: permissions, assistant, privacy and limits](#dns-and-dhcp-permissions-assistant-privacy-and-limits).
- **Adopted rules** apply per firewall individually: whoever additionally targets an adopted rule
  at another host creates a second, duplicate rule there
  (the preview shows "create").
- **Notification texts, server logs and OPNsense responses** are not
  translated.

---

## Usage, language, accessibility

- **Navigation:** since 1.48 seven groups (Fleet, Policy, Network, VPN, Firewall system, Monitoring, Administration) with a submenu; below about
  1150 px only icons with tooltip. On smartphones forms,
  tables and dialogs adapt.
- **Sorting tables:** click a column header; where the columns are folded away (phone, tablet) use *Sort by*. The DHCP lists sort by address,
  network, host name and MAC address, IPv4 and IPv6 addresses by their value.
- **Quick search:** `Ctrl`/`⌘` + `K` or the search button. Finds pages, hosts and
  content (rules, aliases, NAT, VPN, DNS names, …) and jumps straight there.
- **Hints** appear as info icons and tooltips instead of text blocks; they
  show on hover, keyboard focus and tap and close with `Esc`.
- **Appearance:** light, dark or system, saved per account.
- **Presentation mode:** `Alt+Shift+P` replaces names and addresses by stand-ins for screenshots and shared screens and blocks changes ([Presentation mode](#presentation-mode-since-146)).
- **Language:** German or English, per account (Settings › Password & 2FA › Language). Without a saved choice OPNexus follows the
  browser language: German for a German browser, English otherwise. The choice
  applies immediately and is adopted on all devices. Everything OPNexus says is available in both languages: pages,
  messages and error texts (including the prose of roll-out previews, maintenance and audit entries), notifications (own
  setting, see Notifications), the `opnexus` command and the console tools behind it (set `OPNEXUS_LANG=de|en`; they
  follow your locale otherwise), and the HA agent. Server logs are English. Only texts that OPNsense itself returns
  (firewall error messages) stay as the firewall wrote them.
- **Accessibility:** the goal is WCAG 2.2 AA: full keyboard operation with
  skip link, visible focus, dialogs with a focus trap, changing page titles and
  contrasts in both appearances. A test with a real screen reader is
  still pending.

---

## License and privacy

OPNexus is licensed under the **GNU Affero General Public License v3.0** (AGPL-3.0, see [LICENSE](../LICENSE)),
an OSI-approved open-source license:

- **Allowed:** download for free, view the source code, adapt, use and resell it, also
  commercially: in a company for its own firewalls, or as a service provider for the
  firewalls of your customers.
- **Condition:** if you pass on a modified version, or let others use one over a network
  (for example as a hosted service), you must offer them the source of your changes under
  the same license. Using it unmodified, or modified only for your own staff, creates no
  such duty.
- **History:** versions up to and including 1.45.x were published under the PolyForm Shield
  License 1.0.0; copies you already have stay under the terms you received them with.

This summary does not replace the license text. Contributions: see `CONTRIBUTING.md` and `CLA.md`.

**Privacy:** OPNexus is operated by you yourself and has no telemetry. All
data lies on your server. Outgoing connections go only to your
firewalls, to configured notification targets and, if enabled, to the
version notice.

```
Required Notice: Copyright 2026 Julian Boldt (https://opnexus.dev)
```
