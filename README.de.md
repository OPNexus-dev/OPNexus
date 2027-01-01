# OPNexus

**Alle OPNsense-Firewalls. Eine Konsole.**
Zentrale Verwaltung mehrerer [OPNsense](https://opnsense.org)-Firewalls: Regeln, Aliase, NAT, VPN, Zertifikate, Logs und Updates — per OPNsense-API ausgerollt, mit Vorschau und Bestätigung; Regeln, Aliase und NAT werden ohne Bestätigung automatisch zurückgenommen.

[Website](https://opnexus.dev/) · [Changelog](CHANGELOG.md) · [Handbuch](docs/HANDBUCH.md) · [Handbook (English)](docs/HANDBOOK.md) · [English](README.md)

![Zentrale Firewall-Regeln](docs/screenshots/readme-rules-de.webp)

> **Stand:** `1.48.0` ist die aktuelle stabile Version. Entwickelt und getestet wurde gegen echte OPNsense-Instanzen; eine frische Installation aus dem Release-Bundle sowie Updates und Rollbacks sind durchgängig geprüft. Ecken und Kanten bitte melden.

## Funktionen

- **Flotte & Hochverfügbarkeit** — Live-Status aller Hosts, CARP-Rollen nebeneinander, Ereignis-Historie, Alarm bei Split-Brain oder fehlendem MASTER, Wartungsmodus mit optionalem Auto-Revert-Timer.
- **Regeln, Aliase & NAT** — zentral gepflegt, gezielt auf Hosts oder Gerätegruppen ausgerollt; Port-Forward, 1:1- und Outbound-NAT mit Drift-Erkennung zwischen Cluster-Knoten.
- **Änderungen mit Rückweg** — Regeln, Aliase, NAT, Kategorien, Firewall-Konten, IDS/IPS-Profile und flottenweite Tunables laufen *Prüfen → Ausrollen → Bestätigen*; bleibt die Bestätigung im Zeitfenster aus, rollt OPNexus zurück. VPN, Zertifikate und die meisten Netzwerkänderungen haben keinen automatischen Rollback ([Grenzen](docs/HANDBUCH.md)).
- **Hierarchische Policies** — Pre-/Post-Rulebases mit Vererbung über Gruppenbäume.
- **VPN** — IPsec-Site-to-Site, OpenVPN und WireGuard, einmal definiert und ausgerollt.
- **Netzwerk** — Schnittstellen, VLANs, virtuelle IPs, Gateways, Routen, LAGG/Bridge/GRE, DNS und DHCP je Firewall, dazu Tunables, Cron, Syslog, Snapshots und Diagnose (Ping, Traceroute, Port-Prüfung, DNS), ein Abgleich der Cluster-Knoten, mit Diff-Vorschau, Backup vor jeder Änderung und Schutz davor, die eigene Verbindung zu kappen; von Hand angelegte Regeln, Aliase und NAT-Regeln lassen sich übernehmen.
- **Zertifikate** — Trust-Store für alle Firewalls und Ausstellung per ACME / Let's Encrypt.
- **Alarme** — Gateway-/WAN-Ausfall (down, Paketverlust, Latenz), Schwellen für Platte, Speicher, Swap und CPU sowie ausgefallene Dienste; über mehrere Messungen entprellt, damit Einzelspitzen und flackernde Verbindungen schweigen. Zustellung per E-Mail, Webhook, ntfy, Gotify, Telegram, Microsoft Teams oder Matrix, jedes Ereignis einzeln schaltbar.
- **Firewall-Oberfläche über OPNexus** — die Weboberfläche einer Firewall in einem eigenen Browser-Tab über OPNexus öffnen, auch hinter NAT; nur für Admins, Einmal-Ticket, eigene Origin, Zeitlimits und Audit (standardmäßig aus).
- **Logs & Audit** — zentrale Log-Suche mit Korrelation, Dashboards und ein Audit-Protokoll der Änderungen und Rollouts.
- **Update-Center und Rollouts** — Firmware-Updates für die Flotte, mit Blick auf HA-Reihenfolge und Wartungsmodus; Rollouts in Wellen (Canary → Pilot → Prod) mit wiederkehrenden Wartungsfenstern, Gesundheitsprüfung zwischen den Wellen (auf Wunsch mit Erreichbarkeitsproben, die die Firewall selbst ausführt) und automatischem Halt bei jeder Auffälligkeit. Vor jedem Update legt OPNexus ein ZFS-Boot-Environment als Rückweg-Punkt an; „Zur vorherigen Firmware“ stellt es geführt wieder her.
- **Konfiguration als Code** — Regeln, Aliase, NAT, Gruppen, Policy-Hierarchie und Standort-Variablen als eine YAML-Datei exportieren (für Git und Review) und wieder importieren: erst ein Plan (neu / geändert / entfernt / blockiert), dann das Übernehmen in einer Transaktion, das nur die Entwürfe in OPNexus ändert (nie eine Firewall). `opnexus export` / `opnexus apply --dry-run` für Konsole und CI.
- **Einrichtungsassistent** — geführter Erststart nach der Installation: eigenes Passwort, Zwei-Faktor und die erste Firewall verbinden.
- **Selbst-Update** — OPNexus aktualisiert sich auf Wunsch aus der eigenen Oberfläche, mit Fortschritt und automatischem Rollback (optional).
- **Automatisierung** — persönliche API-Tokens (Lesen / Ausrollen / Admin), Prometheus-Metriken, ein nur lesender MCP-Endpunkt für KI-Assistenten und ein OpenAPI-Schema.
- **Sicherheitslage** — ein Wert von 0 bis 100 je Firewall aus Härtungs- und Regel-Hygiene-Prüfungen (offene WAN-Regeln, schwaches SSH/SNMP, verdeckte Regeln, alte Backups …), nur lesend.
- **Regel-Analyse** — „Welche Regel trifft?“ für Quelle, Ziel, Protokoll und Port: die entscheidende Regel je Firewall (oder Flotte/Gruppe) mit ehrlicher Sicherheit (sicher / vermutlich / unbekannt) und Prüfprotokoll Regel für Regel, nur lesend. Eine Bereinigungsliste nennt ungenutzte, verdeckte, doppelte und lange deaktivierte Regeln (jeweils mit Sicherheit); ein Administrator kann ausgewählte Regeln abschalten (Vorschau, dann Ausrollen mit automatischer Rücknahme ohne Bestätigung), später löschen und aus einer Sicherung des Regelinhalts wiederherstellen. Jede Regel hat einen Änderungsverlauf – auch für Änderungen außerhalb von OPNexus.
- **Backups & Wiederherstellung** — geplante Konfigurationssicherungen mit Aufbewahrung, verschlüsselte Offsite-Kopie auf S3-kompatiblen Speicher, Änderungsansicht zwischen Sicherungen und eine vollständige verschlüsselte Sicherung von OPNexus selbst (`opnexus backup --full`).
- **Single Sign-on** — Anmeldung über deinen Identitätsanbieter (OIDC); die Rolle kommt bei jeder Anmeldung aus dessen Gruppen.
- **Zugang** — HTTPS mit gepinnten Firewall-Zertifikaten, optionale Zwei-Faktor-Anmeldung, Rollen (Admin / Operator / Nur-Lesen), Tastaturbedienung, Dark Mode, Oberfläche auf Deutsch und Englisch.

Alle Screenshots zeigen fiktive Beispieldaten.

## Ratgeber

- [OPNsense-Firewalls zentral verwalten](https://opnexus.dev/opnsense-zentral-verwalten/) – wann sich zentrale Verwaltung lohnt und wie sie funktioniert
- [OPNsense-HA-Cluster mit CARP verwalten](https://opnexus.dev/opnsense-ha-cluster-carp/) – Rollen, Alarme, geordnete Updates, Abgleich beider Knoten
- [OPNsense-Regeln sicher ausrollen](https://opnexus.dev/opnsense-regeln-sicher-ausrollen/) – Vorschau, Bestätigungsfenster und automatischer Rollback
- [Das Kommandozeilen-Werkzeug `opnexus`](https://opnexus.dev/docs/cli/) – Installation aktualisieren, zurückrollen und sichern

## Schnellstart

Voraussetzung: Docker mit Compose-Plugin (unter Debian 13: `apt install docker.io docker-compose`). Der empfohlene Weg ist das **Release-Bundle** mit fertigen, signierten Images – auf deinem Rechner wird nichts gebaut:

```bash
curl -LO https://github.com/OPNexus-dev/OPNexus/releases/latest/download/opnexus.tar.gz
tar xzf opnexus.tar.gz && cd opnexus-*
./opnexus init
```

`init` legt die `.env` mit eigenem Datenbank-Passwort an, fragt, unter welcher IP-Adresse oder welchem Namen du OPNexus öffnest, startet es und zeigt Adresse, Zertifikats-Fingerabdruck und Admin-Passwort. Die angezeigte Adresse öffnen und als `admin` anmelden. Adresse später ändern: `./opnexus address <IP-oder-Name>`. Mit `init` ist der Schritt von Hand darunter nicht nötig.

**Für den Zugriff von einem anderen Rechner** dem Proxy zuerst die Adresse des Servers nennen (`192.168.1.50` durch deine ersetzen). Standardmäßig antwortet er nur für `localhost`; eine Anfrage per IP liefert eine leere Seite:

```bash
sed -i 's|^OPNEXUS_SITES=.*|OPNEXUS_SITES=192.168.1.50|; s|^OPNEXUS_DEFAULT_SNI=.*|OPNEXUS_DEFAULT_SNI=192.168.1.50|; s|^FRONTEND_ORIGIN=.*|FRONTEND_ORIGIN=https://192.168.1.50|; s|^COOKIE_SECURE=.*|COOKIE_SECURE=true|; s|^TRUST_PROXY_HEADERS=.*|TRUST_PROXY_HEADERS=true|' .env && docker compose up -d
```

Dann `https://192.168.1.50` öffnen. Der Browser warnt einmal vor der eigenen Zertifizierungsstelle von OPNexus – das [Handbuch](docs/HANDBUCH.md#zugriff-aus-dem-netz-und-tls) zeigt, wie man ihr vertraut und Adressen für den Zugriff von anderen Rechnern einträgt.

`POSTGRES_PASSWORD` gilt nur beim **allerersten Start** mit einem leeren Datenbank-Volume. Startest du später mit einem anderen Passwort neu, starten Backend und Sicherungsdienst in einer Schleife neu, und das Log nennt den Grund – entweder das ursprüngliche Passwort wieder eintragen oder, bei einer Installation ohne Daten, die alten Volumes mit `docker compose down -v` entfernen (löscht die Datenbank).

Ohne `ADMIN_PASSWORD` in der `.env` wird beim ersten Start ein zufälliges Admin-Passwort erzeugt und **einmalig** im Backend-Log ausgegeben. Verloren oder nie gesehen? `./opnexus password` setzt ein neues Zufallspasswort und zeigt es an (im Repo-Checkout `scripts/opnexus password`).

Nach der ersten Anmeldung öffnet sich von selbst ein kurzer **Einrichtungsassistent**: eigenes Passwort setzen, optional Zwei-Faktor-Anmeldung einschalten, die erste Firewall verbinden (samt Anleitung für den API-Key in OPNsense). Er lässt sich überspringen und jederzeit unter System › Einrichtung wieder öffnen.

**Windows und macOS:** läuft in Docker Desktop, siehe die Installationsanleitungen für [Windows](https://opnexus.dev/docs/windows/) und [macOS](https://opnexus.dev/docs/macos/). Entwickelt und getestet wird unter Linux; für den Dauerbetrieb ist ein Linux-Server oder eine Linux-VM besser.

**Aktualisieren:** `./opnexus update` und `./opnexus rollback` (erst ziehen, vor Migrationen ein Datenbank-Backup, automatisches Zurückrollen, wenn die Dienste nicht gesund werden). Die Images (amd64 und arm64) sind mit [cosign](https://github.com/sigstore/cosign) signiert und liegen in der GitHub Container Registry (`ghcr.io/opnexus-dev`); dieselben Images (gleiche Digests und Signaturen) gibt es auch als `git.opnexus.dev/opnexus`, bestehende Installationen, die diese Registry nutzen, laufen unverändert weiter.

### Aus dem Quellcode bauen

Nur für die Entwicklung oder wenn du die Images selbst bauen willst (der Bau des Frontends braucht mehrere GB freien Arbeitsspeicher):

```bash
git clone https://git.opnexus.dev/opnexus/opnexus.git && cd opnexus
install -m 600 .env.example .env
sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" .env
docker compose up -d --build
scripts/opnexus password
```

Die Oberfläche läuft dann unter `http://localhost:3100`.

## Datenschutz

OPNexus wird selbst betrieben und hat keine Telemetrie. OPNexus bringt keinen Agenten auf deine Firewalls. Zwei Funktionen brauchen dort ein Plugin: ACME-Zertifikate (`os-acme-client`) und Guarded Change, eine optionale Beta, die ab Werk aus ist (`os-guarded-change-alpha`, das du selbst installierst). Das Produkt sendet nichts nach Hause. Es verbindet sich nur mit deinen Firewalls und mit Zielen, die du selbst einrichtest, etwa Benachrichtigungskanälen, einem externen Heartbeat-Überwacher, Sicherungs- und Audit-Zielen oder einem Single-Sign-on-Anbieter. Beim Aktualisieren lädt `opnexus update` die Images aus der Registry. Der optionale Hinweis auf neue Versionen (Schalter unter Einstellungen › OPNexus aktualisieren, oder `UPDATE_CHECK_URL` in der `.env`) ist **aus**, solange du ihn nicht einschaltest. Eingeschaltet geht standardmäßig höchstens alle 12 Stunden ein einfaches `GET` mit dem User-Agent `OPNexus/<Version>` hinaus (der Abstand ist einstellbar; nach einem Fehler wartet OPNexus mindestens 15 Minuten, bevor es wieder fragt), ohne Instanz- oder Nutzerdaten.

Das gilt für das Produkt. Die Website opnexus.dev misst ihre Reichweite mit Cloudflare Web Analytics, ohne Cookies; siehe ihre [Datenschutzerklärung](https://opnexus.dev/datenschutz).

## Lizenz

OPNexus ist freie Open-Source-Software unter der [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). Du darfst es herunterladen, lesen, verändern, nutzen und weiterverkaufen — auch in einem Unternehmen für die eigenen Firewalls und als Dienstleister für die Firewalls deiner Kunden. Wenn du eine veränderte Version weitergibst oder anderen über ein Netzwerk zur Verfügung stellst (etwa als gehosteten Dienst), musst du ihnen den Quelltext deiner Änderungen unter derselben Lizenz anbieten. Unverändert genutzt oder nur für das eigene Personal angepasst entsteht diese Pflicht nicht. Maßgeblich ist der Lizenztext.

Die Versionen bis einschließlich 1.45.x wurden unter der PolyForm Shield License 1.0.0 veröffentlicht; Kopien, die du schon hast, bleiben unter den Bedingungen, mit denen du sie bekommen hast. Beiträge sind willkommen — siehe [CONTRIBUTING.md](CONTRIBUTING.md) und das [CLA](CLA.md). Passt die AGPL nicht zu deinem Einsatz, schreib an **hello@opnexus.dev** wegen anderer Lizenzbedingungen.

## Sicherheit

Sicherheitslücken bitte vertraulich an **security@opnexus.dev** melden, siehe [SECURITY.md](SECURITY.md).

---

OPNexus ist ein unabhängiges Projekt und steht in keiner Verbindung zu Deciso B.V. oder dem OPNsense®-Projekt. OPNsense® ist eine Marke von Deciso B.V.
