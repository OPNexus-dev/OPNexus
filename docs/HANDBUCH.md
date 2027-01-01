# OPNexus – Handbuch

OPNexus verwaltet mehrere [OPNsense](https://opnsense.org)-Firewalls an einer
Stelle: Regeln, Aliase, NAT, VPN, Zertifikate, Netzwerk, Logs und Updates. Alle
Änderungen laufen über die OPNsense-API und folgen demselben Ablauf: **prüfen,
ausrollen, bestätigen**. Bleibt die Bestätigung aus, stellt OPNexus den
vorherigen Stand wieder her.

Dieses Handbuch richtet sich an alle, die OPNexus installieren und betreiben.
Eine Kurzfassung steht in der [README](../README.md), die Änderungen je Version im
[Changelog](../CHANGELOG.md).

**Was läuft wo.** OPNexus bringt keinen Agenten auf die Firewalls: Es nutzt die OPNsense-API, die jede Firewall schon mitbringt. Zwei Funktionen brauchen ein Plugin auf der Firewall: die ACME-Ausstellung (`os-acme-client`) und [Guarded Change](#guarded-change-beta), eine optionale Beta, die aus ist, bis du sie einschaltest (`os-guarded-change-alpha`). Firewalls ohne öffentliche Adresse (hinter NAT, CGNAT, Mobilfunk-Router) wählen sich über einen WireGuard-Tunnel bei OPNexus ein, den [Management-Tunnel](#firewalls-hinter-nat-management-tunnel). An der Firewall ist kein eingehender Port nötig, sie wählt sich per WireGuard aus. Am OPNexus-Server muss ein UDP-Port erreichbar sein. Den Tunnel richtest du an jeder Firewall selbst ein, in fünf Schritten.

## Inhalt

1. [Erste Schritte](#erste-schritte)
2. [Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls)
3. [Konfiguration (`.env`)](#konfiguration-env)
4. [Benutzer, Rollen und Anmeldung](#benutzer-rollen-und-anmeldung)
5. [Firewalls anbinden](#firewalls-anbinden)
6. [Regeln sicher ausrollen](#regeln-sicher-ausrollen)
7. [Gerätegruppen und hierarchische Policies](#gerätegruppen-und-hierarchische-policies)
8. [Aliase und NAT](#aliase-und-nat)
9. [Netzwerk und Host-System](#netzwerk-und-host-system)
10. [VPN: IPsec, OpenVPN, WireGuard](#vpn-ipsec-openvpn-wireguard)
11. [Zertifikate und ACME](#zertifikate-und-acme)
12. [HA-Cluster und CARP](#ha-cluster-und-carp)
13. [Guarded Change (Beta)](#guarded-change-beta)
14. [Wartung und Updates der Firewalls](#wartung-und-updates-der-firewalls)
15. [Überwachung: Dashboard, Logs, Audit, Benachrichtigungen](#überwachung-dashboard-logs-audit-benachrichtigungen)
16. [Automatisierung: API-Tokens, Prometheus, KI-Assistenten](#automatisierung-api-tokens-prometheus-ki-assistenten)
17. [OPNexus betreiben](#opnexus-betreiben)
18. [Sicherheit](#sicherheit)
19. [Fehlerbehebung](#fehlerbehebung)
20. [Grenzen](#grenzen)
21. [Bedienung, Sprache, Barrierefreiheit](#bedienung-sprache-barrierefreiheit)
22. [Lizenz und Datenschutz](#lizenz-und-datenschutz)

---

## Erste Schritte

### Voraussetzungen

Was du vor der Installation brauchst: einen Server mit Docker, Netzwerkzugang von dort zu deinen Firewalls und einen API-Schlüssel pro Firewall.

**Auf dem Server, auf dem OPNexus läuft**

| Was | Einzelheiten |
|---|---|
| Betriebssystem | Linux ist die getestete Plattform. Windows (Docker Desktop mit WSL 2) und macOS funktionieren ebenfalls, siehe [Installation unter Windows und macOS](#installation-unter-windows-und-macos). Anleitungen für Portainer, eine Synology-NAS und einen Raspberry Pi (arm64) stehen unter [Installation mit Portainer, auf einer Synology-NAS und auf einem Raspberry Pi](#installation-mit-portainer-auf-einer-synology-nas-und-auf-einem-raspberry-pi); sie wurden nicht auf echter Hardware geprüft |
| Software | **Docker** und das **Compose-Plugin** (`docker compose`, Version 2). OPNexus läuft als Compose-Stack: Datenbank, Backend, Frontend und TLS-Proxy |
| Arbeitsspeicher | Eine laufende Instanz mit wenigen Firewalls braucht im Leerlauf etwa **0,5 GB** RAM (an einer Testinstanz gemessen). Wer die Images selbst aus dem Quelltext baut, braucht mehrere GB zusätzlich; auf kleinen Rechnern daher das Release-Bundle verwenden |
| Festplatte | Etwa **1 GB** für die signierten Release-Images, dazu Datenbank und Sicherungen, die mit der Zahl der Firewalls und der gewählten Aufbewahrung wachsen |
| Netzwerk | Ausgehend HTTPS zu jeder verwalteten Firewall. Eingehend: **443** (Weboberfläche) und **80** (leitet auf 443 um). Optional: **51820/udp** für Firewalls hinter NAT (siehe [Firewalls hinter NAT](#firewalls-hinter-nat-management-tunnel)), **8445** nur zwischen den Knoten eines OPNexus-Hochverfügbarkeitspaars |
| Browser | Ein aktueller Browser mit aktiviertem JavaScript |

**An den Firewalls**

- **OPNsense**, dessen Weboberfläche vom OPNexus-Server aus per HTTPS erreichbar ist. OPNexus nutzt die REST-API des OPNsense-Kerns; auf den Firewalls muss nichts installiert werden. Nur die ACME-Ausstellung braucht dort das Plugin `os-acme-client`, und das optionale [Guarded Change](#guarded-change-beta) (Beta) das Plugin `os-guarded-change-alpha`. OPNexus wird gegen die OPNsense-Reihe 26.x entwickelt und getestet. Einzelne Funktionen brauchen eine neuere Version und sagen das auf ihrer Seite; zum Beispiel braucht das Ändern von Schnittstellen-IPs per API OPNsense 26.7.6.
- Pro Firewall ein **API-Schlüssel** (siehe [Firewalls anbinden](#firewalls-anbinden)).

Bereit? Weiter mit dem [Schnellstart](#schnellstart-von-null-zur-ersten-regel).

### Schnellstart: von null zur ersten Regel

Dieser Weg führt dich in etwa einer halben Stunde von einem leeren Server zu einer Regel, die auf einer Firewall aktiv ist. Jeder Schritt nennt, was du danach sehen solltest.

1. **Installieren.** Folge [Installation aus dem Release-Bundle](#installation-aus-dem-release-bundle): `./opnexus init` fragt nach der Adresse, startet OPNexus und wartet, bis alles bereit ist (der erste Start kann einige Minuten dauern).
2. **Adresse und Admin-Passwort notieren.** `init` zeigt beides am Ende. Das Passwort erscheint **einmalig**; ein neues setzt `./opnexus password`.
3. **Anmelden.** Die angezeigte Adresse öffnen. Der Browser warnt vor dem Zertifikat, bis du die interne CA importiert hast; das ist erwartet. Nach der Anmeldung öffnet sich der **Einrichtungsassistent** (siehe [Der Einrichtungsassistent](#der-einrichtungsassistent)).
4. **API-Schlüssel an der Firewall erstellen.** In OPNsense unter **System › Access › Users** einen eigenen Benutzer anlegen und unter **API keys** auf das Plus klicken; der Browser lädt eine Datei mit Schlüssel und Secret herunter. Gib dem Benutzer die nötigen Rechte (am einfachsten: die Gruppe `admin`).
5. **Firewall anbinden.** Im Assistenten (oder unter **Flotte › Firewalls**) Name, Adresse, Schlüssel und Secret eintragen, **Zertifikat abrufen** klicken und den Fingerabdruck bestätigen. Direkt nach dem Speichern solltest du die Firewall als **online** sehen. Steht dort offline, nennt die Meldung den Grund (siehe [Host eintragen](#host-eintragen)).
6. **Regel anlegen.** Unter **Regelwerk › Regeln** auf **Neue Regel** klicken, Schnittstelle, Aktion, Quelle, Ziel und Port ausfüllen und die Firewall als Ziel wählen. Als Entwurf speichern; noch wird keine Firewall angefasst.
7. **Prüfen und ausrollen.** Klicke **Prüfen & ausrollen**. Die Vorschau zeigt die neue Regel je Firewall als Feldvergleich. Klicke auf Ausrollen. Die Regel ist jetzt auf der Firewall aktiv, **auf Probe**.
8. **Bestätigen.** Klicke innerhalb von 180 Sekunden **Bestätigen**. Die Regel zeigt den Zustand *Ausgerollt*. Tust du nichts, nimmt OPNexus die Regel von selbst wieder weg: Das ist das Sicherheitsnetz, das verhindert, dass dich eine falsche Regel aussperrt.

**Wie es weitergeht**

- Firewalls gruppieren und Regeln über mehrere hinweg teilen: [Gerätegruppen](#gerätegruppen).
- Kolleginnen und Kollegen mit eingeschränkten Rechten hereinlassen: [Benutzer, Rollen und Anmeldung](#benutzer-rollen-und-anmeldung).
- Benachrichtigt werden, wenn etwas nicht stimmt: [Benachrichtigungen](#benachrichtigungen).
- Sicherungen und Updates einrichten: [Konfigurationssicherungen der Firewalls](#konfigurationssicherungen-der-firewalls) und [Update-Center](#update-center).

### Konzepte und Begriffe

Ein paar Gedanken erklären das meiste an OPNexus. Lies diese Seite einmal; der Rest der Dokumentation baut darauf auf.

**Zentral und lokal.** Firewall-Regeln, Aliase und NAT-Einträge lassen sich **zentral** in OPNexus pflegen und auf viele Firewalls ausrollen. Was nur auf einer Firewall existiert, bleibt **lokal** dort (zum Beispiel Regeln, die in der Oberfläche der Firewall angelegt wurden). Lokale Objekte kannst du in OPNexus übernehmen ([Von Hand angelegte Regeln übernehmen](#von-hand-angelegte-regeln-übernehmen)) oder in Ruhe lassen.

**Ziele.** Ein zentrales Objekt wird auf seine **Ziele** ausgerollt: einzelne Firewalls, eine [Gerätegruppe](#gerätegruppen) oder beides.

**Der sichere Weg einer Änderung.** Nichts erreicht eine Firewall aus Versehen:

1. **Entwurf:** du bearbeitest; keine Firewall wird angefasst.
2. **Vorschau:** OPNexus zeigt je Firewall, was sich ändern würde.
3. **Ausrollen:** OPNexus schreibt die Änderung und wendet sie an. Sie läuft jetzt **auf Probe**.
4. **Bestätigen:** du bestätigst im Zeitfenster (Standard 180 Sekunden), und die Änderung wird dauerhaft.
5. **Automatische Rücknahme:** ohne Bestätigung stellt OPNexus den vorherigen Zustand von selbst wieder her.

Einzelheiten und Ausnahmen stehen unter [Der Ablauf](#der-ablauf).

**Drift.** Der Unterschied zwischen dem, was OPNexus zuletzt ausgerollt hat, und dem, was tatsächlich auf der Firewall steht, meist weil jemand von Hand geändert hat. Die [Live-Ansicht](#live-ansicht-und-drift) zeigt ihn; OPNexus überschreibt ihn nie stillschweigend.

**Cluster und Hochverfügbarkeit.** Zwei verschiedene Dinge teilen sich das Wort:

- Ein **Cluster** (CARP) ist ein Paar *Firewalls*, die sich gegenseitig ablösen. OPNexus fasst die Knoten über den Cluster-Namen zusammen und vergleicht sie: [HA-Cluster und CARP](#ha-cluster-und-carp).
- **OPNexus-Hochverfügbarkeit** (Warmreserve) betrifft OPNexus *selbst*: eine zweite OPNexus-Instanz, die übernimmt, wenn die erste ausfällt: [Hochverfügbarkeit (Warmreserve)](#hochverfügbarkeit-warmreserve).

**Wer was darf.** Jeder Benutzer hat eine **Rolle**, und eine Rolle ist eine Menge von **Rechten**. Drei Rollen sind eingebaut (`admin`, `operator`, `read_only`); du kannst eigene definieren. API-Tokens tragen die Rechte ihres Benutzers, auf Wunsch durch einen Geltungsbereich eingeschränkt. Siehe [Benutzer, Rollen und Anmeldung](#benutzer-rollen-und-anmeldung).

**Begriffe in dieser Dokumentation**

| Begriff | Bedeutung |
|---|---|
| **Firewall**, **Host** | Eine verwaltete OPNsense-Firewall. Oberfläche und API sagen stellenweise *Host*; beides meint dasselbe |
| **Ausrollen** | Eine Änderung auf Firewalls schreiben. Dieses Handbuch und die Oberfläche benutzen nur dieses Wort; die Schaltflächen heißen *Prüfen & ausrollen* und *Jetzt ausrollen* |
| **Auf Probe** | Der Zustand zwischen Ausrollen und Bestätigen. Eine Änderung auf Probe ist live, wird aber zurückgenommen, wenn du nicht bestätigst |
| **Zurücknehmen**, **Rollback** | Eine Änderung rückgängig machen. OPNexus nimmt nach einem unbestätigten Ausrollen selbst zurück; ein *Rollback* in den Wartungskapiteln meint die Rückkehr zu einer früheren Firmware oder Konfiguration |
| **Vorschau** | Der feldweise Vergleich vor dem Ausrollen. Er beruht auf dem, was OPNexus zuletzt gespeichert hat, nicht auf einer Live-Abfrage (die macht die Live-Ansicht) |
| **Übernehmen** | Ein vorhandenes Firewall-Objekt in die zentrale Verwaltung aufnehmen |
| **Knoten** | Eine Firewall eines HA-Paars oder eine OPNexus-Instanz eines OPNexus-HA-Paars |
| **Geltungsbereich** | Die Begrenzung eines API-Tokens (zum Beispiel nur lesen) |

### Installation aus dem Release-Bundle

Das ist der empfohlene Weg, auf Linux, macOS und Windows (WSL). Das Bundle
(`opnexus-<version>.tar.gz` auf der Release-Seite; dieselbe Datei gibt es auch als `opnexus.tar.gz`, auf die der Link unten immer das neueste Release zeigt) enthält eine fertige Compose-Datei mit den
signierten Release-Images (Standard-Registry: `ghcr.io/opnexus-dev`), eine Vorlage für die
`.env`, das Werkzeug `opnexus` und eine Kurzanleitung (`INSTALL.txt`). Auf dem Rechner wird
nichts gebaut; `docker compose up -d` lädt die Images beim ersten Mal selbst.

```bash
curl -LO https://github.com/OPNexus-dev/OPNexus/releases/latest/download/opnexus.tar.gz
tar xzf opnexus.tar.gz && cd opnexus-*
./opnexus init
```

`opnexus init` (seit 1.48) erledigt den Rest:

- legt die `.env` an (nur für dich lesbar) und erzeugt ein eigenes Datenbank-Passwort,
- fragt, unter welcher IP-Adresse oder welchem Namen du OPNexus öffnest, und schlägt die IP-Adresse des Servers vor,
- startet OPNexus und wartet, bis alles bereit ist,
- zeigt die Adresse, den Fingerabdruck der Zertifizierungsstelle und das Admin-Passwort.

Die angezeigte Adresse öffnen; der Einrichtungsassistent führt durch die ersten Schritte. Der Browser warnt einmal wegen des Zertifikats, siehe
[Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls).

Die Adresse lässt sich auch direkt angeben, zum Beispiel `./opnexus init 192.168.1.50` oder `./opnexus init opnexus.lan 192.168.1.50`. Mit `--yes` gilt
die vorgeschlagene Adresse ohne Rückfrage, `--no-start` schreibt nur die `.env`. Ein zweiter Aufruf von `init` behält Passwort und Adresse.

**Adresse später ändern:**

```bash
./opnexus address                  # anzeigen
./opnexus address 192.168.1.50     # setzen (auch mehrere; "localhost" = nur dieser Rechner)
```

Gesetzt werden `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI`, `FRONTEND_ORIGIN` und `COOKIE_SECURE`, und `TRUST_PROXY_HEADERS` nur, wenn Backend und Frontend
allein über den mitgelieferten Proxy erreichbar sind. Antwortet OPNexus auf dem Server unter der neuen Adresse nicht, gelten wieder die vorherigen Einstellungen.

**Von Hand** (zum Beispiel unter Windows ohne WSL): `.env.example` nach `.env` kopieren, ein eigenes `POSTGRES_PASSWORD` eintragen, für den Zugriff von
anderen Rechnern die Werte unter [Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls) setzen (standardmäßig antwortet der Proxy nur auf `localhost`;
eine Anfrage per IP liefert eine leere Seite) und `docker compose up -d` ausführen. Das Admin-Passwort zeigt `./opnexus password`. Alle Einstellungen stehen
unter [Konfiguration (`.env`)](#konfiguration-env).

> [!NOTE]
> **Gut zu wissen**
>
> - `POSTGRES_PASSWORD` (ebenso `POSTGRES_DB` und `POSTGRES_USER`) gilt **nur beim allerersten Start** mit einem leeren
>   Datenbank-Volume. Das Volume behält sein Passwort. Ändert sich das Passwort in der `.env` später, lehnt die Datenbank
>   das Backend ab, und Backend und `postgres-backup` starten in einer Schleife neu (das Backend-Log nennt den Grund). Entweder das
>   ursprüngliche Passwort wieder eintragen oder, wenn noch keine Daten da sind, mit `docker compose down -v` die Volumes entfernen
>   (**löscht die Datenbank und alle Zugangsdaten**).
> - Der Compose-Projektname ist immer `opnexus`, **egal in welchem Ordner** du installierst. Ein zweiter Ordner (etwa ein neu
>   entpacktes Bundle neben dem alten) nutzt deshalb dieselben Container und Volumes. Für eine wirklich getrennte zweite Instanz
>   siehe [Zweite Instanz auf demselben Rechner](#zweite-instanz-auf-demselben-rechner).
> - Der erste Start legt das Datenbankschema an; auf langsamen Rechnern (Raspberry Pi, kleine VM) kann das mehrere Minuten dauern.
>   `docker compose ps` zeigt „starting“, bis das Backend gesund ist.

### Installation aus dem Quellcode

Nur für die Entwicklung oder wenn du die Images selbst bauen willst. Der Bau des Frontends braucht mehrere GB freien
Arbeitsspeicher und dauert auf kleinen Rechnern lange.

```bash
git clone https://git.opnexus.dev/opnexus/opnexus.git && cd opnexus
install -m 600 .env.example .env
sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" .env
docker compose up -d --build
scripts/opnexus password
```

Oberfläche: `http://localhost:3100`. Alternativ lassen sich auch aus einem Checkout die fertigen Images verwenden: in
der `.env` `OPNEXUS_IMAGE_REPO=ghcr.io/opnexus-dev` und `OPNEXUS_VERSION=<version>`
setzen, dann `docker compose pull && docker compose up -d --no-build`.

### Installation unter Windows und macOS

Unter Windows und macOS läuft derselbe Stack in **Docker Desktop** (Windows mit WSL 2): Docker Desktop
installieren, das Release-Bundle entpacken, `.env` anlegen (`POSTGRES_PASSWORD` und `ADMIN_PASSWORD`
eintragen) und `docker compose up -d` ausführen; die Oberfläche öffnet sich unter
`https://localhost`. Die ausführlichen Anleitungen mit Zertifikatsimport, Zugriff aus dem Netz
(Windows-Firewall), Updates und Fehlerbehebung stehen auf der Website:
<https://opnexus.dev/docs/windows/> und <https://opnexus.dev/docs/macos/>. Entwickelt und getestet wird OPNexus unter Linux; für den
Dauerbetrieb ist ein Linux-Server oder eine Linux-VM besser, weil Docker Desktop erst nach der
Anmeldung startet und im Ruhezustand anhält.

### Installation mit Portainer, auf einer Synology-NAS und auf einem Raspberry Pi

Der Stack ist auf jeder Plattform derselbe: die Dienste `postgres`, `postgres-backup`, `backend`, `frontend` und `proxy` (dazu die optionalen Profile `updater`, `overlay`, `gui` und `ha`) aus der `docker-compose.yml` des Release-Bundles. Die signierten Images gibt es für **amd64 und arm64**; Docker wählt das passende selbst. Nur der `proxy` lauscht im Netz (standardmäßig 443 und 80); `backend` und `frontend` sind an die Loopback-Adresse des Hosts gebunden (8100 und 3100, `BACKEND_PORT` und `FRONTEND_PORT` ändern sie); Datenbank, Geheimnisse und die Daten von Caddy liegen in benannten Docker-Volumes.

> [!NOTE]
> **Nicht auf echter Hardware geprüft.** Die drei Wege unten sind aus der Compose-Datei, der `.env` und der Linux-Anleitung geschrieben. Sie wurden **nicht** auf einer Portainer-Instanz, einer Synology-NAS oder einem Raspberry Pi durchgespielt. Wo ein Schritt auf einer Annahme beruht, steht es dabei. Wenn du einen Weg ausprobierst, freuen wir uns über eine Rückmeldung.

#### Portainer

Es gibt zwei Wege. Nimm den ersten, wenn du das Werkzeug `opnexus` willst (Updates mit Weg zurück, Vollsicherung).

1. **Installiere wie unter [Installation aus dem Release-Bundle](#installation-aus-dem-release-bundle) auf dem Docker-Host und nutze Portainer nur zum Ansehen.** Portainer listet die Container; ein Projekt, das außerhalb von Portainer gestartet wurde, lässt sich dort in der Regel nicht bearbeiten, und das ist in Ordnung. Aktualisieren, Sichern und Zurückrollen bleiben `./opnexus update`, `backup` und `rollback`.
2. **Die Compose-Datei als Portainer-Stack ausrollen:**
   1. Entpacke das Release-Bundle auf einem beliebigen Rechner und öffne dessen `docker-compose.yml`. Nimm diese Datei und nicht die aus dem Quell-Repository: nur die Datei im Bundle hat Registry und Version als Standardwerte eingebacken.
   2. In Portainer: **Stacks › Add stack**, Name **`opnexus`** (der Name des Stacks wird der Compose-Projektname und damit der Namensanfang der Volumes; `opnexus` ist das, was eine normale Installation benutzt), Build-Methode **Web editor**, Datei einfügen.
   3. Unter **Environment variables** (der erweiterte Modus nimmt Zeilen `NAME=…`) setzt du mindestens `POSTGRES_PASSWORD` (Pflicht, zum Beispiel die Ausgabe von `openssl rand -hex 24`). Ohne Wert startet der Stack nicht. Setze `ADMIN_PASSWORD` (empfohlen sind 12 oder mehr Zeichen; ein kürzeres wird angenommen, mit einer Warnung im Log des Containers `backend`) oder lass es leer und lies das erzeugte Passwort in diesem Log (**Containers › backend › Logs**). Ein Stack hat keine `.env`-Datei: Wo diese Anleitung „in der `.env`“ sagt, setzt du die Variable hier, in den Environment variables des Stacks. Für den Zugriff von anderen Rechnern setze außerdem `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI`, `FRONTEND_ORIGIN`, `COOKIE_SECURE=true` und `TRUST_PROXY_HEADERS=true` (Werte und Bedeutung: [Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls)). Die Version legst du mit `OPNEXUS_VERSION=<Version>` fest.
   4. **Stack ausrollen.** Der erste Start dauert mehrere Minuten (er legt das Datenbankschema an); fertig ist der Stack, wenn `backend` und `frontend` *healthy* zeigen. Öffne `https://<Adresse>`; nach der ersten Anmeldung öffnet sich der [Einrichtungsassistent](#der-einrichtungsassistent).
   5. Die Zertifikatswarnung: Importiere die Root-CA wie unter [Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls) beschrieben. Für den Vergleich des Fingerabdrucks öffnest du in Portainer die **Console** des Containers `proxy` und führst `cat /data/caddy/pki/authorities/local/root.crt` aus.

   **Ports.** Portainer selbst belegt 9443 (und 8000 für seinen Edge-Agenten), nicht 80 oder 443. OPNexus selbst hält außerdem 8100 (Backend) und 3100 (Frontend) auf der Loopback-Adresse; sind sie belegt („port is already allocated“), setze `BACKEND_PORT` und `FRONTEND_PORT` als Variablen des Stacks. Der optionale GUI-Fernzugriff (Profil `gui`) würde 9441 bis 9444 nutzen und braucht deshalb einen anderen Bereich, wenn Portainer auf 9443 sitzt (`GUI_PORTS`, siehe [Firewall-Oberfläche über OPNexus](#firewall-oberfläche-über-opnexus)).

   **Was in einem Portainer-Stack anders ist.** Das Werkzeug `opnexus` arbeitet in einem Ordner mit `docker-compose.yml` und `.env`; ein Stack hat keinen solchen Ordner, also stehen `opnexus update`, `rollback` und `backup --full` ihm **nicht** zur Verfügung, ebenso wenig das Update per Klick (der Dienst `updater` bindet den Projektordner und den Docker-Socket ein; setze in einem Stack nicht `COMPOSE_PROFILES=updater`). Der nächtliche Datenbank-Dump von `postgres-backup` und der Dump vor jeder Schema-Migration (die letzten 5 bleiben) laufen weiter. Zum Aktualisieren: unter **Stacks › opnexus › Editor** `OPNEXUS_VERSION` auf die neue Version setzen, die Compose-Datei durch die aus dem neuen Bundle ersetzen, wenn die Release-Notes es verlangen, und mit eingeschalteter Option zum erneuten Ziehen der Images neu ausrollen. Um nach einer Migration zurückzugehen, setze die alte Version zurück **und** spiele den Dump von vor dem Update ein ([Sichern und Wiederherstellen](#sichern-und-wiederherstellen)): Ein älteres Image läuft womöglich nicht auf einem neueren Datenbankschema. Geheimnisse (Zugangsdaten der Firewalls, Schlüssel) stehen nicht im Dump; mit einem Stack gibt es keine Vollsicherung, sichere die Docker-Volumes also selbst oder wähle Weg 1.

   **Admin-Passwort vergessen, im Stack.** `./opnexus password` gibt es dort nicht. Öffne in Portainer **Containers › backend › Console** (Befehl `/bin/sh`) und führe `python -m app.reset_password` aus (mit Benutzernamen, wenn das Admin-Konto nicht das einzige ist: `python -m app.reset_password <Benutzer>`). Das gibt einmalig ein neues Zufallspasswort aus und beendet alle Sitzungen des Kontos; genau das führt `./opnexus password` in einer normalen Installation aus.

#### Synology-NAS (Container Manager)

Du brauchst DSM 7.2 oder neuer mit dem Paket **Container Manager** (das Paketzentrum bietet es nur für Modelle an, die es unterstützen), eine 64-Bit-CPU (x86-64 oder arm64; ein 32-Bit-ARM-Modell kann die Images nicht ausführen) und, als Schätzung, insgesamt 2 GB Arbeitsspeicher oder mehr: Eine ruhende Instanz brauchte auf einer Testmaschine rund 0,5 GB, DSM und deine anderen Pakete kommen dazu. Für die Images braucht es rund 1 GB Platz, dazu die Daten.

1. **Ordner vorbereiten.** Lege unter **Systemsteuerung › Gemeinsamer Ordner** einen gemeinsamen Ordner `docker` an (oder nimm einen vorhandenen) und darin einen Ordner `opnexus`. Lade `opnexus.tar.gz` von der Release-Seite mit File Station hoch.
2. **Entpacken und `.env` anlegen.** Schalte SSH ein (**Systemsteuerung › Terminal & SNMP**), melde dich an und führe aus (die Befehle sind die der Linux-Anleitung; verhält sich eines der DSM-Werkzeuge anders, lege die `.env` von Hand aus `.env.example` an und trage `POSTGRES_PASSWORD` ein):

   ```bash
   cd /volume1/docker/opnexus          # der Ordner aus Schritt 1
   sudo tar xzf opnexus.tar.gz && cd opnexus-*
   sudo install -m 600 .env.example .env
   sudo sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" .env
   ```
3. **Ports.** Der Proxy will 80 und 443. Auf einer NAS halten oft DSM selbst, **Web Station** oder der Reverse-Proxy sie (sieh unter **Systemsteuerung › Anmeldeportal** und in Web Station nach). Sind sie belegt, startet das Projekt nicht und meldet, dass der Port schon vergeben ist (dasselbe gilt für 8100 und 3100 auf der Loopback-Adresse: ändere `BACKEND_PORT` und `FRONTEND_PORT`, wenn etwas anderes sie nutzt). Trage dann in die `.env` `PROXY_HTTPS_PORT=8443` und `PROXY_HTTP_PORT=8080` ein (oder andere freie Ports) und setze `FRONTEND_ORIGIN=https://<NAS-Adresse>:8443`. Du öffnest `https://<NAS-Adresse>:8443`; die Weiterleitung vom HTTP-Port führt zur Adresse ohne Port, nimm also gleich die HTTPS-Adresse mit Port. Nutzt du die DSM-Firewall, erlaube den HTTPS-Port. Für den Zugriff von anderen Rechnern setze auch `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI`, `COOKIE_SECURE=true` und `TRUST_PROXY_HEADERS=true` ([Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls)).
4. **Projekt anlegen.** In **Container Manager › Projekt › Erstellen**: Name **`opnexus`**, Pfad der Ordner mit `docker-compose.yml` und `.env` (`/docker/opnexus/opnexus-<Version>`), die vorhandene `docker-compose.yml` verwenden und den Schritt Web Station überspringen. Container Manager liest die `.env` neben der Datei (Annahme: nicht geprüft). Der erste Start dauert mehrere Minuten.
5. **Öffnen:** `https://<NAS-Adresse>` (mit dem Port aus Schritt 3, falls du ihn geändert hast). Das Passwort steht im Log des Containers `backend`, wenn `ADMIN_PASSWORD` leer war; danach folgt der [Einrichtungsassistent](#der-einrichtungsassistent).

**Volumes und Berechtigungen.** Die Compose-Datei nutzt benannte Docker-Volumes, die der Container Manager in seinem eigenen Speicher hält; sie brauchen keine Ordnerrechte. Ersetze sie nicht durch Bind-Mounts gemeinsamer Ordner: PostgreSQL muss sein Datenverzeichnis besitzen, und ACLs eines gemeinsamen Ordners können dabei stören (nicht ausprobiert). Ein Dump oder eine Vollsicherung im Docker-Speicher schützt nicht vor dem Verlust der NAS: Kopiere die Dateien von `./opnexus backup --full` in einen gemeinsamen Ordner, den deine NAS-Sicherung erfasst.

**Updates.** Per SSH, im Projektordner, mit `sudo`: `./opnexus update` (Docker-Befehle brauchen auf DSM normalerweise root). Meldet das Skript fehlende Werkzeuge (es erwartet ein Linux-Userland, auf DSM nicht getestet), starte es aus seinem Image wie unter Windows und macOS: `sudo docker run --rm -it -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/project" ghcr.io/opnexus-dev/opnexus-updater:latest opnexus update`. Das Update per Klick (Profil `updater`) reicht den Docker-Socket an einen Container weiter; seine Nutzung auf DSM wurde **nicht** geprüft und wird hier nicht beschrieben.

#### Raspberry Pi

Die Release-Images enthalten von jedem Dienst einen **arm64**-Build, also kann ein Raspberry Pi 4 oder 5 mit 64-Bit-System den Stack ausführen. Dass die arm64-Images veröffentlicht und signiert werden, prüft der Release-Ablauf; **sie auf einem echten Raspberry Pi laufen zu lassen, wurde nicht getestet.**

- **64-Bit-System.** `uname -m` muss `aarch64` ausgeben. Ein 32-Bit-System (`armv7l`) kann die Images nicht ausführen. Nimm Raspberry Pi OS (64-Bit) oder ein anderes 64-Bit-System auf Debian-Basis.
- **Speicher und Datenträger.** Nimm ein Modell mit 4 GB oder mehr (eine Schätzung; eine ruhende Instanz brauchte auf einer Testmaschine rund 0,5 GB). Lege die Daten nach Möglichkeit auf eine **SSD** statt auf die SD-Karte: Datenbank, Log-Sammlung und Sicherungen schreiben dauernd, und eine Karte verschleißt. Behalte den [Speicherplatz](#speicherplatz) im Blick.
- **Uhrzeit.** Halte die Uhr richtig (Zeitdienst des Systems); ein Pi hat keine Batterieuhr, und Zwei-Faktor-Codes und Zertifikate hängen von der Zeit ab.
- **Docker.** Installiere Docker Engine mit dem Compose-Plugin, wie Docker es für Debian beschreibt ([docs.docker.com/engine/install/debian](https://docs.docker.com/engine/install/debian/)).
- **Installieren** genau wie unter [Installation aus dem Release-Bundle](#installation-aus-dem-release-bundle): Bundle laden und entpacken, die `.env` mit einem Datenbank-Passwort anlegen, `docker compose up -d`, `./opnexus password`. Gib dem Pi eine feste Adresse (DHCP-Reservierung) und trage sie für den Zugriff von anderen Rechnern als `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI` und `FRONTEND_ORIGIN` ein.
- **Der erste Start ist langsam.** Das Backend legt das Datenbankschema an; die Gesundheitsprüfung gibt ihm 180 Sekunden, bevor Fehlschläge zählen, und auf einem Pi kann es mehrere Minuten dauern. `docker compose ps` zeigt bis dahin *starting*. Bricht `docker compose up -d` mit einer Abhängigkeit ab, die „failed to start“ meldet, bevor das Schema fertig ist, führe es nach einer Minute noch einmal aus.
- **Updates** laufen wie überall: `./opnexus update` und `./opnexus rollback`.

### Images prüfen (Signatur)

Die Release-Images sind mit [cosign](https://github.com/sigstore/cosign) signiert (seit 1.23.9).
Damit lässt sich prüfen, dass ein Image wirklich von OPNexus stammt und seit dem Bau nicht
verändert wurde. Der öffentliche Schlüssel liegt als `cosign.pub` im Repository und im
Release-Bundle:

```bash
cosign verify --key cosign.pub --insecure-ignore-tlog=true \
  ghcr.io/opnexus-dev/opnexus-backend:<version>
```

**Dafür braucht es cosign 3 oder neuer.** Die Signaturen liegen im Schema von cosign 3. Mit cosign 2.x scheitert derselbe Befehl mit
`no signatures found`, auch bei einem gültig signierten Image. Zuerst `cosign version` prüfen; zeigt es 2.x, cosign aktualisieren und den Befehl
wiederholen. Zeigt es 3.x oder neuer und die Meldung bleibt, hat das Image wirklich keine gültige Signatur: nicht verwenden.
`opnexus update` führt dieselbe Prüfung aus: Ist cosign 2.x installiert, bricht es mit „Signatur ungültig oder fehlt“ ab und ändert nichts.
**cosign nicht entfernen, um die Meldung loszuwerden:** ohne cosign überspringt das Werkzeug die Prüfung, und genau davor soll sie schützen.

Die Images liegen in **zwei Registries**: `ghcr.io/opnexus-dev` (Standard für neue Installationen)
und `git.opnexus.dev/opnexus` (Gitea, vollständig weiter unterstützt). Sie werden nur einmal
gebaut und digestgleich samt Signatur in beide Registries kopiert; dieselbe Prüfung mit
`git.opnexus.dev/opnexus/opnexus-backend:<version>` führt zum selben Digest. Die Prüfung gilt dem
Digest, nicht dem Tag, und ist in beiden Registries gleich.

Das Gleiche gilt für `opnexus-frontend`, `opnexus-proxy` und `opnexus-updater`. Eine
erfolgreiche Prüfung gibt die Signatur als JSON aus; bei einem fremden oder fehlenden
Schlüssel endet der Befehl mit einem Fehler. `--insecure-ignore-tlog=true` ist hier gewollt:
OPNexus lädt Signaturen nicht in das öffentliche Transparenzlog, damit die Prüfung auch in
abgeschotteten Netzen funktioniert. Die Signatur gilt dem Inhalt (Digest) des Images, nicht
dem Tag.

`opnexus update` prüft die Signaturen selbst, bevor es etwas wechselt, sobald `cosign`
installiert ist und `cosign.pub` neben der `docker-compose.yml` liegt (`cosign.pub` liegt im Bundle
bereits dabei, `cosign` selbst musst du installieren). Der Updater-Container für Updates per Klick
bringt `cosign` mit und prüft deshalb ebenfalls, solange `cosign.pub` im Projektverzeichnis liegt. Schlägt die Prüfung fehl, bricht das
Update ab und es wurde nichts verändert. Fehlt `cosign`, sagt `opnexus update` das und
macht ohne Prüfung weiter.

**Das Release-Bundle** (seit 1.48) ist mit demselben Schlüssel signiert. Jedes Release trägt `SHA256SUMS` und die Signatur `SHA256SUMS.sigstore.json`.
Der Schlüssel liegt auch unter <https://opnexus.dev/cosign.pub>, damit er nicht von derselben Stelle wie der Download kommen muss:

```bash
base=https://github.com/OPNexus-dev/OPNexus/releases/latest/download
curl -LO $base/opnexus.tar.gz
curl -LO $base/SHA256SUMS
curl -LO $base/SHA256SUMS.sigstore.json
curl -LO https://opnexus.dev/cosign.pub
cosign verify-blob --key cosign.pub --bundle SHA256SUMS.sigstore.json --insecure-ignore-tlog=true SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

`cosign` muss `Verified OK` melden und `sha256sum` `opnexus.tar.gz: OK`. Erst dann das Archiv entpacken.

### Erster Start und Passwort

Ohne `ADMIN_PASSWORD` in der `.env` erzeugt OPNexus beim ersten Start ein
zufälliges Passwort für den Benutzer `ADMIN_USERNAME` (Standard `admin`) und
schreibt es **einmalig** ins Backend-Log. Einfacher ist:

```bash
./opnexus password        # im Repo-Checkout: scripts/opnexus password
```

Das Kommando setzt ein neues Zufallspasswort, zeigt es einmal an und beendet alle
Sitzungen des Kontos. Es funktioniert auch später, wenn das Passwort vergessen
wurde. Eine Rückfrage kommt nur, wenn sich schon jemand angemeldet hat
(`--yes` überspringt sie, ein Benutzername als Argument wählt ein anderes Konto).
Ein altes Passwort lässt sich nicht anzeigen, gespeichert wird nur ein
Argon2id-Hash.

Danach die Oberfläche öffnen: `https://localhost` auf demselben Rechner (auch
`http://localhost:3100`); von einem anderen Rechner mit der Adresse des Servers, sobald sie in `OPNEXUS_SITES` steht, siehe Schnellstart oben. Der Browser zeigt anfangs eine Zertifikatswarnung, siehe
[Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls).

### Der Einrichtungsassistent

Nach der ersten Anmeldung öffnet sich der **Einrichtungsassistent** von selbst,
solange noch keine Firewall angebunden ist. Er führt in vier Schritten durch das
Nötigste:

1. **Willkommen:** was der Assistent tut, Sprache (Deutsch/Englisch). Er liest nur
   von der Firewall; geändert wird dort erst, wenn du später selbst etwas ausrollst.
2. **Konto:** eigenes Passwort setzen und die Zwei-Faktor-Anmeldung einrichten.
   Beides ist optional, aber empfohlen.
3. **Firewall:** Anleitung für den API-Schlüssel in OPNsense, dann Name, Adresse,
   Schlüssel und Secret eintragen, das Zertifikat abrufen und den Fingerabdruck
   bestätigen. Nach dem Anlegen zeigt der Schritt sofort, ob die Firewall
   antwortet, und bei „offline“, was zu prüfen ist. Weitere Firewalls, auch die
   Knoten eines HA-Paars, trägst du im selben Schritt nacheinander ein.
4. **Fertig:** Zusammenfassung und Hinweise, was als Nächstes sinnvoll ist.

„Assistent überspringen“ merkt sich das für deinen Benutzer. Wieder öffnen
kannst du ihn jederzeit über **Verwaltung › Einstellungen › Einrichtungsassistent**, die Einstellungen oder die
Schnellsuche. Nur-Lesen-Benutzer bekommen ihn nicht angeboten.

---

## Zugriff aus dem Netz und TLS

Der mitgelieferte **Caddy-Proxy** ist der einzige Dienst, der im Netz lauscht
(Ports 80 und 443; Port 80 leitet auf HTTPS um). Backend und Frontend sind nur an
`127.0.0.1` gebunden. Browser und API sprechen denselben Host an, deshalb
funktionieren IP-Adresse und Hostname gleichermaßen.

**Zertifikate ohne DNS.** Der Proxy stellt Zertifikate aus einer eigenen internen
CA aus, auch für reine IP-Adressen. Die Root-CA lädst du einmal unter
`https://<adresse>/opnexus-ca.crt` herunter (ein Browser speichert sie als `opnexus-root-ca.crt`;
mit `curl` vergibst du den Namen selbst: `curl -k -o opnexus-root-ca.crt https://<adresse>/opnexus-ca.crt`,
das `-k` gilt nur für diesen einen Download, die Fingerabdruck-Prüfung unten sichert ihn ab) und importierst sie in Browser oder
System (Firefox: Einstellungen › Zertifikate › Zertifizierungsstellen;
Windows/macOS: als vertrauenswürdige Stammzertifizierungsstelle installieren).
Bis dahin zeigt der Browser eine Warnung, die Verbindung ist trotzdem verschlüsselt.

**Root-CA vor dem Import prüfen.** Wer zwischen Browser und Server sitzt, könnte
eine eigene CA unterschieben. Vergleiche deshalb vor dem Import den Fingerabdruck
auf dem Server mit dem der heruntergeladenen Datei:

```bash
# auf dem Server
docker compose exec -T proxy cat /data/caddy/pki/authorities/local/root.crt \
  | openssl x509 -noout -fingerprint -sha256
# auf dem Client, für die heruntergeladene Datei
openssl x509 -in opnexus-root-ca.crt -noout -fingerprint -sha256
```

Nur bei identischem SHA-256-Fingerabdruck importieren, oder die CA über die
Unternehmens-/MDM-Verteilung ausrollen.

**Adressen festlegen (seit 1.48).** Adressen, Standardadresse, Zertifikatsmodus (automatisch oder ein Zertifikat je Adresse), HTTPS- und HTTP-Port,
Lausch-Adresse und die HTTP-Umleitung stellst du im Webinterface unter **Einstellungen › Adresse & Proxy** ein (braucht den
Updater-Dienst, siehe „Updates per Klick (optional)“) oder auf dem Server mit `./opnexus proxy`. Beides prüft die Werte zuerst (Schreibweise der
Adresse, Port schon belegt, Lausch-Adresse auf dem Server vorhanden, Caddy akzeptiert die Konfiguration) und schreibt sie in die `.env`:

Damit OPNexus überhaupt unter einer Adresse antwortet, genügt `./opnexus address <IP-oder-Name>` (siehe [Installation aus dem Release-Bundle](#installation-aus-dem-release-bundle)); der Befehl setzt auch die
Cookie- und Proxy-Einstellungen, die dazugehören. Für einzelne Werte gibt es `./opnexus proxy`:

```bash
./opnexus proxy status
./opnexus proxy plan --add-site opnexus.lan --default-sni 10.0.0.5     # nur prüfen
./opnexus proxy set  --add-site opnexus.lan --https-port 8443          # anwenden
```

**Adressen und Ports ändern (mit Bestätigung).** Eine Änderung, die dich aussperren könnte (Adresse entfernen, andere Standardadresse, HTTPS-Port oder
Lausch-Adresse), gilt zunächst auf Probe. Öffne OPNexus unter der **neuen** Adresse, melde dich an und drücke im Hinweis oben **Behalten** (auf der
Konsole: `./opnexus proxy confirm`). Ohne Bestätigung innerhalb von 5 Minuten (Konsole: `--confirm-window 120` bis `900` Sekunden) kommen die
vorherigen Werte zurück. Sie kommen auch sofort zurück, wenn der Proxy nicht startet, ein Port nicht veröffentlicht ist oder eine Adresse nicht
antwortet. Eine entfernte Adresse bleibt bis zur Bestätigung erreichbar. Ein neuer Port oder eine neue Adresse braucht eventuell Firewall-Regeln in
deinem Netz, unter einer neuen Adresse musst du dich neu anmelden, und bei Single Sign-on passt du die Weiterleitungsadresse beim Anbieter an. In einem
HA-Paar lässt sich nur der Zertifikatsmodus ändern, auf dem Primary. Ein Wert, den eine eigene Compose-Datei setzt, lässt sich hier nicht ändern.

**Ausgesperrt? `./opnexus proxy revert`** auf dem Server nimmt die offene Änderung zurück oder, wenn keine offen ist, die letzte. Das Webinterface wird
dafür nicht gebraucht. Ohne Updater-Dienst überwacht der Befehl selbst eine auf der Konsole gemachte Änderung; startet der Server während der
Bestätigungsfrist neu, läuft nichts, bis du einen Befehl aufrufst: der nächste `./opnexus proxy`-Befehl nimmt die überfällige Änderung zurück,
ebenso `update`, `rollback`, `restore`, `cert install`/`remove` oder ein `ha`-Befehl, der eine abgeschlossene Konfiguration braucht, bevor er seine
eigene Arbeit beginnt.

Während einer dieser Befehle die Installation umbaut, wird ein weiterer abgewiesen. Ausnahme ist die Notfall-Übernahme `./opnexus ha promote`: sie
warnt und macht weiter, damit ein hängender Befehl auf dem Standby sie nicht blockiert.

Die Werte lassen sich weiterhin von Hand in der `.env` ändern:

```bash
OPNEXUS_SITES=10.0.0.5, opnexus.lan     # alle Adressen (IP und/oder Namen)
OPNEXUS_DEFAULT_SNI=10.0.0.5            # die primäre; Browser senden bei reiner IP keinen Namen
FRONTEND_ORIGIN=https://10.0.0.5,https://opnexus.lan
COOKIE_SECURE=true
TRUST_PROXY_HEADERS=true
```

Danach `docker compose up -d`. Ein Name ohne DNS braucht auf dem Client einen
Eintrag in der Hosts-Datei. `TRUST_PROXY_HEADERS=true` darf nur gesetzt sein, wenn
ein Proxy davor steht, der `X-Forwarded-For` selbst setzt; der bundled Proxy tut das.
Sonst könnte jeder Client die Anmeldesperre mit einer gefälschten Kopfzeile umgehen.

**Ein Zertifikat für alle Adressen.** Der Proxy stellt **ein** Zertifikat aus, das jede Adresse aus `OPNEXUS_SITES`
(und `OPNEXUS_DEFAULT_SNI`) enthält, signiert von derselben internen CA. Ein Browser, der eine reine IP-Adresse aufruft, sendet keinen
Namen; ein Zertifikat je Adresse würde dann für jede Adresse das der Standard-Adresse zeigen, bei einem HA-Paar bekäme die gemeinsame Adresse (VIP)
trotz importierter CA eine Warnung. Das Zertifikat gilt zwei Jahre und erneuert sich 90 Tage vor Ablauf selbst (der Proxy startet dafür kurz
neu). Eine geänderte `OPNEXUS_SITES` stellt beim nächsten Start des Proxys ein neues aus. Die Root-CA bleibt gleich, es muss nichts neu importiert
werden. Bei einem HA-Paar stellt jeder Knoten sein eigenes Zertifikat für die VIP und die eigene Adresse aus, mit der CA, die der Abgleich auf beiden
Knoten gleich hält. `OPNEXUS_WEB_CERT=internal` in der `.env` bringt ein Zertifikat je Adresse zurück.

**Ein eigenes Zertifikat.** Für ein Zertifikat der Firmen-CA oder eines, das anderswo ausgestellt wurde (etwa von Let's Encrypt auf einem anderen
Rechner): in der Weboberfläche **Einstellungen › Webzertifikat** öffnen (braucht den Updater-Dienst, siehe „Updates per Klick“), **Eigenes Zertifikat
einspielen** wählen, Zertifikatskette (PEM, Zertifikat zuerst) und privaten Schlüssel (PEM, **ohne** Passphrase) einfügen oder als Datei wählen und **Prüfen**
drücken. Der Dialog zeigt, was er gefunden hat (Subjekt, Ablauf, Adressen und welche deiner Adressen das Zertifikat nicht abdeckt); **Einspielen** wird nur für
genau das Geprüfte frei. Der Proxy startet bis zu eine Minute neu, die Seite meldet, wann das Zertifikat aktiv ist. Ein Browser, der dem Aussteller nicht
vertraut, zeigt danach eine Warnung. **Zurück zum internen Zertifikat** macht es rückgängig. Der private Schlüssel läuft einmal durch OPNexus und wird nur im Volume
des Proxys gespeichert; er steht in keinem Protokoll und nicht im Audit. Dasselbe auf der Kommandozeile: die beiden Dateien auf den Server legen und ausführen

```bash
./opnexus cert install --cert fullchain.pem --key privkey.pem
./opnexus cert status        # Quelle, Adressen, Ablauf, Fingerabdruck
./opnexus cert remove        # zurück zum Zertifikat der internen CA
```

`cert install` prüft zuerst die Dateien (lesbar, der Schlüssel gehört zum Zertifikat, nicht abgelaufen, für welche deiner Adressen es gilt), schreibt sie
in das Volume des Proxys, startet den Proxy neu und **sieht nach, was der Proxy tatsächlich ausliefert**. Liefert er das neue Zertifikat nicht aus,
wird alles zurückgenommen und der vorherige Zustand wiederhergestellt. Ein Zertifikat, das nur für einige deiner Adressen gilt, wird mit einer Warnung
eingespielt, die die übrigen nennt; eines, das für keine gilt, wird abgelehnt. Ein eigenes Zertifikat erneuert sich nicht selbst: vor dem Ablauf `cert install`
erneut ausführen (`cert status` zeigt die verbleibenden Tage). Bei einem HA-Paar gibt der Primär das Zertifikat und die Einstellung mit dem regelmäßigen
Abgleich (alle 5 Minuten, sofort mit `./opnexus ha sync`) an den Standby weiter. Die Installation braucht OPNexus 1.41 oder neuer (der Befehl sagt es, wenn
die Compose-Datei älter ist). Der Befehl setzt `OPNEXUS_WEB_CERT=custom` in der `.env`; fehlen die Dateien oder sind sie beim Start ungültig, fällt der
Proxy auf das Zertifikat der internen CA zurück und nennt den Grund in `docker compose logs proxy`. Bei einem HA-Paar arbeiten Oberfläche und Befehl am Primär; der Standby zeigt das Zertifikat an und überlässt Änderungen dem Primär.

**Sichern:** Der Schlüssel der internen CA liegt im Volume `caddy_data`. Geht er
verloren, entsteht eine neue CA, und alle Clients müssen sie neu importieren.

**Eigener Reverse-Proxy.** Statt des mitgelieferten Proxys kannst du einen eigenen
verwenden (z. B. Caddy mit Let's-Encrypt-Zertifikat). Backend (`127.0.0.1:8100`)
und Frontend (`127.0.0.1:3100`) bleiben dann hinter ihm:

```
opnexus.example.com {
    reverse_proxy /api/* localhost:8100
    reverse_proxy localhost:3100
}
```

In der `.env`: `FRONTEND_ORIGIN=https://opnexus.example.com`, `COOKIE_SECURE=true`,
`TRUST_PROXY_HEADERS=true`. OPNexus nimmt den **letzten** Eintrag von `X-Forwarded-For`, den dein Proxy anhängt (nginx:
`$proxy_add_x_forwarded_for`); bei mehreren Proxys hintereinander muss der unmittelbar vor OPNexus die Adresse des Clients
weitergeben.

**Der Hinweis zu `X-Forwarded-For`.** Kommen Anfragen über einen Proxy, dem OPNexus nicht vertraut, sagt **Einstellungen › Anmeldung** das: Alle
fehlgeschlagenen Anmeldungen zählen dann auf eine Adresse, die des Proxys. Beim mitgelieferten Proxy setzt du die Adresse mit `./opnexus address <IP-oder-Name>`;
der Befehl vertraut dem Proxy nur, wenn der mitgelieferte Proxy der einzige Weg zum Backend ist. Bei einem eigenen Proxy setzt du `TRUST_PROXY_HEADERS=true`,
aber nur, wenn OPNexus ausschließlich über diesen Proxy erreichbar ist.

**Ohne TLS (nur für vertrauenswürdige Testnetze).** `BIND_ADDRESS=0.0.0.0` in der
`.env` veröffentlicht Frontend (3100) und Backend (8100) im Netz,
`FRONTEND_ORIGIN=http://<ip>:3100` erlaubt den Zugriff. Das Sitzungs-Cookie geht
dann unverschlüsselt über das Netz; für ein nicht vertrauenswürdiges Netz oder das
Internet ist das nicht geeignet.

---

## Betriebseinstellungen im Webinterface

**Einstellungen** (Menü *Verwaltung › Einstellungen*) sind eine Übersicht mit Suche; jede Aufgabe hat eine eigene Seite mit eigener Adresse (seit 1.48). Jeder
kann sein eigenes Konto ändern; die übrigen Seiten sind für Admins. Vieles, wofür früher die `.env` des Servers nötig war, stellst du hier ein.

| Gruppe | Seiten |
| --- | --- |
| Mein Konto | **Passwort & 2FA** (siehe [Zwei-Faktor-Anmeldung](#zwei-faktor-anmeldung)), **Darstellung** (hell, dunkel, System; Sprache Deutsch oder Englisch). Die Wahl gilt für dein Konto. |
| Meldungen | **Kanäle** (Webhook, E-Mail, weitere Kanäle, eingeklappt darunter *Überwachung von außen und Mail*), **Ereignisse** (was gemeldet wird, Prüfintervall, Sprache der Nachrichten), **Grenzwerte** (Schwellen, Entprellung, beobachtete Dienste, *Zeitpunkt der Alarme*). Siehe [Benachrichtigungen](#benachrichtigungen). |
| Arbeitsweise | **Aufgabentrennung**, **Freigaben**, **Regel-Lebenszyklus** (mit *Regel-Bereinigung*), **Funktionen** (Blueprints), **Guarded Change**. |
| Server | **Anmeldung** (Sitzungen, Schutz vor Rateversuchen), **Single Sign-on**, **Adresse & Proxy**, **Webzertifikat**, **Firewall-Oberflächen**, **Betrieb** (*Ausrollen und Firewall-Zugriff*, *Messungen und Aufbewahrung*), **Log-Erfassung**, **Sicherungen**, **Git-Export**, **Audit-Export**, **OPNexus-Update**, **Hochverfügbarkeit**. |

Rollen stehen seit 1.48 unter *Verwaltung › Benutzer & Rollen*. Alte Links auf `/settings#…` führen auf die neue Seite. Am Fuß der Übersicht stehen
*Einrichtungsassistent* und *Über OPNexus*.

**Die Zahlenwerte** mit Standard und erlaubtem Bereich (das Feld zeigt beides):

| Einstellung | Seite › Block | Standard | Erlaubt |
| --- | --- | --- | --- |
| Sitzungsdauer | Anmeldung | 30 Tage | 1–365 |
| Abmelden bei Untätigkeit (seit 1.48, siehe [Anmeldung](#anmeldung)) | gleich | 0 = aus | 0 oder 5–1440 min |
| Fehlversuche je Konto | gleich | 5 | 3–50 |
| Fehlversuche je Absender | gleich | 20 | 5–500 |
| Zeitfenster für Fehlversuche | gleich | 300 s | 60–3600 |
| Sperrdauer | gleich | 300 s | 60–86400 |
| Bestätigungsfrist beim Ausrollen | Betrieb › Ausrollen und Firewall-Zugriff | 180 s | 60–1800 |
| Gleichzeitige Firewalls beim Ausrollen (seit 1.48) | gleich | 8 | 1–8 |
| Zeitlimit für Firewall-Anfragen | gleich | 10 s | 5–120 |
| Sicherungen vor Updates | gleich | 5 | 1–50 |
| Warnen, wenn Alias-Tabellen sich füllen (siehe [Kapazitätsprüfung](#kapazitätsprüfung-vor-dem-ausrollen-eines-alias-seit-143)) | gleich | 80 % | 50–99 |
| Messintervall Systemauslastung | Betrieb › Messungen und Aufbewahrung | 60 s | 30–3600 |
| Messwerte aufbewahren | gleich | 30 Tage | 1–365 |
| Jeden Messwert behalten (seit 1.48) | gleich | 7 Tage | 1–365 |
| Intervall Regelverlauf | gleich | 900 s | 60–86400 |
| Alarm: DHCP-Bereich voll ab | gleich | 90 % | 50–99 |
| Intervall der Versionsprüfung | gleich | 12 h | 1–168 |
| Frist für eine ausstehende HA-Synchronisation (siehe [Cluster-Knoten abgleichen](#cluster-knoten-abgleichen)) | Grenzwerte › Zeitpunkt der Alarme | 24 h | 1–168 |
| Zeitlimit Mailversand | Kanäle › Überwachung von außen und Mail | 10 s | 5–120 |

Die übrigen Einstellungen dieser Blöcke: *Heartbeat-Adresse* und *CA des Mailservers* (PEM einfügen) unter *Überwachung von außen und Mail*; Log-Erfassung,
Regel-Bereinigung, Backups, Audit-Export, SSO, Rollen, das Webzertifikat und die Firewall-Oberfläche stehen auf den Seiten, die oben genannt sind,
und in den Kapiteln zum jeweiligen Thema ([Logs](#logs), [Ziele bereinigen](#ziele-bereinigen), [Konfigurationssicherungen der Firewalls](#konfigurationssicherungen-der-firewalls),
[Audit-Export](#audit-export), [Single Sign-on](#single-sign-on-oidc), [Rollen](#rollen), [Freigaben](#freigaben-vier-augen-seit-143), [Regel-Lebenszyklus](#regel-lebenszyklus-besitzer-ticket-prüfung-und-ablauf-seit-143), [Zertifikat festsetzen](#zertifikat-festsetzen-pinning) für Firewalls und
[Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls) für das eigene Zertifikat von OPNexus, [Firewall-Oberfläche über OPNexus](#firewall-oberfläche-über-opnexus)).

Jedes Feld nennt Standard und erlaubten Bereich; „Auf Standard zurücksetzen“ nimmt eine Änderung zurück. Änderungen
gelten sofort (spätestens nach 15 Sekunden auch in einem zweiten Backend) und stehen im Audit-Log; die Heartbeat-
Adresse und die CA nur als „gesetzt“. Ändern dürfen nur Admins.

**Speichern bleibt grau, bis sich etwas geändert hat.** Das gilt für alle Einstellungsbereiche und für jeden Bearbeiten-Dialog in OPNexus: Der Speichern-Knopf wird
nach der ersten Änderung aktiv und wieder grau, wenn du sie zurücknimmst. Nach einem fehlgeschlagenen Speichern bleibt er aktiv, damit nichts verloren geht. Neu anlegen
ist nie gesperrt, und ein wiederhergestellter älterer Stand ist sofort speicherbar.

**Zwei Leute bearbeiten gleichzeitig.** Ein Bearbeiten-Dialog oder Einstellungsformular merkt sich die Version, aus der es gefüllt wurde. Hat jemand anderes dasselbe Objekt inzwischen gespeichert, wird dein Speichern **abgelehnt**, statt das andere zu überschreiben, mit dem Hinweis *Inzwischen geändert*, der nennt, wer wann gespeichert hat („*X* hat das um *T* gespeichert, nachdem du es geöffnet hast“). Deine Eingaben bleiben stehen; **Neu laden** holt die aktuellen Werte (sie ersetzen, was du getippt hast). Seit 1.42 gilt das für Regeln, Aliase, NAT, VPN, Zertifikate, Firewalls, Hierarchie-Gruppen, Wartungsfenster, Host-Variablen, Benachrichtigungskanäle und Rollout-Pläne; **seit 1.43 auch** für Gerätegruppen, die Rolle eines Kontos, eigene Rollen und die Einstellungsformulare (Aufgabentrennung, Benachrichtigungen, Single Sign-on, Systemeinstellungen, Firewall-Oberfläche, Backups, Audit-Export, Log-Erfassung, das Overlay-Netz mit seinen Peers, die Versionsprüfung, Freigaben). Wer und wann kommt aus dem Objekt selbst oder aus dem Audit-Protokoll; wo keins von beiden es weiß (Log-Erfassung, Overlay-Einstellungen, Hierarchie-Gruppen), sagt der Hinweis nur, dass jemand anderes gespeichert hat. Geheimnisse gehen nur als Hash in die Version ein. Ein Skript, das keine Version sendet, wird nicht geprüft (siehe [REST-API: Fehler und Konflikte](#rest-api-fehler-und-konflikte)).

Steht ein Wert **in der `.env`**, gilt weiterhin dieser; das Feld ist dann gesperrt und zeigt „vom Server“. So bleiben
automatisiert eingerichtete Server steuerbar. Adressen und Ports von OPNexus haben eine eigene Seite mit Bestätigung (siehe
[Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls)). Bewusst **nur** in der `.env` bleiben: die übrigen TLS- und Proxy-Einstellungen, der Datenbank-Zugang, das erste Admin-Konto,
die Zusatzdienste (`COMPOSE_PROFILES`) und die Notausgänge (`ALLOW_INSECURE_*`, `OPNEXUS_RUN_AS_ROOT`).

## Konfiguration (`.env`)

Alle Einstellungen stehen in der `.env` neben der `docker-compose.yml`. Nach einer
Änderung `docker compose up -d` ausführen.

| Variable | Bedeutung |
| --- | --- |
| `POSTGRES_PASSWORD` | **Pflicht.** Passwort der Datenbank. Der Start verweigert sich ohne Wert. |
| `POSTGRES_DB`, `POSTGRES_USER` | Datenbank- und Benutzername (Standard `opnexus`). Wirken nur beim allerersten Start eines leeren Volumes, siehe [Datenbank-Namen](#datenbank-namen). |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | Erstes Konto. Ohne Passwort wird eines erzeugt. Gilt nur beim Anlegen des ersten Kontos. |
| `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI` | Adressen für den TLS-Proxy, siehe oben. |
| `PROXY_BIND_ADDRESS`, `PROXY_HTTPS_PORT`, `PROXY_HTTP_PORT` | Schnittstelle und Ports des Proxys (Standard `0.0.0.0`, 443, 80). Einstellbar im Webinterface und mit `./opnexus proxy`. |
| `PROXY_HTTP_BIND_ADDRESS` | Nur die Schnittstelle des HTTP-Ports; leer = wie `PROXY_BIND_ADDRESS`, `127.0.0.1` schaltet die Umleitung für das Netz ab. |
| `FRONTEND_ORIGIN` | Exakte Ursprünge (`https://…`, kommagetrennt), von denen API-Anfragen kommen dürfen. Ohne Wert akzeptiert das Backend nur `localhost`. |
| `COOKIE_SECURE` | `true`, sobald OPNexus nur über HTTPS genutzt wird. |
| `TRUST_PROXY_HEADERS` | `true` nur hinter einem Proxy, der `X-Forwarded-For` setzt. |
| `BIND_ADDRESS` | Schnittstelle für Backend und Frontend (Standard `127.0.0.1`). |
| `BACKEND_PORT`, `FRONTEND_PORT` | Host-Ports (Standard 8100 und 3100), z. B. für eine zweite Instanz. |
| `OPNEXUS_IMAGE_REPO`, `OPNEXUS_VERSION` | Registry und Version der Release-Images. `OPNEXUS_VERSION` ist die „Spur“, siehe [Updates](#opnexus-aktualisieren). |
| `UPDATE_CHECK_URL`, `UPDATE_CHECK_INTERVAL_HOURS` | Hinweis auf neue Versionen, standardmäßig **aus**. Beides auch im Webinterface (Versionsprüfung bzw. Betriebseinstellungen). Die Adresse in der `.env` hat Vorrang; das Intervall dort ist nur der Standard, den das Webinterface überschreiben kann. |
| `COMPOSE_PROFILES=updater` | Aktiviert den optionalen Updater für Updates per Klick. |
| `HEARTBEAT_URL` | Heartbeat-Adresse, siehe [Ausfall von OPNexus bemerken](#ausfall-von-opnexus-bemerken-heartbeat). Einfacher im Webinterface (Betriebseinstellungen); ein Wert hier hat Vorrang. |
| `OPNEXUS_RUN_AS_ROOT` | `1` lässt das Backend wie in älteren Versionen als root laufen. Normalerweise läuft es als unprivilegierter Benutzer (uid 10001) und stellt seine Datenvolumes beim Start selbst darauf um. Nur für Sonderfälle, etwa Datenverzeichnisse, die sich nicht umstellen lassen. |
| `ALLOW_INSECURE_FIREWALL_URLS` | Erlaubt `http://`-Adressen für Firewalls. Nur für isolierte Labore. |
| `SMTP_CA_FILE`, `ALLOW_INSECURE_SMTP_AUTH` | Eigene CA für den Mailserver (einfacher: PEM in den Betriebseinstellungen einfügen; die Datei hier hat Vorrang) bzw. SMTP-Anmeldung ohne Verschlüsselung (bleibt standardmäßig gesperrt). |

---

## Benutzer, Rollen und Anmeldung

Wer was darf und wie sich Leute anmelden: die eingebauten und eigene Rollen, Single Sign-on, Aufgabentrennung, die Freigabe von Änderungen durch eine zweite Person, Benutzerverwaltung, Passwörter und Zwei-Faktor-Anmeldung, und was zu tun ist, wenn der Zugang verloren ist.

### Rollen

Es gibt drei:

| Rolle | Darf |
|---|---|
| `admin` | alles, inklusive Benutzer, Einstellungen, Hosts anlegen/löschen, OPNexus-Update, Roh-Download von Konfigurationssicherungen |
| `operator` | ausrollen und betreiben: Regeln, Aliase, NAT, VPN, Zertifikate, Wartung, Sicherungen, Sicherheitsprüfung. **Nicht:** Benutzer, Einstellungen (Benachrichtigungen, Backups, Audit-Export, Logs), Hosts anlegen/ändern/löschen, OPNexus-Update, Roh-Backups herunterladen |
| `read_only` | sieht alles, ändert nichts |

Ein Nur-Lesen-Benutzer kann nichts ändern: alle Schreibaktionen sind in der
Oberfläche gesperrt und werden vom Backend mit 403 abgelehnt. Ein Operator bekommt bei
den Admin-Aktionen ebenfalls 403 („erfordert die Rolle Admin“); der Versuch steht im
Audit. Nur das eigene Passwort sowie Farbschema und Sprache bleiben für jede Rolle änderbar.

### Eigene Rollen (seit 1.42)

Unter Verwaltung › Benutzer & Rollen › Rollen stehen die drei eingebauten Rollen, und du kannst weitere anlegen. Eine Rolle ist eine
Auswahl von Rechten; ein Konto hat genau eine Rolle. Typische Beispiele: ein *Prüfer*, der nur das Audit-Protokoll und den Änderungsbericht
liest, ein *Entwurfsersteller*, der Regeln vorbereitet, aber nicht ausrollen darf, ein *Netzwerkteam*, das VPN und Zertifikate verwaltet, aber nie Regeln anfasst.

- **Anlegen:** *Neue Rolle* (oder *Als neue Rolle kopieren* von einer eingebauten oder eigenen Rolle), Namen vergeben, Rechte ankreuzen, speichern. Die
  Rechte sind nach Bereichen gruppiert und als *ansehen*, *vorbereiten*, *ausrollen* oder *verwalten* gekennzeichnet; *vorbereiten* ändert nur Entwürfe in OPNexus,
  *ausrollen* bringt Änderungen auf Firewalls, *verwalten* bestimmt, wer was darf und wohin OPNexus Daten sendet.
- **Eine Änderung gilt ab der nächsten Anfrage.** Alle Konten mit dieser Rolle sind sofort betroffen, eine neue Anmeldung ist nicht nötig. Eine eigene Rolle gibst du einem Konto unter Verwaltung › Benutzer & Rollen oder ordnest sie einer SSO-Gruppe zu.
- **Niemand vergibt mehr, als er selbst hat.** Du kannst nur Rechte ankreuzen, die du selbst hast; einem Konto kannst du keine Rolle geben, die mehr enthält als deine. Was eine Rolle schon hat, bleibt und lässt sich wegnehmen, aber nur durch jemanden, der alles hat, was die Rolle enthält. Dasselbe gilt für Konten: Wer Benutzer verwalten darf, kann Passwort oder zweiten Faktor zurücksetzen, die Rolle ändern oder löschen nur bei Konten, deren Rolle nicht mehr enthält als die eigene (eine „Helpdesk“-Rolle kann also keinen Administrator übernehmen); die eigene Rolle ändert niemand. Die Einstellungen der Einmalanmeldung (SSO) zu ändern gilt als Vergabe aller Rollen der Gruppenliste und verlangt dasselbe.
- **Eingebaute Rollen lassen sich nicht ändern oder löschen** (kopiere sie stattdessen). Eine Rolle, die ein Konto oder eine SSO-Gruppe verwendet, lässt sich nicht löschen; die Meldung nennt die Anzahl.
- **API-Token können nie mehr als ihr Konto.** Ein Token hat die Rechte seines Bereichs (*read*, *ausrollen*, *admin*), die auch das Konto hat. Eine Rolle ohne Ausroll-Rechte gibt auch ihren Token keine, egal welcher Bereich gewählt wurde. Rechte, die Geheimnisse offenlegen (Roh-Backups, Benachrichtigungseinstellungen), gehören nie zu einem Token unterhalb des Bereichs *admin*, und einige Aktionen (Token verwalten, eigenes Passwort ändern, eine Bereinigung bestätigen) gehen nur in einer Browser-Sitzung.
- **Im Zweifel verboten.** Eine Anfrage an einen Endpunkt, dem kein Recht zugeordnet ist, wird abgelehnt.
- **Was eine Rolle sieht, folgt dem, was sie lesen darf (seit 1.43).** Der Katalog hat 64 Rechte (seit 1.48 zusätzlich `guarded_change.read`, `guarded_change.write`, `guarded_change.operate`; eigene Rollen bekommen sie beim Update passend zu ihren `policy.*`-Rechten). Die **Suche** liefert nur Treffer aus den Bereichen, deren Leserecht die Rolle hat (Firewalls und ihre DNS-Namen `hosts.read`; Regeln, Aliase, NAT, Gruppen und Hierarchie `policy.read`; VPN `vpn.read`; Zertifikate `certificates.read`), und fragt die anderen nicht einmal ab, sodass weder Treffer noch ihre Zahl verraten, was die Rolle nicht lesen darf; das MCP-Suchwerkzeug und Tokens folgen (das MCP-Werkzeug liefert keine DNS-Namen). Auf dem **Dashboard** braucht die Aktivität aus dem Audit-Protokoll `audit.read`, und jede Art offener Aktion braucht das Leserecht ihrer eigenen Seite (`policy.read`, `vpn.read`, `maintenance.read`); eine Karte, die die Rolle nicht lesen darf, ist nicht leer, sondern gesperrt: Sie zeigt ein Schloss und sagt, welches Recht fehlt (seit 1.47, siehe [Dashboard](#dashboard)). Eine **geplante Wartung** wird zur Fälligkeit noch einmal geprüft: Hat das Konto, das sie geplant hat, `maintenance.execute` nicht mehr, wird nichts an die Firewall gesendet, der Lauf als *übersprungen* markiert, die Ablehnung im Audit festgehalten und die Benachrichtigung *Geplante Wartung nicht ausgeführt* gesendet. Die eingebauten Rollen sind davon nicht betroffen.
- **Im Audit.** Anlegen, Ändern und Löschen einer Rolle steht mit den Rechten davor und danach im Audit.

Die Rechte und wer sie standardmäßig hat (¹ = der Operator hat es nur, solange *Operatoren dürfen Änderungen selbst ausrollen* eingeschaltet ist):

| Recht | Art | Was es erlaubt | `admin` | `operator` | `read_only` |
|---|---|---|---|---|---|
| `hosts.read` | ansehen | Firewalls, ihren Status und ihre Daten sehen | ✔ | ✔ | ✔ |
| `hosts.leases` | ansehen | Die DHCP-Leases mit MAC-Adressen und Gerätenamen sehen (personenbezogene Daten; kein Token unterhalb des Bereichs *admin* hat es) | ✔ | ✔ | ✔ |
| `hosts.accounts` | ansehen | Die Benutzer- und Gruppennamen der Firewalls in der Einstellungsmatrix der Flotte sehen (personenbezogene Daten; kein Token unterhalb des Bereichs *admin* hat es; über MCP nicht erreichbar) | ✔ | ✔ | ✔ |
| `hosts.prepare` | vorbereiten | Firewalls sichern, Wiederherstellungen vorbereiten, Tests ausführen sowie Host-Variablen und ähnliche Entwürfe bearbeiten | ✔ | ✔ | – |
| `hosts.operate` | ausrollen | Firewalls bedienen: Dienste, Boot-Umgebungen, Schnittstellen-, DNS- und DHCP-Änderungen | ✔ | ✔ ¹ | – |
| `hosts.manage` | verwalten | Firewalls anlegen, ändern und entfernen | ✔ | – | – |
| `hosts.gui` | verwalten | Die Weboberfläche einer Firewall über OPNexus öffnen | ✔ | – | – |
| `accounts.write` | vorbereiten | Entwürfe von Firewall-Konten und -Gruppen anlegen, ändern und übernehmen (es wird nichts auf eine Firewall geschrieben; personenbezogene Daten; kein Token unterhalb des Bereichs *admin* hat es) | ✔ | ✔ | – |
| `accounts.deploy` | ausrollen | Firewall-Konten und -Gruppen ausrollen, entfernen, ein Passwort setzen oder ersetzen, einen zweiten Faktor einrichten oder entfernen, einen API-Schlüssel anlegen oder widerrufen, das Ticket für eine solche Aktion anfragen (nur Administratoren; kein Token unterhalb des Bereichs *admin* hat es) | ✔ | – | – |
| `ids.write` | vorbereiten | IDS/IPS-Profile anlegen, ändern und übernehmen, das Download-Token setzen, ein Rollout in Wellen planen, eine Welle bestätigen und ein Rollout sofort zurücknehmen (bis zu einem Rollout wird nichts auf eine Firewall geschrieben) | ✔ | ✔ | – |
| `ids.deploy` | ausrollen | Ein IDS/IPS-Profil auf eine Firewall oder in Wellen ausrollen, ein Wellen-Rollout fortsetzen oder abbrechen, Regeln jetzt laden, einen bestätigten Rollout zurücknehmen, ein Profil von einer Firewall entfernen | ✔ | ✔ ¹ | – |
| `policy.read` | ansehen | Regeln, Aliase, NAT und die Regel-Analyse sehen | ✔ | ✔ | ✔ |
| `policy.write` | vorbereiten | Regeln, Aliase, NAT und Gruppen vorbereiten (nichts erreicht eine Firewall) | ✔ | ✔ | – |
| `policy.deploy` | ausrollen | Regeln, Aliase und NAT auf Firewalls ausrollen, zurücknehmen, löschen | ✔ | ✔ ¹ | – |
| `policy.cleanup` | verwalten | Eine Regel-Bereinigung ausführen und wiederherstellen | ✔ | – | – |
| `policy.recertify` | vorbereiten | Eine Regel als geprüft markieren (Regel-Lebenszyklus) | ✔ | ✔ | – |
| `vpn.read` | ansehen | VPN-Tunnel und -Instanzen sehen | ✔ | ✔ | ✔ |
| `vpn.write` | vorbereiten | VPN-Tunnel und -Instanzen vorbereiten | ✔ | ✔ | – |
| `vpn.deploy` | ausrollen | VPN-Konfiguration auf Firewalls ausrollen und entfernen | ✔ | ✔ ¹ | – |
| `certificates.read` | ansehen | Zertifikate und ACME-Konten sehen | ✔ | ✔ | ✔ |
| `certificates.write` | vorbereiten | Zertifikate und ACME-Konten vorbereiten | ✔ | ✔ | – |
| `certificates.deploy` | ausrollen | Zertifikate auf Firewalls verteilen, signieren und erneuern | ✔ | ✔ ¹ | – |
| `maintenance.read` | ansehen | Wartungsfenster, Rollouts und Firmware-Stand sehen | ✔ | ✔ | ✔ |
| `maintenance.plan` | vorbereiten | Wartungsfenster und Firmware-Rollouts planen | ✔ | ✔ | – |
| `maintenance.execute` | ausrollen | Updates, Neustarts, CARP-Umschaltungen und Rollouts ausführen | ✔ | ✔ ¹ | – |
| `logs.read` | ansehen | Die Firewall-Logs lesen | ✔ | ✔ | ✔ |
| `logs.settings` | verwalten | Ändern, wie Logs gesammelt und aufbewahrt werden | ✔ | – | – |
| `audit.read` | ansehen | Das Audit-Protokoll und den Änderungsbericht lesen | ✔ | ✔ | ✔ |
| `audit.export` | verwalten | Den Audit-Export an Syslog oder Webhook einrichten | ✔ | – | – |
| `security.read` | ansehen | Sicherheitsbefunde und Compliance sehen | ✔ | ✔ | ✔ |
| `security.check` | vorbereiten | Sicherheitsprüfungen und Scans starten | ✔ | ✔ | – |
| `backups.read` | ansehen | Die Liste der Konfigurationssicherungen sehen | ✔ | ✔ | ✔ |
| `backups.run` | vorbereiten | Sicherungen erstellen, vergleichen und wiederherstellen | ✔ | ✔ | – |
| `backups.settings` | verwalten | Zeitplan und Aufbewahrung der Sicherungen ändern | ✔ | – | – |
| `backups.download` | ansehen | Eine rohe Konfigurationssicherung herunterladen (enthält Passwort-Hashes und Schlüssel) | ✔ | – | – |
| `backups.baseline` | vorbereiten | Die Referenzsicherung (Basislinie) einer Firewall festlegen oder beenden | ✔ | ✔ | – |
| `config.export` | ansehen | Die OPNexus-Konfiguration als Code exportieren und einen Import planen | ✔ | ✔ | ✔ |
| `config.apply` | verwalten | Einen Konfigurations-als-Code-Import anwenden | ✔ | – | – |
| `mcp.use` | ansehen | Die MCP-Schnittstelle nutzen (nur lesend) | ✔ | ✔ | ✔ |
| `metrics.read` | ansehen | Die Prometheus-Metriken lesen | ✔ | ✔ | ✔ |
| `notifications.read` | ansehen | Benachrichtigungskanäle und -einstellungen sehen (sie enthalten Webhook- und Mail-Daten) | ✔ | ✔ | ✔ |
| `notifications.ack` | vorbereiten | Alarme quittieren und die Meldungen einer Firewall befristet stummschalten | ✔ | ✔ | – |
| `reports.read` | ansehen | Die geplanten Berichts-Mails und ihre Empfänger sehen (Adressen; nie bei einem Token unterhalb des Umfangs *admin*) | ✔ | ✔ | ✔ |
| `reports.plan` | vorbereiten | Berichte nach Zeitplan planen, ändern, senden und löschen (zusätzlich ist das Leserecht des Berichts nötig) | ✔ | ✔ | – |
| `governance.read` | ansehen | Die Einstellungen zur Aufgabentrennung sehen | ✔ | ✔ | ✔ |
| `system_settings.read` | ansehen | Die Systemeinstellungen von OPNexus sehen | ✔ | ✔ | ✔ |
| `system.read` | ansehen | Version und Update-Informationen von OPNexus sehen | ✔ | ✔ | ✔ |
| `system.status` | ansehen | Den internen Status von OPNexus sehen | ✔ | – | – |
| `system.update` | verwalten | OPNexus selbst aktualisieren | ✔ | – | – |
| `ha.status` | ansehen | Den Hochverfügbarkeits-Status von OPNexus sehen | ✔ | – | – |
| `ha.manage` | verwalten | Die Hochverfügbarkeit von OPNexus einrichten und umschalten | ✔ | – | – |
| `settings.read` | ansehen | Die eigenen Einstellungen von OPNexus sehen | ✔ | ✔ | ✔ |
| `settings.view` | ansehen | Die Einstellungen mit Geheimnissen sehen (SSO, E-Mail, Export-Ziele) | ✔ | – | – |
| `settings.write` | verwalten | Einstellungen von OPNexus ändern: SSO, Benachrichtigungen, Aufgabentrennung, Zertifikate | ✔ | – | – |
| `users.read` | ansehen | Die Liste der Konten sehen | ✔ | ✔ | ✔ |
| `users.manage` | verwalten | Konten anlegen, ändern, entfernen und ihnen Rollen geben | ✔ | – | – |
| `tokens.manage` | verwalten | API-Token erstellen (jeder verwaltet seine eigenen; dieses Recht sieht alle) | ✔ | – | – |
| `roles.manage` | verwalten | Rollen anlegen, ändern und entfernen | ✔ | – | – |
| `approvals.read` | ansehen | Freigabe-Anträge sehen (nur die von Bereichen, deren Leserecht du hast) | ✔ | ✔ | ✔ |
| `approvals.request` | vorbereiten | Freigabe-Anträge stellen und zurückziehen (mit dem Schreibrecht des Bereichs) | ✔ | ✔ | – |
| `approvals.decide` | verwalten | Freigabe-Anträge freigeben und ablehnen (mit dem Recht des Aufrufs selbst; nur Browser-Sitzung) | ✔ | – | – |
| `guarded_change.read` | ansehen | Guarded Change: geschützte Änderungen, Prüfprofile, Alarme und Sperren sehen | ✔ | ✔ | ✔ |
| `guarded_change.write` | vorbereiten | Guarded Change: Prüfprofile anlegen und ändern, Vorschau und Vorabprüfung (ändert nichts an der Firewall) | ✔ | ✔ | – |
| `guarded_change.operate` | ausrollen | Guarded Change: geschützte Änderungen ausführen und abbrechen, Alarme und Konflikte quittieren bzw. auflösen. **Guarded Change gibt nie mehr Rechte:** zusätzlich braucht es das Ausroll-Recht des Bereichs – Regeln und Aliase `policy.deploy`, Routen, Gateways, Adressen, VLANs und virtuelle IPs `hosts.operate`, WireGuard `vpn.deploy` | ✔ | ✔ ¹ | – |


#### Dialoge, Schlösser und Texte (seit 1.47)

- **Dialog mit eingetippten Eingaben schließen.** Hast du in einem Dialog etwas eingetippt und drückst Esc, klickst auf das Schließen-Symbol oder daneben, fragt OPNexus zuerst *Änderungen verwerfen?*. *Weiter bearbeiten* bringt dich zurück ins Formular, *Verwerfen* schließt es. Dialoge ohne Änderung schließen sofort.
- **Klick neben einen Dialog.** Ein Klick auf den dunklen Bereich außerhalb eines Dialogs schließt ihn wie Esc: sofort, wenn nichts eingetippt wurde, sonst nach der Frage *Änderungen verwerfen?*. Wer die Maustaste im Dialog drückt und außerhalb loslässt (zum Beispiel beim Markieren von Text), schließt ihn nicht.
- **Nicht gespeicherte Eingaben in den Einstellungen.** Verlässt du einen Einstellungsbereich, folgst einem Menülink, drückst Esc in *Anpassen* des Dashboards, lädst neu oder schließt den Tab, während ein Formular Eingaben enthält, die nicht gespeichert sind, fragt OPNexus zuerst *Änderungen verwerfen?*. Das Häkchen *Versionsprüfung aktivieren* unter *System* gehört jetzt zum Formular und wird wie jede andere Karte mit *Speichern* gespeichert.
- **Testnachrichten nutzen das Formular.** *Webhook testen* und *E-Mail testen* in den Benachrichtigungs-Einstellungen senden mit den Werten, die du eingetippt hast, gespeichert oder nicht (ein Passwort oder Signaturschlüssel nur, wenn du einen eingetippt hast; nichts wird gespeichert oder wieder angezeigt). Das **gespeicherte** Passwort bzw. der gespeicherte Signaturschlüssel wird nur verwendet, wenn der Test genau an das gespeicherte Ziel geht (Webhook-Adresse; Mail-Host, Port, Benutzername und Verschlüsselung): für jedes andere Ziel gibst du das Geheimnis erneut ein - der Test sagt das. Ein Mail-Test an einen anderen Host oder Port wird wie eine Webhook-Adresse geprüft (keine Loopback-, Link-Local- oder Metadaten-Adressen) und sagt bei einem Fehler nur, dass die Nachricht an diesen Server nicht zugestellt werden konnte; er nimmt höchstens fünf gültige Empfänger, ist auf zehn Tests pro Konto und Minute begrenzt, und der Audit-Eintrag nennt den Ziel-Host (ohne Pfad, ohne Geheimnis). Ein fehlgeschlagener Test nennt die Ursache: Verbindung abgelehnt, keine Antwort rechtzeitig, Name nicht auflösbar, Zertifikats- oder TLS-Problem, HTTP-Status des Empfängers, Mail-Anmeldung abgelehnt.
- **Dokumentation.** Das Buch-Symbol im Menü (und im Kopf der Einstellungen) öffnet die Dokumentation auf docs.opnexus.dev in der Sprache der Oberfläche. Fehlt einer Rolle das Recht, einen Einstellungsbereich zu lesen, steht dort ein einziger Hinweis, was gesperrt ist, in Worten und ohne interne Schlüssel; eine eigene Rolle wird mit ihrem Namen genannt.
- **Absichtlich übergeben.** In der Host-Liste zeigt eine Firewall mit eingeschaltetem CARP-Wartungsmodus unter ihrem BACKUP-Zeichen *Absichtlich übergeben (CARP-Wartungsmodus ist an)*; eine Firewall, die bei eingeschaltetem Modus noch MASTER ist, sagt, dass die Übergabe nicht wirksam geworden ist.
- **Ein Schloss statt eines fehlenden Knopfs.** Fehlt deiner Rolle ein Recht, bleibt das Bedienelement sichtbar, aber ausgegraut mit Schloss-Symbol, und ein kurzer Hinweis oben auf der Seite sagt in einfachen Worten, was fehlt (zum Beispiel „Benutzer verwalten“). Das gilt auf den Seiten Regeln, Aliase, NAT, Gruppen, Hosts, Netzwerk, System, Konfiguration, Overlay und Updates.
- **Audit-Texte.** Jede Aktion im Audit hat einen lesbaren Namen. Fehlt für eine neue Aktion noch ein Text, zeigt das Audit eine aufgeräumte Fassung der Kennung statt der rohen; Entwickler finden solche Lücken mit `scripts/check_audit_texts.py`.
- **Update-Status.** Antwortet eine Firewall nicht, hört das Update-Center nach 45 Sekunden auf zu warten und bietet *Erneut versuchen* an.

### Single Sign-on (OIDC)

Unter Einstellungen › Single Sign-on verbindest du einen
Identitätsanbieter (Authentik, Keycloak, Entra ID, Google, …). Auf der Anmeldeseite erscheint dann ein
zusätzlicher Knopf („Mit … anmelden“). Du brauchst beim Anbieter einen Client mit dem Ablauf
*Authorization Code* (OPNexus nutzt zusätzlich PKCE) und trägst dort die angezeigte
Weiterleitungs-URI ein (`https://<dein-opnexus>/api/auth/oidc/callback`). In OPNexus gibst du
Aussteller-URL, Client-ID, Client-Geheimnis und die **Gruppennamen** an, die die Rollen Admin, Operator
und Nur-Lesen bekommen. „Anbieter testen“ prüft Discovery und Signaturschlüssel.

- **Rolle aus Gruppen, bei jeder Anmeldung:** die Gruppenliste unter Einstellungen › Single Sign-on (Gruppe → Rolle, eingebaute oder eigene Rolle) wird von oben nach unten gelesen, die erste passende Zeile gilt; wer in keiner der Gruppen ist,
  kommt nicht hinein (es wird auch kein Konto angelegt). Wird jemand aus der Gruppe entfernt, endet der Zugang
  bei der nächsten Anmeldung (laufende SSO-Sitzungen enden spätestens nach 12 Stunden; beim Anbieter gesperrte Personen
  daher zusätzlich in der Benutzerliste löschen).
- **Konten:** SSO-Benutzer werden bei der ersten Anmeldung angelegt (Kennzeichen „SSO“). Rolle und Passwort
  ändern sich nur beim Anbieter; die Zwei-Faktor-Anmeldung übernimmt der Anbieter. Ein SSO-Konto wird nie mit
  einem lokalen Konto gleichen Namens verknüpft: bei einem Namenskonflikt bekommt es ein Suffix (`~sso`).
- **Lokale Konten bleiben:** Die Anmeldung mit Benutzername und Passwort funktioniert weiter, etwa für den
  Notfall, wenn der Anbieter ausfällt.
- **Geprüft** werden Signatur (nur asymmetrische Verfahren, nie `none` oder HMAC), Aussteller, Zielgruppe, Ablauf
  und Nonce des ID-Tokens; jeder Anmeldeversuch (State) gilt genau einmal und 10 Minuten und ist über ein Cookie (bei HTTPS `__Host-opnexus-oidc-state`) an den Browser gebunden, der ihn gestartet hat; ein Aufruf ohne dieses Cookie scheitert immer. Gruppen kommen aus dem
  ID-Token, ersatzweise aus dem Userinfo-Endpunkt. Aussteller und Endpunkte müssen `https://` sein. Das ist
  gegen einen nachgebauten Anbieter getestet (inklusive gefälschter Token) und gegen echte Server von Keycloak 26 und
  Authelia 4.39 (Anmeldung, Rollen aus Gruppen, Rollenentzug, abgefangener Callback); andere Anbieter: melde, was bei deinem nicht klappt.
  Die Standard-Scopes sind `openid profile email`; die Gruppen müssen als Claim im ID-Token oder Userinfo ankommen
  (Keycloak: Mapper „Group Membership“ am Client; Entra ID: optionaler Gruppen-Claim). Anbieter, die Gruppen nur auf
  Anfrage senden (z. B. Okta, Authelia), brauchen zusätzlich den Scope `groups`.

### Aufgabentrennung

Einstellungen › Aufgabentrennung: Schaltest du „Operatoren dürfen Änderungen selbst
ausrollen“ aus, bereiten Operatoren Änderungen nur vor (anlegen, bearbeiten, Vorschau), und **nur ein Admin
rollt aus**: ausrollen, ein Rollout entfernen oder zurückrollen, Wartung ausführen oder planen,
Netzwerkänderungen anwenden. Die Ablehnung („nur ein Administrator“) steht im Audit. Das ist ein Zwei-Personen-Schritt
(Vorbereiten und Ausrollen durch verschiedene Personen), keine Freigabe-Warteschlange. Soll eine zweite Person jede einzelne Änderung ansehen,
bevor sie eine Firewall erreicht, schalte die [Freigaben](#freigaben-vier-augen-seit-143) ein.

### Freigaben (Vier-Augen, seit 1.43)

Ist die Freigabepflicht an, rollt niemand allein eine Konfigurationsänderung auf eine Firewall aus: Wer ausrollen will, **stellt einen Antrag**, und eine **zweite Person** mit Freigaberecht sieht genau, was sich ändern würde, und gibt frei oder lehnt ab. Das geht weiter als die [Aufgabentrennung](#aufgabentrennung), die nur entscheidet, *wer* ausrollen darf; Freigaben fügen *ein zweites Augenpaar für jede einzelne Änderung* hinzu.

**Standardmäßig aus.** Bei ausgeschalteter Pflicht verhält sich OPNexus genau wie bisher: kein Eintrag *Freigaben* im Menü, kein zusätzlicher Dialog, dieselben Antworten der API. Betreibst du OPNexus allein (ein Administrator), lass sie aus: Es gäbe niemanden, der freigibt. (Für genau einen Freigeber gibt es eine enge Ausnahme, siehe *Wer freigeben darf* unten.)

#### Einschalten

Einstellungen › **Freigaben** (seit 1.47 ein eigener Bereich; alte Links auf `#approvals` funktionieren weiter; braucht `settings.write`, also standardmäßig Admins):

| Einstellung | Bedeutung | Standard |
| --- | --- | --- |
| **Freigabepflicht** | *Aus*, *Alle Firewalls* oder *Ausgewählte Firewalls* (du hakst sie an). Bei *Ausgewählte* braucht eine Änderung eine Freigabe, wenn sie mindestens eine gewählte Firewall betrifft; **der Cluster-Partner einer gewählten Firewall ist immer dabei**, weil der nicht gewählte Knoten die Änderung sonst am Paar vorbeitragen könnte. | Aus |
| **Gilt für** | *Alle Konten* (echtes Vier-Augen-Prinzip, auch Administratoren stellen Anträge) oder *Nur Konten ohne Freigaberecht* (wer freigeben darf, rollt direkt aus; die anderen stellen Anträge: „Operator beantragt, Admin gibt frei“). | Alle Konten |
| **Selbstfreigabe erlauben, solange es nur einen Freigeber gibt** | Siehe *Wer freigeben darf*. | Aus |
| **Ein Antrag läuft ab nach** | Stunden, 1 bis 720. | 72 |
| **Bereiche unter der Pflicht** (seit 1.47; eingeklappt) | Welche Arten von Änderungen eine zweite Person brauchen: *Regeln, Aliase und NAT*, *VPN*, *Zertifikate*, *Netzwerk: Schnittstellen, DNS, DHCP*, *Benutzer und Gruppen der Firewalls*, *System: Tunables, Syslog, Cron*, *Plugins* und *IDS/IPS* (die Seite bietet einen Bereich an, sobald es in diesem Release eine Änderung dafür gibt). Angehakt heißt: unter der Pflicht; **standardmäßig sind alle Bereiche angehakt**, und ein Bereich, den eine spätere Version ergänzt, steht sofort unter der Pflicht. Mindestens ein Bereich bleibt angehakt (zum Ausschalten dient die Pflicht selbst). Eine Änderung, die mehrere Bereiche nennt (ein Sammelauftrag), braucht eine Freigabe, wenn einer davon angehakt ist. Entschieden wird in dieser Reihenfolge: Pflicht an, Bereich angehakt, Firewall unter der Pflicht. Ein Bereich ohne Haken wird direkt ausgerollt, wie bei ausgeschalteter Pflicht. | Alle |

Änderungen an diesen Einstellungen werden mit einer Versionsmarke gespeichert (zwei gleichzeitig Bearbeitende bekommen „inzwischen geändert“), stehen mit Vorher und Nachher im Audit und gehören **nicht** zur Konfiguration als Code. **Das Ausschalten der Pflicht zieht alle offenen Anträge zurück**, schreibt das Audit und löst die Benachrichtigung *Freigabepflicht ausgeschaltet* aus. Einen zweiten Notfall-Umweg an der Pflicht vorbei gibt es nicht: Der Schalter selbst ist der Ausweg, und ihn kann jeder mit `settings.write` bedienen, **in einer Browser-Sitzung**.

**Die Pflicht ändert nur ein Mensch, nie ein Skript.** Schreiben auf die Freigabe-Einstellungen (Route `settings/approvals`) beantwortet einen API-Token mit `403` (`API_TOKEN_SCOPE_FORBIDDEN`), egal welchen Bereich er hat, und das gilt auch fürs **Einschalten**; Lesen bleibt einem Token erlaubt. Solange die Pflicht an ist, gilt dasselbe für alles, was ihr von der Seite den Schutz nehmen könnte:

- Ein Token kann kein **Konto und keine Rolle mit `approvals.decide`** anlegen, ändern, zurücksetzen oder löschen, einer Rolle dieses Recht nicht wegnehmen und keine SSO-Gruppe auf eine solche Rolle zeigen lassen (in den Konto- und Rollen-Routen und in den Einstellungen des Single Sign-on, auch nicht durch einen Wechsel des Anbieters, während eine solche Zuordnung stehen bleibt). Konten und Rollen ohne das Recht bleiben für einen Token erreichbar. Die drei eingebauten Rollen kann niemand bearbeiten (`ROLE_BUILTIN`).
- Der Schalter *Neue Freigabe-Anträge und ihr Ausgang* in den Benachrichtigungs-Einstellungen ist bei aktiver Pflicht Sache einer Person (bei ausgeschalteter Pflicht eine gewöhnliche Einstellung).
- **Änderungen an Firewalls, die eine Firewall aus der Pflicht nähmen**, weist ein Token ab: eine Firewall aus ihrem Cluster lösen oder ihr einen anderen Cluster-Namen geben, wenn ihr dadurch die Pflicht entfällt (ihr Partner war nur über den Cluster erfasst), und eine Firewall löschen, die für die Pflicht gewählt ist. Eine Firewall mit **leerem Cluster-Namen** hat **keinen Cluster**; der leere Name wird als „keiner“ gespeichert und macht nie Firewalls zu Partnern.
- **Die Regel-Bereinigung** (siehe unten) kann ein Token nicht starten, solange die Pflicht für die Firewall gilt.

**Jede Abschwächung wird protokolliert und gemeldet.** Ausschalten, den Modus senken, eine Firewall aus der Auswahl nehmen (auch eine leere Auswahl, die als *aus* zählt), *Nur Konten ohne Freigaberecht*, Selbstfreigabe erlauben, einen Cluster-Partner lösen und das Löschen einer gewählten Firewall schreiben den Audit-Eintrag *Freigabepflicht abgeschwächt* (oder *ausgeschaltet*) mit Vorher und Nachher und senden die Benachrichtigung **Freigabepflicht abgeschwächt** (oder *ausgeschaltet*) an die gemeinsamen Kanäle. Diese Meldung hängt **nicht** vom Schalter der Antragsmeldungen ab: Wer diese stummschalten kann, darf die Pflicht nicht unbemerkt abschwächen können. Sie bleibt drei Tage offen. Einen Bereich abzuwählen, während die Pflicht an bleibt, ist ebenfalls eine Abschwächung (Code `areas_removed`); die Meldung nennt die Bereiche. Das Verschärfen der Pflicht oder das erneute Anhaken eines Bereichs ist keine Abschwächung.

#### Was eine Freigabe braucht

Jede Handlung, die die **Konfiguration einer Firewall vorwärts ändert** (insgesamt 63 Routen):

- **Regeln:** ausrollen (auch das Sammel-Ausrollen, das dann einen Antrag für alle Regeln braucht), von einer Firewall entfernen, eine ausgerollte Regel löschen.
- **Aliase, Portweiterleitungen, 1:1-NAT, Outbound-NAT, NPTv6, Kategorien, Hierarchie-Regeln:** ausrollen, von einer Firewall entfernen, löschen, wenn ausgerollt; bei Hierarchie-Regeln auch *Reihenfolge erneut durchsetzen*.
- **Eine Regel in der Live-Reihenfolge verschieben.**
- **Eine Abweichung von der Basislinie beheben** (Objekte zurückschreiben, die von Hand geändert wurden; Bereich *Regeln, Aliase und NAT*, braucht zusätzlich `backups.baseline`).
- **IPsec, OpenVPN und WireGuard:** ausrollen, von einer Firewall entfernen, löschen, wenn ausgerollt.
- **Zertifikate:** ein verwaltetes Zertifikat übertragen oder löschen; ACME-Konten (übertragen, registrieren, löschen) und ACME-Zertifikatsanfragen (übertragen, signieren, löschen). Einen Eintrag zu löschen, der nie auf die Firewall geschrieben wurde, berührt keine Firewall und braucht keine Freigabe.
- **IDS/IPS (seit 1.47):** ein Profil auf eine Firewall ausrollen, ein bestätigtes Ausrollen rückgängig machen, eine Firewall loslassen und der Start eines Ausrollens in Wellen (eine Freigabe deckt den ganzen Lauf).
- **Benutzer und Gruppen der Firewalls (seit 1.47):** ausrollen, von einer Firewall entfernen, ein Passwort durch ein zufälliges ersetzen, einen zweiten Faktor entfernen, einen API-Schlüssel widerrufen. Ein Passwort setzen, einen zweiten Faktor einrichten und einen API-Schlüssel anlegen werden nicht einzeln freigegeben (der Freigeber darf nie ein Geheimnis sehen): Eine zweite Person gibt stattdessen ein **Ticket** frei (siehe [Firewall-Konten und -Gruppen](#firewall-konten-und--gruppen-seit-147)). Zum Beantragen braucht man `accounts.write` und `hosts.accounts`. Die Feldtabelle eines solchen Antrags zeigt E-Mail-Adresse und Notiz eines Kontos nur Lesenden mit `accounts.write` (wie die Kontenseite); für andere steht in diesen Zeilen *Für deine Rolle ausgeblendet*.
- **Plugin-Aufträge und Ausrollen von Einstellungen (seit 1.47):** der Start eines Flotten-Auftrags, der ein Plugin installiert, entfernt, sperrt oder entsperrt (Bereich *Plugins*; Beantragen braucht `maintenance.plan`), oder ein Tunable oder Log-Ziel in Wellen ausrollt (Bereich *System*; Beantragen braucht `hosts.prepare`).
- **Netzwerkänderungen** (Schnittstelle, VLAN, VIP, Gateway, Route, DNS, DHCP, Tunables, Cron, Syslog, Geräte), auch als **Sammeländerung** von DNS- und DHCP-Objekten (ein Antrag für alle Zeilen; der CSV-Import und das Anlegen der Kea-Objekte aus dem Migrationsbericht benutzen sie).
- **Konfiguration jetzt zum Partner kopieren** und **Jetzt mit dem Partner abgleichen** (die HA-Konfigurationssynchronisation, die Kea, das DHCP-Relay, Unbound oder Dnsmasq auf dem Partner neu startet; seit 1.45, Unbound und Dnsmasq seit 1.46).

Eine Änderung braucht nur dann eine Freigabe, **wenn mindestens eine betroffene Firewall unter der Pflicht steht**. Ein Objekt zu löschen, das nirgends ausgerollt ist, berührt keine Firewall und bleibt frei.

**Bewusst nicht erfasst:**

- **Entwürfe** (Regeln, Aliase usw. in OPNexus anlegen und bearbeiten), Gerätegruppen, Standort-Variablen, Übernehmen, Konfiguration als Code: Dabei wird nichts auf eine Firewall geschrieben.
- **Die Rückwege:** *Bestätigen*, *Zurücknehmen*, *Rollback wiederholen*, eine Bereinigung wiederherstellen, eine Wartung abbrechen. Eine Änderung zu stoppen darf nie auf eine zweite Person warten. Die Bestätigung einer freigegebenen Änderung darf jeder geben, der Änderungen dieses Bereichs vorbereiten darf (bei Regeln `policy.write`), also Antragsteller wie Freigeber, und eine unbestätigte Änderung wird weiterhin automatisch zurückgenommen.
- **Betrieb:** Updates, Neustarts, CARP-Wechsel, geplante Wartung und Wartungsfenster, Update-Rollouts in Wellen, Dienste neu starten, Snapshots. Sie haben ihre eigenen, engen Abläufe. (Die Flotten-Aufträge von 1.47, also Plugin-Aufträge, das Ausrollen von Einstellungen und IDS/IPS-Rollouts in Wellen, sind anders: Ihr Start ändert die Konfiguration und steht unter der Pflicht, siehe oben.) Wer das nicht dürfen soll, nimmt der Rolle `maintenance.execute` und `hosts.operate` weg (siehe [Eigene Rollen](#eigene-rollen-seit-142)).
- **Die Regel-Bereinigung** (Regelwerk › Analyse › Bereinigung): Sie hat eine eigene, an die Person gebundene Fünf-Minuten-Vorschau, verlangt den getippten Firewall-Namen und ist nur für Admins (`policy.cleanup`). Sie ist die eine bewusste Ausnahme, und nur für eine Person: Gilt die Pflicht für die Firewall, wird ein **Token abgewiesen** (`API_TOKEN_SCOPE_FORBIDDEN`), und die Audit-Einträge des Ausrollens einer Bereinigung durch eine Person tragen `details.approval_exempt = "cleanup"`.
- **Einstellungen von OPNexus selbst** (Benutzer, Rollen, Benachrichtigungen, Hosts und Ähnliches).
- **Änderungen außerhalb von OPNexus**, zum Beispiel in der Weboberfläche der Firewall oder auf der Konsole. OPNexus kann sie nicht verhindern; die [Drift-Erkennung](#live-ansicht-und-drift) zeigt sie hinterher.

#### Der Ablauf

1. **Antrag stellen.** Rolle wie gewohnt aus. Braucht die Änderung eine Freigabe, schreibt OPNexus nichts und öffnet den Dialog **Freigabe beantragen**: Er nennt die Firewalls, nimmt einen Kommentar für den Freigeber auf (Pflicht, wenn *Kommentar beim Ausrollen* an ist) und stellt den Antrag. Der Knopf *Ausrollen* einer Firewall unter der Pflicht heißt schon vorher *Freigabe beantragen*. Ein Abzeichen *Antrag offen* kennzeichnet Objekte mit einem offenen Antrag.
2. **Entscheiden.** Die Seite **Freigaben** (Menü *Flotte*, nur sichtbar, solange die Pflicht an ist; der Zähler zeigt, was auf *dich* wartet) listet die Anträge mit den Ansichten *Wartet auf mich*, *Meine* und *Alle* sowie Zählern für offen, wartet auf mich, überholt und abgelaufen. **Prüfen** öffnet den Antrag: wer ihn gestellt hat, wann, der Kommentar, die Firewalls und eine Tabelle, was sich ändern würde (Feld, vorher, nachher). Die Tabelle zeigt **den Stand von jetzt**, keine Kopie vom Zeitpunkt des Antrags: Du gibst genau das frei, was du siehst. Die Handlungen: **Freigeben und ausrollen**, **Ablehnen** (ein Grund ist Pflicht, der Antragsteller sieht ihn) und, für den Antragsteller, **Zurückziehen**. Freigeben gibt es nur auf dieser Seite, nie als Zeilenknopf oder Einzeltaste; die Listentasten (`j`/`k`, `/`, Enter, `?`) ändern nie etwas.
3. **Freigeben = ausrollen, in einem Schritt.** OPNexus rollt die Änderung sofort aus, **mit der Sitzung des Freigebers**, über denselben Endpunkt wie ein direktes Ausrollen. Es gibt keinen Zustand „freigegeben, später auszurollen“: Nichts lässt sich nachträglich einlösen. Der gesamte übliche Schutz gilt unverändert: die Wartungssperre, die [Prüfung des Verwaltungswegs](#prüfung-des-verwaltungswegs) (der Befund wird dem Freigeber gezeigt, der die Bestätigung ankreuzt; die Bestätigung des Antragstellers wird bewusst nicht gespeichert), das Bestätigungsfenster (es beginnt jetzt, der Freigeber sitzt am Bildschirm und bekommt **Jetzt bestätigen**) und der automatische Rollback. Wer ein Änderungsfenster braucht, gibt zur verabredeten Zeit frei.
4. **Das Ergebnis.** *Ausgerollt* (Ergebnis je Firewall wie immer), oder: Verweigert eine **vorübergehende Sperre** (Wartung oder Wiederherstellung auf dieser Firewall offen, eine Regel-Bereinigung oder Reihenfolge-Änderung offen, ein früherer Rollout noch unbestätigt, die Prüfung des Verwaltungswegs oder die Netzwerk-Bestätigung noch nicht gegeben), wird **nichts geschrieben und der Antrag geht zurück auf *Offen***; der Versuch steht im Audit, und der Freigeber kann es erneut versuchen, wenn die Ursache weg ist. Jeder andere Fehler beendet den Antrag als *Fehlgeschlagen* (die Firewall ansehen, dann einen neuen Antrag stellen). Stirbt der OPNexus-Prozess während des Aufrufs, bleibt der Antrag *Freigegeben* und wird nach 60 Minuten *Fehlgeschlagen* mit „Ausgang unklar, Stand auf der Firewall prüfen“. Hat eine Firewall die Änderung abgelehnt, ist das Ergebnis eine Warnung mit der Meldung der Firewall, kein Erfolg; und die Seite eines ausgeführten Antrags folgt dem Bestätigungsfenster live, sie zeigt also je Firewall, ob die Änderung noch wartet, bestätigt oder zurückgesetzt wurde (seit 1.43.1).

Ein **Sammel-Ausrollen** ist ein Antrag mit allen seinen Regeln. Wurden einige Regeln ausgerollt und andere aus einem vorübergehenden Grund abgelehnt (zum Beispiel Wartung auf einer Firewall), gilt der Antrag als *Ausgerollt*; die Ergebnisse je Regel stehen am Antrag, und für die abgelehnten Regeln ist ein neuer Antrag nötig. Nur wenn *jede* Regel aus einem solchen Grund abgelehnt wurde, geht der Antrag zurück auf *Offen*.

#### Überholte und abgelaufene Anträge

Ein Antrag ist an den **Inhalt** gebunden: Sein Fingerabdruck deckt den Entwurf, seine Ziele, die benutzten Standort-Variablen, die Firewall-Adressen und die Rollout-Stände ab (dasselbe wie das Vorschau-Token des Ausrollens) und bei Regeln, Aliasen, NAT und Hierarchie-Regeln zusätzlich die gewünschte Reihenfolge der Hierarchie-Regeln auf den betroffenen Firewalls, denn jedes Alias-, NAT- und Hierarchie-Ausrollen stellt diese Reihenfolge ebenfalls wieder her. Ändert sich etwas davon zwischen Antrag und Entscheidung, ist der Antrag **Überholt**: Er lässt sich nicht mehr freigeben, die Seite sagt es und zeigt das Bild vom Zeitpunkt des Antrags, und ein neuer Antrag ist nötig. Den Entwurf eines Objekts mit offenem Antrag zu bearbeiten ist erlaubt und macht den Antrag überholt (der Editor weist darauf hin). Der Fingerabdruck wird geprüft, wenn jemand den Antrag öffnet, bei der Entscheidung, **noch einmal im Ausrollen selbst unter derselben Sperre** (eine Änderung, die dazwischenrutscht, fährt also nicht mit) und im Hintergrund. Über einen Antrag, den niemand entscheidet, läuft nach den eingestellten Stunden der Status *Abgelaufen*; auch er lässt sich nicht freigeben. Bei Netzwerkänderungen und Live-Verschiebungen enthält der Fingerabdruck, was OPNexus in diesem Moment von der Firewall liest; sie werden daher geprüft, wenn jemand den Antrag öffnet oder entscheidet, nicht im Hintergrund.

Je Objekt, Handlung und Firewall kann es **einen offenen Antrag** geben (ein zweiter antwortet mit dem vorhandenen), und je Konto höchstens **50 offene Anträge**; der Kommentar ist reiner Text bis 2000 Zeichen.

#### Wer freigeben darf

| Recht | Erlaubt | Standard |
| --- | --- | --- |
| `approvals.read` | Die Seite, die Liste und die Details ansehen (ein Antrag ist nur mit dem Leserecht seines Bereichs sichtbar, VPN-Anträge zum Beispiel nur mit `vpn.read`) | admin, operator, read_only |
| `approvals.request` | Anträge stellen und zurückziehen (zusätzlich das Schreibrecht des Bereichs: `policy.write`, `vpn.write`, `certificates.write`, `hosts.prepare`, `ids.write`, `accounts.write` oder, bei Plugin-Aufträgen, `maintenance.plan`) | admin, operator |
| `approvals.decide` | Freigeben und ablehnen (zusätzlich das Recht des Aufrufs selbst, zum Beispiel `policy.deploy`, **und das Leserecht des Bereichs**; ohne es ist der Knopf grau und nennt das fehlende Recht) | admin |

- **Den eigenen Antrag gibt man nicht frei.** Verglichen werden die Konten, nicht die Tokens: Ein Antrag mit deinem API-Token ist deiner. **Eine Ausnahme** (Schalter *Selbstfreigabe erlauben, solange es nur einen Freigeber gibt*): Solange **kein anderes Konto `approvals.decide` hat**, darf der Antragsteller seinen eigenen Antrag freigeben; er ist in der Liste und im Audit als *selbst freigegeben* gekennzeichnet. Die Zahl der Freigeber-Konten wird bei jeder Entscheidung neu gezählt, das Verbot gilt also wieder, sobald es einen zweiten Freigeber gibt. (So kann ein kleines Team mit einem Admin den Ablauf ausprobieren.)
- **Freigeben und Ablehnen gehen nur in einer Browser-Sitzung**, nie mit einem API-Token: Ein Skript ist kein zweites Augenpaar. Ein Token darf Anträge stellen und zurückziehen, damit Skripte und CI Änderungen einreichen können.
- **Konten, die sich ändern.** Ein offener Antrag wird **zurückgezogen**, wenn sein Antragsteller gelöscht wird, das Recht zum Stellen verliert (Rolle gewechselt, Rolle bearbeitet, SSO-Gruppe geändert), sein Passwort oder sein zweiter Faktor zurückgesetzt wird (ein Zurücksetzen beantwortet einen Verdacht) oder der API-Token, mit dem er gestellt wurde, widerrufen wird. Verliert ein Freigeber das Recht zwischen Ansehen und Klick, wird die Freigabe abgelehnt und der Antrag bleibt offen.
- **Eigene Rollen:** `approvals.decide` lässt sich eigenen Rollen geben (niemand vergibt mehr, als er hat). Eine Rolle damit, aber ohne das Ausroll-Recht eines Bereichs, kann Änderungen dieses Bereichs nicht freigeben.
- **Freigeber sehen und entscheiden nur, was sie lesen dürfen.** Ein Freigeber sieht, gibt frei und lehnt nur Anträge aus Bereichen ab, für die er das Leserecht hat (VPN-Anträge zum Beispiel brauchen `vpn.read`); der Rest wird ihm weder angezeigt noch lässt er sich von ihm entscheiden.
- **Die Grenzen des Schutzes, ehrlich.** Die Pflicht ist gegen API-Tokens abgesichert, nicht gegen Menschen. Ein **Admin-Token kann weiterhin die Benachrichtigungskanäle ändern** (zum Beispiel umleiten, wohin die Meldungen gehen), und das Vier-Augen-Prinzip schützt **nicht** vor einem böswilligen Administrator mit Browser-Sitzung: Er kann die Pflicht abschwächen, was dann protokolliert und gemeldet, aber nicht verhindert wird. Plane die Konten entsprechend.

#### Aus Skripten nutzen (REST-API)

Tokens unterliegen derselben Pflicht. Ein Ausroll-Aufruf einer erfassten Route antwortet mit `409` und dem Code `APPROVAL_REQUIRED` (Parameter `hosts`, `route_key`, `can_request`). Den Antrag stellst du mit `POST /api/approvals` und dem Body `{ "call": { "method", "path", "query", "body" }, "comment" }`: Angenommen werden nur Aufrufe, die das Register kennt, unbekannte Felder fallen weg, und die Bestätigungen werden entfernt (die gibt der Freigeber). Lesen: `GET /api/approvals` (Filter `status`, `mine`, `object_kind`, `object_id`), `GET /api/approvals/summary` und `GET /api/approvals/{id}`; `POST /api/approvals/{id}/withdraw` zieht zurück. Freigeben und Ablehnen (`/approve`, `/reject`) beantworten einen Token mit `403`. Die übrigen Codes: `APPROVAL_STALE`, `APPROVAL_EXPIRED`, `APPROVAL_NOT_OPEN`, `APPROVAL_SELF_FORBIDDEN`, `APPROVAL_ALREADY_OPEN`, `APPROVAL_TOO_MANY_OPEN`, `APPROVAL_COMMENT_REQUIRED`, `APPROVAL_PERMISSION_MISSING`, `APPROVAL_REQUESTER_INVALID`, `APPROVAL_SECRET_MISSING` (siehe [REST-API: Fehler und Konflikte](#rest-api-fehler-und-konflikte)).

#### Audit und Benachrichtigungen

Jeder Schritt steht im Audit unter der Art *approval* (Antrag, Zurückziehen, Freigeben mit gestartet/abgelehnt/ausgeführt/fehlgeschlagen, Ablehnen, Ablaufen, Überholt und ein Ausrollen-Versuch ohne Freigabe als *required*). Die Rollout-Einträge eines Ausrollens tragen `details.approval` (wer beantragt hat, wer freigegeben hat, ob selbst freigegeben). **Benachrichtigungen** (Einstellungen › Ereignisse, Ereignis *Neue Freigabe-Anträge und ihr Ausgang*, standardmäßig an): eine Nachricht, wenn ein Antrag gestellt wird, eine, wenn er endet (ausgerollt, abgelehnt, zurückgezogen, abgelaufen, überholt, mit Angabe, wer entschieden hat, und dessen Kommentar, auf 200 Zeichen gekürzt), und die Ereignisse *Freigabepflicht ausgeschaltet* und *Freigabepflicht abgeschwächt* (siehe *Einschalten*; diese beiden hängen nicht von dem Schalter ab). Sie gehen an die gemeinsamen Kanäle; eine persönliche Nachricht an den Antragsteller gibt es nicht.

#### Grenzen

- **Netzwerk-Geheimnisse** (zum Beispiel ein CARP-Passwort in einer Netzwerkänderung) liegen nie in der Datenbank. Sie stehen in einer Datei im Datenverzeichnis (Modus 0600), bis der Antrag endet. Fehlt die Datei, wenn jemand freigibt, endet der Antrag als *Fehlgeschlagen* mit `APPROVAL_SECRET_MISSING`: Stelle ihn neu. Die Datei liegt im Geheimnis-Verzeichnis, das der Abgleich der [Hochverfügbarkeit](#hochverfügbarkeit-warmreserve) mitkopiert, aber diese Kopie läuft periodisch: Ein Netzwerk-Antrag, der kurz vor einer Übernahme gestellt wurde, kann ohne sie ankommen.
- **Der Hierarchie-Hinweis ist kein Vergleich.** Setzt ein Ausrollen auch die Reihenfolge von Hierarchie-Regeln durch, listet der Entscheidungsdialog die Firewalls und Schnittstellen, deren Reihenfolge wiederhergestellt wird; er vergleicht **nicht** mit der Live-Reihenfolge.
- **Nur zwei Augen.** Keine mehrstufige Freigabe, keine Freigabe „heute, später auszurollen“, kein Geltungsbereich je Person oder Firewall-Gruppe (geplant, noch nicht gebaut).
- **Die Pflege im Hintergrund** (Ablauf, Prüfung auf überholt, Schließen der Anträge geänderter Konten) läuft nur auf dem aktiven OPNexus-Knoten.
- **Zweiter Faktor:** Freigeben braucht eine Sitzung wie jede andere Handlung; einen zusätzlichen Schritt dafür gibt es nicht.
- Wurde ein Ausrollen freigegeben, aber der Prozess ist gestorben, prüfe die Firewall: OPNexus kennt den Stand nicht („Ausgang unklar“).

### Benutzerverwaltung

Unter Verwaltung › Benutzer & Rollen (nur Admins) kannst du Benutzer anlegen, die Rolle
ändern, Passwort zurücksetzen, Zwei-Faktor eines anderen Benutzers zurücksetzen,
löschen. **Neuer Benutzer** fragt nach Benutzername, Passwort und Rolle (Admin, Operator, Nur-Lesen oder eine eigene Rolle). Die Liste zeigt Benutzername, Rolle,
Anlegedatum und letzte Anmeldung; dein eigenes Konto ist mit *(du)* markiert, ein Konto mit Zwei-Faktor-Anmeldung trägt ein *2FA*-Zeichen und ein per Single Sign-on
angelegtes ein *SSO*-Zeichen (Rolle und Passwort verwaltet dort der Identitätsanbieter, deshalb gibt es für das Konto kein *Bearbeiten*).

Das Zeilenmenü bietet
**Bearbeiten** (Rolle und ein neues Passwort: Feld leer lassen, um das alte zu behalten), **2FA zurücksetzen** (nur bei einem anderen Konto, das sie eingeschaltet hat)
und **Löschen**. Du kannst dich nicht selbst löschen und dich nicht zum letzten Admin
herabstufen. **Nur Konten mit dem Recht `users.manage` (standardmäßig Admins) sehen die Benutzerliste** (`GET /api/users`); jede andere Rolle,
auch ein Token, sieht nur das eigene Konto.

### Anmeldung

- Mehrere Fehlversuche (Standard: 5 in 5 Minuten, je Benutzer und IP) sperren die
  Anmeldung für fünf Minuten.
- **Abmelden bei Untätigkeit (seit 1.48, standardmäßig aus).** Unter **Einstellungen › Anmeldung** legst du fest, nach wie vielen Minuten ohne Eingabe eine Sitzung im Browser endet (0 = aus, sonst 5 bis 1440). Die Abmeldung kann bis zu zwei Minuten später erfolgen. Selbst nachladende Seiten zählen nicht als Eingabe, deshalb wird auch ein unberührtes Wallboard abgemeldet. War die Seite offen, sagt die Anmeldeseite danach, dass wegen Untätigkeit abgemeldet wurde. API-Tokens sind nicht betroffen.
- Eine Sitzung gilt 30 Tage (änderbar, siehe [Betriebseinstellungen](#betriebseinstellungen-im-webinterface)). **Dein eigenes Passwort änderst du** unter Einstellungen › Passwort & 2FA: aktuelles Passwort, neues Passwort, Wiederholung. Ein Passwortwechsel beendet alle Sitzungen des Kontos.
- Nach der Anmeldung zeigt ein Hinweis Zeitpunkt und IP der **vorherigen**
  Anmeldung, fehlgeschlagene Versuche seitdem und das Ende der aktuellen Sitzung.
  Stimmt etwas nicht, ändere das Passwort.

### Zwei-Faktor-Anmeldung

Optional, pro Benutzer (seit 1.48 kann ein Administrator sie vorschreiben, siehe unten): Einstellungen › Passwort & 2FA › Zwei-Faktor-
Anmeldung. Damit verlangt die Anmeldung zusätzlich zum Passwort einen 6-stelligen Code aus einer Authenticator-App (zum Beispiel Aegis,
Google Authenticator oder 1Password), ein geleaktes Passwort allein reicht dann nicht.

**Einschalten**

1. **Zwei-Faktor einrichten** wählen und das aktuelle Passwort eingeben. Das Passwort wird erneut verlangt, damit eine gestohlene Sitzung allein
   nicht den Authenticator eines Fremden eintragen kann.
2. Den QR-Code mit der App scannen. Geht das nicht, gib den darunter angezeigten Schlüssel von Hand ein.
3. Den 6-stelligen Code der App eingeben und **Aktivieren** wählen. Erst dieser Code beweist, dass die App funktioniert; vorher ist nichts aktiv.
4. OPNexus zeigt **10 Wiederherstellungscodes** genau einmal (Format `xxxxx-xxxxx`). Kopiere sie oder speichere sie als Datei, bewahre sie sicher
   auf und bestätige, dass du das getan hast.

Das Aktivieren beendet alle deine anderen Sitzungen, weil sie ohne zweiten Faktor eröffnet wurden. Die Sitzung, in der du arbeitest, bleibt.

**Anmelden.** Nach dem Passwort fragt OPNexus nach dem Code. Statt des App-Codes kannst du einen Wiederherstellungscode eingeben; jeder
Wiederherstellungscode gilt **einmal**. Auch ein App-Code lässt sich nur einmal verwenden. Falsche Codes zählen wie falsche Passwörter für die [Anmeldesperre](#betriebseinstellungen-im-webinterface).
Die Einstellungsseite zeigt, wie viele Wiederherstellungscodes noch übrig sind.

**Ausschalten.** **Deaktivieren** wählen und Passwort sowie einen Code (aus der App oder einen Wiederherstellungscode) eingeben. Auch das beendet deine anderen Sitzungen.

**Vorschrift für alle lokalen Konten (seit 1.48, standardmäßig aus).** Ein Administrator kann unter **Einstellungen › Anmeldung** den zweiten Faktor für
alle lokalen Konten vorschreiben, sofern er selbst damit angemeldet ist. Richte ihn am besten vorher für alle Konten ein: Ein Konto ohne zweiten Faktor
landet bei der nächsten Anmeldung auf der Einrichtungsseite, wo das Passwort genügt, um einen einzutragen, und bis dahin kann es nur den zweiten Faktor
einrichten, sein Passwort ändern oder sich abmelden. Solange die Pflicht gilt, lässt sich der zweite Faktor nicht ausschalten. Bestehende API-Tokens
funktionieren weiter. Konten aus Single Sign-on sind nicht betroffen (dafür ist der Anbieter zuständig), und die Anmeldung am HA-Standby bleibt wie bisher.

**Gerät verloren?** Siehe [Zugang verloren?](#zugang-verloren).

### Zugang verloren?

| Situation | Was zu tun ist |
|---|---|
| Passwort vergessen | Auf dem Server: `./opnexus password [benutzer]`, siehe [Erster Start](#erster-start-und-passwort). |
| Authenticator-Gerät verloren, Wiederherstellungscodes vorhanden | Mit einem Wiederherstellungscode statt des App-Codes anmelden, danach unter Einstellungen › Passwort & 2FA Zwei-Faktor neu einrichten. |
| Authenticator-Gerät **und** Wiederherstellungscodes verloren | Ein anderer Admin setzt es zurück: **Benutzer**, Zeile der Person, **2FA zurücksetzen**. Danach meldet sich die Person mit dem Passwort an und richtet es neu ein. |
| Der letzte Admin hat beides verloren | Auf dem Server: `docker compose exec backend python -m app.reset_2fa <benutzername>`. |
| Die Zwei-Faktor-Pflicht lässt sich nicht erfüllen (falsche Serveruhr, die Zwei-Faktor-Geheimnisse lassen sich nicht schreiben) | Auf dem Server (bei HA auf dem Primär): `docker compose exec backend python -m app.reset_2fa <benutzername> --lift-requirement`. Das schaltet die Pflicht für die ganze Installation ab, setzt den zweiten Faktor dieses Kontos zurück und steht im Audit-Log. |

---

## Firewalls anbinden

### API-Schlüssel in OPNsense anlegen

1. In OPNsense **System › Access › Users** öffnen.
2. Einen eigenen Benutzer (z. B. `opnexus`) anlegen oder einen vorhandenen bearbeiten.
3. Beim Benutzer unter **API keys** auf das Plus klicken. Der Browser lädt eine Datei
   `apikey.txt` herunter. Dort steht der Schlüssel hinter `key=` und das Secret
   hinter `secret=`. Das Secret gibt es nur in dieser Datei.
4. Dem Benutzer ausreichende Rechte geben, am einfachsten über die Gruppe `admin`.
   Mit eingeschränkten Rechten geht es auch: Welche Rechte welche Funktion braucht, steht in
   [OPNsense-Rechte für den API-Benutzer](API-RECHTE.md). Ohne ein nötiges Recht schlägt genau diese Funktion fehl.

### Host eintragen

Unter **Flotte › Firewalls** (oder im Einrichtungsassistenten) legst du eine
Firewall an: Name, Adresse (`https://…`, bei abweichendem Port mit Port), API-Key,
API-Secret, optional Cluster-Name und Policy-Gruppe. Seit 1.48 ist das Anlegen eine
eigene Seite in drei Schritten: **Firewall** (Name, Adresse, Zertifikat), **API-Schlüssel**
(eintippen oder **apikey.txt einlesen**, die Datei, die OPNsense zum Herunterladen anbietet)
und **Prüfen und speichern**.

- **HA-Paare:** Trage beide Knoten mit ihren **eigenen Management-Adressen** ein,
  nicht mit der gemeinsamen CARP-Adresse. Regeln müssen auf jeden Knoten einzeln
  gelangen, und über die CARP-Adresse wäre nur der gerade aktive Master erreichbar.
  Gib beiden Knoten denselben **Cluster-Namen**, dann gruppiert OPNexus sie. Eine Firewall mit leerem (oder nur aus Leerzeichen bestehendem) Cluster-Namen hat **keinen Cluster**; sie wird nie mit anderen Firewalls ohne Namen gruppiert.
- **API-Secrets** liegen nie in der Datenbank, sondern als Datei (Rechte `0600`)
  in einem eigenen Volume.
- `http://`-Adressen werden abgelehnt, weil die Zugangsdaten per HTTP-Basic-Auth
  gesendet werden (Ausnahme: `ALLOW_INSECURE_FIREWALL_URLS=true` für Labore).
- **Eine Adresse, ein Host:** Dieselbe Adresse zweimal einzutragen lehnt OPNexus ab
  (Groß-/Kleinschreibung und ein abschließender `/` zählen nicht); es würde jeden Rollout,
  Alarm und jede Sicherung verdoppeln.
- **Verbindungsprüfung:** Der dritte Schritt probiert die Firewall aus, bevor etwas
  gespeichert wird: ob sie erreichbar ist, ob Zertifikat und Schlüssel angenommen werden und
  welche Rechte für die Kernfunktionen der API-Benutzer hat (Status der virtuellen IPs, Regeln,
  Aliase, Dashboard, Gateways, Dienste). Er liest nur. Klappt die Verbindung nicht,
  wird **nichts gespeichert**, und die Meldung nennt den Grund (Schlüssel abgelehnt,
  zu wenig Rechte, Zertifikat passt nicht, keine Verbindung). **Trotzdem anlegen** speichert
  den Host ohne Prüfung, zum Beispiel für eine Firewall hinter NAT, deren Tunnel noch
  nicht steht. Der Einrichtungsassistent hat ein eigenes kurzes Formular mit derselben Prüfung
  beim Speichern. Über die API ist die Prüfung mit `"verify_connection": true` zuschaltbar
  (Standard aus, damit Skripte auch nicht erreichbare Firewalls eintragen können).

### Neue Firewall aus einem Blueprint (seit 1.43)

Wenn eine Filiale oder ein neuer Standort seine Firewall bekommt, müssen jedes Mal dieselben Objekte dorthin: die Aliase, die NAT-Einträge, die Regeln. Ein **Blueprint** lässt OPNexus das in einem geführten Lauf erledigen, Stufe für Stufe, mit den üblichen Schutzmechanismen bei jedem Schritt. Er ist für eine **neue** Firewall gedacht: eine, auf die OPNexus noch nichts ausgerollt hat.

**Was ein Blueprint ist.** Ein kleines Objekt, das **auf Vorhandenes verweist**; es kopiert nichts. Es nennt

- **Gerätegruppen** (keine, eine oder mehrere) und höchstens **eine Hierarchie-Gruppe**: Die neue Firewall wird Mitglied, wenn die Einrichtung startet, und bekommt danach, was auf diese Gruppen zielt, genau wie jedes andere Mitglied (siehe [Gerätegruppen](#gerätegruppen) und [Hierarchische Policies](#hierarchische-policies));
- **Anmerkungen** zu den Variablen und Schnittstellen-Rollen, die die Objekte benutzen;
- **Optionen**: eine *Referenz-Firewall*, deren Regelreihenfolge die neue übernimmt (Standard: das erste Gruppenmitglied, das alle Regeln trägt; ohne lesbare Referenz die Reihenfolge, in der die Regeln angelegt wurden), und bis zu zehn **Prüfungen am Ende** (Ping oder TCP, von der neuen Firewall aus).

Die Liste der Variablen und Rollen wird **aus den Objekten gelesen**, nicht eingetippt: Jeder `{{PLATZHALTER}}` eines Objekts, das die Gruppen erreichen, steht darin, Schnittstellen-Rollen (`IF_…`, siehe [Schnittstellen-Rollen](#schnittstellen-rollen)) getrennt. Die Anmerkungen, die du ergänzt, sind Bezeichnung, Hilfetext, Art des Werts (Netz, Adresse, Port, Text, Schnittstelle), ein **Beispiel** und bei Rollen *erforderlich*. **Ein Beispiel ist nur grauer Platzhaltertext im Feld. Es wird nie eingetragen und nie als Wert ausgerollt.** Die Werte selbst liegen je Firewall als [Standort-Variablen](#standort-variablen), wie immer. Eine Rolle, die nicht als erforderlich markiert ist, darf fehlen: Die Objekte, die sie benutzen, werden übersprungen. Eine fehlende gewöhnliche Variable oder erforderliche Rolle hält die Einrichtung an, bevor etwas geschrieben wird, und die Meldung nennt die Variable und die Objekte, die sie brauchen.

**Einschalten.** *Einstellungen › Funktionen* hat das Kästchen *Blueprints: neue Firewall aus einem Blueprint einrichten*. Es ist **standardmäßig aus**: Der Menüeintrag (*Flotte › Blueprints*), der Eintrag der Befehlspalette und die Aktion *Aus Blueprint anlegen* auf der Hosts-Seite erscheinen nur, wenn es an ist; die Oberfläche eines Homelabs mit einer Firewall bleibt also unverändert. Die API antwortet in beiden Fällen.

Daneben steht *Guarded Change (Beta) anzeigen*, ebenfalls **standardmäßig aus**: Es blendet den Menüeintrag *Regelwerk › Guarded Change (Beta)*, *Geschützt deployen* bei den Regeln und die Guarded-Change-Zeile auf den Seiten der Firewalls ein. Eine bestehende Guarded-Change-Sperre einer Firewall bleibt auch ausgeschaltet sichtbar, und laufende Vorgänge, Sperren und Alarme arbeiten unabhängig vom Schalter weiter.

**Wer was darf.**

| Aktion | Recht |
| --- | --- |
| Blueprints, Läufe und das Schema lesen | `policy.read` |
| Einen Blueprint anlegen, ändern, löschen; einen Lauf anlegen | `policy.write` (ein Blueprint lässt sich nicht löschen, solange ein Lauf dafür offen ist; eine Gerätegruppe, die er nennt, auch nicht) |
| Die Vorschau eines Laufs | `policy.read` (auch mit API-Token: Sie liest nur) |
| Einen Lauf **starten**, **fortsetzen** (advance) und **prüfen** (verify) | `policy.deploy`; Starten und Fortsetzen zusätzlich `hosts.manage`, weil die Gruppenmitgliedschaft gesetzt wird |
| Einen Lauf **abbrechen** | `policy.deploy`; die Wahl *Alles wieder zurückbauen* braucht zusätzlich `hosts.manage` |
| Einen Abschnitt **bestätigen** | `policy.write` |
| Werte des Hosts | `hosts.prepare`; die Firewall anlegen braucht `hosts.manage` |

Starten, Fortsetzen, Bestätigen, Prüfen und Abbrechen brauchen eine **Browser-Sitzung, nie einen API-Token**: Bei jedem Schritt, der schreibt, sitzt ein Mensch am Bildschirm.

#### Der Assistent Schritt für Schritt

Starte ihn über *Firewalls › Aus Blueprint anlegen*, über die Blueprint-Liste (*Firewall einrichten*) oder über die Befehlspalette. Der Zustand des Laufs liegt auf dem Server: Du kannst weggehen und **später weitermachen** (die Hosts-Liste markiert die Firewall mit *Einrichtung offen*; ein Entwurf, der älter als 30 Tage ist, wird in der Liste markiert, aber nie von selbst gelöscht). Bis zur Vorschau kannst du jederzeit zurückgehen; hat das Ausrollen begonnen, bleibt nur *Einrichtung abbrechen*.

**Vorher, von Hand, an der Firewall** (die Seite zeigt das als Checkliste, und OPNexus macht nichts davon): OPNsense installieren und die WAN- oder LAN-Adresse an der Konsole setzen; einen API-Benutzer mit Schlüssel und Geheimnis anlegen; eine Regel anlegen, die OPNexus den Zugriff auf die Weboberfläche erlaubt; kommt OPNexus über das WAN, dort *Block private networks* ausschalten; VLANs anlegen, Interfaces zuweisen und Adressen setzen (die Netzwerk-Seiten), denn die Einrichtung hat keine Netzwerk-Stufe.

1. **Firewall.** Eine neue Firewall anbinden (das Formular des [Einrichtungsassistenten](#der-einrichtungsassistent): Name, Adresse, API-Schlüssel und Geheimnis, Zertifikat holen und Fingerabdruck bestätigen, mit Verbindungsprüfung) oder eine schon angelegte wählen. Eine Firewall, die **irgendein** Rollout hat, wird abgelehnt (`BLUEPRINT_HOST_NOT_NEW`); so eine Firewall bringst du mit Übernehmen und Verknüpfen unter Verwaltung. Eine Firewall ohne Gruppen ist harmlos und darf deshalb schon vor dem Lauf existieren.
2. **Blueprint.** Die Auswahl zeigt, wofür jeder Blueprint Werte braucht. Das legt den Lauf an (*Entwurf*). Es gibt **einen offenen Lauf je Firewall**.
3. **Werte.** Ein Formular aus dem Schema. Für eine Rolle wählst du unter den Interfaces, die **live von der Firewall gelesen** werden, dazu *Nicht auf dieser Firewall* bei optionalen Rollen; fehlt ein Interface, verweist die Seite auf *Netzwerk › Schnittstellen*. Die Werte werden als Host-Variablen gespeichert. Nichts wird für dich ausgefüllt.
4. **Vorschau.** Siehe unten. Ohne Blocker ist der Lauf *Bereit*.
5. **Ausrollen.** Stufe für Stufe, nach jedem Abschnitt eine Bestätigung.
6. **Prüfen und fertig.** Siehe unten.

#### Die Vorschau

Die Vorschau **liest nur** (die Datenbank und die neue Firewall) und schreibt nichts. Sie zeigt:

- **Vorbedingungen:** OPNexus erreicht die Firewall (und deren Version); keine Wartung blockiert sie; die Firewall ist aktiv; bei Outbound-NAT-Objekten erlaubt der Outbound-NAT-Modus das Ausrollen (OPNexus schaltet den Modus nie um); die Firewall hat noch kein Rollout; die Hierarchie-Gruppe des Blueprints nimmt die Firewall nicht aus einer anderen heraus (eine Firewall ist in höchstens einer).
- **Ein Urteil je Objekt**, mit den aufgelösten Werten dieser Firewall:

| Urteil | Bedeutung | Im Lauf |
| --- | --- | --- |
| *Anlegen* | Aufgelöst, alle Prüfungen grün. | Wird ausgerollt. |
| *Verknüpfen* | Auf der Firewall liegt genau ein **exakt gleiches** Objekt. | Wird damit verknüpft, **es wird nichts geschrieben**. |
| *Konflikt* | Etwas Gleichnamiges (auch ein Systemalias) oder ein ähnliches Objekt mit anderem Inhalt ist da. | Blockiert. Die Firewall angleichen oder das Objekt umbenennen. |
| *Nicht zutreffend* | Eine optionale Schnittstellen-Rolle ist hier nicht zugewiesen. | Übersprungen, sichtbar. |
| *Wert fehlt* | Eine Variable oder erforderliche Rolle hat keinen Wert. | Blockiert. |
| *Entwurf übersprungen* | Das Objekt hat einen Entwurf, der bei den Firewalls, auf denen es schon liegt, nicht ausgerollt ist. | Mit Grund übersprungen: **Ein Blueprint rollt nie einen ungeprüften Entwurf als Nebenwirkung aus.** |
| *Belegt* | Ein Rollout des Objekts ist auf einer anderen Firewall offen. | Blockiert, bis es dort bestätigt oder zurückgerollt ist. |
| *Alias fehlt* | Eine Regel oder ein NAT-Eintrag nennt einen Alias, den weder der Lauf noch die Firewall noch ein Literal liefert. | Blockiert. |
| *Outbound-Modus* | Outbound-NAT-Objekt, aber die Firewall steht im Automatik-Modus. | Blockiert, mit Anleitung. |
| *Interface weicht ab* | Ein Klartext-Interface (`opt2`) bedeutet auf dieser Firewall etwas anderes als bei den übrigen Zielen. | Blockiert; eine Schnittstellen-Rolle benutzen. |
| *Von Hand* | VPN-Objekt. | Nicht Teil der Einrichtung (siehe Grenzen). |

- **Die Reihenfolge.** Aliase (verschachtelte zuerst), dann NAT, dann die Regeln (in der Reihenfolge der Referenz-Firewall; Regeln mit Platzierung *oben* wie üblich), dann die Hierarchie-Regeln (ihre Position wird am Ende hergestellt).
- **Der Weg in die Firewall.** Die [Prüfung des Verwaltungswegs](#prüfung-des-verwaltungswegs), **einmal für die fertige Einrichtung** gefragt (alle Stufen zusammen), mit der Regel, die den Weg heute trägt (oft die automatische Anti-Lockout-Regel), wenn sich das ermitteln lässt. Sie nennt auch Regeln, die etwas auf der Firewall bereits wirkungslos macht (zum Beispiel eine Regel, die *Default allow LAN to any* verdeckt), mit einem Vorschlag (Platzierung *oben* oder eine Hierarchie-Regel vor den lokalen). Nur Hinweise.
- **Zähler:** anzulegen, zu verknüpfen, übersprungen, Konflikte, Blocker.

Die Vorschau trägt ein **Token** über den Blueprint, die Firewall, ihre Werte und die geordnete Liste der Objekte mit aufgelöstem Inhalt und Urteil. Ändert sich davon etwas, ändert sich das Token, und ein Start mit dem alten wird abgelehnt (`BLUEPRINT_RUN_STALE`): Du startest genau das, was du dir angesehen hast.

#### Das Ausrollen starten

*Ausrollen* erledigt die Vorbereitung (Stufe 0), und **auf die Firewall wird nichts geschrieben, wenn ein Schritt davon scheitert**:

1. Die Vorschau wird **noch einmal frisch** gebaut; das Token muss passen, es darf kein Blocker übrig sein.
2. **Der Weg in die Firewall.** Ein **sicherer** Befund der Prüfung des Verwaltungswegs braucht den Haken *Ich weiß es* **und** den **getippten Namen der Firewall** (`BLUEPRINT_NAME_REQUIRED`), weil der Weg zurück in eine neue Firewall oft nur die Konsole ist. Ein *unklarer* Befund wird gezeigt und hält dich nicht auf. Was du bestätigt hast, steht im Lauf und im Audit. Jeder spätere Ausrollen wird zusätzlich wie immer frisch geprüft. **Haken und getippter Name gelten nur für die Befunde, die beim Start angezeigt wurden.** Findet die Prüfung eines späteren Rollouts etwas, das nicht dabei war (Stunden später, anderes Objekt, anderer Stand der Firewall), **pausiert** der Lauf mit `MANAGEMENT_PATH_AT_RISK`, und für dieses Objekt wird nichts geschrieben.
3. **Freigabe** (siehe unten).
4. **Eine Sicherung der Konfiguration der Firewall** wird erstellt (sie erscheint unter den [Konfigurationssicherungen](#konfigurationssicherungen-der-firewalls)). Scheitert sie, geschieht sonst nichts (`BLUEPRINT_BACKUP_FAILED`): Sie ist der letzte Weg zurück. Die Sicherung wird gelesen, während die Richtliniensperre gehalten wird, und dieser Lesezugriff hat **kein eigenes Zeitlimit** über das der Firewall-Verbindung hinaus: Eine Firewall, die sehr langsam antwortet, hält andere Ausrollvorgänge entsprechend lange auf.
5. In einem Schritt wird die Firewall **Mitglied** der Gerätegruppen und der Hierarchie-Gruppe des Blueprints, und die Liste der Objekte wird eingefroren. Ab jetzt ist sie ein normales Gruppenmitglied: Ein Kollege, der in der Zwischenzeit ein Gruppenobjekt ausrollt, erreicht sie mit.

#### Das Ausrollen in Stufen

| Stufe | Inhalt |
| --- | --- |
| 1 Aliase | verschachtelte zuerst |
| 2 NAT | Port-Weiterleitungen, 1:1-NAT, Outbound-NAT |
| 3 Regeln | die gewöhnlichen Filterregeln |
| 4 Hierarchie-Regeln | vor und nach den lokalen Regeln, danach wird die Reihenfolge hergestellt |
| Prüfen | siehe unten |

Leere Stufen entfallen. Jedes Objekt geht durch **denselben geprüften Schreibweg** wie ein Ausrollen von Hand (Wartungssperre, Schnittstellen- und Alias-Prüfung, Prüfung des Verwaltungswegs, Bestätigungsfenster mit automatischem Zurücksetzen); der Lauf ergänzt die Reihenfolge und die Spur, keine Abkürzung. Vor jedem Objekt vergleicht er es mit dem Stand der Vorschau: **Hat es sich seitdem geändert** (`BLUEPRINT_OBJECT_CHANGED`), wird es übersprungen, und der Lauf pausiert.

**Abschnitte und das Bestätigungsfenster.** Das Fenster jedes Objekts beginnt mit seinem eigenen Ausrollen (standardmäßig 180 Sekunden, [Einstellung](#betriebseinstellungen-im-webinterface)). Damit das erste Objekt einer Stufe nicht abläuft, bevor das letzte geschoben ist, wird eine Stufe in **Abschnitte** geteilt: Ein Abschnitt endet, wenn das nächste Objekt zur nächsten Stufe gehört, wenn seit seinem ersten Ausrollen **die Hälfte des Fensters** vergangen ist oder bei 50 Objekten. **Kein Fenster wird je verlängert.** Die Seite schiebt je Aufruf höchstens fünf Objekte und ruft weiter, solange du zusiehst; es gibt keinen Hintergrund-Motor, das Schließen der Seite pausiert also den Lauf, und du machst dort weiter, wo er stand.

Am Ende eines Abschnitts steht der Lauf auf *Wartet auf Bestätigung*. Die Seite zeigt die **verbleibende Zeit** und, aus einem frischen Lesezugriff, ob **OPNexus die Firewall noch erreicht**. Prüfe, dass dein eigener Zugriff funktioniert, und **bestätige**: Das ist die normale Bestätigung aller Objekte des Abschnitts. Läuft die Zeit vorher ab, nimmt die Firewall den Abschnitt von selbst zurück, und der Lauf **pausiert** (`BLUEPRINT_WINDOW_EXPIRED`); *Fortsetzen* schiebt diese Objekte erneut.

**Wenn ein Objekt scheitert.** Ein gescheitertes Objekt bekommt beim nächsten *Fortsetzen* **einen** weiteren Versuch. Scheitert es wieder, hält der Lauf an: Keine spätere Stufe baut auf einem Objekt auf, das nicht da ist. Ein Objekt im Zustand *Rollback fehlgeschlagen* (unklarer Ausgang) fasst der Lauf nie an; kümmere dich darum auf seiner eigenen Seite mit *Rollback wiederholen*.

#### Prüfen und abschließen

*Prüfen* liest die Firewall frisch: OPNexus erreicht sie noch, jedes bestätigte und verknüpfte Objekt ist **live unter seiner Kennung** vorhanden, und die **Prüfungen am Ende** des Blueprints laufen von der Firewall aus durch. *Prüfen* fragt die Prüfung des Verwaltungswegs für den Endzustand **nicht noch einmal** (das taten die einzelnen Rollouts und die Prüfung des fertigen Zustands in der Vorschau). Stimmt etwas nicht, bleibt der Lauf bei diesem Schritt mit der Liste dessen, was fehlschlug; behebe es und prüfe erneut. Ist alles gut, ist der Lauf *Fertig*, und die Zusammenfassung zeigt, was angelegt, verknüpft und übersprungen wurde, mit Links zur Firewall und zum Audit. VPN-Objekte stehen dort, damit du sie einzeln ausrollst.

#### Abbrechen

Du kannst jederzeit abbrechen. **Objekte, die auf ihre Bestätigung warten, werden sofort zurückgenommen**, mit der Funktion, die auch das automatische Zurücksetzen benutzt; dieser Rückweg wird **nie** gegen den Verwaltungsweg geprüft (er stellt einen Zustand wieder her, den OPNexus schon erreicht hatte). Dann wählst du:

- **Bestätigtes behalten.** Die Firewall bleibt Mitglied der Gruppen; das nächste Ausrollen eines Gruppenobjekts bringt den Rest. Ein Ausrollen kann nicht halb sein: Jedes Objekt der Gruppen gehört zu einem Mitglied, die Wahl entscheidet nur, ob die Firewall eines bleibt.
- **Alles wieder zurückbauen.** Jedes Objekt, das dieser Lauf angelegt hat, wird von der Firewall entfernt, die letzte Stufe zuerst (eine Regel vor dem Alias, den sie nennt), dann endet die Mitgliedschaft, die der Lauf gesetzt hat. Ein Objekt, das der Lauf nur *verknüpft* hat, bleibt auf der Firewall und wird nicht mehr verwaltet; fremdes wird nicht gelöscht. **Das ist riskant, deshalb wirst du zweimal gefragt:** einmal, ob alles entfernt werden soll, und, wenn die Prüfung findet, dass das Entfernen einer Regel den Weg in die Firewall abschneiden würde, noch einmal (*Trotzdem entfernen?*), denn das automatische Zurücksetzen kann ein Entfernen nicht zurücknehmen. Die Sicherung vom Start bleibt.

  Die Prüfung des Verwaltungswegs für das Entfernen wird **einmal für alle Regeln gemeinsam** gefragt (die bestätigten und die noch wartenden, weil Regeln einander decken können) und **zweimal zeitlich**: zuerst, bevor irgendetwas geändert wird, und noch einmal unmittelbar vor dem Löschen, **unter der Richtliniensperre**, die dann bis zum letzten Löschen gehalten wird, damit nicht zwei Entfernungen nacheinander die Prüfung bestehen und gemeinsam den Weg hinein abschneiden.

  **Wer einen Lauf mit dem Entfernen beenden darf.** Ohne Freigabepflicht jeder, der ausrollen darf. Ist die Pflicht **für die Firewall an**, darf nur ein Freigeber (`approvals.decide`) entfernen; bei einem Lauf, der beim Start ausgenommen war (*exempt_initial*), auch die Person, die ihn gestartet hat. *Bestätigtes behalten* unterliegt dem nie.

Ein abgebrochener Lauf **lässt sich nicht fortsetzen**. Nach *Bestätigtes behalten* hat die Firewall Rollouts, eine neue Einrichtung für sie wird deshalb ebenfalls abgelehnt: Sie ist jetzt ein normales Gruppenmitglied, weitere Änderungen laufen den üblichen Weg. Nach *Alles wieder zurückbauen* (kein Rollout mehr) ist ein neuer Lauf möglich.

**Wenn der Weg hinein doch verloren geht.** Ein erstes Ausrollen ist unklar, bis das Objekt auf der Firewall seine Kennung hat, und das automatische Zurücksetzen **löscht** es wieder. Ist die Firewall trotzdem nicht mehr erreichbar, ist der Weg zurück die Sicherung vom Start, eingespielt an der Konsole oder in der eigenen Oberfläche von OPNsense.

#### Freigaben

Ist die [Freigabepflicht](#freigaben-vier-augen-seit-143) für die neue Firewall an, ist **der erste Lauf auf einer Firewall für Konten ausgenommen, die selbst freigeben dürfen** (sie haben `approvals.decide`): Auf einer neuen Firewall läuft noch nichts, und jedes Objekt, das der Blueprint ausrollt, wurde dort freigegeben, wo es schon aktiv ist (einen ungeprüften Entwurf rollt ein Lauf nie aus). Die Ausnahme steht im Lauf und im Audit (*exempt_initial*). Ist die Pflicht aus, wird nichts gefragt. **Jedes andere Konto bekommt beim Start `APPROVAL_REQUIRED`**: Ein Lauf ist nicht ein gespeicherter Aufruf, sondern eine Folge von Schritten mit einem Menschen am Bildschirm, **einen Antrag für einen ganzen Lauf gibt es deshalb nicht**. Wer freigeben darf, startet ihn. Sobald der Lauf *Fertig* ist, unterliegt die Firewall der Freigabepflicht wie jede andere.

**Die Ausnahme braucht für jedes Objekt einen Beleg.** Bei aktiver Pflicht startet ein Erstlauf nur mit Objekten, die **schon mit genau diesem Inhalt auf einer anderen Firewall bestätigt aktiv sind, die HEUTE unter der Pflicht steht**. Für jedes andere Objekt zeigt die Vorschau den Blocker `BLUEPRINT_OBJECT_NEVER_APPROVED` (er nennt die Objekte), und der Lauf startet nicht: Rolle das Objekt zuerst auf einer Firewall unter der Pflicht aus (mit Freigabe) und starte dann den Lauf. Eine Labor-Firewall, die die Pflicht nicht erfasst, belegt nichts. (Bei *Nur Konten ohne Freigaberecht* rollt ein Freigeber ohnehin direkt aus und muss keinen Beleg bringen.) **Restrisiko:** Die Prüfung fragt „heute unter der Pflicht“, nicht „stand beim Ausrollen unter der Pflicht“. Ein Beleg von einer Firewall, auf der die Pflicht erst später einsetzte, zählt trotzdem; das zu schließen braucht einen Zeitpunkt je Firewall und ist für ein späteres Release geplant.

**Ein Lauf, der ohne Pflicht begann.** Galt die Pflicht beim Start nicht für die Firewall (*not_required*) und gilt sie jetzt, geht der Lauf nicht mehr für jeden weiter: *Fortsetzen* (`advance`) ist nur einem Freigeber erlaubt, ebenso *Alles wieder zurückbauen* (der Starter ist keine Ausnahme, er musste nie jemanden fragen). *Bestätigtes behalten* bleibt für jeden frei, der ausrollen darf. Ein Lauf auf einer Firewall, die die Pflicht weiterhin nicht erfasst, ist nicht betroffen.

#### Audit

Jeder Schritt steht im Audit unter den Arten *Blueprint* (Anlegen, Ändern, Löschen) und *Blueprint-Lauf* (Anlegen, Vorschau blockiert, Start, Stufe, Bestätigung eines Abschnitts, Objekt übersprungen oder fehlgeschlagen, Abbruch, Rollback, Prüfen, Fertig). **Der ganze Lauf erscheint als ein Vorgang**, und die Rollout-Einträge lesen sich wie ein normales Ausrollen mit dem Kommentar `Blueprint <Name>`.

#### Grenzen

- **Eine Firewall je Lauf, und die Firewall muss neu sein** (kein Rollout). Vorhandene Firewalls bringst du mit [Übernehmen und Verknüpfen](#von-hand-angelegte-regeln-übernehmen) und normalem Ausrollen unter Verwaltung. Ein offener Lauf je Firewall.
- **VPN läuft nicht mit** (dort keine Variablen, kein Rollback): Die Vorschau listet die VPN-Objekte, du rollst sie danach einzeln aus.
- **Keine Netzwerk-Stufe:** VLANs, Interface-Zuweisung und Adressen legst du vorher auf den Netzwerk-Seiten an.
- **Der Bootstrap bleibt Handarbeit** (siehe die Checkliste oben).
- Die Standardregeln der Firewall bleiben; verdeckte Regeln werden nur angezeigt.
- Outbound-NAT braucht den Modus *hybrid* oder *manuell*; OPNexus schaltet ihn nie um.
- Ein Lauf geht nur weiter, solange ein Mensch an der Seite arbeitet, und **nur mit einer Browser-Sitzung**, nie mit einem API-Token. Für Konten ohne Freigaberecht gibt es keinen Antrag für einen Lauf.
- **Die Sicherung am Start hält die Richtliniensperre** ohne eigenes Zeitlimit, und *Prüfen* fragt den Verwaltungsweg nicht erneut (siehe oben).
- **Der Beleg für den Erstlauf** darf von einer Firewall stammen, auf der die Freigabepflicht erst später einsetzte (siehe *Freigaben* oben).
- Ein Weg in die Firewall, der durch eine **andere** verwaltete Firewall führt, wird nicht geprüft (wie bei der Prüfung des Verwaltungswegs überhaupt).

### Zertifikat festsetzen (Pinning)

Firewalls haben meist ein selbstsigniertes Zertifikat, dessen Name nicht zur
Adresse passt. Statt die Prüfung abzuschalten, setzt OPNexus das Zertifikat fest:

1. Beim Anlegen oder unter Firewalls › Bearbeiten auf **Zertifikat abrufen** klicken.
2. Den angezeigten SHA-256-Fingerabdruck mit dem in OPNsense vergleichen
   (System › Vertrauen › Zertifikate).
3. Passt er, bestätigen.

Danach vertraut OPNexus **ausschließlich** diesem Zertifikat, bevor Zugangsdaten
gesendet werden, unabhängig davon, ob die Firewall per IP oder Name erreicht wird.
Erneuert die Firewall ihr Zertifikat, meldet der Host „Zertifikat passt nicht zum
festgesetzten“. Dann erneut abrufen und bestätigen. Der Fingerabdruck-Vergleich
ist der Schritt, der das Festsetzen absichert.

**Neue Adresse für eine Firewall.** Der gespeicherte API-Key und das Secret gelten für die Adresse, für die sie gespeichert
wurden. Änderst du unter Firewalls › Bearbeiten die Adresse (Schema, Host, Port oder Pfad), gib beide erneut ein, auch bei
festgesetztem Zertifikat. Dasselbe gilt für die API (`PATCH /api/hosts/{id}` mit `api_key` und `api_secret`). Adressen werden
in einer Schreibweise gespeichert: Host klein geschrieben, ohne Standard-Port und Schrägstrich am Ende, ein
internationaler Name in seiner ASCII-Form. Alte und neue Adresse, Zertifikatsprüfung und Pin stehen im Audit-Log.

Der Schild neben einem Host in der Liste zeigt, welcher der drei Zustände gilt:

| Symbol | Zustand | Was OPNexus prüft |
| --- | --- | --- |
| Grüner Schild mit Haken | **Festgesetzt** | Nur das festgesetzte Zertifikat wird akzeptiert. |
| Grauer Schild | **Nicht festgesetzt** | Das Zertifikat wird mit den Standard-Zertifizierungsstellen geprüft. Ein selbstsigniertes Firewall-Zertifikat besteht diese Prüfung nicht; setze es unter **Bearbeiten** fest. |
| Oranger Schild | **Nicht geprüft (unsicher)** | Gesetzt mit **Zertifikat nicht prüfen (unsicher)** im Host-Formular. Die Verbindung bleibt verschlüsselt, aber OPNexus kann nicht erkennen, ob wirklich die Firewall antwortet. Nur für Tests. |

### Verwalten

- **Liste der Firewalls** (*Flotte › Firewalls*): Status (online/offline/deaktiviert), CARP-Rolle, Cluster,
  Policy-Gruppe. **In OPNsense öffnen** springt in die Weboberfläche der Firewall.
- **Seiten einer Firewall** (Klick auf den Namen): Übersicht, Regeln & Aliase (auch
  **live von der Firewall gelesene**, von Hand angelegte), Konfigurationssicherungen,
  Dienste, Wartung, Alarme & Kapazität und Einstellungen.
- **Löschen** verlangt den **Hostnamen**: in der Oberfläche im Bestätigungsdialog, über
  die API als `DELETE /api/hosts/{id}?confirm_name=<Name>` (sonst `409`). Beim Löschen
  gehen die gespeicherten Zugangsdaten sofort verloren.
- **Deaktivieren** nimmt einen Host aus Rollouts und Abfragen, ohne ihn zu löschen.
  Ein Host, auf den noch Regeln, Aliase oder NAT ausgerollt sind, lässt sich nicht
  löschen: Sonst ginge OPNexus der Überblick verloren, was dort liegt. Entferne
  zuerst die Rollouts (Regel löschen oder früheres Ziel unter „Prüfen & ausrollen“
  bereinigen).

### Die Seiten einer Firewall

Ein Klick auf den Namen einer Firewall in der Liste öffnet sie. Oben bleiben Name, CARP-Rolle (wenn die Firewall zu einem Cluster gehört) und Clustername, Adresse,
Status, **In OPNsense öffnen**, **Oberfläche öffnen** (siehe [GUI-Zugang](#firewall-oberfläche-über-opnexus)) und **Vorhandenes übernehmen** stehen. Darunter liegen
seit 1.48 sieben Seiten, jede mit eigener Adresse (`/hosts/<id>/…`), die du als Lesezeichen speichern kannst:

| Seite | Was sie zeigt |
| --- | --- |
| Übersicht | Systemauslastung der letzten 24 Stunden (CPU, Speicher, Datenträger, von OPNexus gemessen), Gateways mit Status, Verlust und Latenz (*Aktualisieren* liest sie neu), die Zeile zu Guarded Change und gegebenenfalls der Hinweis auf einen Blueprint-Lauf. |
| Regeln & Aliase (`/policy`) | Die zentral verwalteten Regeln, die diese Firewall erreichen, mit ihrem Status darauf (oder *nicht ausgerollt*); eingeklappt die Regeln, wie sie jetzt auf der Firewall stehen, mit ihrer Herkunft (*automatisch* für Regeln, die OPNsense selbst erzeugt, *benutzerdefiniert* für die übrigen); dieselben zwei Ansichten für Aliase. |
| Backups (`/backups`) | **Jetzt sichern** und die gespeicherten Backups mit Zeit und Größe. Zu jedem Backup *Änderungen* (gegenüber dem vorigen), *Herunterladen* (nicht für die Nur-Lesen-Rolle) und *Wiederherstellen*; siehe [Konfigurationssicherungen](#konfigurationssicherungen-der-firewalls). Die *Restore-Historie* erscheint, sobald eine Wiederherstellung gestartet wurde: **Bestätigt** heißt, du hast den Import bestätigt, **Übergeben — offen** heißt, der Vorgang ist noch offen, **Abgebrochen** heißt, du hast ihn abgebrochen. |
| Dienste (`/services`) | Die Dienste der Firewall, starten und stoppen; siehe [Dienste und Systemlast](#dienste-und-systemauslastung). |
| Wartung (`/maintenance`) | Neustart, Updates, CARP-Übergabe dieser Firewall; siehe [Host-Wartung](#host-wartung). |
| Alarme & Kapazität (`/alarms`) | Offene Alarme und Stummschaltungen dieser Firewall; wie voll ihre Alias-Tabellen und die Zustandstabelle sind, beim Öffnen von der Firewall gelesen (siehe [Kapazitätsprüfung](#kapazitätsprüfung-vor-dem-ausrollen-eines-alias-seit-143)). |
| Einstellungen (`/settings`) | Die Verbindung (Adresse, **API-Schlüssel ersetzen**), die Standort-Variablen für `{{NAME}}`-Platzhalter und die [Schnittstellen-Rollen](#schnittstellen-rollen) dieser Firewall. |

### Firewalls hinter NAT (Management-Tunnel)

OPNexus muss die API einer Firewall erreichen können. Hat die Firewall keine öffentliche Adresse (hinter NAT,
CGNAT, Mobilfunk-Router), baust du mit dem **Management-Tunnel** (Verwaltung › Management-Tunnel) einen
WireGuard-Hub auf dem OPNexus-Server auf: Die Firewall wählt sich **nach außen** dort ein, OPNexus erreicht
ihre API durch den Tunnel. An der Firewall ist kein eingehender Port nötig, sie wählt sich per WireGuard aus. Am OPNexus-Server
muss ein UDP-Port erreichbar sein (siehe Voraussetzungen). Der Tunnel ist
nur für die Verwaltung gedacht; Nutzverkehr läuft nicht darüber.

**Voraussetzungen:** der Hub ist ein optionaler Container. In `.env` `COMPOSE_PROFILES=overlay` setzen (bei
mehreren Profilen kommagetrennt), `docker compose up -d`, und der UDP-Port `OVERLAY_PORT` (Standard 51820)
des Servers muss aus dem Internet erreichbar sein (Port-Weiterleitung am Router des OPNexus-Servers). Der Hub
läuft mit dem Image des Backends und braucht nur die Berechtigung `NET_ADMIN` für die WireGuard-Schnittstelle;
das Linux-Kernelmodul `wireguard` muss auf dem Server vorhanden sein (jeder aktuelle Kernel).

**Einrichten:** Im Management-Tunnel einschalten, die öffentliche Adresse (DNS-Name oder IP) des Servers
eintragen, speichern. Dann pro Firewall **„Firewall hinzufügen“**: OPNexus vergibt eine Tunnel-Adresse (z. B.
`10.99.0.2`) und einen Pre-Shared Key und zeigt eine Anleitung mit kopierbaren Werten:

1. In OPNsense (VPN › WireGuard) eine **lokale Instanz** anlegen, Schlüsselpaar erzeugen lassen, die
   Tunnel-Adresse eintragen.
2. Den **Hub als Gegenstelle** eintragen (öffentlicher Schlüssel, Pre-Shared Key, Endpunkt, erlaubte IP
   `10.99.0.1/32`, Keepalive 25).
3. Eine **Firewall-Regel** auf der WireGuard-Schnittstellengruppe: TCP von der Hub-Adresse zu „Diese
   Firewall“, Port der Weboberfläche (443).
4. Den **öffentlichen Schlüssel** der neuen Instanz bei „Schlüssel / Host“ in OPNexus eintragen.
5. Die Firewall wie gewohnt als **Host** anlegen, aber mit der Tunnel-Adresse (`https://10.99.0.2`). Der
   Status im Management-Tunnel wechselt auf „verbunden“.

Ab dann funktioniert alles wie bei jeder anderen Firewall (Regeln, Wartung, Logs, Sicherungen,
Sicherheitslage). Das Festsetzen des Zertifikats funktioniert auch durch den Tunnel.

**Die Einstellungen auf der Seite:**

| Feld | Bedeutung |
|---|---|
| Management-Tunnel einschalten | Schaltet den Hub ein. Solange der Hub-Container nicht läuft, sagt die Seite das, und **Firewall hinzufügen** bleibt gesperrt; trage `COMPOSE_PROFILES=overlay` in `.env` ein und starte mit `docker compose up -d`. |
| Adresse dieses Servers (wie die Firewalls sie sehen) | Öffentlicher DNS-Name oder öffentliche IP des OPNexus-Servers; hänge `:port` an, wenn der veröffentlichte UDP-Port abweicht. |
| UDP-Port | Der Port, auf dem der Hub lauscht (Vorgabe 51820). |
| Tunnel-Netz | Ein privates Netz, das nur für diese Tunnel dient (Vorgabe `10.99.0.0/24`). Es lässt sich nicht ändern, solange Firewalls eingetragen sind. |

Darunter listet die Tabelle jede Firewall mit Tunneladresse, Status (*wartet auf den Schlüssel der Firewall*, *noch nicht verbunden* oder *verbunden*) und dem zugehörigen verwalteten Host. Je Zeile:
**Anleitung** zeigt die Werte für OPNsense noch einmal, **Schlüssel / Host** speichert den öffentlichen Schlüssel der Firewall und verknüpft den verwalteten Host, und **Löschen** nimmt die Firewall aus dem Tunnel
(sie ist dann darüber nicht mehr erreichbar).

**Sicherheit:** Der Hub nimmt von den Firewalls **keine neuen Verbindungen** an (iptables `INPUT … NEW`
verworfen), eine kompromittierte Außenstelle erreicht also weder OPNexus noch andere Außenstellen. Der
Proxy, über den OPNexus die Firewalls erreicht, ist nur im Compose-Netz erreichbar und verbindet
ausschließlich in das Tunnel-Netz. Schlüssel liegen als Dateien im Volume `overlay_state` (dort auch der
private Schlüssel des Hubs; die Vollsicherung enthält ihn). Je Firewall gibt es einen eigenen
Pre-Shared Key; „Löschen“ entfernt sie sofort aus dem Hub. Hosts im Tunnel-Netz werden nur über IP-Adressen
angesprochen (keine DNS-Namen). Nicht enthalten: Die Einrichtung auf der Firewall übernimmt OPNexus nicht
(bei einer Firewall hinter NAT kann es sie ja nicht erreichen); bei einer erreichbaren Firewall kannst du
alternativ unter VPN › WireGuard einen Tunnel mit denselben Werten verteilen.

### Firewall-Oberfläche über OPNexus

Mit **Oberfläche öffnen** auf der Seite einer Firewall öffnest du die Weboberfläche einer Firewall in einem neuen
Browser-Tab, und zwar **über OPNexus**. Das lohnt sich vor allem bei Firewalls hinter NAT, die nur über den
[Management-Tunnel](#firewalls-hinter-nat-management-tunnel) erreichbar sind: Dein Browser braucht keinen eigenen
Zugang zum Tunnel-Netz. Du meldest dich an der Firewall wie gewohnt mit deren Benutzer und Passwort an; OPNexus
kennt und speichert diese Zugangsdaten nicht und meldet nichts automatisch an.

**Standardmäßig ist die Funktion aus** und doppelt gesichert: Sie braucht eine Einrichtung auf dem Server und
einen Schalter in den Einstellungen.

**Einrichten** (in der `.env` im OPNexus-Verzeichnis):

1. **HTTPS und `COOKIE_SECURE=true`** (siehe [Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls)).
   Ohne sichere Cookies lässt sich die Funktion nicht einschalten.
2. **Compose-Profil `gui`** aktivieren: `COMPOSE_PROFILES=gui` (mit weiteren Profilen kommagetrennt, z. B.
   `overlay,gui`). Das startet den Container `gui-gateway`.
3. **Slot-Adressen** festlegen: `OPNEXUS_GUI_SITES=https://10.0.0.5:9441, https://10.0.0.5:9442, https://10.0.0.5:9443, https://10.0.0.5:9444`.
   Es ist dieselbe Adresse wie in `OPNEXUS_SITES`, je Slot ein Port. Diese Ursprünge dürfen **nicht** in
   `FRONTEND_ORIGIN` stehen (OPNexus startet sonst nicht).
4. **Gemeinsames Geheimnis** `GUI_GATEWAY_TOKEN` (mindestens 32 Zeichen, z. B. `openssl rand -hex 32`).
5. **Ports:** `GUI_PORTS=9441-9444` (die Ports aus `OPNEXUS_GUI_SITES`) sind die Slot-Ports am Proxy. Setze den
   Eintrag ausdrücklich: ohne ihn vergibt Docker zufällige freie Ports, damit ein Update nicht an schon belegten
   Ports (z. B. Portainer auf 9443) scheitert. `GUI_BIND_ADDRESS` bestimmt, wo
   sie lauschen; Standard ist `127.0.0.1` (nur lokal). Für den Zugriff aus dem Netz trägst du die Adresse des
   OPNexus-Rechners ein und gibst die Ports in der Firewall des Rechners nur für Administratoren frei.
6. `docker compose up -d`, dann unter **Einstellungen › Firewall-Oberflächen** den Schalter einschalten.
   Fehlt etwas, nennt die Einstellungsseite genau, was.

In den Einstellungen legst du außerdem fest: **Inaktivität** (Standard 15 Minuten, 1 bis 240), **Gesamtdauer**
(Standard 60 Minuten, 5 bis 720) und die Zahl der **gleichzeitigen Plätze** (Standard 4, 1 bis 4). Ausschalten
beendet alle offenen Sitzungen (das Gateway bemerkt es spätestens nach 20 Sekunden).

**So ist es abgesichert:**

- **Eigene Origin:** Jede Firewall-Oberfläche läuft auf einem eigenen Port (einem „Platz“) und damit in einem
  eigenen Browser-Ursprung, getrennt von OPNexus. Skripte der Firewall-Oberfläche können Seiten und Antworten
  von OPNexus nicht lesen, und OPNexus lehnt API-Anfragen mit Anmelde-Cookie von einem anderen Ursprung ab.
- **Was das Gateway weiterreicht:** Es gibt die Cookies deines Browsers (auch die OPNexus-Sitzung) nicht an die
  Firewall weiter und die Cookies, die die Firewall sendet, nicht an deinen Browser. Die Firewall-Sitzung liegt nur
  im Arbeitsspeicher des Gateways. Das beschreibt, was das Gateway weiterreicht; Browser trennen Cookies nicht nach Port.
- **Nur Admins**, nur mit angemeldeter Browsersitzung (nie mit einem API-Token). Das Gateway prüft alle 20
  Sekunden nach: Abmelden, Entzug der Admin-Rolle oder Ausschalten beendet die Sitzung. Mit
  [Abmelden bei Untätigkeit](#anmeldung) endet sie auch mit der OPNexus-Sitzung; in der Firewall-Oberfläche zählen das Öffnen von Seiten per Klick und das Absenden von Änderungen als Eingabe.
- **Einmal-Ticket:** Der Klick erzeugt ein Ticket, das nur **30 Sekunden** und **genau einmal** gilt und an deine
  Sitzung und den Platz gebunden ist. Danach verschwindet es aus der Adresszeile.
- **Nur sichere Firewalls:** https-Adresse und geprüftes oder festgesetztes Zertifikat (siehe Pinning); sonst
  bleibt der Knopf deaktiviert und nennt den Grund.
- **Zeitlimits** (Inaktivität und Gesamtdauer) und **Audit:** Unter **Überwachung › Audit** (Art „GUI-Zugriff“)
  stehen Ticket, Start und Ende jeder Sitzung mit Benutzer, Firewall, Platz und Client-IP. Was du in der
  Oberfläche tust, protokolliert die Firewall selbst, dort aber mit der Adresse von OPNexus; das OPNexus-Audit
  zeigt, wer dahinter stand.
- **Anmeldeschutz:** Das Gateway lässt höchstens drei fehlgeschlagene Anmeldungen pro Firewall in fünf Minuten zu.

> [!IMPORTANT]
> **Wichtig: OPNexus-Adresse beim Anmeldeschutz der Firewall eintragen.** Über das Gateway kommen alle
> Anmeldungen von der Adresse von OPNexus (bei Firewalls im Tunnel von der des Hubs). Die Anmeldesperre von
> OPNsense (sshguard) sperrt nach mehreren Fehlversuchen diese Adresse, und damit auch die **API-Zugriffe von
> OPNexus**. Trage sie deshalb auf jeder Firewall unter **System › Einstellungen › Administration** (Login
> Protection) in die Whitelist ein, bevor du die Funktion benutzt.

**Einschränkungen:**

- **Kein WebSocket** (Funktionen, die einen brauchen, gehen nicht) und **keine automatische Anmeldung**.
- **Höchstens 4 Plätze gleichzeitig.** Ein Platz bleibt pro OPNexus-Sitzung bei derselben Firewall; sind alle
  belegt, schließe eine Oberfläche oder warte, bis sie abläuft.
- **Abkühlzeit:** Ein frei gewordener Platz geht an eine **andere** Firewall erst **5 Minuten** nach dem Ende der
  letzten Sitzung dort (derselbe Benutzer; eine noch offene Sitzung zählt als belegt). Dieselbe Firewall bekommt
  ihn sofort wieder. Grund: Ein Tab der alten Firewall-Oberfläche kann noch offen sein und teilt sich mit dem
  Platz die Cookies. Sind alle Plätze belegt oder noch in der Abkühlzeit, nennt OPNexus den Grund; schließe die
  alten Tabs nach der Arbeit.
- **Änderung der Firewall-Adresse:** Ändern sich Adresse, festgesetztes Zertifikat oder Tunnelweg einer Firewall,
  während ihre Oberfläche offen ist, endet die Sitzung spätestens bei der nächsten Prüfung (20 Sekunden).
- **Höchstens 64 Sitzungen** laufen gleichzeitig. Eine laufende Sitzung wird nie von einer neuen verdrängt; ist die
  Grenze erreicht, wird die neue abgelehnt, bis eine endet.
- Nach einem **Neustart des wg-hub** braucht der Management-Tunnel 2 bis 4 Minuten, bis die Firewalls
  sich wieder verbunden haben; bis dahin lässt sich die Oberfläche nicht öffnen.
- Mit `COOKIE_SECURE=false` ist die Funktion nicht verfügbar.

> [!NOTE]
> **Hinweis für Betreiber mit eigenen Skripten:** Seit dieser Funktion heißt das Sitzungs-Cookie bei HTTPS
> `__Host-opnexus-session`, und Anfragen an `/api` mit Cookie
> und `Sec-Fetch-Site: same-site` oder `cross-site` werden abgelehnt. Seit 1.29 wird das alte Cookie `opnexus-session`
> bei HTTPS **nicht mehr akzeptiert**: wer sich seit der Umstellung nicht neu angemeldet hat, muss das einmal tun
> (Skripte mit einem rohen Sitzungs-Cookie müssen den neuen Namen verwenden; ohne HTTPS bleibt `opnexus-session` der
> normale Name). Skripte mit API-Token (`Authorization: Bearer`)
> sind nicht betroffen.

**Alternative ohne diese Funktion:** Du richtest dir einen eigenen WireGuard-Zugang in das Netz der Firewalls ein
(z. B. am Standort oder auf der Firewall selbst) und rufst die Oberfläche direkt auf. Das ist unabhängig von
OPNexus, hat aber keine Rollenprüfung und kein Audit durch OPNexus.

---

## Regeln sicher ausrollen

### Der Ablauf

Zentral gepflegte Regeln (**Regelwerk › Regeln**) folgen immer demselben Weg:

1. **Entwurf speichern.** Das ändert keine Firewall.
2. **Prüfen:** pro Ziel-Host zeigt die Vorschau neue, geänderte und unveränderte
   Regeln mit Feldvergleich. Grundlage ist der zuletzt von OPNexus gespeicherte
   Stand. Bei Regeln, Hierarchie-Regeln und Aliasen liest OPNexus zusätzlich die
   Firewalls, auf denen sie ausgerollt sind (seit 1.48), und zeigt, was dort von Hand
   geändert wurde oder fehlt, ob das Ausrollen dort schreibt und was die automatische
   Rücknahme wiederherstellt. Die Rücknahme stellt den zuletzt von OPNexus
   ausgerollten Stand wieder her, nicht die Änderung von Hand (Ausnahme: Aliase mit
   Standort-Variablen).
3. **Ausrollen:** OPNexus schreibt die Regel und wendet sie an. Sie gilt
   sofort, aber nur **auf Probe**.
4. **Bestätigen:** Innerhalb der Frist (Standard 180 Sekunden) klickst du
   **Bestätigen**. Dann ist die Änderung dauerhaft.
5. **Automatischer Rollback:** Wird nicht bestätigt, macht OPNexus die Änderung
   rückgängig: eine neu angelegte Regel wird wieder entfernt, eine geänderte auf den
   vorherigen Stand gesetzt. Wer sich mit einer Regel aussperrt, muss also nur
   warten.

Weitere Regeln dazu:

- **Warten auf Bestätigung (seit 1.48):** Eine Leiste auf jeder Seite listet die wartenden
  Änderungen mit Restzeit (auch im Titel des Browser-Tabs), **Bestätigen** und
  **Zurücknehmen**. Sie zeigt nur, was dein Konto sehen darf, und bietet die Knöpfe nur dort,
  wo es entscheiden darf.
- **Mehrere Firewalls gleichzeitig (seit 1.48):** OPNexus beschreibt bis zu acht Firewalls
  gleichzeitig und startet ihre Bestätigungsfristen gemeinsam, wenn die letzte fertig ist. Jede
  Firewall wird geprüft, bevor die erste beschrieben wird. Die Zahl ist die Einstellung
  *Gleichzeitige Firewalls beim Ausrollen* (siehe
  [Betriebseinstellungen](#betriebseinstellungen-im-webinterface)); 1 schreibt sie wie bisher
  nacheinander. Das gilt für Regeln, Aliase, NAT, Hierarchie-Regeln und Kategorien; VPN ist
  unverändert.
- Ein erneutes Ausrollen einer bestätigten Regel mit **unverändertem** Inhalt macht
  keine Firewall-Aufrufe. Solange ein Rollout offen ist, sind erneutes Ausrollen und
  Bearbeiten gesperrt.
- **Nach einem Fehler beim Anwenden** (Konfiguration geschrieben, Anwenden aber nicht bestätigt) darfst du
  erneut ausrollen. Der Rückweg bleibt dabei der **ursprüngliche** Stand vor dem ersten Versuch: eine neue Regel wird
  beim Fristablauf entfernt, eine geänderte auf den bestätigten Stand zurückgesetzt.
- Schlägt der Rollback selbst fehl (Host nicht erreichbar), steht die Regel mit dem
  Status „Rollback fehlgeschlagen“ da und braucht Aufmerksamkeit. In der Vorschau
  lässt er sich gezielt wiederholen. Das meldet auch eine Benachrichtigung.
- **Löschen** ist eine bewusste, sofort wirksame Aktion ohne Auto-Rollback.
- Ändert jemand zwischen Vorschau und Ausrollen den Entwurf, die Ziele oder ein
  Rollout, lehnt OPNexus das Ausrollen ab und verlangt eine neue Vorschau. Gleichzeitiges
  Bearbeiten derselben Regel wird erkannt (409).
- Jede Regel hat einen **Verlauf**: jede Änderung ist ein unveränderlicher Stand,
  der sich ins Formular übernehmen und als neuen Entwurf speichern lässt. Der Verlauf-Dialog beginnt mit zwei Blöcken: dem Entwurf
  **gegen das Ausgerollte** (welche Felder sich auf welcher Firewall ändern würden, dieselbe Tabelle wie in der Vorschau; oder der Hinweis,
  dass nichts auszurollen ist) und **was mit dieser Regel geschehen ist** (die letzten Vorgänge aus dem Audit: wer, was, Ergebnis,
  Kommentar, mit Link zum ganzen Audit).

### Die Regelfelder

Das Formular **Regelwerk › Regeln › Neue Regel** (und das Bearbeiten-Formular) hat diese Felder. Die Vorgaben sind das, womit eine neue Regel beginnt.

| Feld | Bedeutung |
| --- | --- |
| Beschreibung | Name der Regel in der Liste und auf der Firewall. Pflicht. |
| Interface | Die Schnittstelle der Firewall, zu der die Regel gehört (Vorgabe `lan`). Die Liste zeigt die Schnittstellen der gewählten Ziel-Firewalls; du kannst auch eine [Interface-Rolle](#schnittstellen-rollen) eintragen, damit dieselbe Regel auf Firewalls mit verschiedenen Schnittstellennamen das richtige Netz meint. Bedeutet eine Schnittstelle auf den Zielen ein anderes Netz, ist das Ausrollen gesperrt, bis du Regel oder Ziele anpasst. |
| Richtung | **Ein** (Vorgabe, englisch *in*) oder **Aus** (*out*): die Richtung, in der der Verkehr die Schnittstelle durchquert. |
| IP-Version | **IPv4** (Vorgabe) oder **IPv6**. |
| Protokoll | Vorgabe `TCP`. Die Liste bietet die Protokolle der Ziel-Firewalls an (`any`, `UDP`, `ICMP` und weitere). |
| Aktion | **Erlauben** (Vorgabe), **Blockieren** (verwirft still) oder **Ablehnen** (antwortet dem Absender mit einem Fehler). |
| Quelle, Ziel | `any`, eine Adresse oder ein Netz in CIDR-Schreibweise oder der Name eines Alias. Seit 1.48 ist bei einer neuen Regel keines von beiden vorbelegt: Beide müssen gewählt werden, und eine Regel, die alles von überall nach überall erlaubt, sagt das. |
| Quellport, Zielport | Optional. Eine Portnummer, ein Bereich (`1024:65535`) oder der Name eines Port-Alias. Das Feld schlägt bekannte Dienste mit Namen vor und trägt immer die Nummer ein. Ohne Eintrag passt jeder Port. |
| Regel aktiv | Aus schreibt die Regel ausgeschaltet auf die Firewall. |
| Treffer protokollieren | Standardmäßig aus. Ein schreibt jeden Treffer in das Log der Firewall. |
| Position in der Regelliste | **Am Ende** (Vorgabe) oder **Ganz oben**; siehe *Position in der Regelliste*. Bei einer schon ausgerollten Regel änderst du die Position in der Live-Ansicht. |
| Gerätegruppen, Zusätzliche Ziel-Hosts | Die Firewalls, auf die die Regel ausgerollt wird. Gruppen und einzelne Hosts lassen sich kombinieren; eine Firewall, die beides trifft, zählt einmal. |

Eine Regel hat kein Prioritätsfeld: Regeln werden von oben nach unten geprüft, und der erste Treffer gilt.

### Tabellenansicht, Nutzung und Überschneidungen

Die Regelliste hat zwei Ansichten (Umschalter oben rechts, die Wahl bleibt im Browser gespeichert): **Karten** und die kompakte
**Tabelle** (Standard). Die Tabelle zeigt eine Zeile je Regel: Aktion (grün erlauben, rot blockieren, gelb abweisen), Name mit
Schnittstelle, Richtung, Protokoll und Zahl der Ziele, Quelle, Ziel, Status je Ziel und **Zuletzt getroffen**. Ein Klick auf eine Spaltenüberschrift sortiert;
der Filter **Nutzung** zeigt nur Regeln in Benutzung, ungenutzte, noch Daten sammelnde oder unbekannte.

- **Zuletzt getroffen** stammt aus den pf-Zählern, die OPNexus regelmäßig abfragt (siehe „Regelnutzung“). Gezeigt werden Zeitpunkte, keine Zähler: jedes Anwenden
  setzt die Zähler von pf zurück. Eine Regel ohne Treffer **sammelt Daten**, bis sie 30 Tage beobachtet wurde, und gilt erst dann als **ungenutzt**.
  Bei einer Regel auf beiden Firewalls eines Paars zählt der neueste Treffer eines Knotens, weil der CARP-Master den Verkehr sieht; fehlen für einen Knoten
  Daten, gilt die Regel nie als ungenutzt. Noch nicht ausgerollte Regeln zeigen „—“.
- **Überschneidungsprüfung:** Die Vorschau (und der Dialog für mehrere Regeln, siehe unten) fragt die Ziel-Firewalls, ob die Regel von einer früheren
  **verdeckt** würde (sie würde nie wirken) oder eine andere **doppelt**, und welche späteren Regeln sie **wirkungslos macht** (z. B. ein Block-all ganz oben). Die
  Prüfung ist ein Hinweis: Sie liest die Firewalls, schreibt nichts, blockiert das Ausrollen nie und ändert den Vorschau-Token nicht. Eine Regel, die noch nicht ausgerollt ist, wird nach der Position
  beurteilt, auf der sie landen würde (Ende ihrer Prioritätsgruppe, bei „Ganz oben“ der Anfang), und gilt daher höchstens als „wahrscheinlich“; ist eine Firewall nicht lesbar, steht das in der Vorschau.

### Mehrere Regeln gleichzeitig ausrollen

Die Liste zeigt 50 Regeln je Seite; Suche, Filter und Sortierung gelten für alle. Regeln ankreuzen (das Kästchen **Alle angezeigten Regeln auswählen** nimmt die Seite auf dem Bildschirm, **Alle N Regeln auswählen** in der Auswahlleiste die ganze gefilterte Liste) und **Prüfen und ausrollen (N)** klicken, höchstens 50 je Lauf. Der Dialog lädt
die Vorschau jeder Regel; Regeln ohne Änderung oder mit offener Bestätigung stehen als nicht ausrollbar da.

**Ein Vorgang (seit 1.48).** Jede Regel wird für sich geprüft, mit der im Dialog gezeigten Freigabe (eine geänderte Regel wird abgelehnt); eine abgelehnte Regel hält die anderen nicht auf. Die Prüfung des Verwaltungswegs sieht die Änderungen einer Firewall zusammen an, weil sie gemeinsam wirksam werden. Dann bekommt jede Firewall ihre Regeln nacheinander und wendet **einmal** an; die Firewalls werden gleichzeitig beschrieben. Jede Regel behält ihr eigenes Bestätigungsfenster und ihren eigenen automatischen Rollback. Scheitert das gemeinsame Anwenden, gilt jede auf diese Firewall geschriebene Regel als fehlgeschlagen und wird zurückgenommen. Steht die Einstellung *Gleichzeitige Firewalls beim Ausrollen* auf 1, werden die Regeln nacheinander ausgerollt, jede genau wie ein einzelnes Ausrollen.

Das Ergebnis nennt
jede Regel als ausgerollt, braucht Aufmerksamkeit (geschrieben, aber ein Ziel meldete einen Fehler), nicht ausgerollt oder übersprungen.
Danach bestätigt **Alle ausgerollten bestätigen** (oder **Alle offenen bestätigen** in der Leiste über der Liste) alle offenen Rollouts auf einmal.

Das Sammel-Ausrollen zählt bei der Aufgabentrennung als Ausrollen: Operatoren dürfen es nur, wenn sie überhaupt ausrollen dürfen.

### Mehrere Regeln auf einmal löschen

**Löschen (N)** in der Auswahlleiste (höchstens 50) stellt dieselbe Frage wie das Löschen einer Regel: die Regeln auf den Firewalls behalten und nur nicht mehr verwalten, oder sie überall löschen. Überall löschen entfernt sie mit einem Anwenden je Firewall und hat **keinen automatischen Rollback**. Eine Regel verschwindet erst aus OPNexus, wenn jede ihrer Firewalls bestätigt hat; was sich nicht löschen ließ, bleibt und wird mit Grund genannt.

### Tastatur und Sammeländerungen auf der Regelseite

Bei angezeigter Tabelle oder Kartenansicht lässt sich die Liste ohne Maus bedienen. **j** / **k** (oder die Pfeiltasten, sobald eine Zeile markiert ist)
bewegen einen Cursor durch die angezeigten Regeln (und blättern mit); **x** wählt die markierte Regel aus oder ab; **/** springt ins Suchfeld; **e** bearbeitet, **c** klont und
**d** deaktiviert (bzw. aktiviert wieder) die markierte Regel; **?** zeigt die Liste (auch der Knopf *Tastaturkürzel* über der Liste).

Die Kürzel sind aus,
solange du in ein Feld tippst, ein Menü offen ist oder ein Dialog offen ist, und sie nehmen nie Strg-, Cmd- oder Alt-Kombinationen. Eine gehaltene Taste
wiederholt keine Änderung. Ein Konto mit nur lesendem Zugriff kann sich bewegen und suchen, ändert aber nichts.

**d** und die Sammelknöpfe neben *Prüfen und ausrollen* (**Deaktivieren**, **Aktivieren**, **Klonen**) ändern nur die **Entwürfe**: es wird nichts ausgerollt und
keine Firewall ändert sich, bis du prüfst und ausrollst. Jede ausgewählte Regel geht nacheinander durch die normale Einzeländerung, mit der Version, die die Seite
geladen hatte (eine Regel, die jemand anderes inzwischen geändert hat, wird abgelehnt und aufgelistet). Eine Regel mit einer Änderung, die auf Bestätigung wartet,
wird übersprungen und genannt. Deaktivieren und Aktivieren fragen einmal für alle ausgewählten Regeln; Klonen legt von jeder eine Kopie mit denselben Zielen als neuen Entwurf an.

### Prüfung des Verwaltungswegs

Der automatische Rollback läuft in OPNexus und braucht den Weg von OPNexus zur API der Firewall. Eine Regel, die genau
diesen Weg sperrt, kann deshalb nicht automatisch zurückgenommen werden. Die Vorschau (und der Dialog für mehrere Regeln)
fragt darum jede Ziel-Firewall, nur lesend: Wie lautet das Urteil für die Pakete, die OPNexus selbst sendet (seine eigene
Adresse, wie die Firewall sie sieht), und für jede in den *Einstellungen* eingetragene **Verwaltungsquelle** (dieselbe Liste
wie bei der Regel-Bereinigung), vorher und nachher?

Eine Regel, die ein durchgelassenes Verwaltungspaket in ein Blockieren
verwandelt, wird mit einer roten Warnung angezeigt und muss ausdrücklich bestätigt werden; ohne Bestätigung wird das
Ausrollen abgelehnt (auch über die API und für jede Regel eines Sammel-Ausrollens). Geprüft wird die ganze Liste: Eine
Sperr-Regel am Ende warnt nicht, solange eine frühere Regel den Verwaltungsverkehr noch durchlässt. Lässt sich die eigene
Adresse von OPNexus nicht bestimmen und ist keine Verwaltungsquelle eingetragen, sagt die Vorschau, dass sie nicht prüfen
konnte (ein Hinweis, kein Stopp). Geprüft werden Regel-Rollouts, Hierarchie-Regeln, **Alias-Rollouts**, das Entfernen einer Regel von einer Firewall und das Verschieben einer Regel,
Port-Forwards, 1:1-NAT, ausgehendes NAT und VPN-Tunnel (WireGuard, OpenVPN, IPsec).

**Entfernen, Löschen und Verschieben** stellen dieselbe Frage:

- Eine Regel von einer Firewall nehmen (*Von dieser Firewall entfernen* bei einem früheren Ziel, oder die zentrale Regel löschen, was sie von jeder Firewall entfernt, auf der sie ausgerollt ist) und das Verschieben in der Reihenfolge-Ansicht werden mit „würde den Weg von OPNexus zur Firewall sperren“ abgelehnt, wenn genau diese Regel den Verkehr durchlässt (oder der neue Platz eine Sperr-Regel davor setzt).
- Ein **Alias**-Rollout wird gegen jede Regel der Firewall geprüft, die den Alias nennt (auch über andere Aliase, die ihn enthalten, und auch gegen Regeln, die OPNexus nicht verwaltet). Ein Alias, der die Adresse von OPNexus aus einer Regel entfernt, die sie durchlässt, wird abgelehnt, bis es bestätigt wird.
- Inhalt, den nur die Firewall auflösen kann (URL-Tabellen, GeoIP, Hostnamen), erscheint als Hinweis, nie als Stopp.
- Wird etwas abgelehnt, nennt der Dialog die Firewalls und fragt noch einmal; „Ja“ wiederholt die Aktion mit der Bestätigung (API: `acknowledge_management_risk`, beim Löschen als Abfrageparameter).
- Das Zurücknehmen einer Änderung (Rollback, *Rollback wiederholen*, Bestätigen, ein Verschieben zurücknehmen) wird nie geprüft: Es stellt nur einen Zustand her, über den OPNexus die Firewall schon erreicht hat.
- **Reihenfolge erneut durchsetzen** bei einer Hierarchie-Gruppe schiebt die Regeln der Gruppe wieder vor und hinter die lokalen Regeln und wird genauso geprüft (das Bild danach ist die Live-Liste in dieser Reihenfolge). Die Reihenfolge, die ein Hierarchie-Ausrollen selbst herstellt, deckt die Prüfung dieses Ausrollens ab.
- Lässt sich die NAT-Liste der Firewall nicht lesen oder bei einer VPN-Änderung die eigene Adresse von OPNexus nicht bestimmen, lautet die Antwort „nicht sicher zu sagen“ (bei NAT ein Hinweis, bei VPN, das keinen Rückweg hat, eine Bestätigung).

Zwei Einzelheiten: Die Prüfung vor einem echten Ausrollen **liest die Firewall neu** (sie nutzt nicht die Minutenkopie, die die
Vorschau verwenden darf), und die Kopie wird verworfen, sobald OPNexus auf diese Firewall schreibt; die zweite Regel eines
Sammel-Laufs wird also gegen den Stand geprüft, den die erste hinterlassen hat. Im Dialog für mehrere Regeln werden die ausgewählten
Regeln außerdem **zusammen** geprüft, nacheinander so, wie sie geschrieben werden: Jede Regel kann allein harmlos sein und in der
Kombination trotzdem sperren. Der Server prüft beim Schreiben weiter jede Regel einzeln; die Bestätigung der gemeinsamen Warnung gilt für alle.

### Kommentar beim Ausrollen

Jedes Ausrollen (einzeln und gesammelt) nimmt einen optionalen **Kommentar** entgegen (warum geht das jetzt raus? Ticketnummer).
Er wird in den Audit-Einträgen des Ausrollens gespeichert und in der Audit-Liste angezeigt. Ein Administrator kann ihn unter
*Einstellungen › Aufgabentrennung* zur Pflicht machen („Beim Ausrollen einen Kommentar verlangen“, standardmäßig aus); ein
Ausrollen ohne Kommentar wird dann abgelehnt.

### Position in der Regelliste

Firewalls prüfen Regeln von oben nach unten, die erste passende gewinnt. OPNsense legt neue Regeln **am Ende** ab; eine Block-Regel hinter einer passenden Erlaubnis-Regel greift deshalb nie.
Im Regelformular wählst du bei einer **neuen** (noch nicht ausgerollten) Regel die **Position**; bei einer schon ausgerollten Regel erscheint das Feld nicht, ihre Position änderst du in der Ansicht „Live über alle Firewalls“ (siehe unten):

- **Am Ende** (Standard, das bisherige Verhalten): hinter allen bestehenden Regeln.
- **Ganz oben**: OPNexus verschiebt die Regel beim Ausrollen vor die erste Regel ihrer Prioritätsgruppe (OPNsense kennt dafür nur „vor Regel X“). Regeln aus der
  Richtlinien-Hierarchie (Pre-Regeln) bleiben darüber. Die Position wird beim Anlegen gesetzt und wenn du sie änderst, nicht bei jedem Ausrollen: eine Regel, die du später verschiebst (siehe unten), bleibt dort.

Eine neue Block- oder Reject-Regel schlägt „Ganz oben“ vor; steht sie auf „Am Ende“, weist das Formular darauf hin. Ändert sich nur die Position, ist das in der Vorschau eine Änderung (Feld „Position“).
Lehnt die Firewall das Verschieben ab, meldet OPNexus einen Fehler; die Frist für den automatischen Rollback bleibt dabei scharf. Der Rollback stellt den Inhalt der Regel wieder her, **nicht** ihre Position.
In der Konfiguration als Code heißt das Feld `placement` (`end` oder `top`).

**Protokoll „TCP/UDP“:** Für Dienste, die beides brauchen (z. B. DNS auf Port 53), wähle im Protokoll-Feld **TCP/UDP**. Die Auswahl steht in Regeln, Port-Weiterleitungen, Outbound-NAT und Hierarchie-Regeln immer zur Verfügung.

### Reihenfolge ansehen, Regeln verschieben und bearbeiten

Die Seite **Live über alle Firewalls** zeigt pro Firewall (ein HA-Paar gemeinsam, Einzel-Firewalls für sich) alle Regeln **in der Reihenfolge, in der die Firewall sie prüft**. Ein Abzeichen sagt, woher die Regel kommt:
**Zentral** (von OPNexus verwaltet), **Nur lokal** (von Hand auf der Firewall angelegt), **Hierarchie** (von der Policy-Hierarchie gesetzt) oder **System** (eingebaut, nur auf Wunsch sichtbar). Bei einem Paar zeigen Haken, auf welcher Firewall die Regel steht.

- **Verschieben:** mit den Pfeilen (ganz nach oben, eine Stelle nach oben/unten, ans Ende) oder per Ziehen auf eine andere Regel (sie landet davor; die Fläche „Hier ablegen“ am Ende der Tabelle setzt sie ans Ende). Verschoben wird innerhalb einer Prioritätsgruppe
  (Floating-Regeln, Regeln pro Interface, Interface-Gruppen); Regeln der Hierarchie und Systemregeln lassen sich nicht verschieben. Bei einem Paar wird auf beiden Firewalls verschoben.
- **Auf Probe:** Die neue Reihenfolge ist sofort live, gilt aber nur auf Probe. Ein gelber Hinweis zeigt die Restzeit; **Bestätigen** macht sie dauerhaft (nur im Browser, nie per API-Token), **Zurücknehmen** stellt die alte sofort wieder her. Ohne Bestätigung nimmt
  OPNexus sie nach der Frist (Standard 180 Sekunden, wie beim Ausrollen) selbst zurück. Mehrere Verschiebungen nacheinander gelten als eine Reihe: jede neue erneuert die Frist, bestätigt oder zurückgenommen wird die ganze Reihe, die neueste zuerst.
  Schlägt das Zurücknehmen fehl (z. B. Firewall nicht erreichbar), meldet OPNexus das als Benachrichtigung; bis es geklärt ist (erneut zurücknehmen), sind weitere Verschiebungen und das Ausrollen auf diesem Host gesperrt.
- **Bearbeiten:** Eine zentrale Regel öffnet den normalen Editor (Vorschau, Bestätigen, Auto-Rollback). Eine **nur lokale** Regel wird dafür zuerst zentral übernommen (nur ein Eintrag in OPNexus, nichts wird geschrieben; bei einem Paar wird sie auf der zweiten Firewall verknüpft)
  und dann genauso bearbeitet.
- Gleiche Regeln auf den Firewalls eines Paars werden am Inhalt erkannt (Beschreibung, Interface, Richtung, Protokoll, Quelle, Ziel, Aktion), nicht an der Kennung.
- **Eine ausgerollte Regel löschen:** Der Dialog fragt, was geschehen soll. *Nicht mehr verwalten, auf den Firewalls behalten* nimmt die Regel nur aus OPNexus (keine der Antworten ist vorausgewählt); an keine Firewall wird etwas gesendet, die Regel bleibt dort als lokale Regel. *Überall löschen* löscht sie auch auf jeder Firewall, die sie hat (mit der üblichen Prüfung und unter Freigabepflicht mit einer Anfrage). Der Dialog listet pro Firewall, was geschieht, und die Freigabeanfrage nennt die Wahl.
- **Marken:** Die Spalte **Verwaltung** zeigt, wem eine Regel gehört: **Zentral** (OPNexus), **Nur lokal** (von Hand angelegt, daran ist nichts falsch; übernimm sie, um sie zentral zu verwalten), **Hierarchie** oder **System**. Ein kleines Warnsymbol neben **Zentral** bedeutet: Auf einer Firewall des Paars erkennt OPNexus die Regel nicht als seine, die dort gespeicherte Regel-ID ist veraltet. Das passiert typischerweise, wenn der Primär seine Regeln mit dem Config-Sync von OPNsense (System › Hochverfügbarkeit, Eintrag „Firewall-Regeln“) auf den Sekundär schiebt. Die Regel ist da; nur der Eintrag ist veraltet. Ein Hinweis über der Tabelle bietet **Prüfen und reparieren**: Der Dialog listet, was sich ändern würde und ob es sicher ist (gleiche Regel-ID wie auf dem Partner) oder nach Inhalt (gleiche Beschreibung und Werte); das Reparieren ändert nur die Einträge von OPNexus und schreibt nie auf eine Firewall. Sichere Fälle repariert die regelmäßige Beobachtung selbst, jeweils als Audit-Eintrag „Verknüpfung repariert“. Eine Regel mit der Regel-ID des Partners, die von der zentralen abweicht (auf dem Primär von Hand geändert und per Sync kopiert), bietet der Dialog als „Inhalt weicht ab“ mit den abweichenden Feldern an; sie wird nur auf Anfrage repariert, und ein späteres Ausrollen der zentralen Regel überschreibt die Änderungen auf der Firewall.

### Regeln, die es nur auf einzelnen Firewalls gibt

Unter der Liste der zentralen Regeln zeigt der aufklappbare Abschnitt **Nur auf einzelnen Firewalls** die Regeln, die von Hand direkt auf einer Firewall angelegt wurden und nicht zentral verwaltet werden
(eingebaute Systemregeln erscheinen nicht). Sie sind nach Firewall gruppiert; ein HA-Paar steht einmal da, weil beide Firewalls dieselbe Konfiguration haben. Pro Regel zeigt ein Hinweis, ob sie **nur dort** steht oder
**auch auf** anderen Firewalls (dann lohnt sich meist eine zentrale Regel).

Die Firewalls werden beim Öffnen des Abschnitts live abgefragt, nicht mit der Seite; antwortet eine nicht, bleibt der Rest sichtbar.
**Übernehmen …** öffnet den Übernehmen-Dialog (siehe „Von Hand angelegte Regeln übernehmen“) auf dieser Firewall. Der Abschnitt ist rein lesend: OPNexus ändert diese Regeln nicht.

### Zustände einer Regel

Jede zentrale Regel hat genau einen Zustand, den OPNexus aus den Zielen der Regel und ihren gespeicherten Rollouts berechnet (nicht durch
Abfrage der Firewalls). Treffen mehrere zu, gilt der erste in dieser Tabelle; eine Regel mit Fehler zeigt also immer *Fehler prüfen*,
egal was sonst noch offen ist:

| # | Zustand | Bedeutung | Was zu tun ist |
|---|---|---|---|
| 1 | **Fehler prüfen** | Ein Rollout auf mindestens einer Firewall ist fehlgeschlagen oder ließ sich nicht zurücknehmen | Stand dieser Firewall prüfen, dann erneut ausrollen |
| 2 | **Bestätigung offen** | Ein Rollout läuft auf Probe und wartet auf deine Bestätigung | Im Zeitfenster bestätigen oder zurückrollen lassen |
| 3 | **Frühere Ziele prüfen** | Die Regel existiert noch auf Firewalls, die nicht mehr Ziel sind | Dort gezielt entfernen oder die Firewall wieder als Ziel aufnehmen (siehe [Ziele bereinigen](#ziele-bereinigen)) |
| 4 | **Ziele fehlen** | Die Regel hat keine Ziel-Firewall und keine Gruppe | Ziele wählen |
| 5 | **Ziel-Hosts deaktiviert** | Alle Ziel-Firewalls sind deaktiviert | Eine Firewall aktivieren oder die Ziele ändern |
| 6 | **Änderungen ausstehend** | Mindestens ein aktives Ziel hat die aktuelle Fassung der Regel noch nicht | Prüfen und ausrollen |
| 7 | **Ausgerollt** | Alle aktiven Ziele haben die gespeicherte Fassung | Nichts |

„Ausgerollt“ bezieht sich auf den von OPNexus gespeicherten Stand; Handänderungen auf der Firewall zeigt die [Live-Ansicht](#live-ansicht-und-drift).
Ein Ziel, das die Regel überspringt (eine Schnittstellen-Rolle oder Variable, die dort nicht zutrifft), zählt nicht als Änderung.

### Ziele bereinigen

Ein **früheres Ziel** ist eine Firewall, die einmal Ziel der Regel war und inzwischen aus deren Zielliste genommen wurde (oder deren Gruppe sie nicht mehr enthält).
OPNexus löscht dort von sich aus nichts: die Regel bleibt auf dieser Firewall.

- **Wo du es siehst.** Die Regelliste zeigt unter der Regel „· N frühere Ziele“ und den Status „Frühere Ziele prüfen“. In „Prüfen & ausrollen“ steht in der Zeile eines solchen Hosts
  „Früheres Ziel · bleibt bestehen“.
- **Entfernen.** Unter „Prüfen & ausrollen“ lässt sich ein früheres Ziel einzeln entfernen: OPNexus löscht die Regel nur auf diesem Host, die zentrale Regel und ihre anderen
  Rollouts bleiben. Das wirkt sofort und **ohne Auto-Rollback**, prüfe also vorher den Hostnamen.
- **Stehenlassen.** Tust du nichts, arbeitet die Regel auf dieser Firewall genau wie bisher weiter; spätere Rollouts verwalten sie nur nicht mehr.

Ein Ziel aus der Zielliste zu nehmen löscht auf der Firewall allein nichts.

### Regel-Lebenszyklus: Besitzer, Ticket, Prüfung und Ablauf (seit 1.43)

Regeln, die niemandem gehören, bleiben jahrelang stehen. Der Regel-Lebenszyklus legt vier Angaben an jede **zentrale Filterregel** und gibt dir einen Bericht darüber, was Aufmerksamkeit braucht:

| Feld | Bedeutung |
| --- | --- |
| **Besitzer** | Eine Person oder ein Team, Freitext bis 150 Zeichen (Besitzer sind oft keine OPNexus-Konten). |
| **Ticket** | Freitext bis 100 Zeichen, zum Beispiel die Änderungsnummer, die die Regel angefordert hat. |
| **Prüfen bis** | Das Datum, bis zu dem jemand bestätigen muss, dass die Regel noch gebraucht wird. |
| **Läuft ab** | Datum und Uhrzeit, zu der die Regel enden soll, zum Beispiel ein befristeter Zugang. Ohne den Schalter darunter ist es nur eine Erinnerung im Bericht. |

**Standardmäßig aus.** Einstellungen › **Regel-Lebenszyklus** (Admins) hat den Schalter *Regel-Lebenszyklus einschalten* und drei Zahlen: **Prüfintervall** (Standard 365 Tage, 30 bis 1095), **Vor der Prüfung warnen** (14 Tage, 0 bis 90) und **Vor dem Ablauf warnen** (7 Tage, 0 bis 30). Solange er aus ist, ist nichts davon sichtbar: kein Reiter, keine Abzeichen, keine Felder im Regel-Editor, keine Angabe in den API-Antworten (`lifecycle` an einer Regel ist leer), und jede Lebenszyklus-Route antwortet mit `409` und `RULE_LIFECYCLE_DISABLED`.

**Wo du es findest, wenn er an ist.** Auf der Regelseite:

- Der Regel-Editor hat einen Abschnitt **Lebenszyklus (Besitzer, Ticket, Prüfung, Ablauf)**; das Zeilenmenü einer Regel hat **Lebenszyklus …** (auch, solange eine Änderung der Regel auf Bestätigung wartet: Die Lebenszyklus-Daten berühren den Entwurf nicht);
- die Liste zeigt Abzeichen (*Prüfung fällig*, *Prüfung überfällig*, *Läuft ab …*, *Ablauf-Problem*) und die Chips *Prüfung fällig*, *Läuft bald ab*, *Ablauf-Problem*, die die Liste filtern;
- die Seite **Lebenszyklus** ist der Bericht.

**Rezertifizierung.** *Als geprüft markieren* heißt „Ich habe diese Regel angesehen, sie wird noch gebraucht“. Es hält fest, wer und wann, auf Wunsch mit Kommentar, und setzt *Prüfen bis* um das Prüfintervall weiter. Das gibt es je Regel und als Sammelaktion auf der Auswahl, und es braucht das Recht `policy.recertify` (Admins und Operatoren haben es, auch wenn Operatoren nicht ausrollen dürfen; read-only-Benutzer nicht). Ein *neues* Prüfdatum in der Vergangenheit wird abgelehnt.

**Der Bericht** (Seite *Lebenszyklus*) listet jede zentrale Regel mit Besitzer, Ticket, Prüfdatum, letzter Prüfung, Ablauf und dem Stand des Ablaufs, nach Prüfdatum sortiert. Filter: *Alle Regeln*, *Prüfung fällig* (innerhalb der Warntage), *Prüfung überfällig*, *Läuft bald ab*, *Abgelaufen*, *Ablauf-Problem*, *Ohne Besitzer*. **CSV** lädt den gezeigten Filter herunter (`opnexus-rule-lifecycle.csv`: UTF-8 mit Byte-Order-Mark, damit Excel Umlaute liest, durch Komma getrennt, Zellen gegen Tabellenkalkulations-Formeln geschützt); dieselben Daten gibt es in der API als `GET /api/rules/lifecycle` (`filter`, `format=csv`).

**Wer was setzen darf.**

| Handlung | Recht |
| --- | --- |
| Besitzer, Ticket, Prüfdatum | `policy.write` |
| Als geprüft markieren | `policy.recertify` |
| Einen **Ablauf** setzen, verschieben oder entfernen | `policy.deploy` |
| Alle Lebenszyklus-Daten einer Regel entfernen | `policy.write` (und `policy.deploy`, wenn ein automatischer Ablauf gesetzt ist) |
| Daten und Bericht lesen | `policy.read` |

Ein Ablauf muss mindestens 5 Minuten in der Zukunft und höchstens zehn Jahre voraus liegen; in der API ist er eine ISO-8601-Zeit mit Zeitzonen-Versatz. Das Formular prüft die Grenze schon beim Tippen: Weil das Feld nur volle Minuten kennt und die Anfrage einen Moment braucht, verlangt es eine Minute mehr Abstand, nennt die früheste mögliche Zeit, läuft mit der Uhr mit und prüft beim Speichern noch einmal (seit 1.43.1). Steht für eine Firewall der Regel die [Freigabepflicht](#freigaben-vier-augen-seit-143) an, darf ein **automatischer** Ablauf nur von jemandem gesetzt, verschoben oder entfernt werden, der **ohne** Freigabe ausrollen darf (sonst `RULE_EXPIRY_NEEDS_APPROVER`): Ein Ablauf legt einen Schreibvorgang auf einen Zeitplan und braucht damit dieselbe Freiheit wie das Ausrollen, das er durchführen wird. Der Editor weist darauf hin, dass zum Ablauf eine **Sperrregel aufgehoben** wird.

**Wo die Daten liegen.** In einer eigenen Tabelle: Sie gehen nie an eine Firewall, sind nicht Teil der Ausroll-Vorschau oder der Revisionen der Regel und werden von der Konfiguration als Code nicht exportiert. Eine Änderung daran lässt eine gleichzeitige Bearbeitung des Regelentwurfs nicht in einen Konflikt laufen; sie hat eine eigene Versionsmarke (`expected_updated_at`), sodass zwei Personen, die den Lebenszyklus derselben Regel ändern, „inzwischen geändert“ bekommen. Jede Änderung steht im Audit (Art *Regel-Lebenszyklus*).

Ist **Regel zum Ablauf automatisch deaktivieren** gesetzt, erinnert OPNexus nicht nur, sondern schaltet die Regel über das normale Ausrollen ab, mit allen üblichen Prüfungen.

**Der automatische Ablauf im Einzelnen.** Ein Job auf dem OPNexus-Server sucht einmal pro Minute Regeln, deren Ablauf in der Vergangenheit liegt **und** bei denen der Schalter *Regel zum Ablauf automatisch deaktivieren* gesetzt ist. Er wirkt nur, solange der Regel-Lebenszyklus eingeschaltet ist; bei allen anderen Regeln bleibt der Ablauf eine Erinnerung. Der erste Versuch ist zum Ablauf selbst fällig, nie früher. Der Job nimmt eine Regel nach der anderen:

1. **Zuerst nur lesende Prüfungen.** Schlägt eine fehl, schreibt der Job nichts auf eine Firewall und hält den Grund fest (Tabelle unten).
2. **Die Prüfung des Verwaltungswegs, streng.** Dieselbe [Prüfung](#prüfung-des-verwaltungswegs), die auch ein Ausrollen durch eine Person durchläuft, mit zwei Unterschieden: Eine *unklare* Antwort zählt wie ein sicherer Befund, und eine Firewall, die sich nicht lesen lässt, ist ein Grund zu warten. Niemand ist da, der „Ich weiß es“ ankreuzt, deshalb bestätigt der Job nie etwas.
3. **Das Abschalten über das normale Ausrollen.** Der Entwurf der Regel wird auf *aus* gesetzt (Revisionsnotiz *Ablauf: automatisch deaktiviert*), dann läuft dasselbe geprüfte Ausrollen wie bei einer Person: Wartungssperre, Schnittstellen- und Alias-Prüfung, Prüfung des Verwaltungswegs, Bestätigungsfenster mit automatischem Zurücksetzen. Eine [Freigabe](#freigaben-vier-augen-seit-143) durchläuft er nicht: Die Entscheidung fiel, als der Ablauf gesetzt wurde, und dort schützt die Freigabepflicht sie (siehe oben).
4. **Ein Maschinencheck statt „Ich komme noch drauf“.** Nachdem die Firewalls ein paar Sekunden Zeit hatten, die neuen Regeln zu laden, liest OPNexus die Regel von **jeder** Firewall zurück, auf der sie abgeschaltet wurde: Die Firewall antwortet und meldet die Regel als aus. Nur wenn das für alle gilt, schließt der Job das Bestätigungsfenster selbst. Sonst wird nichts bestätigt, und das normale automatische Zurücksetzen nimmt die Änderung nach Ablauf des Fensters zurück (die Regel ist dann wieder aktiv, das ist für den Zugang die sichere Seite); der Ablauf ist dann *fehlgeschlagen*. Ein Fenster, das binnen fünf Sekunden endet, wird ebenfalls nicht mehr bestätigt.

Das Ausrollen steht unter dem Akteur **`system:rule-lifecycle`**, mit dem Kommentar *Automatic expiry (rule lifecycle), set by …*, der **die Person nennt, die den Ablauf gesetzt hat** (aus dem Audit; eine spätere Änderung des Besitzers oder ein erneuter Versuch ändert das nicht). Eine Regel, die nie auf eine Firewall ausgerollt war, wird nur im Entwurf abgeschaltet (Grund *nie ausgerollt*); eine Regel, die überall schon aus ist, gilt als erledigt.

**Was der Job nie tut.** Er schreibt den Schalter dieser einen Regel und sonst nichts: Er stellt die Reihenfolge der Hierarchie-Regeln nach dem Ausrollen **nicht** wieder her (eine Reihenfolge-Änderung, die niemand freigegeben hat, ginge sonst mit hinaus). Die Bestätigung ist **alles oder nichts über alle Firewalls**: Die Bestätigungsfenster werden nach dem Lesen unter Sperre noch einmal angesehen, und nur wenn jedes noch offen ist und jede Firewall die Regel als aus meldet, werden alle bestätigt; sonst keines, und das Zurücksetzen nimmt die Änderung zurück. **Eine in OPNexus ausgeschaltete Firewall** lässt sich nicht beschreiben: Bleibt die Regel dort aktiv, ist der Ablauf *Erledigt* mit der Warnung *Noch aktiv auf einer in OPNexus deaktivierten Firewall* (`disabled_host`), er steht unter den Ablauf-Problemen, und der Alarm *Regel-Ablauf nicht ausgeführt* bleibt, bis sich jemand um diese Firewall kümmert.

**Zustände des Ablaufs.** Die Seite *Lebenszyklus* und der Dialog der Regel zeigen *Automatischer Ablauf:* mit einem davon:

| Zustand | Bedeutung |
| --- | --- |
| *Geplant* | Wartet auf den Ablauf (oder auf den nächsten Versuch). |
| *Läuft* / *Wird geprüft* | Der Job schaltet die Regel ab oder prüft sie. Währenddessen lässt sich der Ablauf nicht ändern (`RULE_EXPIRY_RUNNING`). |
| *Erledigt* | Die Regel ist auf jeder Firewall aus und die Änderung bestätigt. |
| *Übersprungen* | Eine Prüfung sagte nein, es wurde nichts geschrieben. Der Job **versucht es alle 15 Minuten neu**; nach **24 Stunden** seit dem ersten Versuch gibt er auf, und der Zustand wird *Fehlgeschlagen* (*aufgegeben*). |
| *Fehlgeschlagen* | Ein Schreibvorgang oder der Maschinencheck ging schief, der Job wurde unterbrochen oder hat aufgegeben. Ein abgestürzter Lauf wird von selbst neu gestartet, ist aber **nach 3 Neustarts in Folge oder 24 Stunden seit dem ersten Versuch** ebenfalls *Fehlgeschlagen*. Es gibt **keinen neuen Versuch von selbst**; **Erneut versuchen** plant ihn noch einmal. |
| *Verpasst* | Der Job sah den Ablauf **zum ersten Mal mehr als 24 Stunden nach seinem Datum** (ein Ausfall, eine zurückgespielte alte Datenbank), oder der Ablauf lag in einer Zeit, in der der Regel-Lebenszyklus ausgeschaltet war (er ist älter als der Zeitpunkt, zu dem er zuletzt eingeschaltet wurde). Die Regel wird **nicht abgeschaltet**, damit weder ein langer Ausfall noch das Einschalten eine Welle alter Abschaltungen auslöst. *Erneut versuchen* gilt für diesen Zustand nicht; setze einen neuen Ablauf (mindestens 5 Minuten in der Zukunft) oder schalte die Regel selbst ab. |

**Warum eine Regel übersprungen wird.** Der Grund steht neben dem Zustand, mit den Firewalls, die er betrifft:

| Grund | Was zu tun ist |
| --- | --- |
| Eine Änderung der Regel wartet auf Bestätigung oder Rollback | Bestätigen oder zurückrollen; der Job kommt von selbst wieder. |
| Der Entwurf weicht von dem ab, was auf den Firewalls liegt | Nur der Ausschalter darf abweichen: Eine ungeprüfte Änderung soll nicht mitfahren. Entwurf ausrollen oder verwerfen. |
| Noch aktiv auf einer Firewall, die kein Ziel mehr ist | Dieses Ziel entfernen oder die Regel dort von Hand ausschalten. |
| Eine Variable hat auf einer Firewall keinen Wert | Sie in den Variablen des Hosts setzen. |
| Eine Wartung läuft (auch ein Cluster-Knoten im Wartungsfenster) | Warten; der Job kommt wieder. |
| Eine Regel-Bereinigung ist offen | Die Bereinigung beenden oder abbrechen. |
| Eine Firewall war nicht erreichbar oder lesbar, ist deaktiviert, oder die Regel hat kein Ziel | Die Verbindung in Ordnung bringen. |
| Das Abschalten könnte den Weg abschneiden, auf dem OPNexus oder ein Administrator die Firewall erreicht (auch wenn das nur *unklar* ist) | Den Ablauf verschieben oder entfernen, oder die Regel selbst abschalten, während du zusiehst. |
| Schnittstelle oder Alias bedeuten auf den Firewalls nicht dasselbe | Angleichen oder eine Schnittstellen-Rolle benutzen. |

*Fehlgeschlagen* endet, wenn der Schreibvorgang auf einer Firewall fehlschlug, die Prüfung danach nicht sauber war oder der Lauf unterbrochen wurde (OPNexus wurde beendet oder umgeschaltet) und nicht sicher zu Ende gebracht werden konnte. Ein Neustart oder die Umschaltung auf den anderen Knoten verliert nichts: Der Zustand steht in der Datenbank, und ein gestorbener Lauf wird nach einigen Minuten wiedergefunden. Was auf den Firewalls liegt, entscheidet: Eine Änderung, die noch scharf ist und die Regel als aus zeigt, wird wie üblich geprüft und bestätigt; eine, die nicht mehr bestätigt werden kann, ist *fehlgeschlagen*; war noch nichts geschrieben, beginnt der Versuch von vorn.

**Wer was damit tun darf.** Ist die [Freigabepflicht](#freigaben-vier-augen-seit-143) an, darf einen *automatischen* Ablauf nur setzen, verschieben oder entfernen, wer ohne Freigabe ausrollen darf (`RULE_EXPIRY_NEEDS_APPROVER`; das gilt auch für das Entfernen aller Lebenszyklus-Daten einer solchen Regel). **Erneut versuchen** braucht dieselbe Freiheit wie das Setzen des Ablaufs: `policy.deploy`, und bei aktiver Pflicht für eine Firewall der Regel nur, wer ohne Freigabe ausrollen darf (`RULE_EXPIRY_NEEDS_APPROVER`), weil es dasselbe Schreiben noch einmal auf den Plan setzt. Es wird für *Übersprungen* und *Fehlgeschlagen* angeboten; ein erneuter Versuch beginnt neue 24 Stunden Versuchszeit, und ein altes Datum gilt nicht mehr als *Verpasst*. In einem [Hochverfügbarkeits-Paar](#hochverfügbarkeit-warmreserve) läuft der Job nur auf dem aktiven Knoten.

**Benachrichtigungen.** Einstellungen › Ereignisse hat den Schalter *Fällige Regelprüfungen und Probleme beim Regel-Ablauf* (standardmäßig an; nur sichtbar, solange der Lebenszyklus an ist). Er umfasst drei Nachrichten an die gemeinsamen Kanäle, jede mit einer „behoben“-Nachricht, wenn die Ursache weg ist:

- *Regel-Prüfung fällig*: **eine** Sammelmeldung für alle Regeln, deren Prüfdatum erreicht ist (die Anzahl und die ersten zehn mit Besitzer und Datum); sie schließt sich, wenn keine Regel mehr fällig ist.
- *Regel läuft ab*: eine je Regel, deren Ablauf innerhalb der Warntage liegt oder vorbei und nicht erledigt ist; sie sagt, ob die Regel automatisch abgeschaltet wird oder der Ablauf nur eine Erinnerung ist. Sie schließt sich, wenn der Ablauf erledigt, verschoben oder entfernt ist.
- *Regel-Ablauf nicht ausgeführt*: eine je Regel, deren Ablauf *übersprungen*, *fehlgeschlagen* oder *verpasst* ist, mit Grund und Firewalls. Bei Gründen, die eine Weile normal sind (eine offene Änderung, eine Wartung, eine Bereinigung, eine Firewall, die nicht antwortet), meldet sie sich erst, wenn der Job eine Stunde lang versucht hat.

Das Audit (Art *Regel-Lebenszyklus*) hält jedes Ergebnis fest (erledigt, übersprungen, fehlgeschlagen, verpasst); ein Überspringen, das sich alle 15 Minuten aus demselben Grund wiederholt, wird nur einmal geschrieben.

**Was der automatische Ablauf nicht beweist.** Der Maschinencheck beweist eines: dass die Firewall OPNexus antwortet und die Regel als aus meldet. Er beweist **nicht**, dass **ein Administrator** die Firewall noch erreicht. Die Prüfung des Verwaltungswegs kennt den Weg, über den OPNexus selbst hereinkommt, und die *Verwaltungsquellen*, die du eingetragen hast; einen Weg, von dem ihr niemand erzählt hat, kann sie nicht kennen. Halte die Verwaltungsquellen aktuell und benutze keinen automatischen Ablauf an einer Regel, an der dein eigener Zugang hängt. Der Job schaltet eine Regel nur ab: Er löscht sie nie und schaltet sie nie wieder ein. Eine **Sperrregel wird aufgehoben**, wenn sie abläuft, das kann etwas öffnen; die Fehlermeldung und die Benachrichtigung sind der Weg, auf dem du erfährst, dass das nicht wie geplant geklappt hat.

**Grenzen.** Nur zentrale **Filterregeln**; nicht NAT, Aliase, VPN oder Hierarchie-Regeln. Eine Regel zu klonen kopiert ihre Lebenszyklus-Daten nicht. Ein Datum *Prüfen bis*, das niemand bestätigt, wird angezeigt; mit der Regel selbst passiert nichts weiter.

### Live-Ansicht und Drift

Die Live-Ansichten lesen, was die Firewalls **jetzt gerade** halten, nicht das, was OPNexus zuletzt geschrieben hat, und vergleichen die Knoten eines Clusters. Es
gibt sie für Regeln (**Regelwerk › Regeln › Live über alle Firewalls**), Aliase (**Regelwerk › Aliase › Live über alle Firewalls**) und NAT (**Regelwerk › NAT › Live-Drift**).

- **Ein Block je Cluster** und einer für jede Firewall ohne Cluster (*Ohne Cluster*). Die Kopfzeile sagt, wie viele Regeln es gibt und ob sie „alle auf allen Hosts
  identisch“ sind oder wie viele abweichen. Ohne zweiten Knoten gibt es nichts zu vergleichen („Keine Drift-Erkennung ohne Vergleichs-Host“), die Einträge werden
  einzeln gezeigt.
- **Regeln:** eine Tabelle mit Beschreibung, *Verwaltet von* (Zentral, Nur lokal, Hierarchie oder System; siehe [Reihenfolge ansehen](#reihenfolge-ansehen-regeln-verschieben-und-bearbeiten)),
  Interface, Quelle → Ziel und Aktion, bei einem Cluster mit einer Häkchenspalte je Knoten. Die Regeln sind so gruppiert, wie die Firewall sie auswertet
  (Floating-Regeln, Interface-Gruppen, Regeln je Interface). *Nur Abweichungen anzeigen* blendet aus, was überall gleich ist, *Systemregeln anzeigen* nimmt die Regeln dazu,
  die OPNsense selbst erzeugt, *Neu laden* liest die Firewalls erneut. Die Zeilenaktionen (verschieben, bearbeiten) stehen unter *Reihenfolge ansehen*.
- **Aliase:** Name, Typ und Inhalt je Knoten; die Kopfzeile zählt „n von m Aliasen auf allen Hosts identisch“.
- **NAT:** derselbe Vergleich je Art (Port-Forward, 1:1-NAT, Outbound-NAT), jeweils mit „n von m identisch auf allen Hosts“.
- Der Abgleich nutzt einen Fingerabdruck aus Beschreibung, Interface, Richtung, Protokoll, Quelle, Ziel und Aktion; ein Unterschied in einem anderen Feld fällt dabei
  nicht auf.
- Die Cluster-Ansicht und das Dashboard weisen auf Drift hin; optional meldet sie eine Benachrichtigung (*Regel-Drift im Cluster*, *NAT-Drift im Cluster*).

### Von Hand angelegte Regeln übernehmen

**Regeln › Von Firewall übernehmen** erfasst Regeln, die von Hand in OPNsense
entstanden sind, als verwaltete Regel mit ihrer vorhandenen UUID. Die Übernahme
liest nur und schreibt nichts auf die Firewall; erst die erste Änderung läuft durch
den normalen Ablauf mit Bestätigung und Auto-Rollback. Felder, die OPNexus nicht
kennt (Gateway, Zustandsoptionen, Zeitpläne), bleiben unverändert.

Nicht übernommen werden Regeln, die das Modell verfälschen würde: invertierte
Schnittstelle, Quelle oder Ziel, mehrere oder keine Schnittstelle, „Empfangen auf“,
keine Quick-Regel, Richtung weder ein noch aus, IPv4+IPv6 mit fester Adresse in Quelle
oder Ziel, das Protokoll `IPV6-ICMP` in einer Regel, die nicht nur für IPv6 gilt, fehlende Beschreibung und Systemregeln.
Die Oberfläche nennt den Grund je Regel.

> **IPv4+IPv6.** Eine Filterregel (auch eine Hierarchie-Regel) kann für beide IP-Versionen gelten: eine Regel mit einer
> UUID, die die Firewall als eine Zeile je Version lädt, mit gemeinsamen Trefferzählern. Quelle und Ziel müssen dann `any`,
> ein Alias oder eine Schnittstelle sein. Feste Adressen und Netze werden abgelehnt, auch wenn eine Standort-Variable auf
> einer Firewall zu einer wird. Für ICMP wähle `ICMP`, für IPv6 wird daraus ICMPv6. Ein von Hand auf der Firewall gesetztes Gateway beschränkt die Regel auf die IP-Version des
> Gateways. NAT-Regeln bleiben IPv4 oder IPv6, und Guarded Change kann eine solche Regel noch nicht prüfen (siehe
> [Geschützt deployen](#aus-der-regelseite-geschützt-deployen)).

> **ICMPv6.** Das Protokoll `IPV6-ICMP` geht nur mit der IP-Version IPv6, bei jeder Regel (auch Port-Weiterleitungen und
> ausgehendem NAT): In einer Filterregel mit IPv4 könnte die Firewall ihr Regelwerk nicht mehr laden. Eine Filterregel, die
> eine ältere Version so gespeichert hat, wird nicht ausgerollt; ändere sie, schalte sie ab oder entferne sie.
> Würde ein Rollback eine solche Regel wiederherstellen, schreibt OPNexus sie ausgeschaltet und sagt es.

> **Reihenfolge:** OPNexus setzt jede Regel mit `quick`, die Firewall wertet also
> strikt „erster Treffer gewinnt“ aus. Die Reihenfolge ist dadurch
> sicherheitsrelevant, siehe [hierarchische Policies](#gerätegruppen-und-hierarchische-policies).

### Aliase und NAT von der Firewall übernehmen

Wie die Regeln lassen sich auch **Aliase** und **NAT-Regeln** (Port Forward, 1:1, Outbound) übernehmen, die von Hand
in OPNsense entstanden sind: auf der jeweiligen Seite **Von Firewall übernehmen**, Firewall wählen, dann entweder ein
Objekt mit **Übernehmen** oder alle auf einmal mit **Alle übernehmbaren übernehmen**. So kommt eine bestehende Firewall
ohne Abtippen unter zentrale Verwaltung.

Die Übernahme **schreibt nichts auf die Firewall**. OPNexus liest das Objekt frisch von der Firewall, legt es zentral an
(Ziel: genau diese Firewall) und merkt sich die UUID aus OPNsense. Deshalb zeigt die Vorschau direkt danach „keine Änderung“,
und der nächste Rollout nach einer Änderung aktualisiert dasselbe Objekt, statt ein zweites anzulegen. Die Übernahme steht im
Audit-Log; Operatoren dürfen übernehmen (sie legt nur zentrale Einträge an), Nur-Lese-Benutzer nicht.

Nicht übernommen wird, was das Modell verfälschen würde. Die Oberfläche nennt den Grund je Objekt:

| Objekt | Nicht übernehmbar, weil … |
|---|---|
| Aliase | OPNsense-eigen (`bogons`, `sshlockout`, `__lan_network` …); Typ unbekannt für OPNexus (dynamische IPv6-Hosts, OpenVPN-Gruppe, „Extern“); ein URL- oder URL-Tabellen-Alias, der eine Anmeldung braucht; der Name existiert in OPNexus schon; Name mit Sonderzeichen; Verweis auf einen Alias, der nicht übernommen ist |
| Port Forward | mehrere oder keine Schnittstelle; IP-Version weder IPv4 noch IPv6; Protokoll „beliebig“; „Kein Redirect“; kein Ziel; verknüpfte Filterregel; invertierte Quelle oder Ziel; NAT-Reflection-Wert unbekannt; Beschreibung fehlt |
| 1:1-NAT | mehrere oder keine Schnittstelle; unbekannter Typ oder NAT-Reflection-Wert; Pflichtangaben oder Beschreibung fehlen |
| Outbound-NAT | mehrere oder keine Schnittstelle; „Kein NAT“-Regel (`nonat`); IP-Version weder IPv4 noch IPv6; Beschreibung fehlt |

Automatisch erzeugte NAT-Regeln (Anti-Lockout, „Auto created rule“) erscheinen nie in der Liste. **Verschachtelte Aliase:**
Ein Alias, der einen anderen, noch nicht übernommenen Alias enthält, wartet auf diesen; „Alle übernehmbaren übernehmen“
übernimmt beide in der richtigen Reihenfolge, einzeln zuerst den enthaltenen Alias. Verweist er auf einen Alias, der nie
übernommen werden kann (z. B. vom Typ „Extern“), bleibt er mit diesem Grund zurück. **Outbound-NAT** lässt sich nur übernehmen,
wenn der Outbound-Modus der Firewall Hybrid oder Manuell ist; im Modus Automatisch zeigt OPNsense manuelle Regeln gar nicht an,
OPNexus verweist dann darauf und ändert den Modus nicht.

Einstellungen, die OPNexus nicht verwaltet (Protokollierung und Pool-Optionen beim Port Forward, Tags, Kategorien, statischer
NAT-Port), werden nie überschrieben und im Dialog als „Bleibt auf der Firewall unverändert“ angezeigt.

#### Gleiches Objekt auf mehreren Firewalls: verknüpfen statt doppelt übernehmen

Gibt es dieselbe Regel, denselben Alias oder dieselbe NAT-Regel auf mehreren Firewalls (typisch: beide Knoten eines
HA-Clusters, mehrere Standorte mit gleicher Vorgabe), übernimmst du sie **einmal** und **verknüpfst** sie auf den anderen
Firewalls mit dem zentralen Objekt. Das gilt für Regeln, Aliase, Port Forward, 1:1-NAT und Outbound-NAT.

1. Auf der ersten Firewall normal **übernehmen**.
2. Im Dialog die zweite Firewall wählen. Bei jedem Eintrag, der einem zentralen Objekt **exakt** entspricht, steht
   „Gibt es schon zentral“ und die Aktion **Verknüpfen** (daneben **Als eigenes Objekt übernehmen**). Verknüpfen trägt die
   Firewall als weiteres Ziel in das Objekt ein und merkt sich die UUID dort. Auf der Firewall wird nichts geändert.
3. Die Vorschau zeigt danach für diese Firewall „keine Änderung“. Eine spätere Änderung am Objekt rollst du wie gewohnt für
   alle Ziele gemeinsam aus; es entsteht kein Duplikat.

**Was „exakt“ heißt:** Alle von OPNexus verwalteten Felder sind gleich, nachdem die `{{VARIABLEN}}` des zentralen Objekts mit
den Werten **dieser** Firewall ersetzt wurden (ein Alias `{{LAN_NET}}` passt also zu `192.168.2.0/24`, wenn das die Variable
dieser Firewall ist). Bei Aliasen müssen Name, Typ, Inhalt einschließlich der Verweise auf andere Aliase, Beschreibung und
Aktiv-Status stimmen. Fehlt der Firewall ein Variablenwert, passt das Objekt nicht, der Dialog nennt die Variable.

**Ein Alias, den eine Firewall schon hat (seit 1.48).** Das Formular *Neuer Alias* sagt das und bietet an, den vorhandenen zu übernehmen. Weicht nur die Beschreibung oder die Kategorien ab, lässt sich der Alias verknüpfen, und du wählst, welche Seite gilt; die Reihenfolge der Einträge zählt nie als Abweichung. Ein nie ausgerollter Alias lässt sich löschen, obwohl Regeln ihn verwenden, wenn jede betroffene Firewall schon einen Alias dieses Namens hat; es verschwindet nur der Eintrag in OPNexus, die Firewalls bleiben, wie sie sind.

**Regeln mit anderen Kategorien (seit 1.48):** Weicht eine von Hand angelegte Filterregel nur in den Kategorien von der zentralen Regel ab, kannst du sie
verknüpfen und wählst, ob die Kategorien der Firewall oder die aus OPNexus gelten. Auf die Firewall wird dabei nichts geschrieben. Eventuell muss eine Kategorie
dann erst auf eine Firewall ausgerollt werden, bevor das nächste Ausrollen der Regel klappt.

**Abweichungen:** Gibt es ein Objekt mit gleichem Namen (Alias) bzw. gleicher Beschreibung (Regeln, NAT), das sich im Inhalt
unterscheidet, zeigt der Dialog „Ähnlich“ mit den abweichenden Feldern (zentral gegenüber Firewall). Abgesehen von den Wahlmöglichkeiten oben (Beschreibung, Kategorien) wird dann **nie**
verknüpft, auch nicht automatisch. Gleiche entweder die Firewall oder das zentrale Objekt an, oder übernimm das Objekt getrennt (bei Aliasen
geht das nur nach einer Umbenennung, der Name ist zentral eindeutig).

**Alle übernehmbaren:** Der Dialog zeigt vorher, was passiert („3 verknüpfen, 2 neu übernehmen, 1 nicht übernehmbar“), und du
bestätigst. Verknüpft wird nur, wenn genau **ein** zentrales Objekt exakt passt; gibt es mehrere identische (Altlast aus früheren
Einzelübernahmen), entscheidest du bei dem Eintrag selbst, und „Alle“ übernimmt ihn als neues Objekt. Ein zentrales Objekt wird in
einem Lauf höchstens einmal verknüpft.

**Sicherheit:** Die Firewall wird beim Verknüpfen frisch gelesen und noch einmal exakt verglichen; hat sich zwischen Anzeige und Klick
etwas geändert, wird nichts verknüpft und die Meldung nennt die Felder. Ein zweiter Klick ändert nichts. Die Aktion steht im
Audit-Log und in den Revisionen des Objekts („Mit <Firewall> verknüpft“). Rollen wie beim Übernehmen: Operatoren dürfen, Nur-Lese-Benutzer
nicht. Hat das zentrale Objekt eine offene Bestätigung oder einen offenen Rollback, wird erst nach deren Klärung verknüpft.
„Alle übernehmbaren“ lässt solche Einträge dann aus (Hinweis im Ergebnis). **Wichtig:** Ein verknüpftes Objekt wird wie jedes verwaltete Objekt behandelt: Wird das zentrale Objekt gelöscht oder die Firewall aus dessen Zielen entfernt, löscht der nächste Rollout das Objekt auch auf dieser Firewall.

#### Assistent „Vorhandenes übernehmen“

Statt Seite für Seite kannst du alles, was auf einer Firewall schon eingerichtet ist, in einem Durchgang übernehmen: auf der
Seite der Firewall **Vorhandenes übernehmen**. Denselben Knopf bietet die Hosts-Seite an, nachdem du eine Firewall angelegt hast
(mit erfolgreicher Verbindungsprüfung). Nötig ist das Recht, die Policy zu ändern (`policy.write`).

Der Assistent liest die Firewall und zeigt alle noch nicht verwalteten Objekte in der Reihenfolge, in der sie übernommen
werden: Kategorien, Aliase, Port-Forwards, 1:1-NAT, Outbound-NAT, NPTv6, Regeln. Je Objekt wählst du **Neu übernehmen**
(bei passender Schnittstellen-Variable auch als Rolle), **Verknüpfen** mit einem vorhandenen zentralen Objekt oder
**Auslassen**. Vorausgewählt ist:

- **Verknüpfen**, wenn genau ein zentrales Objekt exakt passt. Gibt es mehrere gleiche, gewinnt das, das auf dem
  Cluster-Partner dieselbe UUID hat; lässt sich das nicht entscheiden, ist nichts vorausgewählt.
- **Neu übernehmen**, wenn es nichts Gleiches oder Ähnliches gibt.
- **Auslassen** bei ähnlichen, aber abweichenden Objekten (der Unterschied steht darunter), wenn nur die Beschreibung
  abweicht, wenn das passende Objekt auf eine Bestätigung wartet, wenn ein benötigter Alias nicht mitgewählt ist und bei
  allem, was sich nicht übernehmen lässt.

**Viele Aliase, nur die Beschreibung anders:** Ab zwei solchen Aliasen steht über der Liste eine Auswahl für alle auf
einmal: verknüpfen und die Beschreibungen aus OPNexus behalten, verknüpfen und die der Firewall übernehmen oder alle
auslassen. Einzelne Zeilen lassen sich danach noch ändern. Auf eine Firewall wird dabei nichts geschrieben.

**Zweiter Knoten eines CARP-Paars:** Gib beiden Knoten denselben Cluster-Namen und übernimm zuerst den einen, dann den
anderen. Die gleichen Objekte sind beim zweiten zum Verknüpfen vorausgewählt, es entstehen keine Duplikate.

Nach **Auswahl übernehmen** und der Bestätigung arbeitet OPNexus die Auswahl in der richtigen Reihenfolge ab. Schlägt ein
Objekt fehl (zum Beispiel, weil es sich inzwischen geändert hat), bleiben die anderen trotzdem übernommen. Die
Zusammenfassung nennt, was nicht geklappt hat und warum, was sich gar nicht übernehmen lässt und was du ausgelassen hast.
Lässt sich eine Objektart nicht lesen (zum Beispiel Outbound-NAT im Modus Automatisch), steht der Grund dabei, die übrigen
Arten bleiben nutzbar.

Der Assistent **schreibt nur in die OPNexus-Datenbank, nie auf die Firewall**. Es gelten dieselben Regeln wie bei der
Einzelübernahme. Firewall-Konten, IDS-Profile und VPN gehören nicht dazu; sie haben eigene Seiten.

---

## Gerätegruppen und hierarchische Policies

Zwei Wege, um zu sagen, **für welche Firewalls ein zentrales Objekt gilt**, ohne Hosts einzeln auszuwählen:

| | [Gerätegruppen](#gerätegruppen) | [Hierarchische Policies](#hierarchische-policies) |
|---|---|---|
| Was es ist | Eine flache Liste von Hosts, zum Beispiel *Filialen* | Ein Baum aus Gruppen, zum Beispiel *Firma › Region › Standort* |
| Ein Host kann sein in | mehreren Gruppen | höchstens einer Hierarchie-Gruppe |
| Genutzt von | Regeln, Aliase, NAT, VPN-Objekte und Rollout-Wellen wählen Gruppen (und einzelne Hosts) als Ziele | Regeln mit **Pre**- oder **Post**-Position im Baum; Aliase und NAT können einen Teilbaum anvisieren |
| Reihenfolge | Egal | Wichtig: bei Pre-Regeln zuerst die oberste Gruppe, bei Post-Regeln zuerst die speziellste |
| Wo | **Regelwerk › Gruppen** | **Regelwerk › Gruppen › Policy-Hierarchie** |

Nimm Gruppen, wenn du einfach eine Menge Firewalls ansprechen willst (und für Rollout-Wellen). Nimm die Hierarchie, wenn Regeln eine Organisation hinunter vererbt werden sollen und die Reihenfolge zwischen den Ebenen
zählt. Beide sind unabhängig von [HA-Clustern](#ha-cluster-und-carp): ein Cluster sind zwei Knoten einer Firewall, eine Gruppe ist eine Menge von Firewalls.

### Gerätegruppen

**Regelwerk › Gruppen** bündeln Hosts für gezieltes Ausrollen. Ein Host kann
mehreren Gruppen angehören; Gruppen sind unabhängig von HA-Clustern. Eine Regel
kann mehrere Gruppen **und** einzelne Hosts als Ziel haben. Beim Ausrollen werden die
aktuellen Mitglieder zusammengeführt und dedupliziert, deaktivierte Hosts
übersprungen. Neue Mitglieder erhalten eine Regel erst beim nächsten Ausrollen.

- Das Gruppenformular (**Neue Gruppe**) fragt *Name*, *Beschreibung* und die *Mitglieder* ab, ausgewählt aus deinen Firewalls. Speichern ändert keine Firewall; die neuen Mitglieder erhalten die Regeln der Gruppe beim nächsten Ausrollen.
- Vor dem Speichern einer bestehenden Gruppe zeigt die Oberfläche die Auswirkungen:
  neue und entfernte Mitglieder und Ziele je Regel.
- Gruppen, die noch verwendet werden (von Regeln, Aliasen, NAT, **VPN-Objekten** oder
  Rollout-Wellen), lassen sich nicht löschen.
- „Regel für diese Gruppe anlegen“ öffnet das Regelformular mit vorausgewählter
  Gruppe.

### Hierarchische Policies

**Regelwerk › Gruppen › Policy-Hierarchie** ist ein Gruppenbaum mit **Pre-** und
**Post-Regelwerken**. Eine Regel, die an einer übergeordneten Gruppe hängt, wird
automatisch auf alle Hosts der Gruppe und ihrer Untergruppen ausgerollt, in
korrekter Reihenfolge:

- **Pre-Regeln:** die oberste Gruppe zuerst. Eine organisationsweite Pre-Regel
  gewinnt vor allem Spezifischeren.
- **Post-Regeln:** die speziellste Gruppe zuerst, nahe am host-lokalen Default-Deny.

Ein Host gehört zu **höchstens einer** Hierarchiegruppe (im Host-Formular
einstellbar). Aliase und alle NAT-Arten können ebenfalls auf einen Teilbaum zielen,
haben aber bewusst kein Pre/Post. Die Reihenfolge ändert man per Drag & Drop oder
mit den Pfeilen. Bereits ausgerollte Regeln bringt **Reihenfolge neu herstellen**
anschließend auf die Firewall; nach normalen Regel-, Alias- und NAT-Rollouts
geschieht das automatisch. Zyklen im Baum und das Löschen referenzierter Gruppen
lehnt OPNexus ab.

Schlägt das Einsortieren nach einem erfolgreichen Ausrollen fehl, steht der Rollout
auf **Fehler** statt auf „offen“: eine live, aber falsch einsortierte Regel ist
sicherheitsrelevant falsch, nicht nur unbestätigt. Legacy- und Automatikregeln
verschiebt OPNsense nicht und OPNexus fasst sie nicht an.

---

## Aliase und NAT

**Aliase** (Host, Netz, Port, Gruppe, MAC, ASN, GeoIP, URL, URL-Tabelle) werden zentral gepflegt und
folgen demselben Ablauf mit Vorschau, Bestätigung und Rollback wie Regeln.

**Wird verwendet von.** Der Knopf *Wird verwendet von …* an einem Alias listet die zentral verwalteten Regeln, Port-Forwards,
1:1- und Outbound-NAT-Einträge, Hierarchie-Regeln und anderen Aliase, die ihn nutzen (Regeln, die nur auf einer Firewall existieren, fehlen
dort). Ein Alias, der noch verwendet wird, lässt sich nicht löschen; die Ablehnung nennt, was ihn nutzt.

**NAT** (Regelwerk › NAT) umfasst **Port Forward**, **1:1-NAT**, **Outbound-NAT** und **NPTv6**
mit getrennten Formularen. Alle haben Entwurf, Vorschau, Ausrollen, Bestätigung,
Verlauf, Duplizieren, Ziele (Gruppen, Hosts, Hierarchie), Rollback-Wiederholung und
eine Live-Ansicht der auf der Firewall aktiven Einträge, getrennt nach
automatischen und konfigurierten.

- **Port Forward** legt keine Filterregel an: eine passende Regel muss separat
  vorhanden sein.
- **Outbound-Modus:** OPNexus liest den globalen Modus und prüft ihn vor jedem Ausrollen.
  Nur `hybrid` oder `advanced` (Manual) erlauben manuelle Regeln; bei `automatic`,
  `disabled` oder unbekanntem Modus bricht das Ausrollen mit
  `OUTBOUND_MODE_BLOCKS_PUSH` ab. OPNexus ändert den globalen Modus nie. Stelle ihn
  in OPNsense unter Firewall › NAT › Outbound auf „Hybrid“.
- Die NAT-Drift-Erkennung vergleicht die Knoten eines Clusters und meldet
  Abweichungen.

### Alias-Felder

Das Formular **Regelwerk › Aliase › Neuer Alias**:

| Feld | Bedeutung |
| --- | --- |
| Name | Nur Buchstaben, Ziffern und Unterstriche, bis 64 Zeichen. Regeln, NAT-Einträge und andere Aliase verweisen über diesen Namen auf den Alias. Pflicht. |
| Typ | **Host(s)**, **Netzwerk(e)**, **Port(s)**, **Netzwerkgruppe**, **MAC-Adresse(n)**, **BGP-ASN(s)**, **GeoIP (Länder)**, **URL (Adressliste)** oder **URL-Tabelle**. Der Typ bestimmt, welche Felder das Formular zeigt und was der Inhalt enthalten darf. |
| Inhalt | Ein Eintrag je Zeile (leere Zeilen entfallen): Hosts als IP-Adresse, Adressbereich oder Hostname (ohne `/32` oder `/128`; für Netze nimmst du den Typ **Netzwerk(e)**), Netze als CIDR (`10.10.120.0/24`), Ports als Nummer oder Bereich (`8080`, `8000:8100`), eine Netzwerkgruppe als Alias-Namen, die sie zusammenfasst, MAC-Adressen (`00:11:22:33:44:55`), ASNs als Nummer (`64512`). |
| Beschreibung | Optionaler Text. |
| Alias aktiv | Aus schreibt den Alias deaktiviert. |
| Policy-Hierarchie | Optional. Rollt den Alias zusätzlich auf alle jetzigen und künftigen Firewalls dieses Teilbaums der Hierarchie aus (siehe *Hierarchische Policies*). |
| Gerätegruppen, Zusätzliche Ziel-Hosts | Die Firewalls, auf die der Alias ausgerollt wird. |

**BGP-ASN und IP-Version (seit 1.48).** Bei einem BGP-ASN-Alias kannst du nur IPv4 oder nur IPv6 wählen. Ohne Auswahl setzt OPNexus keine Einschränkung;
was die Firewall dann lädt, hängt von ihrer eigenen Einstellung ab.

### GeoIP-, URL- und URL-Tabellen-Aliase (seit 1.48)

| Typ | Inhalt | Zusätzliche Felder |
| --- | --- | --- |
| GeoIP (Länder) | Länder, über die Suche oder als ganze Region gewählt | IPv4, IPv6 |
| URL (Adressliste) | Eine `http(s)`-Adresse je Zeile; die Firewall lädt die Liste beim Ausrollen | – |
| URL-Tabelle | Wie URL | *Neu laden*: stündlich bis wöchentlich |

**GeoIP braucht eine Datenbank auf jeder Ziel-Firewall** (Firewall › Aliases › GeoIP settings, dort eine Download-Adresse eintragen, z. B. von MaxMind). Ohne sie
lädt die Firewall den Alias leer, ohne einen Fehler zu melden. OPNexus zeigt den Stand je Ziel im Formular und in der Vorschau und **rollt nicht aus**, solange
einem Ziel die Datenbank fehlt (`409 GEOIP_NOT_CONFIGURED`). Lässt sich der Stand nicht lesen (fehlendes Recht), steht ein Hinweis da und das Ausrollen bleibt möglich.

**Nach dem Ausrollen prüfen.** Was in der Tabelle steht, weiß erst die Firewall: eine nicht erreichbare Liste ergibt eine **leere Tabelle ohne Fehlermeldung**, und eine
Liste kann Adressen enthalten, die man selbst braucht. Solange die Änderung auf die Bestätigung wartet, liest OPNexus je Firewall die Zahl der Einträge und fragt, ob
die Adresse von OPNexus, die eigene Adresse oder eine einzeln eingetragene Verwaltungsadresse in der Tabelle steht. Bei einem Treffer: **nicht bestätigen**, dann wird
die Änderung zurückgenommen. Danach lässt sich die Prüfung mit *Geladene Tabelle prüfen* wiederholen. Ganze Verwaltungsnetze werden dabei nicht geprüft.

**Adressen mit Zugangstoken sind geheim.** OPNexus speichert sie vollständig (die Firewall braucht sie), zeigt sie aber überall nur maskiert (`?token=***`): in
Oberfläche, API, Vorschau, Verlauf, Suche, Audit, Fehlertexten, Konfigurationsexport und Sicherungsvergleich. Eine maskierte Zeile, die unverändert gespeichert oder
importiert wird, behält die gespeicherte Adresse; wird sie geändert, muss die Adresse vollständig neu eingegeben werden. Ein Alias mit maskierter Adresse lässt sich
deshalb nicht ohne erneute Eingabe duplizieren. **Außerhalb von OPNexus:** OPNsense schreibt die abgerufene Adresse mitsamt Token in ihr eigenes Firewall-Log.

Beim Übernehmen von der Firewall wird eine URL-Liste, die eine eigene Anmeldung (Basic/Bearer) braucht, nicht übernommen. In *Konfiguration als Code* stehen
`proto` (GeoIP) und `update_hours` (URL-Tabelle, ganze Stunden).

### Sperrliste: eine Adresse auf allen Firewalls sperren (seit 1.48)

**Einmal einrichten** (Regelwerk › Sperrliste › *Sperrliste einrichten*): Firewalls oder Gerätegruppen und die Schnittstelle wählen (meist `wan`, eine Rolle wie
`{{WAN}}` geht auch). OPNexus legt den Alias `OPNexus_Blocklist` und zwei Sperrregeln (IPv4, IPv6) an, die **ganz oben** in ihrer Schnittstelle stehen und
protokollieren. Ausgerollt wird wie immer: zuerst die Liste, dann unter *Firewalls* die beiden Regeln, jeweils mit Vorschau und Bestätigung.

**Sperren.** *Adresse sperren* (oder das Sperr-Symbol an einer Logzeile und bei *Top geblockte Quellen*): IP-Adresse oder Netz, Grund, Dauer (Standard 24 Stunden,
auch dauerhaft). Der Eintrag ändert nur den Entwurf; wirksam wird er mit dem Ausrollen der Liste auf der Seite *Sperrliste* – mit Freigabepflicht, Kapazitäts- und
Zugriffsprüfung wie jedes Alias-Ausrollen.

Auch das Entfernen eines Eintrags von Hand ändert nur den Entwurf: Die Sperre ist erst weg, wenn die Liste erneut ausgerollt ist. Die
Liste fasst bis zu 500 Einträge (und höchstens 8000 Zeichen).

**Abgelehnt** werden Adressen, die die eigene Adresse, OPNexus (wie die jeweilige Firewall es sieht), eine Adresse einer Firewall, den Standby-Server, das
Management-Overlay oder die Verwaltungsquellen treffen, außerdem lokale und spezielle Adressen und Netze größer als `/8` (IPv4) bzw. `/16` (IPv6). **Zu bestätigen**
sind private Adressen, direkt angeschlossene Netze und Firewalls, die sich nicht prüfen ließen.

**Bestehende Verbindungen laufen weiter.** Eine Sperre verhindert neue Verbindungen. *Verbindungen beenden* entfernt auf Wunsch die offenen Zustände von und zu der
Adresse auf den Firewalls, die die Sperre haben (Recht `policy.deploy`, API-Recht *Diagnostics: Show States*).

**Vorher ausgewertete Regeln.** *Floating*- und Schnittstellengruppen-Regeln wertet OPNsense vor Schnittstellen-Regeln aus. Erlaubt eine davon den Verkehr, kommt die
gesperrte Adresse trotzdem durch. Die Seite *Firewalls* nennt solche Regeln je Firewall.

**Ablauf.** Abgelaufene Einträge entfernt OPNexus selbst und hebt die Sperre auf den Firewalls ohne Freigabe auf, liest das Ergebnis zurück und bestätigt. Geschrieben
wird dabei je Firewall nur, was dort zuletzt ausgerollt wurde, abzüglich der abgelaufenen Adressen: Noch nicht ausgerollte Änderungen an der Liste gehen nicht mit.
Eine Adresse, die jemand auf der Firewall selbst aus dem Alias genommen hat, wird nicht zurückgeschrieben (das Audit nennt sie); eine dort von Hand ergänzte wird ersetzt.
Aufgehoben gilt eine Adresse erst, wenn die Firewall das belegt: Bestätigst du während eines Ablaufs ein Ausrollen der Liste, schreibt OPNexus den Stand noch
einmal und liest ihn zurück, denn *Bestätigen* allein beweist nicht, dass das Schreiben angekommen ist.
Jede Firewall wird für sich behandelt. Ist eine nicht erreichbar, bleibt die Sperre auf den anderen aufgehoben, und OPNexus versucht es dort alle 15 Minuten erneut.
Nach drei Versuchen gibt es eine Benachrichtigung (*Abgelaufene Sperre nicht aufgehoben*). Ein fehlgeschlagener Rollback der Sperrliste auf einer Firewall muss
von Hand erledigt werden (*Rollback wiederholen* beim Alias), danach hebt OPNexus die abgelaufene Sperre auch dort auf.

Der Auftrag sucht jede Minute nach abgelaufenen Einträgen (in einem HA-Paar von OPNexus nur auf dem aktiven Knoten) und hält
im Audit unter `system:blocklist-expiry` fest, was er tut. Eine Firewall in Wartung oder mit Guarded-Change-Sperre wird wie eine
nicht erreichbare erneut versucht. Solange auf einer Firewall ein Ausrollen der Liste auf Bestätigung wartet, kommt sie danach
an die Reihe. Deaktivierte Firewalls werden nicht beschrieben.

Solange die Sperrliste eingerichtet ist, gehört der Inhalt des Alias ihr: er lässt sich nicht von Hand, per Import oder durch Löschen ändern (Ziele und Beschreibung
schon). *Sperrliste auflösen* vergisst die Einträge; Alias und Regeln bleiben als gewöhnliche Objekte bestehen.

### Kapazitätsprüfung vor dem Ausrollen eines Alias (seit 1.43)

Der Paketfilter einer Firewall hat eine harte Grenze, die eine OPNexus-Änderung treffen kann: **die Zahl der Tabelleneinträge über alle Alias-Tabellen zusammen**. Jedes Alias außer einem Port-Alias ist eine pf-Tabelle, und ein Alias, das ein anderes Alias enthält, wird auch in dessen Tabelle geladen. Wird die Grenze überschritten, lädt die Firewall die Tabelle nicht; OPNexus würde die Änderung ausrollen, einen Fehler bekommen und zurückrollen. Die Kapazitätsprüfung warnt davor.

**Wo du sie siehst.** In der Vorschau eines Alias-Ausrollens, für jede Ziel-Firewall (ein HA-Paar wird Knoten für Knoten gelesen, weil Grenze und eingebaute Tabellen sich unterscheiden):

| Urteil | Bedeutung | Wirkung |
| --- | --- | --- |
| *(nichts)* | Reichlich Platz. | Kein Hinweis; der Dialog sieht aus wie bisher. |
| **Knapp** | Nach dem Ausrollen wären etwa N der Einträge der Grenze belegt (mehr als der Warnanteil, standardmäßig 80 %); der Hinweis zeigt die Zahlen und was die Firewall heute enthält. | Nur ein Hinweis; blockiert nie. |
| **Nicht genau zählbar** | Teile des Alias lassen sich nicht zählen (Hostnamen, Listen aus dem Internet wie URL-Tabellen, GeoIP, ASN) **und** schon die sicheren Einträge erreichen den Warnanteil. | Ein Hinweis mit dem sicheren Mindestwert. Bei reichlich Platz bleibt er still, sonst würde jedes Alias mit einem Hostnamen warnen. |
| **Überschreitet** | Die **sicheren** Einträge (Literale und vollständig auflösbare verschachtelte Aliase) liegen schon über der Grenze. | **Das Ausrollen wird abgelehnt** (`409 CAPACITY_EXCEEDED`); es gibt keine Bestätigung zum Übersteuern, weil die Firewall die Tabelle ohnehin nicht laden würde. Verkleinere das Alias oder schaffe zuerst Platz. |
| **Nicht prüfbar** | Die Firewall antwortete nicht, der API-Schlüssel darf es nicht lesen, die Antwort war unbrauchbar oder die Firewall meldet keine Grenze. | Ein leiser Hinweis; **blockiert nie**, OPNexus rät nicht. |

Der Hinweis steht oben in der Vorschau, über der Liste der Änderungen. Ein langes Alias (mehr als neun Zeilen) zeigt in der Vorschau und auf der Alias-Karte die ersten acht Zeilen, *Alle N Einträge anzeigen* öffnet den Rest (seit 1.43.1). Das Ausrollen liest die Firewall vor dem Schreiben frisch; die Vorschau darf eine bis zu eine Minute alte Kopie nutzen. Ein Alias, das genau so schon auf der Firewall steht, wird nicht geprüft. Wird ein Ausrollen abgelehnt oder hat es das Urteil *knapp*, stehen die Zahlen in `details.capacity` des Audit-Eintrags der Anfrage.

**Einstellung.** Einstellungen › Betrieb › Ausrollen und Firewall-Zugriff › **Warnen, wenn Tabellen sich füllen**: der Warnanteil, Standard **80 %**, 50 bis 99. Er ist nur eine Hinweisschwelle; die Ablehnung bei sicherer Überschreitung hängt nicht davon ab, und einen Schalter zum Abschalten der Prüfung gibt es nicht (unterhalb der Schwelle ist sie unsichtbar).

**Die Karte Kapazität auf der Seite *Alarme & Kapazität* der Firewall.** Belegte Tabelleneinträge und Grenze (mit Prozent), Firewall-Zustände aktuell und Grenze und die fünf größten Tabellen. Sie wird beim Öffnen der Seite von der Firewall gelesen, gespeichert wird nichts. Regeln und Speicher stehen nicht dort, weil die Firewall für sie keine lesbare Grenze liefert.

**Was sie von OPNsense braucht.** Kein neues Recht: Die Tabellengrenze liest du mit dem Recht, das OPNexus für Aliase ohnehin braucht (*Firewall: Aliases* oder *Firewall: Alias: Edit*), die Zahl der Zustände mit dem Dashboard-Recht (*Lobby: Dashboard*). Siehe [OPNsense-Rechte für den API-Benutzer](API-RECHTE.md).

**Grenzen, ehrlich.**

- **Nur Aliase.** Regeln legen keine Tabelleneinträge an, und für die Zahl der Regeln gibt es in pf keine lesbare Grenze; deshalb keine Prüfung für Regeln und keine für den Speicher.
- **Ein vorsichtiger Mindestwert, eine Schätzung für den Rest.** Gezählt wird, wie die Firewall zählt: eindeutige Zeichenketten (`10.0.0.1` und `10.0.0.1/32` sind zwei). Was OPNexus nicht auflösen kann (Hostnamen, URL-Tabellen, GeoIP, ASN, MAC), wird aus den Tabellengrößen geschätzt, die die Firewall heute meldet, und zählt nur für den Hinweis, nie für eine Ablehnung. Wie viel Platz pf kurzzeitig braucht, während es eine Tabelle ersetzt, ist nicht lesbar und wird nicht mitgezählt; der Warnanteil lässt Raum dafür.
- **Der Nutzen ist bei von Hand gepflegten Aliasen bescheiden.** Der Inhalt eines Alias ist in OPNexus auf 8000 Zeichen begrenzt, ein einzelnes Alias bringt also höchstens etwa tausend Einträge mit (mit verschachtelten Aliasen ein Vielfaches), bei einer Grenze, die standardmäßig auf einer kleinen Firewall bei 1 Million Einträgen beginnt und ab etwa 7 GB Speicher 10 Millionen beträgt. Die Prüfung zählt deshalb vor allem bei Firewalls, deren Tabellen schon fast voll sind (große URL-, GeoIP- oder ASN-Listen, wenig Speicher), und sie hilft am meisten dadurch, dass sie **die Zahlen zeigt** und dir die Runde aus Schreiben, Fehler und Rollback erspart.

### NAT-Felder

**Regelwerk › NAT** hat drei Formulare. In allen wirken *Interface*, *Beschreibung*, *Aktiv*, die Ziele (Gerätegruppen und zusätzliche
Hosts) und die optionale *Policy-Hierarchie* wie bei Regeln und Aliasen. Quelle und Ziel nehmen `any`, eine Adresse oder ein Netz in
CIDR-Schreibweise oder einen Alias-Namen.

**Port-Forward** (leitet Verkehr, der an einer Adresse und einem Port ankommt, auf einen Host im Inneren um):

| Feld | Bedeutung |
| --- | --- |
| IP-Version, Protokoll | IPv4 oder IPv6; Protokoll voreingestellt `TCP`. |
| Quelle, Quellport | Woher der Verkehr kommt. Der Port ist optional. |
| Ziel, Zielport | Woran der Verkehr adressiert ist, meist die WAN-Adresse der Firewall und der öffentliche Port. Der Port ist optional. |
| Übersetzungsziel | Die interne Adresse (oder der Alias), auf die umgeleitet wird. Pflicht. |
| Übersetzter Port | Der Port auf dem internen Host, falls er abweicht. |
| NAT Reflection | **Systemstandard**, **Aktiviert** oder **Deaktiviert**: ob auch interne Clients, die die öffentliche Adresse benutzen, die Umleitung erreichen. |

Ein Port-Forward legt keine Filterregel an. Eine passende Regel muss separat existieren; das Formular weist darauf hin.

**1:1-NAT** (bildet eine ganze externe Adresse oder ein Netz auf eine interne ab):

| Feld | Bedeutung |
| --- | --- |
| NAT-Typ | **BINAT (bidirektional)** oder **NAT (ausgehend)**. |
| Externes Netz | Die öffentliche Adresse oder das Netz (IP/CIDR). Pflicht. |
| Quelle, Ziel, Quelle invertieren, Ziel invertieren | Welcher Verkehr abgebildet wird; *Invertieren* heißt „alles außer“. |
| NAT Reflection | **Systemstandard**, **Aktiviert** oder **Deaktiviert**. |
| Protokollieren | Schreibt Treffer in das Log der Firewall. |

**NPTv6** (eigene Seite *NPTv6* unter *Regelwerk › NAT*; IPv6-zu-IPv6-Präfixübersetzung nach RFC 6296; OPNsense 24.1 oder neuer): Ein **internes Präfix** (zum Beispiel ein privater Bereich wie `fd00:1234:5678::/48`) wird eins zu eins und ohne Zustand in ein **externes Präfix gleicher Länge** (`2001:db8:abcd::/48`) übersetzt. Die unteren Bits ändert die Firewall nicht, die Übersetzung lässt sich also ohne Tabelle umkehren.

| Feld | Bedeutung |
| --- | --- |
| Schnittstelle | Die Schnittstelle, an der die Übersetzung liegt (eine Schnittstellenrolle wie `{{IF_WAN}}` ist erlaubt). |
| Internes Präfix | IPv6-Präfix, wie es innen verwendet wird. Pflicht; eine Standort-Variable `{{NAME}}` ist erlaubt. |
| Externes Präfix | Optional, gleich lang wie das interne Präfix. |
| Track-Schnittstelle | Optional: übernimmt das externe Präfix von dieser Schnittstelle (DHCPv6-Präfixdelegation). **Nicht zusammen mit einem externen Präfix**: OPNexus lehnt das schon beim Speichern ab (Fehler `NPT_TRACKIF_AND_DESTINATION`), wie es die Firewall täte. Die Schnittstelle braucht eine Präfix-ID (sie muss ihr Präfix per DHCPv6-Präfixdelegation bekommen): Ohne sie lehnt die Firewall die Regel beim Ausrollen ab („The rule interface requires a prefix ID for association“); die Vorschau kündigt das mit der Warnung *Eine Track-Schnittstelle funktioniert nur, wenn …* an (`trackif_needs_pd`). |
| Protokollieren, aktiv | Wie bei 1:1-NAT. |

**Beides leer** ist erlaubt: OPNexus lehnt es nicht ab, die Firewall entscheidet. Sie nimmt dann die Adresse der Regel-Schnittstelle; neuere OPNsense-Versionen akzeptieren das nur bei einer Schnittstelle mit automatischer (SLAAC) oder fester IPv6-Adresse, die Vorschau weist darauf hin. Was die Firewall beim Ausrollen ablehnt, steht in der Zeile der Firewall als ein lesbarer Satz (Feld und die eigene Meldung der Firewall), nicht als Rohdaten. Der Ablauf ist der von 1:1-NAT (Entwurf, Vorschau, Ausrollen mit automatischer Rücknahme, Bestätigen; Übernehmen, Live-Ansicht und Live-Drift; Konfiguration als Code, Abschnitt `npt`; Freigaben `npt.deploy`, `npt.delete`, `npt.remove`). Vor dem Ausrollen liest die Vorschau zusätzlich jedes Ziel: Hat es NPTv6, darf der API-Benutzer es nutzen, **bekommt** es den HA-Sync-Posten *NAT* nur von seinem Partner (dann würde eine dort geschriebene Regel vom nächsten Abgleich überschrieben: Das Ausrollen wird abgelehnt, rolle auf den Partner oder auf beide aus) und überlappt die Regel eine andere an derselben Schnittstelle. Hat der HA-Abgleich die Regel durch seine Kopie vom Partner ersetzt, findet OPNexus sie vor dem Schreiben unter der Kennung des Partners wieder und vermerkt das im Audit-Verlauf als *Verknüpfung repariert* (seit 1.48 auch bei 1:1-NAT, Outbound-NAT, Port-Forwards und Aliasen; dafür brauchen beide Firewalls denselben Cluster-Namen). Reihenfolge und Kategorien der NPTv6-Regeln bleiben auf der Firewall, wie sie sind. Nötiges OPNsense-Recht: *Firewall: NAT: NPTv6* (`page-firewall-nat-npt`). **U2-Korrekturen:** Der offene Reiter steht in der Adresse (`/nat?type=npt`), ein Link oder ein Neuladen landet auf demselben Reiter. Die Prüfung benennt die Felder in Worten (*Schnittstelle verfolgen*), zeigt die Schalter als Ja/Nein und sagt, was auf dieser Firewall geschieht (*Wird auf dieser Firewall neu angelegt*). Ein Rollout, das nicht rechtzeitig bestätigt wurde, wird zurückgenommen, und die Karte der Regel sagt das weiter (*automatisch zurückgenommen*) bis zum nächsten Rollout, auch wenn auf der Firewall nichts übrig bleibt; der Verlauf der Regel listet Rollouts, Bestätigungen und Rücknahmen mit Zeit und Firewall (`GET /api/npt/{id}/events`, Recht `policy.read`).

**Outbound-NAT** (schreibt die Quelladresse von Verkehr um, der ein Netz verlässt):

| Feld | Bedeutung |
| --- | --- |
| IP-Version, Protokoll | IPv4 oder IPv6; Protokoll voreingestellt `any`. |
| Quelle, Quellport, Quelle invertieren | Welcher Verkehr übersetzt wird. |
| Ziel, Zielport, Ziel invertieren | Wohin dieser Verkehr geht. |
| Übersetzungsziel | Die Adresse, auf die die Quelle umgeschrieben wird. **Leer bedeutet die Adresse der Schnittstelle.** |
| Übersetzter Port | Optionaler Port nach der Übersetzung. |

Manuelle Outbound-Einträge wirken nur, solange der globale Outbound-Modus der Firewall `hybrid` oder `advanced` ist; siehe oben.

### Kategorien (seit 1.47)

**Kategorien** (Regelwerk › Gruppen › Kategorien) sind die Etiketten, die OPNsense an Firewall-Regeln hängen lässt. OPNexus pflegt ihren **Namen** und ihre **Farbe** einmal und rollt sie auf deine Firewalls aus, sodass dieselbe Kategorie überall mit demselben Namen und derselben Farbe vorhanden ist.

| Feld | Bedeutung |
| --- | --- |
| Name | 1 bis 64 Zeichen, kein Komma. Der Name erkennt die Kategorie auf jeder Firewall wieder (die Firewalls vergeben unterschiedliche interne Kennungen); Groß- und Kleinschreibung zählt beim Vergleich nicht. |
| Farbe | Optional, sechs Hex-Ziffern (zum Beispiel `3366ff`) oder leer. Der Editor bietet einen Farbwähler und ein Textfeld. |
| Ziele | Gerätegruppen und einzelne Firewalls, wie bei Aliasen. |

Der Ablauf ist der eines Alias: Entwurf, Vorschau, Ausrollen mit automatischer Rücknahme und Bestätigung, Verlauf, Löschen (auch von den Firewalls), Übernehmen (Kategorien übernehmen, die eine Firewall schon hat), Konfiguration als Code (Abschnitt `categories`) und Freigaben (`categories.deploy`, `categories.delete`, `categories.remove`; sie gehören zum Bereich *policy*). Eine Kategorie braucht auf der Firewall kein *Anwenden* und ändert keinen Datenverkehr.

**Übernommen, nicht überschrieben.** Hat eine Firewall schon eine Kategorie dieses Namens, übernimmt das Ausrollen sie: Es entsteht keine zweite Kategorie, nur die Farbe wird gesetzt; die Vorschau sagt das vorher. Hat OPNexus für die Kategorie keine Farbe und dort auch nie eine gesetzt, bleibt die Farbe auf der Firewall. Ein Rollback stellt die alte Farbe wieder her und **löscht nie** eine Kategorie, die OPNexus nicht angelegt hat. Eine Kategorie von der Firewall nehmen (Entfernen, Löschen) löscht sie dort nur, wenn OPNexus sie angelegt hat; eine, die vorher schon da war, wird nur losgelassen. OPNsense lehnt außerdem ab, eine Kategorie zu löschen, die eine Regel noch nutzt; die Meldung wird angezeigt. Eine Kategorie, die OPNsense selbst aus einer Regel angelegt hat (Markierung *automatisch*, OPNsense löscht sie wieder, wenn keine Regel sie nutzt), wird zum Übernehmen nicht angeboten; das Ausrollen einer zentralen Kategorie desselben Namens übernimmt sie und entfernt die Markierung.

**HA-Paare.** Der Sync-Posten *Firewall Categories* ist ein eigener Posten, getrennt von *Firewall Rules*. Eine Firewall, die diesen Posten nur **bekommt**, wird abgelehnt (eine dort geschriebene Kategorie würde vom nächsten Abgleich überschrieben): Rolle auf den Partner oder auf beide aus. Gleicht ein Paar Regeln, Aliase oder NAT ab, aber **nicht** die Kategorien, warnt die Vorschau, dass kopierte Regeln dann auf eine Kategorie zeigen, die der Partner nicht hat. Hat der Abgleich die Kategorien ersetzt, findet OPNexus die Kategorie vor dem Schreiben über ihren Namen wieder und vermerkt *Verknüpfung repariert* im Audit-Verlauf. Nötiges OPNsense-Recht: *Firewall: Categories* (`page-firewall-categories`).

**Rechte.** Lesen braucht `policy.read`, Entwürfe anlegen, ändern und bestätigen `policy.write`, Ausrollen, Entfernen und Löschen `policy.deploy` (dieselben Rechte wie für Aliase). Eine Rolle ohne eines davon sieht das Bedienelement ausgegraut, mit Schloss und dem Namen des fehlenden Rechts.

**Löschen wird vorher geprüft.** Bevor eine Kategorie gelöscht wird, liest OPNexus auf jeder Firewall, von der es sie löschen würde, ob eine Regel sie noch benutzt. Ist das der Fall, wird **nirgends etwas gelöscht**, und die Meldung nennt die Firewall und die Zahl der Regeln: Nimm die Kategorie zuerst von diesen Regeln. Lässt sich die Prüfung nicht lesen, wird ebenfalls nichts gelöscht (versuche es erneut, wenn die Firewall erreichbar ist). Eine Kategorie, die eine Regel oder ein Alias in OPNexus noch trägt, lässt sich auch nicht löschen.

**Kategorien an Regeln und Aliase hängen.** Der Editor einer zentralen Regel oder eines Alias hat das Feld **Kategorien**, mit der Farbe jeder Kategorie, und einen Schalter **Kategorien mit OPNexus verwalten**. Ausgeschaltet (der Zustand für alles, was schon existiert) sendet OPNexus nie Kategorien: Was die Firewall hat, bleibt, wie es ist. Eingeschaltet wird genau die Auswahl mit der Regel oder dem Alias geschrieben, und eine **leere Auswahl entfernt alle Kategorien** dort. Eine Kategorie lässt sich nur dort an ein Objekt hängen, wo die Kategorie selbst schon ausgerollt ist: Die Vorschau sagt das für jede Firewall, der sie fehlt, und nichts wird geschrieben, bevor du die Kategorie dort ausgerollt hast. Jede Firewall hat ihre eigene interne Kennung für eine Kategorie, deshalb schreibt OPNexus die der jeweiligen Firewall; hat ein HA-Abgleich die Kategorien ersetzt, findet es die Kategorie über ihren Namen wieder. Die Regelliste und die Aliasliste zeigen die Kategorien als kleine farbige Marken und lassen sich **nach Kategorie filtern**. Konfiguration als Code kennt das Feld `categories` (Namen) an Regeln und Aliasen. Beim *Übernehmen* einer von Hand angelegten Regel oder eines Alias werden seine Kategorien über den Namen übernommen und eine fehlende Kategorie zentral angelegt (auf die Firewall wird nichts geschrieben); Kategorien, die sich nicht zuordnen lassen (zum Beispiel derselbe Name in anderer Schreibweise), bleiben auf der Firewall, wie sie sind, und das Objekt wird dann übernommen, ohne seine Kategorien zu verwalten. Dasselbe gilt, wenn sich die Farbe einer Kategorie nicht aus der Kategorieliste der Firewall lesen lässt (ein Verknüpfen wird dann abgelehnt). Zum Ändern des Feldes brauchst du `policy.write`. Mehrere Kategorien an einer Regel werden als kommagetrennte Liste der Kennungen der Firewall geschrieben; eine Kategorie als einzelne Kennung ist an einer Firewall geprüft (OPNsense 26.7); die Liste für mehrere Kategorien folgt der Art, wie OPNsense jedes Mehrfachauswahl-Feld schreibt, wurde aber noch nicht an einer Firewall ausprobiert.

### Standort-Variablen

Mit **Variablen** pflegst du ein Objekt einmal und rollst es auf Firewalls mit unterschiedlichen Netzen aus.
Schreibe `{{NAME}}` (Großbuchstaben, Ziffern und `_`, beginnend mit einem Buchstaben) in ein Feld einer
**Regel** (auch einer Hierarchie-Regel, seit 1.48), eines **Alias**, einer **Portweiterleitung**, einer **1:1-NAT-** oder **Outbound-NAT-Regel**, etwa als
Quelle `{{LAN_NET}}` oder als Beschreibung `Zugriff {{SITE}}`. Den Wert legst du je Firewall auf ihrer Seite *Einstellungen*
unter **Standort-Variablen** fest (`192.168.7.0/24`, `Filiale Nord`, …). Die Seite listet automatisch alle
Platzhalter, die die für diesen Host bestimmten Objekte verwenden, und zeigt, welche noch ohne Wert sind.

- **Je Host aufgelöst:** Vorschau, Ausrollen, die Änderungszähler und das Audit sehen die echten Werte des
  jeweiligen Hosts; ändert sich ein Wert, erscheint nur bei diesem Host eine Änderung. Das zentral gespeicherte
  Objekt behält seine Platzhalter.
- **Fehlt ein Wert, wird nichts gesendet:** Die Vorschau markiert den Host mit „Variable fehlt“, das Ausrollen
  wird abgelehnt, bevor irgendein Host beschickt wurde, und als letzte Absicherung sendet OPNexus keine Anfrage
  an eine Firewall, die noch einen Platzhalter enthält.
- **Namen** in `{{…}}` bestehen aus Großbuchstaben, Ziffern und `_`. Anderes lehnt OPNexus in einer Filter- oder Hierarchie-Regel schon beim Speichern ab.
- **Werte** dürfen Buchstaben, Ziffern und `. : / , @ + - _` sowie Leerzeichen enthalten (höchstens 255 Zeichen);
  sie werden wörtlich eingesetzt, nie als Muster oder weiterer Platzhalter ausgewertet.
- **Listen in Aliasen:** Hat eine Variable im **Inhalt eines Alias** eine Liste mit Kommas als Wert, wird jeder Teil zu einem
  eigenen Eintrag. Aus `{{CHROMECAST_STREAMERS}}` mit dem Wert `192.0.2.110, 192.0.2.111` werden zwei Einträge, aus
  `!{{CHROMECAST_STREAMERS}}` zwei Ausnahmen: Was in der Zeile um den Platzhalter steht, gilt für jeden Teil. Leerzeichen um die
  Teile und leere Teile fallen weg. Stehen in **einer Zeile** zwei Variablen mit Listenwert, wird nichts geraten: Die Vorschau
  markiert die Firewall, und das Ausrollen wird abgelehnt, bevor etwas geschrieben wird. Das gilt nicht für die Alias-Arten
  **URL** und **URL-Tabelle** (ein Komma kann Teil einer Adresse sein), und nur für Werte aus Variablen: Zeilen, die du selbst
  in den Alias schreibst, werden nie getrennt. Die Grenze von 255 Zeichen je Wert bleibt.
- **Eine Regel für mehrere Standorte:** Hat eine Regel oder ein NAT-Eintrag mehr als eine Ziel-Firewall und nennt einen
  Alias, muss dieser auf allen Zielen denselben Inhalt haben. Ausgenommen ist ein in OPNexus gepflegter Alias mit einer
  Standort-Variable im Inhalt: Er darf je Standort verschieden sein. Ein solcher Alias wird auf jedem lesbaren Ziel mit
  seiner Definition verglichen, auch wenn alle Ziele dieselben Einträge zeigen, ebenso die darin verschachtelten Aliase
  (ein dort enthaltener, von Hand angelegter Alias muss überall gleich sein). Eine ausgeschaltete Regel oder ein
  ausgeschalteter NAT-Eintrag trifft keinen Verkehr: Beim Ausrollen werden keine Aliase verglichen, eine abgelaufene Regel
  wird also auch dann abgeschaltet, wenn ein Alias noch nicht ausgerollt ist. Rolle ihn dafür **zuerst auf alle Ziele aus und
  bestätige das Ausrollen**, danach die Regel. Jede Firewall muss genau das haben, was die aktuelle Definition für sie
  ergibt (Art, aktiviert, Einträge). Die Regel wird weiterhin abgelehnt, wenn der Alias auf einer Firewall von Hand
  geändert wurde, wenn ein geänderter Wert oder Inhalt noch nicht ausgerollt ist, wenn eine Variable fehlt oder wenn sich
  eine Firewall nicht lesen lässt. Aliase ohne Variable und von Hand angelegte Aliase müssen überall gleich sein.
  Einen solchen Alias erneut auszurollen **schreibt die Definition wieder hin** (seit 1.48): Vorschau und Ausrollen
  vergleichen einen zentral verwalteten Alias mit Standort-Variablen mit dem, was die Firewall hat, zeigen den Unterschied
  und stellen ohne Bestätigung, wie bei jedem Ausrollen, die Änderung von Hand wieder her. Eine nicht lesbare Firewall
  wird genannt und nicht beschrieben. Bei einem Alias **ohne** Variablen ist das anders: Ein erneutes Ausrollen
  überschreibt eine Änderung von Hand nicht, solange sich in OPNexus nichts geändert hat. Die Vorschau zeigt die
  Änderung (nimm sie auf der Firewall zurück, oder über [Basislinien](#basislinien), wenn du eine gesetzt hast).
- **Nicht** unterstützt: Platzhalter in VPN-Tunneln (dort stehen die Werte direkt im
  Objekt); Variablen für Gerätegruppen (Vorgabewerte) gibt es nicht, jeder Host hat seine eigenen. Operatoren dürfen
  Variablen pflegen; ob sie auch ausrollen dürfen, regelt die [Aufgabentrennung](#benutzer-rollen-und-anmeldung).

### Schnittstellen-Rollen

Zwei Firewalls haben nicht immer dieselben Interfaces: die eine hat ein Gast-VLAN als `opt3`, die andere gar keins, oder dasselbe VLAN
heißt dort `opt5`. Weil der OPNsense-Bezeichner (`opt3`) nur eine Nummer der Zuweisungsreihenfolge ist, könnte eine zentrale Regel mit
`opt3` auf der zweiten Firewall das falsche Netz treffen. OPNexus lehnt das ab („Interface … bedeutet nicht auf allen Zielen dasselbe
Netz“). Mit **Rollen** brauchst du dafür keine Dummy-VLANs.

1. Auf der Seite *Einstellungen* der Firewall unter **Schnittstellen-Rollen** eine Rolle anlegen (Name z. B. `GUEST`) und das Interface **dieser** Firewall wählen.
   Das macht jede Firewall für sich: `fw-1` ordnet `opt3` zu, `fw-2` ordnet `vlan0.20` zu, `fw-3` ordnet nichts zu.
2. In der Regel (oder Portweiterleitung, 1:1-, Outbound-NAT) im Feld **Interface** die Rolle wählen. Gespeichert wird `{{IF_GUEST}}`.
3. Die Vorschau zeigt je Firewall das echte Interface. `fw-3` steht als **„Rolle nicht zugeordnet · übersprungen“** da und wird nicht
   beschickt; das ist kein Fehler.

- **Nichts wird geraten:** Eine Rolle wirkt nur dort, wo du sie zugeordnet hast. Ohne Zuordnung bekommt die Firewall die Regel nicht.
  Sind alle Ziele ohne die Rolle, wird nichts ausgerollt (Meldung „Rolle … ist auf keinem Ziel zugeordnet“).
- **Live geprüft:** Beim Speichern der Zuordnung und noch einmal vor dem Ausrollen muss das Interface auf der Firewall existieren.
  Wurde es dort inzwischen entfernt, wird abgelehnt, bevor etwas geschrieben wird.
- **Übernehmen und Verknüpfen:** So holst du bestehende, von Hand angelegte Regeln zentral zusammen: Ordne zuerst auf jeder Firewall die
  Rolle zu. Beim **Übernehmen** der Regel auf der ersten Firewall bietet der Dialog neben „Übernehmen“ den Knopf **„Als Rolle GUEST
  übernehmen“** an (nur wenn diese Firewall die Rolle genau diesem Interface zugeordnet hat; Regeln, Portweiterleitungen, 1:1- und
  Outbound-NAT). Die zentrale Regel trägt dann `{{IF_GUEST}}`. Auf den weiteren Firewalls erscheint die gleichartige Regel als
  **„Verknüpfen“**: Sie passt, wenn dort `GUEST` auf das Interface zeigt, auf dem die Regel liegt (exakter Vergleich nach der Auflösung,
  wie bei den [Standort-Variablen](#standort-variablen)). Ohne Zuordnung oder bei einem anderen Interface wird nur der Unterschied
  angezeigt, nie verknüpft. Übernehmen und Verknüpfen schreiben nichts auf die Firewall.
- **Freiwillig:** Klartext-Bezeichner (`lan`, `wan`, `opt3`) funktionieren wie bisher, samt der Prüfung auf gleiche Bedeutung.
  Im Interface-Feld steht entweder ein Bezeichner oder genau eine Rolle, nie ein Gemisch.
- **Config-as-Code:** Rollen stehen wie andere Variablen im Abschnitt `variables` (`IF_GUEST: opt3`) und als `{{IF_GUEST}}` im
  Interface der Objekte.
- **Policy-Hierarchie:** Auch Hierarchie-Regeln können eine Rolle als Interface tragen. Die Reihenfolge der geerbten Regeln (Pre/Post) wird je
  Firewall auf dem tatsächlichen Interface hergestellt; ein Host ohne die Rolle bekommt diese Regel nicht und trägt sie auch nicht in
  seiner Reihenfolge. Auch die übrigen Felder einer Hierarchie-Regel können Platzhalter enthalten (seit 1.48); fehlt auf einer
  Ziel-Firewall ein Wert, wird nichts ausgerollt.
- **Nicht** unterstützt: Rollen für Gerätegruppen (jede Firewall ordnet selbst zu).

---

## Netzwerk und Host-System

### Netzwerk (je Firewall)

Der Bereich **Netzwerk** verwaltet **Schnittstellen**, **VLANs**, **virtuelle IPs**,
**Gateways** (einschließlich Gateway-Gruppen), **Routen**, **DNS** (Unbound-Einträge,
Weiterleitungen und DNS over TLS), **DHCP** (dnsmasq-Hosts und -Bereiche, Kea-Subnetze und
-Reservierungen) und **Geräte** (LAGG, Bridge, Loopback, GRE, GIF, VXLAN). Diese
Objekte sind firewall-spezifisch, deshalb gibt es keine zentrale Kopie und keinen
Multi-Host-Ausrollen: die Firewall ist die Quelle der Wahrheit. Die Seiten DNS und DHCP zeigen
außerdem Dinge, die OPNexus nur liest und nicht verwaltet: den ganzen Unbound aller
Firewalls, die ISC-DHCP-Konfiguration, Leases und Prüfungen (siehe unten).

**Ablauf einer Änderung:**

1. **Vorschau:** OPNexus liest den Live-Stand und zeigt Unterschiede, Risiken,
   Warnungen und Sperren.
2. **Ausführen:** OPNexus liest den Stand erneut und verweigert, wenn er sich
   zwischenzeitlich geändert hat. Risikoreiche Änderungen verlangen zusätzlich die
   Eingabe des Firewall-Namens. Dann: Konfigurationssicherung speichern (schlägt das
   fehl, wird nichts geändert), schreiben, anwenden, zurücklesen und mit dem
   Gewünschten vergleichen.
3. Jeder Schritt landet im Audit-Log.

**Schutz vor dem Kappen der eigenen Verbindung.** OPNexus ermittelt, über welche
Schnittstelle die Firewall unter der hinterlegten Adresse erreichbar ist. Diese
Änderungen verlangen eine ausdrückliche Bestätigung: Änderung oder Löschen dieser
Schnittstelle, ihres VLANs oder Gateways, Änderung des Standard-Gateways, eine
Standardroute oder eine Route, die die Firewall-Adresse abdeckt, und jede Änderung
bestehender Objekte, wenn sich der Verbindungsweg nicht bestimmen lässt.

> **Kein automatischer Rollback.** Anders als bei Regeln kann OPNexus eine Änderung
> nicht zurücknehmen, die seine eigene Verbindung trennt. Der Rückweg ist die
> Sicherung vor der Änderung. Wird die Firewall danach unter der alten Adresse
> nicht erreicht („angewendet, nicht prüfbar“), trage unter Firewalls › Bearbeiten die
> neue Adresse ein.

Weitere Hinweise:

- **Schnittstellen-Zuweisung** ist zweistufig: Änderungen werden erst vorgemerkt,
  dann angewendet. OPNexus blockiert neue Änderungen, solange dort schon etwas
  vorgemerkt ist, damit nichts Fremdes mitgeht. Beim Löschen entfernt OPNsense alle
  Regeln und NAT-Einträge der Schnittstelle; die Vorschau listet sie.
- Die IP-Konfiguration von Schnittstellen ist per API **erst ab OPNsense 26.7.6**
  möglich. Auf älteren Ständen sperrt OPNexus diese Änderung mit Begründung.
- Geheimnisse (CARP-Passwort, DDNS-Schlüssel) werden nie angezeigt, gespeichert oder
  auditiert.
- **Auf den Partner übertragen:** Nach dem Anlegen eines Objekts auf einem
  Cluster-Knoten bietet OPNexus an, es mit eigener Vorschau auf den Partner zu
  übertragen. Empfohlen: zuerst der Backup-Knoten, dann der Master.
- **Abgleich** (Netzwerk › Abgleich) vergleicht die Knoten eines Clusters. Adressen,
  CARP-Advskew und -Passwort sowie das aktive Standard-Gateway sind pro Knoten
  verschieden und werden nicht verglichen. Eine Abweichung löst optional den Alarm
  „Netzwerk-Abweichung im Cluster“ aus, der sich nach der Korrektur selbst auflöst.
  Die Zeilen stehen lesbar da (zum Beispiel „host.example.com (Typ A)“ oder „192.0.2.10, MAC 00:11:22:33:44:55“ statt
  der rohen Schlüssel mit senkrechtem Strich); es sind dieselben Angaben wie vorher, nie
  Passwörter oder andere Werte der Konfiguration.

### Schnittstellen

**Netzwerk › Schnittstellen** listet jede Schnittstelle der Firewall so, wie OPNsense sie meldet: Gerät und Bezeichner (`wan`, `lan`, `opt1` …),
Beschreibung, Status, MAC-Adresse, MTU, Medium, VLAN-Tag und Parent, IPv4-/IPv6-Typ und Adressen sowie ob die Schnittstelle zugewiesen ist. Die
Schnittstelle, über die OPNexus die Firewall erreicht, ist als **Management** markiert. Hat die Firewall für eine Schnittstelle eine noch nicht
angewendete Änderung vorgemerkt, steht die ausstehende Aktion in der Zeile. Ein Klick auf eine Spaltenüberschrift sortiert die Tabelle, und *Nicht zugewiesene Schnittstellen ausblenden* (im Browser gemerkt) blendet Geräte ohne Zuweisung aus und sagt, wie viele es sind; die Schnittstelle, über die OPNexus die Firewall erreicht, wird nie ausgeblendet.

Was du tun kannst (immer über [Vorschau und Anwenden](#netzwerk-je-firewall)):

- **Schnittstelle bearbeiten:** Beschreibung, aktiviert, IPv4-Typ und Adresse/Präfix, Gateway, IPv6-Typ, Adresse und Gateway, MTU, *Private Netze
  sperren*, *Bogon-Netze sperren* und *Sperren* (verhindert das Entfernen). Die Beschreibung darf nur Buchstaben, Ziffern und Unterstriche enthalten.
- **Schnittstelle zuweisen oder löschen:** Beim Löschen entfernt OPNsense alle Regeln und NAT-Einträge, die sie verwenden; die Vorschau listet sie. Ein DHCP-Abschnitt des alten ISC, der zur Schnittstelle gehört, bleibt zurück (OPNsense entfernt ihn nicht): Die Vorschau warnt davor mit der Zahl der Bereiche und Zuordnungen (dafür liest sie die Konfiguration der Firewall; schlägt das Lesen fehl, gibt es keine Warnung), und eine später unter demselben Namen zugewiesene Schnittstelle kann ihn übernehmen. Die Prüfung `dhcp.orphan_config` (*Einträge ohne Wirkung*) nennt solche Abschnitte von Schnittstellen, die es nicht mehr gibt, mit ihren alten Namen, ob ISC an oder aus ist.

Gut zu wissen:

- **Version:** Die IP-Konfiguration von Schnittstellen per API geht ab **OPNsense 26.7.6**. Auf älteren Firewalls ist die Seite schreibgeschützt und sagt das.
- **Zweistufig auf der Firewall:** Änderungen an Schnittstellen werden erst vorgemerkt und dann angewendet. Solange dort schon etwas vorgemerkt ist,
  blockiert OPNexus neue Änderungen („Schnittstellenänderungen sind bereits vorgemerkt“), damit nichts Fremdes mit deiner Änderung angewendet wird.
  Prüfe und wende die vorgemerkte Änderung zuerst auf der Firewall an oder verwirf sie.
- **Gesperrte Schnittstellen** lassen sich nicht löschen; erst die Sperre aufheben.
- **Management-Schnittstelle:** Bearbeiten oder Löschen sowie eine Änderung der Adresse, über die OPNexus die Firewall erreicht, braucht die zusätzliche
  Bestätigung aus [Netzwerk](#netzwerk-je-firewall). Änderungen an `wan` oder `lan`, die nicht die Management-Schnittstelle sind, geben nur eine Warnung.
- **Wer:** Die Vorschau braucht *vorbereiten* (`hosts.prepare`), das Anwenden `hosts.operate`.

### VLANs

**Netzwerk › Schnittstellen › VLANs** verwaltet 802.1Q-VLAN-Geräte: **Übergeordnete Schnittstelle**, **VLAN-Tag** (1–4094), **Priorität (PCP)** (0–7) und Beschreibung. Das
entstehende Gerät (z. B. `igb0_vlan10`) erscheint unter Schnittstellen, wo du es zuweist und ihm eine Adresse gibst.

- Eine falsche Zahl wird mit dem Feldnamen abgewiesen, bevor etwas an die Firewall geht.
- Bearbeiten oder Löschen eines VLANs, dessen Gerät die Management-Schnittstelle ist, braucht die zusätzliche Bestätigung.

### Virtuelle IPs und CARP

**Netzwerk › Virtuelle IPs** verwaltet die virtuellen Adressen einer Firewall: IP-Aliase und **CARP**-Adressen.

| Feld | Bedeutung |
|---|---|
| Schnittstelle, Modus | wo die Adresse liegt und welcher Art sie ist (CARP, IP-Alias, …) |
| Adresse / Präfix | zum Beispiel `192.168.1.50/24` |
| VHID | die CARP-Gruppennummer (1–255); muss im Netzsegment eindeutig sein |
| Advbase, Advskew | CARP-Ankündigungsintervall (1–254) und Versatz (0–254); ein höherer Versatz macht den Knoten weniger wahrscheinlich zum Master |
| CARP-Passwort | gemeinsames Geheimnis der CARP-Gruppe. **Wird nie angezeigt, gespeichert oder ins Audit-Log geschrieben**; beim Bearbeiten leer lassen, um es zu behalten |
| Nicht synchronisieren, Peer, Peer (IPv6) | die Optionen der Firewall, die VIP von der Konfigurationssynchronisation auszunehmen und Unicast-CARP-Partneradressen zu setzen |

- Änderungen an einer CARP-VIP tragen die Warnung „CARP-Änderungen können einen Wechsel zwischen Master und Backup auslösen“.
- Nach dem Anwenden einer CARP-VIP prüft OPNexus, ob sie auf der Firewall aktiv ist (Zustand MASTER oder BACKUP). Wenn nicht, sagt das Ergebnis es;
  sieh sofort unter **Firewalls › Status** nach und wende die VIP erneut an.
- **VIPs werden zwischen Cluster-Knoten nicht automatisch synchronisiert.** Nach dem Anlegen bietet OPNexus an, sie mit eigener Vorschau auf den Partner
  anzuwenden; erst der Backup-Knoten, dann der Master.
- Eine VIP, deren Adresse die ist, über die OPNexus die Firewall erreicht, braucht die zusätzliche Bestätigung.

### Gateways und Gateway-Gruppen

**Netzwerk › Routing › Gateways** listet Gateways mit ihrem Live-Status und verwaltet sie; der Abschnitt **Gateway-Gruppen** verwaltet Gruppen.

- **Gateway-Felder:** Name, Schnittstelle, IP-Version, Adresse, Beschreibung, *Standard-Gateway*, *Fernes Gateway*, *Gateway-Überwachung deaktivieren*, **Monitor-IP**,
  **Priorität**, **Gewicht** und *Deaktiviert*. Der Status wird live von der Firewall gelesen.
- **Gateway-Gruppen:** Name, bis zu fünf Stufen von Mitglieds-Gateways, der *Auslöser* (wann ein Mitglied als ausgefallen gilt) und Pool-Optionen (z. B. Round Robin).
- Beim Löschen einer Gateway-Gruppe warnt OPNexus, dass Regeln, die sie verwenden, ihr Ziel verlieren.
- Diese Änderungen brauchen die zusätzliche Bestätigung: Ändern oder Löschen des **Standard-Gateways**, ein Gateway zum Standard machen und jede
  Änderung an einem Gateway auf der **Management-Schnittstelle**.
- Die Gateway-Überwachung von OPNexus selbst und die darauf aufbauenden Alarme stehen unter [Benachrichtigungen](#benachrichtigungen).

### Statische Routen

**Netzwerk › Routing › Routen** verwaltet statische Routen: **Netzwerk** (CIDR), **Gateway**, Beschreibung und *Aktiviert*.

- Eine **Standardroute** (`0.0.0.0/0` oder `::/0`) ändert den Weg fast des gesamten Verkehrs und braucht die zusätzliche Bestätigung.
- Eine Route, die **die eigene Adresse der Firewall abdeckt**, braucht sie ebenfalls, weil Antworten an OPNexus dann einen anderen Weg nehmen könnten.
- Du kannst eine Route deaktivieren, statt sie zu löschen; die Liste zeigt deaktivierte Routen.

### DNS und DHCP auf einen Blick

DNS und DHCP liegen an drei Stellen: **Netzwerk › DNS** (Unbound und die DNS-Seite von dnsmasq, einer Firewall oder aller Firewalls), **Netzwerk › DHCP** (der DHCP-Dienst einer Firewall mit Leases und Prüfungen; **Netzwerk › DHCP › Migration** zieht ISC nach Kea um) und **Adressen** im Menü (eine Suche über die gespeicherten DNS- und DHCP-Daten aller Firewalls). Die Abschnitte darunter beschreiben jeden Teil; diese Tabelle sagt, was OPNexus liest und was es ändern kann.

| Teil | Lesen | Änderbar in OPNexus |
| --- | --- | --- |
| Unbound: Host-Überschreibungen, Host-Aliase, Weiterleitungen, DNS over TLS | ja | anlegen, ändern, löschen |
| Unbound: Zugriffslisten (ACL) und Blocklisten-Richtlinien | ja | anlegen, ändern, löschen (von den Blocklisten nur die Richtlinien, nie die Listen selbst) |
| dnsmasq: Hosts, Bereiche (seit 1.46 mit ihren IPv6- und RA-Feldern), Domain-Weiterleitungen, Optionen, Boot-Einträge, Tags | ja | anlegen, ändern, löschen |
| Kea: Subnetze, Reservierungen, eigene Optionen | ja | anlegen, ändern, löschen |
| Einstellungen von Unbound, dnsmasq und Kea | ja | nur ändern. Unbound und dnsmasq: nicht die Schalter des Dienstes selbst (an oder aus, Port, Schnittstelle); Kea: die vier allgemeinen Einstellungen und seit 1.45 die drei HA-Felder |
| Kea-Hochverfügbarkeit | Konfiguration, Prüfungen und Zustand des Paars (aus dem Kea-Log) | seit 1.45: die HA-Felder der Kea-Einstellungen und die Partner (Peers); der Assistent *HA einrichten*; *Konfiguration jetzt zum Partner kopieren* |
| ISC DHCP (Plugin) | Bereiche, Zuordnungen und Leases | nein (stattdessen nach Kea umziehen) |
| Router Advertisements, Kea DHCPv6 | ja | nein |
| Kea-DDNS (der Agent und die DDNS-Felder eines Subnetzes) | ja | seit 1.46: ändern (DHCPv4-Subnetze; das TSIG-Geheimnis ist nur schreibbar; nicht in einer Sammeländerung) |
| IPv6- und RA-Bereiche von dnsmasq | ja | seit 1.46: im Bereichsdialog |
| DHCP-Relay (Ziele und Relays) | ja | seit 1.46: anlegen, ändern, löschen (nur IPv4; nicht in einer Sammeländerung) |
| DHCP-Leases | live, nie gespeichert | kein Löschen; *Als Reservierung übernehmen* öffnet den gewohnten Änderungsdialog |
| Bereichsauslastung und DNS-Zähler | Zahlen über 24 Stunden | entfällt |

Alles, was du änderst, läuft durch denselben Änderungsdialog wie die übrigen Netzwerkobjekte: Vorschau mit Token, Sperren und Risiken mit zusätzlicher Bestätigung, die [Freigabepflicht](#freigaben-vier-augen-seit-143), wenn sie eingeschaltet ist, eine Konfigurationssicherung vor dem ersten Schreiben, Zurücklesen nach dem Anwenden, ein Audit-Eintrag und *Rückgängig machen*. Eine einzelne Netzwerkänderung hat keinen automatischen Rollback; die Wege zurück sind *Rückgängig machen* (eine Gegenänderung) und die Sicherung. Mehrere Änderungen auf einmal sind die **Sammeländerung** (bis zu 100 Zeilen einer Firewall, ganz oder gar nicht, mit Zurücknehmen des Geschriebenen, wenn ein Schreibvorgang scheitert); die Oberflächen dafür sind der CSV-Import und der Umstieg von ISC auf Kea.

### DNS (Unbound)

**Netzwerk › DNS** verwaltet Unbounds **Host-Überschreibungen** (Hostname, Domain, Eintragstyp, Zieladresse, MX-Server und Priorität, bei Typ TXT der **Textinhalt**, **TTL** in Sekunden, *passenden PTR-Eintrag
anlegen*, Beschreibung, aktiviert) und zwei Listen für die Weiterleitungen: **DNS-Weiterleitungen** (Domain, Server, Port, *TCP zum Upstream*, *Zuerst weiterleiten*, Beschreibung) und
**DNS über TLS** (dieselben Felder plus der **Zertifikatsname**, also der Name im Zertifikat des Servers). Die Liste legt fest, um welche Art es sich handelt:
Eine Weiterleitung lässt sich nicht in einen DoT-Eintrag umwandeln und umgekehrt, und ein Eintrag, der zur anderen Liste gehört, wird nicht angetastet.

- **Namensauflösung, die die Firewall selbst beantwortet:** Ist die Firewall in OPNexus **mit Namen** eingetragen und beantwortet der Unbound dieser Firewall
  diesen Namen, kann eine Änderung hier den Weg von OPNexus zu ihr zerstören. Für diesen Fall verlangt die Vorschau die zusätzliche Bestätigung.
- DNS-Änderungen können die Verbindung nicht von selbst kappen, deshalb lösen sie die Schnittstellenprüfungen nicht aus.
- **TXT-Einträge und TTL:** Bei Typ *TXT* gibst du den Text im Feld *Textinhalt* an (ohne ihn lehnt die Firewall den Eintrag ab); die *TTL* muss aus Ziffern
  bestehen, welche Obergrenze die Firewall zulässt, prüft OPNexus nicht selbst (sie meldet es, wenn ein Wert nicht passt).
- **Löschen mit Alias-Namen:** Hat ein Host-Eintrag in OPNsense zusätzliche Alias-Namen, löscht OPNsense sie mit dem Eintrag. Die Vorschau zeigt dann den Hinweis
  „löscht n zugehörige Alias-Namen“. Aliase selbst legt OPNexus nicht an und zeigt sie nicht als eigene Zeilen.
- **Recht zum Anwenden:** Jede DNS-Änderung endet damit, Unbound anzuwenden. Hat der API-Benutzer nur das schmale OPNsense-Recht „Services: Unbound DNS: Edit
  Host and Domain Override“, kann er Einträge speichern, aber nicht anwenden. OPNexus prüft das schon in der Vorschau, zeigt den Hinweis „Anwenden nicht erlaubt“
  und schreibt nichts, statt eine gespeicherte, aber unwirksame Änderung zu hinterlassen. Mit dem Recht „Services: Unbound“ geht es
  (siehe [API-Rechte](API-RECHTE.md)). Kann die Firewall die Frage nicht beantworten (ältere Version, keine Antwort), gilt der normale Ablauf.
- **HA-Paare:** Richtet ein Paar in OPNsense unter *System ▸ Hochverfügbarkeit ▸ Einstellungen* die Konfigurationssynchronisation ein und wählt **Unbound DNS**
  (`dnsresolver`) aus, kopiert OPNsense den ganzen Unbound-Abschnitt vom Sync-Quellknoten auf den Empfänger. Was du auf dem Empfänger änderst, geht bei der nächsten
  Synchronisation verloren. OPNexus erkennt das aus den HA-Einstellungen beider Knoten: Auf dem **Empfänger** blockiert die Vorschau („Diese Firewall bekommt Unbound per
  HA-Synchronisation von …“), Änderungen gehören auf die **Sync-Quelle**. Dort entfällt nach dem Anlegen der Knopf „Auf Partner übertragen“, weil die Synchronisation
  den Eintrag selbst verteilt; **wann** OPNsense synchronisiert, bestimmt OPNsense, und **das Speichern startet keinen Abgleich**: Ein neuer DNS-Eintrag bleibt auf der Quelle, bis jemand abgleicht (seit 1.46 sagt OPNexus das nach dem Anwenden, zeigt auf der DNS-Seite und unter *Netzwerk › Abgleich* eine Zeile mit dem Knopf *Jetzt mit dem Partner abgleichen* und löst den Abgleich für Unbound auf Klick aus, siehe *Jetzt mit dem Partner abgleichen* weiter unten). Kann OPNexus die HA-Einstellungen
  eines Partners nicht lesen (fehlendes Recht, keine Antwort), steht in der Vorschau ein Hinweis statt einer Sperre. **Die Sperre setzt einen Cluster-Namen voraus:** OPNexus erkennt ein Paar nur an gleichem Cluster-Namen beider Firewalls. Ohne Cluster-Namen (leer oder nicht eingetragen) gibt es für OPNexus kein Paar, die Rolle ist „keine“, und es gibt weder Sperre noch Hinweis; trage den Namen bei beiden Knoten ein, bevor du dich auf den Schutz verlässt. Ohne Synchronisation für Unbound gilt der
  bisherige Ablauf mit beiden Knoten einzeln. Das Synchronisationspasswort wird dabei nie gelesen, gespeichert oder angezeigt. Diese Sperre gilt nicht für dnsmasq;
  für DHCP gibt es nur einen Hinweis (siehe *DHCP* weiter unten).
- **Bestätigung je Risiko:** Was du bestätigst, gilt für die Risiken, die auf dem Bildschirm standen. Der Dialog schickt die Codes dieser Risiken beim Anwenden mit (`acknowledged_risks`). Zeigt die Änderung beim Anwenden andere Risiken (zum Beispiel wurde „Adresse von OPNexus unbekannt“ bestätigt und die Prüfung stellt dann fest, dass die Adresse im Bereich liegt), wird nichts geschrieben, und die Antwort ist `NETWORK_ACK_STALE` mit den Risiken, die jetzt gelten: Öffne die Vorschau neu und bestätige erneut. Über die API ist das Feld optional: Ohne es entscheidet wie bisher das einfache `acknowledge`, bestehende Skripte laufen also weiter; mit ihm muss die Liste genau den Risiken der Änderung entsprechen (eine leere Liste bei einer Änderung ohne Risiko). Eine Freigabe behält ihren Inhalt: Die Liste ändert sie nicht, und wer freigibt, bestätigt die Risiken, die die Änderung in diesem Moment zeigt. Die Vorschau nennt das Subnetz einer Kea-Reservierung mit seinem Netz (die UUID steht im Tooltip), und die Hinweise schreiben die Dienste als *Kea* und *dnsmasq*.
- **Rückgängig machen:** Nach einer angewendeten Änderung an DNS-Einträgen oder Weiterleitungen bietet das Ergebnis *Rückgängig machen* (eine Gegenänderung über denselben Änderungsdialog, beschrieben weiter unten unter *DHCP*).
- **Zwischenspeicher für Flotte und Suche:** Alle 15 Minuten liest OPNexus den Unbound jeder aktiven Firewall (nur lesend, ein Aufruf je Firewall plus ein kleiner für den DNS-Teil von dnsmasq) und speichert das Ergebnis in der Datenbank: Host-Überschreibungen mit ihren Alias-Namen, Weiterleitungen und DNS over TLS, Zugriffslisten, Blocklisten und einige Einstellungen. Von einer Blocklisten-Richtlinie speichert OPNexus die Anzahlen, die Kennungen der gewählten vordefinierten Listen, die Beschreibung und die Client-Netze, für die sie gilt, **nie** die Listen-URLs oder die Domains darin; Passwörter und Schlüssel werden nicht gelesen. Darf der API-Benutzer die Einstellungen nicht lesen (nur das schmale Recht für Host-Überschreibungen), liest OPNexus die Host-Überschreibungen und kennzeichnet den Rest als nicht verfügbar. Ein Lese-Token kann das Ergebnis über die API abrufen und eine neue Ablesung anstoßen (höchstens einmal pro Minute und Firewall; das ändert nichts an der Firewall).
- **Die Ansicht:** *Netzwerk › DNS* zeigt für die gewählte Firewall **Unterseiten**: eine Reihe von Links unter dem Titel. *Einträge* (die Standardseite: *DNS-Einträge*, *Host-Aliase*, *CSV-Export und -Import*), *Weiterleitungen* (*Weiterleitungen*, *DNS over TLS*, *dnsmasq-Domain-Weiterleitungen*), *Zugriff und Blocklisten* (*Zugriffslisten (ACL)* und *Zugriffslisten (bearbeiten)*, *Blocklisten* und *Blocklisten-Richtlinien*), *Einstellungen* (*Einstellungen*, die Knöpfe, die sie ändern, und *Wer nutzt diese Firewall als DNS?*), *Diagnose* (die Diagnose mit Namens- und Weiterleitungstest, der 24-Stunden-Verlauf, *Upstreams und wirksame Namen*) und *Alle Firewalls* (siehe unten). Jede Unterseite hat eine eigene Adresse (zum Beispiel `/network/dns/diagnostics`; die Standardseite hat die Adresse der Seite, `/network/dns`), du kannst sie also als Lesezeichen speichern, und der Browser-Titel nennt sie. Die gewählte Firewall, das Alter des Zwischenspeichers und ein offener Änderungsdialog bleiben, wenn du von einer Unterseite zur nächsten gehst; die Reihe ist eine Navigation, du erreichst sie mit der `Tab`-Taste und öffnest eine Unterseite mit `Enter`. Die Schnellsuche (`Strg`/`⌘` + `K`) findet die Unterseiten mit ihren eigenen Wörtern, zum Beispiel *Weiterleitungen* oder *Diagnose*. Ein Lesezeichen der früheren langen Seite (`/network/dns#dns-forwards`) öffnet die Unterseite, auf der diese Karte jetzt steht. Die Einträge und die beiden Weiterleitungslisten liest die Seite beim Öffnen direkt von der Firewall; nur dort kannst du ändern. Alias-Namen stehen unter dem Eintrag, zu dem sie gehören. Zugriffslisten und Einstellungen kommen aus dem Zwischenspeicher (ihre Verwaltung steht weiter unten); bei Blocklisten zeigt die Tabelle nur Anzahlen, die Richtlinien verwaltest du in der Karte *Blocklisten-Richtlinien* (1.44). Die Kopfzeile sagt, wie alt der Zwischenspeicher ist (er wird alle 15 Minuten neu gelesen). *Jetzt aktualisieren* liest die Firewall sofort noch einmal, auch mit einem Konto, das nur lesen darf; liegt das letzte Lesen weniger als eine Minute zurück, bleibt der gespeicherte Stand und die Seite sagt dir, wie lange du noch warten musst. Liefert eine Firewall einen Abschnitt nicht (fehlendes Recht des API-Benutzers, ältere Version), steht dort „Diese Firewall liefert das nicht (Recht oder Version)“ statt einer leeren Liste. Die Unterseite *Alle Firewalls* zeigt eine Tabelle mit den Zahlen je Firewall (Einträge, Aliase, Weiterleitungen, DNS over TLS, Zugriffslisten, Blocklisten, Stand des Zwischenspeichers) und darunter die Einträge aller Firewalls mit einer Suche nach Name, Alias-Name, Adresse, Beschreibung und dem Text von TXT-Einträgen (höchstens 500 Treffer, nach Name sortiert). Das gilt nur für diese Tabelle und das Feld *Einträge filtern*; die Schnellsuche durchsucht den Text von TXT-Einträgen nicht. Diese Ansicht fragt keine Firewall, sie liest nur den Zwischenspeicher. Beide Ansichten brauchen das Recht, Hosts zu lesen.
- **Suche (`Strg`/`⌘` + `K`):** Die Schnellsuche findet Host-Überschreibungen und Alias-Namen aller aktiven Firewalls (Gruppe „DNS-Einträge“), und zwar nach Name, Ziel (Adresse, bei MX der Mailserver) und Beschreibung. Ein Treffer öffnet *Netzwerk › DNS* der Firewall, auf der er liegt; bei einem HA-Paar erscheinen beide Knoten. Die Suche liest nur den Zwischenspeicher und fragt keine Firewall: Sie zeigt den Stand der letzten Aktualisierung, und eine Firewall, die noch nie gelesen werden konnte, fehlt. Sie braucht dasselbe Recht wie die Seite (`hosts.read`). Der Text von TXT-Einträgen wird weder durchsucht noch angezeigt. Der Treffer öffnet die Seite mit dem Namen schon im Filter über den *DNS-Einträgen* (Feld *Einträge filtern*): Er findet Name, Adresse, Beschreibung und Alias-Namen, und du kannst ihn ändern oder mit *Zurücksetzen* leeren. Die Adresszeile ändert sich dabei nicht.
- **Diagnose:** Die Karte *Diagnose* am Ende der Seite zeigt die **Unbound-Statistik** der Firewall (Abfragen, Cache-Treffer, Cache-Fehlschläge und die Trefferquote; nur Summen, die Zähler werden nicht zurückgesetzt) und drei Tests. **Namen auflösen:** Die gewählten Firewalls (bis zu 20 pro Test) fragen ihren eigenen DNS-Dienst (127.0.0.1) nach dem Namen, nie einen der Upstream-Server aus ihrer Resolver-Liste; die Tabelle zeigt die Antworten nebeneinander und weist darauf hin, wenn sie sich unterscheiden (eine geteilte Sicht oder ein Sync, der nicht gelaufen ist). **Weiterleitung testen:** Die Firewall fragt den Server einer einfachen Weiterleitung direkt auf Port 53 nach dem Namen; DNS over TLS und Weiterleitungen auf anderen Ports lassen sich so nicht testen. OPNexus fragt dabei nur Server ab, die als aktive Weiterleitung dieser Firewall im Zwischenspeicher stehen, nie eine frei eingegebene Adresse. **Blocklisten-Test** (nur bei einer aktiven Blocklisten-Richtlinie): Prüft, ob die Blocklisten der Firewall einen Namen sperren würden, ohne ihn aufzulösen. Die Tests brauchen das Recht `hosts.prepare` wie die Diagnose unter *Host-System*, die Statistik nur `hosts.read`. Sie ändern nichts an der Firewall, stehen im Audit-Log und sind begrenzt (zehn Namenstests pro Minute, zehn Blocklisten-Tests je Firewall und Minute; danach sagt OPNexus, wie lange du warten musst). Ergebnisse werden nur angezeigt, nie gespeichert.
- **Konsistenz (nur Hinweise):** In der Ansicht *Alle Firewalls* vergleicht die Karte *Konsistenz* die zwischengespeicherten DNS-Einträge aller aktiven Firewalls und nennt sechs Dinge: (1) **derselbe Name mit verschiedenen Zielen** auf Firewalls, die nicht Partner eines Clusters sind (gleicher Name und Typ, andere Adresse; der Name muss auf mindestens zwei Standorten stehen, ein Standort ohne den Namen sagt nichts); (2) **doppelte Einträge** (derselbe Name, Typ und dasselbe Ziel zweimal auf einer Firewall; mehrere *verschiedene* Ziele für einen Namen sind erlaubt, Unbound beantwortet sie alle); (3) **mehrdeutiger PTR** (zwei Namen mit PTR-Eintrag für dieselbe Adresse auf einer Firewall); (4) **Eintrag unter einer weitergeleiteten Domain** (lokale Einträge haben Vorrang vor der Weiterleitung, das ist manchmal gewollt); (5) **Weiterleitung an den lokalen dnsmasq-Port, obwohl dnsmasq kein DNS beantwortet** (Dienst aus oder DNS-Port 0); (6) **Eintrag trifft einen zentralen Host-Alias** (ein Name, den ein zentraler Host-Alias als FQDN enthält: eine DNS-Änderung kann dann ändern, was die Regeln mit diesem Alias erlauben). Es sind **Hinweise, nie Sperren**: Ein Unterschied kann gewollt sein (zum Beispiel antwortet ein Name je Standort anders), und OPNexus kann das von außen nicht erkennen. Die Karte ändert nichts und ruft keine Firewall auf, sie liest nur den Zwischenspeicher (Stand der letzten Aktualisierung); sie braucht `hosts.read`. Die Prüfung (6) nennt zentrale Aliase und braucht zusätzlich `policy.read`: Ein Konto mit `hosts.read`, aber ohne dieses Recht bekommt die anderen fünf Prüfungen und den Hinweis „Nicht geprüft: ob ein Eintrag einen zentralen Host-Alias trifft“ (kein Fehler, über die Aliase wird nichts übertragen). Die beiden Knoten eines Clusters werden **nie miteinander verglichen**; ein Cluster, dessen Knoten sich über einen Namen nicht einig sind, wird für diesen Namen auch nicht mit anderen Standorten verglichen (das zeigt der Cluster-Abgleich). Firewalls ohne gelesene Daten stehen unter der Karte als „nicht geprüft“. **Einschränkung:** Die Prüfung (6) kennt nur die **zentralen** Host-Aliase von OPNexus (aktiv, Typ *Host*, Inhalt mit Domain-Namen); Aliase, die direkt auf einer Firewall angelegt wurden, sieht sie nicht. Ob die Firewall Alias-Namen über ihr eigenes Unbound auflöst, ist ungeprüft. Nicht geprüft werden bewusst: Ziele außerhalb der angeschlossenen Netze (geroutete Netze sind normal) und ob ein Ziel antwortet (das wäre ein Scan).
- **Host-Aliase (1.44):** Die Karte *Host-Aliase* listet die zusätzlichen Namen der Host-Überschreibungen (Hostname, Domain, der Eintrag, auf den der Alias zeigt, Beschreibung, aktiviert) und legt sie an, ändert und löscht sie. Ein Alias gehört immer zu einer Host-Überschreibung: du wählst den Eintrag aus der Liste der Firewall, und ein Eintrag, den es nicht gibt, wird abgelehnt, bevor etwas geschrieben wird. Nach dem Anwenden fragt OPNexus den eigenen Unbound der Firewall nach dem Alias-Namen (wie bei einem A- oder AAAA-Eintrag: *Wirkt*, *Antwort weicht ab*, *Nicht geprüft*); die Prüfung dauert insgesamt höchstens 4 Sekunden (das Lesen des Eintrags und die Abfrage teilen sie sich) und ändert das Ergebnis der Änderung nie. Mit nur dem schmalen Recht „Edit Host and Domain Override“ werden die Alias-Aufrufe zuerst unter den schmalen Namen gesendet; dass dieses Recht sie in jeder OPNsense-Version abdeckt, ist nicht live geprüft (lehnt die Firewall ab, gib dem API-Benutzer „Services: Unbound“).
- **Zugriffslisten (ACL) (1.44):** Die Karte *Zugriffslisten (bearbeiten)* legt die Zugriffslisten von Unbound an, ändert und löscht sie: Name, Aktion (*allow*, *deny*, *refuse*, *allow snoop*, *deny non-local*, *refuse non-local*), Netze (CIDR, durch Komma getrennt, höchstens 200), Beschreibung, aktiviert. Eine falsche Liste kann Clients von der Namensauflösung abschneiden, deshalb rechnet die Vorschau zuerst aus, was Unbound für jedes direkt an der Firewall angeschlossene Netz antwortet: Es gewinnt das **spezifischste** Netz, und wo keine Liste passt, entscheidet die Standardaktion. Nimmt die Änderung einem Netz die Antwort oder mehr seiner Clients als vorher, zeigt die Vorschau das Risiko `dns_acl_cuts_networks` und nennt die Netze; es braucht die zusätzliche Bestätigung. Das gilt, wenn das Netz als Ganzes von *beantwortet* auf *gesperrt* wechselt (neue Standardaktion, eine Regel für das ganze Netz) und wenn die gesperrten Teile darin wachsen (ein weiteres gesperrtes Gerät, ein größerer Teil). Ein Netz, in dem schon ein Gerät gesperrt ist, wird also gemeldet, wenn es ganz abgeschnitten wird. Ist die Firewall **über einen Namen** eingetragen und würde die Adresse abgeschnitten, von der OPNexus fragt, kommt das Risiko `dns_acl_cuts_opnexus` dazu. Ein Netz, das vorher als Ganzes gesperrt war, wird nicht noch einmal gemeldet. Auch ein Netz, das nur zum Teil beantwortet wird, zählt: Erlaubt eine Liste einen Teil seiner Adressen (eine erlaubte Insel in einem gesperrten Netz), wird auch das Wegnehmen dieses Teils gemeldet, denn beurteilt wird nach den Adressen und nicht nach dem Netz als Ganzem. Schnittstellen ohne feste Adresse lassen sich nicht beurteilen (ein Hinweis nennt sie), überlappende Netze mit verschiedener Aktion geben einen Hinweis (die Reihenfolge der Listen entscheidet nicht), und lassen sich die Zugriffslisten nicht lesen, bittet die Vorschau um Bestätigung, statt zu raten. Die Standardaktion zählt nie für die Loopback-Netze (127.0.0.0/8 und ::1), aber eine Regel, die du hinzufügst und die sie sperrt, wird beurteilt; wie sich die eigene Auflösung der Firewall bei der Standardaktion *deny* verhält, ist nicht live geprüft. Nach dem Anwenden fragt OPNexus, ob Unbound noch läuft; wenn nicht, steht im Ergebnis *nicht bestätigt* mit `unbound_not_running` (Einstellungen und Zugriffslisten können Unbound am Start hindern). Listen wie die Netze dürfen weit länger als 255 Zeichen sein (bis 4000).
- **dnsmasq-Domain-Weiterleitungen und -Einstellungen (1.44):** Die Karte *dnsmasq-Domain-Weiterleitungen* verwaltet die Domain-Weiterleitungen von dnsmasq (Domain, Serveradresse, Port, Quelladresse, Beschreibung; das Feld das Feld *ipset* gibt es seit 1.46, siehe unten). Die Vorschau warnt, wenn das Ziel eine Adresse dieser Firewall auf Port 53 ist (dnsmasq würde sich selbst fragen) und wenn Namen aus Unbounds Einträgen unter die Domain fallen. Der Knopf *dnsmasq-Einstellungen ändern* bietet *Domain nötig*, *Private Rückwärtsabfragen*, *Reihenfolge der Server*, *DNSSEC*, *DHCP-Leases / statische Zuordnungen als Namen*, die Domain für DHCP-Namen und unter DHCP die Standard-Domain, *Maßgeblich* und *Vollständige Namen*. Die Schalter des Dienstes selbst (an/aus, Port, DNS-Port, Schnittstelle) werden absichtlich **nicht** angeboten: Sie sind der schnellste Weg zu einem DNS-Ausfall. Auf dem empfangenden Knoten eines HA-Paars mit dnsmasq im Sync zeigt die Vorschau einen Hinweis (es ist nicht geprüft, wie der Sync mit Einträgen umgeht, die als nicht synchronisiert markiert sind); das Anwenden von dnsmasq wird als kurze Pause seiner Antworten angekündigt.
- **Die Namensregel ist jetzt genau (1.44):** Die zusätzliche Bestätigung `hostname_dns` (die Firewall ist über einen Namen eingetragen, und ihr eigenes DNS könnte diesen Namen beantworten) wird nur noch verlangt, wenn die Änderung **diesen Namen** betrifft: eine Host-Überschreibung oder ein Alias mit diesem Namen (auch ein Platzhalter, dessen Domain ihn enthält, und eine Host-Überschreibung, die einen Alias mit diesem Namen **hat**: Ändern, Ausschalten oder Löschen der Überschreibung ändert, was der Alias beantwortet), eine Weiterleitung oder Domain-Weiterleitung, deren Domain ihn enthält, ein dnsmasq-Host mit diesem Namen. Eine Änderung an anderer Stelle im DNS fragt nicht mehr nach. Ein Name ohne Punkt (zum Beispiel `fw1`) passt allein über sein Host-Label, weil die Suchdomain der Firewall nicht bekannt ist. Bei dnsmasq gilt die Regel nur, wenn dnsmasq DNS auf Port 53 beantwortet (aus seinen Einstellungen gelesen; ein leerer Port ist der Standard 53; nicht lesbar zählt als ja). Änderungen, deren Wirkung auf einen Namen sich nicht an den Feldern erkennen lässt (Zugriffslisten, Einstellungen), verlangen auf einer per Namen eingetragenen Firewall die Bestätigung `hostname_dns_unclear`; ein Eintrag per Adresse fragt nie.
- **Unbound-Einstellungen (1.44):** Der Knopf *Unbound-Einstellungen ändern* öffnet die Einstellungen des Resolvers (ein Satz je Firewall; es gibt nur *ändern*, nichts wird angelegt oder gelöscht): DNSSEC, DHCP-Leases und statische Zuordnungen als Namen eintragen (und die Domain dafür), Identität und Version verbergen, Prefetch (auch der DNSKEY-Einträge), DNSSEC-Einträge entfernen, die privaten Bereiche (Rebind-Schutz), private Domains, Domains ohne DNSSEC, Protokollierung von Anfragen und Antworten, die Standardaktion für Clients ohne Zugriffsliste und der Schalter *Weiterleitung* (die System-Nameserver fragen). Die Schalter des Dienstes (an/aus, Port, Schnittstellen) werden **nicht** angeboten: Sie sind der schnellste Weg zu einem DNS-Ausfall. Die Vorschau nennt, was ein Schalter kaputt machen kann: Das Leeren der privaten Bereiche ist ein Risiko (`dns_rebind_off`: Antworten von außen, die eine Adresse in deinem Netz nennen, werden nicht mehr verworfen); DNSSEC einzuschalten warnt, dass die Upstream-Server die Signaturen durchreichen müssen (Namen scheitern sonst mit SERVFAIL), und ist ein **Risiko** mit Bestätigung, wenn jeder Name an einen Upstream geht (*Weiterleitung* ist an, oder eine Weiterleitung oder DNS-over-TLS-Zeile hat keine Domain; nicht lesbare Zeilen zählen als ja); einen Bereich zu den privaten Bereichen hinzuzufügen, der nicht privat ist (`0.0.0.0/0`, `::/0`, ein öffentliches Netz), ist ebenfalls ein Risiko (`dns_private_range_public`: Unbound würde jede Antwort verwerfen, die eine Adresse darin nennt); Domain-Felder nehmen nur gültige DNS-Namen (Labels bis 63 Zeichen, kein leeres Label, `*` nur als ganzes erstes Label); die Protokollierung von Anfragen oder Antworten einzuschalten warnt vor dem Datenschutz (OPNexus liest diese Protokolle nie); der Schalter *Weiterleitung* ist ein Risiko (die Auflösung hängt dann an den Nameservern, die die Firewall selbst bekommt); eine Domain zu den privaten Domains (`dns_rebind_exempt_domains`: der Rebind-Schutz gilt dafür nicht mehr) oder zu den Domains ohne DNSSEC (`dns_dnssec_exempt_domains`: ihre Antworten werden nicht mehr geprüft) hinzuzufügen und DNSSEC oder das Entfernen der DNSSEC-Einträge von an auf aus zu stellen (`dns_dnssec_weakened`) sind ebenfalls Risiken; das Eintragen statischer Zuordnungen sagt, dass neue Reservierungen erst nach dem Anwenden von Unbound auflösbar sind. Eine Änderung der Standardaktion läuft durch den Schutz der Zugriffslisten (siehe oben). Jede Änderung sagt, dass das Anwenden Unbound neu startet. Auf einer per Namen eingetragenen Firewall fragt jede Änderung der Einstellungen nach `hostname_dns_unclear`; auf dem empfangenden Knoten eines Unbound-Syncs wird die Änderung blockiert. Ob das Anwenden mit `unbound/service/reconfigure` für jedes dieser Felder genügt, ist nicht live geprüft.
- **Alle Einstellungen von Unbound und dnsmasq (1.46):** Die beiden Einstellungsdialoge bieten jetzt 56 der 60 Einstellungen von Unbound und 32 der 37 Einstellungen von dnsmasq an, unter den Überschriften *Allgemein* und *Erweitert* (bei dnsmasq auch *DHCP*); *Erweitert* ist zu Beginn eingeklappt und öffnet sich von selbst, wenn eine Vorbelegung oder eine Rücknahme ein Feld darin nennt. **Unbound, neu:** Statistik, DNS64 (mit Präfix) und *Nur-AAAA-Modus*, die eigenen A/AAAA-Einträge und IPv6-Link-Local-Adressen der Firewall nicht eintragen, TXT-Kommentare, den Cache bei jedem Neuladen leeren, erzwungenes SafeSearch, der *Typ der lokalen Zone* der Systemdomain, WPAD-Einträge; und unter *Erweitert* die Härtungsschalter (*unter NXDOMAIN*, *aggressives NSEC*, strikte QNAME-Minimierung), abgelaufene Antworten ausliefern (mit seinen vier Zeiten), erweiterte Statistik, die weiteren Protokollschalter, die Log-Stufe und die Log-Stufe der Prüfung, die Größen der beiden Caches, die TCP-Puffer, Anfragen pro Thread, der ausgehende Bereich, die Jostle- und Verwerf-Timeouts, die Cache-Zeiten (Minimum, Maximum, negatives Maximum, Host-Cache) und die Größe des Host-Caches sowie die *Schwelle für unerwünschte Antworten*. **dnsmasq, neu:** *DHCP bevorzugen*, *nicht an die DNS-Server des Systems weiterleiten*, Anfragen-Protokoll, die Schalter zur Hosts-Datei, strikte Schnittstellenbindung, die Zahl gleichzeitiger Anfragen, Cache-Größe, TTL lokaler Einträge, MAC-Adresse oder Subnetz des Clients an weitergeleitete Anfragen anhängen (und ein Subnetz entfernen), *keine Kennung*; und unter DHCP die *lokale Domain*, maximale Leases, die automatischen Firewall-Regeln, die Antwortverzögerung, Router-Advertisements, die Ping-Prüfung, *HA-Sync* und die beiden DHCP-Protokollschalter. **Weiterhin nicht angeboten, mit Absicht:** die Schalter der Dienste selbst: Unbound *aktiviert*, *Port*, *Netzwerk-Schnittstellen*, *ausgehende Schnittstellen*; dnsmasq *aktivieren*, *Port*, *DNS-Port*, *Schnittstelle* und *Schnittstelle [kein DHCP]*. Sie sind der schnellste Weg zu einem DNS-Ausfall und brauchen eine eigene Aussperr-Berechnung; eine Änderung, die einen davon nennt, wird abgelehnt (`NETWORK_FIELD_INVALID`), bevor etwas gelesen oder geschrieben wird, auch in einer Sammeländerung. **Was die Vorschau sagt:** Zahlen werden geprüft, bevor die Firewall gefragt wird (nur Ziffern, keine führende Null; eigene untere Grenzen von OPNexus, wo das Unbound-Handbuch eine braucht: *ausgehender Bereich* mindestens 1, *Anfragen pro Thread* mindestens 1, maximale Cache-Zeit mindestens 1; das Modell der Firewall gibt diesen Feldern keine Grenzen, diese Grenzen sind also die von OPNexus und strenger als die der Firewall); Größen sind Bytes oder eine Zahl mit `k`, `m` oder `g`. **Risiken** (zusätzliche Bestätigung): ein *Typ der lokalen Zone*, der verhindert, dass Namen der eigenen Domain nachgeschlagen werden (`dns_local_zone_restrictive`), DNS64 (`dns_dns64_on`) und Nur-AAAA-Modus mit DNS64 (`dns_noarecords_on`), WPAD (`dns_wpad_on`), die eigenen Einträge nicht eintragen (`dns_own_records_off`), strikte QNAME-Minimierung (`dns_qname_strict`), 0 TCP-Puffer (`dns_tcp_disabled`), ein sehr niedriger Grenzwert (`dns_capacity_low`), ein Cache ab 1 GiB (`dns_cache_memory_large`), eine Mindest-Cachezeit über einer Stunde (`dns_cache_min_ttl_high`); bei dnsmasq keine Weiterleitung an die Server des Systems (`dnsmasq_no_resolv`), strikte Bindung (`dnsmasq_strictbind`), keine automatischen DHCP-Firewall-Regeln (`dnsmasq_default_fw_rules_off`), Router-Advertisements (`dnsmasq_enable_ra`), Angaben zum Client nach oben senden (`dnsmasq_client_info_forwarded`), eine Antwortverzögerung ab 10 Sekunden und weniger als 20 Leases. **Blockiert:** eine Mindest-Cachezeit über dem Maximum (`dns_cache_ttl_inverted`), *DHCP-Optionen protokollieren* zusammen mit *ruhigem Protokoll* (`dnsmasq_log_exclusive`). **Warnungen:** abgelaufene Antworten ausliefern, den Cache leeren, SafeSearch, TXT-Kommentare, einen Härtungsschalter ausschalten, eine niedrige Schwelle für unerwünschte Antworten, *Nur-AAAA-Modus* ohne DNS64 (er ändert nichts), Log-Stufe 4 oder 5 und alles, was protokolliert (Datenschutz). Auf dem empfangenden Knoten eines Unbound-Syncs ist jede Änderung dieser Einstellungen wie bisher blockiert (`dns_ha_sync_target`); auf dem empfangenden Knoten eines dnsmasq-Syncs ist es ein Hinweis (`dhcp_ha_sync_target`), und wer *HA-Sync* einschaltet (Einstellungen, DHCP-Teil, oder an einem Bereich), erfährt, dass der Eintrag dann den OPNsense-Sync verlässt (`dnsmasq_nosync_dhcp`, `dnsmasq_nosync_range`), wenn die Firewall daran teilnimmt. Die Log-Stufe und die Log-Stufe der Prüfung sind Auswahlfelder, deren Schlüssel 0 bis 5 und 0 bis 2 sind: Die Firewall sendet sie als Liste, OPNexus liest sie nach der Position. Jede Änderung läuft durch Vorschau, Bestätigung, Freigabe, Audit und Rücknahme (die alten Werte werden zurückgesetzt).
- **Neue Felder von dnsmasq-Hosts, -Domain-Überschreibungen und -Bereichen (1.46):** Ein *Host* hat *CNAMEs* und *Aliase* (Namen durch Komma getrennt; die Vorschau bringt die Liste in eine einheitliche Form und lehnt `*`, einen Punkt am Ende, einen Namen doppelt und mehr als 100 Namen ab; ein CNAME, der der Name eines Host-Eintrags ist, wird blockiert, bevor die Firewall ihn ablehnt, `dnsmasq_cname_is_host`; Aliase an einem Host ohne Adresse warnen, `dnsmasq_aliases_need_ip`), ein *zu setzendes Tag* (eine Auswahl aus den Tags der Firewall) und einen *Kommentar*. Eine *Domain-Überschreibung* hat einen *Firewall-Alias* (*ipset*): Jede Adresse, die ein Client für die Domain auflöst, wird diesem Alias hinzugefügt (Warnung `dnsmasq_ipset_effect`; für die Domain `*` lehnt die Firewall es ab, und die Vorschau auch, `dnsmasq_ipset_wildcard`; ein Alias, den die Firewall nicht anbietet, weil es ihn nicht gibt oder er nicht vom Typ *Extern* ist, wird in der Vorschau ebenfalls blockiert, `dnsmasq_ipset_unknown_alias`). Ein *Bereich* hat ein *zu setzendes Tag* und den Schalter *HA-Sync* (*nicht synchronisieren*).
- **IPv6- und Router-Advertisement-Felder (RA) eines dnsmasq-Bereichs (1.46):** Der Bereichsdialog hat jetzt alle 18 Felder des Modells der Firewall. Neu: *Modus* (*static*: Es wird nur die Startadresse vergeben; gilt auch für IPv4-Bereiche) und, sobald die Startadresse einen Doppelpunkt enthält, der Abschnitt *IPv6* (*Präfix von Schnittstelle*, *Präfixlänge*) und der Abschnitt *Router Advertisements (RA)* (*RA-Modus*, und mit gewähltem Modus *RA-Priorität*, *RA-MTU*, *RA-Intervall* und *RA-Router-Lebensdauer*). Ein *Constructor-Bereich* ist eine Teiladresse wie `::1000` bis `::2000`, der dnsmasq das Präfix der gewählten Schnittstelle voranstellt; die Listenspalte *RA-Modus* zeigt, was ein Bereich sendet. Die Regeln der Firewall werden geprüft, bevor sie gefragt wird (ein 422 mit dem Feldnamen, bei einer Einzeländerung wie in einer Sammeländerung): ein Constructor nur für IPv6 mit Teiladressen als Start und Ende, eine Präfixlänge von 1 bis 64 (und genau 64 mit einem RA-Modus), ein RA-Modus braucht eine Schnittstelle, die Modi `slaac`, `ra-names` und `ra-stateless` lassen sich paarweise oder alle drei kombinieren und jeder andere Modus nur allein, `static` nimmt keine Endadresse und keine Subnetzmaske, und ein IPv4-Bereich ohne `static` braucht eine Endadresse. Die drei Zahlen haben eigene Grenzen von OPNexus, strenger als das Modell der Firewall (es gibt ihnen keine) und aus den RFCs genommen: MTU 1280 bis 65535, Intervall 4 bis 1800 Sekunden, Router-Lebensdauer 0 oder vom Intervall bis 9000 Sekunden (ein leeres Intervall zählt als 60 und eine leere Lebensdauer als 1200, so schreibt es die Firewall). **Blockiert:** ein neuer IPv6-Bereich, solange Kea DHCPv6 eingeschaltet ist (`dnsmasq_v6_with_kea6`): Beide wollen UDP-Port 547, und für IPv4 ist belegt, dass dnsmasq Kea dann ohne Socket lässt; für IPv6 wird das blockiert, bis es gemessen ist. **Risiken** (zusätzliche Bestätigung): eine Router-Lebensdauer von 0, mit der die IPv6-Clients diese Firewall als Standardrouter verwerfen (`dnsmasq_ra_router_lifetime_zero`); die Änderung des RA-Modus eines bestehenden Bereichs (`dnsmasq_ra_mode_change`); eine zweite RA-Quelle auf der Schnittstelle, ein eingeschalteter radvd-Eintrag (`dnsmasq_ra_with_radvd`) oder eine Schnittstelle, die einem delegierten Präfix folgt (`dnsmasq_ra_with_track6`); laufendes ISC DHCPv6 (`dnsmasq_v6_with_isc6`; ein gelisteter, aber gestoppter `dhcpd6` zählt nicht: OPNsense listet ihn für jede Schnittstelle, die einem delegierten Präfix folgt); Kea DHCPv6 oder ISC DHCPv6 nicht lesbar (`dnsmasq_v6_state_unknown`); ein Bereich, IPv4 oder IPv6, auf einer Schnittstelle, die nicht in der Schnittstellenliste der dnsmasq-Einstellungen steht (`dnsmasq_range_interface_not_listened`: dnsmasq lauscht dort nicht, der Bereich vergibt also nichts und sendet kein Router Advertisement; eine leere Liste heißt alle Schnittstellen, und die Liste lässt sich nur in OPNsense unter *Dienste › Dnsmasq DNS & DHCP › Allgemein* ändern). **Warnungen:** eine lange Lebensdauer auf einer Schnittstelle mit CARP-Adresse (`dnsmasq_ra_lifetime_ha`; bei einem Paar ist etwa das Dreifache des Intervalls besser), ein RA-Modus bei ausgeschalteten Router Advertisements in den dnsmasq-Einstellungen (`dnsmasq_ra_without_enable`), Router Advertisements, die ohne eigene DHCP-Option 23 beginnen, sodass die Clients die Firewall als DNS-Server nehmen (`dnsmasq_ra_rdnss_firewall`), radvd nicht lesbar (`dnsmasq_ra_radvd_unknown`), RA-Felder an einem IPv4-Bereich oder Parameter ohne Modus (`dnsmasq_ra_fields_ignored_v4`, `dnsmasq_ra_params_need_mode`: Die Firewall schreibt sie nur für IPv6 und nur mit einem Modus). Der **Aussperrschutz** kennt jetzt Constructor-Bereiche: Die echte Spanne ist die Teiladresse innerhalb jedes globalen Präfixes der gewählten Schnittstelle, eine IPv6-Adresse von OPNexus oder einer anderen registrierten Firewall darin verlangt also die übliche Bestätigung; hat die Schnittstelle kein lesbares Präfix und erreicht OPNexus die Firewall über IPv6, gilt die strenge Seite (`dhcp_opnexus_address_unknown`). Die IPv6- und RA-Felder laufen durch die übliche Vorschau, Bestätigung, Freigabe, Sammeländerung, Audit und Rücknahme; die beiden Listenfelder werden als Mengen verglichen, in welcher Reihenfolge die Firewall sie auch zurückgibt. Die DHCP-Prüfungen gelten weiterhin nur für IPv4.
- **Blocklisten-Richtlinien (1.44):** Die Karte *Blocklisten-Richtlinien* verwaltet die Richtlinien der Unbound-Blockliste (Art `dns_dnsbl`): aktiv, Beschreibung, Typ (die Kennungen der Listen, die die Firewall anbietet), *Blocklisten-Adressen (URLs)*, *Erlaubte Domains*, *Gesperrte Domains*, *Gesperrte Domains mit allen Subdomains*, *Client-Netze*, die Antwortadresse, NXDOMAIN und die Cache-Zeit. Die Listenfelder sind Text mit Komma als Trenner: keine Zeilenumbrüche, höchstens 200 Einträge je Feld, kein Eintrag doppelt; eine Adresse muss eine `http://`- oder `https://`-Adresse mit gültigem Host und Port sein (eine Anmeldung vor dem Host ist für eine private Liste erlaubt), die Domains müssen gültige DNS-Namen sein. Leere *Client-Netze* heißen **alle Clients** (die Vorschau sagt das). **Die Adressen bleiben geheim:** Eine Adresse kann ein Token enthalten, deshalb zeigt OPNexus sie nie in der Vorschau, im Audit-Protokoll, in einer Fehlermeldung (die gesendeten und die gespeicherten Adressen werden aus Texten der Firewall entfernt, auch in der maskierten Form `https:\/\/`), in einer Freigabe oder im Protokoll; dort siehst du nur die Anzahl der Einträge und die Hostnamen, und die Tabelle der Richtlinien zeigt nur Zahlen. Auch der Sicherungsvergleich blendet die Adressen aus (nach ihrem Ort in der Konfiguration). Enthalten sind sie in der gespeicherten Konfiguration selbst, wie in jeder OPNsense-Konfigurationsdatei (der Download braucht das Recht `backups.download`, wird protokolliert und ist dem KI-Assistenten verwehrt), und in der verschlüsselten Vollsicherung. Die Wiederherstellungs-Vorschau und der Änderungsbericht zeigen keinen Listeninhalt. Beim Bearbeiten einer Richtlinie liest der Dialog die Adressen für dich von der Firewall, dafür brauchst du das Recht, Änderungen vorzubereiten (`hosts.prepare`); der KI-Assistent kann sie nicht lesen. Das Anwenden lädt die Listen **aller** aktiven Richtlinien herunter (Warnung `dns_dnsbl_download`, bis zu 5 Minuten, Unbound kann dabei kurz aussetzen). OPNexus speichert die Änderung zuerst (Sicherung, Schreiben, Audit) und wendet sie dann unter einer Sperre nur dieser Firewall an: Änderungen anderer Firewalls und Rücknahmen werden nicht aufgehalten, eine zweite Änderung derselben Firewall (auch im Stapel) wird in dieser Zeit mit dem Hinweis abgelehnt, dass eine Änderung läuft. Zwei Warnungen zeigen schwache Listen-Adressen an: `dns_dnsbl_plain_http` (eine `http://`-Adresse, die Liste kann unterwegs verändert werden) und `dns_dnsbl_private_list_host` (ein Listen-Host auf einer Loopback- oder privaten Adresse). Namen aus einem Teil wie `com` oder `lan` werden als gesperrte oder erlaubte Domain und als Platzhalter abgelehnt; darum sagt das Ergebnis *angewendet, Listen angefordert* (`applied_loading`) und nicht *angewendet und geprüft*: OPNexus hat die Konfiguration zurückgelesen, weiß aber nicht, ob der Download fertig ist, ob er geklappt hat oder was die Listen enthalten. **Ein gescheiterter Download wird nicht gemeldet:** Live auf OPNsense 26.7.10 antwortet `unbound/service/dnsbl` nach dem Zeitlimit des Downloads (rund 30 Sekunden je nicht erreichbarer Adresse) mit HTTP 200 `{"status": "OK"}`, genau wie bei Erfolg; nur das Protokoll der Firewall sagt „unable to download blocklist“. Werden Namen nicht gesperrt, schau ins Protokoll und führe den Blocklisten-Test aus. Außerdem lädt Unbound seine Liste höchstens einmal pro Minute, wenn ein Name angefragt wird, und fasst Antworten, die schon im Cache liegen, nicht an: Ein Name, der kurz vorher aufgelöst wurde, wird bis zum Ablauf seiner Lebensdauer weiter aus dem Cache beantwortet. Das Risiko `dns_dnsbl_hits_known_name` verlangt die zusätzliche Bestätigung, wenn die Richtlinie, wie sie nach der Änderung ist, einen Namen sperrt, den die Firewall braucht (den Namen, unter dem OPNexus die Firewall erreicht, eine Host-Überschreibung oder einen Alias-Namen davon, eine Weiterleitungs- oder DNS-over-TLS-Domain, den eigenen Host- und Domainnamen der Firewall, die Hosts der Listen-Adressen und `localhost`, wenn kein Client-Netz gesetzt ist; durch eine gesperrte Domain oder einen Platzhalter), den sie vorher nicht sperrte **oder** für weniger Clients sperrte (ein weiterer Geltungsbereich ist ein neuer Schnitt, „schon gesperrt“ verdeckt ihn nicht); `dns_dnsbl_names_unknown` fragt, wenn die Host-Überschreibungen nicht lesbar sind (nicht lesbar zählt als Risiko). Nach dem Anwenden muss Unbound laufen (OPNexus wartet kurz darauf, dass er nach dem Download zurückkommt), und ein **Blocklisten-Test** fragt die Firewall, ob der erste eigene gesperrte Name jetzt gesperrt ist; *Noch nicht gesperrt* kann einfach heißen, dass die Listen noch laden, und die Prüfung entfällt bei einer Richtlinie, die ausgeschaltet, auf Client-Netze beschränkt oder ohne eigene Einträge ist. Die Änderung lässt sich nicht mit einem Klick rückgängig machen (die Listen werden nicht aufbewahrt). Auf dem empfangenden Knoten eines Unbound-Syncs wird die Änderung blockiert. Dauer live: rund 6 bis 9 Sekunden ohne Listenadressen, rund 30 Sekunden mehr je nicht erreichbarer Adresse.
- **Blocklisten-Katalog (1.47 B-7):** Im Dialog einer Blocklisten-Richtlinie öffnet der Knopf *Aus Katalog hinzufügen* unter dem Feld *Blocklisten-Adressen (URLs)* eine Auswahl bekannter DNS-Blocklisten (die HaGeZi-Familie von Light bis Ultimate und die Bedrohungs-Feeds, StevenBlack Unified Hosts und Phishing Army). Hake eine oder mehrere an (eine Suche über Name und Beschreibung hilft) und wähle *n Listen hinzufügen*: Die Adressen werden ins Feld geschrieben, als hättest du sie eingetippt; Listen, die die Richtlinie schon enthält, stehen als gewählt da und lassen sich nicht noch einmal anhaken. Jeder Eintrag nennt die **Lizenz der Liste** (Name und Link zum Text) und einen Link zum Projekt; Phishing Army trägt den Hinweis *Lizenz prüfen*, weil der Herausgeber nur nicht-kommerzielle Nutzung erlaubt. **OPNexus lädt, speichert und gibt nie eine Liste weiter:** Der Katalog ist eine feste Tabelle im Programm (braucht das Recht zum Lesen der Hosts, keine Firewall wird gefragt) mit Adresse, kurzem Text auf Englisch und Deutsch, Lizenzname und zwei Links. Er gehört nicht zur Konfiguration (wird nicht exportiert und steht nicht in der Konfiguration als Code), und keine seiner Adressen trägt ein Token. Eine gewählte Adresse durchläuft genau die Prüfungen einer getippten (Adressprüfung, keine Doppelten, höchstens 200 Einträge, Vorschau, Risiken, Freigabe); der Katalog ist nur eine Auswahlhilfe. Adressen, die du selbst eintippst, verhalten sich wie bisher. Der Katalog gibt wieder, was die Herausgeber angeben, und ist keine Rechtsberatung: Die Lizenz einer Liste ist die des Herausgebers, prüfe sie für deinen Einsatz (Firma, Kunden).
- **In OPNexus beheben (1.44):** Die Sicherheitslage bietet den Link *In OPNexus beheben* für die vier Befunde, die Unbound-Einstellungen sind (*DNSSEC an*, *Identität verborgen*, *Rebind-Schutz*, *Anfragen nicht protokolliert*), wenn deine Rolle Änderungen vorbereiten darf. Er öffnet *Netzwerk › DNS › Einstellungen* dieser Firewall mit bereits ausgefülltem Änderungsdialog (DNSSEC an; Identität und Version verborgen; die üblichen privaten Bereiche; Protokollierung von Anfragen und Antworten aus). Es wird erst geschrieben, wenn du bestätigst; der Dialog zeigt Vorschau und Risiken wie bei jeder anderen Änderung.

### Wer nutzt diese Firewall als DNS? (1.46)

Die Karte **Wer nutzt diese Firewall als DNS?** unter *Netzwerk › DNS › Einstellungen* beantwortet eine Frage, die man **vor** dem Abschalten von Unbound oder dnsmasq, dem Verschieben auf einen anderen Port oder dem Beschränken auf einzelne Schnittstellen stellen sollte: Wer merkt es? Sie **liest nur**; auf der Firewall wird nichts geändert, nichts gespeichert (das Ergebnis liegt 30 Sekunden im Server). Die Rechnung läuft, wenn Sie **Berechnen** drücken, nicht beim Öffnen der Seite, weil sie rund dreißig Dinge von der Firewall liest.

Was die Karte zeigt:

- **Je Netz (Schnittstelle):** die Adressen (fest, dynamisch, virtuell), welcher Dienst dort auf Port 53 DNS beantwortet (Unbound, dnsmasq oder keiner) und was die DHCP- und Router-Advertisement-Dienste dieser Firewall den Clients **als DNS-Server nennen**: dnsmasq (IPv4 und IPv6), Kea DHCPv4 und DHCPv6, ISC DHCP, Router Advertisements (radvd). Zu jedem Eintrag steht, ob das diese Firewall ist, eine andere Firewall, der System-DNS, nichts oder nicht bekannt. Ein Netz, in dem diese Firewall genannt wird, aber nichts auf Port 53 antwortet, ist rot markiert und wird in der Zusammenfassung gezählt; das sind die Netze, die die Namensauflösung verlieren würden.
- **Die beiden Dienste:** Unbound (an oder aus, Port, Schnittstellen, auf denen er lauscht, Schnittstellen, von denen aus er nach oben fragt) und dnsmasq (an oder aus, Port, die Schnittstellen, die Schnittstellen ohne DHCP). Der *DNS-Port* von dnsmasq wird **nur angezeigt**: OPNsense errechnet ihn aus dem Port (leer heißt 53, `0` heißt kein DNS); er ist kein Schalter.
- **Weiterleitungen auf die Firewall selbst:** eine Weiterleitung von Unbound auf `127.0.0.1` oder eine andere eigene Adresse (ebenso bei den Domain-Überschreibungen von dnsmasq) und ob der Dienst hinter dieser Adresse und diesem Port an ist.
- **Andere Firewalls:** verwaltete Firewalls, deren zwischengespeicherte DNS-Weiterleitungen auf eine Adresse dieser Firewall zeigen (der HA-Partner ist markiert), und ob diese Firewall auf der Adresse antwortet. Firewalls, die OPNexus nicht lesen konnte, werden nur gezählt.
- **Diese Firewall selbst:** die DNS-Server des Systems (aus der neuesten gespeicherten Sicherung) und ob die Firewall zuerst ihren eigenen Resolver fragt.
- **Wie OPNexus sie erreicht:** per Name oder per Adresse; bei einem Namen, ob der eigene Resolver dieser Firewall den Namen kennt; und aus welchem Netz OPNexus kommt und ob dieses Netz diese Firewall als DNS genannt bekommt.
- **Was nicht gelesen werden konnte**, wird mit Namen aufgelistet, damit eine Lücke im Bild sichtbar ist.

**Was die Karte nicht sieht.** Die Karte sagt das oben und nicht im Kleingedruckten: Sie ist **keine Garantie**. Sie sieht nicht (1) Clients in anderen Netzen, die diese Firewall über einen Router erreichen und als DNS nutzen, (2) Geräte mit einem von Hand eingetragenen DNS-Server, (3) DNS-Server, die VPN-Clients mitgegeben werden (OpenVPN, IPsec, WireGuard), (4) Firewalls und andere Server, die OPNexus nicht verwaltet, (5) ISC DHCPv6 und die DNS-Option von Kea DHCPv6, (6) virtuelle IPs, die auf „nicht binden“ stehen, (7) den Resolver des OPNexus-Servers selbst und (8) ob ein Dienst gerade wirklich läuft: Die Karte liest die Konfiguration, und der Test unten fragt die Firewall. „Niemand nutzt sie“ heißt in der Karte also „niemand, den OPNexus sieht“.

**Der Test, ob die Firewall antwortet** (Knopf *DNS-Erreichbarkeit prüfen*, braucht das Recht, Änderungen vorzubereiten, `hosts.prepare`): Die Firewall fragt **ihren eigenen DNS** auf Port 53 nach **einem ihrer eigenen Namen**, auf der Loopback-Adresse und auf bis zu drei ihrer Schnittstellenadressen (zuerst die Netze, in denen die Firewall als DNS genannt wird), nacheinander mit höchstens 10 Sekunden je Frage und 45 Sekunden insgesamt. Gezeigt wird je Adresse, ob geantwortet wurde, ob die Antwort einen Eintrag enthält, und die Zeit. Der Name ist der eigene `hostname.domain` der Firewall aus ihrer neuesten gespeicherten Sicherung, sonst die erste aktive A- oder AAAA-Host-Überschreibung; **ohne einen solchen Namen wird nichts gefragt**, und die Karte sagt das. **Es wird nie ein öffentlicher Name gefragt und nichts an Dritte geschickt.** Der Test kann nur belegen, dass auf Port 53 dieser Adresse etwas antwortet; er belegt nicht, dass ein Client-Netz sie erreicht (eine Firewall-Regel kann sie noch sperren). Er nutzt die DNS-Abfrage der Firewall (Recht *Interfaces: Diagnostics: DNS Lookup*, siehe [API-Rechte](API-RECHTE.md)); fehlt es, steht der Test auf „nicht geprüft“. Der Knopf lässt sich je Firewall und Konto alle 10 Sekunden drücken; jeder Druck schreibt einen Eintrag ins Audit-Log (*Diagnose: DNS-Erreichbarkeit*).

### DHCP (dnsmasq und Kea)

**Netzwerk › DHCP** zeigt, was der DHCP-Dienst der Firewall enthält. Welche Teile es gibt, hängt vom DHCP-Dienst ab, den die Firewall betreibt. Die Seite hat vier **Unterseiten** (eine Reihe von Links unter dem Titel; jede hat eine eigene Adresse): *Übersicht* (die Standardseite: *Prüfungen*, *Umstieg von ISC*, *Bereichsauslastung*, *Leases*), *Zuweisungen* (die dnsmasq-Hosts und -Bereiche, die Kea-Subnetze und -Reservierungen, die ISC-Konfiguration und der CSV-Export und -Import; `/network/dhcp/assignments`), *Dienst* (die Kea-Einstellungen, die DHCP-Optionen und der Netzwerk-Boot, das Relay, der Kea Control Agent und der DDNS-Agent und *Weitere Dienste*; `/network/dhcp/service`) und *Hochverfügbarkeit* (die Kea-HA-Karte mit dem Zustand des Paars und die Liste der Kea-HA-Partner; `/network/dhcp/ha`. Ohne Kea sagt die Seite nur, dass die Hochverfügbarkeit Kea braucht). Die Leiste *Aktiver DHCP-Dienst* bleibt auf jeder Unterseite oben. *Migration* ist eine eigene Seite und nicht Teil der Reihe. Der Knopf *Zeigen* einer Prüfung führt zur Zeile, die sie nennt, auf der richtigen Unterseite: er geht dorthin, scrollt zur Zeile, markiert sie vier Sekunden lang und setzt den Tastaturfokus darauf; die Zurück-Taste des Browsers führt zur Übersicht zurück. Die Schnellsuche findet die Unterseiten mit ihren eigenen Wörtern (*Relay*, *Reservierung*, *Hochverfügbarkeit*).

- **dnsmasq:** *Hosts* (statisches DHCP und DNS: Host, Domain, IP-Adresse(n), MAC-Adresse(n), Client-ID, Lease-Dauer, *Lokal*, *Ignorieren*, Beschreibung) und
  *Bereiche* (Schnittstelle, Start- und Endadresse, Subnetzmaske, Lease-Dauer, Domain).
- **Kea:** *Subnetze* (Subnetz, Adresspool wie `192.168.1.100-192.168.1.200`, Lease-Gültigkeit, Next Server für TFTP und die Optionen Gateway, DNS-Server,
  Domain-Name, NTP-Server) und *Reservierungen* (Subnetz, IP-Adresse, MAC-Adresse, Client-ID, Hostname, Next Server).
- Der DDNS-Schlüssel von Kea wird nie gelesen oder angezeigt.
- **Prüfung vor der Vorschau (Kea):** OPNexus lehnt offensichtlich falsche Eingaben ab, bevor es die Firewall fragt, mit dem Namen des Feldes statt eines
  allgemeinen Fehlers: Eine Reservierung braucht **entweder** eine MAC-Adresse **oder** eine Client-ID (nicht beides, nicht keins), ihre IP-Adresse muss im
  Subnetz der Reservierung liegen, und jeder Adresspool eines Subnetzes (Bereich von-bis oder CIDR, mehrere durch Komma oder Zeilenumbruch getrennt) muss
  vollständig im Subnetz liegen; die letzte Adresse des Subnetzes zählt dazu. Beim Bearbeiten prüft OPNexus nur, was du änderst: Eine Beschreibung lässt sich
  also auch an einer älteren, schon fehlerhaften Reservierung ändern. Beim Löschen gibt es keine Prüfung. Ist das Subnetz unbekannt oder ein Wert keine
  Adresse, entscheidet die Firewall.
- **Neustart-Hinweis:** Die Vorschau jeder DHCP-Änderung (Hosts, Bereiche, Subnetze, Reservierungen, auch beim Ändern und Löschen) sagt, dass das Anwenden den
  DHCP-Dienst neu startet; Geräte ohne gültige Lease warten dann wenige Sekunden. Bei dnsmasq werden dabei auch DNS und der Paketfilter neu geladen. Das ist ein Hinweis,
  keine zusätzliche Bestätigung.
- **HA-Paare:** Gehört zur Konfigurationssynchronisation eines Paares (*System ▸ Hochverfügbarkeit ▸ Einstellungen*) **Dnsmasq DNS/DHCP** (`dnsforwarder`) oder **Kea DHCP**
  (`kea`), kann eine DHCP-Änderung auf dem **empfangenden** Knoten bei der nächsten Synchronisation überschrieben werden; nimm sie deshalb auf der Sync-Quelle vor. Bei
  **dnsmasq** zeigt die Vorschau einen Hinweis („Diese Firewall bekommt die …-Einstellungen per HA-Synchronisation von …“) und sperrt nicht, weil nicht geprüft ist, wie die
  Synchronisation Einträge mit `nosync` behandelt. Bei **Kea** **sperrt** die Vorschau die Änderung und nennt die Quelle: Kea kennt kein „nicht synchronisieren“, der ganze
  Kea-Bereich wird von der Quelle kopiert. Kann OPNexus die HA-Einstellungen eines Partners nicht lesen, erscheint bei dnsmasq kein Hinweis; bei Kea warnt die Vorschau, dass
  unbekannt ist, ob Kea auf diese Firewall synchronisiert wird. Ohne Cluster-Namen erkennt OPNexus kein Paar und zeigt ebenfalls keinen. OPNexus löst die Synchronisation nicht von selbst aus (außer mit der Einstellung *Nach Änderungen automatisch zum Partner abgleichen*, seit 1.46, standardmäßig aus); seit 1.45 hat die Karte *Kea-Hochverfügbarkeit* einen Knopf dafür, seit 1.46 gibt es ihn auch für Unbound und Dnsmasq (siehe *Konfiguration jetzt zum Partner kopieren* und *Jetzt mit dem Partner abgleichen* weiter unten).
- **Kea: „Optionen automatisch sammeln“:** Ist die Option an einem Subnetz eingeschaltet, setzt die Firewall Gateway, DNS-Server und NTP-Server bei jedem
  Speichern der Kea-Einstellungen auf ihre eigene Adresse in diesem Netz zurück (der Domain-Name bleibt, wie er ist). Bei neuen Subnetzen ist die Option in
  OPNsense 26.7 eingeschaltet, wenn du nichts anderes angibst. OPNexus sperrt die drei Felder im Formular, solange die Option an ist, und sendet dafür nichts.
  Gibst du über die Schnittstelle trotzdem Werte mit, auch bei einem neuen Subnetz ohne Angabe zur Option, blockiert die Vorschau mit dem Grund. Bei jeder
  Änderung an einem solchen Subnetz sagt ein Hinweis, dass die Firewall die Werte selbst setzt. Schaltest du die Option in derselben Änderung aus, kannst du
  die Werte setzen.
- **Aktiver DHCP-Dienst:** Oben auf der Seite steht, welcher Dienst Adressen vergibt. dnsmasq gilt als aktiv, wenn er eingeschaltet ist und mindestens einen Bereich hat, Kea,
  wenn er eingeschaltet ist. Der ISC-DHCP-Server (Plugin `os-isc-dhcp`) gilt als vorhanden, wenn das Plugin auf die Lease-Abfrage antwortet, und als aktiv, wenn der Dienst `dhcpd` läuft;
  OPNexus liest ihn nur, die Einstellungen von ISC lassen sich nicht über die API verwalten. Die Abschnitte eines abgeschalteten Dienstes bleiben sichtbar und tragen den Hinweis
  „Dienst aus: diese Einträge wirken nicht“. Lässt sich ein Teil nicht lesen (zum Beispiel fehlt dem API-Benutzer ein Recht), steht dort „Teilweise nicht lesbar“, und OPNexus
  urteilt über diesen Dienst nicht. Das Ergebnis wird je Firewall fünf Minuten zwischengespeichert, ein unvollständiges nur eine Minute.
- **Prüfungen:** Die Karte *Prüfungen* oben auf der Seite führt aus, was OPNsense selbst nicht prüft, über alles, was für dnsmasq, Kea und ISC eingerichtet ist, und liest nicht mehr als die Konfiguration (Leases nur, wenn du `hosts.leases` hast, siehe unten). Jede Prüfung ist ein *Fehler* (die Einstellung kann so nicht funktionieren), eine *Warnung* (wahrscheinlich ein Versehen) oder ein *Hinweis* (nichts zu tun). Gefunden wird: ein Bereich oder Kea-Subnetz außerhalb des Netzes seines Interfaces (Warnung); ein Kea-Pool außerhalb seines Subnetzes (Fehler); zwei Bereiche oder Pools, die sich überlappen, auch über Dienste hinweg (Fehler); eine dnsmasq- oder ISC-Reservierung außerhalb jedes Netzes der Firewall (Warnung); dieselbe MAC-Adresse zweimal in einem Netz (Fehler; dieselbe Adresse in zwei Netzen ist ein Gerät in zwei Netzen und wird nicht gemeldet); dieselbe Adresse zweimal reserviert (Fehler); eine Reservierung oder ein Bereich, der eine Adresse oder virtuelle IP der Firewall selbst enthält (Fehler); Kea und dnsmasq beide eingeschaltet oder ISC neben Kea oder dnsmasq (Fehler: alle brauchen den UDP-Port 67, auf einer Firewall kann also nur einer laufen; siehe *Ein DHCP-Dienst pro Firewall* unten); eine Reservierung, deren Adresse schon an ein Gerät mit anderer MAC-Adresse vergeben ist (Warnung, braucht `hosts.leases`); und nur als Hinweis ein Gerät mit Reservierung, das eine Lease für eine andere Adresse desselben Netzes hält (nach dem Anlegen der Reservierung eine Weile normal: das Gerät behält seine Adresse bis zur nächsten Erneuerung; braucht `hosts.leases`), Reservierungen im dynamischen Bereich (viele Installationen machen das absichtlich, deshalb ist es nie mehr als ein Hinweis), Reservierungen ohne Adresse, Einträge eines abgeschalteten Dienstes und Kea-Subnetze, die Optionen automatisch sammeln. Einträge eines abgeschalteten Dienstes werden einmal genannt und nicht geprüft. Geprüft wird nur IPv4. Eine Prüfung, deren Daten nicht gelesen werden konnten (ein Abschnitt, den der API-Benutzer nicht lesen darf, oder die ISC-Konfiguration innerhalb ihrer 15 Sekunden Pause), steht auf *offen* mit dem Grund, statt zu bestehen. Jeder Eintrag hat *Anzeigen*, das zu seiner Zeile scrollt. Ein Befund nennt das Objekt (Adresse, Bereich, Interface) und nie eine MAC-Adresse, einen Namen oder eine Lease; bei ISC-Zuordnungen nennt er nur das Interface, solange du `hosts.leases` nicht hast. Ohne dieses Recht bleibt die Lease-Prüfung offen, und für dich wird keine Lease gelesen. Die Karte liest die Konfiguration neu, wenn die Seite es tut, und die Leases höchstens alle zehn Sekunden.
- **Leases (Recht `hosts.leases`):** Die Karte *Leases* oben auf der Seite listet die Leases jedes DHCP-Dienstes, der installiert und eingeschaltet ist (dnsmasq, Kea, ISC): Schnittstelle, Adresse, MAC-Adresse, Hersteller, Name, Ablauf, Art (dynamisch oder statisch) und bei ISC, ob das Gerät online ist. ISC liefert seine eingerichteten statischen Zuordnungen in derselben Tabelle (Art *statisch*, ohne Ablauf): Sie werden gezeigt, sind aber keine Leases und zählen darum nicht in der Auslastung der Bereiche und in der Metrik der aktiven Leases; eine Zuordnung ohne Adresse wird gar nicht gezeigt (und nicht als unlesbare Zeile gemeldet). Du filterst nach Schnittstelle, Art oder Freitext; der Filter arbeitet in deinem Browser, es wird also kein Name irgendwohin gesendet. Von Kea werden nur die aktiven Leases (Zustand 0) aufgelistet. Es werden höchstens 2.000 Leases angezeigt, und die Seite sagt, wenn es mehr gibt. OPNexus liest die Leases einer Firewall je Konto höchstens alle 10 Sekunden und für alle Konten zusammen höchstens alle 4 Sekunden; wer früher fragt, erfährt, wie viele Sekunden er warten muss. Ein Konto, das oft fragt, sperrt so nicht alle anderen für die ganze Zeit aus. Ein Dienst, der sich nicht lesen lässt (zum Beispiel fehlt dem API-Benutzer sein Leserecht), wird genannt, die anderen erscheinen trotzdem. OPNexus kann keine Leases löschen.
- **ISC DHCP (nur lesbar):** Ist das ISC-Plugin installiert, zeigt der Abschnitt *ISC DHCP (nur lesbar)* am Ende der Seite je Schnittstelle den Bereich, die Lease-Zeiten, die Domain, das Gateway, die DNS-Server und die statischen Zuordnungen. Sie stammen aus der Konfigurationssicherung (config.xml) der Firewall, der API-Benutzer braucht also das Recht, Sicherungen herunterzuladen; OPNexus liest nur den DHCP-Abschnitt, behält nichts auf der Platte und lädt die Datei je Firewall höchstens alle 15 Sekunden herunter (je Konto; für alle zusammen höchstens alle 5 Sekunden). Innerhalb dieser Zeit antworten Übersicht und Prüfungen der Seite aus derselben ausgewerteten Kopie im Arbeitsspeicher, die Seite lädt die Datei also nur einmal; erst ein fehlgeschlagener Download zeigt bei einem zweiten Aufruf in dieser Zeit den Hinweis „gedrosselt“. Zusätzliche Pools werden nicht angezeigt. Die statischen Zuordnungen (MAC-Adressen, Namen) sehen nur Konten mit `hosts.leases`; alle anderen sehen die Bereiche. Das Plugin zeigt einen Hinweis auf das Ende für OPNsense 27.7.
- **Kea-Hochverfügbarkeit (lesen und prüfen):** Ist Kea installiert, zeigt die Karte *Kea-Hochverfügbarkeit* (auf *Netzwerk › DHCP › Hochverfügbarkeit*), ob HA eingeschaltet ist, den Namen, den dieser Knoten im Paar benutzt (das Feld *This server name* oder, wenn es leer ist, der Hostname der Firewall), und die Peers mit Rolle sowie Host und Port ihrer URL. Von der URL werden nur Host und Port gezeigt; alles andere darin verlässt den Server nicht. OPNsense bietet **keinen Aufruf für den laufenden Zustand** eines Kea-Paars. Dieser Punkt handelt davon, was eingestellt ist, und von den Prüfungen, ob es zusammenpasst; der Zustand kommt aus dem Kea-Log (*Zustand des Kea-Paars*, weiter unten), und das Ändern steht unter *Kea-Hochverfügbarkeit ändern*. Prüfungen dieses Knotens (nur bei eingeschalteter HA): *Nur ein Peer*, *Rollen passen nicht* (nötig sind genau ein primary und ein standby), *Eigener Name ist kein Peer-Name*, *HA an, Kea aus* und seit 1.45 *Eine Peer-URL nutzt den Port des Control Agents* (eine Warnung und kein Fehler: Der Port einer Peer-URL ist der Port, auf dem der Kea Control Agent lauscht; im Labor lief HA mit dem Agent nur auf 127.0.0.1). Über die Knoten eines Clusters (Zeile *Kea-Hochverfügbarkeit über die Knoten* unter *Netzwerk › Abgleich*, Route `GET /api/clusters/{cluster}/dhcp/ha`): *Beide Knoten haben denselben Namen* (ein leerer Name fällt auf den Hostnamen zurück, und mit dem Konfigurations-Sync haben beide Knoten leicht denselben), *Peer-Listen weichen ab* (nur zwischen Knoten mit eingeschalteter HA; ist sie auf einem Knoten aus, steht die Prüfung auf *offen*, den Unterschied meldet *HA nur auf einem Knoten*), *HA nur auf einem Knoten*, *Peer-Adresse ist kein Knoten* (verglichen mit den Interface-Adressen der Knoten wie beim HA-Sync-Ziel; ein Hostname in der URL lässt sich nicht vergleichen und bleibt offen), *Leases weichen stark ab* (nur ein Hinweis; bleibt offen, bis der Abtaster der Pool-Auslastung Lease-Zahlen liefert), *Kea ist nicht im Konfigurations-Sync* (die Peer-Listen weichen ab und *Kea DHCP* ist im HA-Sync nicht angehakt) und seit 1.45 *Control Agent nicht auf Loopback* (eine Warnung, nur solange Kea im Konfigurations-Sync ist: Die Adresse des Control Agents wird zum Partner kopiert, wo sie nicht zur Firewall gehört; der HA-Verkehr läuft über die Peer-URL, 127.0.0.1 genügt also) und *Kea läuft auf einem Knoten nicht* (ein Fehler: HA ist an, aber Kea ist auf einem Knoten angehalten oder ausgeschaltet, der Primary bleibt dann im Wartezustand und beantwortet kein DHCP). Der Text zu *Beide Knoten haben denselben Namen* nennt Ursache und Abhilfe. Eine Prüfung, die sich nicht entscheiden lässt, steht mit dem Grund auf *offen*. Weichen Peer-Liste oder HA-Schalter zwischen den Knoten ab, zeigen es *Netzwerk › Abgleich* und der Alarm *Netzwerkabweichung im Cluster* als Objekt *Kea-HA / peers*; gehört Kea zum HA-Sync, gilt der Unterschied auf dem Empfänger wie bei jedem Kea-Objekt als *wartet auf den Sync*. Eine Peer-URL mit `@` (Benutzerangabe) gilt als unbrauchbar und wird nicht angezeigt. Die Seite *DHCP* liest die HA-Einstellungen einer Firewall höchstens alle 15 Sekunden neu, der Clustervergleich immer frisch; sind alle Knoten ohne HA, liest er weder Adressen noch Sync. Der API-Benutzer braucht das Kea-Leserecht (dasselbe wie für die Subnetze) und für die Sync-Prüfung *System: High Availability*. Die neuen Prüfungen lesen zusätzlich `kea/ctrl_agent/get` und `kea/service/status`; angenommen wird dafür ein Kea-Leserecht („Services: DHCP: Kea(v4)“; der Control Agent hat womöglich ein eigenes Recht: nicht live geprüft). Fehlt es, stehen die Prüfungen, die sie brauchen, auf *offen*.
- **Kea-Hochverfügbarkeit ändern (seit 1.45; nur Kea, nur Hot-Standby):** Die Karte *Kea-Einstellungen* hat die Zeile *Hochverfügbarkeit*, und ihr Dialog *Ändern* enthält die drei HA-Felder: *Hochverfügbarkeit an*, *Name dieses Knotens* und *Unbeantwortete Clients bis zur Übernahme* (0 bis 65535, Vorgabe 2); in der API sind es die Felder `enabled`, `this_server_name` und `max_unacked_clients` der Gruppe `ha`. Die Partner (Peers) sind eine eigene Liste auf derselben Unterseite, *Kea-HA-Partner (Peer)* (Name, Rolle *primary* oder *standby* und die URL mit Adresse und Port, auf dem der HA-Listener des Partners antwortet, zum Beispiel `http://192.0.2.2:8001/`). Beides läuft durch den üblichen Änderungsdialog: Vorschau, Bestätigungen, Freigabepflicht, eine Sicherung vor dem ersten Schreiben, Audit-Eintrag und *Rückgängig machen*. OPNsense prüft die HA-Felder nicht gegeneinander: Eine falsche Peer-Liste oder ein falscher Name wird gespeichert und angewendet, und Kea wartet dann auf einen Partner, der nie kommt, oder startet gar nicht, obwohl `kea/service/reconfigure` *ok* antwortet. Deshalb prüft die Vorschau und **blockiert**: HA eingeschaltet ohne genau einen primary- und einen standby-Peer (auch eine Peer-Änderung, die bei eingeschalteter HA ein gültiges Paar kaputt machen würde; ein Paar, das vorher schon falsch war, lässt sich weiter bearbeiten); einen Namen dieses Knotens oder des Partners, der keinem Peer-Namen entspricht (solange das Namensfeld leer ist, nimmt Kea den **Hostnamen** der Firewall, die Peer-Namen müssen also die Hostnamen sein); das Löschen eines Peers bei eingeschalteter HA (schalte HA vorher aus); und einen **ausdrücklichen Namen**, solange Kea in der OPNsense-Konfigurationssynchronisation ist (die Synchronisation kopiert den Namen, der Partner nimmt dann die Adresse des Primary, und sein Kea startet nicht; lass den Namen leer, damit jeder Knoten seinen eigenen Hostnamen nimmt). Eine **Bestätigung** verlangt sie, wenn der Port einer Peer-URL der Port des Control Agents ist; wenn HA eingeschaltet wird, weil Kea neu startet und das Paar sich erst finden muss (DHCP fällt etwa 25 Sekunden aus, auch in der besten Reihenfolge); wenn dnsmasq auf derselben Firewall Adressen vergibt (Kea bekommt dann keinen Socket, obwohl der Dienst *läuft* meldet); wenn auf dem Partner kein Kea läuft, Kea von dieser Firewall aus nicht im Sync ist oder OPNexus keinen Partner kennt (der Primary beantwortet kein DHCP, bis der Partner da ist); wenn die Adresse eines Peers zu keiner Firewall des Clusters gehört; wenn die beiden Firewalls verschiedene OPNsense-Versionen haben; und wenn HA oder Kea **ausgeschaltet** wird, während Kea im Sync zu einem Partner ist (siehe *Grenzen* unten: der Kea-Dienst des Partners kann weiterlaufen). OPNsense antwortet auf einen Peer-Aufruf mit unbekannter Id ohne Fehler, OPNexus prüft deshalb selbst, ob der Peer existiert. Ändere die Peers auf der Firewall, die Kea zum Partner synchronisiert; auf dem empfangenden Knoten einer Kea-Synchronisation ist die Änderung blockiert, wie jede Kea-Änderung. Im Labor gemessen (OPNsense 26.7.10, Kea 3.0.5, Testfirewalls, kein Produktionspaar): Kea-Hochverfügbarkeit ist ein **Hot-Standby** aus einem primary und einem standby; HA in einem Schritt einzuschalten ließ die Clients 66 Sekunden ohne DHCP (das meiste davon Warten auf den Partner), in drei Schritten (speichern, Konfiguration zum Partner kopieren, anwenden) 21 Sekunden. **Assistent *HA einrichten* (seit 1.45):** Die Karte *Kea-Hochverfügbarkeit* hat den Knopf *HA einrichten*. Er erscheint nur, solange HA aus ist, wenn der Cluster der Firewall genau eine weitere Firewall (den Partner) enthält und für Konten mit `hosts.operate`. Der Assistent liest zuerst beide Knoten und prüft: gleiche Firmware-Version, gleiche Schnittstellennamen, Kea installiert, Kea im Konfigurationsabgleich mit dieser Firewall als Quelle, Peer-Namen sind die Hostnamen (der Servername bleibt leer), der Peer-Port weicht vom Port des Control Agents ab, DHCP von dnsmasq ist aus und HA ist noch nicht eingerichtet. Was sich nicht lesen lässt, steht als *unbekannt* da; der Server beurteilt es beim Speichern noch einmal. Er schlägt die beiden Peers aus den **echten Hostnamen** der Firewalls vor, den Namen, die Kea selbst benutzt, solange der Servername leer ist, und die die Vorschau des Servers beurteilt (nicht aus den Namen, unter denen OPNexus die Firewalls führt; der Assistent weist darauf hin, wenn sie sich unterscheiden). Ein Hostname, der sich nicht lesen lässt, steht als *unbekannt*, nie als *OK*; haben beide Firewalls denselben Hostnamen, hält der Assistent an. OPNexus setzt nie einen Hostnamen auf der Firewall. Diese Firewall wird der Primary, der Partner der Standby; Port 8001. Der Ablauf ist *speichern* (die Peers und der Schalter „HA an“ werden auf diese Firewall geschrieben und zurückgelesen; Kea wird **nicht** neu konfiguriert, der Zustand ist *Gespeichert, nicht angewendet*), dann *Konfiguration jetzt zum Partner kopieren*, dann *anwenden* (HA geht auf dieser Firewall in Betrieb). Danach zeigt der Assistent die Prüfungen und den Zustand des Paars (siehe unten). DHCP fällt in dieser Reihenfolge etwa 25 Sekunden aus, statt etwa 66 Sekunden, wenn HA in einem Schritt eingeschaltet wird. Die Reihenfolge führt der Assistent; das Backend erzwingt sie nicht (Speichern, Kopieren und Anwenden sind getrennte Aufrufe). **Grenzen:** nur ein neues Paar (eine Firewall, auf der HA schon an ist, wird abgelehnt). Peers, die von einer früheren Einrichtung auf dieser Firewall gespeichert sind, werden auch bei ausgeschaltetem HA gelesen und angezeigt („Auf … sind bereits Peers gespeichert“): ein gespeicherter Peer mit demselben Namen wie ein vorgeschlagener wird **geändert** statt ein zweites Mal angelegt, ein gespeicherter Peer mit anderem Namen muss zuerst gelöscht werden (bei ausgeschaltetem HA erlaubt); der Partner bekommt die Konfiguration durch das Kopieren; der Servername bleibt leer; ein offener Zwischenstand lässt sich fortsetzen: Wartet eine gespeicherte Änderung, sagt die Karte *Gespeichert, nicht angewendet* statt *HA an* (was sie zeigt, ist das Gespeicherte, nicht das, was läuft) und bietet *Einrichtung fortsetzen* an; das öffnet den Assistenten beim Schritt *Zum Partner kopieren* mit diesem Stapel. Der Assistent bleibt auch offen, wenn die Karte gleich nach dem Speichern *HA an* liest. Einen Knopf, der eine gespeicherte Änderung verwirft, gibt es nicht: wende sie an, oder schalte HA aus und lösche die beiden Peers (bei ausgeschaltetem HA erlaubt); jedes Anwenden von Kea auf dieser Firewall durch irgendjemanden setzt die gespeicherten Zeilen in Betrieb (siehe *Sammeländerung*); die Adresse, die OPNexus für jeden Peer vorschlägt, ist eine eigene (keine CARP-)Adresse des Knotens auf der Schnittstelle, die Kea bedient; ist Kea auf dem Partner noch nicht eingerichtet, gilt die Schnittstelle dieser Firewall (die Konfiguration wird kopiert, beide Knoten bedienen also dieselben Schnittstellen); ist keine solche Adresse zu finden, wird nichts vorgeschlagen (das Feld bleibt leer, und die Prüfung *Die Partner-Adressen sind eigene Adressen der Knoten im Kea-Netz* sagt es), und OPNexus greift nie auf die Adresse zurück, über die es die Firewall verwaltet; die Prüfung *Partner-Port weicht vom Port des Control Agents ab* liest den Port des Control Agents jetzt auf beiden Knoten schon bei ausgeschaltetem HA (ein Lesezugriff mehr auf der HA-Karte); im Audit heißt das Anwenden der gespeicherten Änderung *Gespeicherte Sammeländerung angewendet* mit den Objektarten in Worten, das Kopieren zum Partner *Konfigurationsabgleich ausgelöst* · Kea; **Regel-Drift nach der Einrichtung (im Livetest gesehen):** Die Regel-Drift listete danach die automatischen Regeln *allow access to DHCP server* (OPNsense legt sie für Kea an, solange die Einstellung *Firewall-Regeln für DHCP* an ist) als Regel, die nur auf einer Firewall existiert; das ist erwartet, prüfe, dass die Regeln auf beiden Knoten vorhanden sind; nicht live geprüft, nur gegen Mocks. **HA abbauen (Livetest 2026-12-15, nicht geprüft, ob das Verhalten von 26.7 oder die Reihenfolge des Sync die Ursache ist):** Nachdem HA und Kea auf dem Partner durch den Konfigurations-Sync ausgeschaltet waren, lief dessen Kea-Daemon weiter, obwohl `kea/service/status` *disabled* meldete; `kea/service/stop`, `restart` und `core/service/stop` stoppten ihn nicht, dnsmasq startete nicht (DHCP-Port belegt), und erst ein Neustart dieser Firewall half. OPNexus kann das nicht beheben, deshalb **verlangt die Vorschau des Ausschaltens eine Bestätigung**, die den Partner nennt, und der Zustand *disabled* eines Partners (`partner_state`) spiegelt die Konfiguration, nicht den Prozess. Prüfe danach den Dienst auf dem Partner. Kea fehlt außerdem in der Dienste-Liste, solange es deaktiviert ist.
- **Konfiguration jetzt zum Partner kopieren (seit 1.45):** Die Karte *Kea-Hochverfügbarkeit* hat den Knopf *Konfiguration jetzt zum Partner kopieren*. Er erscheint nur auf der Firewall, die die **Quelle** der OPNsense-Konfigurationssynchronisation ist (das Ziel wählst du), und startet von dort die eigene Synchronisation von OPNsense: Der ganze Kea-Abschnitt **und jedes andere Objekt, das im Sync angehakt ist (Unbound eingeschlossen)**, wird kopiert, und Kea (`kea-dhcp`) wird auf dem Partner neu gestartet. Das dauert etwa 10 Sekunden (Zeitlimit 60). Der Dialog sagt, dass die Konfiguration des Partners überschrieben und dort Kea neu gestartet wird, und verlangt die Bestätigung; vorher wird eine Konfigurationssicherung des Partners gemacht. Auf einer Firewall, die nicht die Quelle ist (sie gleicht Kea zu keinem Partner ab oder empfängt es), sagt der Dialog das nur und bietet keine Bestätigung an. Danach liest OPNexus, ob Kea auf dem Partner läuft (*Kea läuft auf dem Partner* oder *Kopiert, aber Kea läuft auf dem Partner nicht*). Ein Ergebnis, das unklar bleibt, wird von OPNexus **nie wiederholt**; es steht im Audit-Log (Art *Netzwerk*, Aktion *Konfigurationsabgleich ausgelöst*, `ha_sync.restart`). Die Route steht unter der Freigabepflicht (Register-Eintrag `ha_sync.restart`; ist die Pflicht an, stellt der Knopf einen Antrag) und braucht `hosts.operate` (ein Administrator oder ein Operator, solange *Operatoren dürfen Änderungen selbst ausrollen* an ist); die Vorschau braucht `hosts.prepare`. OPNsense-Rechte des API-Benutzers: `page-status-habackup` auf der Quelle (breit: Damit darf der Benutzer jeden Dienst des Partners neu starten) und `page-xmlrpclibrary` auf dem Partner. Der Partner listet `kea-dhcp` erst, wenn Kea dort eingeschaltet ist; bis dahin macht OPNexus einen harmlosen ersten Aufruf (er startet dort den Zeitdienst `ntpd` neu, was ebenfalls synchronisiert).
- **Jetzt mit dem Partner abgleichen (seit 1.46; Unbound und Dnsmasq):** Speichern auf der Sync-Quelle startet keinen Abgleich, und OPNsense kopiert den Unbound-Abschnitt nur, wenn jemand abgleicht: Ein DNS-Eintrag, den du auf der Quelle anlegst, fehlt auf dem Partner, bis das passiert (auf Produktion tagelang). OPNexus macht das an vier Stellen sichtbar. **Nach dem Anwenden** einer DNS-, Kea- oder DHCP-Änderung auf einer Quelle mit Empfänger steht im Ergebnis der Hinweis *Der Partner hat die Änderung noch nicht* mit dem Knopf *Jetzt mit dem Partner abgleichen*. **Auf der DNS-Seite** und unter *Netzwerk › Abgleich* steht eine Zeile mit demselben Knopf, solange Zeilen auf den Abgleich warten (rot, wenn eine überfällig ist). **Der Alarm** „Netzwerk-Abweichung im Cluster“ nennt bei *Sync überfällig* im Hinweis den Weg. Der Knopf öffnet denselben Dialog wie bei Kea (Route und Freigabepflicht sind dieselben, `ha_sync.restart`, kein neues Recht): Er startet `restart/unbound` (bzw. `restart/dnsmasq`) auf der Quelle, das erst abgleicht und dann **nur diesen Dienst auf dem Partner neu startet**; die Namensauflösung dort ist dabei einige Sekunden unterbrochen. **Wichtig:** Der Abgleich kopiert **jedes angehakte Objekt**, nicht nur DNS (Regeln, NAT, Kea-Reservierungen und so weiter); darum listet die Vorschau je Bereich, was wartet (nur Schlüssel und Anzahl, nie Werte, bei Reservierungen nur die Adresse), und nennt angehakte Bereiche, die OPNexus nicht vergleicht. Vorher wird eine Konfigurationssicherung des Empfängers gemacht. **Danach prüft OPNexus die Wirkung:** Der Vergleich wird neu gelesen, und für Hosteinträge fragt OPNexus den Unbound des Partners selbst nach den neuen Namen (bei Dnsmasq den Dnsmasq des Partners, wenn er auf Port 53 hört; hört er auf einem anderen Port oder ist DNS dort aus, steht im Ergebnis „nicht geprüft“, und „angekommen“ beruht dann nur auf dem Vergleich der Knoten). Das Ergebnis lautet *Der Partner hat die Änderung* oder *Die Änderung ist auf dem Partner nicht angekommen* (mit den Zeilen, die noch abweichen, oder den Namen, die nicht beantwortet werden); es steht auch im Audit-Eintrag (nur Zähler, keine Werte). Die Prüfung kann ein „angewendet“ zu „nicht verifiziert“ machen, hält den Abgleich aber nie auf. **Automatisch nach jeder Änderung (seit 1.46, standardmäßig aus):** Unter *Einstellungen › Betrieb* steht *Nach Änderungen automatisch zum Partner abgleichen*, mit einem Haken je Cluster. Ist er gesetzt, startet OPNexus den Abgleich selbst, sobald eine DNS-, Kea- oder DHCP-Änderung auf der Quelle angewendet **und geprüft** ist (eine nicht verifizierte Änderung, ein nur gespeicherter Sammelauftrag und eine Änderung auf dem Empfänger lösen nichts aus). Der Ablauf ist der des Knopfs: Sicherung des Partners, Abgleich, Wirkungsprüfung; die Risiken gelten als bestätigt, weil die Einstellung die Zustimmung ist, und im Audit-Protokoll steht *Automatisch nach einer Änderung*. Das Ergebnis steht im Dialog der Änderung, grün wenn es angekommen ist. Er startet **nicht**, solange eine Wartung, Wiederherstellung oder Bereinigung des Paares offen ist oder eine Regelreihenfolge noch auf Bestätigung wartet, solange eine andere Änderung oder ein anderer Abgleich dieser Firewall läuft, wenn die Vorschau eine Sperre zeigt, wenn für den Abgleich eine Freigabe nötig ist (die Freigabepflicht wird nie umgangen) und wenn der Abgleich etwas entfernen oder überschreiben würde, das noch niemand angesehen hat (Grund *Prüfung nötig*: ein Relay, das auf dem Partner weiterläuft, weil es hier ausgeschaltet oder gelöscht wurde, oder Zeilen, die nur auf dem Partner stehen oder dort abweichen). Dann steht im Dialog der Grund, dieselben Warnungen und dieselbe Liste *Was der Abgleich mitnimmt* wie beim Knopf, die Änderung bleibt angewendet, und der Hinweis mit dem Knopf und die Zeile auf der DNS-Seite bleiben. Läuft der Abgleich und geht schief, steht das ebenfalls dort (bei einer Zeitüberschreitung mit der Sicherung des Partners); ein geschlossener Browser-Tab bricht ihn nicht ab, er läuft wie die Änderung selbst zu Ende; eine Zeitüberschreitung gilt als unklar und wird nie von selbst wiederholt. **Bedenke:** Der Abgleich kopiert alle angehakten Bereiche der Quelle, also auch Änderungen, die jemand direkt in OPNsense auf der Quelle gemacht hat und die niemand geprüft hat; bei Kea startet der Kea-Dienst auf dem Partner neu, bei Unbound der Resolver. Zwei Änderungen kurz nacheinander lösen zwei Abgleiche aus; die zweite kann an der Sperre „läuft gerade“ scheitern und bleibt dann bei dir. Zwei Grenzen: OPNsense entfernt die **letzten** dnsmasq-Einträge einer Art (Hosts, DHCP-Bereiche) nicht vom Partner, wenn die Quelle keinen mehr hat; OPNexus warnt davor, meldet das Ergebnis dann als nicht verifiziert und nennt, was zu tun ist (den Eintrag auf dem Partner ausdrücklich löschen). Und der automatische Abgleich startet nicht („Prüfung nötig“), wenn du einen Eintrag löschst, der erst seit etwa zwei Minuten auf beiden Knoten gleich war: OPNexus erkennt „an der Quelle gelöscht“ erst, wenn es den Eintrag vorher auf beiden Knoten gesehen hat. Dann gleicht der Knopf ab. **IDs der DHCP-Bereiche:** Der Abgleich von Dnsmasq ersetzt die IDs (UUIDs) der DHCP-Bereiche am Partner durch die der Quelle; die IDs der DHCP-Bereiche am Partner ändern sich, der Inhalt nicht. OPNexus vergleicht Bereiche nach Schnittstelle, Anfang und Ende, nicht nach ID; wer die IDs am Partner irgendwo notiert hat, muss sie danach neu lesen.
- **Zustand des Kea-Paars (seit 1.45):** Die Karte *Zustand des Kea-Paars* (auf *Netzwerk › DHCP › Hochverfügbarkeit* unter der HA-Karte und je HA-Knoten in der Zeile *Kea-Hochverfügbarkeit über die Knoten* unter *Netzwerk › Abgleich*) zeigt den Zustand dieses Knotens (*wartet*, *gleicht ab*, *bereit*, *Hot-Standby* oder *Partner aus*), den Partner **beim letzten Wechsel dieses Knotens**, den Zeitpunkt des letzten Wechsels, *Partner getrennt seit*, ob der Knoten **DHCP beantwortet** und die letzten Wechsel. Die Zeiten sind die Uhr der Firewall. Kea schreibt den Partnerzustand nur, wenn sich der eigene Zustand ändert; der Partner kann sich danach unbemerkt ändern, deshalb ist der Wert beschriftet und kann veraltet sein, und in der Zeile unter *Netzwerk › Abgleich* steht daneben der Zustand des anderen Knotens aus dessen eigenem Log (*Partner jetzt, laut Log von …*). Meldet das Log, dass die HA-Konfiguration fehlgeschlagen ist (zum Beispiel weil für den Namen dieses Knotens kein Peer eingetragen ist), und kam danach keine Meldung über eine gelungene Konfiguration, bleibt der Zustand *unbekannt*, und die Karte sagt: *Die HA-Konfiguration ist fehlgeschlagen*. **Einzige Quelle ist das Kea-Log** (Recht `page-diagnostics-logs-kea`, „Services: DHCP: Kea Log File“; ohne es ist der Zustand *unbekannt*, und die Karte sagt warum). Kea schreibt nur eine Zeile, wenn sich etwas ändert; ein Paar, das lange ruhig lief, kann deshalb keine Zeile mehr haben: Dann ist der Zustand *unbekannt*, **nie „in Ordnung“**. Keine Logzeile, MAC-Adresse oder Client-ID wird gespeichert, geloggt oder gezeigt: Das Log enthält auch Zeilen je Client, OPNexus wirft sie weg; nur der normierte Zustand bleibt (30 Sekunden im Speicher). Grenzen: Die rund 10 Sekunden Stille des Primary, wenn der Standby zurückkommt, Ausfälle ohne HA-Zeile (ein Peer-Port, der sich nicht binden lässt, ein belegter Socket) und die Leases je Server sind nicht sichtbar. Die Prüfung *Nur dieser Knoten bedient DHCP* (`dhcp.kea_single_node`) meldet, wenn HA an ist und der Partner abgeschnitten oder nicht hochgekommen ist. Die Route ist `GET /api/hosts/{id}/dhcp/ha/state` (`hosts.read`).
- **Alarm „Kea-HA: Partner nicht erreichbar“ (seit 1.45):** Er löst aus, wenn ein Knoten eines Kea-HA-Paars die eingestellte Zeit vom Partner getrennt war (*Einstellungen › Grenzwerte*; Vorgabe 5 Minuten; der Schalter *Alarm: Kea-HA-Partner nicht erreichbar* schaltet ihn aus, der Zustand auf der DHCP-Seite bleibt). Die Übernahme selbst dauert etwa eine Minute (auf Testfirewalls gemessen: 58 bis 59 Sekunden bis „Kommunikation unterbrochen“; dann übernimmt der Partner, sobald mindestens drei Geräte 15 Sekunden oder länger gewartet haben, bei *Unbeantwortete Clients bis zur Übernahme* = 2; ein Gerät, das die Wartezeit 0 sendet, löst nie aus). Betrachtet werden nur Firewalls eines Clusters mit eingeschalteter Kea-HA und laufendem Kea; die Zeit wird mit den Zeiten im eigenen Kea-Log der Firewall gemessen. Er braucht dasselbe Recht wie die Karte: Ohne es bleibt ein offener Alarm, wie er ist, und kein neuer öffnet.
- **Ausfalltest von Hand (seit 1.45):** Um eine Übernahme zu sehen, halte Kea auf dem Primary an (die Dienste-Liste in OPNsense oder die Dienstkontrolle von OPNexus) und beobachte die Karte *Zustand des Kea-Paars* auf dem Standby: Etwa eine Minute später zeigt sie *Partner getrennt*, und der Standby beantwortet nach der Übernahme DHCP (nur für Geräte, die wirklich anfragen: Ein einzelnes Testgerät genügt nicht, siehe oben). DHCP ist dabei unterbrochen, kündige es also an und teste nicht in einem belebten Netz. Starte Kea danach auf dem Primary wieder: Er wartet auf seinen Partner, gleicht ab, und beide Knoten kehren zu *Hot-Standby* zurück; rechne mit einer weiteren Pause von rund zehn Sekunden, bis der Primary wieder antwortet (im Labor etwa 14 Sekunden).
- **Weitere Kea-Einstellungen und Subnetz-Felder (seit 1.46):** Die Karte *Kea-Einstellungen* enthält jetzt auch die Socket- und Zeitfelder der Gruppe `general` (*Socket-Wiederholungen*, *Wartezeit zwischen Wiederholungen* in Millisekunden, *Decline-Sperrzeit* in Sekunden, *DHCP-Sockettyp* `raw` oder `udp`, *Kompatibilität* als Mehrfachauswahl aus vier Kea-Schaltern) und die sechs `lexpire`-Felder des Lease-Ablaufs (Wartezeit der Rückgewinnung, Aufräum-Intervall, Haltezeit, höchste Zahl Leases und weitere; der Dialog nennt die Einheit jedes Felds). Ein leeres Feld heißt: Vorgabe von OPNsense. Sie laufen durch den üblichen Änderungsdialog (Vorschau, Freigabepflicht, Sicherung, Audit, *Rückgängig machen*). Die Vorschau verlangt eine Bestätigung, wenn der Sockettyp auf `udp` gesetzt wird (Clients ohne Adresse lassen sich dann nicht mehr auf jeder Schnittstelle beantworten), wenn ein Zeitfeld sich ändert (der Lease-Ablauf arbeitet danach anders) und wenn ein Kompatibilitätsschalter sich ändert. Das Kea-**Subnetz**-Formular hat seit 1.46 diese Felder: *Schnittstelle* (ein Subnetz auf einer Schnittstelle, die Kea nicht bedient, wird **blockiert**; mehrere Subnetze auf einer Schnittstelle werden in Kea ein gemeinsames Netz, das ist eine Bestätigung), *Match-Code*, *Match-Kodierung* und *Match-Daten* (Client-Klassifizierung; die drei gehören zusammen, und *Schnittstelle* braucht einen Match-Code: Das Modell von OPNsense sagt es so, und OPNexus lehnt es in der Vorschau ab; ein Subnetz mit Match-Code beantwortet nur passende Clients, das ist eine Bestätigung), *Allocator* (leer, `iterative`, `random`, `flq`; `flq` ist eine Warnung), *Option 108* (`v6_only_preferred`, mindestens 300 Sekunden; Clients mit IPv6-only-Unterstützung verzichten dann auf IPv4, Bestätigung) und *Option 162* (`v4_dnr`: Kea liest den Text beim Laden seiner Konfiguration und **bleibt für alle Subnetze stehen**, wenn es ihn nicht lesen kann; die Vorschau lehnt daher einen Text im falschen Format ab. Kommagetrennt schreiben: *Dienstpriorität*, *Name des DNS-Servers* (ein Punkt am Ende ist erlaubt) und, optional, *IPv4-Adressen* durch Leerzeichen getrennt, zum Beispiel `100, dns.example.test., 192.0.2.53`; mehrere Einträge werden durch `|` getrennt, und die Dienstparameter `alpn`, `port` und `dohpath` von Kea dürfen als viertes Feld folgen). Die Vorschau lehnt außerdem eine *Lease-Zeit* über 4294967295 ab und, in einem Subnetz oder einer Reservierung, eine IPv6-Adresse bei den *statischen Routen* (Kea nimmt dort nur IPv4). Eine Änderung der Kea-Einstellungen oder -Subnetze auf einer neuen Schnittstelle kann Clients ohne Adresse lassen, bis der Paketfilter neu geladen wird (*Firewall › Neu laden*; OPNsense lädt ihn nicht zusammen mit Kea neu, im Live-Test gesehen), und ein ISC-`dhcpd`-Prozess, der nach dem Entfernen seines Abschnitts weiterläuft, wird von der Diensterkennung nicht gesehen: beende ihn, bevor du Kea einschaltest. Feldnamen und Grenzen stammen aus dem OPNsense-Modell von 26.7.10; das Schreiben ist auf einer Firewall noch nicht ausprobiert.
- **Kea Control Agent (seit 1.46):** Die Karte *Kea Control Agent* unter den Kea-Einstellungen zeigt, ob der Agent an ist und wo er lauscht, und ihr Dialog *Ändern* setzt *An/Aus*, *Adresse* und *Port* (das Objekt `ctrlagent` von OPNsense; `kea/ctrl_agent/get` und `kea/ctrl_agent/set`, angewendet mit `kea/service/reconfigure`). Der Agent ist die Steuerschnittstelle von Kea, und OPNsense gibt ihr **keine Anmeldung**. Deshalb **blockiert** OPNexus jede andere Adresse als 127.0.0.1, solange der Agent an ist oder eingeschaltet wird (Meldung: *Der Control Agent würde auf einer Adresse außerhalb von Loopback ohne Anmeldung antworten*); das Kea-HA-Paar braucht ihn nicht, es spricht über die Peer-URLs. Ein Peer-Port, der dem Agent-Port gleicht, ist wie bei den HA-Feldern eine Bestätigung. OPNsense verlangt für diese Aufrufe ein eigenes Recht (*Services: DHCP: Kea Ctrl Agent*), das das Kea-Recht nicht abdeckt. OPNexus selbst ruft die Kea-Steuerschnittstelle nie auf. Die Vorschau **blockiert** einen Port, der der Port der Weboberfläche der Firewall ist (aus der Adresse, über die OPNexus sie erreicht, meist 443: der Agent säße dann auf 127.0.0.1 neben der Weboberfläche und beantwortete, was die Firewall an sich selbst schickt), und verlangt eine **Bestätigung** für einen Port, auf dem ein anderer Standarddienst von OPNsense lauscht (22, 53, 80, 443, 953).
- **Kea-DDNS: Agent und DDNS-Felder eines Subnetzes (seit 1.46):** Kea schickt DNS-Updates in zwei Schritten. Der DHCP-Server übergibt jede Lease-Änderung dem **DDNS-Agent** (D2), und der Agent sendet sie, mit einem TSIG-Schlüssel signiert, an den DNS-Server der Zone. Die Karte *Kea-DDNS-Agent* (neben dem Control Agent) zeigt, ob der Agent an ist und wo er lauscht; *Ändern* setzt *An/Aus*, *Adresse* und *Port* (das Objekt `ddns` von OPNsense; `kea/ddns/get` und `kea/ddns/set`, angewendet mit `kea/service/reconfigure`; Standard 127.0.0.1, UDP-Port 53001). Der Agent hat **keine Anmeldung**, deshalb blockiert OPNexus jede andere Adresse als 127.0.0.1 (*Der DDNS-Agent würde auf ... lauschen*) und jede Änderung, solange der Agent auf der Firewall auf eine handgeschriebene Konfiguration gestellt ist. Ein Port, den Unbound oder dnsmasq auf dieser Firewall schon belegt, ist eine Bestätigung. Die zwölf DDNS-Felder eines **Subnetzes** ändert die Zeilenaktion *DDNS* der Kea-Subnetz-Tabelle (nur das Bearbeiten eines vorhandenen Subnetzes; sie gehören nicht zum normalen Subnetz-Formular und nicht zu einer Sammeländerung): *Forward-Zone*, *Reverse-Zone*, *Qualifizierendes Suffix*, *DNS-Server*, *Port des DNS-Servers*, *TSIG-Schlüsselname*, *TSIG-Geheimnis*, *TSIG-Algorithmus*, die drei Schalter *„Kein Update“ übergehen*, *Client-Update übergehen* und *Update bei Verlängerung* sowie *Konfliktauflösung*. Forward-Zone und DNS-Server gehören zusammen, Schlüsselname und Geheimnis gehören zusammen, und ein Geheimnis braucht einen Algorithmus; das Geheimnis muss Base64 sein. **Das TSIG-Geheimnis ist nur schreibbar:** Es wird nie angezeigt, nie vorbelegt und bleibt aus Vorschau, Verlauf, Log, Freigabeantrag und Rücknahmedaten heraus (der Dialog sagt nur *Ein Geheimnis ist gespeichert* oder *Es ist kein Geheimnis gespeichert*; Feld leer lassen, um es zu behalten). *Schlüssel entfernen* löscht Name, Geheimnis und Algorithmus zusammen; eine Änderung, die ein Geheimnis enthält oder entfernt, lässt sich nicht aus dem Verlauf zurücknehmen, trag es stattdessen neu ein. OPNexus **blockiert** einen DNS-Server, der Unbound oder dnsmasq dieser Firewall ist (Adresse 127.0.0.1 oder eine eigene Adresse und der Port des laufenden Resolvers: sie nehmen keine DNS-Updates an). Es verlangt eine **Bestätigung**, wenn (a) der DNS-Server gesetzt wird, obwohl im Subnetz Reservierungen mit Hostnamen existieren: OPNsense **trägt die Namen der Reservierungen dieses Subnetzes dann nicht mehr in Unbound oder dnsmasq ein** (`kea.inc`, auch bei ausgeschaltetem Agent), diese Namen lösen auf der Firewall also nicht mehr auf, bis der DNS-Server sie hat; (b) ein anderes Subnetz (DHCPv4 oder DHCPv6) denselben Schlüsselnamen nutzt (OPNsense behält von einem Namen nur den ersten Eintrag; OPNexus liest und vergleicht die Geheimnisse anderer Subnetze nicht); (c) ein Subnetz mit DDNS-Feldern gelöscht wird (nimmt man das Löschen zurück, kommt das Subnetz ohne sie wieder). Es **warnt**, wenn der DNS-Server wieder entfernt wird (die Namen kehren in den lokalen Resolver zurück), wenn der Agent aus ist und wenn Unbound für die Zone keine Weiterleitung hat. Darf der API-Benutzer DHCPv6 nicht lesen (*Services: DHCP: Kea(v6)*), prüft der Schlüsselnamen-Check nur DHCPv4. Der API-Benutzer braucht *Services: DHCP: Kea DDNS Agent* (`page-dhcp-kea-ddns`) für den Agent und *Services: DHCP: Kea(v4)* für die Subnetz-Felder. **Rezept: Kea-DDNS gegen BIND auf der Firewall.** (1) BIND-Plugin installieren, die primäre Zone anlegen (zum Beispiel `lab.example`) und Updates mit einem TSIG-Schlüssel erlauben; BIND antwortet auf UDP-Port 53530, damit Unbound Port 53 behält. Der Schlüssel des Plugins heißt `rndc-key` mit dem Algorithmus `hmac-sha256`; **ändere zuerst sein Geheimnis**, das Plugin liefert einen festen Standardwert, den jeder kennt. (2) *Netzwerk > DHCP > Kea-DDNS-Agent > Ändern*: an, Adresse `127.0.0.1`, Port `53001`. (3) In der Subnetz-Zeile *DDNS*: Forward-Zone `lab.example.`, DNS-Server `127.0.0.1`, Port des DNS-Servers `53530`, Schlüsselname `rndc-key`, das Geheimnis aus dem Plugin und der Algorithmus. Vorschau, den Verlust der Reservierungsnamen bestätigen, falls die Vorschau ihn nennt, anwenden. (4) Unbound eine Abfrage-Weiterleitung für `lab.example` an `127.0.0.1` Port `53530` geben, damit die eigenen Clients der Firewall die Namen finden, die der Agent einträgt (die Warnung *Unbound hat keine Weiterleitung* erinnert daran). Noch nicht auf einer echten Firewall geprüft: siehe Changelog, *Not yet verified*.
- **Eine Kea-Lease vergessen (seit 1.46):** In der Lease-Tabelle eines Kea-Servers entfernt das Zeilenmenü *Lease vergessen* genau eine Lease (`POST kea/leases4/delLease`, eine IPv4-Adresse), damit die Adresse wieder vergeben werden kann; der Client erfährt es nicht und benutzt die Adresse weiter, bis er sie erneuert. Die Schaltfläche braucht `hosts.operate` und `hosts.leases` (die Vorschau, `POST /api/hosts/{id}/dhcp/leases/delete/preview`, braucht `hosts.leases`), und der Schritt steht unter der Freigabepflicht (das Register hat seitdem 42 Routen). Auch der **Freigabe-Antrag** braucht `hosts.leases` (zusätzlich zu `hosts.operate`), weil das gespeicherte Bild Adresse, MAC-Adresse und Hostnamen enthält: Wer das Recht nicht hat, kann weder beantragen noch das Bild des Antrags sehen, und ein Antrag wird zurückgezogen, wenn sein Autor das Recht verliert. Das Beantragen ist auf einen Antrag je Konto alle 5 Sekunden begrenzt, die Vorschau auf eine alle 2 Sekunden und die Ausführung auf eine alle 3 Sekunden je Firewall; eine falsche oder veraltete Bestätigung wird abgelehnt, bevor etwas von der Firewall gelesen wird. Der Dialog zeigt die Vorschau und **sagt, dass es sich nicht rückgängig machen lässt**: Die Lease wird nirgends gespeichert, es gibt keine Sicherung und kein *Rückgängig machen*; ein Client, der noch online ist, bekommt einfach wieder eine Adresse (oft dieselbe). Der Hostname muss eingetippt werden. Die Vorschau liest die Tabelle frisch und **blockiert**, wenn die Lease nicht mehr da ist, die Tabelle sich nicht lesen lässt oder der Server nicht Kea ist; sie verlangt immer eine Bestätigung und besonders, wenn die Lease zur Adresse gehört, über die OPNexus die Firewall verwaltet (der Client kann der Verwaltungszugang sein), zu einem verwalteten Host oder zu einer statischen Reservierung, und behandelt ein Kea-HA-Paar als Risiko, das du bestätigst: Am Paar gemessen (Hot-Standby, Kea 3.0.5) wird das Entfernen **nicht** an den Partner weitergegeben. Der Partner behält die Lease und gibt sie beim nächsten Abgleich zurück (zum Beispiel nach einem Neustart von Kea), eine nur auf einer Firewall vergessene Lease kommt also wieder. Vergiss sie auf **beiden** Firewalls: Nach dem ersten Löschen liest OPNexus die Tabelle des Partners (eine Firewall desselben Clusters); steht die Lease dort noch, lautet die Antwort *nicht verifiziert*, und die Schaltfläche *Auch auf dem Partner vergessen* öffnet denselben Dialog am Partner für dieselbe Adresse, als zweiter Aufruf mit eigener Bestätigung, eigenem Audit-Eintrag und eigener Freigabe. Lässt sich der Partner nicht lesen oder läuft Kea dort nicht, sagt die Antwort, dass der Partner nicht geprüft wurde. Hält der Partner dieselbe Adresse für ein **anderes** Gerät (andere MAC-Adresse), ist die vergessene Lease dort zwar nicht vorhanden, die Adresse aber im Paar nicht frei: Die Antwort ist *nicht verifiziert* mit einem Hinweis, einen zweiten Aufruf bietet OPNexus dafür nicht an. Ist Kea auf der Firewall gestoppt, sagt die Vorschau das, statt „keine Lease“ zu melden. Der Audit-Eintrag *Lease vergessen* enthält nur das Subnetz, die Schnittstelle, die Art der Lease und die bestätigten Risiken, **nie** die Adresse, die MAC-Adresse oder den Hostnamen. ISC- und dnsmasq-Leases lassen sich nicht vergessen.
- **Weitere DHCP-Dienste (nur lesen):** Die Karte *Weitere Dienste* unter *Netzwerk › DHCP › Dienst* zeigt an einer Stelle, was OPNexus nicht verwaltet: *Router-Advertisements* (radvd: Interface, Modus, RDNSS, DNSSL, Priorität, Intervalle; nur die Einträge der radvd-Einstellungen: das automatische radvd eines Interfaces, das ein IPv6-Präfix durchreicht, `track6`, steht nicht in der Liste, weil die Firewall-API es nicht zeigt), das *DHCP-Relay* (Interface, Ziel und die Ziele mit ihren Servern), *Kea-DHCPv6* (an oder aus, Interfaces, Subnetze mit Pools und DDNS-Zone), den *Kea-DDNS-Dienst* (an oder aus und die Adresse, an die die DHCP-Server ihre Updates schicken), die *DDNS-Zonen der Kea-IPv4-Subnetze* (nur Subnetze, die eine haben) und die *IPv6- und RA-Bereiche von dnsmasq*. Die Karte ist zu, bis du auf *Anzeigen* klickst; dann fragt OPNexus die Firewall einmal. Jeder Abschnitt hat seinen eigenen Zustand: Einer, den die Firewall nicht liefert (dem API-Benutzer fehlt das Recht, der Dienst gehört nicht zu dieser OPNsense), steht auf *Nicht verfügbar*, die anderen zeigen sich trotzdem. Nichts wird geändert und kein Schlüssel gelesen: der TSIG-Schlüssel des DDNS (Name, Algorithmus, Secret) ist nie Teil einer Antwort. Ändere diese Dienste in OPNsense (nur das DHCP-Relay hat eine eigene Karte zum Ändern, siehe unten). Gegen eine echte Firewall `UNCHECKED`: die Relay-Ziele (das Labor hat kein Relay) und die DDNS-Felder der Kea-IPv4-Subnetze.
- **DHCP-Relay (seit 1.46; nur IPv4):** Die Karte *DHCP-Relay* unter *Netzwerk › DHCP › Dienst* (sie erscheint unabhängig vom laufenden DHCP-Dienst) hat zwei Listen: die *DHCP-Relay-Ziele* (ein Name und eine oder mehrere IPv4-Adressen des DHCP-Servers, mit Komma getrennt) und die *DHCP-Relays* (*Aktiv*, *Schnittstelle*, *Ziel*, *Relay-Agent-Informationen anhängen (Option 82)* mit *Circuit-ID* und *Remote-ID*, optional *Nur laufen, solange diese CARP-Adresse Master ist*). Lege zuerst das Ziel an, dann das Relay, das es nennt. Ein Relay leitet die DHCP-Anfragen einer Schnittstelle an einen Server an anderer Stelle weiter; die Clients dort bekommen ihre Adresse von diesem Server. Die Änderungen laufen im üblichen Ablauf (Vorschau, Bestätigung, Freigabe, Audit, Zurück) und gehören **nicht in eine Sammeländerung und nicht in den CSV-Import**. **Löschst du ein eingeschaltetes Relay**, schaltet OPNexus es zuerst aus und wendet das an (OPNsense stoppt den Prozess eines gelöschten Relays nicht) und löscht es dann; wird das Löschen danach abgelehnt oder ist sein Anwenden unklar, sagt die Antwort, dass das Relay jetzt aus ist und noch besteht (Verlaufseintrag *Teilweise*, kein Rückgängig): Lösche es erneut oder schalte es wieder ein. Die Vorschau **blockiert**: ein Relay auf einer Schnittstelle, die schon Kea, dnsmasq (eine Schnittstelle oder ein Bereich ohne Schnittstelle in diesem Netz) oder ISC-DHCP bedient, weil beide dieselbe Anfrage auf UDP-Port 67 beantworten würden (umgekehrt, also einen lokalen Server für eine Schnittstelle mit Relay einzuschalten, wird noch nicht geprüft); ein zweites IPv4-Ziel auf einer Schnittstelle (OPNsense erlaubt eines, auch bei einem ausgeschalteten Relay); ein IPv6-Ziel oder ein Relay, das eines nutzt (IPv6-Relays sind für eine spätere Version geplant; ein vorhandenes kann weiter ausgeschaltet oder gelöscht werden); ein Relay, dessen Ziel es nicht gibt (`dhcrelay_dest_missing`); ein Ziel, das noch von einem Relay genutzt wird (Löschen); und eine Änderung auf dem **empfangenden** Knoten eines HA-Paars, das das DHCP-Relay synchronisiert (*System ▸ Hochverfügbarkeit*: Objekt *DHCP-Relay*), weil der ganze Abschnitt von der Quelle kopiert wird. Eine **Bestätigung** verlangt sie, wenn ISC für die Schnittstelle eingerichtet ist, aber nicht läuft, wenn ein lokaler DHCP-Server nicht gelesen werden konnte, wenn dnsmasq-DHCP ohne strenge Schnittstellenbindung läuft (es belegt dann Port 67 auf jeder Adresse) und wenn OPNexus die Firewall über das Netz des Relays erreicht. Sie **warnt**, wenn eine Firewall eines Clusters ein Relay ohne CARP-Adresse hat (beide Knoten würden weiterleiten, und der Server sieht jede Anfrage doppelt), wenn das Ziel eine andere Firewall von OPNexus ist, deren Kea kein Subnetz für das Netz des Relays hat (Kea wählt das Subnetz nach der Adresse der Relay-Schnittstelle), und wenn du die Adressen eines Ziels änderst, das Relays nutzen. Ein Relay auf einer Schnittstelle ohne eigene Adresse überspringt OPNsense stillschweigend: Nach dem Anwenden sieht OPNexus den Status der Relays an und sagt es, wenn eines, das laufen soll, nicht läuft. Bei einer Firewall eines Clusters hat die Karte außerdem den Knopf *DHCP-Relay jetzt zum Partner kopieren* (derselbe Dialog wie bei Kea: Sicherung des Partners, Bestätigung, Audit): Die eigene Synchronisation von OPNsense kopiert alle angehakten Objekte, danach startet OPNexus jedes eingeschaltete Relay dieser Firewall auf dem Partner neu, ein Aufruf je Relay. Relays, die hier ausgeschaltet oder gelöscht sind, laufen auf dem Partner weiter, bis sie dort neu gestartet werden (OPNsense stoppt sie nicht); die Vorschau zählt sie, und das Ergebnis lautet danach „nicht verifiziert“ mit dem Hinweis, dass der Prozess auf dem Partner weiterlaufen kann. OPNexus beendet ihn nicht selbst, weil der Partner das Sync-Ziel ist und OPNexus dort nichts schreibt; wende die DHCP-Relay-Einstellungen am Partner an oder starte den Dienst dort neu. Ein eingeschaltetes Relay zu löschen geschieht in zwei Schritten: OPNsense beendet den `dhcrelay`-Dienst nur für Relays, die noch existieren, deshalb schaltet OPNexus das Relay zuerst aus und wendet das an, danach löscht es (ein Eintrag im Verlauf; die Vorschau sagt es, und schlägt das Ausschalten fehl, wird nichts gelöscht). Ein eingeschränkter API-Benutzer braucht *Services: DHCRelay* (`page-services-dhcprelay`), siehe `docs/API-RECHTE.md`. An einer Testfirewall geprüft: Anlegen, Ändern und Löschen mit laufendem `dhcrelay` und die Warnung für ein Ziel, dessen Kea kein Subnetz für das Relay hat. Gegen eine echte Firewall `UNCHECKED`: der Status der Relays, der Neustart eines einzelnen Relays über seine ID auf dem Partner und das Löschen in zwei Schritten (nach dem Test gebaut).
- **DNS: wirkt eine Änderung, antworten die Upstreams (nur lesen):** Nachdem du einen Host-Override mit Eintragstyp A oder AAAA angewendet hast, zeigt das Ergebnis eine Zeile aus einer Abfrage auf der Firewall selbst (ihr Unbound, `127.0.0.1`): *Wirkt* (sie antwortet mit der neuen Adresse), *Antwortet anders* (sie antwortet etwas anderes oder nichts; ein Cache oder ein anderer Eintrag kann der Grund sein) oder *Nicht geprüft* (die Abfrage hat nicht geklappt, dauerte länger als 4 Sekunden oder alle Abfrage-Plätze der Firewall-Diagnose waren belegt: die Prüfung wartet nicht, denn sie läuft, während die Änderung noch gesperrt ist). Diese Zeile ist Zusatzinformation und ändert die Prüfung *Angewendet und geprüft* nie; sie erscheint nur für eingeschaltete Host-Overrides ohne Wildcard. Die Karte *Upstreams und wirksame Namen* unter *Netzwerk › DNS › Diagnose* listet die Forwards und DNS-over-TLS-Server, die die Firewall eingerichtet hat, mit dem, was der Infra-Cache von Unbound für sie gemessen hat: *Antwortet*, *Lame*, *Keine Antwort*, Laufzeit und TTL (*Lame* nur, wenn Unbound den Server selbst markiert hat: kein DNSSEC, keine Rekursion oder lame für A- oder andere Abfragen; die Markierung, die OPNsense an jede Zeile hängt, zählt nicht; *Keine Antwort*, wenn die Abfragen von Unbound an den Server in die Zeitüberschreitung laufen und Unbound sich zurückzieht, mit der Zahl der abgelaufenen Abfragen). Ein Forward mit eigenem Port und ein DNS-over-TLS-Server werden an Adresse und Port erkannt. Einen Server, den der Cache nicht aufführt, zeigt sie als *Nicht gesehen* (bei DNS over TLS mit Hinweis): Unbound hat noch nicht mit ihm gesprochen, das beweist nicht, dass er ausgefallen ist. Server im Cache, die nicht eingerichtet sind, werden nicht gezeigt; höchstens 50 Server, und die Karte liest den Cache einer Firewall höchstens alle 30 Sekunden (auch ein Fehler wird so lange gemerkt). Mit dem Recht *Leases lesen* (`hosts.leases`) durchsucht die Karte außerdem die *wirksamen Namen* (was Unbound wirklich beantwortet, auch Hostnamen aus DHCP-Leases): Name oder Adresse eintippen und *Suchen* klicken; höchstens 200 Zeilen, eine Suche je Firewall alle 10 Sekunden, nichts wird gespeichert, und die Suche steht im Audit-Log ohne die Zeilen und ohne deinen Suchtext. Der OPNexus-Assistent (MCP) kann sie nicht lesen. Der API-Benutzer braucht das Unbound-Leserecht (*Services: Unbound*, wie bei den anderen Diagnosen); gegen einen echten DNS-over-TLS-Upstream `UNCHECKED`.
- **Migrationsbericht ISC nach Kea oder dnsmasq (nur lesend):** Ist das ISC-Plugin installiert, öffnet die Karte *Umstieg von ISC* auf *Netzwerk › DHCP* die Seite *Netzwerk › DHCP › Migration* (braucht `hosts.read`). Dort wählst du die Firewall und den Zieldienst (Kea, die Empfehlung, oder dnsmasq) und bekommst einen Bericht, was aus jeder Schnittstelle, jedem Bereich, zusätzlichen Pool, jeder Lease-Zeit, Option, Boot-Einstellung und statischen Zuordnung der ISC-Konfiguration wird: **direkt** (passt eins zu eins), **angepasst** (passt mit einer Änderung, der Grund steht dabei), **manuell** (lässt sich nicht übernehmen, ein Mensch muss entscheiden), **Konflikt** (der Zieldienst hat schon ein Subnetz oder eine Adresse, die kollidiert) oder **nicht nötig** (zum Beispiel eine Schnittstelle, auf der ISC aus ist). Der Bericht **liest nur**: Er ändert nichts an der Firewall. Für das Ziel Kea lassen sich die Objekte daraus als Änderung anlegen, die du freigibst (nächster Eintrag); für dnsmasq noch nicht. Unter der Tabelle stehen die Gründe, warum Elemente einen Menschen brauchen, und eine Checkliste mit acht Schritten für den Umstieg. Was sich nicht migrieren lässt und als *manuell* erscheint: Failover zwischen zwei ISC-Servern (Kea braucht ein eigenes HA-Setup), DDNS und OMAPI (Geheimnisse wie der DDNS-Schlüssel werden nie gelesen), Verhalten je Schnittstelle ohne Gegenstück im Ziel (statisches ARP, Mindestsekunden), **Zugriffsbeschränkung** (*Unbekannte Clients ablehnen*, MAC-Erlaubnis- und Sperrlisten: Weder Kea noch dnsmasq kann einen Bereich so begrenzen, deshalb sind Bereich und Pools *manuell* und werden nie für jeden Client offen übernommen), Optionswerte, die das Ziel nicht ausdrücken kann, und eine Schnittstelle ohne statische IPv4-Adresse (daraus lässt sich kein Subnetz ableiten). Ein Bereich, der sich nicht übernehmen lässt, hinterlässt ein Kea-Subnetz ohne Pool: Dann ist auch das Subnetz *manuell*. Boot-Datei, Next-Server und Root-Pfad zählen nur, solange *Netzwerk-Boot* für die Schnittstelle an ist, wie in ISC; ist es aus, stehen sie als nicht nötig in der Liste. Ein Kea-Subnetz, das ein vorhandenes nur *überlappt*, ist ein Konflikt wie ein gleiches. Kea überschreibt Gateway, DNS und NTP eines Subnetzes mit der Adresse der Schnittstelle, solange *Optionen automatisch sammeln* an ist. In ISC bedeutet ein leeres Gateway oder eine leere DNS-Liste die Adresse der Schnittstelle; der Bericht lässt *Optionen automatisch sammeln* an, wenn alle drei leer oder die Adresse der Schnittstelle sind, und schaltet es sonst aus und schreibt den leeren Router oder DNS-Server ausdrücklich (als nicht an einem echten ISC geprüft markiert). Bei eingeschaltetem automatischem Sammeln bleiben Router, DNS und NTP des Subnetzes leer, bis die Kea-Einstellungen noch einmal gespeichert werden (live geprüft); die Einstellungen müssen also gespeichert sein, bevor der Dienst eingeschaltet wird. Für dnsmasq wird eine leere DNS-Liste zu Option 6 mit der Adresse der Schnittstelle (dnsmasq meldet sich nur als DNS-Server, solange er auf Port 53 lauscht; nicht live geprüft). Hat eine Zuordnung MAC-Adresse und Client-Kennung, gilt die MAC-Adresse und die Kennung ist nur ein Hinweis; eine Client-Kennung ohne MAC-Adresse ist *manuell*: Das Plugin schreibt die Kennung als Text in Anführungszeichen, ISC vergleicht sie also als Text, Kea erwartet dagegen die Bytes in Hex, und den Text unverändert zu übernehmen würde nie greifen (live geprüft). Zwei verschiedene Boot-Dateinamen (*Boot-Dateiname* und der Dateiname von *Netzwerk-Boot*) sind ebenfalls *manuell*, weil das Ziel eine Boot-Datei kennt; Server und Next-Server warten auf diese Entscheidung. Die Einstellungsnamen und die Urteile dieses Berichts wurden an einer echten ISC-Konfiguration geprüft (OPNsense 26.7.10, os-isc-dhcp 1.0_7, eine Test-Firewall); welches Verhalten des Zieldienstes genau zu einer ISC-Einstellung passt, wurde an der OPNsense-Dokumentation und am Code geprüft, und das Anlegen der Objekte aus dem Bericht (Stufe 2, unten) ist nur gegen eine simulierte Firewall getestet, noch nicht live: nimm den Bericht als Checkliste und lies jede Zeile *angepasst*. Die vorgeschlagenen Objekte enthalten Optionswerte (Boot-Datei, TFTP-Server, Root-Pfad, LDAP-URL, Freitext-Optionen; eine URL dort kann Zugangsdaten tragen), deshalb gibt die API sie nur einem Konto mit `hosts.prepare` (die Seite selbst zeigt nie Werte: nimm sie aus der ISC-Konfiguration); ohne das Recht behält der Bericht Urteile, Gründe und Zahlen. Die statischen Zuordnungen (Namen, MAC-Adressen) listet nur ein Konto mit `hosts.leases`; jedes andere Konto sieht nur Zahlen, und jede Ansicht mit Zuordnungen ist ein Audit-Eintrag *migration.view* (Konto, Firewall, Zeitpunkt, Zeilenzahl, nie eine Zeile oder ein Name). Der KI-Assistent (MCP) sieht den Bericht nicht. Wie die ISC-Übersicht liest der Bericht die Konfigurationssicherung, braucht also dasselbe API-Recht und dieselbe Pause zwischen Downloads. Über alle Schnittstellen zusammen werden höchstens 5000 statische Zuordnungen gelesen (höchstens 2000 je Schnittstelle); der Rest wird abgeschnitten und der Bericht sagt das. Die Checkliste passt sich an eine einzelne Firewall oder ein Paar und an das Ziel an: Nur Kea hat eine Hochverfügbarkeit, die man einrichtet und prüft; für ein Paar mit dnsmasq steht dort, den Bereich auf die Knoten aufzuteilen oder DHCP nur von einem Knoten anzubieten, weil dnsmasq keine Leases abgleicht.
- **Was der Umstieg dir jetzt sagt (seit 1.45):** Auf der Berichtsseite für das Ziel Kea (und dnsmasq, wo es zutrifft):
  - **Netze ohne DHCP nach dem Umzug.** Die Karte *n Netz(e) haben nach dem Umzug kein DHCP* listet Schnittstellen, die ISC-Einstellungen haben, aber nicht von ISC bedient werden: ISC ist dort ausgeschaltet, die Schnittstelle selbst ist aus, oder sie hat keinen Link. Nichts davon wird umgezogen oder geplant; schaltest du ISC aus und Kea ein, bekommen die Geräte in diesen Netzen keine Adressen. Entscheide, was mit ihnen geschehen soll. Der Filter *nur Aufmerksamkeit* blendet die Karte nicht aus.
  - **Von Hand erledigen.** Die Karte *Von Hand erledigen* (druckbar mit *Liste drucken*) listet, was der Assistent nicht umziehen kann: statische Zuordnungen ohne IP-Adresse (Kea braucht eine) und Optionen mit ungültiger Nummer. Sie zeigt den **Hostnamen aus der ISC-Konfiguration**, nie eine MAC-Adresse, und zwar **nur mit `hosts.leases`** (ein Hostname ist wie die MAC-Adresse personenbezogen); ohne Namen oder ohne dieses Recht siehst du die Art des Eintrags und seine Nummer („Quelle #Nr“). Die Karte selbst sehen auch Konten ohne `hosts.leases`.
  - **DNS und Router auf einer virtuellen IP.** Für jedes Netz, das in Kea neu angelegt wird, kannst du als DNS-Server und als Router für die Geräte *Adresse der Schnittstelle* oder eine **virtuelle IP** dieser Schnittstelle (CARP oder IP-Alias) wählen. Bei einem Firewall-Paar ist eine virtuelle IP die bessere Wahl: Die Geräte behalten beides, wenn der andere Knoten übernimmt. Die Wahl gibt es nur, wo ISC heute die Adresse der Schnittstelle sendet; das Subnetz sammelt seine Werte dann nicht mehr selbst von der Schnittstelle, und die übrigen Werte (Router oder DNS, Zeitserver) werden so ausgeschrieben, wie ISC sie sendete. Eine Adresse, die keine Adresse dieses Netzes ist, wird mit 422 `MIGRATION_OVERRIDE_INVALID` abgelehnt.
  - **Schritt *ISC ist aus, weiter*.** Nachdem du ISC in OPNsense ausgeschaltet hast, liest der Knopf die Firewall jetzt neu (die Dienste und die ISC-Konfiguration, nur Schnittstellennamen; ändert nichts) und sagt: ISC ist **aus**; **gestoppt, aber noch eingeschaltet** für einige Schnittstellen (beim Neustart belegt es Port 67 wieder, schalte es dort auch aus); **läuft noch** (Kea bekommt keinen Socket, OPNexus verhindert das Einschalten); oder **nicht lesbar**. Route `GET /api/hosts/{id}/dhcp/migration/isc-state` (`hosts.read`); sie liest die Firewall frisch und ist deshalb auf einen Aufruf alle 3 Sekunden je Konto begrenzt (`MIGRATION_THROTTLED` sagt, wie lange du warten sollst).
- **Kea-Objekte aus dem Bericht anlegen (Stufe 2, braucht `hosts.prepare`):** Im Bericht für das Ziel Kea bereitet die Karte *Kea-Objekte anlegen* die Objekte **einer Schnittstelle** als eine Änderung vor: zuerst eigene Optionen, dann das Subnetz (mit Bereichen und Optionen), dann die Reservierungen. Du wählst, was gewünscht ist (das Subnetz mit Bereichen und Optionen; die statischen Zuordnungen als Reservierungen; eine Zuordnung ohne Adresse wird nie übernommen, weil OPNsense eine Kea-Reservierung ohne Adresse ablehnt: der Bericht nennt sie *manuell*, gib ihr in ISC eine Adresse oder lege sie von Hand an), und drückst *Änderung vorbereiten*. Der Server liest die ISC-Konfiguration und die Kea-Objekte neu und antwortet mit den Zeilen; sie öffnen sich im üblichen Änderungsdialog (Vorschau mit jedem Wert, Risiken, Freigabepflicht, eine Sicherung, Zurücknehmen bei Fehler, ein Kea-Anwenden). Nur Elemente, die der Bericht *direkt* oder *angepasst* nennt, kommen hinein, nie *manuell* oder *Konflikt*; ein Element, dessen Abhängigkeit fehlt, fällt mit ihr heraus (die Gründe stehen, gezählt, in der Liste). Mehr als 100 Objekte werden mehrere Änderungen derselben Schnittstelle: Wende eine an, bereite dann die nächste vor. Der Plan wird bei jedem Aufruf neu gemacht, ein zweiter Lauf plant also nur, was fehlt: Reservierungen, die es schon gibt (gleiche Adresse und MAC), zählen als *schon in Kea*, und ein zweiter Lauf nach dem Anlegen des Subnetzes hängt neue Reservierungen an dieses Subnetz. **Voraussetzungen** (jede offene blockiert die Vorbereitung; ein nicht lesbarer Zustand zählt als offen): Das Kea-Plugin ist installiert, seine Einstellungen und Objekte sind lesbar; Kea bedient die Schnittstelle noch nicht; Kea steht nicht auf einer manuellen Konfigurationsdatei; die Firewall ist nicht Empfänger einer Kea-Konfigurationssynchronisation (lege die Objekte auf der sendenden Firewall an); die ISC-Konfiguration wird frisch gelesen, und ein Plan, der älter als 5 Minuten ist, wird vom Server abgelehnt, bei der Vorschau und beim Anwenden (auch eine Freigabe, die später benutzt wird: neu planen). Jede dieser Voraussetzungen wird bei der Vorschau und beim Anwenden noch einmal geprüft (Kea wurde inzwischen für die Schnittstelle eingeschaltet oder auf eine manuelle Datei gestellt, der Sync-Partner ist nicht lesbar, das neue Subnetz überschneidet ein vorhandenes), und die Auswahl gilt nur für den Bericht, aus dem sie stammt: Hat er sich inzwischen geändert (die Nummern der Elemente zählen die Zuordnungen der Datei), verlangt der Plan, ihn neu zu lesen. Läuft Kea für andere Schnittstellen, braucht die Änderung eine Bestätigung (eine Konfiguration, die Kea nicht laden kann, stoppt DHCP auf allen). Ein ausgeschalteter, gestoppter Kea-Dienst ist der Normalzustand vor dem Umstieg und kein Fehler. Bereiche, die zusammen nicht in die 255 Zeichen des Feldes passen, bleiben aus dem Plan (verschiebe sie von Hand). OPNexus schaltet **nichts** ein und führt keinen Schritt der Checkliste aus: Sind die Objekte da, arbeitet ein Mensch die Checkliste auf derselben Seite ab (Sicherung, Lease-Zeit, ISC auf allen Schnittstellen aus, dnsmasq-DHCP aus, falls es aktiv ist, **Kea-Einstellungen einmal speichern**, dann Kea ein, prüfen, Weg zurück). Die Objekte lassen sich anlegen, solange dnsmasq-DHCP aktiv ist, aber Kea lässt sich dann nicht einschalten (siehe *Ein DHCP-Dienst pro Firewall*). **Zurücknehmen** geht mit *Rückgängig machen* am Eintrag der Änderung im Verlauf: Eine Gegenänderung löscht die Reservierungen, dann das Subnetz, dann die Optionen (eine Option wird erst nach dem Subnetz und den Reservierungen derselben Änderung gelöscht, die sie nutzen; nutzt sie noch etwas anderes, hält das den Rückgängig-Vorgang an). Lösche übrig gebliebene Optionen, bevor du dieselbe Schnittstelle erneut vorbereitest, sonst werden sie als Duplikat abgelehnt (`dhcp_option_duplicate`); gibt es das Subnetz, aber seine Optionen nicht, sagt der Plan das und lässt das Subnetz in Ruhe. Reservierungen und ihre MAC-Adressen gehören nur mit `hosts.leases` zum Plan (ohne das Recht hat er keine); der Auditeintrag *migration.batch* enthält nur Zahlen, nie Werte oder MAC-Adressen. Der KI-Assistent (MCP) kann die Route nicht benutzen. **Kea in derselben Änderung einschalten (seit 1.45):** Ein Kontrollkästchen in dieser Karte fügt eine letzte Zeile hinzu, die Kea für diese Schnittstelle einschaltet, so dass die Subnetze und der Kea-Schalter in **einer** Freigabe angelegt werden. Wird die Schnittstelle in mehrere Änderungen aufgeteilt (mehr als 100 Objekte), schaltet erst die letzte Kea ein. Hake es nicht an, solange ISC auf einer anderen Schnittstelle noch läuft.
- **Welche Gerätedaten OPNexus zeigt und speichert.** Leases und die ISC-Zuordnungen enthalten MAC-Adressen und Gerätenamen, die auf Personen hinweisen können. OPNexus liest sie von der Firewall, wenn du die Seite öffnest, reicht sie weiter und behält sie nicht: Sie werden weder in die Datenbank noch in das Server-Log oder die Metriken geschrieben, und keine Fehlermeldung enthält sie; die ISC-Zuordnungen hält OPNexus höchstens 15 Sekunden im Arbeitsspeicher des Servers (nie auf der Platte), damit eine Seite die Konfiguration nur einmal herunterlädt. Dein Browser hält sie nur, solange die Seite offen ist. **Das Audit-Protokoll hält fest, dass jemand hingesehen hat:** Jede Ansicht der Lease-Tabelle ist ein Eintrag der Art *dhcp* (Aktion `leases.view`) mit Konto, Firewall, Zeitpunkt, Zeilenzahl und den gelesenen Diensten, nie mit einer Zeile, einem Namen, einer MAC-Adresse oder einem Filtertext. Damit kannst du bei einer Auskunftsanfrage nachvollziehen, wer wann welche Geräteliste gesehen hat. Dasselbe gilt für den CSV-Export von Reservierungen und Zuordnungen (Aktion `csv.export`, nur Zeilenzahl und Dienst, nie eine Zeile); die Dasselbe gilt für die Adresssuche, die Live-Lease-Suche und die Suche nach freien Adressen mit Leases (Aktionen `addresses.search`, `addresses.lease_search`, `addresses.free`: Firewall und Zeilenzahl, nie deine Eingabe), für den Migrationsbericht mit Zuordnungen (`migration.view`), die DHCP-Übersicht mit den ISC-Zuordnungen (`isc.view`) und für die wirksamen Namen des Resolvers (`localdata.view`). **Der KI-Assistent (MCP) sieht diese Daten nicht:** Das Werkzeug `api_get` verweigert die Lease-Tabelle, die DHCP-Übersicht einer Firewall (`GET /api/hosts/{id}/dhcp`, sie listet die ISC-Zuordnungen), CSV-Exporte, die Adresssuche und die lokalen Daten des Resolvers, auch mit einem Token, das sie in OPNexus lesen dürfte, denn die Antworten des Werkzeugs gehen an den Anbieter des Assistenten. DNS-Einträge (`/api/dns/records`) liest `api_get` weiterhin; sie enthalten keine Personendaten. Das Recht `hosts.leases` entscheidet, wer sie sieht: Die eingebauten Rollen Administrator, Operator und Nur-Lesen haben es; **eigene Rollen bekommen es nicht automatisch** und brauchen den Haken in der Rolle; ein API-Token hat es nur mit dem Bereich *admin*, ein Überwachungs-Token mit dem Bereich *read* oder *deploy* kann deine Geräteliste also nicht lesen. Was OPNexus wie bisher speichert: Der Audit-Eintrag einer *Änderung* an einer Reservierung enthält die MAC-Adresse dieser Reservierung, denn sie ist das, was geändert wurde. **Beachte außerdem:** Die Reservierungen selbst (Kea, dnsmasq) zeigt das Netzwerk-Inventar mit der MAC-Adresse schon mit dem Recht `hosts.read`, so war es seit 1.0 und so lesen es Überwachungs-Tokens; wer Reservierungen nicht sehen soll, bekommt `hosts.read` nicht. Neue Ausgaben mit MAC-Adressen (der CSV-Export von Kea-Reservierungen, dnsmasq-Hosts und ISC-Zuordnungen, die Adresssuche) verlangen dagegen `hosts.leases`.
- **Aussperr-Schutz:** Wird die Adresse von OPNexus (oder einer anderen in OPNexus eingetragenen Firewall) per DHCP vergeben, kann eine DHCP-Änderung die Verbindung kappen. Deshalb verlangt die Vorschau wie bei Schnittstellen und Routen die zusätzliche Bestätigung (Haken setzen und den Namen der Firewall eintippen, über die API `acknowledge`), wenn eine Reservierung (dnsmasq-Host, Kea-Reservierung) die Adresse betrifft, mit der OPNexus diese Firewall erreicht, oder die MAC-Adresse ihrer Lease trägt, wenn ein dnsmasq-Bereich oder ein Kea-Pool diese Adresse enthält oder wenn die Änderung die Adresse einer anderen eingetragenen Firewall betrifft. Es zählt jeweils der alte und der neue Stand: Auch Löschen und Verschieben aus einem Bereich heraus fragt nach, und eine neue Reservierung oder ein neuer Bereich über der eigenen Adresse ebenfalls. Welche Adresse OPNexus bei der Firewall hat, fragt OPNexus die Firewall (Zustandstabelle). Lässt sie sich nicht bestimmen (NAT, Tunnel, fehlendes Recht), verlangt jede Änderung an einem Bereich oder Pool die Bestätigung; bei Reservierungen erscheint dann nur ein Hinweis. Die MAC-Adresse der eigenen Lease liest OPNexus ausschließlich für diese Prüfung; sie wird nie angezeigt, gespeichert oder protokolliert. Die Lease-Tabelle wird je Firewall höchstens alle 10 Sekunden und mit höchstens 500 Zeilen gelesen (wie bei der Lease-Liste bleibt nur der Zeitpunkt der letzten Abfrage erhalten); eine Vorschau, die zu früh kommt, eine Tabelle, die nicht antwortet, oder eine längere Tabelle kann die MAC-Adresse nicht bestimmen, und dann erscheint bei einer Reservierung, deren Adresse nicht passt, nur ein Hinweis (öffne die Vorschau nach ein paar Sekunden erneut). Die endgültige Prüfung beim Anwenden läuft neu und wird nicht gedrosselt, die Bestätigung entfällt also nie wegen der Drossel. Nicht geprüft werden Reservierungen über eine Client-ID statt einer MAC-Adresse und das Löschen eines Kea-Subnetzes, dessen Pools die Adresse nicht enthalten.
- **Rückgängig machen:** Nach einer angewendeten Änderung an DNS-Einträgen, Weiterleitungen, DHCP-Hosts, -Bereichen, Kea-Subnetzen oder -Reservierungen bietet das Ergebnis *Rückgängig machen*. Das ist keine Wiederherstellung, sondern eine **Gegenänderung**: Ein angelegtes Objekt wird gelöscht, bei einer Änderung bekommen die geänderten Felder ihre alten Werte zurück, ein gelöschtes Objekt wird mit seinen alten Werten neu angelegt. Sie öffnet denselben Änderungsdialog mit eigener Vorschau, denselben Bestätigungen (auch dem Aussperr-Schutz), der Freigabepflicht und einem eigenen Audit-Eintrag; OPNexus schreibt nie von selbst. Was die Firewall beim Löschen mitgelöscht hat, kommt nicht zurück: Bei einem Host-Eintrag mit Alias-Namen weist das Ergebnis darauf hin. Hat sich das Objekt inzwischen geändert, zeigt die Vorschau den heutigen Stand. Für alles andere bleibt die Sicherung vor der Änderung (ihre Nummer steht im Ergebnis) der Weg zurück.
- **Sammeländerung (API; die Oberfläche ist der CSV-Import weiter unten):** Bis zu 100 Änderungen an DNS-Host-Einträgen, Weiterleitungen, DNS over TLS, dnsmasq-Hosts und -Bereichen sowie Kea-Subnetzen, -Reservierungen und eigenen Optionen **einer** Firewall lassen sich mit `POST /api/hosts/{id}/network/batches/preview` und `POST /api/hosts/{id}/network/batches` gemeinsam prüfen und anwenden (die Oberfläche öffnet den Dialog dafür aus dem CSV-Import, siehe den nächsten Eintrag). Die Vorschau prüft jede Zeile wie eine Einzeländerung, dazu was die Zeilen einander tun (dieselbe Adresse oder MAC-Adresse doppelt reserviert, dasselbe Subnetz doppelt, ein Subnetz löschen, das noch Reservierungen nutzen, einen Host-Eintrag samt Alias-Namen löschen, derselbe Name oder dieselbe Adresse bei zwei dnsmasq-Hosts: `batch_duplicate_dhcp_host`), und gibt ein Token für die ganze Sammeländerung zurück. Das Anwenden braucht dieselben Bestätigungen wie eine Einzeländerung (die Risiken aller Zeilen stehen zusammen da; bestätige sie mit dem Namen der Firewall) und die Freigabepflicht, wenn sie eingeschaltet ist. Alles oder nichts wird **vor** dem ersten Schreiben entschieden: Eine Sperre oder ein Fehler in irgendeiner Zeile lehnt die ganze Sammeländerung ab. Danach sichert OPNexus einmal die Konfiguration, schreibt die Zeilen der Reihe nach (eine Kea-Reservierung darf auf das Subnetz zeigen, das eine frühere Zeile anlegt), wendet jeden Dienst einmal an und liest jede Zeile zurück. Schlägt ein Schreiben fehl, wird alles davor Geschriebene in umgekehrter Reihenfolge zurückgenommen und **nichts angewendet**, die laufende Konfiguration bleibt also wie sie war; gelingt auch das nur zum Teil, lautet die Antwort `NETWORK_BATCH_PARTIAL`, es gibt einen Alarm und der Verlauf nennt die übrig gebliebenen Objekte. Die ganze Sammeländerung hält die globale Richtliniensperre (Wiederherstellungen und Ausrollungen warten) und dauert höchstens etwa 270 Sekunden. Ein gelöschtes Objekt mit Werten, die OPNexus nicht liest (als Risiko angezeigt), kommt beim Zurücknehmen ohne diese Werte zurück. Das erneute Lesen der Firewall vor dem ersten Schreiben ist auf 60 Sekunden begrenzt (dauert es länger, wird nichts geschrieben: `NETWORK_BATCH_PLAN_TIMEOUT`), und die Zeit von etwa 270 Sekunden zählt ab dem Start des Aufrufs. Nach einer Anfrage mit falschem Token lehnt dieselbe Firewall den nächsten Aufruf 5 Sekunden lang ab. Bei Risiken muss der Aufruf die bestätigten Risiken nennen (`acknowledged_risks`); die Genehmigungsanfrage zeigt, wie viele Risiken zu bestätigen sind. Bezeichnungen, Kommentare und Werte mit Steuer- oder unsichtbaren Zeichen (etwa Umkehrzeichen der Schreibrichtung oder Leerzeichen der Breite null) werden abgelehnt. **Datenschutz:** Der Eintrag der Sammeländerung im Verlauf enthält nur Codes und Zeilennummern (nie den Fehlertext der Firewall, der Werte enthalten kann); die Einträge je Objekt enthalten die Werte vor und nach der Änderung, genau wie die einer Einzeländerung. **Einstellungen als letzte Zeilen (seit 1.45).** Eine Sammeländerung kann auch die Einstellungen eines Dienstes ändern: die Arten `kea_settings`, `unbound_settings` und `dnsmasq_settings`, je Art höchstens eine Zeile, immer die **letzten** Zeilen. Eine Einstellungszeile kann nur ändern (`set`), nie anlegen oder löschen, trägt keine UUID und kein `$ref`. Auch die Art `kea_peer` (die Kea-HA-Partner) ist jetzt Teil einer Sammeländerung; sie umfasst also 9 Tabellenarten und 3 Einstellungsarten. Die Vorschau lehnt eine Sammeländerung ab mit einer Einstellungszeile, deren Aktion nicht `set` ist (`settings_action`), mit UUID (`settings_uuid`), doppelt für dieselbe Art (`settings_twice`), nicht am Ende (`settings_not_last`) oder mit `$ref` (`settings_ref`); zwei Zeilen, die einen Kea-Peer mit demselben Namen oder derselben URL anlegen, sind eine Sperre. Die Schutzregeln der Einzeländerung gelten auch für die Einstellungszeile (zum Beispiel die Sperren der Kea-Hochverfügbarkeit, beurteilt gegen die Peers, die dieselbe Sammeländerung anlegt). **Speichern ohne Anwenden (seit 1.45).** Eine Sammeländerung, die nur Kea-Zeilen enthält, kann `defer_apply` setzen: Die Zeilen werden geschrieben und zurückgelesen, Kea wird aber nicht neu konfiguriert, und der Zustand ist *Gespeichert, nicht angewendet* (jede andere Zeile mit `defer_apply` wird abgelehnt: `defer_kea_only`). Angewendet wird später mit `POST /api/hosts/{id}/network/batches/{batch_id}/apply` (`hosts.operate`; keine eigene Freigabe, der freigegebene Schritt ist das Speichern, das Register bleibt also bei 41 Routen). Eine gespeicherte Sammeländerung lässt sich vor dem Anwenden nicht zurücknehmen. Nach einer Stunde gilt sie als unfertig, und die nächste Sammeländerung auf dieser Firewall zeigt einen Hinweis darauf. **Rückgängig machen (seit 1.45).** Die Gegen-Sammeländerung einer Rücknahme stellt Einstellungszeilen als letzte Zeile zurück. Die Oberfläche bietet die Sammeländerung aus dem CSV-Import, aus dem Umstieg von ISC auf Kea (Kontrollkästchen *Kea in derselben Änderung einschalten*, siehe oben) und aus dem Assistenten *HA einrichten* an.
- **CSV-Export und -Import (DNS und DHCP).** Die Karte *CSV-Export und -Import* auf der DNS-Seite (Host-Einträge von Unbound) und dieselbe Karte auf der DHCP-Seite (Kea-Reservierungen, dnsmasq-Hosts und, nur als Export, die Zuordnungen des ISC-Plugins) lädt die Objekte **einer** Firewall als CSV-Datei herunter und liest eine geänderte Datei wieder ein. *Export:* Die Datei ist UTF-8 mit Byte-Order-Mark, durch Kommas getrennt, mit Windows-Zeilenenden, damit Excel sie mit Umlauten öffnet; die Spalten sind `hostname, domain, rr, server, mx, mxprio, txtdata, ttl, addptr, description, enabled` (DNS; `enabled` ist 1 oder 0, und eine Datei darf die Spalte weglassen, wie die Dateien eines früheren Exports: Die Einstellung eines vorhandenen Eintrags bleibt dann, deshalb bringt eine auf eine andere Firewall kopierte Datei abgeschaltete Einträge als abgeschaltet mit), `subnet, ip_address, hw_address, client_id, hostname, description` (Kea; `subnet` ist das Netz wie `192.0.2.0/24`), `host, domain, ip, hwaddr, client_id, lease_time, descr` (dnsmasq) und `interface, mac, ipaddr, hostname, descr` (ISC). Sie enthält höchstens 5000 Zeilen (eine längere Liste wird abgeschnitten; die Oberfläche warnt dann, dass die Datei nicht vollständig ist, und die Antwort trägt den Header `X-OPNexus-Truncated: 1`). Der Export der DNS-Einträge braucht `hosts.read`; die drei Listen mit Geräten (MAC-Adressen und Namen) brauchen `hosts.leases` und werden wie ein Blick ins Audit-Log geschrieben (Art *dhcp*, Aktion `csv.export`: Konto, Firewall, Zeilenzahl und Dienst, **nie** eine Zeile), höchstens einer je 5 Sekunden und Konto und Firewall. Der KI-Assistent (MCP) kann sie nicht herunterladen. *Formelschutz:* Eine Zelle, die mit `=`, `+`, `-`, `@`, einem Tabulator oder einem Zeilenumbruch (CR) beginnt, würde Excel als Formel ausführen; der Export setzt ihr ein Apostroph voran. Der Export schreibt jeden Wert als einfachen Text ohne Steuerzeichen und auf 255 Zeichen gekürzt (mehr kann OPNexus selbst nicht schreiben); ein längerer Wert auf der Firewall (ein langer TXT-Eintrag) erscheint deshalb gekürzt, und **eine unveränderte Datei meldet beim Einlesen für jede Zeile „unverändert“**, weil die Werte der Firewall in derselben Form verglichen werden. Eine Zelle, die Du änderst, wird so geschrieben, wie Du sie getippt hast (höchstens 255 Zeichen). *Import:* Wähle die Datei auf der Karte; OPNexus liest sie, **schreibt nichts** und zeigt eine Zeile je Datensatz: *neu*, *Änderung* (mit altem und neuem Wert), *unverändert* oder *Fehler* (mit der Zeilennummer in Deiner Datei und dem Grund, etwa *Zeile 7: Die MAC-Adresse ist ungültig*). Die Datei darf UTF-8 sein (mit oder ohne Byte-Order-Mark), UTF-16 mit Byte-Order-Mark oder Windows-1252 (das alte Excel-Format); das Trennzeichen (Komma, Semikolon oder Tabulator) wird an der Kopfzeile erkannt; die Kopfzeile muss genau die Spalten der Art enthalten (Reihenfolge frei, keine fehlt, keine unbekannte, keine doppelt). Höchstens 256 KiB und 100 Datenzeilen je Datei; eine Datei mit einem NUL-Byte wird abgelehnt. Erst danach reicht *Prüfen und anwenden* die Zeilen an die **Sammeländerung** weiter (dieselbe Vorschau mit den Prüfungen jeder Zeile, dieselben Bestätigungen, die Genehmigungspflicht, eine Sicherung, alles oder nichts); eine Datei mit Fehlerzeile lässt sich nicht anwenden, korrigiere die Zeile und lies die Datei neu ein. Eine Zeile wird über ihren Schlüssel einem vorhandenen Objekt zugeordnet: DNS-Einträge über `hostname`, `domain` und `rr`; Kea-Reservierungen über `subnet` und MAC-Adresse (oder Client-ID, wenn die MAC-Adresse leer ist); dnsmasq-Hosts über die MAC-Adresse (oder `host` und `domain`, wenn sie leer ist). Eine MAC-Adresse, die zu einem Host ohne MAC-Adresse auf der Firewall hinzukommt (gleicher `host` und `domain`), ändert diesen Host, statt einen zweiten anzulegen. Eine Zeile, die einem dnsmasq-Host einen Namen oder eine Adresse geben würde, die ein **anderer** Host der Firewall oder eine andere Zeile der Datei schon hat, wird abgelehnt (so entsteht durch eine in der Datei geänderte MAC-Adresse kein Duplikat; um einen Namen auf eine andere MAC-Adresse umzuziehen, ändere den Host in OPNsense). Zwei Kea-Subnetze mit demselben Netz werden als mehrdeutig abgelehnt (die Zeile sagt es). Eine Kea-Reservierung, die auf der Firewall MAC-Adresse **und** Client-ID hat, übersteht den Rundweg nicht: Ihre Zeile in der Datei nennt beide, und der Import lehnt eine solche Zeile ab; nimm eines von beiden. Eine Zeile, deren Schlüssel es gibt, ändert nur die Zellen, die abweichen; eine leere Zelle ist ein Wert (sie leert das Feld), außer einem leeren `addptr`, das die Einstellung unberührt lässt. **Der Import löscht nie:** Ein Objekt, das nicht in der Datei steht, bleibt. *Formelschutz beim Import:* Eine Zelle, deren erstes Zeichen `=`, `+`, `-` oder `@` ist (die Vollbreiten-Formen zählen mit), wird abgelehnt (eine Kopie einer exportierten Datei funktioniert weiter, weil eine Zelle akzeptiert wird, die dem Wert entspricht, den die Firewall schon hat); eine Zelle, die mit Tabulator oder Zeilenumbruch beginnt, wird immer abgelehnt, ebenso Zellen mit einem Steuer- oder unsichtbaren Zeichen irgendwo darin (Zeilenumbruch, vertikaler Tabulator, Next-Line-Zeichen und ähnliche) und Zellen, die mit einem anderen Leerraum als einem einfachen Leerzeichen beginnen (ein geschütztes Leerzeichen sieht man nicht und könnte eine Formel verbergen). **Datenschutz:** Weder das Log noch das Audit-Log enthalten einen Zellwert der Datei; die Audit-Einträge der angewendeten Zeilen sind die der Sammeländerung (Werte davor und danach, wie bei einer Einzeländerung). Der Import ist kein neuer Schreibweg: Er nutzt die Sammeländerung und deren Rechte (*vorbereiten* für die Vorschau, *ausführen* zum Anwenden).
- **Eigene DHCP-Optionen, Netzwerk-Boot (PXE) und Tags:** Die Karte *DHCP-Optionen und Netzwerk-Boot* auf *Netzwerk › DHCP › Dienst* listet für jeden installierten DHCP-Dienst die Objekte, die einem Client mehr sagen als Adresse und Gateway: bei Kea die **eigenen Optionen** (Code, Kodierung, Wert, Beschreibung), bei dnsmasq die **Optionen** (eine Nummer oder ein Name, die Schnittstelle oder das Tag, für die sie gelten, der Wert oder ein zu setzendes Tag), die **Boot-Einträge** (Dateiname, Servername, Serveradresse, Schnittstelle, Tag) und die **Tags**. Anlegen, Ändern und Löschen laufen wie jede DHCP-Änderung: Vorschau, Neustart-Hinweis, Freigabepflicht, Sicherung und Audit-Eintrag, und das Ergebnis bietet *Rückgängig machen*. Ein Kea-Subnetz und eine Kea-Reservierung haben jetzt mehr Felder: die Suchdomänen, die Zeitserver, den TFTP-Servernamen (`option_data.tftp_server_name`), den Namen der Boot-Datei (`option_data.boot_file_name`), die klassenlosen statischen Routen, die statischen Routen, *Client-ID vergleichen*, die Ping-Prüfung (Subnetz) und eine Liste eigener Optionen, die der Eintrag zusätzlich sendet (*Eigene Optionen*, ausgewählt aus den Optionen der Firewall). Die Vorschau nennt das Objekt und hält in diesen Fällen an: **Löschen einer Option oder eines Tags, auf das ein Subnetz, eine Reservierung oder eine dnsmasq-Option noch verweist** (eine Sperre: OPNsense dürfte seine Konfiguration nicht mehr anwenden können, live noch `UNCHECKED`; die Felder, die die Verwender nennen, sind aus dem Modell der Firewall abgeleitet; OPNexus liest zuerst die Verwender, wo die Liste sie nicht nennt einzeln, höchstens 150 Abfragen; kann es nicht alle lesen und findet keinen, verlangt die Vorschau stattdessen eine zusätzliche Bestätigung); **eine zweite Kea-Option mit derselben Beschreibung oder ein zweites dnsmasq-Tag mit demselben Namen** (eine Sperre; die Firewall würde sie mit einem nackten Fehler ablehnen); ein fehlender Pflichtwert; ein Anführungszeichen oder ein Backslash in einem Kea-Textfeld (Suchdomäne, TFTP-Servername, Name der Boot-Datei, Domainname, Optionswert), weil es die erzeugte Kea-Konfiguration vermutlich zerbräche, sodass Kea nicht startet (live noch nicht belegt); Daten einer eigenen Kea-Option, die nicht zu ihrer Kodierung passen (eine Zahl außerhalb des Bereichs von `uint8`, `uint16`, `uint32` oder `int32`, eine Adressliste mit einer falschen Adresse, ein Boolean, der nicht true/false/0/1 ist, ungerade oder nicht hexadezimale Ziffern, ein Hostname mit einem ungültigen Teil, ein Text über 255 Bytes; OPNexus beurteilt die Option so, wie sie nach der Änderung aussieht, deshalb wird auch eine Änderung nur der Daten oder nur der Kodierung geprüft, und ein Anlegen ohne Kodierung gegen die Vorgabe der Firewall; Hex-Ganzzahlen (`0x1F`), Listen von Hostnamen und Hex-Oktette mit einer Ziffer werden akzeptiert, sind aber live noch nicht erprobt); und ein Komma oder Leerzeichen in einem dnsmasq-Tag-Namen, im Tag, das eine Option setzt, sowie in einem Boot- oder Servernamen (Fehler `NETWORK_FIELD_INVALID` in allen Fällen; ein dnsmasq-Optionswert darf Kommas und Leerzeichen enthalten). Nach einer Änderung an Kea oder an einer dnsmasq-Option, einem Boot-Eintrag oder Tag schaut OPNexus bis zu etwa sechs Sekunden lang nach, ob der Dienst noch läuft; ist er eingeschaltet, aber gestoppt, sagt das Ergebnis, dass die Änderung nicht bestätigt ist (läuft noch nicht oder ist gestoppt). Ändert sich ein Boot-Wert (ein Boot-Eintrag, der Name der Boot-Datei, der TFTP-Servername oder der Next-Server), erscheint eine Warnung: Clients übernehmen die neuen Werte bei der nächsten Lease-Erneuerung oder beim nächsten Start, und falsche Werte hindern einen Client am Start über das Netzwerk. Sie sagt, ob OPNexus in diesem Netz eine aktive Lease gesehen hat; die Leases liest es nach den Regeln des Aussperr-Schutzes (nur Adressen, höchstens alle 10 Sekunden, höchstens 500 Zeilen, nichts wird angezeigt, gespeichert oder protokolliert) und sagt, dass es nicht prüfen konnte, wenn es sie nicht lesen kann. Auf dem empfangenden Knoten eines Kea-Sync-Paares sind diese Änderungen gesperrt, bei einem dnsmasq-Paar warnen sie nur, wie bei jedem anderen Objekt des Dienstes; der Aussperr-Schutz gilt hier nicht (die Objekte tragen keine Adresse). Die Karte *Prüfungen* hat zwei weitere Prüfungen, beide nur Hinweise: **Eigene Option ohne Verwendung** (eine Kea-Option, die kein Subnetz und keine Reservierung aufführt, sie wird also nie gesendet) und **Boot-Datei ohne Server** (ein Kea-Subnetz oder eine Reservierung mit Boot-Datei, aber weder TFTP-Servername noch Next-Server; eine Reservierung erbt beides von ihrem Subnetz). Sie entfallen, solange Kea ausgeschaltet ist, und bleiben mit dem Grund offen, wenn sich die Objekte nicht alle lesen ließen. Diese Objekte sind nicht Teil von *Abgleich*. Eigene Kea-Optionen können Teil einer Sammeländerung sein (ein Umstieg legt sie so an); dnsmasq-Optionen, Boot-Einträge und Tags nicht. Der API-Benutzer braucht die Rechte, die die DHCP-Objekte schon brauchen (*Services: Dnsmasq DNS/DHCP: Settings* und *Services: DHCP: Kea(v4)*); es gibt kein neues Recht.
- **Ein DHCP-Dienst pro Firewall:** Kea, dnsmasq und ISC können nicht zusammen auf einer Firewall Adressen vergeben: alle brauchen den UDP-Port 67 (dnsmasq und ISC binden ihn auf jeder Adresse, Kea auf seiner Schnittstellenadresse), der später gestartete hat also keinen Socket. Live auf OPNsense 26.7.10 läuft Kea dann, ohne jemanden zu beantworten, oder dnsmasq bleibt aus (und mit ihm DNS, wo dnsmasq es beantwortet). OPNexus **blockiert** deshalb das Einschalten von Kea, solange ein dnsmasq-DHCP-Bereich aktiv ist, und **blockiert** das Anlegen eines dnsmasq-DHCP-Bereichs, solange Kea eingeschaltet ist (egal auf welcher Schnittstelle; die dnsmasq-Einstellung, die getrennte Schnittstellen erlauben würde, wird nicht gelesen). **ISC zählt auf jeder Schnittstelle**, nicht nur auf der, die es bedient: ISC dhcpd hält den Port auf allen Adressen, solange es also irgendwo läuft (live auf OPNsense 26.7.10: Kea lief auf einer anderen Schnittstelle ohne Socket, dnsmasq blieb aus), blockiert OPNexus das Einschalten von Kea und das Anlegen eines dnsmasq-Bereichs (`kea_blocked_by_isc`, `dnsmasq_blocked_by_isc`); ein ISC auf der Schnittstelle von Kea selbst ist der übliche Schnittstellenkonflikt und wird nur einmal gezeigt. Ein ISC, der installiert und ausgeschaltet ist, aber noch für die Schnittstelle eingerichtet ist (oder für irgendeine Schnittstelle, wenn du einen dnsmasq-Bereich anlegst oder Kea einschaltest), ist ein Risiko, das du bestätigst (`dhcp_isc_configured_inactive`): Wieder eingeschaltet würde er ebenfalls den UDP-Port 67 belegen. Die Häkchen von ausgeschalteten Schnittstellen zählen dafür nicht mit (seit 1.45). Lässt sich der Zustand von Kea oder ISC nicht lesen, ist die Änderung ein Risiko, das du bestätigst. Die Vorschau zum Einschalten von Kea fragt die Firewall, welche Dienste in diesem Moment laufen (ein Dienst, den du vor einer Minute ausgeschaltet hast, blockiert nicht mehr), und nachdem OPNexus DHCP-Daten geändert hat, liest es die DHCP-Seite der Firewall sofort neu, damit Pool-Auslastung und Pool-Alarm einem neuen Kea-Pool folgen, ohne auf den 15-Minuten-Lauf zu warten. Nach einer Änderung an einem dnsmasq-Bereich oder -Host schaut OPNexus noch einmal, ob dnsmasq läuft: Ein dnsmasq, das nicht zurückkam, macht die Änderung *unbestätigt* (`dnsmasq_not_running`) statt bestätigt. Die DHCP-Prüfungen führen *Kea und dnsmasq beide eingeschaltet* und *ISC und Kea oder dnsmasq verteilen beide Adressen* als Fehler. Schalte zuerst den anderen Dienst aus: Bereiche entfernen oder deaktivieren (dnsmasq) oder Kea in den Kea-Einstellungen ausschalten. Beim Umstieg von ISC auf Kea kannst du die Kea-Objekte anlegen, während dnsmasq-DHCP oder ISC aktiv ist, schalte dnsmasq-DHCP aber aus, und ISC **auf allen Schnittstellen der Firewall**, bevor du Kea einschaltest. Bedient ISC mehr als eine Schnittstelle, verschiebe zuerst alle (Bericht und Batch sagen es mit einem Hinweis): Eine Schnittstelle, die bei ISC bleibt, verliert ihr DHCP, sobald Kea startet. Beachte außerdem: Eine eigene Kea-Option erreicht **jeden** Client ihres Subnetzes, auch einen, der sie nicht angefragt hat, während ISC eine Option nur schickte, wenn der Client sie anfragte; nach dem Umzug können Clients mehr erhalten als vorher (der Bericht sagt das mit einem Hinweis, wenn Optionen verschoben werden).
- **Kea-Einstellungen:** Die Karte *Kea-Einstellungen* auf *Netzwerk › DHCP › Dienst* (sichtbar, wenn Kea installiert ist) zeigt die vier allgemeinen Einstellungen von Kea: ob es eingeschaltet ist, welche Netze es bedient, die Lease-Dauer in Sekunden und ob OPNsense die Firewall-Regeln für DHCP anlegt, und seit 1.45 die Zeile *Hochverfügbarkeit*. *Ändern* öffnet den üblichen Änderungsdialog (Vorschau, Neustart-Hinweis, Freigabepflicht, Sicherung, Audit-Eintrag, *Rückgängig machen*); seit 1.45 enthält er auch die drei HA-Felder (siehe *Kea-Hochverfügbarkeit ändern*); mehr von Keas Konfiguration lässt sich hier nicht ändern. Die Vorschau schützt vor Änderungen, die ein Netz abschneiden. Sie **blockiert** die Änderung, solange Kea auf der Firewall von Hand konfiguriert ist (eine handgeschriebene Konfiguration fasst OPNexus nicht an; dieselbe Sperre gilt für jedes Kea-Subnetz, jede Reservierung und jede Option, weil Kea in OPNsense gespeicherte Objekte dann ignoriert), solange dnsmasq überhaupt Adressen vergibt oder ISC auf irgendeiner Schnittstelle läuft, wenn Kea eingeschaltet werden soll (siehe *Ein DHCP-Dienst pro Firewall*), und solange dnsmasq oder ISC in einem Netz, das Kea übernehmen würde, schon Adressen vergibt (zwei DHCP-Server in einem Netz geben Clients widersprüchliche Antworten; ein dnsmasq-Bereich mit der Schnittstelle *Beliebig* zählt für das Netz, in dem seine Adressen liegen); schalte den anderen Dienst vorher aus. Ein ISC, der installiert ist, aber nicht läuft und trotzdem für das Netz eingerichtet ist, blockiert nicht, muss aber bestätigt werden (ein späterer Start ergäbe zwei Server). Sie **verlangt eine Bestätigung**, wenn DHCP für ein Netz mit Reservierungen oder Leases aufhören würde (Kea aus: jedes Netz, auch eines hinter einem Relay, das keine Schnittstellenadresse zeigt; ein Netz aus der Liste genommen: dessen Netze und, weil nichts sagt, wo sie bedient werden, die ohne bekannte Schnittstelle; Leases, die sich nicht zählen lassen, gelten als vorhanden; ebenso ein Kea, dessen Subnetze oder Reservierungen sich nicht lesen ließen), wenn die Firewall-Regeln ausgeschaltet werden (ohne eigene Regeln bekommen Clients dann keine Adresse) und wenn die Adresse, mit der OPNexus die Firewall erreicht, in einem Netz liegt, das seinen DHCP-Dienst verliert. Sie **warnt**, dass die Firewall bei jedem Speichern der Kea-Einstellungen Router, DNS- und NTP-Server der Netze, die ihre Optionen automatisch sammeln, auf ihre eigene Adresse dort setzt, und nennt jedes Netz mit altem und neuem Wert. Auf dem empfangenden Knoten einer Kea-HA-Synchronisation ist die Änderung blockiert, wie jede Kea-Änderung.
- **Rückgängig machen aus dem Verlauf:** Im *Audit* und im Änderungsbericht steht *Diese Änderung zurücknehmen* an einer abgeschlossenen Änderung eines DNS- oder DHCP-Objekts und an einer abgeschlossenen Sammeländerung (für Konten, die Änderungen vorbereiten dürfen, `hosts.prepare`). Anders als *Rückgängig machen* im Ergebnis geht das auch später, deshalb vergleicht OPNexus zuerst die Firewall mit dem Verlauf: Das Objekt muss noch haben, was die Änderung hinterlassen hat (bei einer Änderung: die Felder, die sie gesetzt hat; bei einem angelegten Objekt: die Werte, mit denen es angelegt wurde; ein gelöschtes Objekt muss noch fehlen). Hat jemand es seitdem geändert, wird nichts vorbereitet und die Meldung nennt die Felder, die abweichen (nie ihre Werte), weil das Zurücknehmen eine neuere Änderung überschreiben könnte. Sonst öffnet sich die Gegenänderung im normalen Dialog mit derselben Vorschau, denselben Bestätigungen, der Freigabepflicht und einem eigenen Audit-Eintrag; bei einer Sammeländerung öffnet sich der Sammeldialog mit den Zeilen in umgekehrter Reihenfolge (ein Subnetz, das zurückkommt, wird vor den Reservierungen angelegt, die es nannten). Auch Einzeländerungen an Host-Aliasen, Zugriffslisten, Domain-Overrides, eigenen DHCP-Optionen, Boot-Einträgen, Tags und Kea-HA-Partnern (Peers) lassen sich zurücknehmen, und eine Änderung der Einstellungen von Unbound, dnsmasq oder Kea wird zurückgenommen, indem die alten Werte zurückgesetzt werden (nur solange die Einstellungen noch haben, was die Änderung hinterlassen hat). Ein Objekt, das auf ein anderes verweist (das Host-Override eines Alias, das Tag einer Option, die Optionen eines Subnetzes), kommt nur zurück, solange das andere noch da ist (`parent_gone`), und eine eigene Option oder ein Tag, die noch jemand nutzt, wird nicht gelöscht (`referenced`). Nicht angeboten wird es für Einträge, die nicht als angewendet endeten, für Änderungen mit geheimen Werten, für einzelne Zeilen einer Sammeländerung (nimm die Sammeländerung zurück), für andere Objektarten (Schnittstellen, VLANs usw.) und für ein angelegtes Objekt aus einer früheren Version (sein Eintrag nennt das Objekt nicht). Abgelehnt wird auch, wenn die Änderung schon zurückgenommen wurde (die Gegenänderung hinterlässt eine Markierung in ihrem eigenen Eintrag, ein zweites *Zurücknehmen* geht also nicht, es sei denn, die Gegenänderung wurde selbst zurückgenommen), wenn das Neuanlegen ein Duplikat ergäbe (ein Objekt mit derselben Adresse, MAC-Adresse oder demselben Namen gibt es wieder), wenn das Zurücksetzen eines Werts mit einem anderen Objekt zusammenstieße, das ihn jetzt hat, wenn ein Subnetz gelöscht würde, das noch Reservierungen hat, und wenn das Objekt dazwischen erneut geändert und wieder zurückgeändert wurde. Geht dabei etwas endgültig verloren (die DNS-Aliase eines gelöschten Hosts werden nicht wiederhergestellt), sagt der Dialog es. Die Prüfung gilt für den Moment des Öffnens; die Vorschau zeigt die Änderung, wie sie beim Anwenden ist. Das Ergebnis einer Sammeländerung listet jede Zeile mit dem, was zurückgelesen wurde, und bietet *Sammeländerung zurücknehmen*. Die Schnittstelle dahinter ist `GET /api/hosts/{id}/network/undo/{eintrag}` (`audit.read`, `hosts.read` und `hosts.prepare`, begrenzt wie das Vorbereiten einer Änderung; für MCP-Clients nicht angeboten): Sie liest nur; eine Ablehnung ist `NETWORK_UNDO_REFUSED` mit einem `reason`. Der Dialog, den sie öffnet, trägt eine Markierung mit dem Eintrag, der zurückgenommen wird; OPNexus prüft beim Anwenden (und beim Anfordern einer Freigabe) noch einmal, dass genau die Gegenänderung dieses Eintrags angewendet wird. Hast du im Dialog ein Feld geändert, entfällt die Markierung und die Änderung wird als gewöhnliche angewendet; eine Anfrage, die sie noch nennt, wird mit `marker_mismatch` abgelehnt.
- **Lease übernehmen:** In der Karte *Leases* hat jede dynamische Lease von dnsmasq und Kea die Zeilenaktion *Als Reservierung übernehmen* (nur mit dem Recht, Änderungen vorzubereiten). Sie öffnet den normalen Änderungsdialog mit Adresse, MAC-Adresse und Name der Lease, bei Kea mit dem Subnetz, in dem die Adresse liegt. Liegt sie in keinem Kea-Subnetz oder hat die Lease keine MAC-Adresse, gibt es die Aktion nicht; ISC-Leases lassen sich nicht übernehmen, ISC ist nur lesbar. Geschrieben wird erst nach Vorschau und Anwenden, mit allen Bestätigungen und Freigaben.
- Ein Abschnitt, für den die Firewall-Version keine API anbietet, erscheint als nicht verfügbar, statt die Seite scheitern zu lassen.
- **Gespeicherte Kopie der DHCP-Konfiguration:** Alle 15 Minuten legt OPNexus von jeder aktiven Firewall eine Kopie der DHCP-*Konfiguration* an (Schnittstellen, virtuelle IPs, dnsmasq-Hosts und -Bereiche, Kea-Subnetze und -Reservierungen, welcher Dienst läuft; bei ISC die Bereiche und statischen Zuordnungen aus der neuesten Sicherung, die OPNexus hat, wenn sie höchstens 7 Tage alt ist; dafür wird die Konfiguration nie extra heruntergeladen). Die Kopie enthält **keine Leases** und keine Geheimnisse (kein CARP-Passwort, kein Kea-DDNS-Schlüssel, kein ISC-DDNS- oder OMAPI-Schlüssel). Mit ihr arbeiten die Adressübersicht und die Konflikt-Hinweise; die DHCP-Seite selbst liest die Firewall weiter live. Hat eine ISC-Firewall keine Sicherung, die jünger als 7 Tage ist, fehlen ihre ISC-Adressen in der Übersicht, bis wieder eine Sicherung existiert. Die Kopie wird alle 15 Minuten erneuert: Nach einer Änderung (Reservierung, Bereich) kann die Übersicht bis zu 15 Minuten den alten Stand zeigen; die DHCP-Seite selbst liest die Firewall immer live.
- **Adressübersicht (Menü *Adressen*):** Ein Suchfeld über alle Firewalls, die Du sehen darfst. Gib eine Adresse (`192.0.2.20`), ein Netz (`192.0.2.0/24`), einen Namen oder einen Namensteil ein, oder, mit dem Recht Leases zu sehen (`hosts.leases`), eine MAC-Adresse (in jeder Schreibweise). Gesucht wird erst nach dem Absenden, mit mindestens 2 Zeichen; angezeigt werden höchstens 500 Treffer. Jeder Treffer nennt die Firewall, die Quelle (Schnittstelle, virtuelle IP, DNS-Host, dnsmasq-Host oder -Bereich, Kea-Subnetz oder -Reservierung, ISC-Bereich oder -Zuordnung, Portweiterleitung, 1:1-NAT), die Adresse und den Namen. Ziele von Portweiterleitungen und 1:1-NAT siehst Du nur mit `policy.read`. Die Zeilenaktion *Öffnen* führt zur Seite, auf der das Objekt liegt. Die Übersicht arbeitet mit den gespeicherten Kopien (höchstens etwa 15 Minuten alt, das Alter steht je Firewall dabei) und fragt keine Firewall.
  - **Personenbezogene Daten:** MAC-Adressen und statische ISC-Zuordnungen erscheinen nur mit `hosts.leases`. Ohne das Recht fehlen sie in der Tabelle und in den Konflikt-Hinweisen, und die Befehlspalette zeigt sie nie. Jede Suche, die solche Daten zeigt, steht im Audit-Log (Firewall und Zeilenzahl, nie das, was Du getippt hast). Die Zeilenaktion *Lease live suchen* (mit `hosts.leases`) fragt die Firewalls der Treffer jetzt nach ihren aktiven Leases, bei höchstens 10 Firewalls gleichzeitig und gedrosselt wie die Lease-Tabelle; das Ergebnis bleibt auf dem Bildschirm und wird weder gespeichert noch protokolliert. Auch der Suchtext wird im Anfrage-Protokoll des Servers geschwärzt (`q=***`): Eine MAC-Adresse oder ein Gerätename, den Du eintippst, landet nie im Container-Log.
  - **Konflikte:** Die Karte nennt *dieselbe Adresse für zwei MAC-Adressen reserviert* (innerhalb eines Clusters oder auf einer Firewall ohne Cluster; Firewalls anderer Cluster oder Standorte werden nie miteinander verglichen), *zwei DHCP-Server mit überlappenden Bereichen* im selben Netz (nur Kea und dnsmasq; läuft Kea HA auf beiden Knoten eines Clusters, ist es kein Befund; ISC wird nicht beurteilt), *eine Reservierung auf der eigenen Adresse einer Firewall* und *ein Name mit zwei Adressen*. Das sind Hinweise, keine Fehler: OPNexus ändert nichts.
  - **Freie Adressen:** Du wählst eines der Netze, in denen deine Firewalls stehen (die Liste entsteht aus ihren Schnittstellen; eine Firewall musst du nicht wählen). Die Karte nennt die nächsten freien Adressen dieses Netzes (höchstens 50) und überspringt Netz- und Broadcast-Adresse. Alle Firewalls werden zusammen beurteilt: Eine Adresse ist belegt, wenn irgendeine Firewall sie benutzt (Schnittstelle, virtuelle IP, Verwaltungsadresse, Reservierung, DNS-Eintrag, NAT-Ziel) oder aus einem DHCP-Bereich vergibt. Mit `hosts.leases` zählen auch die aktiven Leases der Firewalls in diesem Netz als belegt; lassen sie sich gerade nicht lesen, sagt die Antwort, dass sie nur auf der Konfiguration beruht. Beachte: Bei einem Konto mit `hosts.leases` liest diese Suche die Lease-Tabellen dieser Firewalls live (gedrosselt wie die Lease-Tabelle) und steht wie jede andere Ansicht von Leases im Audit-Log.
- **Bereichsauslastung und DNS-Zähler im Zeitverlauf (seit 1.44):** Alle fünf Minuten zählt OPNexus für jede aktive Firewall, wie viele Adressen jedes DHCP-Bereichs vergeben sind, und liest die Summen von Unbound (Anfragen, Cache-Treffer). Die Bereiche stammen aus der gespeicherten Kopie der DHCP-Konfiguration (Kea-Pools je Subnetz, dnsmasq-Bereiche, der erste Bereich einer ISC-Schnittstelle); ein Bereich, der kein IPv4-Bereich bekannter Größe ist, wird nicht gemessen. Die Leases werden einmal gelesen, auf eine Zahl verdichtet und verworfen: **Gespeichert werden nur Zahlen** (Bereich, Größe, belegt, Zeit; Unbound-Summen), nie ein Lease, eine MAC-Adresse, ein Name oder eine Adresse, und auch Log und Metriken enthalten sie nicht. Die Karte *Bereichsauslastung* auf *Netzwerk › DHCP › Übersicht* zeigt je Bereich einen Balken und eine 24-Stunden-Kurve und sagt, wenn die Messung älter als 15 Minuten oder ausgeschaltet ist; *Netzwerk › DNS* zeigt die Anfragen je 15 Minuten und die Cache-Trefferquote (ein Neustart von Unbound lässt eine Lücke statt einer falschen Spitze). Die Messung läuft nur auf dem Leader eines HA-Paars und wird mit *Einstellungen › Betrieb › Messungen und Aufbewahrung › DHCP-Auslastung und DNS-Zähler messen* geschaltet (ab Werk an; aus: nichts wird gefragt oder gespeichert, der Alarm bleibt still und ein offener Alarm wird ohne Meldung „behoben“ geschlossen). Die Werte werden so lange aufbewahrt wie die Messwerte der Systemauslastung (*Messwerte aufbewahren*, ab Werk 30 Tage). Die Routen `GET /api/hosts/{id}/dhcp/usage` und `…/dns/usage` brauchen `hosts.read`. Je DHCP-Dienst werden höchstens 2.000 Leases gelesen; hat ein Dienst mehr, werden nur die Bereiche dieses Dienstes als unbekannt gezeigt (nicht als falsche Zahl), die anderen Dienste werden weiter gezählt. Scheitert der Abruf der Unbound-Statistik, fehlen nur die DNS-Zahlen; die DHCP-Bereiche werden trotzdem gemessen. **Nicht gemessen, `UNCHECKED`:** zusätzliche `pool`-Abschnitte einer ISC-Schnittstelle (nur der erste Bereich liegt vor) und die ganze Funktion gegen eine echte Firewall mit vielen Leases.
- **Alarm „DHCP-Bereich fast voll“ (seit 1.44):** immer aktiv, solange die Messung eingeschaltet ist (er hat keinen eigenen Schalter; Kanäle und Sprache sind die der anderen Alarme). Er öffnet für einen Bereich, der in zwei Messungen hintereinander mindestens so voll ist wie *Alarm: DHCP-Bereich voll ab* (ab Werk 90 %, 50 bis 99, *Einstellungen › Betrieb › Messungen und Aufbewahrung*), und schließt, wenn der Bereich fünf Punkte darunter liegt oder nicht mehr existiert. Die Meldung nennt Firewall, Bereich, die Zahlen und den Hinweis „Der Adressbereich ist fast voll: neue Geräte bekommen bald keine Adresse mehr. Den Bereich vergrößern, einen weiteren anlegen oder die alten Leases prüfen.“. Eine Messung, die älter als 20 Minuten ist, öffnet und schließt nichts. Prometheus: `opnexus_host_dhcp_pool_size`, `…_used`, `…_used_ratio` `{host,service,pool}`, `opnexus_host_dhcp_leases_active{host,service}`, `opnexus_host_dns_queries{host}` und `opnexus_host_dns_cache_hit_ratio{host}`, jeweils nur solange die Messung höchstens 15 Minuten alt ist; das Grafana-Dashboard hat die Zeile *DHCP und DNS* mit zwei Kacheln.

### DNS und DHCP: Rechte, Assistent, Datenschutz und Grenzen

**Rechte in OPNexus.** Die Funktionen oben brauchen kein eigenes Recht außer `hosts.leases`; die Route entscheidet, welches zählt.

| Recht | Was es öffnet |
| --- | --- |
| `hosts.read` | die Seiten *Netzwerk › DNS*, *Netzwerk › DHCP* und *Adressen*, die Flottenansicht, die DNS-Einträge und den Konsistenzbericht, die DNS- und DHCP-Prüfungen, die Bereichsauslastung, Kea-HA und den Zustand des Kea-Paars (auch über einen Cluster), die Prüfung *ISC ist aus, weiter*, *Weitere Dienste*, den Migrationsbericht (ohne Zuordnungen und Werte), die Adresskonflikte, freie Adressen (ohne Leases) und den CSV-Export der Unbound-Host-Überschreibungen |
| `hosts.leases` | die Lease-Tabelle, die Live-Lease-Suche der Adressübersicht, die wirksamen Namen des Resolvers und den CSV-Export der Kea-Reservierungen, dnsmasq-Hosts und ISC-Zuordnungen. Außerdem bringt es MAC-Adressen und ISC-Zuordnungen in die Adresssuche, die Zuordnungen in den Migrationsbericht und die Leases in die DHCP-Prüfungen und die Suche nach freien Adressen |
| `hosts.prepare` | die Vorschau jeder Änderung (einzeln und Sammeländerung), die Vorschau von *Konfiguration jetzt zum Partner kopieren*, den Namenstest über Firewalls, den Weiterleitungs- und den Blocklisten-Test, die Prüfung einer CSV-Datei, den Plan für die Kea-Objekte eines Umstiegs, die Listenadressen einer Blocklisten-Richtlinie für den Bearbeiten-Dialog und die vorgeschlagenen Objekte des Migrationsberichts (sie tragen Optionswerte) |
| `hosts.operate` | das Anwenden einer Änderung (`POST /api/hosts/{id}/network/changes`), einer Sammeländerung (`POST /api/hosts/{id}/network/batches`) und seit 1.45 der Sync-Auslöser *Konfiguration jetzt zum Partner kopieren* (`POST /api/hosts/{id}/ha-sync/restart`); diese drei stehen unter der Freigabepflicht. Dasselbe Recht wendet eine gespeicherte Sammeländerung an (`POST /api/hosts/{id}/network/batches/{batch_id}/apply`), die keine eigene Freigabe braucht |
| `audit.read`, `hosts.read` und `hosts.prepare` | die Prüfung hinter *Diese Änderung zurücknehmen* aus dem Verlauf (`GET /api/hosts/{id}/network/undo/{eintrag}`) |

`hosts.leases` halten die eingebauten Rollen; eine eigene Rolle bekommt es nicht von selbst, und ein API-Token hält es nur mit dem Geltungsbereich *admin*. Es gibt kein neues Schreibrecht, und das Register der Routen unter Freigabepflicht ist in 1.44 um eine (die Sammeländerung) und in 1.45 um eine weitere (*Konfiguration jetzt zum Partner kopieren*) gewachsen, jetzt 41. Die OPNsense-Rechte, die der API-Benutzer braucht, stehen in den [API-Rechten](API-RECHTE.md).

**Was der KI-Assistent (MCP) nicht lesen kann.** MCP liest nur, über ihn ist also keine Schreibroute erreichbar. Weil das, was `api_get` liefert, zum Anbieter des Assistenten geht, verweigert es außerdem alles, was zeigt, welches Gerät wo sitzt, oder ein Geheimnis enthalten kann: die Lease-Tabelle, die DHCP-Übersicht, den Migrationsbericht, die CSV-Exporte, die Adresssuche, die wirksamen Namen des Resolvers, die Prüfung hinter *Rückgängig machen* aus dem Verlauf, den Vergleich zweier gespeicherter Konfigurationen, eine einzelne gespeicherte Konfiguration (die Liste der Sicherungen bleibt lesbar) und eine einzelne Blocklisten-Richtlinie (ihre Listenadressen können ein Token tragen). Der Pfad wird nach dem Auflösen der Prozentkodierung beurteilt. Das Werkzeug `search` liefert weder DNS-Namen noch Adressen. Die DNS-Einträge (`/api/dns/records`) und die übrigen lesenden Routen bleiben lesbar.

**Datenschutz.** Leases, ISC-Zuordnungen und CSV-Dateien enthalten MAC-Adressen und Gerätenamen. OPNexus liest sie, wenn du fragst, reicht sie weiter und speichert nichts davon: nicht in der Datenbank, nicht im Server-Log, nicht in den Metriken (die einzige Ausnahme ist der Audit-Eintrag einer Änderung, die du an einer Reservierung machst, er enthält die geänderten Werte). Jede Ansicht ist ein Eintrag im Audit-Log, der Konto, Firewall und Zeilenzahl nennt, nie eine Zeile oder deine Eingabe (siehe *Welche Gerätedaten OPNexus zeigt und speichert* oben). Der Abtaster der Bereichsauslastung speichert nur Zahlen.

**Was nicht gebaut ist.**

- **ISC DHCP** ist nur lesbar: keine Änderung an seinen Einstellungen oder Zuordnungen. Der Bericht nach Kea oder dnsmasq und das Anlegen der Objekte für **Kea** (nicht für dnsmasq) sind der Weg zum Umzug; OPNexus schaltet nie einen Dienst für dich ein oder aus.
- **Löschen von Leases** gibt es nur für einzelne Kea-Leases (seit 1.46, nicht rückgängig zu machen); ISC- und dnsmasq-Leases lassen sich nicht löschen.
- **Kea-Hochverfügbarkeit:** Nur die Peers und die drei HA-Felder lassen sich ändern (Hot-Standby; kein anderer Modus, der Control Agent nur an/aus, Adresse 127.0.0.1 und Port), und OPNsense liefert keinen Laufzustand eines Kea-Paars: Der gezeigte Zustand kommt aus dem Kea-Log und sagt *unbekannt*, wo das Log nichts sagt. Die Lease-Synchronisation und die Leases je Server sind nicht sichtbar.
- **Router Advertisements und Kea DHCPv6** werden angezeigt, nicht geändert (Kea-DDNS lässt sich seit 1.46 ändern, siehe oben); die IPv6- und RA-Bereiche von dnsmasq werden angezeigt und seit 1.46 im Bereichsdialog geändert, das DHCP-Relay lässt sich seit 1.46 ändern (nur IPv4). Die DHCP-Prüfungen gelten nur für IPv4.
- **Nur ein DHCP-Dienst pro Firewall:** Kea, dnsmasq und ISC können nicht zusammen laufen (siehe *Ein DHCP-Dienst pro Firewall*); OPNexus sperrt die Änderungen, die einen zweiten starten würden.
- **Sammeländerung und CSV:** Nur die neun oben genannten Tabellenarten (mit den Kea-HA-Partnern) und seit 1.45 die drei Einstellungsarten `kea_settings`, `unbound_settings` und `dnsmasq_settings` (nur ändern, je eine Zeile, als letzte Zeilen) können Teil einer Sammeländerung sein (nicht Aliase, Zugriffslisten, Blocklisten-Richtlinien, dnsmasq-Optionen, Boot-Einträge oder Tags), der CSV-Import löscht nie, eine Sammeländerung hat höchstens 100 Zeilen, und nur eine Sammeländerung mit Kea-Zeilen lässt sich ohne Anwenden speichern.
- **Blocklisten:** Die Listen und ihr Inhalt bleiben in OPNsense; ein fehlgeschlagener Download wird von der Firewall nicht gemeldet; eine Änderung an einer Blocklisten-Richtlinie lässt sich nicht mit *Rückgängig machen* zurücknehmen.
- **Rückgängig machen aus dem Verlauf** gibt es nicht für Änderungen mit geheimen Werten, einzelne Zeilen einer Sammeländerung, Einträge aus der Zeit vor 1.44, die ein Objekt angelegt haben, und Arten, die das Netz verdrahten (Schnittstellen, VLANs und so weiter).

### Geräte

**Netzwerk › Schnittstellen › Geräte** verwaltet die virtuellen Netzwerkgeräte unterhalb der Schnittstellen.

| Gerät | Felder |
|---|---|
| LAGG (Link Aggregation) | Mitglieder, primäres Mitglied, Protokoll, Hash-Verfahren, LACP-Fast-Timeout, Flow-ID, striktes LACP, MTU, Beschreibung |
| Bridge | Mitglieder, Protokoll, STP, Link-Local-Adresse, Beschreibung |
| Loopback | Geräte-Nr., Beschreibung |
| GRE- und GIF-Tunnel | lokale und entfernte Adresse, Tunneladressen, Tunnel-Präfix, Beschreibung |
| VXLAN | Geräte-Nr., VNI, lokale und entfernte Adresse und Port, Multicast-Gruppe, Gerät |

Ist die Schnittstelle, über die OPNexus die Firewall erreicht, **Mitglied eines LAGG oder einer Bridge**, die du änderst oder löschst, verlangt die Vorschau die zusätzliche Bestätigung.

### Cluster-Knoten abgleichen

**Netzwerk › Abgleich** stellt die Netzwerkobjekte der Knoten eines HA-Paars nebeneinander (Schnittstellen, VLANs, virtuelle IPs, Gateways, Routen, DNS-Einträge,
DHCP-Hosts, -Subnetze, -Reservierungen und dnsmasq-Bereiche) und zeigt, was sich unterscheidet oder auf einem Knoten fehlt. Es erscheinen nur Cluster mit mindestens zwei Hosts;
nicht erreichbare Knoten werden aufgelistet. Adressen, CARP-Advskew, CARP-Passwort und das aktive Standard-Gateway unterscheiden sich gewollt und werden nicht verglichen.
Ein dnsmasq-Bereich wird über Schnittstelle, Start- und Endadresse zugeordnet und auf Lease-Dauer und Domain verglichen. Ein Bereich mit gesetztem `nosync` ist als knotenbezogen
gedacht und wird nie verglichen, auch nicht, wenn er nur auf einem Knoten steht. Kann ein Knoten die Bereiche nicht liefern (zum Beispiel ohne dnsmasq), überspringt OPNexus diese
Kategorie, statt sie als Abweichung zu melden.
Zusätzlich vergleicht OPNexus den **DHCP-Dienst** selbst (installiert und eingeschaltet): Steht auf einem Knoten dieselbe ISC-Konfiguration, aber das Plugin fehlt dort oder der Dienst läuft nicht,
meldet das der Abgleich und der Alarm „Netzwerk-Abweichung im Cluster“ als „DHCP-Dienst“. Ein Dienst, dessen Zustand ein Knoten nicht liefern kann, wird nicht verglichen.
Auch die **DNS-Weiterleitungen** von Unbound (Weiterleitung und DNS over TLS) werden verglichen: Ein Eintrag wird über Art, Domain, Server und Port zugeordnet und auf „aktiv“ und den Prüfnamen (DNS over TLS) verglichen.
Der Alarm „Netzwerk-Abweichung im Cluster“ (siehe [Benachrichtigungen](#benachrichtigungen)) löst bei einer Abweichung aus und löst sich selbst auf, sobald die Knoten übereinstimmen.

**Sync ausstehend.** Gleicht die HA-Synchronisation von OPNsense einen Bereich auf den zweiten Knoten ab (*System › Hochverfügbarkeit › Einstellungen*, Eintrag „Unbound DNS“, „Dnsmasq DNS/DHCP“ oder „Kea DHCP“),
ist der zweite Knoten der **Empfänger**: Was dort anders ist, überschreibt die nächste Synchronisation. Liegt eine Abweichung ausschließlich auf dem Empfänger (der Eintrag fehlt dort, oder er weicht ab, während die übrigen Knoten übereinstimmen),
zeigt der Abgleich sie als **Sync ausstehend** (neutral, nicht rot) und der Alarm löst dafür **nicht** aus. Das gilt für DNS-Einträge und DNS-Weiterleitungen (Unbound), DHCP-Hosts und dnsmasq-Bereiche (dnsmasq) und Kea-Subnetze und -Reservierungen (Kea).
Ein Eintrag, der nur auf dem Empfänger steht, bleibt dagegen eine normale Abweichung („fehlt“): Jemand hat ihn dort von Hand angelegt. Die eine Ausnahme ist ein Eintrag, den du **auf der Quelle löschst**. Bis die Synchronisation ihn auf dem Empfänger entfernt hat, sieht er genauso aus wie ein von Hand angelegter. Deshalb merkt sich OPNexus, welche Einträge es auf allen Knoten gleich gesehen hat (eine kleine Tabelle mit Namen und Zeiten in der Datenbank, nie mit Werten; die regelmäßige Prüfung führt sie, der Alarm „Netzwerk-Abweichung im Cluster“ muss dafür eingeschaltet sein). Ein Eintrag, der vorher gleich war und jetzt nur noch auf dem Empfänger steht, wird als **Sync ausstehend (auf der Quelle gelöscht)** gezeigt und löst keinen Alarm aus. Einer, den OPNexus nie gleich gesehen hat, bleibt „fehlt“.

**Sync überfällig.** OPNexus löst die Synchronisation nur aus, wenn du den Knopf *Jetzt mit dem Partner abgleichen* klickst oder die Einstellung *Nach Änderungen automatisch zum Partner abgleichen* für das Paar eingeschaltet hast (der Alarm nennt den Knopf seit 1.46 im Hinweis), und eine Synchronisation, die nie läuft, würde den Unterschied für immer stumm halten. Eine Zeile „Sync ausstehend“ (auch die gelöschte), die länger als die **Frist** wartet, wird zu **Sync überfällig**: Sie zählt als Abweichung, und der Alarm „Netzwerk-Abweichung im Cluster“ öffnet mit dem Text „Sync steht seit über N h aus“. Die Frist beträgt 24 Stunden; du änderst sie unter *Einstellungen › Grenzwerte › Zeitpunkt der Alarme* („Frist für eine ausstehende Synchronisation“, 1 bis 168 Stunden). Ist die Synchronisation gelaufen, verschwinden Zeile und Alarm von selbst.

**Welcher Knoten empfängt.** Empfänger ist der Knoten, dem die Adresse gehört, die die Quelle als Ziel der Synchronisation nennt (*System › Hochverfügbarkeit › Einstellungen* der Quelle). OPNexus vergleicht diese Adresse mit den Interface-Adressen der Knoten (und der Adresse, unter der es sie erreicht); die Adresse selbst wird nie gespeichert oder angezeigt. Bei drei Knoten ist nur der Empfänger, zu dem die Quelle synchronisiert. Gehört die Adresse keinem der Knoten, kennt OPNexus den Empfänger nicht: Der Abgleich meldet jede Abweichung, wie sie ist, und die Vorschau einer DNS-Änderung auf einem Knoten des Paars zeigt eine Warnung statt der Sperre. Kann OPNexus die HA-Einstellungen eines Knotens nicht lesen (zum Beispiel wegen fehlender Rechte des API-Benutzers), kennt es den Empfänger ebenfalls nicht und meldet jede Abweichung wie bisher.

### Firewall-System

Die Seiten unter **Firewall-System** verwalten die Systemeinstellungen der Firewall selbst. Sie folgen demselben Ablauf aus Vorschau und Anwenden wie die Netzwerkseiten,
einschließlich der Konfigurationssicherung vorher und des Audit-Eintrags; zum Anwenden braucht es `hosts.operate`. *Grundeinstellungen* hat die Seiten [Vergleich](#flotten-einstellungen), [Tunables](#tunables), [Cron](#cron), [Syslog](#syslog) und *Rollouts*; daneben stehen [Konten](#firewall-konten-und--gruppen-seit-147), Plugins, [Snapshots](#snapshots) und [Diagnose](#diagnose), jeweils auf einer eigenen Seite.

### Flotten-Einstellungen

**Firewall-System › Grundeinstellungen** (seit 1.47) zeigt nebeneinander, was jede Firewall eingestellt hat: eine Spalte je Firewall, eine Zeile je Einstellung. Die Seite schaut nur; nichts darauf ändert eine Firewall.

- **Woher die Werte kommen.** Aus der **neuesten gespeicherten Konfigurationssicherung** jeder Firewall (die, die die nächtliche Sicherung aufbewahrt). Bei den Firewalls wird nichts abgefragt, die Seite braucht also kein zusätzliches Recht auf der Firewall und belastet sie nicht. Jede Spalte sagt, wie alt ihre Sicherung ist (ein Hinweis erscheint, wenn sie älter als zwei Tage ist); eine Firewall ohne brauchbare Sicherung hat eine leere Spalte mit dem Text *keine Sicherung* oder *nicht lesbar*. Die beiden Knoten eines HA-Paars sind zwei Spalten unter einer Überschrift.
- **Die Zeilen.** *System:* Hostname, Domain, Zeitzone, Sprache, DNS-Server (und ob DHCP/PPP sie überschreiben dürfen), NTP-Server, Firmware-Typ. *Verwaltungszugang:* Protokoll, Port und Zertifikat (mit Namen) der Weboberfläche, SSH-Server, Port, Root-Anmeldung, Anmeldung mit Passwort. *Remote-Logging:* eine Zeile je Syslog-Ziel. *Tunables:* eine Zeile je Tunable, das die Firewall selbst setzt (eine Firewall, die es nicht setzt, zeigt *Standard*; die gespeicherte Konfiguration enthält nur die eigenen Einträge). *Cron-Aufgaben* und *Kategorien* (nur Namen): je eine Zeile. *Benutzer und Gruppen:* siehe unten.
- **Abweichungen.** Eine markierte Zelle (mit dem Zeichen ≠ und für Screenreader dem Wort *weicht ab*, nicht nur mit Farbe) weicht von der **Referenz-Firewall** ab, wenn Sie in der Werkzeugleiste eine wählen (ein Hinweis auf den Sollwert; es wird nichts geschrieben), sonst von dem Wert, den die meisten Firewalls haben. Hat kein Wert die Mehrheit, ist jede Zelle der Zeile markiert. Der Hostname wird nie markiert (er ist von Natur aus auf jeder Firewall anders). *Nur Abweichungen* blendet die Zeilen aus, die überall gleich sind.
- **Viele Firewalls.** Die erste Spalte bleibt stehen, wenn die Matrix seitlich scrollt. *Firewalls* begrenzt die Ansicht auf ein HA-Paar oder eine Gruppe; das Suchfeld findet Einstellungen nach Namen; *Bereich* zeigt einen Block von Zeilen.
- **Nur Anzeige, mit Grund.** Zeilen mit *Nur Anzeige* sagen, warum: Hostname, Domain, Zeitzone und NTP-Server ändert OPNexus nicht, auch nicht über Guarded Change (OPNsense hat dafür keine Schnittstelle für einzelne Felder, und ein falscher Wert kann aussperren); Einstellungen von Weboberfläche und SSH ändert OPNexus nicht, weil eine Änderung es von der Firewall abschneiden könnte.
- **Tunable oder Log-Ziel ausrollen (seit 1.47, Recht `hosts.prepare` zum Vorbereiten, `hosts.operate` zum Starten).** Eine Zeile eines Tunables oder Log-Ziels hat die Aktionen *Auf Firewalls ausrollen* und *Überall entfernen*. Ein kurzer Dialog fragt nach dem Wert (von einer Firewall übernommen, die ihn hat, oder eingetippt), den Firewalls, einer optionalen **Test-Firewall zuerst** (allein in der ersten Welle), der Zahl der Firewalls je Welle und den Minuten, die du zum Bestätigen einer Welle hast. Die Prüfung zeigt je Firewall den Wert jetzt und danach, die Welle und die Risiken, die du bestätigen musst; Ansehen schreibt nichts. Das Ausrollen ist ein Flottenauftrag: Die beiden Knoten eines HA-Paars werden nacheinander geschrieben, ein Knoten, der die Einstellung nur per HA-Abgleich bekommt, nach seiner Quelle, und jedes Schreiben läuft über denselben Einzelweg wie eine Änderung auf einer Firewall (Sicherung, Prüfungen, Gesundheitsprüfung, automatischer Rückweg). **Nach jeder Welle wartet der Auftrag auf dich:** *Welle bestätigen* oder *Welle zurücknehmen*. Tust du nichts, nimmt OPNexus die ganze Welle zurück, wenn die Zeit um ist. Bei einem Tunable, das erst nach einem Neustart gilt, startest du die erste Firewall selbst neu (Update Center) und siehst sie dir an, bevor du bestätigst. Schlägt eine Firewall fehl, hält der Auftrag an und sagt warum; *Weitermachen* sieht die Firewall noch einmal an (eine Firewall, die sich seit der Prüfung geändert hat, wird nie blind überschrieben). Ein fertiges Ausrollen lässt sich mit einem neuen Entwurf zurücknehmen (*Zurücknehmen*); der lässt Firewalls aus, die sich seitdem geändert haben. Die Liste der Ausrollen steht auf der Seite *Rollouts* daneben (`/hostsystem/rollouts`). Hostname, Domain, Zeitzone und NTP-Server bleiben *Nur Anzeige*; ebenso Cron-Aufgaben, Benutzer, Gruppen und Kategorien (eigene Seiten). **Einen Entwurf starten (U2-Korrekturen):** *Zurücknehmen* eines fertigen Rollouts und ein Entwurf, dessen Antrag zurückgezogen wurde, enden als Entwurfskarte auf der Seite *Rollouts*. Die Karte hat *Prüfen und starten*: dieselbe Prüfung wie der Assistent (Wert je Firewall, Risiken zum Ankreuzen, Hinweis zum Neustart), dann der Start; der Server vergleicht noch einmal, eine nicht mehr aktuelle Prüfung wird erneut gezeigt und nie ungesehen gestartet. *Entwurf löschen* fragt vorher. Der Dialog beginnt **ohne gewählte Firewall** (Knöpfe *Alle wählen*, *Alle wählen, die es haben*, *Keine wählen*); dasselbe Risiko oder derselbe Hinweis mehrerer Firewalls erscheint einmal, mit den Firewalls in Klammern. **Geschützte Einstellung (Korrekturen R2):** `kern.ipc.tls.enable` wird nur als 0 geschrieben und die 0-Zeile nie entfernt; ein Ausrollen davon hat deshalb kein *Zurücknehmen* (die Schaltfläche ist aus und sagt warum; der Server lehnt mit `SETTING_ROLLOUT_PROTECTED` ab und bereitet keinen Entwurf vor, der nie starten könnte). Ein Entwurf, der nicht gestartet werden kann, nennt den Grund neben dem ausgegrauten *Ausrollen starten* (eine Sperre, nichts zu ändern, Kästchen noch nicht angehakt); die Entwurfskarte zeigt den Wert, den die Firewall jetzt hat. Der Cluster-Hinweis bei einem Tunable oder Log-Ziel nennt keine VIPs und Gateways mehr und entfällt, wenn der Partner im selben Ausrollen ist. **Test-Firewall schon wie gewünscht (S2-Korrekturen):** Hat die Firewall, die du zuerst wählst, den gewünschten Wert schon, wird sie wie jede andere ausgelassen und die Prüfung sagt es ("{name} wird ausgelassen (schon wie gewünscht); die Test-Firewall ist jetzt {andere}"); der Server nimmt die erste Firewall, bei der sich etwas ändert, und lehnt den Start nicht ab. Der Hinweis „gehört zu einem HA-Paar“ erscheint nur, wenn die Test-Firewall wirklich in einem Paar ist. Eine Ablehnung des Servers beim Klick auf *Ausrollen starten* steht immer als Zeile neben dem Knopf. Auf dem Telefon ist die erste Spalte (*Einstellung*) der Matrix schmal (etwa 140 px, der Text bricht um), damit die Firewall-Spalten durch seitliches Wischen erreichbar bleiben. **Zweiter Re-Test (T2-Korrekturen):** Ein langer Einstellungsname bricht in dieser Spalte um, statt über die erste Firewall-Spalte zu laufen; die Fußzeile des Prüfschritts (Knöpfe, Gründe und die Ablehnung des Servers) bleibt am unteren Rand des gescrollten Dialogs, und eine Ablehnung wird ins Bild gescrollt; hat ein anderes Ausrollen zwischen deiner Prüfung und dem Start dieselben Firewalls geschrieben, sagt die Zeile das („Es bleibt nichts zu schreiben …“) statt des allgemeinen „nicht möglich“; *Übernehmen von* beginnt leer (*Firewall wählen*), außer die Matrix hat eine Referenz-Firewall oder nur eine Firewall hat die Einstellung; dasselbe gilt für die Firewall-Auswahl der Seiten unter System (Tunables, Cron-Aufgaben, Remote-Logging, Snapshots, Diagnose), wenn es mehrere Firewalls gibt und in dieser Sitzung noch keine gewählt wurde. Der Konten-Vergleich und die Plugin-Matrix zeigen ihre Zeile „seitlich wischen“ über der Tabelle, und das Ansehen der Einstellungsmatrix mit Konten steht im Audit unter der Art *Einstellungen der Flotte* (vorher: *Backup-Export*); der Audit-Eintrag eines Basislinien-Vergleichs mit Kontonamen heißt *Basislinien-Vergleich angesehen (mit Kontonamen)*.
- **Benutzer und Gruppen (Recht `hosts.accounts`).** Benutzer- und Gruppennamen sind personenbezogene Daten, deshalb haben sie ein eigenes Recht, und der Server sendet diese Zeilen an ein Konto ohne das Recht gar nicht erst. Die Zeilen zeigen nur den **Namen**, ob das Konto **deaktiviert** ist und ob es einen **zweiten Faktor** hat (ja/nein); Gruppen zeigen ihre Mitglieder mit Namen. Passwort-Hashes, API-Schlüssel, SSH-Schlüssel, den Startwert des Einmalpassworts, Mail-Adressen und vollständige Namen liest OPNexus nie aus der Sicherung. Benutzer und Gruppen werden zwischen den Firewalls nach **Namen** zugeordnet. Ohne das Recht zeigt die Matrix an ihrer Stelle eine Schloss-Zeile mit dem Grund und dem Namen des fehlenden Rechts. Bei jedem Laden der Zeilen hält das Audit-Protokoll fest, wer hingesehen hat (Zahl der Firewalls und Zeilen, keine Namen). Die Zeilen sind über MCP nicht erreichbar, und API-Tokens unterhalb des Bereichs *admin* haben das Recht nie.

### Tunables

**Firewall-System › Grundeinstellungen › Tunables** verwaltet Kernel- und Systemparameter (sysctl): Name, Wert und Beschreibung; die Liste zeigt auch den eingebauten Standardwert der Firewall.

- Jede Änderung braucht die zusätzliche Bestätigung: Tunables ändern das Verhalten des ganzen Systems, manche gelten erst nach einem Neustart und manche können die Firewall unbenutzbar machen.
- **Eingebaute Vorgaben lassen sich nicht bearbeiten.** Um eine zu ändern, lege mit **Überschreiben** einen eigenen Eintrag an; zurück geht es, indem du deinen Eintrag löschst.
- **Schutz (seit 1.47).** OPNexus schreibt nie die Tunables, die dich aussperren oder die Firewall abschneiden können (Weiterleitung, CARP, `kern.securelevel` und ähnliche: Die Vorschau sagt es und bietet kein Schreiben an); `kern.ipc.tls.enable = 0` schützt die API der Firewall vor beschädigten Antworten und lässt sich nur als 0 schreiben, nie entfernen. Tunables in riskanten Bereichen (Kernel-IPC, TCP, CARP, pf, Link, Hardware, Speicher) und Tunables, die erst nach einem Neustart gelten, sind Risiken, die du bestätigen musst. Eine Zeile mit der Marke *Start* gilt erst nach einem Neustart der Firewall; OPNexus startet nie selbst eine Firewall neu und sagt nach dem Schreiben *Neustart nötig*.
- **Gesundheitsprüfung mit automatischem Rückweg.** Nach dem Schreiben eines Tunables liest OPNexus die Tunable-Liste und lädt die Konfiguration der Firewall noch einmal herunter (eine große Antwort, die eine beschädigte Verbindung als Erstes verfälscht); es versucht es zweimal, bevor es als Schaden gilt. Antwortet die API nicht richtig, nimmt OPNexus den Wert sofort selbst zurück und sagt es im Ergebnis. Schlägt auch das Zurücknehmen fehl, nennt das Ergebnis die Sicherung und die Firewall-Konsole als Weg zurück, und der Alarm *Einstellungs-API beschädigt* wird ausgelöst (er lässt sich nicht stummschalten).
- **HA-Paare.** Ein Knoten, der den Sync-Punkt *System-Tunables* nur von seinem Partner empfängt, wird nicht beschrieben (der nächste Abgleich überschriebe es): Ändere die Quelle oder rolle auf beide aus. Dasselbe gilt für *Systemprotokollierung* und die Log-Ziele.
- **Zurücknehmen.** Ein Eintrag des Verlaufs lässt sich wie jede Netzwerkänderung zurücknehmen; die Rücknahme prüft, dass sich die Zeile seitdem nicht geändert hat.
- **Aus der Flotte ausrollen.** In den [Flotten-Einstellungen](#flotten-einstellungen) hat eine Tunable-Zeile die Aktionen *Ausrollen* und *Überall entfernen* (siehe dort).

### Cron

**Firewall-System › Grundeinstellungen › Cron** verwaltet die geplanten Aufgaben der Firewall. Die Liste zeigt *Aktiviert*, die fünf Zeitfelder, den Befehl und die Beschreibung.

| Feld | Bedeutung |
|---|---|
| Minute, Stunde, Tag, Monat, Wochentag | Wann die Aufgabe läuft. `*` heißt jeder Wert; die übrigen Schreibweisen prüft die Firewall und lehnt eine ungültige Eingabe mit ihrer eigenen Meldung ab. |
| Benutzer | Das Konto, unter dem der Befehl läuft. |
| Befehl | Aus der Liste der Befehle gewählt, **die die Firewall selbst anbietet**; einen beliebigen Shell-Befehl kannst du hier also nicht eintragen. |
| Parameter | Argumente für den gewählten Befehl. |
| Beschreibung | Freitext, erscheint in der Liste. |
| Aktiviert | Eine deaktivierte Aufgabe bleibt in der Liste, läuft aber nicht. |

Anlegen, Ändern und Löschen folgen dem üblichen [Ablauf aus Vorschau und Anwenden](#firewall-system): du siehst, was sich ändert, die Konfiguration wird vorher gesichert und
die Änderung steht im Audit-Log. Aufgaben, die OPNsense selbst anlegt, etwa für Updates oder ACME-Erneuerungen, stehen in derselben Liste.

### Syslog

**Firewall-System › Grundeinstellungen › Syslog** verwaltet die entfernten Log-Ziele der Firewall, also die Server, an die sie ihre eigenen Meldungen schickt. Die Liste zeigt *Aktiviert*, Transport,
Hostname, Port, Programme, Level und Beschreibung.

| Feld | Bedeutung |
|---|---|
| Hostname | Name oder Adresse des Syslog-Servers. |
| Port | Port des Servers. |
| Transport | Aus den Transporten gewählt, die die Firewall anbietet. |
| Programme | Von welchen Programmen Meldungen gesendet werden (die Programmnamen der Firewall). |
| Level | Die niedrigste Dringlichkeit, die gesendet wird. |
| Facility | Die Syslog-Facility, die gesendet wird. |
| RFC 5424 | Das neuere Nachrichtenformat nutzen. Schalte es nur ein, wenn dein Server es versteht. |
| Beschreibung, Aktiviert | Freitext; ein deaktiviertes Ziel bleibt in der Liste, bekommt aber nichts. |

Änderungen laufen über den üblichen [Ablauf aus Vorschau und Anwenden](#firewall-system). Um dasselbe Log-Ziel auf **vielen Firewalls** einzurichten, nutze die Aktion *Auf Firewalls ausrollen* (oder *Überall entfernen*) in seiner Zeile unter [Flotten-Einstellungen](#flotten-einstellungen): Wellen, zuerst eine Test-Firewall und eine Bestätigung nach jeder Welle (seit 1.47). Die Prüfung „Logs liegen auch woanders“ in der [Sicherheitslage](#sicherheitslage) ist erfüllt, sobald ein entferntes Syslog-Ziel eingerichtet ist.

Diese Seite betrifft das eigene Logging der Firewall. Der Export des Audit-Protokolls von OPNexus wird unter [Audit-Export](#audit-export) eingerichtet.

### Firewall-Konten und -Gruppen (seit 1.47)

**Firewall-System › Konten** (`/accounts`) verwaltet die **Benutzerkonten und Gruppen deiner Firewalls** (die, mit denen man sich auf OPNsense anmeldet, nicht die OPNexus-Benutzer) als zentrale Objekte: Du beschreibst eine Person oder Gruppe einmal, wählst die Firewalls, siehst die Vorschau, rollst mit automatischem Zurücksetzen und Bestätigung aus, genau wie bei einem Alias. Der **Name ist die Identität**: Derselbe Benutzername auf mehreren Firewalls ist ein Objekt, obwohl jede Firewall ihre eigenen internen Nummern dafür hat.

**Geheimnisse (seit Paket B-2b/B-2c).** Ein neues Konto bekommt ein **Zufallspasswort, das niemand kennt**. Drei Aktionen auf den Reitern *Anmeldung* und *API-Schlüssel* fassen ein Geheimnis an, und nur diese: *Passwort setzen* (du tippst es zweimal oder lässt den Browser eines erzeugen; es geht einmal an die angehakten Firewalls), *Zweiten Faktor einrichten* (OPNexus erzeugt einen Seed und schreibt ihn auf die Firewalls; QR-Code und Seed werden **einmal** gezeigt) und *API-Schlüssel anlegen* (Schlüssel und Secret einer Firewall werden **einmal** gezeigt, mit *Kopieren* und *Als Datei herunterladen*). OPNexus **speichert, protokolliert und liest nichts davon zurück**: nicht in der Datenbank, nicht im Audit-Protokoll, nicht in einem Fehlertext oder einer Genehmigung. Der einzige Ort, an dem ein neuer Schlüssel oder Seed auf dem Bildschirm steht, ist der Anzeige-Dialog; er schließt erst, wenn du „Ich habe es gesichert“ anhakst (oder die Rückfrage bestätigst), und was du gesehen hast, lässt sich nicht noch einmal zeigen: Ist es verloren, widerrufe den Schlüssel oder richte einen neuen zweiten Faktor ein. Ein gesetztes Passwort lässt sich nicht rückgängig machen (das alte wird nicht zurückgeschrieben). Was die Aktionen brauchen: das Recht *accounts.deploy* (Administratoren oder eine Rolle, die es bekommen hat), **dein eigenes OPNexus-Passwort noch einmal** (bei Single Sign-on eine Anmeldung, die jünger als 10 Minuten ist), eine Sitzung im Browser (**nie ein API-Token**, nie MCP), das Konto ausgerollt und auf der Firewall bestätigt und ein **geprüftes Zertifikat** der Firewall (eine CA oder ein gepinnter Fingerabdruck; sonst ist die Aktion gesperrt, weil ein Geheimnis nicht über eine ungeprüfte Verbindung gehen darf). Auf einer Firewall, die ihre Konten per HA-Sync bekommt, sind Passwort und zweiter Faktor gesperrt, solange nicht die Sync-Quelle mit gewählt ist; ein API-Schlüssel ist dort immer gesperrt (leg ihn auf der Quelle an). Kann OPNexus die Rolle nicht erkennen (die Sync-Einstellungen eines Partners sind nicht lesbar), ist auch ein API-Schlüssel gesperrt, und bei Passwort oder zweitem Faktor musst du dieses Risiko ausdrücklich bestätigen. Ein „geprüftes Zertifikat“ heißt: Die Verbindung prüft es wirklich, *TLS prüfen* muss an sein (ein gespeicherter Pin zählt nur zusammen damit; schaltest du die Prüfung aus, wird der Pin entfernt). Bekommt das Schreiben des zweiten Faktors keine Antwort, wird der Seed trotzdem einmal gezeigt und die Firewall als *keine Antwort* markiert: prüfe sie oder richte neu ein. Ein Passwort braucht mindestens 12 Zeichen, höchstens 72 Bytes, keine Steuerzeichen und darf den Kontonamen nicht enthalten.

**Vier Augen bei Geheimnis-Aktionen.** Gilt die Genehmigungspflicht für den Bereich *Konten*, darf eine Person, die nicht frei ausrollen darf, diese Aktionen nicht direkt ausführen. Der Knopf *Erlaubnis anfragen* stellt eine normale Anfrage für ein **Ticket**: eine Aktion, die genannten Firewalls, eine Stunde gültig und einmal verwendbar. Die genehmigende Person sieht nur die Aktion und die Firewalls; weder die Anfrage noch das Ticket enthält ein Geheimnis. Das Ticket gehört der Person, die **gefragt** hat, nicht der genehmigenden: Sie führt die Aktion danach selbst aus. Ein Ticket, das zu nichts geführt hat (abgelehnt, bevor etwas geschrieben wurde), lässt sich noch einmal verwenden; eines, das vielleicht etwas geschrieben hat (verlorene Antwort), ist verbraucht. Auf dem Reiter *Anmeldung* siehst du die Tickets, die du hältst. Was es sonst gibt: das Konto, seine Gruppen, Rechte, E-Mail, vollständiger Name, SSH-Schlüssel, Ablaufdatum und Sperren. Eine normale Änderung **liest, zeigt oder ändert nie** das Passwort, die API-Schlüssel oder den zweiten Faktor eines bestehenden Kontos. OPNexus erfährt nur die Tatsachen *Passwort gesetzt*, *Anzahl API-Schlüssel*, *zweiter Faktor gesetzt*.

**Seiten.** *Konten* (Liste, Anlegen), *Gruppen* (Rechte, Mitglieder, die Einschränkung „nur aus diesen Netzen“), *Flotte* (jedes Konto gegen jede Firewall: vorhanden, weicht ab, fehlt, und welche Firewalls ihre Konten per HA-Sync bekommen), *Übernehmen* (Konten und Gruppen auf Firewalls, die OPNexus nicht angelegt hat). Ein Konto hat die Reiter *Übersicht*, *Rechte und Gruppen*, *Anmeldung* (Passwortstand, zweiter Faktor), *API-Schlüssel* (mit *Widerrufen*), *Verlauf* und *Ausrollen*.

**Ausrollen** läuft in Wellen wie alles andere. Die Vorschau zeigt je Firewall, was angelegt, geändert oder übernommen wird und welche **Befunde** gelten; sie liefert einen Token, und das Ausrollen startet nur mit dem Token der Vorschau, die du gesehen hast. Es gibt drei Arten von Befunden:

- **Sperren** lassen sich nicht wegbestätigen: Das Ausrollen wird auf allen gewählten Firewalls abgelehnt, bevor etwas geschrieben wird. Beispiele: Die Änderung würde OPNexus aussperren (das Konto löschen oder sperren, zu dem sein API-Schlüssel gehört, oder Rechte entziehen, die es braucht), es bliebe niemand mit Vollzugriff, die Gruppe *admins* verlöre Rechte, das Konto *root* würde entfernt oder gesperrt, ein Systemkonto wird berührt, eine Gruppe gibt es auf der Firewall nicht, der API-Benutzer von OPNexus darf keine Benutzer verwalten, oder die Firewall bekommt ihre Konten per HA-Sync vom Partner (dann auf den Sender ausrollen).
- **Risiken** musst du einzeln bestätigen (in der Vorschau anhaken): ein bestehendes Konto wird übernommen, uneingeschränkte Rechte werden vergeben, SSH-Schlüssel kommen dazu, ein Konto wird gesperrt (seine API-Schlüssel hören damit auch auf zu funktionieren), das Löschen lässt sich nicht vollständig rückgängig machen, eine Gruppe beschränkt Rechte auf bestimmte Netze, das Konto *root* ändert sich, oder ein übernommenes Konto wurde noch nicht geprüft.
- **Hinweise** informieren nur.

Der Wächter läuft **unmittelbar vor jedem Schreiben** und vor der Bestätigung noch einmal frisch, weil sich Konten auf der Firewall zwischenzeitlich ändern können.

**Löschen.** Ein Entwurf lässt sich löschen. Ein Konto, das auf Firewalls liegt, wird entfernt, indem du es auf *abwesend* setzt und das ausrollst (*Von dieser Firewall entfernen* für eine einzelne). Der Rückweg nach einem Löschen legt das Konto **ohne** Passwort, API-Schlüssel und zweiten Faktor wieder an; das Risiko sagt das vorher.

**Abweichungen (seit 1.47).** Ändert jemand ein Konto nach dem Ausrollen von Hand auf der Firewall, steht der Status in der Liste, auf dem Reiter *Roll-out* und neben der Firewall auf *Weicht ab* (gelb) statt auf *ausgerollt*. Die Schaltfläche *Prüfen* (und der Reiter *Vergleich*) lesen die Firewall und speichern, welche Felder abweichen; erneutes Ausrollen löscht die Markierung, ebenso eine Messung, die die Änderung rückgängig findet. Die Vorschau zeigt eine solche Firewall dann als *Aktualisieren*. Die Markierung ist der Stand der letzten Messung, keine Live-Ansicht: Mit *Prüfen* wird sie aufgefrischt. Wurde das Konto auf eine Firewall ausgerollt und fehlt dort jetzt (von Hand entfernt), sagt die Seite *Vergleich* dort *Fehlt auf der Firewall (von Hand entfernt)* statt einer leeren Zelle, und das Konto gilt als eines, das einen Blick braucht. Die Feldtabelle eines Roll-outs (und der Anfrage, die ein Freigebender liest) nennt Rechte so, wie die Firewall sie nennt, zum Beispiel *Diagnostics: Ping*, und zeigt die Kennung, wenn die Firewall das Recht nicht aufführt. Die Tabelle enthält E-Mail-Adressen und Notizen von Personen: Ein Leser sieht sie nur mit `hosts.accounts`, und jedes Mal, wenn sie angezeigt wird, hält der Audit-Trail die Firewall und die Zeilenzahl fest (nie einen Wert). Die Firewalls werden drei gleichzeitig gelesen, jede höchstens wenige Sekunden; eine Firewall, die nicht rechtzeitig antwortet, behält ihre Zeile ohne Tabelle.

**Empfänger eines HA-Syncs.** *Passwort setzen*, *Zweiten Faktor einrichten* und *API-Schlüssel anlegen* werden auf einer Firewall abgelehnt, die ihre Konten nur vom HA-Partner empfängt (der nächste Sync würde die Änderung überschreiben, ein API-Schlüssel gäbe es auf dem Sender nicht). Die Meldung nennt die Firewall und den Sender und kommt **vor** der Frage nach einem Vier-Augen-Ticket, damit niemand eine Freigabe anfragt, die nie benutzt werden könnte. Setze das Passwort auf der sendenden Firewall oder nimm *Benutzer und Gruppen* aus dem HA-Sync. Dieselbe Ablehnung, in derselben Reihenfolge, gilt für *Passwort durch ein zufälliges ersetzen*, *Zweiten Faktor entfernen* und *API-Schlüssel widerrufen* (ein auf dem Empfänger widerrufener Schlüssel wäre nach dem nächsten Sync wieder da).

**Rezept: Eine Person verlässt das Unternehmen.** (1) *Konten › die Person › Ausrollen*: *Gesperrt* setzen, Vorschau auf allen Firewalls; die Vorschau nennt jeden API-Schlüssel, der aufhört zu funktionieren. (2) Ausrollen und bestätigen. (3) *Anmeldung*: **Passwort durch Zufallspasswort ersetzen** und **Zweiten Faktor entfernen** auf den Firewalls, bei denen du sicher sein willst; *API-Schlüssel* zeigt die Schlüssel je Firewall, **Widerrufen** entfernt einen (nie den Schlüssel, mit dem OPNexus selbst arbeitet). (4) Nach der Frist das Konto auf *abwesend* setzen und ausrollen. Das alles braucht das Recht `accounts.deploy` (nur Administratoren), und der Vier-Augen-Bereich *Konten* gilt, wenn du ihn eingeschaltet hast.

**HA-Paare.** Gehört *Benutzer und Gruppen* zum HA-Sync der Firewall, kopiert der Partner alles, auch Passwort-Hashes. OPNexus erkennt das: Es verweigert das Schreiben auf den Empfänger (Sperre) und warnt, wenn ein Ausrollen auf den Sender auch den Partner erreicht. Den Sync selbst schaltet OPNexus nie ein oder aus. Das sofortige Auslösen des Abgleichs verlangt eine zusätzliche Bestätigung, solange *Benutzer und Gruppen* zum Abgleich gehört, weil er dann auch alle Konten mit Passwort-Hashes und API-Schlüsseln kopiert und Konten entfernt, die nur auf dem Partner existieren.

**Übernehmen.** *Übernehmen* listet Konten und Gruppen auf den Firewalls, die OPNexus nicht kennt. Systemkonten, das Konto, mit dem OPNexus arbeitet, und Namen, die nicht zu den Regeln passen, stehen mit dem Grund in der Liste und lassen sich nicht übernehmen. Ein übernommenes Konto wird als zentrales Objekt aus dem angelegt, was die Firewall hat, und beginnt als *nicht geprüft*, wenn es Vollzugriff, einen SSH-Schlüssel oder Administratorrechte hat. Seine SSH-Schlüssel werden nicht in den Entwurf übernommen (sie bleiben auf der Firewall, wie sie sind, bis du das Konto bearbeitest).

**Rechte.** Die Namen lesen braucht `hosts.accounts`. Entwürfe anlegen, ändern und übernehmen braucht `accounts.write` (Bediener und Administratoren dürfen vorbereiten). Ausrollen, Entfernen, Bestätigen, Passwort setzen oder ersetzen, zweiten Faktor einrichten oder entfernen, API-Schlüssel anlegen oder widerrufen und das Ticket für eine solche Aktion anfragen braucht `accounts.deploy` (nur Administratoren). Der OPNsense-API-Benutzer braucht *System: Zugriff: Benutzer* und *Gruppen* (`page-system-usermanager`); das ist **faktisch Vollzugriff** auf die Firewall: Wer Benutzer verwalten darf, kann sich jedes Recht selbst geben. Siehe [API-RECHTE.md](API-RECHTE.md). Voraussetzung ist OPNsense 25.1 oder neuer; ältere Firewalls erscheinen als *nicht unterstützt*, und es wird nichts geschrieben. Die E-Mail-Adresse und die Notiz eines Kontos sind personenbezogene Daten der Person dahinter: Eine Rolle, die nur lesen darf (`hosts.accounts` ohne `accounts.write`, etwa *Nur lesen*), sieht Namen, Rechte und Zustände, bekommt diese beiden Felder aber leer. Die Liste der API-Schlüssel zeigt von jedem Schlüssel nur die letzten sechs Zeichen (`key_hint`) und eine undurchsichtige Referenz; zum Widerrufen dient diese Referenz, der ganze öffentliche Teil eines Schlüssels verlässt den Server nie.

**Geschützte Namen.** Neben den Systemkonten legt die Einstellung `FW_ACCOUNTS_PROTECTED` (kommagetrennte Namen, `.env`) Konten fest, die von hier aus nie geändert werden.

### Snapshots

**Firewall-System › Snapshots** legt ZFS-Snapshots (Boot-Environments) an und löscht sie, auf Firewalls mit ZFS.

- Das **aktive Boot-Environment lässt sich nicht löschen**.
- Einen Snapshot zu aktivieren (das braucht einen Neustart) gibt es bewusst **nicht**. Nimm dafür die Firewall selbst oder [Zurück zur vorherigen Firmware](#zurück-zur-vorherigen-firmware) für den Update-Fall.
- Ein Snapshot vor riskanter Arbeit ist eine günstige Versicherung; die [Konfigurationssicherungen](#konfigurationssicherungen-der-firewalls) sind getrennt und werden vor jeder Änderung automatisch angelegt.

### Diagnose

**Firewall-System › Diagnose** führt vier Tests **von der Firewall aus** durch: **Ping**, **Traceroute**, **Port prüfen** und **DNS-Abfrage**.

- **Wer:** alle, die Änderungen vorbereiten dürfen (`hosts.prepare`: standardmäßig Administratoren und Operatoren); Nur-Lesen-Konten können keine Tests starten. Die Eingaben werden
  streng geprüft, und jeder Lauf steht im Audit-Log. Ergebnisse werden nicht gespeichert.
- Ping: Anzahl 1–10, optional Paketgröße und Quelladresse. Traceroute: ICMP oder UDP. Port-Prüfung: ein TCP-Port (1–65535); sie **gibt nie den Banner der Gegenstelle weiter**. DNS-Abfrage: ein Name und optional ein Server.
- Ein Test auf einen geschlossenen oder blockierten Port dauert bei OPNsense rund 10 Sekunden. Zwischenstationen, die nicht auf Traceroute antworten, erscheinen als „* keine Antwort“.
- **Packet-Capture gibt es bewusst nicht**: Mitschnitte enthalten fremde Nutzdaten und Zugangsdaten.

---

## VPN: IPsec, OpenVPN, WireGuard

VPN-Objekte (VPN › IPsec, OpenVPN, WireGuard) werden zentral definiert und auf
Hosts oder Gerätegruppen ausgerollt, etwa derselbe Tunnel auf beiden Knoten eines
HA-Paars. Der Ablauf ist Entwurf → Vorschau → Ausrollen; Verlauf und Löschen gibt es
wie bei Regeln.

> **Kein automatischer Rollback bei VPN.** Ein Neuladen des VPN-Dienstes kann
> genau die Verbindung kappen, über die OPNexus die Firewall erreicht, und ein
> Auto-Rollback könnte sie dann nicht mehr erreichen. Statt eines trügerischen
> Sicherheitsnetzes zeigt OPNexus vor **jedem** Ausrollen eine deutliche Warnung und
> verlangt zwei Schritte („Warnung verstanden“, dann „Ja, jetzt ausrollen“).
> Schlägt ein Schritt fehl, bleibt der bereits geschriebene Teil-Stand stehen, der
> Rollout steht auf „Fehler“ mit Klartextmeldung. Scheitert nur das
> Neuladen, lautet die Meldung: „Konfiguration wurde geschrieben, Dienst-Reload aber
> nicht bestätigt — Erreichbarkeit manuell prüfen.“

Schlüsselmaterial (Pre-Shared-Keys, Static-Keys, WireGuard-Schlüssel) liegt nie in
der Datenbank, sondern als Datei in eigenen Volumes. Beim Bearbeiten lässt du das
Feld leer, um den vorhandenen Schlüssel zu behalten.

| | IPsec | OpenVPN | WireGuard |
| --- | --- | --- | --- |
| Umfang | Site-to-Site-Tunnel | Server- und Client-Instanzen | ein Server und ein Peer je Tunnel |
| Authentifizierung | Pre-Shared-Key | Zertifikat und CA je Ziel-Host, optional TLS-Auth/-Crypt-Schlüssel | Schlüsselpaar, optional Peer-PSK |
| Nicht enthalten | Zertifikat/EAP, mehrere Child-SAs, Pools | `crypt-v2`, Authentifizierungsserver | Multi-Peer-Hub, Schlüsselgenerator, Live-Status |

Hinweise:

- **OpenVPN:** Zertifikat und CA wählst du pro Ziel-Host aus dessen eigenem
  Trust-Store (die UUIDs sind hostlokal). Fehlt einem Ziel die Auswahl, bricht das
  Ausrollen ab, ohne etwas zu schreiben.
- **WireGuard:** Server-Privatschlüssel, Server-Public-Key und Peer-Public-Key
  lieferst du selbst. Aktiviere in OPNsense einmalig **VPN › WireGuard ›
  Allgemein**, bevor du dich auf ausgerollte Tunnel verlässt.

Teste die VPN-Rollouts zuerst auf einer Nicht-Produktiv-Firewall.

Bricht ein Ausrollen mittendrin ab (Netz weg, Neustart von OPNexus), bleibt ein Eintrag mit dem Status „Fehler“ und
dem Hinweis „Ausrollen unterbrochen“ stehen, samt aller Kennungen, die die Firewall bis dahin vergeben hat. Ein
erneutes Ausrollen setzt dort fort, statt Objekte doppelt anzulegen. Pro VPN läuft immer nur ein Ausrollen oder
Entfernen; ein zweites wird mit „läuft bereits“ abgelehnt.

### VPN-Übersicht (seit 1.47)

**VPN › Übersicht** (`/vpn/overview`) zeigt alle Tunnel, die OPNexus verwaltet, als ein Bild: Du siehst auf einen Blick, welche Firewall mit was verbunden ist. Das Bild zeigt, was **eingerichtet** ist, nicht ob ein Tunnel steht: Es enthält keinen Live-Zustand, fragt keine Firewall und schreibt nichts.

- **So liest du es.** Drei Spalten. In der Mitte stehen die **Firewalls** (Kästen mit kräftigem Rand, geordnet nach Gerätegruppe und Name), rechts die **Gegenstellen** (gestrichelte Kästen): das Remote-Gateway eines IPsec-Tunnels, die Gegenstelle eines WireGuard-Tunnels, der entfernte Server eines OpenVPN-Clients und das Client-Netz eines OpenVPN-Servers (mit dem Zusatz *OpenVPN-Clients*). Jeder Tunnel ist eine **Linie** zwischen einer Firewall und ihrer Gegenstelle, je Art anders gezeichnet (die Legende über dem Bild nennt die Arten; die Art ist nie nur an der Farbe zu erkennen). Ein abgeschalteter Tunnel ist dünner gezeichnet und sein Name trägt den Zusatz *aus*. Hat der Management-Tunnel Gegenstellen, steht OPNexus selbst links als Hub mit je einer Linie zu jeder Firewall (oder zu einem *Management-Tunnel-Gerät*, das noch keiner Firewall zugeordnet ist): der Stern des [Management-Tunnels](#firewalls-hinter-nat-management-tunnel).
- **Alles ist ein Link.** Ein Firewall-Kasten öffnet die Firewall, eine Linie öffnet den Tunnel auf seiner eigenen Seite (IPsec, OpenVPN oder WireGuard). Mit der Tastatur wanderst du mit Tab über Linien und Kästen; die Namen der Linien erscheinen, wenn du auf eine Linie zeigst oder den Fokus darauf setzt (bis 14 Linien sind sie immer sichtbar).
- **Große Flotten.** Bei mehr als 24 Kästen starten die Gruppen **zugeklappt**: Eine Gruppe wird zu einem Balken, der sagt, wie viele Kästen und Tunnel sie enthält, und eine Linie steht dann für mehrere Tunnel. *Alle aufklappen* und *Alle zuklappen* schalten jede Gruppe um; ein Klick auf einen Balken klappt diese Gruppe auf.
- **Tabelle.** Dieselben Tunnel als Tabelle (Art, Name, Firewall, Gegenstelle, Details, an oder aus), sortierbar, für Screenreader, für die Tastatur und für große Flotten. Der Schalter *Diagramm / Tabelle* steht oben auf der Seite. Ein Tunnel, der **keiner Firewall zugeordnet** ist, hat kein Bild; er steht nur in der Tabelle, und ein Hinweis nennt, wie viele es sind. Gibt es gar keinen Tunnel, sagt die Seite das.
- **Rechte.** `vpn.read` (alle drei Tunnel-Listen; Operator, Nur-Lesen und Administrator haben es). Was das Konto nicht lesen darf, bleibt ohne Fehlermeldung weg: Die Firewall-Namen kommen dann aus den Ausrollergebnissen (oder die Kurz-ID), die Gruppierung nach Gerätegruppe braucht `policy.read`, der Stern des Management-Tunnels `settings.read`.
- **Was es nicht tut.** Kein Zustand eines Tunnels (oben, unten, Verkehr), kein Bearbeiten im Bild, und nur Tunnel, die OPNexus verwaltet; von Hand auf einer Firewall angelegte Tunnel erscheinen nicht. Tunnel legst du auf den Seiten IPsec, OpenVPN und WireGuard an und änderst sie dort.

### IPsec-Tunnel: die Felder

Das Formular **VPN › IPsec › Neuer Tunnel** beschreibt einen Site-to-Site-Tunnel mit Pre-Shared-Key: eine Verbindung, ein
Paar Identitäten und eine Phase 2 (ein lokales und ein entferntes Netz). OPNexus schreibt auf jede Ziel-Firewall diese Objekte:
die Verbindung, die lokale und die entfernte Identität, das Child (Phase 2) und den Pre-Shared-Key.

| Feld | Bedeutung |
| --- | --- |
| Beschreibung | Name des Tunnels in der Liste und auf der Firewall. Pflicht. |
| Lokale Adresse | Das eigene Ende des Tunnels: eine IP-Adresse, ein Hostname oder `%any`. |
| Remote-Adresse | Die Adresse der Gegenstelle. |
| IKE-Version | **IKEv2** (Standard), **IKEv1** oder **IKEv1+IKEv2**. |
| Proposal (Phase 1) | Verfahren für den Schlüsselaustausch. `default` (voreingestellt) nimmt die Standardliste der Firewall; du kannst eine Suite wie `aes256-sha256-modp2048` eintragen. |
| ESP-Proposal (Phase 2) | Verfahren für den Datenverkehr, gleiche Schreibweise. Voreingestellt ist `default`. |
| Lokale Identität | Die IKE-Identität dieser Seite, zum Beispiel die öffentliche IP. Pflicht. Sie ist zugleich die Kennung des Pre-Shared-Keys und muss zu dem passen, was die Gegenstelle als entfernte Identität erwartet. |
| Remote-Identität | Die erwartete Identität der Gegenstelle (optional). Sie muss zur lokalen Identität der Gegenstelle passen. |
| Lokales Netz, Remote-Netz | Die Netze, die der Tunnel trägt, in CIDR-Schreibweise (mehrere durch Komma). Pflicht. |
| Pre-Shared-Key | Das gemeinsame Geheimnis. Beim Anlegen Pflicht. Beim Bearbeiten lässt du das Feld leer, um den gespeicherten Schlüssel zu behalten. |
| Tunnel aktiv | Aus schreibt den Tunnel deaktiviert auf die Firewall. |
| Gerätegruppen, Zusätzliche Ziel-Hosts | Wohin der Tunnel ausgerollt wird. Gruppe und einzelner Host lassen sich kombinieren; eine Firewall, die beides trifft, zählt einmal. |

Der Pre-Shared-Key liegt als Datei in einem eigenen Volume, nie in der Datenbank. OPNsense ordnet den Schlüssel dem Tunnel über die beiden
Identitäten zu, nicht über eine Verknüpfung; gib deshalb jedem Tunnel ein eigenes Identitätspaar. **Löschen**
entfernt Verbindung, Identitäten, Phase 2 und Schlüssel von allen Ziel-Firewalls und lädt den IPsec-Dienst neu. Nicht abgedeckt
sind Zertifikats- oder EAP-Anmeldung, mehrere Phase-2-Einträge je Tunnel und Adresspools (siehe Tabelle oben).

### OpenVPN-Instanz: die Felder

Das Formular **VPN › OpenVPN › Neue Instanz** legt auf den Ziel-Firewalls eine Server- oder Client-Instanz an.

| Feld | Bedeutung |
| --- | --- |
| Beschreibung | Name der Instanz. Pflicht. |
| Rolle | **Server** oder **Client**. Die Rolle bestimmt, welche der folgenden Felder gelten. |
| Protokoll | **UDP** (Standard) oder **TCP**. |
| Port | 1 bis 65535, voreingestellt `1194`. |
| Bind-Adresse | Nur Server, optional: die lokale Adresse, auf der gelauscht wird. Leer heißt alle Adressen. |
| Remote | Nur Client, Pflicht: der Server, zu dem verbunden wird, als `host` oder `host:port`. |
| Tunnelnetz | Nur Server, Pflicht: das Netz des Tunnels in CIDR-Schreibweise, zum Beispiel `10.8.0.0/24`. |
| Zertifikat / CA je Ziel-Host | Du wählst sie für jedes Ziel aus dem eigenen Trust-Store der Firewall, weil die Kennungen je Firewall gelten. Fehlt einem Ziel die Auswahl, bricht das Ausrollen ab, bevor etwas geschrieben wird. |
| TLS-Hardening (zusätzlicher Static-Key) | Optional. Fügt einen Static-Key für `tls-crypt` (Standard) oder `tls-auth` hinzu und fragt nach dem Schlüsselmaterial. Beim Bearbeiten lässt du den Schlüssel leer, um ihn zu behalten. |
| Instanz aktiv, Gerätegruppen, Zusätzliche Ziel-Hosts | Wie bei IPsec. |

Zertifikate und CAs müssen auf der Firewall schon vorhanden sein (unter **Zertifikate** anlegen oder importieren, siehe das
Kapitel Zertifikate). OPNexus erzeugt keine Schlüssel. Nicht abgedeckt sind `crypt-v2`-Schlüssel und Authentifizierungsserver.

### WireGuard-Tunnel: die Felder

Das Formular **VPN › WireGuard › Neuer Tunnel** legt eine WireGuard-Instanz (den „Server“, also die lokale Schnittstelle) mit genau
einem Peer an. Beide Teile stehen im Formular.

| Feld | Bedeutung |
| --- | --- |
| Interface-Name | Name der WireGuard-Instanz auf der Firewall: Buchstaben, Ziffern, `.`, `-`, `_`, bis 64 Zeichen. |
| Listen-Port | Voreingestellt `51820`. |
| Tunnelnetz | Die Adresse der WireGuard-Schnittstelle der Firewall in CIDR-Schreibweise. Pflicht. |
| DNS, MTU | Optional. |
| Server-Public-Key | Der öffentliche Schlüssel der lokalen Instanz. Pflicht. |
| Server-Privatschlüssel | Der private Schlüssel der lokalen Instanz. Beim Anlegen Pflicht; beim Bearbeiten lässt du das Feld leer, um den gespeicherten Schlüssel zu behalten. Er liegt als Datei in einem eigenen Volume. |
| Peer-Name | Name des Peers, gleiche Zeichenregeln wie der Interface-Name. |
| Allowed-IPs | Die Netze, die zu diesem Peer geroutet werden, in CIDR-Schreibweise. Pflicht. |
| Peer-Public-Key | Der öffentliche Schlüssel des Peers. Pflicht. |
| Endpoint-Adresse, Endpoint-Port | Wohin diese Firewall den Peer anwählt. Beides leer lassen, wenn der Peer sich nur selbst einwählt; der Port ist Pflicht, sobald eine Adresse gesetzt ist. |
| Keepalive | Sekunden, optional (nützlich hinter NAT). |
| Zusätzlicher Pre-Shared-Key | WireGuards eigener Pre-Shared-Key für diesen Peer, optional (nicht der IPsec-Schlüssel). |
| Tunnel aktiv, Gerätegruppen, Zusätzliche Ziel-Hosts | Wie bei IPsec. |

OPNexus erzeugt keine WireGuard-Schlüssel: Erzeuge das Paar dort, wo der Peer eingerichtet wird, und trage die öffentlichen
Schlüssel hier ein. Schalte WireGuard in OPNsense einmalig unter **VPN › WireGuard › Allgemein** ein, bevor du dich auf einen
ausgerollten Tunnel verlässt.

---

## Zertifikate und ACME

**Zertifikate** zeigt live die Zertifikate aller Firewalls (Ablauf, Status) und
verwaltet den Trust-Store sowie die ACME-Ausstellung. Alles ist **pro Host**
modelliert, weil Zertifikats- und CA-UUIDs hostlokal sind; es gibt keinen
Multi-Host-Ausrollen. **Der Ziel-Host ist nach dem ersten Ausrollen fest** (Zertifikat, ACME-Konto und
ACME-Anfrage): Für einen anderen Host löschst du den Eintrag und legst ihn neu an. Ein ACME-Konto, das
Zertifikatsanfragen nutzen, lässt sich auch vorher nicht auf einen anderen Host verschieben.

**Trust-Store** (Zertifikate und CAs): anlegen (importieren, intern ausstellen,
erneut ausstellen), bearbeiten, ausrollen, löschen. Das ist ein einzelner,
sofort wirksamer Schritt ohne Dienst-Neustart und ohne Lockout-Risiko. Das
Zertifikat der Firewall-Weboberfläche lässt sich per API nicht umstellen, also
auch nicht versehentlich. Ein importierter privater Schlüssel liegt nur als Datei
in einem eigenen Volume. Ein noch verwendetes Zertifikat lässt OPNsense nicht
löschen; OPNexus reicht die Meldung durch.

**ACME / Let's Encrypt** (Plugin `os-acme-client` auf der Firewall): Konten und
Zertifikatsanfragen anlegen und ausrollen. Anlegen, Ändern und Ausrollen sind reine
Konfiguration. Zwei Aktionen kontaktieren **echt** die Zertifizierungsstelle über
das Internet, zählen gegen deren Rate-Limits und stehen deshalb hinter einer
zweistufigen Warnung: **Registrieren** (Konto) und **Signieren** (Zertifikat).

- **Signieren läuft asynchron.** Die Meldung „angestoßen“ ist **kein** Erfolg. Das
  Ergebnis holst du mit **Status** ab.
- Nutze für erste Versuche die Staging-CA (`letsencrypt_test`).
- **Erneuerungsintervall** zählt Tage seit der letzten Ausstellung, nicht Tage vor
  Ablauf.
- DNS-Provider und Validierungsmethoden richtest du in OPNsense selbst ein;
  OPNexus referenziert sie über die UUID. Die automatische Erneuerung übernimmt
  OPNsense, OPNexus bietet den manuellen Sofort-Trigger.
- Der EAB-HMAC-Schlüssel eines ACME-Kontos liegt nur als Datei in einem eigenen Volume.

### Trust-Store-Zertifikat: die Felder

**VPN › Zertifikate › Trust-Store verwalten › Neues Zertifikat** arbeitet je Host. Wähle zuerst den **Host**, dann die **Aktion**; die Felder darunter hängen von der Aktion ab.

| Aktion | Was sie tut | Welche Felder sie verlangt |
| --- | --- | --- |
| Importieren (Zertifikat + optional Schlüssel) | Legt ein vorhandenes Zertifikat im Trust-Store der Firewall ab. | Zertifikat (PEM), privater Schlüssel (PEM, optional) |
| Intern erzeugen (selbstsigniert oder CA-signiert) | Die Firewall erzeugt Schlüssel und Zertifikat. | Subject-Felder, Schlüsseltyp, Digest, Gültigkeit und die CA-Referenz (leer heißt **selbstsigniert**) |
| CSR erzeugen (extern signieren lassen) | Die Firewall erzeugt Schlüssel und Signieranfrage; die Anfrage nimmst du zu einer CA mit. | Subject-Felder, Schlüsseltyp, Digest |
| CSR mit vorhandener interner CA signieren | Die eigene CA der Firewall signiert eine Anfrage, die du einfügst. | CSR (PEM), **CA-Referenz (Pflicht)**, Gültigkeit |
| Signiertes Zertifikat importieren | Fügt die Antwort der CA auf eine zuvor erzeugte CSR hinzu. | Zertifikat (PEM) |
| Neu ausstellen (kein Service-Restart) | Erzeugt das Zertifikat mit neuen Werten neu, ohne einen Dienst neu zu starten. | Subject-Felder, Schlüsseltyp, Digest, Gültigkeit |
| Manuell (nur Text einfügen) | Speichert eingefügten Text unverändert. | Zertifikat (PEM) |

| Feld | Bedeutung |
| --- | --- |
| Beschreibung | Name des Zertifikats in der Liste und auf der Firewall. Pflicht. |
| Common Name | Der Hauptname, normalerweise der Hostname, für den das Zertifikat gilt. |
| Land (ISO-Code), Bundesland / Provinz, Stadt, Organisation, E-Mail | Die übrigen Subject-Felder (das Land ist mit `DE` vorbelegt). |
| Schlüsseltyp, Digest | Schlüsselverfahren samt Größe (Vorgabe `2048`) und die Hash-Funktion (Vorgabe `sha256`). |
| Gültigkeit (Tage) | Wie lange das Zertifikat gilt. |
| CA-Referenz | Die Kennung (refid) einer vorhandenen internen CA **auf dieser Firewall**. Das Formular listet die CAs des gewählten Hosts. |
| Privater Schlüssel (PEM) | Beim Import optional. Wird nur als Datei auf dem OPNexus-Server abgelegt (Modus `0600`), nie in der Datenbank. Beim Bearbeiten lässt du das Feld leer, um den gespeicherten Schlüssel zu behalten. |

**Ausrollen** schickt den Eintrag an die Firewall; vorher wird dort nichts geschrieben. **Löschen** entfernt ihn aus OPNexus und, wenn er ausgerollt wurde, auch von der Firewall
(es sei denn, die Firewall benutzt ihn). Der Status eines Eintrags ist *Entwurf (noch nicht ausgerollt)*, *Erfolgreich ausgerollt* oder *Fehler*.

### ACME-Felder

**VPN › Zertifikate › ACME / Let's Encrypt** hat zwei Listen: Accounts und Zertifikatsanfragen. Beide gehören zu einem Host, der sich nach dem ersten Ausrollen nicht mehr ändern lässt.

**ACME-Account**

| Feld | Bedeutung |
| --- | --- |
| Name, Beschreibung | Namen für den Account in OPNexus und auf der Firewall. |
| E-Mail | Die Kontaktadresse, unter der dich die Zertifizierungsstelle kennt. |
| Zertifizierungsstelle | Let's Encrypt, Let's Encrypt (Staging/Test; die Vorgabe), ZeroSSL, Buypass (und dessen Test), Google (und dessen Test), SSL.com oder **Eigene CA-URL**, für die du die Adresse einträgst. |
| EAB Key-ID, EAB HMAC | Für Stellen, die External Account Binding verlangen; beide optional. Der HMAC-Schlüssel wird nur als Datei abgelegt; beim Bearbeiten lässt du ihn leer, um ihn zu behalten. |
| Account aktiv | Aus schreibt den Account deaktiviert. |

Nach dem **Ausrollen** zeigt die Karte *Registrierung: …*. **Registrieren** ist die Aktion, die die Stelle kontaktiert (hinter einer zweistufigen Warnung).

**ACME-Zertifikatsanfrage**

| Feld | Bedeutung |
| --- | --- |
| ACME-Account | Einer der Accounts dieses Hosts. Gibt es keinen, lege zuerst einen an. |
| Common Name / FQDN | Der Name, für den das Zertifikat ausgestellt wird. |
| Alternative Namen | Weitere Namen, durch Komma getrennt, optional. |
| Validierungsmethode | Die **UUID** einer Validierungsmethode, die du in OPNsense unter ACME Client › Validation einrichtest. |
| Schlüssellänge | Größe des Schlüssels. |
| Erneuerung nach (Tage seit letzter Ausstellung) | Zählt ab der **letzten Ausstellung**, nicht rückwärts vom Ablaufdatum. |
| OCSP Must-Staple | Fordert die Erweiterung OCSP Must-Staple an. |
| Automatische Erneuerung | Lässt den eigenen Cron-Job der Firewall das Zertifikat erneuern. |
| Aktiv | Aus schreibt die Anfrage deaktiviert. |

**Jetzt ausstellen** kontaktiert die Stelle und zählt gegen deren Rate-Limits (zweistufige Warnung); die Meldung „ausgelöst“ ist noch nicht das Ergebnis, **Status** holt es.

---

## HA-Cluster und CARP

> [!NOTE]
> **Zwei verschiedene Arten von Hochverfügbarkeit.** Dieses Kapitel handelt von den **Firewalls**: Paaren von OPNsense-Firewalls mit CARP, die OPNexus anzeigt und
> verwaltet. **OPNexus selbst** mit einem zweiten Server ausfallsicher zu machen ist etwas anderes und steht unter
> [Hochverfügbarkeit (Warmreserve)](#hochverfügbarkeit-warmreserve).

Hosts mit demselben **Cluster-Namen** bilden einen Cluster. **Flotte › Cluster**
zeigt die Knoten nebeneinander mit MASTER/BACKUP-Rolle, Regelanzahl, Regel- und
NAT-Drift und einem einklappbaren **CARP-Verlauf**.

- **CARP-Verlauf:** Rollenwechsel werden im Takt der Benachrichtigungsprüfung
  erkannt (Einstellungen › Ereignisse). Ein Wechsel, der zwischen zwei
  Durchläufen wieder zurückgeht, taucht nicht auf; der erste Durchlauf nach dem
  Anlegen protokolliert nur den Anfangszustand.
- **Alarme:** *Split-Brain* (mehrere MASTER) und *kein Master* melden sich über die
  eingerichteten Kanäle und lösen sich selbst auf.
- **Wartungsmodus:** Ein Knoten lässt sich kontrolliert in den CARP-Wartungsmodus
  versetzen, damit der Partner übernimmt. Optional mit **Auto-Revert-Timer**
  (15, 30, 60 Minuten oder dauerhaft). Der Timer stellt den Normalbetrieb
  selbstständig wieder her; scheitert das, meldet es der Alarm
  „CARP-Auto-Revert fehlgeschlagen“.
- **Die Übergabe schließt sich selbst ab (seit 1.45):** Nach *CARP auf Partner umschalten* und nach *Normalbetrieb herstellen* wartet OPNexus etwa 5 Sekunden, liest die CARP-Rollen (bis zu dreimal, im Abstand von 2,5 Sekunden) und schließt den Vorgang selbst ab, wenn sie wie erwartet sind: Bei der Übergabe ist der Wartungsmodus an, dieser Knoten ist BACKUP und ein erreichbarer Partner ist MASTER; beim Normalbetrieb ist der Wartungsmodus aus, und es gibt einen erreichbaren MASTER und einen erreichbaren BACKUP. Der Verlauf sagt *automatisch bestätigt*, und der Audit-Eintrag hält die beobachteten Rollen fest. Sind die Rollen noch nicht so weit, bleibt der Vorgang offen, und du bestätigst oder brichst ihn von Hand ab, wie bisher. Eine Rolle, die nicht beobachtet wurde, wird nie angenommen.
- **Sperre gegen doppelte Demotion:** Ist ein Knoten bereits im Wartungsmodus,
  blockiert OPNexus das Demoten des Partners und nennt den Host, der zuerst
  „Normalbetrieb herstellen“ braucht.
- Wird ein Rollentausch trotz Wartungsmodus nicht ausgelöst (ein bekannter
  OPNsense-Fehler), hilft **Vorgang abbrechen**: Es schließt den Vorgang mit
  Begründung, ohne einen Erfolg zu behaupten.

---

## Guarded Change (Beta)

Mit Guarded Change **bleibt eine Änderung nur auf der Firewall, wenn sie nachweislich funktioniert**. Jede Änderung
läuft in einer **Frist**: Die Firewall selbst hält einen Rückbau bereit, unabhängig von OPNexus. OPNexus testet vor und
nach der Änderung aus Sicht eines Clients und bestätigt nur, wenn alles stimmt. Ohne Bestätigung baut die Firewall die
Änderung von allein zurück – auch wenn OPNexus ausfällt oder die Verbindung abreißt. Startet die Firewall während
der Frist neu, nehmen ihre Startskripte die unbestätigte Änderung beim Hochfahren zurück (im Labor mit geplanten
Neustarts gezeigt). **Keine Zusage** gibt es für einen Start mit vollständig voller Platte (nach Stromausfall,
Absturz oder Neustart): Dann startet womöglich OPNsense selbst nicht; an der Konsole Platz schaffen und neu starten.

> [!IMPORTANT]
> Guarded Change ist eine **Beta** und braucht das Plugin `os-guarded-change-alpha` auf der Firewall. In OPNexus ist es
> ausgeblendet, bis du es einschaltest: *Einstellungen › Guarded Change* → **Guarded Change (Beta)
> anzeigen**. Dann erscheinen der Menüpunkt *Regelwerk › Guarded Change (Beta)*, *Geschützt deployen* auf der Regelseite und
> die Guarded-Change-Zeile auf den Seiten der Firewalls.

### So arbeitet Guarded Change

Jeder Vorgang durchläuft dieselben Schritte. Scheitert einer, nimmt Guarded Change zurück, was es geändert hat, und
weist das nach. Zwei Fälle enden anders. **Konflikt:** Jemand anderes hat dasselbe Objekt während der Frist
geändert. Nichts wird überschrieben und nichts von diesem Vorgang zurückgenommen (eine neue Regel, die jemand
anderes bearbeitet hat, wird deaktiviert, nicht gelöscht); du entscheidest in OPNsense. **Rückbau nicht
nachgewiesen:** Die unbestätigte Änderung kann noch aktiv sein. In beiden Fällen bleibt ein Alarm stehen, und
OPNexus schreibt nichts weiter auf die Firewall, bis er aufgelöst ist.

| Schritt | Was passiert |
| --- | --- |
| Vorabprüfung | Die Firewall prüft die Testperspektive (Quell-Schnittstelle, Test-IP) und dass in OPNsense nichts Ungespeichertes auf *Anwenden* wartet. |
| Ausgangstest | Die Proben des Prüfprofils laufen vom eingespeisten Test-Client und halten den Ausgangszustand fest. |
| Rückbau scharf | Die Firewall schreibt ein Journal und startet zwei unabhängige Totmann-Zeitgeber für die Frist. |
| Änderung | Die Änderung wird geschrieben und angewendet wie OPNsenses eigenes *Anwenden*. |
| Wirkungsnachweis | Die Firewall weist nach, dass die Änderung **aktiv** ist: die erwartete Zeile im geladenen pf-Regelwerk (und ihre Position), die Route in der Routing-Tabelle des Kernels, die Adresse am Gerät. |
| Nachtest | Die Proben laufen erneut. Eine Regeländerung bekommt zusätzlich einen eigenen **Verhaltenstest**, wenn er sich sicher ableiten lässt (die Regel selbst muss den Testfluss entscheiden). |
| Bestätigung | Erst jetzt bestätigt OPNexus. Ohne Bestätigung baut die Firewall am Ende der Frist zurück und weist den Rückbau nach. |

Der **Test-Client** ist kein Gerät in deinem Netz: Die Firewall speist auf der Quell-Schnittstelle Pakete ein, als kämen
sie von der Test-IP, und fängt die Antworten ab. Auf das Kabel des Quellnetzes gelangt nichts.

### Das Guarded-Change-Plugin installieren

Das Plugin ist ein OPNsense-Paket. Fehlt es auf einer Firewall, zeigt OPNexus beim Einrichten von Guarded Change **eine Zeile zum
Kopieren** (mit Version und Prüfsumme). Führe sie als root in der Shell der Firewall aus, per SSH oder an der Konsole (Menüpunkt 8).
Sie lädt das Paket vom Release auf GitHub, prüft die Prüfsumme und installiert es; stimmt die Prüfsumme nicht, wird nichts
installiert. Die Firewall muss dafür `github.com` erreichen; sonst lade das Paket an einem anderen Rechner, kopiere es auf die
Firewall und installiere es dort mit `pkg add -f <Datei>`. Unter *System › Firmware › Plugins* steht es danach als *orphaned*:
Das ist bei einem Paket ohne Paketquelle normal. Die Seite in OPNexus merkt selbst, wenn das Plugin da ist. Der API-Benutzer
von OPNexus braucht das Recht *Guarded Change: write access to firewall rules and network settings* (siehe [OPNsense-API-Rechte](/de/opnsense-api-permissions/)). Damit lassen sich Regeln und Netzwerkeinstellungen auch ohne
die passenden OPNsense-Rechte ändern, schütze diesen API-Schlüssel also wie einen Administrator-Zugang.
Vor jedem Vorgang prüft OPNexus, was das Plugin kann, und lehnt einen Vorgang, den ein älteres Plugin nicht ausführen
kann, mit der Plugin-Version ab.

Getestete Versionen: OPNsense 26.7.10, 26.7.10p2 und 26.7.11p3. Auf 26.7.11p3 wurden Regeln, Alias-Inhalte, statische Routen und
Änderungspakete auf Testfirewalls erprobt; die experimentellen Änderungsarten und IPv6 wurden dort nicht wiederholt. Auf einer anderen Version führe zuerst den **Selbsttest der
Firewall** aus: Er legt 16 Regeln mit Dokumentationsadressen an, prüft, dass das Plugin jede pf-Form richtig liest, und
entfernt sie wieder. Solange er läuft, schreibt OPNexus nichts anderes auf diese Firewall; automatische Rücknahmen unbestätigter Änderungen laufen weiter. Er
startet nicht, solange auf der Firewall oder ihrem Cluster eine Bestätigung, ein Rollback oder eine Wartung offen ist.

Eine per Selbsttest freigegebene Version nimmt **nur einzelne Firewall-Regeln** an (mit beiden Schutzarten): Der Selbsttest
prüft, wie Regeln gelesen werden, sonst nichts. Aliase, Routen, Gateways, Änderungspakete und jede andere Änderungsart
bleiben auf so einer Firewall abgelehnt, bis ein Plugin diese OPNsense-Version als getestet führt; *Neue Änderung* bietet
dann nur Regeln an. Zum Aktualisieren des Plugins das neuere Paket auf die Firewall kopieren und dort als root
`pkg add -f os-guarded-change-alpha-<Version>.pkg` ausführen (ein offener Vorgang wird vorher zurückgenommen).

### Basisschutz

**Basisschutz** braucht kein Prüfprofil. Die Firewall wendet die Änderung mit demselben Journal und denselben zwei
Totmann-Zeitgebern an wie eine getestete Änderung und wartet. Drückst du innerhalb der Frist **Behalten** (Standard 3 Minuten,
2 bis 30), prüft OPNexus zuerst, dass es die Firewall noch über eine neue Verbindung erreicht, und bestätigt dann; drückst
du **Zurücknehmen** oder gar nichts, nimmt die Firewall die Änderung selbst zurück. *Behalten* steht auf der Seite des
Vorgangs und in der Bestätigungsleiste auf jeder Seite.

Basisschutz **prüft deinen Zugang, nicht deine Dienste**: Eine Änderung, die einen Webserver abschneidet, aber nicht
OPNexus, lässt sich behalten. Wo Dienste zählen, nimm *Mit Tests* (ein Prüfprofil). Basisschutz ist vorausgewählt, wo eine
Firewall kein Prüfprofil hat.

In einem Sammellauf über mindestens zwei Firewalls behält *Ohne „Behalten“ weiter, wenn der Zugang geprüft ist* jede
Firewall nach der Zugangsprüfung von selbst. Unter der [Vier-Augen-Freigabe](#freigaben-vier-augen-seit-143) startet der
Freigebende die Änderung, und jemand muss trotzdem rechtzeitig *Behalten* drücken. Ein verbundenes CARP-Paar braucht immer
Tests. Es gibt das nur für Filterregeln (für jede andere Änderungsart lehnt der Server es ab). Kann eine Regel des Sammellaufs den Verwaltungszugang
treffen (oder lässt sich das nicht ausschließen), wird das nicht angeboten und auch vom Server abgelehnt: OPNexus prüft nur seine eigene Verbindung,
also muss ein Mensch *Behalten* drücken. Das gilt zum Beispiel für einen Alias oder Dienstnamen statt einer Portnummer, für eine Sperre aller Ports
und für eine Sperre, die einen üblichen VPN-Port treffen kann (UDP 500, 4500, 1194, 51820 oder UDP auf allen Ports). Einen verlegten SSH-, GUI- oder
VPN-Port trägst du unter Einstellungen › Regel-Lebenszyklus › Regel-Bereinigung als weiteren Verwaltungsport ein. Nicht erkannt wird eine Regel,
die ESP, AH oder GRE als Protokoll sperrt (etwa IPsec ohne NAT-T).

### Die Guarded-Change-Seiten

*Regelwerk › Guarded Change (Beta)* hat drei Orte: **Firewalls** (Zustand jeder Firewall und was zu tun ist, zum Beispiel
*Einrichten*, wenn das Plugin fehlt), **Tests** (Prüfprofile, ein neues in drei Schritten) und **Verlauf** (jeder Vorgang
mit eigener Adresse; Nachweise, Testläufe und Protokoll auf einer eigenen Seite). Eine neue Änderung, die keine eigene Seite
hat (Alias, Route, …), läuft in vier Schritten: Art, Änderung, Schutz, Prüfen.

### Guarded-Change-Prüfprofile

Ein **Prüfprofil** beschreibt die Testperspektive einer Firewall und die Erfolgskriterien:

- **Quell-Schnittstelle** und **Test-IP**: die Stelle, an der die Firewall einen Client nachahmt. *Vorschlagen* (und
  *IPv6 vorschlagen*) sucht eine freie Adresse außerhalb der DHCP-Bereiche, auf die nichts antwortet.
- **Proben**: TCP, UDP, DNS (UDP und TCP) und ICMP, jeweils mit einer Erwartung – *Antwort*, *verwerfen*, *abweisen*
  oder *gesperrt*, auf Wunsch mit einer Erwartung für den Ausgangstest. Eine Probe kann erwarten, dass **die geänderte
  Regel selbst** sie entscheidet.
- **Frist**: wie lange die Firewall auf die Bestätigung wartet, bevor sie von allein zurückbaut.

Prüfprofile gehören zu einer Firewall. Sie sind Teil von [Konfiguration als Code](#konfiguration-als-code-yaml-git-ci)
(Abschnitt `guarded_change_profiles`) und der Vollsicherung.

### Eine geschützte Änderung machen

Unter *Regelwerk › Guarded Change (Beta)* drückst du **Geschützte Änderung** und wählst die Firewall. Eine neue Änderung und die Prüfprofile wählen die
erste bereite Firewall der Liste vor (höchstens 12 werden geprüft); ist keine bereit, wähle selbst eine. Die Übersicht von Guarded Change zeigt, was fehlt.

1. Art wählen (siehe die Änderungsarten unten). Regeln kommen von der Regelseite (siehe unten).
2. Änderung beschreiben.
3. Schutz wählen: *Basisschutz* oder *Mit Tests* mit einem Prüfprofil. **Auswirkung ansehen** (mit Tests, empfohlen): Aus ihrem geladenen Regelwerk und ihrer State-Tabelle rechnet die Firewall aus,
   was sich ändert – welche Regel Verkehr übernimmt, welche danach entscheidet, wie viele laufende Verbindungen betroffen
   sind – und schlägt einen passenden Nachtest vor (*Zum Profil hinzufügen*). Dabei wird nichts geändert.
4. **Geschützt anwenden**. Mit eingeschalteter [Vier-Augen-Freigabe](#freigaben-vier-augen-seit-143) heißt der Knopf
   *Freigabe anfordern*; der Freigebende startet dann genau diese Änderung.

Der **Verlauf** listet jeden Vorgang mit seinen Schritten, den Belegen jeder Probe, dem Wirkungsnachweis und bei
einem Konflikt einem Vergleich in drei Spalten (vorher / Guarded Change / jetzt).

### Guarded-Change-Änderungsarten

Regeln, Alias-Inhalte und statische Routen (und Änderungspakete nur daraus) stehen zur Verfügung, sobald Guarded Change an
ist. Gateway, WireGuard-Peer, Schnittstellen-Adresse, virtuelle IP/CARP, VLAN-Netz und verknüpfte Rollouts sind
**experimentell**: Sie sind aus, bis ein Administrator sie unter *Einstellungen › Guarded Change* einschaltet
(*Experimentelle Änderungsarten erlauben*).

| Art | Vorgänge | Nachweis auf der Firewall |
| --- | --- | --- |
| Firewall-Regel | OPNexus-Regeln: anlegen und ändern über *Geschützt deployen* auf der Regelseite; Regeln nur auf der Firewall: ändern, löschen; auch floating und ausgehend | Regelzeile(n) im geladenen Regelwerk an der richtigen Stelle; Schattenprüfung |
| Alias-Inhalt | Hosts und Netze | pf-Tabelle |
| Statische Route | anlegen, ändern, löschen; IPv4 und IPv6 | Routing-Tabelle des Kernels |
| Gateway | anlegen, ändern, löschen; IPv4 und IPv6 | Default-Route und Routen über das Gateway, vor der Änderung vorhergesagt |
| WireGuard-Peer | anlegen, ändern, löschen | Gerät, Routen, Handshake |
| Schnittstellen-Adresse | statische IPv4 setzen oder entfernen | Adresse am Gerät |
| Virtuelle IP | IP-Alias oder CARP: anlegen, ändern, löschen | Adresse, Maske, VHID, `advbase`/`advskew` am Gerät |
| VLAN-Netz | anlegen (VLAN + Zuweisung + Adresse) oder löschen | Gerät, VLAN-Tag und Adresse – oder alles weg |
| Änderungspaket | 2 bis 6 der obigen in einem Vorgang | jeder Teil für sich |

**Regeln im Einzelnen.** Eine eingehende Regel muss den Testverkehr sehen: auf der Schnittstelle des Prüfprofils oder
floating auf allen Schnittstellen. Ausgehende Regeln und Regeln für beide Richtungen dürfen auf jeder Schnittstelle
liegen – die Nachtests zeigen ihre Wirkung aber nur, wenn der Testverkehr dort die Firewall verlässt. pf prüft
ausgehende Regeln **nach** dem NAT: Eine WAN-Ausgangsregel mit LAN-Quelle trifft NAT-Verkehr nie; das Formular warnt,
und der Nachtest würde es zeigen. Eine Änderung, die eine andere Regel entscheidet, bevor sie wirken kann, wird vor dem
Anwenden abgelehnt, mit Namen dieser Regel.

**Der Rückbau überschreibt nie.** Er stellt nur zurück, was noch GuardedChanges Werte trägt. Hat jemand das Objekt in der
Frist geändert, wird nichts überschrieben: Der Vorgang endet als **Konflikt** mit dem Vergleich, du entscheidest in
OPNsense und löst ihn hier auf. Ein gelöschtes Objekt wird exakt wiederhergestellt, mit seiner ursprünglichen Identität.

### Aus der Regelseite geschützt deployen

**Regeln legst du immer auf der Regelseite an und änderst sie dort.** Mit eingeschaltetem Guarded Change zeigt *Prüfen & ausrollen*
einer Regel **Geschützt deployen** als ersten Weg. Du wählst den Schutz (*Mit Tests* oder [*Basisschutz*](#basisschutz);
Basisschutz ist vorausgewählt, wenn keine der Firewalls ein Prüfprofil hat): Jede Firewall, die das Deployment ändern würde
und die das Plugin hat – für *Mit Tests* auch ein **Standard-Prüfprofil** –, bekommt die Regel über Guarded Change – bei einer
Firewall ein Vorgang, bei mehreren ein Rollout nacheinander (er hält an der ersten, die nicht bestätigt). Guarded Change
schreibt genau das, was das normale Deployment schreiben würde (Variablen aufgelöst), weist es nach (mit Tests, oder beim
Basisschutz nur deinen Zugang) und bestätigt oder baut zurück. Nach der Bestätigung gilt die
Regel in OPNexus als deployt – keine Abweichung. Firewalls ohne Guarded Change werden aufgeführt; die deployst du danach mit
**Ohne Guarded Change deployen** (die geschützten zählen dann schon als deployt). *Einzeln geschützt deployen …* bei einer
Firewall lässt dich ein anderes Profil und die Position wählen und vorher die Auswirkung ansehen.

**Nicht für IPv4+IPv6-Regeln.** Guarded Change kann eine Regel für beide IP-Versionen noch nicht nachweisen, weder beim
Ausrollen noch beim Entfernen (auch nicht beim Wechsel von IPv4+IPv6 auf eine Version). Solche Firewalls zeigen *IPv4+IPv6: nur
ohne Guarded Change*. Rolle die Regel normal aus; die Prüfung des Verwaltungszugangs und die automatische Rücknahme gelten dort.
Ein normales Entfernen fragt die Prüfung des Verwaltungszugangs ab, hat aber kein Bestätigungsfenster.

Dasselbe gilt für eine Regel, die auf der Firewall von Hand auf IPv4+IPv6 geändert wurde: Vor dem Start liest OPNexus die Regel dort und lehnt das
geschützte Deployen ab. Es lehnt auch ab, wenn die Firewall nicht lesbar ist, und ein geschützter Rollout wird dann als Ganzes abgelehnt. Geprüft
wird beim Start, nicht noch einmal vor einem späteren Schritt eines Rollouts.

Das **Standard-Prüfprofil** einer Firewall markierst du auf der Seite *Tests* (*Als Standard*); das erste Profil einer
Firewall ist ihr Standard.

Auf der Guarded-Change-Seite selbst verweist *Neue Regel* nur auf die Regelseite, und eine Regel, die OPNexus verwaltet,
lässt sich dort nicht ändern oder löschen (auch OPNexus lehnt es ab) – das ließe ihre zentrale Regel zurück. Regeln, die
nur auf der Firewall stehen, kannst du dort weiter ändern oder löschen.

**Geschützt löschen.** Ist Guarded Change eingeschaltet, bietet das Zeilenmenü einer ausgerollten Regel **Geschützt löschen …**: Guarded Change nimmt die Regel nacheinander von ihren Firewalls, und OPNexus löscht die Regel selbst erst, wenn die letzte bestätigt hat. Bestätigt eine Firewall nicht, hält der Rest an und die Regel bleibt in OPNexus. So lässt sich eine Regel auch von nur einer Firewall entfernen; sie bleibt dann in OPNexus.

### Änderungspakete, Rollouts und CARP-Paare

- **Änderungspaket**: *Zum Paket hinzufügen* sammelt 2 bis 6 Änderungen zu einem Vorgang – eine Frist, eine Bestätigung,
  ein Rückbau aller Teile in umgekehrter Reihenfolge.
- **Rollout**: dieselbe Änderung auf mehreren Firewalls nacheinander; er hält an der ersten Firewall, die nicht
  bestätigt.
- **CARP-VIP auf beiden Knoten**: ein *verbundener* Vorgang auf beiden Firewalls, jede mit eigenem Rückbau. Bestätigt
  wird erst, wenn beide Nachtests bestanden sind **und** je VHID genau ein Knoten MASTER ist, stabil über zwei
  Ankündigungs-Intervalle. Nötig ist eine Pass-Regel für CARP auf der Schnittstelle der VIP; ohne sie werden beide Knoten
  MASTER, und Guarded Change nennt die fehlende Regel. Enden die beiden Bestätigungen verschieden, wird der Rollout als
  *nicht einheitlich* markiert und ein Alarm ausgelöst.
- **HA-Sync**: In der Frist bleibt das Sync-Ziel (*Synchronize Config to IP*) leer, damit nichts Unbestätigtes zum
  Partner gelangt.

### Guarded Change und der Management-Weg

Eine Änderung an **Routing, Adressen oder Tunneln**, die den Weg betrifft, über den OPNexus die Firewall erreicht (eine
Route ins Management-Netz, das Default-Gateway, der Overlay-Tunnel, die Adresse, auf der OPNexus ankommt), lehnt Guarded
Change zuerst ab. Das gilt für statische Routen, Gateways, Schnittstellenadressen, virtuelle IPs, VLAN-Netze,
WireGuard-Peers und Änderungspakete, die so etwas enthalten. Mit **Management-Weg bestätigen** läuft sie – und wird nur
bestätigt, wenn OPNexus die Firewall danach über eine **neu aufgebaute** Verbindung erreicht; sonst baut die Firewall an
der Frist von allein zurück. Ändert sich die Management-Adresse, wechselt OPNexus erst nach der Bestätigung.

**Firewall-Regeln und Aliase werden nicht vorab abgelehnt**, und die Prüfung *Management-Weg* des normalen Ausrollens
läuft bei geschützten Änderungen nicht. Eine Regel, die OPNexus aussperrt, lässt sich nicht bestätigen, also nimmt die
Firewall sie zurück; ein Hinweis vor dem Start sagt, wenn eine Regel die Admin-Oberfläche, SSH oder den VPN-Zugang treffen
kann. OPNexus beweist nur **seine eigene** Verbindung: Eine Regel, die deinen Browser oder deine SSH-Sitzung aussperrt,
kann trotzdem behalten werden, prüfe das also vor **Behalten**.

### Guarded-Change-Alarme, Sperren und Konflikte

Solange ein Vorgang offen ist oder ein sperrender Alarm vorliegt, schreibt OPNexus nichts auf die Firewall (auch nicht
mit dem normalen Deployment). Ein Alarm wird nicht weggeklickt: **Von der Firewall prüfen lassen** bittet die Firewall
zu prüfen, dass kein unbestätigter Wert mehr aktiv ist; erst dann fällt die Sperre. Änderungen, die in OPNsense
gespeichert, aber noch nicht angewendet sind, werden nie mit einer geschützten Änderung zusammen aktiviert – Guarded Change
lehnt ab, bis sie angewendet oder verworfen sind.

Eine Ausnahme: Eine Änderung, die schon geschrieben ist und noch auf ihre Bestätigung wartet, wird wie gewohnt
zurückgenommen (automatisch zum Fristende oder mit Rollback), auch wenn inzwischen ein sperrender Alarm eingetroffen
ist. Ein offener Vorgang hält sie weiterhin zurück.

### Guarded-Change-Rechte und Freigaben

| Recht | Stufe | Erlaubt |
| --- | --- | --- |
| `guarded_change.read` | ansehen | Vorgänge, Prüfprofile, Alarme und Sperren sehen |
| `guarded_change.write` | vorbereiten | Prüfprofile anlegen und ändern, Auswirkung ansehen, Vorabprüfungen |
| `guarded_change.operate` | ausrollen | Vorgänge ausführen, abbrechen, quittieren und auflösen |

Guarded Change gibt nie mehr Rechte als der normale Weg: Zum Ausführen braucht es zusätzlich das Ausroll-Recht des
Bereichs – Regeln und Aliase `policy.deploy`; Routen, Gateways, Adressen, VLAN-Netze und virtuelle IPs
`hosts.operate`; WireGuard `vpn.deploy`. Das Starten eines Vorgangs gehört zur Vier-Augen-Freigabe; ein Rollout
(mehrere Firewalls) wird abgelehnt, solange die Pflicht gilt, und Schritt für Schritt gestartet.

### Grenzen von Guarded Change

- Beta: getestet auf OPNsense 26.7.10, 26.7.10p2 und 26.7.11p3; IPv6 ist als Beta gekennzeichnet.
- Noch nicht geschützt: NAT (Portweiterleitung, Outbound, 1:1), Alias-Typen außer Hosts und Netzen, Gateway-Gruppen und
  Policy-Routing, IPsec und OpenVPN, DNS- und DHCP-Dienste, statische IPv6-Schnittstellenadressen, das Bearbeiten eines
  VLAN-Netzes.
- Regeln auf Interface-Gruppen oder mit invertierter Schnittstelle und Port-Aliase in einer Regel werden abgelehnt.
- Auf einer nur per Selbsttest freigegebenen OPNsense-Version gibt es als Änderungsart nur einzelne Regeln.
- Gespeicherte, nicht angewendete Änderungen auf den neueren (MVC-)Seiten von OPNsense hinterlassen keine Markierung und
  können nicht erkannt werden.
- *Geschützt deployen* gibt es für Regeln; Aliase, NAT und Massen-Deployments gehen den normalen Weg.
- Antwortet ein **UDP-Dienst auf der Firewall selbst** (zum Beispiel DNS) erst, nachdem der Test aufgegeben hat, fragt die
  Firewall im Quell-LAN nach der Test-Adresse. Der Lauf ist dann *nicht schlüssig* (Isolation verletzt), und der nächste
  Lauf kann kurz abgelehnt werden. Dann den Test wiederholen oder ein Ziel wählen, das rechtzeitig antwortet.
- **Zurückrollen von Aliasen und Regeln.** Die Firewall beendet dabei Verbindungen, die während der Frist aufgebaut wurden und die die wiederhergestellten Regeln sperren. Lässt sich das nicht sicher entscheiden, beendet sie die Verbindung ebenfalls. Wird eine geänderte Erlaubnisregel zurückgenommen, enden auch die Verbindungen, die sie während der Frist zugelassen hat. Verbindungen, die schon vorher bestanden, bleiben.

---

## Wartung und Updates der Firewalls

### Host-Wartung

Auf der Seite *Wartung* der Firewall: Update-Status, Update-Suche, **Neustart**, **stabile
Updates** und **Major-Upgrades**. Jede Aktion läuft über dieselben Schutzschritte:

Die Karte liest die installierte Version aus der Paketliste der Firewall; antwortet diese Liste nicht rechtzeitig (etwa weil das Paket-Repository der Firewall defekt ist), gilt die Version aus dem Update-Status, und die Karte lädt trotzdem. Nur wenn gar keine Version lesbar ist, sind die Update-Aktionen gesperrt (Neustart und CARP bleiben verfügbar). Ein Verbindungsfehler nennt immer den Grund (bei einer Zeitüberschreitung den Aufruf und die gewartete Zeit).

- Eine **Vorschau**, fünf Minuten gültig und nur einmal verwendbar.
- Eingabe des **Hostnamens** und Bestätigung der möglichen **Downtime**.
- Ein **lokales Konfigurations-Backup**, höchstens 24 Stunden alt.
- Gesperrt, solange Rollouts, Rollbacks, Wiederherstellungen oder andere
  Wartungen offen sind.

**Rückweg-Punkt:** Vor jedem stabilen Update und Major-Upgrade (manuell, geplant, im
Rollout und bei der CARP-Übergabe) legt OPNexus auf der Firewall einen **Rückweg-Punkt**
an: ein ZFS-Boot-Environment des laufenden Systems, benannt
`opnexus-pre-<Version>-<Zeit>`. Gelingt das nicht, startet das Update **nicht**. Hat die
Firewall kein ZFS (UFS-Installation), läuft das Update, und die Meldung sagt, dass es
keinen Rückweg gibt. Je Firewall bleiben die zwei neuesten Punkte von OPNexus erhalten;
Boot-Environments von Hand werden nie angefasst. Manuell angelegte Snapshots dürfen den
Präfix `opnexus-pre-` nicht tragen.

„An Firewall übergeben“ bestätigt nur die Annahme. Nach einem Timeout bleibt der
Ausgang unklar und wird **nie** automatisch wiederholt. Prüfe Erreichbarkeit,
Version und Dienste und dokumentiere den Abschluss. Hängt ein Vorgang, schließt
**Vorgang abbrechen** ihn mit Begründung. Offene Wartung sperrt neue Rollouts auf dem
betroffenen Host oder Cluster.

**Die offene Aktion wird genannt (seit 1.45).** Der Hinweis, dass eine frühere Wartung zuerst abgeschlossen werden muss, nennt Aktion und Firewall: „Eine frühere Wartung muss zuerst abgeschlossen werden: CARP-Übergabe auf fw-a. Prüfe das Ergebnis und schließe sie auf der Seite der Firewall ab.“ Sind mehrere offen, stehen sie nacheinander da.

**Erneut versuchen (seit 1.45).** Antwortet die Firewall nicht rechtzeitig (etwa direkt nachdem ihr Partner neu gestartet ist) und endet das Lesen der Vorschau oder des Abschlusses in einem einzelnen 502, bieten das Wartungsfeld und das Update Center *Erneut versuchen* an. Das Lesen lässt sich gefahrlos wiederholen. Der Knopf erscheint nie für das *Ausführen* des CARP-Wechsels selbst: Den wiederholt OPNexus nicht.

**Hinweis „DHCP fällt aus“ (seit 1.45).** Bei einem Neustart, einem Update, dem CARP-Wartungsmodus und der CARP-Übergabe zeigt das Wartungsfeld einen Hinweis, wenn diese Firewall DHCP bedient (dnsmasq, Kea oder ISC, eingeschaltet und laufend) und der Partner ihres Clusters keinen laufenden DHCP-Dienst hat: Solange diese Firewall neu startet oder im Wartungsmodus ist, vergibt niemand Adressen. Der Hinweis sperrt nie etwas. Er nutzt die zwischengespeicherte Erkennung des DHCP-Dienstes (bis zu 5 Minuten alt) und bleibt aus, wenn die Dienste-Liste des Partners nicht lesbar ist. Nicht umgesetzt: dieselbe Warnung in der Auflösung eines Rollouts.

#### Das Wartungsfeld

Die Seite *Wartung* der Firewall (`/hosts/<id>/maintenance`) zeigt die installierte Version, den Zustand des Firmware-Auftrags, die
verfügbaren Updates, den Zeitpunkt der letzten Update-Prüfung und der neuesten Sicherung. Dann die Schaltflächen:

| Schaltfläche | Was sie tut |
|---|---|
| **Nach Updates suchen** | Fragt die Firewall nach Updates; es wird nichts installiert. |
| **Neustart prüfen**, **Update prüfen**, **Major-Upgrade prüfen** | Öffnen die Vorschau der Aktion: Hostname und Version, der Hinweis, dass der Host nicht erreichbar sein kann, *Vorschau gültig bis* (fünf Minuten, einmal nutzbar), der zu tippende Hostname und das Häkchen, dass Wartungsfenster und Konsolenzugang bereit sind. Die letzte Schaltfläche heißt dann *… jetzt ausführen*. Eine Schaltfläche ist gesperrt, solange die Schutzschritte nicht erfüllt sind; die *Hinweise* des Feldes nennen den Grund. |
| **Zur vorherigen Firmware** | Die Vorschau zeigt Zielversion und Rückweg-Punkt, dass die Konfiguration mit zurückgesetzt wird, wie viele OPNexus-Rollouts seit dem Punkt verloren gehen und dass OPNexus zuerst die aktuelle Konfiguration sichert. Siehe [Zurück zur vorherigen Firmware](#zurück-zur-vorherigen-firmware). |
| **Später ausführen…** | Plant die Aktion einmalig. Wähle die *Aktion* (Neustart, Firmware-Update oder Major-Upgrade) und den *Zeitpunkt*, entscheide, ob OPNexus *das Ergebnis automatisch prüfen und den Vorgang schließen* soll, und bestätige, dass niemand anwesend sein wird, wenn sie läuft; **Wartung einplanen** speichert sie. Für Cluster siehe [Geplante Wartung](#geplante-wartung). |
| **Status aktualisieren** | Liest den Status von der Firewall neu. |

Unter den Schaltflächen listet *Geplante Wartungen* geplante und vergangene Aufträge (mit Link zum Rollout, wenn ein Rollout sie gestartet hat), *Verlauf* die abgeschlossenen Vorgänge mit dem, der sie abgeschlossen hat, und dem Ergebnis der automatischen Prüfung, und
**Update-Protokoll lesen** zeigt das Protokoll des letzten Updates. Solange ein Vorgang offen ist, erscheinen hier auch **Abschluss bestätigen** und **Vorgang abbrechen**.

### Zurück zur vorherigen Firmware

**Zur vorherigen Firmware** (Host-Wartung) macht ein Update rückgängig: OPNexus
aktiviert den neuesten Rückweg-Punkt und startet die Firewall neu. Die Aktion läuft über
dieselben Schutzschritte wie ein Neustart (Vorschau, Hostname, Downtime-Bestätigung, im
Cluster nur auf dem BACKUP, gesperrt bei offenen Vorgängen). Die Vorschau zeigt die
Zielversion, den Punkt und **was verloren geht**.

> [!IMPORTANT]
> **Wichtig:** Ein Boot-Environment enthält auch die Konfiguration (`/conf`). Der Rückweg
> setzt also Firmware **und alle Konfigurationsänderungen seit dem Punkt** zurück, auch
> solche von Hand. Deshalb gilt:

- Vor dem Rückweg sichert OPNexus die aktuelle Konfiguration lokal (scheitert das, startet
  er nicht).
- Alle Ausrollvorgänge von OPNexus auf diese Firewall seit dem Punkt (Regeln, Aliase,
  NAT, VPN) werden als „unklar“ markiert. Das nächste Ausrollen schreibt sie wirklich neu,
  statt „unverändert“ anzunehmen. Danach die zentralen Objekte über Vorschau → Ausrollen
  → Bestätigen neu ausrollen.
- OPNexus aktiviert den Punkt, prüft, dass er für den nächsten Start vorgemerkt ist, und
  erst dann folgt der Neustart. Scheitert eines davon, schaltet OPNexus das vorherige
  Boot-Environment wieder ein, damit kein alter Stand auf den nächsten ungeplanten Neustart
  wartet.
- Nach dem Start Version prüfen und die Wartung abschließen. Ein Rollout macht **nie**
  von selbst einen Rückweg; bei einem fehlgeschlagenen Host hält er an, und du entscheidest.
- Das verlassene Boot-Environment (der Stand nach dem Update) bleibt erhalten, damit du auch
  wieder vorwärts kannst. Brauchst du es nicht mehr, lösche es unter Firewall-System › Snapshots.
  Die Firewall läuft danach aus dem Boot-Environment mit dem Namen des Rückweg-Punkts.
- Im Cluster gilt wie beim Neustart: nur auf dem BACKUP. Für den MASTER zuerst die
  CARP-Übergabe ausführen.

### Update Center

**Flotte › Updates** zeigt die ganze Flotte: installierte und verfügbare
Versionen, stabile Updates, Major-Upgrades, Neustartbedarf, Alter des lokalen
Backups, Paketänderungen, Prüflog und offene Aufträge. Beim Öffnen startet für
Admins von selbst eine Update-Suche auf den geeigneten Hosts, aber nur auf einer Firewall, die OPNexus in den letzten 30 Minuten nicht gefragt hat (und die auch selbst nicht geprüft hat) und die nicht beschäftigt ist: Eine Firewall ohne Internetzugang, deren Suche hängt, wird nicht immer wieder gefragt. *Erneut prüfen* fragt immer. Eine Suche, die schon läuft, wird nicht ein zweites Mal gestartet.

- **HA-Updates** laufen geführt: Updates nur auf dem BACKUP-Knoten (auf dem MASTER
  verweigert OPNexus sie). Der MASTER wird nach eigener Vorschau und
  Doppelbestätigung in den Wartungsmodus versetzt, damit der aktualisierte Partner
  übernimmt, und kehrt danach in den Normalbetrieb zurück. Jeder Schritt wird erst
  nach beobachteten gesunden Rollen abgeschlossen und auditiert. Es gibt keine
  unbeaufsichtigten Update-Ketten und keine automatischen Rollenwechsel.
- **Major-Upgrades** (z. B. 25.7 → 26.1) sind nur freigeschaltet, wenn OPNsense
  selbst ein Upgrade meldet, also nie, solange noch ein stabiles Paketupdate
  aussteht. Sie haben eine zusätzliche rote Warnung (länger dauernd, kein
  automatischer Rollback in OPNexus).

#### Was die Seite zeigt

Oben vier Zähler: **Verwaltete Hosts**, **Stabile Updates**, **Major-Upgrades** und **Nicht auswertbar** (Hosts, deren Zustand nicht gelesen werden konnte).
**Erneut nach Updates suchen** fragt alle geeigneten Firewalls ab; **Anzeige aktualisieren** lädt nur den zuletzt bekannten Stand neu, ohne eine Firewall zu fragen.
Keines von beiden installiert etwas.

Jede Firewall hat eine Karte mit:

| Element | Bedeutung |
|---|---|
| Abzeichen | *Update verfügbar*, die CARP-Rolle, *CARP-Wartungsmodus*, solange eine Übergabe offen ist, *Neustart erforderlich*, wenn die Firewall nach dem Update neu starten muss. |
| Installiert / Verfügbar | Die installierte Version und die neueste, die die letzte Prüfung fand; *Verfügbar* nennt die Art (Paketupdates oder Major-Upgrade). |
| Letzte Prüfung | Wann diese Firewall zuletzt gefragt wurde. |
| Lokales Backup | Zeit der neuesten Konfigurationssicherung, mit *frisch* (grün), *älter als 24 h* (rot) oder *Fehlt*. Updates brauchen eine Sicherung von höchstens 24 Stunden; darunter erscheint **Backup jetzt erstellen**, wenn die Sicherung zu alt ist. |
| N Paketänderungen | Öffnet die Liste der Pakete, die das nächste Update ändert. |
| Update-Protokoll | Das Protokoll des letzten Updates auf der Firewall. OPNsense leert es beim Neustart, nach einem erfolgreichen Update ist es daher meist leer; maßgeblich ist der angezeigte Status der Seite. |
| **Prüfen** | Fragt diese Firewall nach Updates. Es wird nichts installiert. |
| **CARP auf Partner umschalten** | Nur auf dem MASTER eines Clusters: die abgesicherte Übergabe (siehe [Host-Wartung](#host-wartung)). Der Dialog zeigt beide Knoten mit ihren Rollen vorher und nachher, *Vorschau gültig bis*, *Automatisch zurückschalten nach* (15, 30 oder 60 Minuten oder *Nie (permanent, wie bisher)*), den zu bestätigenden Hostnamen und ein Häkchen, dass der Partner aktualisiert und getestet ist und Konsolenzugang sowie eine kurze Unterbrechung eingeplant sind. **Rollenwechsel jetzt ausführen** führt ihn aus. Beweisen die Rollen den Wechsel nach etwa 5 Sekunden, schließt sich der Vorgang selbst ab (siehe [HA-Cluster und CARP](#ha-cluster-und-carp)); sonst bleibt er für *Abschluss prüfen* offen. Hat die Firewall das Wartungs-Flag übernommen, ihr Demotion-Zähler ist aber 0, sagt die Antwort das sofort (eine gelbe Zeile unter der Schaltfläche: die Firewall senkt ihre Priorität nicht, der Partner übernimmt deshalb nicht) und nennt den Ausweg: *CARP-Normalbetrieb herstellen* beendet das Flag. Diese Schaltfläche steht auch zur Verfügung, wenn die Firewall selbst MASTER mit Demotion 0 ist, **auch solange diese fehlgeschlagene Übergabe noch offen ist**: Die Wiederherstellung schließt die offene Übergabe mit einem Vermerk (*abgebrochen*, „Durch CARP-Normalbetrieb herstellen beendet“), damit kein zweiter Zustand zurückbleibt. Die Wiederherstellung schließt nur eine Übergabe, deren Umschaltung die Firewall beantwortet hat und die mindestens fünf Sekunden alt ist; solange die Umschaltung einer Übergabe noch unterwegs ist, wartet die Wiederherstellung (die Seite nennt diese Aktion). Eine Übergabe, die du von Hand schließt, während ihre Umschaltung läuft, bleibt geschlossen. Jede andere offene Wartungsaktion sperrt das Umschalten weiterhin, und die Seite nennt den Grund unter der Schaltfläche in Worten. Die Zeile erscheint in der Sprache der Oberfläche. |
| **Update vorbereiten** / **Major-Upgrade vorbereiten** | Öffnet die Vorschau. Es wird nichts installiert, bis du bestätigst. Die Schaltfläche für das Major-Upgrade ist rot. Ein Schloss auf der Schaltfläche heißt: gesperrt; fahre mit der Maus darüber, um den Grund zu sehen: keine frische Sicherung, kein Update (bzw. kein Major-Upgrade) verfügbar, eine frühere Wartungsaktion noch offen, eine offene Bestätigung oder ein offener Rollback, ein laufender Rollout, im Cluster ist der Host nicht das BACKUP, oder es gibt keinen erreichbaren Cluster-Partner. |
| **Anzeige** | Lädt den Zustand dieses Hosts neu. |
| **Abschluss prüfen**, **Vorgang abbrechen** | Nur solange ein Vorgang offen ist: das geprüfte Ergebnis dokumentieren oder einen hängenden Vorgang schließen, ohne Erfolg zu bestätigen. |

Konten mit der Rolle „Nur Lesen“ sehen alles, können aber keine Prüfungen oder Updates starten; die Seite zeigt dann ein Abzeichen *Nur Lesen*.

#### Der Update-Dialog

**Update vorbereiten** öffnet die Vorschau für genau diese Firewall:

1. Ein Hinweis, dass der Host während der Installation nicht erreichbar sein kann; Verbindungen können abbrechen, und es gibt keinen automatischen Rollback. Bei einem Major-Upgrade kommt ein
   zusätzlicher roter Hinweis dazu, dass es länger dauert und riskanter ist.
2. Die installierte Version, die **CARP-Rolle** (oder *Standalone*) und *Vorschau gültig bis*: Die Vorschau läuft nach fünf Minuten ab und lässt sich einmal verwenden.
3. **Hostnamen zur Bestätigung eingeben**: Tippe den Namen der Firewall genau ein. Das verhindert, dass der falsche Host aktualisiert wird.
4. Ein Häkchen: Wartungsfenster und Konsolenzugang sind bereit, und du bestätigst die Unterbrechung.
5. **Update jetzt ausführen** (bzw. **Major-Upgrade jetzt ausführen**). Die Schaltfläche bleibt gesperrt, bis der Name stimmt und das Häkchen gesetzt ist.

Nach dem Start legt OPNexus den Rückweg-Punkt an und übergibt den Auftrag an die Firewall; der Fortschritt steht auf der Karte und im Audit-Log. Ist die Vorschau abgelaufen, schließe den Dialog und bereite erneut vor.

### Geplante Wartung

Neustart, Update oder Major-Upgrade lassen sich auf einen **einmaligen**
zukünftigen Zeitpunkt legen. Das ist ausdrücklich „läuft unbeaufsichtigt“ und
verlangt eine Bestätigung. Zum Zündzeitpunkt prüft OPNexus die Sperren und das
frische Backup erneut. Eine blockierte Aktion wird als „fehlgeschlagen“ markiert
und **nicht** wiederholt. Sie steht im Status der geplanten Wartung und meldet sich
zusätzlich per Benachrichtigung („Geplante Wartung nicht ausgeführt“, einzeln
schaltbar), damit man es am nächsten Morgen nicht erst beim Nachsehen merkt.
Wiederkehrende Termine und ganze Flotten laufen über [Rollouts](#rollouts-in-wellen).

**Ergebnis automatisch prüfen und abschließen** (im Dialog vorausgewählt): Nach dem Auftrag
wartet OPNexus, bis der Firmware-Auftrag beendet ist, und prüft dann selbst: Firmware
mindestens eine Minute am Stück bereit, ein erwarteter Neustart hat wirklich stattgefunden
(Host offline gesehen oder neue Boot-Zeit), Version lesbar. Erst dann wird die Wartungsaktion
als abgeschlossen markiert und sperrt Host und Cluster nicht mehr. Gelingt das nicht innerhalb
von 20 Minuten, bleibt sie „unklar“ (gesperrt, mit Benachrichtigung). Ohne die Option bleibt
sie wie bisher „übergeben“, bis jemand sie von Hand abschließt.

In einem Cluster läuft unbeaufsichtigte Wartung standardmäßig **nur auf dem
CARP-BACKUP**. Ist der Host beim Einplanen gerade MASTER, lehnt OPNexus das sofort mit
Begründung ab, statt erst zur Uhrzeit zu scheitern.

**Mit automatischer CARP-Umschaltung** (Option im Planungsdialog, nur für Cluster-Knoten,
standardmäßig aus) darf auch der MASTER eingeplant werden. Zum Zeitpunkt läuft dann:

1. Voraussetzungen prüfen (Partner erreichbar und BACKUP, keine offene Wartung, bei
   Updates ein frisches Backup). Ist etwas nicht erfüllt, wird **nichts** verändert.
2. CARP-Wartungsmodus auf dem Host einschalten. OPNexus wartet bis zu 3 Minuten, bis der
   Partner tatsächlich MASTER ist. Wird er es nicht, schaltet OPNexus zurück und
   aktualisiert nichts.
3. Erst dann startet die Aktion (Neustart/Update/Major-Upgrade).
4. OPNexus wartet, bis der Host wieder erreichbar und der Firmware-Auftrag beendet ist
   (bei einem Neustart muss der Host erst als ausgefallen beobachtet worden sein).
5. Wartungsmodus verlassen und prüfen, dass beide Knoten wieder erreichbar sind und genau
   einen MASTER haben. Je nach CARP-Einstellung holt sich der Host dabei die MASTER-Rolle
   zurück (ein kurzer zweiter Wechsel).

Fällt nach Schritt 3 etwas aus (Zeitüberschreitung, unklare Antwort, Host kommt nicht
wieder), bleibt der Host **absichtlich im Wartungsmodus** und der Partner weiter MASTER;
der Plan steht auf „fehlgeschlagen“, die Wartungsaktion auf „unklar“, und es gibt die
Benachrichtigung. Der CARP-Umschalter wird nie blind wiederholt. Beendest du die
Wartungsaktion von Hand, stoppt der Ablauf und fasst nichts mehr an. Bei Erfolg schließt
OPNexus die Wartungsaktion selbst ab. Sie läuft auch einen Neustart des OPNexus-Backends
mitten im Ablauf weiter (der Zustand steht in der Datenbank). Mit „Ergebnis automatisch
prüfen“ kommt die Prüfung **vor** dem Verlassen des Wartungsmodus: Der Host bekommt den
Verkehr erst zurück, wenn er nachweislich fertig ist.

### Rollouts in Wellen

**Flotte › Updates › Rollouts** verteilt ein Firmware-Update (stabiles Update oder Major-Upgrade) in
Wellen über die Flotte. Die Wellen bestehen aus [Gerätegruppen](#gerätegruppen), die man
als Ringe anlegt, zum Beispiel `ring-canary` (eine unwichtige Firewall), `ring-pilot`
(einige) und `ring-prod` (der Rest). Steht ein Host in mehreren Wellen, gilt die früheste.

**Ablauf je Welle:**

1. **Vorprüfung:** Update-Suche auf den Hosts der Welle, dann Bestand aufnehmen (Version,
   Gateways, laufende Dienste, Sicherheits-Score). Hosts ohne passendes Update werden
   übersprungen. Die Version, die in der ersten Welle installiert wird, ist die
   **Zielversion**; bietet ein Host einer späteren Welle eine andere an, hält der Rollout an
   (OPNsense installiert immer die neueste, sonst bekäme „prod“ eine Version, die im
   Canary-Ring nie lief).
2. **Hosts nacheinander:** Jeder Host läuft als [geplante Wartung](#geplante-wartung) mit
   automatischer Prüfung (Backup vor dem Update, Sperren, Audit). Immer nur ein Host,
   immer nur ein Rollout gleichzeitig. Im Cluster zuerst der BACKUP, dann der MASTER;
   der MASTER nur, wenn die Welle die CARP-Übergabe erlaubt, sonst hält der Rollout an.
   Vor dem zweiten Knoten eines Clusters werden der Cluster (alle Knoten erreichbar,
   genau ein MASTER je VHID, kein Wartungsmodus) und der schon aktualisierte Knoten
   erneut geprüft.
3. **Beobachtungszeit** (je Welle einstellbar), dann die **Gesundheitsprüfung** der
   aktualisierten Hosts: erreichbar und Firmware bereit, Zielversion installiert, CARP
   gesund, Gateways und Dienste, die vorher liefen, laufen wieder (vorher schon gestörte
   nur als Hinweis), keine offenen Sperren, optional Sicherheits-Score nicht gesunken
   (Hinweis oder Halt) und optional die **Erreichbarkeitsproben** des Plans. Ist etwas rot, prüft OPNexus zwei Minuten später noch einmal
   (langsamer Start nach dem Neustart) und hält dann an.
4. **Freigabe** (optional je Welle): Die Welle beginnt erst, wenn jemand auf „Welle
   freigeben“ klickt.

**Erreichbarkeitsproben:** Im Plan lassen sich bis zu zehn Proben eintragen (Ping oder TCP
auf einen Port, Ziel als IP oder Name), zum Beispiel der Uplink, ein DNS-Server oder ein
interner Server. Die **Firewall selbst** führt sie aus: einmal vor der Welle (Ausgangslage)
und nach der Beobachtungszeit. Eine Probe, die vorher klappte und jetzt nicht mehr, hält den
Rollout an; eine, die schon vorher scheiterte, ist nur ein Hinweis. Ehrlich benannt: Das
prüft die Erreichbarkeit **von der Firewall aus**, nicht den Verkehr, der durch sie
hindurchläuft. Jede Probe steht im Audit (Akteur `system:rollout`). Vor jedem Update
legt OPNexus auch hier den [Rückweg-Punkt](#host-wartung) an.

**Angehalten** wird bei jeder Unklarheit, nie wird etwas von selbst wiederholt: Gate rot,
Host fehlgeschlagen oder ungewöhnlich lange unterwegs, Host in der Vorprüfung nicht bereit,
abweichende Zielversion, MASTER ohne Übergabe, eine fremde offene Wartung im Cluster länger
als 15 Minuten, die verantwortliche Person darf nicht mehr ausrollen, das Fenster wurde
gelöscht, der Lauf ist älter als 14 Tage. Es kommt die Benachrichtigung „Rollout
angehalten“. **Fortsetzen** prüft zuerst alle bisher aktualisierten Hosts erneut; wer
fortsetzt, ist ab dann verantwortlich. Ein fehlgeschlagener Host muss vorher ausdrücklich
**übersprungen** werden (seine Wartungsaktion bleibt „unklar“, bis du sie auf der
Wartungsseite der Firewall abschließt). **Abbrechen** verwirft alles, was noch nicht begonnen hat; eine
Aktion, die schon auf einer Firewall läuft, wird geführt zu Ende gebracht. **Anhalten**
darf jeder mit Schreibrecht, alles andere braucht das Recht zum Ausrollen.

**Wartungsfenster** (*Flotte › Updates › Wartungsfenster*): wöchentlich an bestimmten Tagen oder
monatlich (erster…vierter oder letzter Wochentag, oder ein fester Tag 1–28), Beginn in einer
Zeitzone, Dauer und Abschneidezeit: Nach den ersten N Minuten beginnt kein neuer Host mehr,
laufende Updates laufen zu Ende, und der Rollout wartet auf den nächsten Termin (dann wird
zuerst das Bisherige erneut geprüft). Sommerzeit: Eine Uhrzeit, die es an dem Tag nicht gibt,
rückt vor (02:30 → 03:30); eine doppelte gilt beim ersten Mal. Einzelne Termine lassen sich
auslassen oder verschieben. Ein Fenster, das ein Plan nutzt, lässt sich nicht löschen.

**Automatischer Start:** Ein Plan mit Fenster und stabilem Update kann zu jedem Termin von
selbst starten. Dazu muss ihn jemand mit Ausroll-Recht nach der Vorschau **aktivieren**.
OPNexus merkt sich dabei einen Fingerabdruck von Plan, aufgelösten Hosts und Fenster
(**einschließlich der ausgelassenen oder verschobenen Termine**); ändert sich davon etwas
(auch die Mitglieder einer Gruppe), startet nichts, und es kommt „Rollout nicht
automatisch gestartet“. Jede Bearbeitung des Plans deaktiviert ihn. So kann niemand
die Ziele eines aktivierten Plans unbemerkt ändern. Wer einen Termin auslässt oder
verschiebt, muss einen automatischen Plan danach neu aktivieren. Die aktivierende Person
wird zusätzlich über ihre Konto-ID erkannt: wird ihr Konto gelöscht und ein neues mit
gleichem Namen angelegt, startet der Plan nicht mehr. Überlappen sich zwei Termine eines
Fensters (z. B. ein verschobener mit dem regulären), zählt der zuletzt begonnene.

Das **Update Center** zeigt den laufenden Rollout als Banner; Hosts, die er noch bearbeitet,
sind dort für manuelle Firmware-Aktionen gesperrt. Ein Neustart oder Update von OPNexus
während eines Rollouts ist sicher (der Zustand steht in der Datenbank), hält ihn aber für
diese Zeit an.

#### Das Plan-Formular

**Pläne › Neuer Plan** (oder einen bestehenden Plan bearbeiten):

| Feld | Bedeutung |
|---|---|
| Name, Beschreibung | Freitext. Den Namen tippst du zum Starten des Plans. |
| Aktion | *Stabiles Update* oder *Major-Upgrade*. |
| Wartungsfenster | Optional. *keins (Hosts starten sofort)* heißt: Hosts starten nacheinander; sonst beginnen neue Hosts nur innerhalb eines Fensters. |
| Automatisch zu jedem Fenstertermin starten | Nur für stabile Updates und nur mit Fenster. Wirkt nach **Aktivieren** und nur, solange Plan, Gruppen und Fenster unverändert bleiben. |
| Welle: Bezeichnung | Name der Welle, zum Beispiel *canary*. |
| Welle: Beobachtungszeit (min) | Wie lange nach dem letzten Host der Welle gewartet wird, bevor die Gesundheitsprüfung läuft. |
| Welle: Gerätegruppen | Die Gruppen, aus denen die Welle besteht. Ein Host in mehreren Wellen zählt in der frühesten. |
| Welle: CARP-Übergabe für MASTER-Knoten | Erlaubt dem Rollout, die CARP-Rollen für einen Cluster-MASTER dieser Welle selbst umzuschalten. Ohne sie hält der Rollout am MASTER an. |
| Welle: Vor dieser Welle auf Freigabe warten | Die Welle beginnt erst, wenn jemand **Welle freigeben** klickt. |
| **Welle hinzufügen** | Fügt eine weitere Welle hinzu; Wellen laufen in der angezeigten Reihenfolge. |
| Gesundheitsprüfung | Welche Vergleiche mit dem Zustand vor der Welle nach der Beobachtungszeit gemacht werden: *CARP*, *Gateways*, *Dienste* und *Compliance*. Bei Compliance steht *Niedrigerer Sicherheits-Score* auf *nur Hinweis* oder *hält an*. Erreichbarkeit, Version und offene Sperren werden immer geprüft. Rot stoppt den Rollout, gelb ist nur ein Hinweis. |
| Erreichbarkeitsproben | Bis zu zehn Proben, jeweils mit Art (Ping oder TCP), Ziel (IP oder Name) und bei TCP einem Port; die Firewall führt sie selbst aus, siehe oben. |

Die Vorschau weist vor dem Start auf Probleme hin, zum Beispiel einen Cluster, dessen Knoten in verschiedenen Wellen liegen (bei einem Major-Upgrade müssen alle Knoten in derselben Welle sein), eine Welle mit Cluster, aber ohne CARP-Übergabe,
Hosts in mehreren Wellen, deaktivierte Hosts, die übersprungen werden, ein ausgeschaltetes Fenster oder einen anderen Rollout, der schon läuft.

#### Vorschau und Start

**Vorschau & Start** an einem Plan zeigt die aufgelösten Wellen mit ihren Hosts, Beobachtungszeiten und CARP-Übergaben. Zum Starten tippst du den Plannamen und setzt das Häkchen, dass die Firewalls
ohne weitere Bestätigung aktualisiert und neu gestartet werden und der Rollout bei Auffälligkeiten selbst anhält. **Rollout starten** ist der letzte Schritt.

#### Das Fenster-Formular

**Wartungsfenster › Neues Fenster:**

| Feld | Bedeutung |
|---|---|
| Name | Freitext. |
| Zeitzone | Die Zone, in der die Startzeit gelesen wird; Vorgabe ist UTC. |
| Wiederholung | *wöchentlich* (Wochentage wählen) oder *monatlich*. Bei monatlich ist *Monatlich am* entweder der *n-te Wochentag* (ersten, zweiten, dritten, vierten oder letzten, zum Beispiel der erste Sonntag) oder ein *Tag des Monats* (1–28). |
| Beginn (Ortszeit), Dauer (min) | Wann das Fenster öffnet und wie lange es offen ist. |
| Neue Hosts nur in den ersten … min | Nach so vielen Minuten startet kein neuer Host mehr; laufende Updates laufen zu Ende, so passt ein Update samt Neustart ins Fenster. |
| eingeschaltet | Ein ausgeschaltetes Fenster lässt nichts starten. |

Sommerzeit: Eine Uhrzeit, die es an dem Tag nicht gibt, rückt vor; eine doppelte gilt beim ersten Mal.

Jedes Fenster in der Liste zeigt seine *nächsten Termine*, ob es *gerade offen* oder *ausgeschaltet* ist und welche Pläne es nutzen. **Auslassen** streicht einen einzelnen Termin, **Verschieben** legt ihn auf einen *neuen Beginn*; beides steht unter *Ausnahmen* und lässt sich dort wieder entfernen.

### Dienste und Systemauslastung

- **Dienste** (Seite *Dienste* der Firewall): alle von OPNsense gemeldeten Dienste mit Beschreibung und Status (*läuft* /
  *gestoppt*) sowie **Start**, **Stopp** und **Neustart**. Ansehen braucht `hosts.read`, Steuern braucht `hosts.operate`.
  Es gibt keine Auswahlliste, jeder Dienst lässt sich steuern; deshalb fragt jede Aktion vorher nach
  („Das kann die Konnektivität oder andere Funktionen dieses Hosts kurzzeitig beeinträchtigen“). Dienste, die OPNsense als
  **gesperrt** meldet, lassen sich nicht steuern; ihre Schaltflächen sind deaktiviert, und auch die API lehnt die Anfrage ab.
- **Systemauslastung:** Zeitverläufe der letzten 24 Stunden für CPU-Last,
  Speicher und Plattenbelegung je Host. Gesampelt wird alle 60 Sekunden, die
  Aufbewahrung beträgt 30 Tage.

### Konfigurationssicherungen der Firewalls

Auf der Seite *Backups* der Firewall sicherst du die Konfiguration einer Firewall
(**Jetzt sichern**) und siehst die lokal gespeicherten Sicherungen. Das ist nicht
die Sicherung von OPNexus selbst, siehe [Sichern und Wiederherstellen](#sichern-und-wiederherstellen).

**Geplant und ausgelagert** (Einstellungen › Sicherungen): OPNexus sichert jede Firewall
automatisch (Standard: täglich) und behält die neuesten (Standard 30 je Firewall). Optional wird jede
Sicherung **auf deinem Server mit einer Passphrase verschlüsselt** (AES-256-GCM, Schlüssel per scrypt
aus der Passphrase) und auf **S3-kompatiblen Speicher** hochgeladen (AWS S3, MinIO, Backblaze B2,
Wasabi, Cloudflare R2, Hetzner Object Storage …; Endpunkt muss `https://` sein). „Ziel testen“
schreibt, liest und löscht ein Prüfobjekt. Jede Sicherung geht nur einmal hoch, gelöscht wird
offsite nie (dafür die Lifecycle-Regeln des Buckets nutzen). **Ohne die Passphrase ist eine
Offsite-Kopie unlesbar** – bewahre sie außerhalb von OPNexus auf. Entschlüsseln:

```bash
docker compose exec -T -e BACKUP_PASSPHRASE='…' backend python -m app.backup_decrypt < datei.opxbak > config.xml
```

Die Benachrichtigung „Kein aktuelles Backup“ meldet sich, wenn ein Host drei Intervalle (mindestens
6 Stunden) ohne Sicherung war, „Offsite-Backup fehlgeschlagen“ bei Problemen mit dem Ziel. Die
Offsite-Anbindung ist gegen die offiziellen AWS-Signaturbeispiele und gegen einen laufenden S3-Server mit echter
Signaturprüfung (Garage, MinIO, RustFS und Versity S3 Gateway: Upload, Download, Löschen, 20-MB-Objekt, Sonderzeichen im
Schlüssel, falsches Geheimnis wird abgelehnt) geprüft; bei AWS selbst, Backblaze, Wasabi & Co. zeigt dir „Ziel testen“ sofort, ob dein Anbieter funktioniert.

**Git-Export** (Einstellungen › Git-Export, standardmäßig aus, nur für Administratoren): Nach jeder Sicherung
schreibt OPNexus die **bereinigte** Konfiguration jeder Firewall in ein Git-Repository auf dem Server, ein Commit je Änderung und
Firewall. Die Commit-Nachricht nennt die Firewall und die geänderten Bereiche (zum Beispiel `fw-berlin: Firewall rules, Aliases`),
der Autor ist `OPNexus`, die Dateien liegen je Bereich (`<Firewall>-<Kennung>/rules.xml`, `nat.xml`, …). Mehr wird nicht geschrieben:

- Der Text kommt aus demselben Normalisierer, der beim Sicherungsvergleich die Geheimnisse verbirgt. Passwörter, Passwort-Hashes, Schlüssel, Tokens,
  PSKs, SNMP-Communities, OTP-Seeds, Mail-Passwörter, Zertifikate und jeder lange Block (Werte und XML-Attribute) sind durch ein kurzes
  Kennzeichen wie `‹0123456789ab›` ersetzt. Ein geändertes Geheimnis zeigt sich als geändertes Kennzeichen; den Wert kann man aus dem Repository
  nicht zurückgewinnen (die Kennzeichen sind mit einem Salz gebildet, das den Server nie verlässt und je Firewall anders ist). Der Revisionsblock
  und die Speicherstempel der Modelle fehlen, deshalb gibt eine Nacht ohne echte Änderung keinen Commit.
- **Die Rohsicherungen kommen nie in Git.** Als zweite Sicherung prüft ein Scanner jede Datei, bevor sie geschrieben wird: Passwort-Hashes,
  private Schlüssel (auch base64-kodiert), bekannte Token-Formate und jedes Feld, dessen Name nach „Geheimnis“ klingt und dessen Wert kein
  Kennzeichen ist. Findet er etwas, wird **für diese Firewall nichts geschrieben und nichts committet**, die übrigen Firewalls laufen weiter, die Seite zeigt
  *Gestoppt: etwas sah noch wie ein Geheimnis aus* und der Alarm *Git-Export fehlgeschlagen* öffnet sich (er folgt dem Schalter der Sicherungs-Alarme).
  Einzelheiten stehen nie in einer Meldung.
- Optionale **Übertragung** zu einem Remote: Adresse mit `https://` oder `ssh://` (oder `user@host:path`). Nimm ein **leeres** Repository; die
  Übertragung erzwingt nie etwas, und ein Remote mit anderen Commits wird als *abgelehnt* gemeldet. Die Anmeldung geht mit einem Zugriffstoken
  (Benutzername und Token) oder einem privaten SSH-Schlüssel. Beides wird wie das S3-Geheimnis und das SMTP-Passwort auf dem Server gespeichert,
  nie wieder angezeigt, nie protokolliert und nie in den Audit geschrieben. Eine fehlgeschlagene Übertragung hält den Export nie auf: sie steht
  auf der Seite und als Alarm und wird beim nächsten Lauf wiederholt. Weiterleitungen werden nicht verfolgt (das Token geht nie an eine andere
  Adresse); ein SSH-Hostschlüssel wird beim ersten Mal angenommen und danach festgehalten.
- Das Repository liegt im Sicherungs-Volume (`/data/opnsense-backups/_git-export/repo`) und gehört zur Vollsicherung von OPNexus. Geht es verloren,
  baut der nächste Lauf aus den neuesten Sicherungen ein neues auf (die alte Historie liegt dann nur noch auf dem Remote; richte den Export auf ein neues, leeres Remote).
- *Jetzt exportieren* startet den Export sofort. Jeder Lauf wird mit Zahlen im Audit festgehalten (Firewalls, Commits, Fehler), nie mit Inhalt.
- Das Backend-Image enthält dafür `git` und einen SSH-Client. Der Export läuft nur auf dem Leader eines HA-Paars, wie die Sicherungen.

**Änderungen ansehen:** Der Knopf „Änderungen“ neben einer Sicherung zeigt, was sich gegenüber der
vorherigen geändert hat. Geheimnisse (Passwörter, Schlüssel, Tokens, Zertifikate) erscheinen nur als
Hash: ein geändertes Geheimnis zeigt sich als geänderter Hash, der Wert verlässt den Server nie.

**Wiederherstellen** prüft eine gespeicherte Sicherung als Vorschau (Format,
Metadaten, geheime Felder werden unkenntlich gemacht) und übergibt dann an das
OPNsense-Webinterface. **OPNexus schreibt dabei nichts auf die Firewall.** Du
importierst die Sicherung selbst in OPNsense. Solange der Vorgang offen ist,
sperrt OPNexus Regel-, Alias-, NAT- und Wartungs-Rollouts auf diesem Host; bestätige
oder breche den Vorgang ab. Bei Abweichungen (etwa ein anderer Hostname in der
Sicherung) zeigt die Vorschau eine Warnung.

---

## Überwachung: Dashboard, Logs, Audit, Benachrichtigungen

### Regelnutzung

Auf der Seite **Sicherheitslage** zeigt die Tabelle „Regelnutzung“, wann jede Regel
zuletzt Verkehr getroffen hat. OPNexus liest dafür die Paketzähler der Firewall. Weil diese
bei jeder Änderung und jedem Neustart von vorn beginnen, merkt sich OPNexus den Zeitpunkt, an dem
ein Zähler zuletzt gewachsen ist (Auflösung: eine Beobachtung, alle 15 Minuten). Unmittelbar vor jedem Anwenden, das OPNexus
auf einer Firewall auslöst (Regeln, NAT, Aliase, VPN, Netzwerk), liest OPNexus die Zähler zusätzlich, denn jedes Anwenden setzt sie
zurück; so gehen keine Treffer verloren.

Die Zähler kommen aus `ruleStats` der
Firewall (je Regel schon summiert; bei älteren OPNsense-Versionen aus dem geladenen Regelsatz). Eine Regel gilt
als **ungenutzt**, wenn OPNexus sie mindestens 30 Tage beobachtet hat, ohne einen Treffer zu sehen;
bis dahin steht sie auf „Daten werden gesammelt“ (die Beobachtungszeit beginnt neu, wenn die Regel eingeschaltet oder geändert wird, und nach einem pf-Neuladen mit langer Lücke bei den Zählern), damit eine neue Installation keinen Fehlalarm
auslöst.

Erfasst werden die Regeln aus dem Regel-Editor bzw. der API und noch nicht migrierte Regeln im Altformat (die
automatischen Regeln von OPNsense nicht). Ungenutzte Regeln fließen als Befund „Regeln in Benutzung“ in die Sicherheitslage ein.

### Dashboard

Die Startseite (**Flotte › Dashboard**) beantwortet die Frage „Braucht mich gerade etwas?“. Sie liest nur; jeder Eintrag führt zu der Seite, auf der du
ihn bearbeitest. Ohne Firewall bietet sie stattdessen **Zu den Hosts** und **Einrichtungsassistent starten** an.

**Die vier Kacheln** oben: *Verwaltete Hosts*, *Online*, *Offene Aktionen* und *Sicherheitswarnungen* (eine fünfte, *Freigaben*, lässt sich hinzufügen, siehe *Anpassen*).

**Offene Aktionen** listet alles, was in OPNexus gestartet wurde und nicht sauber abgeschlossen ist. Jeder Eintrag zeigt Art, Objekt, Firewall und einen Status:

| Status | Bedeutung |
|---|---|
| Bestätigung ausstehend | ein Ausrollen läuft auf Bewährung und wartet auf dein *Bestätigen* (danach wird automatisch zurückgenommen) |
| Fehler | der Aufruf an die Firewall ist fehlgeschlagen |
| Rollback fehlgeschlagen | das automatische Zurücknehmen hat nicht funktioniert (Firewall nicht erreichbar); braucht einen Blick, siehe [Der Ablauf](#der-ablauf) |
| Wird übergeben / An Firewall übergeben / Ausgang unklar | eine Wartungsaktion wurde gestartet, ihr Ergebnis ist noch nicht bekannt |
| Zeitfenster läuft | ein CARP-Wartungsfenster läuft und wird sich von selbst zurücknehmen |

Die Arten sind Firewall-Regeln, Portweiterleitungen, 1:1-NAT, Outbound-NAT, Regeln der Policy-Hierarchie, Aliase, IPsec-Tunnel, OpenVPN-Instanzen, WireGuard-Tunnel
(diese drei erscheinen nur als *Fehler*), Host-Wartung (Neustart, Firmware-Update, Major-Upgrade, CARP-Übergabe oder Rückkehr zum Normalbetrieb) und CARP-Auto-Rückkehr.
Ist nichts offen, sagt die Karte das.

**Sicherheits- und Ablaufwarnungen** sammelt, was zum Problem wird, wenn niemand reagiert:

- Hosts, die **offline** sind, und Zertifikate, die **abgelaufen** sind oder bald **ablaufen**;
- **Regel-Abweichung** zwischen den Knoten eines Clusters („{Cluster}: n Regel(n) driften zwischen den Knoten“);
- verfügbare Firmware-Updates, angezeigt als *Stabiles Update verfügbar* oder *Major-Upgrade verfügbar*;
- **Gateways**, die ausgefallen sind, überschrittene **Ressourcen**-Schwellen und ausgefallene **Dienste** (die Alarme aus [Benachrichtigungen](#benachrichtigungen));
- eine Firewall, deren **API-Benutzer ein Recht nicht hat**, das OPNexus braucht (die Zeile nennt das fehlende Recht; siehe [OPNsense-API-Rechte](/de/opnsense-api-permissions/));
- die **Festplatte des OPNexus-Servers**, die sich füllt;
- die **Hochverfügbarkeit** von OPNexus selbst: Standby repliziert nicht mehr, Replikationsverzug, Replikations-Slot läuft voll oder fehlt, Geheimnis-Abgleich veraltet,
  zwei Primäre (Split-Brain) oder ein Agent, der nicht antwortet (siehe [Hochverfügbarkeit (Warmreserve)](#hochverfügbarkeit-warmreserve)).

**Fleet-/CARP-Gesundheit** zeigt die Erreichbarkeit jeder Firewall und bei HA-Paaren, welcher Knoten Master oder Backup ist.

**Gateways** zeigt Status, Paketverlust und Latenz der Gateways, die OPNexus etwa einmal pro Minute misst. Die Karte listet die ersten Gateways; die übrigen stehen auf der
Seite der Firewall, und ein Link weist auf Gateways ohne Überwachung hin. Solange die ersten Messungen fehlen, sagt die Karte das.

**Sicherheitslage** zeigt das Ergebnis der letzten Sicherheitsprüfung in einer Zeile mit Link zur ganzen Seite ([Sicherheitslage](#sicherheitslage)); vor der ersten Prüfung steht dort, dass noch keine lief.

**Aktivität** listet die letzten Audit-Ereignisse („gerade eben“, „vor n Min.“) mit Link zum vollständigen [Audit](#audit).

**Gesperrte Karten (seit 1.47).** Eine Karte, deren Recht deine Rolle nicht hat, verschwindet nicht: Sie zeigt ein Schloss, nennt in Klartext das fehlende Recht (und seinen Namen, für die Person, die es im Rollen-Editor finden muss) und sagt, wer das ändern kann: eine Person mit Administratorrechten, bei einer eigenen Rolle die Rollenverwaltung. Eine gesperrte Karte fragt den Server nach nichts. Dasselbe Schloss ersetzt eine Seite, die du über einen direkten Link öffnest (Lesezeichen, Link aus einer Mail), wenn dir ihr Recht fehlt: Die Seite zeigt das Schloss, das Recht und einen Weg zurück statt eines Fehlers; das Menü blendet solche Seiten weiter aus.

**Anpassen (seit 1.47).** *Anpassen* auf dem Dashboard zeigt jede Kachel und Karte als Zeile: *Nach oben*, *Nach unten*, *Ausblenden* (am Griff tun das auch die Pfeiltasten, *Pos1* und *Ende*; jede Änderung wird angesagt), darunter unter *Kacheln hinzufügen* / *Karten hinzufügen*, was aus ist. *Fertig* speichert, *Abbrechen* verwirft, *Standard wiederherstellen* entfernt deine eigene Anordnung. Die Anordnung gehört nur dir. Ab Werk ist das Dashboard ruhig: die vier Kacheln und die sechs Karten von oben; **neue Karten sind aus, bis jemand sie einschaltet, und ein Update ändert nie eine bestehende Anordnung**. Hinzufügbar: *Freigaben* (offene Anträge; braucht `approvals.read`), *Abweichungen von der Basislinie* (die Firewalls, die von ihrer Basislinie abweichen, die schlimmsten zuerst; braucht `backups.read`) und *Fällige Berichte* (braucht `reports.read`). Eine Karte, die aus ist, fragt den Server nach nichts. Mit dem Recht *OPNexus-Einstellungen ändern* (`settings.write`) legt die Liste *Speichern für* statt deiner eigenen Anordnung den Standard einer Rolle oder für alle fest: Er gilt für Konten, die ihr Dashboard nie angepasst haben (eine Karte, die die Rolle nicht öffnen darf, erscheint dort gesperrt; der Dialog nennt diese Karten). Die Reihenfolge der Geltung ist: eigene Anordnung, Standard der Rolle, Standard für alle, Werksstandard.

### Wallboard (seit 1.46)

Das **Wallboard** (Knopf auf dem Dashboard, Adresse `/wallboard`) ist eine Vollbildansicht für einen Wandbildschirm oder einen zweiten Monitor. Es hat kein Menü und keine Knöpfe, die etwas ändern: Es liest nur, mit denselben Rechten wie das Dashboard, und aktualisiert sich selbst.

**Die Kacheln:** *Firewalls* (wie viele online und offline sind, die Offline-Geräte mit Namen, Gateways mit Problemen), *Offene Alarme* (gezählt nach Stufe *Kritisch*, *Warnung* und *Hinweis*, das Schlimmste zuerst), *Hochverfügbarkeit (CARP)* (jedes Paar mit seinen beiden Rollen und einem Urteil: *In Ordnung*, *Mitglied aus*, *Kein Master*, *Zwei Master*), *Anstehende Updates* (Firewalls mit einem stabilen Update oder einer Hauptversion) und *Letzte Änderungen* (aus dem Änderungsprotokoll). Eine Kachel, die das Konto nicht lesen darf, sagt das, statt eine Null zu zeigen. Die Stufen ordnet OPNexus zu, sie stehen nicht im Alarm: Gefährdeter Verkehr oder ein Sicherheitsnetz (Firewall offline, Split Brain, fehlgeschlagene Rücknahme, Gateway aus, Platte fast voll) ist *Kritisch*, Abweichungen, Sicherungen und Schwellwerte sind *Warnung*, Erinnerungen wie eine fällige Prüfung sind *Hinweis*.

**Aktualisierung.** Zusammenfassung und Alarme werden alle 20 Sekunden gelesen. Der Firmware-Stand fragt jede Firewall selbst und wird deshalb alle 10 Minuten gelesen, eine Firewall nach der anderen. Die Kopfzeile zeigt die Zeit des letzten vollständigen Lesens. Schlagen Lesevorgänge fehl, bleiben die Zahlen stehen und OPNexus versucht es mit wachsenden Pausen (bis zu einer Minute) erneut; nach drei verpassten Aktualisierungen steht über dem ganzen Bildschirm ein rotes Banner *Daten sind veraltet: letzter Stand …* und die Kacheln sind abgedunkelt, damit eine alte Entwarnung nicht für eine aktuelle gehalten wird. Ein Lesevorgang, der innerhalb von 15 Sekunden nicht antwortet, wird abgebrochen und zählt wie ein Fehler als fehlgeschlagen. Screenreader hören einmal, wenn die Daten alt werden, und einmal, wenn sie wieder aktuell sind, nicht bei jeder Aktualisierung. Ein Bildschirm, der geschlafen hat, liest sofort neu, sobald er wieder angezeigt wird.

**Anmeldung.** Das Wallboard braucht wie jede Seite eine angemeldete Sitzung; es gibt keinen öffentlichen Link und kein Token in der Adresse. Lege **ein eigenes Konto** für den Bildschirm an (Benutzer, Rolle *Nur lesen* oder eine eigene Rolle mit *Hosts lesen*, *Benachrichtigungen lesen*, *Wartung lesen* und *Audit lesen*, soweit die Kacheln etwas zeigen sollen), melde dich einmal am Bildschirm an und lass ihn stehen. Die Sitzung endet nach ihrer Laufzeit (Einstellungen › Anmeldung); das Wallboard geht dann zur Anmeldeseite und kehrt nach der Anmeldung zu sich zurück. Ist [Abmelden bei Untätigkeit](#anmeldung) eingeschaltet, wird auch ein Wallboard ohne Eingaben nach dieser Zeit abgemeldet. Es zeigt keine Flut von Fehlern.

**Aussehen.** *Design* wechselt zwischen hell und dunkel, der Pfeil-Knopf am Ende führt zum Dashboard, *Vollbild* nutzt den Vollbildmodus des Browsers. Ab 1024 px Breite ist das Wallboard genau so hoch wie der Bildschirm und scrollt nie: Die Schrift wächst mit dem Bildschirm (16 px bei 1920x1080, etwa 21 px bei 2560x1440, 32 px bei 3840x2160, nie unter 14 px) und die ganze Breite wird genutzt. Eine Liste zeigt so viele Zeilen, wie passen, und endet mit *+ N weitere*; das Schlimmste steht vorn (Firewalls offline, kritische Alarme, Paare mit Problem, Hauptversionen), das Abgeschnittene ist also das Unwichtigste. Geprüft bei 1366x768, 1920x1080, 2560x1440 und 3840x2160 mit bis zu 20 Firewalls. Auf dem Smartphone stehen die Kacheln in einer Spalte und die Seite scrollt.

**Was als Gateway-Problem zählt.** *Gateways mit Problemen* zählt Gateways, die auf erreichbaren Firewalls aus oder eingeschränkt sind. Ein Gateway, das in OPNsense absichtlich abgeschaltet wurde (*forced down*), zählt nicht: Es ist eine Entscheidung und kein Ausfall, und OPNexus löst dafür auch keinen Alarm aus. Ein Gateway, das noch nicht gemessen wurde, zählt ebenfalls nicht.

### Präsentationsmodus (seit 1.46)

Der Präsentationsmodus ersetzt, was einen Kunden erkennbar machen könnte, damit ein Screenshot oder eine geteilte Bildschirmansicht unbedenklich gezeigt werden kann. Einschalten mit dem Präsentationsknopf in der Kopfzeile (auf dem Smartphone im Menü) oder mit `Alt+Shift+P`; dieselbe Taste schaltet ihn aus. Solange er an ist, bleibt oben ein Band sichtbar, mit einem Knopf zum Ausschalten. Die Wahl bleibt in diesem Browser gespeichert; beim Umschalten wird die Seite neu geladen.

**Was ersetzt wird.** Firewall-Namen (`fw-01`, `fw-02`, …), Konten und E-Mail-Adressen (`user-01`, `user-01@example.net`), IPv4-Adressen (Dokumentationsbereiche `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, danach `198.18.0.0/15`; Adressen eines /24 bleiben beisammen und behalten ihre letzte Zahl), IPv6-Adressen (`2001:db8::/32`), MAC-Adressen (`00:00:5e:00:53:xx`) und Domainnamen (`host-01.example.net`). Derselbe echte Wert bekommt in der Sitzung immer denselben Platzhalter, zwei verschiedene Werte nie denselben, so bleiben Zusammenhänge lesbar. Das gilt auf jeder Seite, weil die Antworten des Servers umgeschrieben werden, bevor eine Seite sie sieht; Freitext (Beschreibungen, Kommentare, Logzeilen) wird auf dieselben Muster und auf die Firewall- und Kontennamen durchsucht, die OPNexus gesehen hat.

**Nichts lässt sich ändern.** In diesem Modus sendet OPNexus keine Änderung (jedes Schreiben wird mit einer Meldung abgelehnt, Knöpfe, die etwas ändern, sind wie bei einem Nur-lesen-Konto ausgegraut; *Quittieren* und *Stummschalten* sind mit einem Hinweis ausgegraut, weil sie abgelehnt würden; Vorschauen, Prüfungen und Abfragen, die nur lesen, obwohl sie POST benutzen, funktionieren weiter) und keine Downloads (Sicherungen, CSV, Audit-Export), weil sie die echten Namen enthielten oder ein mit Platzhaltern gefülltes Formular auf einer Firewall gespeichert werden könnte. An- und Abmelden funktionieren weiter.

Clusternamen, die Kennungen von Chat-Clients, Räumen und DHCP-Clients und der Abfrageteil von Links werden ebenfalls ersetzt; von OPNexus gelernte Namen werden erst ab vier Zeichen ersetzt und nie, wenn es Wörter wie `admin` oder `root` sind. OPNexus liest die Liste deiner Firewalls einmal je Sitzung, bevor es die erste Seite zeigt; ein Firewallname in einem Satz wird also auch auf einer Seite ersetzt, die noch nichts anderes genannt hat. Die Firewalls, die ein Audit-Eintrag oder eine Netzliste nennt, und die Firewall- und Clusternamen in den Hinweisen der Adressübersicht werden ersetzt, ob sie in dieser Liste stehen oder nicht (auch gelöschte Firewalls). Das Umschalten in einem Tab gilt sofort auch in den anderen Tabs, und beim Abmelden werden die Platzhalter der Sitzung vergessen.

**Hilfe, keine Garantie.** OPNexus erkennt keinen Kundennamen, der in einer Beschreibung, einem Zertifikatsnamen, einem Regelkommentar oder einem Aliasnamen steht, und ändert weder die Adressleiste des Browsers noch Texte, die von OPNsense selbst stammen. Sieh dir den Bildschirm an, bevor du ihn teilst. Gibst du in ein Suchfeld eine echte Adresse ein, findet es das echte Objekt; das Ergebnis erscheint mit Platzhaltern.

### Logs

OPNexus holt die Firewall-Logs aller Hosts regelmäßig selbst ab und speichert sie
in der eigenen Datenbank. **Überwachung › Logs** durchsucht sie serverseitig:
einzelne Hosts, ganze Cluster oder alle, Freitext, Filter (Aktion, Interface,
Protokoll), Zeitraum (letzte Stunde/24 Stunden/7 Tage/alles/eigener Bereich) und
ein Statistik-Panel (Verteilung nach Aktion und Interface, meistgeblockte Quellen,
häufigste Zielports).

**Adress- und Portfilter.** Neben dem Freitext gibt es Felder für **Quell-IP**, **Ziel-IP** (je genau eine Adresse) und **Port** (trifft
Quell- oder Zielport). Jede Adresse und jeder Port in der Tabelle ist außerdem ein Link: Ein Klick filtert die Liste danach.

**Von der Logzeile zur Regel.** Die Spalte *Regel* verlinkt eine Zeile mit der OPNexus-Regel, die sie geschrieben hat, wenn die Regel-ID in
der Logzeile (`rid`) eine Regel ist, die OPNexus auf genau dieser Firewall ausgerollt hat (eine Hierarchie-Regel verlinkt auf die Hierarchie-Seite).
Zeilen von Regeln, die OPNsense selbst erzeugt, von Hand angelegt oder aus der Zeit vor OPNexus, zeigen den Text, den die Firewall protokolliert hat,
ohne Link. Es wird nichts geraten: Die ID wird so verglichen, wie sie ist (ohne Beachtung von Bindestrichen und Groß-/Kleinschreibung), und nur auf der
Firewall, die die Zeile protokolliert hat.

Einstellungen › **Log-Erfassung**:

| Einstellung | Standard | Bedeutung |
| --- | --- | --- |
| Erfassung aktiv | an | schaltet das Abholen ein oder aus |
| Abrufintervall | 30 s | Mindestwert 10 s |
| Aufbewahrung | 7 Tage | ältere Einträge werden entfernt |
| Max. Speicher | 10 GB | `0` = unbegrenzt; bei Erreichen werden die ältesten Einträge gelöscht |

**Was zuerst greift, Aufbewahrung oder Limit (seit 1.48).** Ein Eintrag belegt mit seinen Indizes knapp 1 KB. Bei 2 Zeilen je Sekunde und Firewall
sind das für 50 Firewalls etwa 7,6 GB am Tag: das Limit von 10 GB reicht dann gut einen Tag, nicht die eingestellten 7. Die Log-Erfassung zeigt
deshalb, wie viel ein Tag beim aktuellen Aufkommen braucht, und warnt, wenn das Limit kürzer reicht als die Aufbewahrung oder wenn der freie
Plattenplatz nicht reicht. Ältere Einträge, die das Limit verdrängt, sind gelöscht; wer sie länger braucht, erhöht das Limit (bei genug Platz)
oder protokolliert auf der Firewall weniger. Behoben in 1.48: Nach einem Aufräumlauf von Postgres konnte das Limit in jeder Runde weitere
Einträge löschen, bis die Tabelle fast leer war.

Der Speicher ist eine **Schätzung** aus der Tabellengröße: Postgres gibt gelöschten
Platz nicht an das Dateisystem zurück, nutzt ihn aber für neue Logs. Bei
stark ausgelasteten Firewalls können schon wenige Tage mehrere GB belegen, setze
Aufbewahrung und Limit entsprechend. Die Zeitstempel sind die Uhrzeit der Firewall
**unkorrigiert**: Steht die Firewall nicht auf UTC, sind Zeitfilter um diesen
Offset verschoben.

**Pause bei fast voller Platte (seit 1.48).** Unter 5 % oder 1 GB freiem Platz pausiert der Import, weil eine volle Platte die Datenbank anhält; über 8 % und 2 GB läuft er von selbst weiter. *Log-Erfassung* zeigt den freien Platz und sagt, wenn der Import pausiert.

### Basislinien

**Überwachung › Basislinien** (seit 1.47) zeigt für jede Firewall, wie sich ihre neueste Konfigurationssicherung von der **Basislinie** unterscheidet: der Sicherung, die du als Soll-Stand freigegeben hast. Der Vergleich läuft jede Nacht direkt nach den Sicherungen. Er arbeitet nur mit Dateien, die OPNexus gespeichert hat: Es wird keine Firewall angefragt und nichts an einer Firewall geändert.

- **Basislinie setzen.** Öffne die Basislinien-Seite einer Firewall und wähle **Basislinie setzen** (Recht `backups.baseline`). Genommen wird die neueste Sicherung oder eine andere, die du auswählst. Die Datei einer Basislinie wird wie die Sicherung aufbewahrt, aus der sie stammt, ist aber vor dem normalen Aufräumen geschützt. Wird die Basislinie beendet, fällt die Datei wieder unter die normale Aufbewahrung.
- **Übersicht.** Eine Zeile je Firewall: der Zustand (*stimmt*, *weicht ab*, *keine Basislinie*, *Sicherung zu alt*, *keine Sicherung*, *Basislinien-Datei verändert*, *Vergleich fehlgeschlagen*, *Firewall ausgeschaltet*), die abweichenden Bereiche mit ihrer Stufe, der Zeitpunkt des letzten Vergleichs und die Quittiert- und Stumm-Marken des Alarms. Die Zusammenfassung darüber zählt die Firewalls nach ihrer höchsten Stufe.
- **Stufen.** Feste Regeln, kein Raten: Regeln, NAT, Benutzer und Gruppen, Zertifikate, Schnittstellen und Routing, HA-Sync und VPN gelten als **hoch**; Aliase, DNS, DHCP, IDS und allgemeine Systemeinstellungen als **mittel**; Beschreibungen, Versionsnummern, Zeitzone, Zeitserver und Log-Ziele als **niedrig**. Eine geänderte Einstellung der Weboberfläche, von SSH oder der Konsole ist immer hoch. Eine Regel oder ein Objekt, das nur eine neue interne Kennung hat, ist *niedrig*.
- **Rauschen bleibt draußen.** Felder, die sich von selbst ändern (Zeitstempel, Revisionszähler, die interne Schreibzeit eines Abschnitts), werden nicht gezählt. Ebenso eine reine Neunummerierung der *Sequenz* von Regeln, Portweiterleitungen und 1:1-NAT, die ihre Reihenfolge behält (OPNsense nummeriert die anderen neu, wenn eine Regel ganz oben ausgerollt wird); eine echte Änderung der Reihenfolge bleibt eine Abweichung. Jeder Bereich sagt, wie viele Einträge er ausgeblendet hat; der Tooltip nennt die Felder. Eine Liste, die gekürzt werden musste, gilt nie als sauber.
- **Die Seite einer Firewall.** Die Basislinie (Sicherung, wer sie wann freigegeben hat, Notiz, Fingerabdruck der Datei), darunter die abweichenden Bereiche, schlimmste zuerst, jeder eingeklappt: Zähler für geänderte, hinzugekommene, weggefallene und verschobene Einträge und, aufgeklappt, eine Tabelle aus Einstellung, Vorher und Jetzt. **Geheimnisse** (Passwörter, Schlüssel, Pre-Shared-Keys) erscheinen nur als *Geheimnis geändert*, nie als Wert. **Benutzer und Gruppen** zeigen ihre Werte nur Konten mit `hosts.accounts` (der Abruf wird ohne Inhalt im Audit festgehalten); ohne das Recht zeigt der Bereich Zähler und ein Schloss mit dem Grund. Darunter: die früheren Basislinien der Firewall.
- **Aktionen.** *Als neue Basislinie übernehmen* und *Andere Sicherung wählen* (`backups.baseline`; solange die Firewall abweicht, ist eine Notiz Pflicht, und der Dialog nennt, wie viele abweichende Bereiche er übernimmt), *Jetzt vergleichen*, *Basislinie beenden* (mit Rückfrage) und *Zurückspielen*, das den vorhandenen Wiederherstellungs-Assistenten mit der Sicherung der Basislinie öffnet (Recht `hosts.prepare`). OPNexus spielt nichts von sich aus zurück: Der Assistent bereitet nur die manuelle Wiederherstellung in der OPNsense-Oberfläche vor (siehe Wiederherstellungsplan, Stufe 1). Bedienelemente, die ein Konto nicht benutzen darf, bleiben sichtbar, ausgegraut, mit Schloss und dem Namen des fehlenden Rechts.
- **Eine Abweichung korrigieren.** Wo auf einer Firewall etwas von Hand geändert wurde, bietet die Seite der Firewall an, es zurückzusetzen. Angeboten wird nur, was OPNexus **verlässlich** kann, und jeder Eintrag sagt, warum etwas nicht geht: eine Regel, ein Alias, eine Portweiterleitung, ein Outbound-NAT-, 1:1-NAT- oder NPTv6-Objekt, das OPNexus auf diese Firewall ausgerollt hat (ausgerollt und bestätigt, die Basislinie sagt genau das, was gesendet wurde) und dessen Felder OPNexus sendet. Ein Kästchen am Eintrag wählt das **ganze Objekt** (eine halbe Reparatur gibt es nie). *Gewählte Objekte korrigieren* öffnet die Vorschau: Sie liest die Firewall jetzt und zeigt je Objekt, was sie hat und was geschrieben wird, die Sperre, die es aufhält (zum Beispiel: das Objekt fehlt oder hat Einstellungen, die OPNexus nicht senden kann), und die [Prüfung des Verwaltungswegs](#prüfung-des-verwaltungswegs) mit ihrer Bestätigung. Das Schreiben ist in jeder Hinsicht ein normales Ausrollen: Wartungssperre, Bestätigungsfenster, automatischer Rollback auf **das, was die Firewall vorher hatte** (nicht auf den ausgerollten Stand), Freigabepflicht (Bereich *Firewall-Richtlinie*) und Audit-Eintrag ohne Werte. Es braucht `policy.deploy` und `backups.baseline`. Es geschieht nie automatisch und **verschiebt nie die Basislinie**; nach deiner Bestätigung zeigt der nächste Vergleich, ob das Objekt wieder passt. Mehrere Objekte werden nacheinander geschrieben; schlägt eines fehl, bleiben die davor unter ihrem eigenen Bestätigungsfenster, und die Antwort sagt, wo es stehen blieb. Korrigiere eine Firewall nach der anderen: Die nächste Firewall mit einer Abweichung wird erst angeboten, wenn die Korrektur bestätigt ist. **Nicht angeboten, mit Begründung:** Objekte, die OPNexus nie ausgerollt hat, gelöschte Objekte, Objekte mit unbestätigtem Ausrollen, Objekte, die OPNexus anders sendet als die Basislinie (das Objekt wurde danach in OPNexus geändert: neu ausrollen oder neue Basislinie setzen), Felder, die OPNexus nicht sendet, eine geänderte Reihenfolge, Schnittstellen, Benutzer, Zertifikate und alle anderen Bereiche (nimm die Wiederherstellung). **DNS:** Abweichungen bei Unbound-Host-Overrides, Weiterleitungen und DNS-over-TLS-Einträgen werden zu den Zeilen einer Sammeländerung (auf die Werte der Basislinie setzen, löschen, was nur die Firewall hat, anlegen, was nur die Basislinie hat) und öffnen die übliche Prüfung einer Sammeländerung mit eigener Vorschau und Freigabe; DHCP, Kea und die übrigen DNS-Objekte haben keine geprüfte Übersetzung und werden nicht angeboten.
- **Alarm „Abweichung von der Basislinie“.** Ein Alarm je Firewall für **denselben Satz von Abweichungen**: Er wird einmal gemeldet, nicht jede Nacht. Eine Abweichung, die kleiner wird, bleibt still; ein **neuer** abweichender Bereich wird erneut gemeldet, und der frühere Stand wird ohne „Behoben“-Meldung ersetzt. Der Alarm schließt, wenn die Firewall wieder stimmt (*behoben*), wenn du eine neue Basislinie setzt (*neue Basislinie gesetzt*), wenn du die Basislinie beendest oder die Firewall entfernt wird; die Meldung nennt den Grund. Die Alarmstufe stellst du unter *Einstellungen › Grenzwerte › Basislinien-Alarm: ab Stufe* ein (ab Werk mittel: niedrigere Abweichungen zeigt die Seite ohne Alarm an). Quittieren und Stummschalten funktionieren wie bei jedem anderen Alarm. Solange eine Firewall nicht beurteilt werden kann (Sicherung unlesbar oder zu alt, Firewall ausgeschaltet), bleibt ein offener Alarm, wie er ist.
- **Was OPNexus selbst ausgerollt hat, alarmiert nicht.** Eine Regel, ein Alias, eine Port-Weiterleitung, Outbound-NAT, 1:1-NAT, NPTv6-Regel oder Kategorie, die du über OPNexus angelegt oder geändert hast (ausgerollt und bestätigt, nachdem die Basislinie freigegeben wurde), steht als *Von OPNexus am … ausgerollt* in der Liste und zählt nicht mit; ein Ausrollen löst also keinen Basislinien-Alarm aus. Es zählt nur, wenn alles zutrifft: Das Objekt hat eine Kennung, zu **dieser** Firewall ist ein erfolgreiches Ausrollen mit genau dieser Kennung vermerkt, und das Objekt in der neuesten Sicherung sagt genau das, was dieses Ausrollen gesendet hat. Eine Änderung von Hand danach, ein Feld, das OPNexus nie sendet, ein entferntes Objekt, ein Ausrollen ohne Bestätigung und jede andere Art von Objekt (Schnittstellen, DNS, DHCP, Konten, Tunables usw.) bleiben eine Abweichung. Die Schreibweise, die die Firewall speichert (zum Beispiel `TCP` für eine als `tcp` gesendete Regel), und die Zeitstempel, die OPNsense ergänzt, zählen nicht als Unterschied. Eine Kategorie zählt als ausgerollt, hat aber keine Korrektur von der Basislinienseite. In der Abweichungstabelle zeigt eine Regel oder ein Alias seinen Namen, die Kennung steht als Tooltip dabei. Wurde eine Korrektur von der Basislinienseite geschrieben und wartet noch auf ihre Bestätigung, sagt die Basislinienseite das und verlinkt zur Bestätigung. Die Basislinie rückt nie von allein vor: Nach dem Ausrollen übernimmst du den neuen Stand selbst als Basislinie.
- **HA-Paare.** Ein Bereich, der auf beiden Knoten gleich ist und den die Sync-Quelle von ihrem Partner übernommen hat, zählt nur auf der Sync-Quelle; der andere Knoten zeigt ihn als *per Sync übernommen*. Kann OPNexus nicht erkennen, welcher Knoten die Quelle ist, alarmieren beide, mit einem Hinweis in der Meldung.
- **Datenschutz.** Von einem Vergleich speichert OPNexus Zähler, Stufen, einen Fingerabdruck je Bereich (gebildet mit einem Schlüssel dieser Installation, der in einer privaten Datei neben den anderen Geheimnissen liegt) und höchstens drei verallgemeinerte Pfade. Kein Wert, kein Objektname und kein Geheimnis landet in der Datenbank, im Alarm, in der Meldung oder im Log. Die Werte auf der Seite werden auf Anfrage berechnet und nicht gespeichert.
- **Metriken.** Siehe *Prometheus*: `opnexus_baseline_state`, `opnexus_baseline_deviations`, `opnexus_baseline_compared_timestamp_seconds` und `opnexus_baseline_age_seconds`.

### Audit

**Überwachung › Audit** protokolliert Anfragen, Ergebnisse je Host,
Bestätigungen, Löschungen, automatische und manuelle Rollbacks, Wartungs- und
Netzwerkaktionen, Diagnoseläufe und Update-Anfragen, jeweils mit Benutzer,
Zeitpunkt, Korrelations-ID und Inhalt. Filter, Seitenwechsel und JSON-Export sind
vorhanden. Einträge bleiben auch nach dem Löschen einer Regel oder eines Hosts
erhalten; ein Datenbank-Trigger verhindert Änderungen und Löschen. Passwörter,
API-Secrets und Konfigurationsdateien werden nicht protokolliert.

**Nicht alles steht im Audit-Log.** An- und Abmeldungen werden dort nicht festgehalten (erfolgreiche und
fehlgeschlagene Anmeldungen stehen im Backend-Log, `docker compose logs backend`), nicht jede Änderung einer
Einstellung hat einen eigenen Eintrag, und Änderungen direkt in OPNsense stehen nicht darin (der
Änderungsverlauf einer Regel zeigt sie als *extern*).

Ein geöffneter Eintrag zeigt, **was sich geändert hat**, Feld für Feld (vorher und nachher), dazu den beim Ausrollen angegebenen
Kommentar; der Rohdatensatz bleibt unter *Technische Details* erreichbar.

Die Liste zeigt **eine Zeile je Vorgang**: eine Anfrage mit allen ihren Schritten (angefordert, ausstehend, angenommen, zurückgenommen, ...), mit der
Anzahl der Schritte und dem Ergebnis. Eine Zeile öffnen zeigt die Schritte einzeln und was jeder geändert hat. Die Filter entscheiden, welche Vorgänge erscheinen (ein Vorgang erscheint, wenn irgendeiner seiner Schritte passt); JSON-Export und
die API (`GET /api/audit?group=operation`, und `?correlation_id=` für die Schritte eines Vorgangs) lesen dieselben Datensätze, es geht also nichts verloren.

**Lesbare Arten, Aktionen und Zustände (seit 1.45).** Die Liste und der Änderungsbericht zeigen Art, Aktion und Zustand in deiner Sprache statt roher Schlüssel. Die Änderung eines Netzwerkobjekts wird aus dem Verb und der Art des Objekts benannt: `dhcp_host.add` liest sich „DHCP-Host (dnsmasq) angelegt“, `kea_peer.del` „Kea-HA-Partner (Peer) gelöscht“. Der Filter *Audit-Typ* bietet auch *Netzwerk-Sammeländerung*, *Netzwerk*, *DNS* und *DHCP / Adressdaten* an. Zustände tragen neben dem Text eine Farbe: *Übernommen* ist grün; *Übernommen, nicht bestätigt*, *Ausgang unklar · prüfen* und *Teilweise* sind orange; *Übernahme fehlgeschlagen* und *Abgebrochen* sind rot. Die Spalte *Firewall* zeigt nicht mehr „—“, wenn ein späterer Schritt des Vorgangs den Namen kennt. Ein CSV-Export erscheint als „CSV-Export · <Liste>“ unter *DHCP / Adressdaten*, und seine Details nennen die Liste, nie ihren Inhalt. Der Knopf *Konfiguration jetzt zum Partner kopieren* der Kea-Karte erscheint als *Netzwerk · Konfigurationsabgleich ausgelöst*.

### Änderungsbericht

**Überwachung › Audit › Änderungsbericht** beantwortet „Was wurde seit einem Stichtag geändert?“ für jemanden, der das bestätigen muss (Prüfer, Chef,
Kunde). Startdatum wählen (optional ein Enddatum), dazu auf Wunsch eine Firewall, einen Benutzer oder eine Art; die Seite listet **eine Zeile je Vorgang**
mit Zeit, Benutzer, Tätigkeit, Firewalls und Ergebnis. Eine Zeile öffnet die Schritte und was jeder geändert hat, wie in der Audit-Liste.

* **Bewusst ausgeblendet:** An- und Abmeldung (keine Änderungen) und **abgelehnte Versuche** (die Anfrage war ungültig oder dem Konto fehlte das Recht:
  nichts wurde geändert). Die Seite nennt, wie viele abgelehnte Versuche fehlen; *Abgelehnte Versuche einbeziehen* zeigt sie.
* **Bewusst enthalten:** Ein Vorgang mit unklarem Ergebnis (Fehler, unterbrochen, Rücknahme fehlgeschlagen) bleibt im Bericht.
* **Abgeschnittene Listen sagen es:** Ein Bericht enthält höchstens die neuesten 5000 Vorgänge; passen mehr, weist ein Hinweis darauf hin. Dann einen kürzeren
  Zeitraum oder einen Filter wählen.
* **CSV** (*CSV herunterladen*, UTF-8 mit Byte-Order-Mark, damit Excel Umlaute liest, Komma-getrennt) und **Drucken** (die Druckseite wiederholt Titel, Zeitraum und
  Filter und ist immer schwarz auf weiß).
* **API und MCP:** `GET /api/audit/changes?since=<ISO-Datum>` (optional `until`, `host_id`, `actor`, `kind`, `include_refused`, `format=csv`) und das MCP-Werkzeug
  `change_report`. Jedes angemeldete Konto darf es lesen, wie die Audit-Liste; es liefert Zusammenfassungen, nie Rohdaten.

### Berichte nach Zeitplan (seit 1.47)

**Überwachung › Berichte** schickt vier Berichte nach einem festen Rhythmus per E-Mail: den **Änderungsbericht**, den **Sicherheitsbericht**, die **Rezertifizierung der Regeln** (Regeln mit fälliger Prüfung) und die **Abweichungen von den Basislinien**. Jede Mail enthält den Bericht als Text und als Tabelle (die ersten 100 Zeilen; ein Hinweis sagt, wenn es mehr gab) und die vollständigen Daten als **CSV-Datei** (UTF-8 mit Byte-Order-Mark, Formeln geschützt). Auf dem Server gibt es kein PDF: Für ein PDF öffnest du die Druckansicht des Berichts und wählst im Druckdialog des Browsers *Drucken oder als PDF speichern*. Die Druckansichten sind immer schwarz auf weiß, wiederholen den Tabellenkopf auf jeder Seite und nennen, was sie umfassen und wann sie erstellt wurden.

- **Seiten.** *Zeitpläne* (die geplanten Mails), *Rezertifizierung* und *Basislinien* (die beiden Druckansichten; der Änderungsbericht und der Sicherheitsbericht behalten ihre eigenen Druckansichten unter *Audit* und *Sicherheit*). Eine Seite, die du nicht lesen darfst, zeigt statt des Inhalts ein Schloss mit dem Namen des fehlenden Rechts.
- **Bericht planen.** *Bericht planen* fragt nach Name, Bericht, Rhythmus (jeden Tag, jede Woche an einem Wochentag, jeden Monat an Tag 1 bis 28), der Stunde in **UTC**, den Empfängern, der Sprache der Mail (Englisch oder Deutsch) und, für Konten mit `settings.write`, optional nach einer **Gerätegruppe**: Der Bericht umfasst dann nur die Firewalls dieser Gruppe. Eine Mail geht innerhalb einer Minute nach ihrer Zeit hinaus; ein Neustart sendet sie nicht doppelt, und nach einem längeren Stillstand wird nur der neueste Zeitraum berichtet. Es lassen sich höchstens 50 Berichte planen, jeder mit bis zu 10 Empfängern.
- **Rechte.** Die Liste zu sehen braucht `reports.read` (sie enthält Empfängeradressen, deshalb hat kein Token unterhalb des Admin-Umfangs es); Planen, Ändern, Senden und Löschen braucht `reports.plan`. Außerdem kannst du einen Bericht nur planen, wenn du lesen darfst, was er zeigt: `audit.read` für den Änderungsbericht, `security.read` für den Sicherheitsbericht, `policy.read` für die Rezertifizierung, `backups.read` für die Abweichungen von den Basislinien. Empfänger wählst du unter den Empfängern der Benachrichtigungs-Einstellungen; **eine dort nicht bekannte Adresse kann nur ein Konto mit `settings.write` eintragen**, und nur ein solches Konto kann die Gerätegruppe setzen oder entfernen.
- **Zur Fälligkeit noch einmal geprüft.** Wie eine geplante Wartung wird ein Bericht beim Versand erneut gegen das Konto geprüft, das ihn geplant oder zuletzt geändert hat. Gibt es das Konto nicht mehr, hat es `reports.plan` oder das Leserecht des Berichts nicht mehr, ist ein Empfänger kein bekannter mehr (und das Konto darf keine neuen eintragen) oder gibt es die Gerätegruppe nicht mehr, **wird nichts gesendet**: Der Bericht wird mit dem Grund als *Übersprungen* markiert, das Audit-Protokoll hält es fest, und die Benachrichtigung *Bericht nicht gesendet* geht hinaus (Schalter unter *Einstellungen › Ereignisse*; sie schließt sich, wenn der Bericht wieder gesendet oder geändert wird). Ist E-Mail nicht eingerichtet, schlägt der Versand mit diesem Grund fehl und löst dieselbe Benachrichtigung aus.
- **Jetzt senden** sendet einen Bericht einmal und sofort mit deinen eigenen Rechten; der geplante Zeitpunkt ändert sich nicht. Dafür muss E-Mail eingerichtet sein.
- **Audit.** Jeder Versand schreibt einen Eintrag mit dem Namen des Berichts, seiner Art und den Empfängern; der Inhalt des Berichts steht nie darin. Ein unbeaufsichtigter Versand wird dem planenden Konto zugeordnet („Name (geplant)“), ein manueller dem Konto, das ihn ausgelöst hat.
- **Dashboard.** Die Karte *Fällige Berichte* (ab Werk aus; braucht `reports.read`) zeigt die nächsten geplanten Berichte und die, deren letzter Versand nicht stattgefunden hat, mit dem Grund.
- **API.** `GET`/`POST /api/report-schedules`, `GET /api/report-schedules/summary`, `PUT`/`DELETE /api/report-schedules/{id}` und `POST /api/report-schedules/{id}/send`.

### Audit-Export

Unter **Einstellungen › Audit-Export** leitest du das Audit (wer hat wann was mit welchem
Ergebnis geändert) an einen **Syslog-Server** (RFC 5424 über UDP, TCP oder TLS; Facility local0,
Schweregrad „warning“ bei abgelehnten oder fehlgeschlagenen Aktionen) und/oder einen **Webhook**
(JSON-Stapel, optional mit HMAC-SHA256-Signatur im Header `X-OPNexus-Signature`) weiter, damit es
auch außerhalb von OPNexus vorliegt. Gesendet werden nur neue Ereignisse ab dem Einschalten; der
Inhalt von Firewall-Objekten (Vorher-/Nachher-Daten) ist nie dabei. Die Zustellung ist „mindestens
einmal“: scheitert das Ziel, versucht OPNexus dieselben Ereignisse erneut, jedes trägt seine ID zum
Entdoppeln. Der Status der letzten Zustellung steht in den Einstellungen.

### Benachrichtigungen

Einstellungen › **Kanäle**. Kanäle:

- **Webhook** mit optionalem Signatur-Secret.
- **E-Mail (SMTP)** mit Host, Port, Verschlüsselung (STARTTLS/SSL), Zugangsdaten,
  Absender und Empfängern. Zertifikat und Hostname werden geprüft; ein Mailserver
  mit privater CA braucht `SMTP_CA_FILE`. Anmeldung ohne Verschlüsselung bleibt
  gesperrt. Mit **testen** prüfst du jeden Kanal.
- **Weitere Kanäle** (Abschnitt „Weitere Kanäle“, beliebig viele je Typ, jeweils mit **Testen**):

  | Typ | Angaben | Zugangsdaten |
  |---|---|---|
  | **ntfy** | Serveradresse (Standard `https://ntfy.sh`), Thema, Priorität 1–5 | Zugriffstoken, optional |
  | **Gotify** | Serveradresse, Priorität 0–10 | App-Token |
  | **Telegram** | Chat-ID (Zahl oder `@kanal`), optional eine eigene API-Adresse | Bot-Token (von @BotFather) |
  | **Microsoft Teams** | – | Webhook-Adresse eines Workflows („Beim Empfang einer Webhook-Anfrage in einem Kanal posten“) oder eines Incoming-Webhooks |
  | **Matrix** | Homeserver-Adresse, Raum-ID (`!abc:example.org`, nicht der Alias) | Zugriffstoken eines Benutzers, der im Raum ist |
  | **Slack** (seit 1.46) | – | Adresse eines *Incoming Webhooks* (`https://hooks.slack.com/services/…`, in einer Slack-App unter *Incoming Webhooks* angelegt); die Nachricht hat einen Titelblock und die Einzelheiten, `&`, `<` und `>` im Text werden unschädlich gemacht |
  | **Pushover** (seit 1.46) | Priorität −1 (leise), 0 (normal) oder 1 (hoch, Standard), optional Gerätenamen (durch Komma getrennt) | der **API-Token** deiner Pushover-Anwendung und dein **User-Key** (oder ein Gruppen-Key), in zwei Feldern eingegeben und gemeinsam gespeichert |

  Die Zugangsdaten liegen wie das SMTP-Passwort in der Geheimnis-Ablage des Servers, nie in der
  Datenbank, werden nie wieder angezeigt (nur „gesetzt“) und stehen nicht in Fehlermeldungen oder Logs.
  Weil bei Telegram, Teams und Slack die Adresse selbst das Geheimnis ist, wird sie wie ein Token behandelt. Pushover spricht immer mit seiner eigenen Dienstadresse (`api.pushover.net`); sie lässt sich nicht umbiegen. Eine *behoben*-Meldung wird nie mit höherer Priorität als normal gesendet, und die Notfall-Priorität 2 (sie verlangt eine Quittung) wird nicht angeboten.
  Ziele müssen `http(s)` sein, ohne Zugangsdaten in der Adresse; lokale Adressen (`localhost`, Loopback,
  Link-Local, Metadaten-Dienst) werden abgelehnt, Ziele im eigenen Netz sind erlaubt. Die Prüfung gilt auch
  beim Verbindungsaufbau: OPNexus verbindet genau zu der Adresse, die es geprüft hat (Schutz vor DNS-Rebinding,
  Meldung „Zieladresse nicht erlaubt“); dasselbe gilt für die Adressen des SSO-Anbieters. Weiterleitungen werden
  nicht verfolgt. Webhook, E-Mail und alle Kanäle werden **gleichzeitig** bedient, jeweils mit eigener
  Zeitgrenze (20 Sekunden) und insgesamt höchstens 90 Sekunden je Prüfdurchlauf: ein ausgefallener oder
  hängender Kanal hält weder die anderen noch die Prüfung auf (im Log steht „timed out“). Zugestellt wird
  einmal je Ereignis, ohne Wiederholung. Scheitert eine Zustellung, weil das Zertifikat des Empfängers nicht vertraut wird (selbstsigniert oder interne CA; OPNexus vertraut nur dem öffentlichen CA-Bündel und hat für diese Kanäle keine Einstellung für eine eigene CA), steht dort *Zertifikat nicht vertraut (öffentliche CA nötig)* statt eines nackten Fehlernamens. Die Einstellungsseite zeigt unter jedem Kanal, wann die letzte Zustellung scheiterte und warum, bis eine spätere gelingt; das liegt nur im Speicher des Servers, ist nach einem Neustart also leer, und das Server-Log bleibt die vollständige Aufzeichnung.

Ereignisse (jeweils einzeln schaltbar; „an“ ist der Standard):

| Ereignis | Standard | Löst aus, wenn |
|---|---|---|
| Host nicht erreichbar | an | eine Firewall OPNexus nicht antwortet |
| Zertifikat läuft ab | an | ein Zertifikat bald abläuft (siehe [Zertifikate und ACME](#zertifikate-und-acme)) |
| Regel-Drift im Cluster | an | sich die Regeln der Knoten eines HA-Paars unterscheiden |
| NAT-Drift im Cluster | an | sich die NAT-Einträge der Knoten eines HA-Paars unterscheiden |
| Netzwerk-Abweichung im Cluster | an | sich die Netzwerkobjekte der Knoten unterscheiden (siehe [Cluster-Knoten abgleichen](#cluster-knoten-abgleichen)) |
| Fehlgeschlagener Rollback | an | das automatische Zurücknehmen eines Ausrollens nicht funktioniert hat |
| Abgelaufene Sperre nicht aufgehoben (seit 1.48) | immer (kein Schalter) | ein abgelaufener Eintrag der [Sperrliste](#sperrliste-eine-adresse-auf-allen-firewalls-sperren-seit-148) sich nach drei Versuchen auf einer Firewall nicht aufheben ließ; eine Meldung je Firewall |
| Änderung von Adressen oder Ports zurückgenommen (seit 1.48) | immer (kein Schalter) | eine [Änderung von Adressen oder Ports](#zugriff-aus-dem-netz-und-tls) zurückgenommen wurde, weil sie niemand bestätigt hat |
| Rücknahme einer Änderung von Adressen oder Ports fehlgeschlagen (seit 1.48) | immer (kein Schalter) | der Rückweg selbst gescheitert ist; die Weboberfläche ist womöglich nicht erreichbar |
| Sammeländerung nicht sauber beendet | an (der Schalter von *Fehlgeschlagener Rollback*) | eine Sammeländerung von DNS- oder DHCP-Objekten geschrieben, aber nicht als angewendet bestätigt werden konnte, nur zum Teil zurückgenommen wurde (was übrig ist, geht mit dem nächsten Anwenden dieses Dienstes live) oder nie endete; er schließt sich nach drei Tagen von selbst |
| DHCP-Bereich fast voll | an, solange die Messung an ist | ein DHCP-Bereich in zwei Messungen hintereinander auf oder über dem eingestellten Anteil liegt (siehe *Alarm „DHCP-Bereich fast voll“* unter [DNS und DHCP](#dns-und-dhcp-auf-einen-blick)) |
| Abweichung von der Basislinie | an | eine Firewall ab der Alarmstufe von ihrer Basislinie abweicht (siehe [Basislinien](#basislinien)); eine Meldung je Satz von Abweichungen, nicht jede Nacht |
| Wartungsergebnis unklar | an | ein Neustart, Update oder eine CARP-Aktion gestartet wurde und das Ergebnis unbekannt ist |
| CARP-Zustand kritisch (Split-Brain / kein Master) | an | ein HA-Paar zwei Master hat oder keinen |
| CARP-Auto-Revert fehlgeschlagen | an | ein CARP-Wartungsfenster die Master-Rolle nicht zurückgeben konnte |
| Kea-HA: Partner nicht erreichbar | an (Schalter und Zeit unter *Einstellungen › Grenzwerte*; Vorgabe 5 Minuten) | ein Knoten eines Kea-HA-Paars laut seinem Kea-Log die eingestellte Zeit vom Partner getrennt war (siehe *Zustand des Kea-Paars* unter [DHCP](#dhcp-dnsmasq-und-kea)); braucht das Recht, das Kea-Log zu lesen |
| Geplante Wartung nicht ausgeführt | an | eine geplante Wartung nicht stattgefunden hat |
| Kein aktuelles Backup / Offsite-Kopie fehlgeschlagen | an | eine Firewall kein aktuelles Konfigurations-Backup hat oder die Offsite-Kopie scheitert (siehe [Konfigurationssicherungen](#konfigurationssicherungen-der-firewalls)) |
| Git-Export fehlgeschlagen | an (mit den Sicherungs-Alarmen) | der Git-Export eine Firewall nicht schreiben konnte (unlesbare Sicherung, der Geheimnis-Prüfer hat gestoppt, Repository nicht beschreibbar) oder die Übertragung zum Remote scheitert (siehe [Konfigurationssicherungen](#konfigurationssicherungen-der-firewalls)) |
| Kritischer oder hoher Sicherheitsbefund | **aus** | die [Sicherheitslage](#sicherheitslage) einen kritischen oder hohen Befund hat |
| Gateway gestört | an | ein Gateway offline ist oder Verlust oder Latenz über der Schwelle liegen |
| Ressourcen-Schwelle überschritten | **aus** | Festplatte, Speicher, Swap oder CPU-Last über der Schwelle liegen |
| Überwachter Dienst ausgefallen | **aus** | ein überwachter Dienst, der lief, nicht mehr läuft |
| API-Rechte fehlen | an | dem API-Benutzer von OPNexus ein Recht für die Messungen fehlt |
| Rollout angehalten oder nicht automatisch gestartet | an | ein [Rollout](#rollouts-in-wellen) wegen eines Problems stoppte oder nicht startete |
| Freigabe-Anträge | an | ein [Freigabe-Antrag](#freigaben-vier-augen-seit-143) gestellt wird oder endet, und wenn jemand die Freigabepflicht ausschaltet (dieses Ereignis bleibt drei Tage offen) |
| Regel-Lebenszyklus (Prüfungen fällig, Ablauf-Probleme) | an | eine Sammelmeldung, wenn Regeln zur Prüfung fällig sind, eine Meldung je Regel, die bald abläuft, und eine je Regel, deren [automatischer Ablauf](#regel-lebenszyklus-besitzer-ticket-prüfung-und-ablauf-seit-143) übersprungen wurde, fehlschlug oder verpasst wurde; nur solange der Regel-Lebenszyklus an ist |
| Platte des OPNexus-Servers fast voll | an | die Platte, auf der OPNexus läuft, sich füllt (siehe [Speicherplatz](#speicherplatz)) |
| Hochverfügbarkeit: Standby fern, Verzug, Slot, Abgleich veraltet, Split-Brain | an | die eigene HA von OPNexus ein Problem hat (siehe [Hochverfügbarkeit](#hochverfügbarkeit-warmreserve)) |

Die vier Ereignisse Gateway, Ressourcen, Dienst und API-Rechte sind unten beschrieben.

#### Alarme quittieren und eine Firewall stummschalten (seit 1.46)

OPNexus sendet eine Meldung, wenn ein Problem aufgeht, und eine, wenn es behoben ist; solange das Problem bleibt, wiederholt es nichts. Es fehlten zwei Dinge: „Ich kümmere mich“ zu sagen und eine Firewall ruhigzustellen, an der gearbeitet wird. Beides braucht das Recht `notifications.ack` (Operatoren und Administratoren; *Nur lesen* hat es nicht) und steht im Audit-Protokoll.

- **Quittieren.** Auf dem Dashboard (*Sicherheits- und Ablaufwarnungen*) und auf der Seite der Firewall markiert **Quittieren** einen offenen Alarm mit deinem Namen, der Zeit und einer optionalen Notiz (bis 500 Zeichen); alle sehen *Quittiert von …*. Es endet, wenn das Problem behoben ist (ein wiederkehrendes Problem beginnt unquittiert) oder wenn du die Quittierung **zurücknimmst**. Eine Quittierung ändert nichts an der Erkennung und nichts an schon gesendeten Meldungen; sie verhindert nur, dass für einen Alarm, den jemand übernommen hat, noch eine Meldung hinausgeht (der seltene Fall, dass seine erste Meldung zurückgehalten wurde oder noch nicht zugestellt ist). Die *behoben*-Meldung kommt weiterhin.
- **Eine Firewall stummschalten.** **Firewall stummschalten** (neben einem Alarm oder auf der Seite der Firewall) stoppt die Meldungen zu **einer Firewall** für eine gewählte Zeit: 1 Stunde, 4 Stunden, 24 Stunden, 3 Tage oder 7 Tage. „Bis auf Weiteres“ gibt es nicht: Eine Stummschaltung endet immer, spätestens nach sieben Tagen, und Verlängern macht sie nicht endlos: Eine Kette von Stummschaltungen derselben Firewall endet **30 Tage** nach ihrem ersten Start (der Dialog sagt dann, dass sich die Stummschaltung nicht weiter verlängern lässt). Die Kette folgt den Alarmen, nicht der genauen Auswahl: Wer den Umfang einer laufenden Stummschaltung ändert (alle Alarme, nur eine Art, eine andere Art), setzt die Kette fort; nur Stummschaltungen ohne gemeinsame Alarmart sind voneinander unabhängig. Sie gilt für alle stummschaltbaren Alarme oder nur für die Art des Alarms, von dem du kommst; ein optionaler Grund hilft den Kollegen. Die Alarme werden weiter erkannt und **bleiben in der Liste, markiert mit *Stumm bis …***; nur die Meldungen stoppen (die Meldung beim Aufgehen und die *behoben*-Meldung, auf jedem Kanal). Wer dieselbe Firewall im selben Umfang noch einmal stummschaltet, verschiebt das Ende, statt eine zweite Stummschaltung anzulegen (auch dann, wenn schon 200 laufen). **Wer was darf:** Quittieren und Stummschalten stehen jedem Konto offen, das `notifications.ack` hat (Administratoren und Operatoren, dazu eine eigene Rolle, die es bekommen hat), in der Sitzung oder mit einem *admin*-Token. Ein **Deploy-Token** kann einen Alarm quittieren und eine Stummschaltung **aufheben**, aber keine **setzen**; ein **Lese-Token** kann keins der drei. Keine der beiden Token-Arten kann die Listen der Alarme und Stummschaltungen lesen (`notifications.read` ist ein geheimes Recht). Das Setzen und das Aufheben einer Stummschaltung sendet die Meldung **Stummschaltung geändert** (wer, welche Firewall, bis wann, welche Alarme, der Grund) an die gemeinsamen Kanäle; diese Meldung lässt sich nicht stummschalten, und ein Grund wird von Steuerzeichen bereinigt. Die Seite der Firewall listet ihre laufenden Stummschaltungen und kann eine vorzeitig **aufheben**.
- **Wenn eine Stummschaltung endet** und ein Problem noch offen ist, kommt **eine** Meldung dazu, mit der Zeile *Die Stummschaltung ist abgelaufen, das Problem ist weiterhin offen.* Danach wird nichts wiederholt. Ein Problem, das während der Stummschaltung behoben wurde, erzeugt gar keine Meldung (niemand wurde darüber informiert); ein Problem, das **vor** der Stummschaltung gemeldet wurde und während ihr behoben wird, bekommt dagegen seine *behoben*-Meldung.
- **Was nie stummgeschaltet wird:** ein fehlgeschlagener Rollback, ein fehlgeschlagener CARP-Auto-Revert, zwei Master in einem CARP-Paar oder in der Hochverfügbarkeit von OPNexus selbst die ausgeschaltete Freigabepflicht, ein teilweise angewendeter Netzwerk-Stapel, ein unbekannter Wartungszustand und die Änderung einer Stummschaltung selbst. Sie werden auch gesendet, wenn die Firewall stummgeschaltet oder der Alarm quittiert ist; der Dialog sagt das. Alarme ohne Firewall (Cluster-Abweichung, Platte des OPNexus-Servers, Freigabe-Anträge, Regel-Lebenszyklus) lassen sich nicht je Firewall stummschalten.
- Routen: `GET /api/notifications/mutes` (`notifications.read`), `POST /api/notifications/mutes` und `DELETE /api/notifications/mutes/{id}` (`notifications.ack`), `POST` und `DELETE /api/notifications/problems/{id}/ack` (`notifications.ack`). `GET /api/notifications/problems` liefert zusätzlich `acknowledged_by`, `acknowledged_at`, `ack_note`, `muted_until`, `mutable` und `host_id`.

Geprüft wird im eingestellten Intervall (Standard 300 s). Ein Problem
meldet sich einmal und löst sich selbst auf, sobald es behoben ist; die
Dashboard-Karte „Warnungen“ zeigt die offenen. Ausnahme „geplante Wartung nicht
ausgeführt“: Sie bleibt drei Tage nach dem geplanten Zeitpunkt offen und schließt dann
ohne „behoben“-Meldung, weil sich ein verpasster Termin nicht von selbst behebt. Der
Sprache der Texte stellst du unter Einstellungen › Ereignisse bei „Sprache der Nachrichten“ ein (Automatisch,
Deutsch oder English; Automatisch folgt der Sprache des ältesten Administratorkontos, und Englisch, wenn nie eine gewählt
wurde). Das JSON-Objekt `context` des Webhooks wird nie übersetzt, damit auswertende Empfänger weiter funktionieren.

#### Gateway-, Ressourcen- und Dienst-Alarme

Diese drei Ereignisse lesen die **Minutenmessung** (dieselbe wie die Auslastungs-Diagramme), fragen die
Firewalls also nicht zusätzlich ab. Damit Einzelspitzen und flackernde Verbindungen nichts melden,
öffnet ein Alarm erst, wenn die letzten *N* Messungen alle schlecht sind, und schließt erst, wenn die letzten
*N* alle wieder gut sind; dazwischen bleibt der Zustand, wie er ist. *N* ist einstellbar (Standard 3 für
Gateways und Dienste, 5 für Ressourcen; die Messung läuft jede Minute). Meldet eine Firewall gerade nicht,
beurteilt OPNexus sie nicht (das meldet „Host nicht erreichbar“) und lässt offene Alarme stehen.

- **Gateway gestört** – **standardmäßig an**, weil ein WAN-Ausfall das ist, was jeder wissen will.
  - **Wann er auslöst:** ein Alarm je Gateway, wenn OPNsense es als *down* führt, oder wenn der Paketverlust (Standard ab 20 %) oder die Latenz (Standard ab 500 ms) darüber liegt (0 schaltet die jeweilige Schwelle ab). OPNsense selbst entscheidet über „down“ nach den Grenzen im Gateway (Einstellung „Gateway-Überwachung“).
  - **Wann er schweigt:** von Hand abgeschaltete Gateways („Gateway deaktivieren/erzwungen aus“) und Gateways ohne Überwachung (kein Monitor-IP, Werte „~“) melden nichts.
  - **Wo du ihn siehst:** auf der Übersicht der Firewall (Abschnitt „Gateways“, live gelesen), als Kachel auf dem Dashboard und in Prometheus.
  - **Einzelne Gateways abschalten:** Ein ruhendes Zweit-WAN oder ein totes IPv6-Gateway melden dauerhaft „offline“. Auf der Übersicht der Firewall schaltet die Glocke hinter dem Gateway den Alarm nur für dieses Gateway aus (Tooltip „Alarm für dieses Gateway“); das Gateway trägt dann das Badge „Alarm aus“, ein offener Alarm löst sich auf, und ein Klick auf die Glocke schaltet ihn wieder ein. Das dürfen nur Administratoren (wie die übrigen Benachrichtigungs-Einstellungen), die Änderung steht im Audit-Log. Höchstens 200 Gateways lassen sich abschalten.
- **API-Rechte fehlen** – **standardmäßig an**. Der API-Benutzer von OPNexus braucht in OPNsense Leserechte für die Messwerte, auf denen die Alarme
  beruhen: *System: Gateways* (Gateway-Status), *Status: Services* (Dienste) und *Lobby: Dashboard* (CPU, Swap; dieselbe Berechtigung wie die
  Basiswerte). Verweigert die Firewall einen dieser Zugriffe ausdrücklich (HTTP 403), würde der zugehörige Alarm nie auslösen. Dann zeigt die
  Seite der Firewall und das Dashboard das Warn-Badge „API-Rechte fehlen: …“ (Tooltip nennt die fehlende Berechtigung), es gibt einen Alarm je Firewall und
  Zugriff, und er löst sich auf, sobald der Zugriff wieder klappt. Zeitüberschreitungen und Serverfehler gelten nur als „unbekannt“ und lösen weder
  etwas aus noch schließen sie den Alarm. Abhilfe: in OPNsense unter System › Zugang beim Benutzer oder der Gruppe des API-Schlüssels die genannte
  Berechtigung ergänzen. Prometheus: `opnexus_host_api_rights_missing{host,read}` (1, nur solange es fehlt).
- **Ressourcen-Schwelle** – standardmäßig **aus**: Auf einer bestehenden Flotte würde das Einschalten sonst gleich alles melden, was schon länger voll
  ist. Schwellen: Festplatte ab 90 % (je ZFS-Pool bzw. UFS-Gerät ein Alarm), Arbeitsspeicher ab 95 %, Swap ab 50 %, CPU-Last ab 2,0 je Thread
  (1-Minuten-Last geteilt durch die Zahl der CPU-Threads). Jede Schwelle lässt sich mit 0 abschalten.
- **Dienst ausgefallen** – standardmäßig **aus**. OPNsense liefert nur „läuft / läuft nicht“ und „gesperrt“, aber nicht, ob jemand einen Dienst
  absichtlich gestoppt hat. Deshalb gilt eine **Liste überwachter Dienste** (Standard: unbound, dnsmasq, dhcpd, dhcpd6, kea-dhcp4, kea-dhcp6, ntpd,
  openvpn, wireguard, strongswan), und gemeldet wird nur ein Dienst, der in den letzten rund zwei Stunden lief und jetzt nicht mehr. Ein Dienst, der
  nie lief (etwa DHCPv6 ohne Präfix), bleibt still; einen absichtlich gestoppten Dienst nimmst du aus der Liste. Eine Firewall listet nur Dienste, die
  in ihrer Konfiguration aktiviert sind, ein nicht eingerichteter Dienst taucht also gar nicht auf.

### Regel-Analyse

Unter **Regelwerk › Analyse** fragst du, welche Regel für eine Verbindung greift: Quell- und Ziel-IP,
Protokoll, Zielport und das Eingangs-Interface („automatisch“ rät es aus der Quell-IP und kennzeichnet das als
Hinweis). Mit „Ausgangsseite prüfen“ werden zusätzlich die Regeln für ausgehenden Verkehr geprüft. Geprüft wird
das erste Paket einer neuen Verbindung gegen den tatsächlich geladenen Regelsatz der Firewall; es wird nur gelesen.

Je Firewall erscheint eine Karte mit dem Urteil (Erlaubt, Blockiert, Abgewiesen), der **Sicherheit** (sicher,
vermutlich, unbekannt; Tooltip mit den Gründen) und der entscheidenden Regel. Ist das Ergebnis „unbekannt“
(zum Beispiel fehlt der Zielport oder ein Alias ist nicht auflösbar), zeigt die Karte bewusst kein Urteil, sondern
die offenen Punkte. Unter „Warum?“ steht jede geprüfte Regel in der Prüfreihenfolge mit ✓/✗/? je Feld.
Die Abfrage steht in der Adresszeile und lässt sich als Link teilen.

#### Bereinigung

Der Tab **Bereinigung** (Regelwerk › Analyse › Bereinigung) nennt je Firewall die Regeln, die einen Blick wert sind. Du wählst die Firewall
und die **Schwelle** (7, 30, 90 oder 180 Tage); die Auswahl steht in der Adresszeile (`?tab=cleanup&host=…&days=…`). Die Liste selbst wird nur gelesen; Ändern geht über die Auswahl (siehe unten):

| Befund | Bedeutung |
|---|---|
| **Ungenutzt** | OPNexus beobachtet die Regel seit mindestens der Schwelle und hat in dieser Zeit keinen Treffer gesehen (siehe „Regelnutzung“). Eine neue Regel erscheint erst nach der Beobachtungszeit. |
| **Verdeckt** | Eine frühere Quick-Regel trifft schon alles, was diese Regel trifft; die Regel entscheidet nie. Die verdeckende Regel steht daneben. |
| **Doppelt** | Wie verdeckt, aber die frühere Regel hat dieselbe Aktion und trifft genau dasselbe. |
| **Lange deaktiviert** | Die Regel ist deaktiviert und OPNexus hat sie seit mindestens der Schwelle unverändert gesehen (aus dem Änderungsverlauf). |

Jeder Befund trägt eine **Sicherheit**. **Sicher** gibt es nur mit vollständigen, frischen Belegen: bei „ungenutzt“ muss die Regel in pf geladen sein,
ohne Zeitplan, und die Zähler müssen frisch sein; bei „verdeckt/doppelt“ stammt die Reihenfolge von der Firewall, die verdeckende Regel ist geladen
und der Vergleich beruht auf den Regeln selbst. **Vermutlich** heißt: es beruht auf einer Annahme (der Inhalt von Aliasen, eine geschätzte
Reihenfolge, eine Regel mit Zeitplan, ein fehlender pf-Regelsatz). **Unbekannt** heißt: es gibt einen Hinweis ohne Beleg, etwa weil die Regel in pf nicht geladen
ist oder die Zähler veraltet sind. Der Tooltip erklärt es jeweils. Was nicht belegt ist, ist nie „sicher“.

Die Spalte **Aktion** sagt, was eine Auswahl der Regel bewirken würde (**Deaktivieren** oder, bei einer schon deaktivierten Regel, **Löschen**) oder warum
die Regel nicht angeboten wird: automatische Regeln (von OPNsense erzeugt), Regeln im Altformat (zuerst in OPNsense migrieren), von OPNexus ausgerollte Regeln
(die entfernst du über den normalen Ablauf der Regelseite, sonst legt OPNexus sie wieder an) und Regeln mit Befund „unbekannt“. Die Sicherheitslage verlinkt
ihre Befunde „ungenutzt“, „verdeckt“ und „doppelt“ direkt in diese Liste. Per API: `GET /api/hosts/{id}/rule-analysis/cleanup?unused_days=30`, per MCP: `rule_cleanup_candidates`.

##### Verwaltungsquellen (Voraussetzung)

Bevor die Bereinigung etwas ändern darf, trägst du die **Verwaltungsquellen** ein: die IP-Adressen oder Netze (CIDR, keine Hostnamen), von denen aus deine Firewalls verwaltet
werden (OPNexus selbst, dein Arbeitsplatz, ein Jump-Host). Der Tab zeigt bis dahin einen Hinweis und (nur für Administratoren) ein kleines Formular; dasselbe steht unter
**Einstellungen › Regel-Lebenszyklus › Regel-Bereinigung**, dort auch die **Obergrenze je Lauf** (1 bis 25, Standard 10) und die **Wartezeit bis zum Löschen** (1 bis 365 Tage, Standard 7).

Für jede gewählte Regel prüft OPNexus, ob sie ein Paket von einer Verwaltungsquelle an eine Adresse der Firewall auf einem Verwaltungsport treffen kann (API-Port aus
der Host-Adresse, 443, 80, 22 und die **weiteren Verwaltungsports**, die du unter Einstellungen › Regel-Lebenszyklus › Regel-Bereinigung einträgst, z. B. SSH auf 2222 oder die Weboberfläche
auf einem eigenen Port; bis 20 Ports). Geprüft wird auf jedem Interface, auch für Pakete über nicht zugewiesene Geräte (WireGuard, OpenVPN, IPsec).

Trifft die Regel oder
lässt sich das nicht ausschließen, wird sie nie deaktiviert. Dazu kommen Cluster-Regeln (CARP, pfsync), die nie angeboten werden. Eine Sperrregel wieder einzuschalten,
die den Verwaltungszugang treffen könnte, verlangt eine ausdrückliche Bestätigung je Regel.

> **OPNexus selbst ist automatisch geschützt.** Für jede Firewall fragt die Bereinigung beim Planen, von welcher Adresse die Firewall OPNexus kommen sieht (die eigene
> API-Verbindung in der Zustandstabelle, über `diagnostics/firewall/query_states`), und schützt diese Adresse zusätzlich. Die Vorschau zeigt sie je Firewall
> („zusätzlich geschützt“ oder „schon in den Verwaltungsquellen“). Lässt sie sich nicht ermitteln (dem API-Schlüssel fehlt das Recht **Diagnose: Zustände**, oder die
> Firewall hängt am Management-Tunnel), sagt die Vorschau das. Dann trag die Adresse selbst ein (bei NAT die Absenderadresse nach der Übersetzung, über das
> Management-Overlay die Overlay-Adresse). Fehlt sie, kann eine Bereinigung genau die Regel abschalten, über die OPNexus die Firewall erreicht; dann scheitert auch
> das automatische Zurücksetzen. Unter Einstellungen › Regel-Lebenszyklus › Regel-Bereinigung schlägt OPNexus außerdem die Adresse deines Browsers vor (wie OPNexus sie sieht; die
> Firewalls können sie anders sehen). Ein „savepoint“ mit Rücknahme durch die Firewall selbst gibt es in OPNsense 26.7 nicht (der Endpunkt `firewall/filter/savepoint` antwortet 404);
> das Zurücksetzen bleibt Aufgabe von OPNexus.
> Quellen, Ports und Firewall-Adressen sehen nur Administratoren; alle anderen sehen nur, ob etwas eingetragen ist.

##### Deaktivieren, Bestätigen, automatisches Zurücksetzen

1. **Auswählen.** Pro Lauf entweder nur Deaktivieren oder nur Löschen, höchstens so viele Regeln wie eingestellt. Bei Befunden „vermutlich“ fragt OPNexus vor der Vorschau je Regel
   mit einem festen Text nach, ob du geprüft hast, dass die Regel nicht gebraucht wird (Zeitplan, Aliasinhalt, kurzes Beobachtungsfenster, Sperrregel ohne Treffer). „Ungenutzt“ ist unter
   30 Tagen Beobachtung und bei Sperrregeln höchstens „vermutlich“.
2. **Vorschau.** OPNexus berechnet alles frisch von der Firewall (im Cluster von allen Knoten; die Regel muss auf jedem Knoten dieselbe UUID haben und es muss genau einen
   Master geben). Je Regel stehen Aktion, Befund, Sicherheit, die Schutzprüfung zum Verwaltungszugang und Hinweise (z. B. „extern geändert“). Die Vorschau gilt 5 Minuten
   und gehört dem, der sie erstellt hat. Offene Wartungen, Ausrollvorgänge oder eine andere Bereinigung im Cluster sperren sie.
3. **Ausrollen** (nur Administratoren, mit Eingabe des Firewall-Namens). OPNexus prüft den Stand erneut und schreibt nichts, wenn er von der Vorschau abweicht. Dann werden die Regeln
   deaktiviert (im Cluster zuerst der Backup) und angewendet.
4. **Bestätigen oder zurücksetzen.** Der Kasten oben im Tab zeigt den Countdown. **Bestätigen** (Operator oder Administrator, **nur in der Browser-Sitzung, nie per API-Token**) liest
   vorher jede Firewall noch einmal und verweigert, wenn sie nicht antwortet: das ist das Signal, dass du dich ausgesperrt haben könntest. Bestätigst du nicht
   rechtzeitig, setzt OPNexus automatisch zurück; mit **Jetzt zurücksetzen** geht das sofort (Administrator, oder Operator, wenn dieser Schalter unter Einstellungen erlaubt ist). Ist
   eine Regel fehlgeschlagen oder unklar (Status *Teilweise*), ist Bestätigen gesperrt. Schlägt das Zurücksetzen selbst fehl, hilft **Zurücksetzen wiederholen**. Nach einem Zurücksetzen beginnt
   das Beobachtungsfenster der Regel neu.

##### Löschen und Wiederherstellen

Gelöscht werden nur Regeln, die schon deaktiviert sind: eine bestätigt deaktivierte Regel nach der Wartezeit (und nur, wenn sie seitdem unverändert und nicht extern geändert wurde)
oder eine von Hand deaktivierte Regel mit Befund „lange deaktiviert“ (sicher). Eine deaktivierte Regel ist in der Firewall nicht geladen, das Löschen ändert dort also nichts
und hat darum kein Bestätigungsfenster. OPNexus sichert vorher den vollständigen Regelinhalt samt Position; ohne Sicherung wird nicht gelöscht.

Unter **Verlauf der Bereinigungen**
(am Seitenende des Tabs) zeigt jede Zeile ihre Schritte; bei gelöschten Regeln gibt es **Wiederherstellen** (nur Administratoren, mit Firewall-Namen): die Regel kommt aus der Sicherung neu zurück, **deaktiviert**,
mit neuer UUID (im Cluster auf allen Knoten) und möglichst direkt vor ihrer alten Nachfolgerin. Lässt sich die Position nicht herstellen, steht die Regel am Ende ihrer Gruppe und
OPNexus weist darauf hin.

Fehlt der Firewall inzwischen ein Alias oder eine Kategorie der Regel, lehnt sie ab und ihre Meldung steht unverändert beim Ergebnis. Zum Einschalten gibt es
**Wieder aktivieren** (auch bei bestätigt deaktivierten Regeln): ein eigener Lauf mit Bestätigungsfenster, weil das Einschalten einer Sperrregel aussperren kann.

Rechte im Überblick: Vorschau, Abbrechen und Bestätigen dürfen Operatoren und Administratoren; Ausrollen, Wiederholen und Wiederherstellen nur Administratoren; Nur-Lese-Konten sehen die Liste und den Verlauf,
aber keine Knöpfe. Jeder Schritt steht je Regel im Audit-Protokoll und im Änderungsverlauf der Regel (Herkunft „über OPNexus“).

#### Verlauf einer Regel

OPNexus liest alle 15 Minuten die Regeln jeder Firewall (zwei Lesezugriffe) und vergleicht sie mit dem zuletzt gesehenen Stand – auch Regeln, die nicht von OPNexus
stammen. Jede Änderung wird ein Ereignis: **angelegt, geändert** (mit Vorher/Nachher der betroffenen Felder), **verschoben** (nur Reihenfolge oder Gruppe), **aktiviert, deaktiviert, entfernt**. Als **Herkunft**
steht „über OPNexus“, wenn das Audit seit der vorherigen Beobachtung (und noch für keine andere Änderung) ein Ausrollen oder Zurücksetzen dieser Regel auf dieser Firewall kennt (mit dem Benutzer), sonst „extern“ (in der
Oberfläche der Firewall, per Skript oder über einen anderen Zugang).

Die erste Beobachtung einer Firewall speichert nur den Ausgangszustand, es entstehen
keine „angelegt“-Ereignisse für vorhandene Regeln; eine leere oder unvollständige Antwort der Firewall wird verworfen, und verschwinden mehr als die Hälfte der Regeln auf einmal, zählt erst die zweite gleiche Beobachtung; eine Änderung zwischen zwei Beobachtungen erscheint zum Zeitpunkt der zweiten. Ereignisse bleiben 365 Tage.

Zu sehen ist der Verlauf in der **Live-Ansicht** (Regelwerk › Live über alle Firewalls) über die Zeilenaktion **Verlauf**, in der Bereinigungsliste am Symbol neben der Regel,
und per API (`GET /api/hosts/{id}/live-rules/{uuid}/history`). Bei einer von OPNexus verwalteten Regel stehen die gespeicherten Fassungen und die Audit-Einträge der
Regel dabei. Automatische Regeln werden nicht verfolgt.

### Plugins (seit 1.46)

**Firewall-System › Plugins** (`/plugins`) beantwortet die Frage *Welche Plugins laufen wo?*, ohne jede Firewall einzeln zu öffnen. Seit 1.47 kann die Plugin-Matrix Plugins auch **ändern** (siehe *Plugins installieren, entfernen, sperren und entsperren* weiter unten); alles andere auf der Seite liest nur. Die Seite hat die Reiter *Plugins* und *Aufträge*. Wie es um die Einbruchserkennung (Suricata) steht, zeigt **Regelwerk › IDS/IPS** (siehe *IDS/IPS-Profile (seit 1.47)* unten); ein alter Link `/plugins?tab=ids` führt dorthin.

**Seite Plugins.** Eine Matrix mit einer Zeile je Plugin, das auf mindestens einer Firewall installiert (oder in deren Konfiguration eingetragen) ist, und einer Spalte je Firewall. Eine Zelle zeigt die installierte Version, ein Schloss steht für ein gesperrtes Paket, „Eingetragen, nicht installiert“ für ein Plugin, das die Konfiguration nennt, dessen Paket aber fehlt (etwa nach einer Wiederherstellung). Der Filter **Nur Abweichungen** behält die Zeilen, die einen Blick brauchen; die Suche trifft Name und Beschreibung.

- **Innerhalb eines HA-Paars** (Firewalls mit demselben Cluster-Namen) markiert OPNexus ein Plugin, das *auf dem Partner fehlt*, in *verschiedenen Versionen* installiert ist oder nur auf einem Knoten gesperrt ist. Dieselben Sätze stehen in der Karte *HA-Paare* auf der Seite und, eingeklappt, unter jedem Paar auf **Flotte › Cluster**. Ein Plugin, das auf dem Partner fehlt, bleibt genau bis zum Umschalten unbemerkt (der zweite Knoten hat dann zum Beispiel kein ISC-DHCP).
- **Über die ganze Flotte** wird eine andere Version auf Firewalls, die keine Partner sind, nur als Information (grau) gezeigt, nie als Paar-Abweichung.
- Ein Knoten, der nicht lesbar ist, wird mit dem Grund genannt: *hat nicht rechtzeitig geantwortet*, *war nicht erreichbar* oder *hat mit einem Fehler geantwortet*. Eine Firewall ohne Internetzugang oder DNS läuft meist in die Zeitgrenze: OPNsense baut seine Plugin-Liste, indem es zuerst den Paketspiegel fragt, und keine andere Funktion listet die installierten Pakete ohne diese Abfrage (OPNexus erhöht die Grenze nicht; sorge für den Zugang der Firewall zum Spiegel). Der Rest des Paars wird weiter gezeigt, und deswegen gilt kein Plugin als „fehlend“. Bei Telefonbreite scrollt die Matrix seitlich und sagt das unter der Tabelle.

**Was OPNsense dafür braucht.** Die Plugins kommen aus `core/firmware/info` (das Recht *System: Firmware*, das auch die Firmware-Anzeige braucht). Fehlt dem API-Benutzer dieses Recht, zeigt die Firewall **Recht fehlt** mit dem Namen des Rechts, nie eine leere oder „alles in Ordnung“-Antwort. Siehe [OPNsense-Rechte für den API-Benutzer](API-RECHTE.md). In OPNexus braucht die Seite `hosts.read`; es gibt kein neues Recht, keine Datenbankänderung, und nichts wird gespeichert: Die Antworten liegen 5 Minuten im Server-Zwischenspeicher (1 Minute nach einem Fehler), und **Neu lesen** fragt die Firewalls erneut (höchstens alle 30 Sekunden).

**Plugins installieren, entfernen, sperren und entsperren (seit 1.47).** Eine Änderung an Plugins ist ein **Flottenauftrag**: eine Aktion für ein Plugin auf einer oder mehreren Firewalls. Du startest ihn in der Matrix: die Zeilenaktionen *Installieren*, *Entfernen*, *Sperren* und *Entsperren*, der Knopf *Plugin installieren* (ein Katalog dessen, was die Firewall anbietet, mit Suche) oder, wo ein Plugin auf einem Knoten eines HA-Paars fehlt, *Auf Partner installieren*. Der Dialog lässt Dich die Firewalls wählen (der Partner eines Paars kommt immer dazu), zeigt je Firewall eine **Vorschau** (installierte Version, Sperre, ob das Paar das Plugin hat, ob die Firewall gerade mit einer anderen Wartung oder einer Firmware-Aktion beschäftigt ist) und listet die **Risiken**, die Du einzeln bestätigst. Optionen: eine *Canary*-Firewall, die zuerst allein läuft, die *Wellengröße* und *Nach jeder Welle pausieren*. Das Planen eines Auftrags braucht das OPNexus-Recht `maintenance.plan`, das Starten und Fortsetzen `maintenance.execute` (Lesen: `maintenance.read`) und, wenn die Genehmigungspflicht den Bereich **Plugins** umfasst, eine Freigabe.

Die Seite **Aufträge** listet die Aufträge mit Fortschritt je Welle und Firewall; ein Auftrag lässt sich pausieren, fortsetzen, abbrechen und, wenn er fertig ist, **zurücknehmen** (Installieren und Entfernen, Sperren und Entsperren sind einander Umkehrung). Je Firewall wartet OPNexus, bis keine Firmware-Aktion läuft, schreibt den Audit-Eintrag **vor** dem einzigen Aufruf, beobachtet den Firmware-Status und **liest danach die Plugin-Liste neu, um das Ergebnis zu belegen**, denn OPNsense antwortet auf diese Aufrufe mit *ok*, auch wenn nichts geschah. Ein Aufruf mit unklarer Antwort wird **nie wiederholt**: Der Auftrag pausiert, die Firewall gilt als *mit einer unklaren Operation beschäftigt* (andere Wartung darauf ist gesperrt), und der Alarm *Plugin-Auftrag wartet auf eine Entscheidung* erscheint (er nutzt den Schalter des Alarms für unbekannte Wartung). Sieh Dir die Firewall an, dann setze fort oder brich ab. Laufende Plugin-Aufträge erscheinen auch im Update-Center und auf dem Dashboard; die Suche findet Aufträge nach dem Plugin-Namen. OPNexus sendet nur die vier Plugin-Aktionen und nie ein Update, Upgrade oder einen Neustart. Der API-Benutzer braucht *System: Firmware* (siehe [OPNsense-Rechte](API-RECHTE.md)). Die Aufträge wurden in den Tests von 1.47 auf Labor-Firewalls ausgeführt (die Befunde, zum Beispiel die langsame Plugin-Liste einer Firewall ohne Internet, sind behoben und weiter unten beschrieben); auf Hardware wurden sie nicht ausprobiert. **Eine Firewall ohne Zugang zum Paket-Repository** liefert die Plugin-Liste erst nach Minuten. Sperren, Entsperren und Entfernen brauchen das Repository nicht, deshalb wartet die Vorschau nicht darauf: Sie zeigt die zuletzt bekannte Plugin-Liste (höchstens einen Tag alt) oder keine, sagt das in einer Warnung, und der Auftrag liest die Liste selbst, geduldig (bis zu fünf Minuten), bevor er etwas schreibt, und noch einmal als Beleg. Das Installieren braucht das Repository und bleibt auf so einer Firewall gesperrt, mit eigenem Grund in der Vorschau.

Routen: `GET /api/plugins/fleet` (optional `?cluster=NAME` und `?fresh=1`, `hosts.read`).

**An Testfirewalls geprüft.** Die Plugin-Liste stimmt mit der Paketliste einer Testfirewall überein, und der IDS-Zustand *aus* wurde auf drei Firewalls geprüft (Modus, Schnittstelle, 67 Regelsätze). Der Zustand *an* wurde auf einer virtuellen Firewall geprüft: 46 Regelsätze, 51 497 aktive Regeln (`searchInstalledRules`, eine Suche, die auf der Firewall den Regel-Zwischenspeicher neu aufbauen kann), alle Zahlen gleich wie in OPNsense; der IPS-Betrieb (netmap) lief dort unter zwei Minuten, ohne den Verwaltungsweg zu kappen. Noch nicht geprüft: IDS und IPS auf Hardware und mit Datenverkehr unter Last sowie die zwei Korrekturen nach diesem Test (der Zeitplan und die Teile, die in die Zeitgrenze laufen).

### IDS/IPS-Profile (seit 1.47)

**Regelwerk › IDS/IPS** (`/ids`) hält die Einstellungen von Suricata einmal als **Profil** und rollt sie **eine Firewall nach der anderen** aus, wie einen Alias oder eine NAT-Regel: Entwurf, Vorschau, Ausrollen, Beobachten, Bestätigen, Rücknahme. Die Seite hat zwei Unterseiten: *Übersicht* (Zustand jeder Firewall, Rollouts, die auf eine Bestätigung warten) und *Profile* (Liste, *Neu*, *Von einer Firewall übernehmen*). Ein Profil öffnet sich in Abschnitten: *Allgemein* (an oder aus, IDS oder IPS, Schnittstellen, Heimnetze, Protokoll), *Regelsätze*, *Richtlinien*, *Regeln und Ausnahmen* (Nutzerregeln und Signatur-Ausnahmen), *Ziele und Beobachtung* (Firewalls, Gruppen, Prüfungen, Beobachtungszeit) und *Verlauf*.

**Zustand der Firewalls (Übersicht).** Eine Karte je Firewall: ob der Dienst läuft, der Modus (**IDS** = nur Alarme, **IPS** = netmap oder divert, kann blockieren), Schnittstellen, Mustervergleich und Erkennungsprofil, aktive Regelsätze mit dem Zeitpunkt des letzten Downloads, die Zahl der aktiven Regeln und die Richtlinien (wie viele aktiv sind, wie viele Regeln auf *Drop* stellen). Hinweise (grau/gelb): Einbruchserkennung an, aber der Dienst läuft nicht; Regeln älter als 7 Tage; kein Regelsatz aktiv oder einer nie geladen; und bei einem Paar: auf einem Knoten an und auf dem anderen aus, IDS auf dem einen und IPS auf dem anderen, verschiedene Regelsätze aktiv. OPNexus liest nie den Inhalt von Alarmen; die Seite zeigt nur Zahlen und Daten. Der Zeitpunkt des letzten Downloads ist die Zeit der Firewall, das Alter ist also auf einen Tag genau. Der Hinweis *keine geplante Aktualisierung* erscheint, wenn der Cron-Job der Regelaktualisierung fehlt oder ausgeschaltet ist (OPNsense verknüpft den Job *IDS rule updates* beim ersten Anwenden und lässt ihn aus); um den Job zu lesen, braucht OPNexus das optionale Recht *System: Settings: Cron* (`page-system-cron`), ohne es bleibt der Zeitplan unbekannt und es wird nichts gesagt. Haben sich die Regeldateien geändert, baut die Firewall ihren Regel-Zwischenspeicher innerhalb der Antwort neu auf (etwa 18 Sekunden bei 51 000 Regeln) und ein Teil kann in die Zeitgrenze von 10 Sekunden laufen: die Karte nennt dann die fehlenden Teile und sagt, dass sie nicht null sind, und der nächste Abruf (nach 60 Sekunden) liest erneut. Gelesen wird mit dem Recht *Services: Intrusion Detection*; fehlt es dem API-Benutzer (oder ein Teil davon), steht an dem abgelehnten Teil **Recht fehlt** mit dem Namen des Rechts, nie eine leere Karte. Route: `GET /api/ids/fleet` (optional `?cluster=NAME` und `?fresh=1`, `hosts.read`). Dieselben Hinweise erscheinen, eingeklappt, unter jedem Paar auf **Flotte › Cluster**. Bis 1.46 stand diese Ansicht als Reiter *IDS / IPS* auf der Seite *Plugins und IDS*; ein alter Link `/plugins?tab=ids` führt hierher.

**Was ein Profil enthält.** Den Modus (**IDS** meldet nur; **IPS** mit Netmap kann Verkehr verwerfen), die Schnittstellen (mit Namen oder einer Rolle wie `{{IF_NAME}}`, je Firewall aufgelöst), die Regelsätze, die eingeschaltet bleiben (alle anderen werden ausgeschaltet), Richtlinien, Nutzerregeln und Ausnahmen je Signatur. OPNexus **verwaltet nur, was es selbst angelegt hat**: Richtlinien und Nutzerregeln, die auf einer Firewall schon da sind, bleiben unberührt; eine Ausnahme für eine Signatur, die das Profil nennt, wird übernommen und bei der Rücknahme so zurückgesetzt, wie sie war. Eine Firewall folgt **nur einem Profil**.

**Das Ausrollen.** *Ausrollen* öffnet die Prüfung für **eine** Firewall: die Änderungen, die rein lesende Prüfung dieser Firewall (Sperren halten das Ausrollen an; jedes Risiko braucht ein Häkchen) und, wenn die Firewall von IDS auf IPS umgestellt wird, ein eigener Schritt: Profilnamen eintippen und das Risiko ankreuzen. OPNexus sichert zuerst die Konfiguration, schreibt Regelsätze, Richtlinien, Nutzerregeln und Ausnahmen, die allgemeinen Einstellungen **zuletzt**, und wendet alles mit **einem** Neuladen an. Danach **beobachtet** es die Firewall die eingestellte Zeit (API antwortet, Suricata läuft, kein neues Gateway ausgefallen, eigene Prüfungen) und nimmt die Änderung selbst zurück, wenn die Firewall nicht mehr antwortet oder eine Prüfung fehlschlägt; bestätigen lässt sich nur eine Änderung, deren Beobachtung bestanden ist. Lehnt die Firewall beim Schreiben ab, wird sofort zurückgenommen; eine verlorene Antwort nimmt der Aufräumer nach der Frist zurück. *Jetzt zurücknehmen*, *Rückgängig* (nach der Bestätigung) und *Loslassen* (die Firewall nicht mehr verwalten, sie behält, was sie hat) stehen auf der Profilseite. **IPS und die Rücknahme:** Verkehr, der inzwischen verworfen wurde, kommt nicht zurück; eine Rücknahme wartet nie auf eine Freigabe. **Rückgängig ist ein einziger Schritt.** *Rückgängig* einer bestätigten Änderung geht nur einen Schritt zurück; auf der Firewall ist es ein Umschalter, ein zweites *Rückgängig* würde die Änderung still wieder schreiben, und OPNexus lehnt es ab (`IDS_UNDO_USED`). Die Zeile sagt dann *Rückgängig gemacht*; weiter zurück geht es mit *Nicht mehr verwalten*: Es fragt, ob die Firewall behält, was sie hat, oder ihren **Ursprungszustand** (vor dem ersten Rollout) zurückbekommt. Ein neues Rollout macht *Rückgängig* wieder möglich; ein fehlgeschlagenes oder zurückgenommenes Rückgängig zählt nicht. **Prüfung beim Speichern:** das Profil wird beim Speichern geprüft, nicht erst beim Rollout: Adressen der Nutzerregeln und der Prüfungen, die Beobachtungszeit (60 bis 900 Sekunden) und die Heimnetze; ein falscher Wert wird mit dem Feld benannt. Die Prüfung zeigt Änderungen in Worten (nie als rohes JSON), und die Prüfung der Firewall läuft neben der Ansicht, ohne andere Arbeit aufzuhalten.

**Verwaltungszugang.** IPS auf der Schnittstelle, über die OPNexus selbst verbunden ist (Verwaltungsschnittstelle, CARP-Adresse, VLAN-Elternschnittstelle oder Träger des Standard-Gateways), wird **abgelehnt und lässt sich nicht bestätigen**. Wo OPNexus es nicht beurteilen kann (Tunnel, Bridge, Lagg oder Schwester-VLAN), verlangt es, das Risiko anzukreuzen. Divert rollt OPNexus nicht aus.

**Übernehmen und Verknüpfen.** *Von einer Firewall übernehmen* liest, was eine Firewall jetzt hat, und macht ein Profil daraus; *Verknüpfen* bindet eine Firewall an ein vorhandenes Profil und übernimmt die passenden Einträge. Beides schreibt nichts auf die Firewall. Die *Live-Ansicht* (`GET /api/ids/hosts/{id}/live`) zeigt die Firewall neben ihrem Profil und was ein Ausrollen noch ändern würde.

**Rechte und Freigaben.** `ids.write` (Entwurf, Bestätigen, Jetzt zurücknehmen, Übernehmen, Verknüpfen), `ids.deploy` (Ausrollen, Rückgängig, Loslassen). Ausrollen (eine Firewall oder der Start eines Wellen-Rollouts), *Rückgängig* und *Loslassen* laufen über das Freigabe-Register (`ids_profile.deploy`, `ids_rollouts.start`, `ids_profile.undo`, `ids_profile.remove`, Bereich *IDS/IPS*); *Jetzt zurücknehmen* und *Rollback wiederholen* nie. *Rückgängig* einer bestätigten Änderung schreibt den alten Zustand vorwärts und läuft deshalb wie ein Ausrollen: Vorschau, Freigabe, Prüfung des Verwaltungswegs, wenn der alte Zustand IPS an hat, Sicherung, Beobachtung und ein Zeitfenster zum Bestätigen. *Loslassen* mit *Ursprungszustand wiederherstellen* tut dasselbe, wenn dieser Zustand IPS an hat. Nötig sind die OPNsense-Rechte *Services: Intrusion Detection* zum Lesen **und** Schreiben (`page-services-ids`).

**Auf mehrere Firewalls in Wellen ausrollen (seit 1.47, B-3b).** *Rollout in Wellen planen* auf einem Profil mit mehr als einem Ziel macht einen **Entwurf**, der das Profil und die Wellen festhält (es wird nichts geschrieben). Die Wellen sind die, die du unter *Ziele, Wellen und Beobachten* einstellst (Bezeichnung, Firewalls oder Gruppen, Wartezeit) oder, wenn du keine einstellst, die Vorgabe: zuerst ein **Kanarienvogel** aus einer Firewall (eine alleinstehende Firewall vor den Knoten eines Paars; von einem Paar der BACKUP-Knoten), danach alle übrigen. Ein Profil, das Verkehr verwerfen kann (IPS eingeschaltet oder irgendein Drop), muss mit genau **einer** Firewall beginnen; eine erste Welle aus zwei Firewalls wird abgelehnt (`ids_canary_required`). In einem Paar wird der **BACKUP-Knoten zuerst geschrieben** und der MASTER erst, wenn der BACKUP-Knoten seine Beobachtung bestanden hat, nie beide gleichzeitig. Die Prüfung zeigt jede Firewall mit ihren Sperren, Risiken und Hinweisen, die Wellen und den Download-Plan; **eine Freigabe** (Bereich *IDS/IPS*, `ids_rollouts.start`) gilt für den ganzen Lauf. Ist eine Welle geschrieben, beobachtet OPNexus jede Firewall wie bei einem einzelnen Rollout; **Welle bestätigen** geht erst, wenn alle Firewalls der Welle bestanden haben. Danach hält der Auftrag an (*Mit der nächsten Welle weitermachen*): Die nächste Welle wird nur geschrieben, wenn das Profil unverändert ist (ein geändertes Profil oder ein geändertes Download-Token braucht ein neues Rollout), die Wartezeit der Welle davor um ist (Vorgabe 30 Minuten bei IPS oder Drops, sonst keine) und eine frische Gesundheitsprüfung der früheren Firewalls grün ist; sonst siehst du den Grund (`IDS_WAVE_NOT_READY`). Eine Firewall, die zurückgenommen wird (Beobachtung fehlgeschlagen, niemand hat rechtzeitig bestätigt, *Jetzt zurücknehmen*), hält den Auftrag an; *Erneut versuchen* wiederholt diese Firewall. *Abbrechen* nimmt jede noch nicht bestätigte Firewall zurück; bestätigte bleiben und haben ihr eigenes *Rückgängig*. Eine Firewall gehört immer nur einem Rollout; der einzelne Knopf *Ausrollen* einer so gehaltenen Firewall wird abgelehnt. Solange die Wartezeit der Welle davor läuft, ist *Mit der nächsten Welle weitermachen* aus und nennt, ab wann es geht (in deiner Ortszeit); eine „noch nicht bereit“-Antwort verschwindet, sobald die Zeit vorbei ist.

**Regelupdates: Download-Plan und Token.** Ein Profil kann die Uhrzeit des täglichen Regelupdates verwalten (*Download-Plan* im Reiter Regelsätze): Stunde, Minute, einen **Versatz** (jede Firewall lädt einige Minuten nach der vorigen, nach Name, damit viele Firewalls nicht in derselben Minute dieselben Quellen belasten) und **Kanarienvogel früher** (die Firewalls der ersten Welle laden einige Stunden früher, damit ein schlechtes Regelupdate zuerst dort auffällt). Die Prüfung zeigt die Zeit jeder Firewall und die Größenordnung dessen, was die Umgebung je Lauf lädt (eine Schätzung, gerechnet mit etwa 3,5 MB je Regelsatz, Firewall und Lauf). OPNexus schreibt den Job, den *Dienste: Intrusion Detection* angelegt hat (*ids rule updates*, über die Update-Einstellung verknüpft), nach dem ersten Anwenden und mit dem ganzen Job; die Rücknahme stellt die alte Zeit wieder her. Ein Job, dessen Zeitplan keine feste tägliche Uhrzeit ist, wird ersetzt (Hinweis). Ohne das OPNsense-Recht *System: Einstellungen: Cron* bleibt der Zeitplan unberührt (Hinweis). **Token:** manche Regelquellen brauchen ein Zugriffstoken. Es ist **nur schreibbar**: Du setzt es am Profil, OPNexus legt es in einer Datei mit Rechten 0600 ab (nie in der Datenbank, einem Protokoll, einem Audit-Eintrag, einer Freigabe oder einer Antwort), vergleicht nur seinen Digest mit dem, was die Firewall hält, und schreibt es (Regelsatz-Eigenschaften) vor dem Herunterladen der Sätze, wenn es abweicht. Die Eigenschaft, zu der das Token gehört, wählst du per Name aus dem, was die Regelquellen der Firewall definieren. *Token vergessen* löscht die Datei; die Firewalls behalten ihr Token. **Wo das Token liegt:** Es ist Teil der eigenen Konfiguration jeder Firewall (die Regelsatz-Eigenschaft steht in der Konfigurationsdatei der Firewall) und steht deshalb auch in den Backups dieser Firewall, die OPNexus anlegt, und in keinen anderen Daten von OPNexus; behandle diese Backups wie die Firewall selbst (die Aufbewahrungsfrist entfernt sie mit der Zeit). Wenn ein Roll-out zurückgenommen wird oder du das Profil mit *Ursprungszustand wiederherstellen* von einer Firewall nimmst, setzt OPNexus das Token, das es geschrieben hat, wieder auf leer, aber nur dort, wo die Eigenschaft vorher leer war und noch das eigene Token von OPNexus enthält (ein Token, das vorher schon da war, oder ein inzwischen von jemand anderem geändertes, bleibt). Was die API der Firewall nicht entfernen kann, bleibt: der Cron-Job *ids rule updates*, den die Firewall selbst angelegt hat (er wird wieder ausgeschaltet, lässt sich aber nicht löschen), die Einträge der Regelsätze in der Konfiguration und heruntergeladene Regeldateien; die Prüfung sagt das (*removal_leftovers*). Ein neuer Versuch eines zurückgenommenen Roll-outs lädt die Regeldateien erneut, statt der Datei zu vertrauen, die auf der Firewall liegt.

**Regeln jetzt laden.** *Regeln jetzt laden* (je Firewall; bei einem Paar auch *Regeln auf {Partner} laden*, weil der Abgleich die Einstellungen kopiert, aber keine Regeldateien) lädt die Regeln sofort. Dazu braucht die Firewall Internet und DNS, es dauert Minuten. Ein Regelupdate ist nicht rücknehmbar (die alten Dateien werden überschrieben); deshalb wird nichts zurückgenommen, dieselbe Beobachtung wie nach einem Rollout läuft danach einmal, und bei einem Fehlschlag wirst du auf die vorige Profil-Revision hingewiesen (zum Beispiel eine zu eifrige Drop-Richtlinie). Der eigene Update-Befehl der Firewall antwortet auch dann OK, wenn er die Download-Server nicht erreicht hat (er behält die alten Dateien); deshalb vergleicht OPNexus die Zeiten der Regeldateien vorher und nachher: hat sich keine geändert, ist das Ergebnis *nicht bestätigt* (die Regeln können einfach aktuell sein, oder die Firewall hat kein Internet oder kein DNS) und nicht *bestanden*. Logzeilen, die beim Start des Rollouts oder des Updates schon im Suricata-Log standen, zählt die Beobachtung nicht (das Log der Firewall hat keine Zeitzone, deshalb merkt sich OPNexus, was schon da war). Sagt das Protokoll der Firewall selbst *same version*, lautet die Antwort nur „Die Firewall meldet, dass die Regeln bereits aktuell sind“; der allgemeine Text „entweder aktuell oder kein Download“ erscheint nur, wenn die Firewall kein solches Zeichen gegeben hat.

**HA-Paare.** Jeder Ziel-Knoten wird direkt geschrieben. Solange ein IDS/IPS-Rollout eines Paars offen ist, sind OPNexus' eigener Knopf *Jetzt abgleichen* und der automatische Abgleich nach einer Änderung **gesperrt** (`hasync_ids_pending`): Der Abgleich kopiert jeden angehakten Posten, auch *Intrusion Detection*, und würde einen unbestätigten Stand zum Partner tragen. Ein Abgleich von Hand in der OPNsense-Oberfläche wird nicht aufgehalten. Hat ein Abgleich die Zeilen der Quelle auf einen Knoten kopiert, findet das nächste Rollout seine eigenen Richtlinien und Nutzerregeln an ihrer Beschreibung wieder und verknüpft sie (Audit-Eintrag *Verknüpfung erneuert*), statt sie ein zweites Mal zu schreiben.

**Cron-Job der Regelupdates.** Den Job *ids rule updates* legt der IDS-Dienst selbst an. OPNsense lehnt sein Löschen über die API ab; die Cron-Seite von OPNexus zeigt deshalb eine Sperre (*von einem Dienst angelegt*) statt einer Vorschau, die behauptet, er ließe sich löschen, und die Änderung von Befehl oder Parametern wird genauso abgelehnt. Der leere Dateieintrag, den das Einschalten eines Regelsatzes hinterlässt, ist harmlos und lässt sich über die API nicht entfernen.

**Zurückgenommen: warum und wann.** Ein zurückgenommenes Rollout nennt, welcher von vier Gründen galt (das Bestätigungsfenster lief ab, eine Person hat es zurückgenommen, die Prüfung nach dem Rollout schlug fehl, die Firewall hat eine Änderung abgelehnt) und wann. Dieselbe Unterscheidung gibt es bei Flottenaufträgen: Ein Einstellungs- oder Plugin-Auftrag, den eine Person gestoppt hat, einer, dessen Welle eine Person zurückgenommen hat, und einer, den niemand rechtzeitig bestätigt hat, enden mit verschiedenen Gründen; eine Abbruchanforderung wird sofort beantwortet (*wird abgebrochen*, bis der Läufer seinen Schritt beendet hat).

**Nicht Teil dieses Schritts.** Der Abgleich der Einstellung zwischen den Knoten eines Paars über die Prüfungen in der Vorschau und die Sperren oben hinaus sowie Konfiguration als Code für Profile. Routen: `/api/ids/profiles` und darunter sowie die Rollout-Routen unter `/api/ids/` (siehe API-Liste).

### Sicherheitslage

Unter **Überwachung › Sicherheitslage** prüft OPNexus jede Firewall auf typische
Schwachstellen und vergibt einen Wert von 0 bis 100 (ab 90 gut, ab 70 mittel, darunter
schlecht). Die Prüfung liest die Konfiguration der Firewall einmal lesend herunter
und wertet sie im Speicher aus; es wird nichts an der Firewall geändert und die
Konfiguration nicht gespeichert. Alle sechs Stunden läuft die Prüfung von selbst,
„Alle prüfen“ und „Erneut prüfen“ starten sie sofort.

Seit 1.48 führen die meisten nicht bestandenen Befunde zu der Stelle, an der man sie behebt: eine Seite in OPNexus oder die passende
Seite in der Weboberfläche der Firewall (in einem neuen Tab).


| Prüfung | Gewicht | Wann ein Befund entsteht |
|---|---|---|
| Keine Allow-all-Regel am WAN | kritisch | Eine aktive Regel am WAN (oder an einer Schnittstelle mit Upstream-Gateway) erlaubt jeden Verkehr von überall nach überall |
| Web-Oberfläche nur über HTTPS | hoch | Die Verwaltungsoberfläche läuft über HTTP |
| SSH abgesichert | hoch / mittel | SSH ist an und erlaubt Passwort-Anmeldung (hoch, wenn auch root per Passwort darf) |
| SNMP-Community nicht „public“ | hoch | SNMP ist an und nutzt „public“ |
| Keine Allow-all-Regel mit beliebiger Quelle (intern) | mittel | Eine interne Regel erlaubt beliebige Quellen zu beliebigen Zielen (die Standardregel „LAN to any“ zählt nicht) |
| Keine verdeckten Regeln | mittel | Eine Regel wird nie erreicht, weil eine frühere sie schon abdeckt |
| Firmware aktuell | mittel | Updates stehen bereit |
| Aktuelles Backup | mittel | Das neueste lokale Backup ist 7 Tage oder älter |
| Keine doppelten Regeln, Regeln beschriftet, Zeitserver, externe Logs | niedrig | Doppelte Regel, Regel ohne Beschreibung, kein Zeitserver, kein Syslog-Ziel |
| Einbruchserkennung aktiv | Hinweis | IDS/IPS ist aus (kostet keine Punkte) |
| DNS-Resolver nicht offen im Internet | hoch / mittel / Hinweis | Unbound ist an, lauscht am WAN (oder auf allen Interfaces) und beantwortet Anfragen von jeder Adresse (Standardaktion „Allow“ oder ein Zugriffslisten-Eintrag „Allow“ für `0.0.0.0/0` bzw. `::/0`). **Hoch**, wenn zusätzlich eine aktive Regel am WAN DNS (Port 53, UDP oder TCP) von beliebiger Quelle an die Firewall durchlässt; **mittel**, wenn das nicht sicher feststeht (eine solche Regel nutzt einen Alias, einen Zeitplan oder eine Negation); ein **Hinweis** ohne Punktabzug, wenn am WAN gar keine Regel in Frage kommt (die Standardsperre des WAN greift, nur Unbound selbst würde jeden beantworten: der Zustand jeder Firewall mit den Werkseinstellungen von Unbound) |
| DNS-Rebind-Schutz aktiv | mittel | Unbound ist an und die Liste „Private Adressen“ ist leer |
| DNS over TLS prüft das Zertifikat | mittel | Eine aktive DNS-over-TLS-Weiterleitung hat kein „Verify CN“ |
| DNS-Resolver verrät Namen und Version nicht | niedrig | „Identität verbergen“ oder „Version verbergen“ ist aus |
| DNSSEC an | Hinweis | DNSSEC ist aus (kostet keine Punkte) |
| DNS-Anfragen werden nicht protokolliert | Hinweis | „Anfragen protokollieren“ ist an (Datenschutz; kostet keine Punkte) |
| Kein DHCP-Server am WAN | hoch | Ein aktiver DHCP-Server (ISC, dnsmasq oder Kea) vergibt Adressen auf einem WAN-Interface |
| DHCP-Lease-Dauer höchstens 7 Tage | Hinweis | Eine eingestellte Lease-Dauer ist länger als 7 Tage; bei dnsmasq zählt „0“ als unbegrenzt (kostet keine Punkte) |

Ein kritischer Befund kostet 30 Punkte, ein hoher 15, ein mittlerer 8, ein niedriger 3.
Nicht entscheidbare Prüfungen (etwa der Updatestatus einer gerade nicht erreichbaren
Firewall) kosten nichts. Verdeckt oder doppelt meldet OPNexus nur, was sich beweisen
lässt: Regeln werden in der Reihenfolge der Firewall (Floating, Interface-Gruppen, Interface-Regeln) Feld für Feld
verglichen, Netze und Portbereiche als Mengen; nur eine frühere Quick-Regel kann eine spätere verdecken, und
Regeln mit Zeitplan, Markierung oder Limits verdecken nichts.

Aliase gelten nur bei gleichem Namen als gleich; so entstehen
keine falschen Befunde, aber eine Überschneidung über verschiedene Aliase bleibt hier unentdeckt (die Bereinigung vergleicht
auch statische Alias-Inhalte, dort als „vermutlich“). Beide Regelformate (OPNsense 26.x und ältere Installationen) werden gelesen.
Die Werte stehen auch als Prometheus-Metriken zur Verfügung (siehe unten).

**DNS- und DHCP-Prüfungen.** Sie erscheinen nur, wenn der Dienst an ist: die DNS-Prüfungen nur bei eingeschaltetem Unbound, die DHCP-Prüfungen nur, wenn ein DHCP-Server (ISC, dnsmasq oder Kea) aktiv ist. Sie lesen dieselbe Konfiguration wie alle anderen Prüfungen, es kommt kein weiterer Aufruf an die Firewall dazu. Beim offenen Resolver wertet OPNexus die **Reihenfolge der Regeln nicht aus**: Steht vor der Durchlassregel eine Sperrregel, meldet die Prüfung den Resolver trotzdem als offen. Regeln mit Interface-Gruppen, Port-Weiterleitungen und Virtuelle IPs bezieht sie nicht ein. Auf frisch installierten Firewalls (Unbound lauscht auf allen Interfaces, Standardaktion „Allow“) ohne eine Regel am WAN, die DNS durchlässt, zeigt die Prüfung „DNS-Resolver nicht offen im Internet“ nur einen **Hinweis ohne Punktabzug**; der Wert sinkt (mittel, 8 Punkte) erst, wenn eine WAN-Regel mit Alias, Zeitplan oder Negation DNS durchlassen könnte, und (hoch, 15 Punkte), wenn eine es sicher tut. Der Hinweis verschwindet, sobald die Zugriffsliste nur deine Netze zulässt oder Unbound nicht mehr am WAN lauscht. **Die Werte können sich nach dem Update trotzdem ändern** (die neuen DNS- und DHCP-Prüfungen). Die Behebung steht je Prüfung auf der Seite. Die Prüfung „DHCP-Server“ liest DHCPv4-Einstellungen von ISC, dnsmasq und Kea; DHCPv6 bezieht sie nicht ein.

Das **Dashboard** zeigt die Firewalls mit dem niedrigsten Wert. Der Knopf **Bericht** erzeugt eine druckbare Übersicht
aller geprüften Firewalls mit ihren offenen Befunden und Hinweisen zur Behebung; im Browser „Drucken / als PDF speichern“
wählen. In den Einstellungen › Ereignisse lässt sich **„Kritischer oder hoher Sicherheitsbefund“**
einschalten (standardmäßig aus, damit ein bestehender Bestand nicht plötzlich alle alten Befunde auf einmal meldet): Pro
Firewall und Prüfung kommt eine Meldung, sobald sie auftritt, und eine „behoben“-Meldung, wenn sie nach der nächsten
Prüfung verschwunden ist.

### Über OPNexus

Ein Klick auf das Logo öffnet **About**: die Produktzeile („Zentrale Verwaltung mehrerer OPNsense-Firewalls.“), die Version von OPNexus mit Release-Namen und Betreuer
(„OPNexus 1.42.3 „Dublin“ · Eigenentwicklung von …“) und den **Fleet-Status**: je Firewall Name, Status, Adresse, Cluster,
installierte OPNsense-Version und Anzahl der Live-Regeln. Nimm sie, wenn du in einem Fehlerbericht deine genaue Version nennen willst; die Versionsprüfung unter
[Einstellungen › OPNexus-Update](#betriebseinstellungen-im-webinterface) sagt dir, ob es eine neuere gibt. Die Werte laden je Host nach; eine
nicht erreichbare Firewall zeigt „nicht abrufbar“. Die eigene Version steht im Footer
jeder Seite und in den Einstellungen.

---

## Automatisierung: API-Tokens, Prometheus, KI-Assistenten

Unter **Verwaltung › API-Tokens** legst du persönliche Tokens an. Mit einem Token
sprechen Skripte, CI-Jobs, Prometheus und KI-Assistenten die OPNexus-API ohne
Anmeldung an:

```
curl -H "Authorization: Bearer opx_…" https://opnexus.example/api/hosts
```

Ein Token gehört deinem Konto und hat nie mehr Rechte als du. Es wird nur einmal
angezeigt und nur als Hash gespeichert. Zum Anlegen brauchst du dein Passwort. Standard
ist eine Laufzeit von 90 Tagen; du kannst jedes Token jederzeit widerrufen, und ein
Passwort-Reset des Kontos widerruft alle seine Tokens. Höchstens 50 Tokens je Benutzer.

| Bereich | Darf |
|---|---|
| **Lesen** | Alles ansehen (GET), außer Dinge mit Geheimnissen: Roh-Download der Konfigurations-Backups und die Benachrichtigungseinstellungen. Für Dashboards, Prometheus, KI-Assistenten. |
| **Ausrollen** | Zusätzlich ausrollen und warten: Regeln, Aliase, NAT, VPN, Zertifikate, Wartung, Sicherheitsprüfung. Nicht: Benutzer, Einstellungen, Benachrichtigungen, Hosts anlegen oder löschen, OPNexus-Update. |
| **Admin** | Alles, was dein Konto darf, einschließlich der Dinge oben. |

Plan und Export der [Konfiguration als Code](#konfiguration-als-code-yaml-git-ci) gehen
schon mit „Lesen“, das Übernehmen nur mit „Admin“.

Für jeden Bereich gilt: Tokens verwalten und das eigene Konto (Passwort, Zwei-Faktor)
geht nur in einer normalen Anmeldung, nie mit einem Token. Ein Nur-Lese-Konto kann
nur „Lesen“-Tokens anlegen; wird das Konto zurückgestuft, sind alle seine Tokens
sofort nur noch lesend. Im Audit steht bei Änderungen per Token „Benutzer (API: Name)“.

**API-Beschreibung:** das OpenAPI-Schema liegt unter `/api/openapi.json` (mit
Anmeldung oder Token abrufbar) und lässt sich in Postman, einen Code-Generator oder
einen Assistenten laden. Eine interaktive Seite gibt es nicht. Fehler kommen als
`{"detail": {"code": "…", "params": {…}}}` mit stabilem `code`.

### REST-API: Fehler und Konflikte

Fehler sind normale HTTP-Statuscodes mit JSON-Body. Fachliche Fehler tragen einen stabilen, sprachneutralen **`code`** samt Parametern, damit Skripte auf den Code reagieren können und keine Meldung auswerten müssen:

```json
{ "detail": { "code": "TOO_MANY_LOGIN_ATTEMPTS", "params": { "wait": 120 } } }
```

| Status | Bedeutung | Typische Ursache und was zu tun ist |
|---|---|---|
| `400` | Die Anfrage passt nicht zum aktuellen Zustand | Eine Regel, die an dieser Stelle nicht erlaubt ist, oder eine fehlende Bestätigung; der `code` benennt es |
| `401` | Nicht angemeldet | Token fehlt, ist abgelaufen oder widerrufen (`NICHT_AUTHENTIFIZIERT`); sende `Authorization: Bearer opx_…` |
| `403` | Angemeldet, aber nicht erlaubt | Der Rolle fehlt das Recht (`PERMISSION_MISSING`, `params.permission` nennt es), oder der Geltungsbereich des Tokens deckt die Aktion nicht ab (`API_TOKEN_SCOPE_FORBIDDEN`). Das nötige Recht jedes Endpunkts steht in der [API-Referenz](/de/api/) |
| `404` | Das Objekt gibt es nicht | Falsche ID, oder es wurde inzwischen gelöscht |
| `409` | Konflikt | Das Objekt hat sich **seit dem Lesen geändert** (siehe unten), ein Name ist vergeben, oder an derselben Firewall läuft noch ein anderer Vorgang |
| `422` | Body oder Parameter sind ungültig | Der Body ist eine Liste aus `{ "loc", "msg", "type" }`, die sagen, wo und warum. Gesendete Werte werden nie zurückgespiegelt, damit kein Geheimnis in einem Log landet |
| `429` | Zu viele Versuche | Zu viele fehlgeschlagene Anmeldungen (`params.wait` sind die zu wartenden Sekunden), oder ein anderer Vorgang derselben Art läuft bereits |
| `502` | Eine Firewall konnte es nicht ausführen | Die Firewall hat nicht geantwortet oder den Aufruf abgelehnt (`UPSTREAM_REJECTED`, `params.reason` nennt den Grund). Prüfe die Firewall und versuche es erneut |
| `503` | Ein Teil von OPNexus ist nicht verfügbar | Zum Beispiel läuft der Updater-Container für Ein-Klick-Updates nicht (`UPDATER_UNAVAILABLE`) |

**Konflikte beim Bearbeiten.** Objekte, die mehrere Leute gleichzeitig bearbeiten können (zum Beispiel Regeln, Portweiterleitungen, VPN-Tunnel), tragen einen Zeitstempel `updated_at`. Eine Änderung muss ihn als **`expected_updated_at`** zurückschicken. Hat sich das Objekt zwischenzeitlich geändert, antwortet OPNexus mit `409`, statt die andere Änderung stillschweigend zu überschreiben. Lies das Objekt neu, wende deine Änderung auf den frischen Stand an und sende erneut.

Objekte ohne eigenes `updated_at` (Gerätegruppen, die Rolle eines Kontos, eigene Rollen und die Einstellungen von OPNexus) tragen in der Antwort eine **`version`** und nehmen sie als **`expected_version`** zurück. Sie zu senden ist überall freiwillig: Ein Client, der keine sendet, wird nicht geprüft, bestehende Skripte laufen also weiter. Weiß OPNexus, wer zuletzt gespeichert hat, hat das `409` den Code `EDIT_CONFLICT_BY` mit `params.by` und `params.at`; die Objekte aus 1.42 behalten ihren Code `EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87` und tragen `by` und `at` als zusätzliche Parameter, wo das Audit-Protokoll sie kennt.

**Freigaben.** Ist die [Freigabepflicht](#freigaben-vier-augen-seit-143) an, antworten die Ausroll-Routen, die sie erfasst, Sitzungen und Tokens gleichermaßen mit `409 APPROVAL_REQUIRED`; der Antrag wird mit `POST /api/approvals` gestellt, und Freigeben oder Ablehnen geht nur in einer Browser-Sitzung.

**Codes sind stabil, Texte nicht.** Die Weboberfläche übersetzt jeden `code` in die Sprache des Benutzers. Prüfe in Skripten den `code`, nicht den Text, und behandle unbekannte Codes wie jeden anderen Fehler mit demselben Status.

### Konfiguration als Code (YAML, Git, CI)

Unter **Verwaltung › Konfiguration als Code** (oder per `opnexus export` / `opnexus apply`)
lassen sich alle **zentral gepflegten Objekte** als eine YAML-Datei **exportieren** und
wieder **importieren**: Gerätegruppen, Hierarchiegruppen, Aliase, Filterregeln,
Port-Forwards, 1:1-NAT, Outbound-NAT, Hierarchie-Regeln, die Werte der
[Standort-Variablen](#standort-variablen) und die Guarded-Change-Prüfprofile (Abschnitt
`guarded_change_profiles`, je Firewall eine Liste; Schlüssel = Firewall + Profilname; die Proben werden beim Import genauso
geprüft wie in der Oberfläche). Für Git-Verwaltung, Reviews, CI-Prüfungen und
die Wiederherstellung auf einer neuen Instanz.

**Was nicht dazugehört:** Hosts selbst (Adresse, API-Schlüssel, Pinning), Benutzer,
Tokens, SSO, Einstellungen, Benachrichtigungen, Wartungsfenster und Rollouts,
Netzwerkobjekte, VPN und Zertifikate. In der Datei stehen keine Zugänge, Schlüssel oder
Passwörter; Hosts erscheinen nur mit ihrem Namen.

**Der Import ändert nur die Entwürfe in OPNexus.** Auf Firewalls kommt weiterhin nichts
ohne Vorschau → Ausrollen → Bestätigen. Der Import-Code ruft kein Firewall-Kommando auf
(ein Test erzwingt das) und löscht nie ein Objekt, das schon einmal ausgerollt wurde.

**In der Oberfläche** hat die Seite zwei Teile. **Export** hat eine Schaltfläche, **YAML herunterladen**: Die Datei heißt `opnexus-config.yaml`, ist sortiert und ohne Zeitstempel. Bei **Datei prüfen und übernehmen**
wählst du eine Datei (**Datei wählen**) oder fügst das YAML ein, setzt **Nicht enthaltene Objekte entfernen (Prune)** nur, wenn du das willst, und wählst **Plan erstellen**. Der Plan listet je Objekt *Art*, *Schlüssel*, *Aktion* und *Änderung*
(nach Aktion filterbar), mit *Hinweisen* und einer Zusammenfassung; blockierte Objekte sagen, warum, und eine Datei ohne Unterschiede sagt das auch. Dateien über 1 MiB werden abgelehnt. Zum Übernehmen
braucht es einen Administrator; danach führt **Entwürfe ansehen** zu den neuen Entwürfen. Dabei wird nichts auf eine Firewall geschrieben.


1. **Plan:** OPNexus vergleicht die Datei mit dem aktuellen Stand und zeigt je Objekt
   *neu*, *geändert* (mit Feldern vorher/nachher), *entfernt* oder *unverändert*,
   dazu Hinweise. Der Plan schreibt nichts und darf auch von Nur-Lese-Konten
   und mit „Lesen“-Token abgerufen werden (zum Beispiel für eine Prüfung in einem Pull Request).
2. **Übernehmen:** nur **Administratoren** (Sitzung oder Admin-Token). Das Übernehmen
   schreibt alles in **einer** Transaktion oder nichts. Es verlangt das Token genau dieses Plans: hat sich seit dem Plan
   etwas geändert (auch nur ein Gruppenmitglied oder ein neues Objekt in der Oberfläche),
   antwortet OPNexus mit „veraltet“ und du planst neu. Zum Schluss prüft OPNexus, dass
   die Datenbank genau dem Plan entspricht; sonst wird alles zurückgenommen.
3. **Danach** erscheinen die Änderungen als Entwürfe und werden wie immer je Objekt
   ausgerollt. Geänderte Objekte, die schon ausgerollt sind, nennt der Plan („auf N
   Firewalls ausgerollt“).

**Teil-Dateien:** Fehlt ein Abschnitt in der Datei, bleibt diese Art unberührt. Steht ein
Abschnitt drin, auch ein leerer, und ist **Prune** an, wird diese Art vollständig
abgeglichen: was in der Datei fehlt, wird aus OPNexus entfernt. Ohne Prune wird nur
angelegt und geändert. Prune ist mächtig und deshalb ein ausdrücklicher Schalter
(`--prune`, in der Oberfläche mit Bestätigung).

**Blockiert** (der Plan lässt sich nicht übernehmen, nichts wird geändert):

- Ein Objekt mit **offenem Rollout** (wartet auf Bestätigung oder Rückrollen) soll
  geändert oder entfernt werden.
- Prune eines Objekts, das **schon ausgerollt** wurde (auch zurückgerollt oder
  fehlgeschlagen). Erst in der Oberfläche entfernen, dort mit Vorschau und Rückbau.
- Prune einer Gruppe, eines Aliasnamens oder einer Hierarchiegruppe, die nach dem
  Import **noch verwendet** wird (von Regeln, VPN, Rollout-Wellen, Hosts, Kindgruppen).
- Fehler in der Datei selbst (unbekannter Host, Gruppe oder Hierarchiegruppe, doppelter
  Schlüssel, Zyklus im Hierarchiebaum, ein Host in zwei Hierarchiegruppen) lehnen schon
  den Plan mit Zeile und Pfad ab. Lehnt OPNexus einen Wert ab, nennt der Plan den Grund.

**Schlüssel:** Aliase, Gruppen und Hierarchiegruppen werden über ihren **Namen**
erkannt, Regeln, NAT-Objekte und Hierarchie-Regeln über einen **`key`**
(Kleinbuchstaben, Ziffern, `.` `_` `-`, höchstens 64 Zeichen, eindeutig je Art). Bestehende
Objekte bekamen beim Update automatisch einen (`r-…`, `pf-…`, `nat1-…`, `out-…`, `ph-…`);
in der Datei darfst du eigene vergeben (`allow-dns-lan`), der Import speichert sie. Ein
**Umbenennen** gilt als Entfernen und Neuanlegen, ein ausgerolltes Objekt blockiert
dann mit Prune. Die Reihenfolge der Hierarchie-Regeln ist die Reihenfolge in der Datei.

**Hinweise im Plan:** ein Wert, der wie ein Alias aussieht, aber kein zentraler Alias in OPNexus ist (auf der Firewall von Hand angelegte Aliase sind in Ordnung; OPNexus fragt beim Planen keine Firewall); eine Variable, die entfernt
wird, obwohl ein Objekt sie nutzt (das Ausrollen auf diesen Host scheitert dann sicher);
ein deaktivierter Ziel-Host; neue Objekte mit Zielen ohne Verknüpfung zu bereits auf den
Firewalls vorhandenen Objekten. Letzteres ist wichtig bei einem Import in eine **neue
Instanz** mit denselben Firewalls: Ausrollen legt dort Duplikate an. Besser eine
Vollsicherung (`opnexus backup --full`) zurückspielen oder die Objekte vorher über
„Mit vorhandenem zentralem Objekt verknüpfen“ zuordnen.

**Format:** eine Datei `opnexus-config.yaml`, `opnexus_config: 1`, feste Reihenfolge der
Abschnitte, Objekte nach Schlüssel sortiert, alle Felder immer, kein Zeitstempel: Git
zeigt nur echte Änderungen. Das JSON-Schema liegt in
`backend/app/config_code/opnexus-config-v1.schema.json` (für Editor-Prüfung). Beschreibungen
dürfen mehrzeilig sein, Namen und Schlüssel nicht; Ports dürfen als Zahl oder Text stehen.
Die Datei darf höchstens 1 MiB groß sein (je Art 5000 Objekte, je Host 200 Variablen).

**Strenge Prüfung:** Die Datei wird nur als Daten gelesen. Anker und Aliase (`&`, `*`),
Merge-Schlüssel (`<<`), explizite Tags (`!!python/…`, `!!binary`), Direktiven, mehrere
Dokumente, doppelte Schlüssel, Steuerzeichen und ungültiges UTF-8 werden abgelehnt.
`on`, `yes`, Datumsangaben und `1:30` bleiben Text (kein „YAML 1.1“-Verhalten). Fehler
nennen Zeile und Pfad (`rules[3].destination_port`).

**Auf dem Server (CLI):**

```
opnexus export [--out VERZEICHNIS] [--kinds rules,aliases]
opnexus apply DATEI [--dry-run] [--prune] [--yes] [--json]
```

`apply` zeigt zuerst den Plan und fragt `[j/N]` (ohne Terminal nur mit `--yes`). Mit
`--dry-run` wird nichts übernommen. Exit-Codes für CI: `0` übernommen bzw. keine
Unterschiede, `2` Unterschiede (nur `--dry-run`), `3` Datei ungültig, `4`
blockiert oder veraltet, `1` sonstiger Fehler. Wer die Konsole des Servers bedient, braucht
kein Token; im Audit steht `cli (Host-Konsole)`.

**Git-Rezept** (Cron oder systemd-Timer auf dem OPNexus-Server):

```
opnexus export --out /srv/opnexus-config \
  && git -C /srv/opnexus-config add -A \
  && git -C /srv/opnexus-config commit -m "OPNexus-Stand $(date -u +%F)" \
  && git -C /srv/opnexus-config push
```

OPNexus selbst verbindet sich nie mit einem Git-Server und braucht dafür keine Zugänge.

**CI ohne Zugriff auf den Server:** per API mit einem Token. Der Plan genügt für
Prüfungen in Pull Requests (Token „Lesen“), das Übernehmen braucht „Admin“:

```
curl -s -H "Authorization: Bearer opx_…" -H "Content-Type: application/json" \
  -d "$(jq -n --rawfile y opnexus-config.yaml '{yaml:$y, prune:false}')" \
  https://opnexus.example/api/config/import/plan
```

Die Antwort enthält `summary`, `items`, `warnings`, `applicable` und `token`; dieses
Token gehört zu `POST /api/config/import/apply` (`{"yaml", "prune", "plan_token"}`). Export:
`GET /api/config/export` (`?kinds=rules,aliases`). Im Audit steht bei jedem Übernehmen ein
Sammeleintrag (SHA-256 der Datei, Zähler, Prune) und je geändertem Objekt ein Eintrag; der Inhalt
der Datei steht nicht darin.

### Prometheus

`GET /api/metrics` liefert den Zustand im Prometheus-Textformat. Die Antwort stammt
nur aus der OPNexus-Datenbank (keine Anfragen an die Firewalls), ein häufiges Abfragen
belastet also nichts. Mit einem „Lesen“-Token:

```yaml
scrape_configs:
  - job_name: opnexus
    scheme: https
    metrics_path: /api/metrics
    authorization: { credentials: "opx_…" }
    static_configs: [{ targets: ["opnexus.example"] }]
```

| Metrik | Bedeutung |
|---|---|
| `opnexus_info{version}` | Version, immer 1 |
| `opnexus_hosts` | Anzahl der Firewalls |
| `opnexus_host_up{host,cluster}` | 1, wenn der Host in den letzten 3 Minuten geantwortet hat |
| `opnexus_host_enabled`, `…_last_sample_timestamp_seconds` | Überwachung an; Zeit der letzten Messung |
| `opnexus_host_memory_used_percent`, `opnexus_host_load1`, `opnexus_host_disk_used_percent` | Letzte Messung |
| `opnexus_host_carp_master` | 1 = MASTER, 0 = BACKUP (fehlt, wenn unbekannt) |
| `opnexus_host_swap_used_percent` | Swap-Belegung der letzten Messung (fehlt ohne Swap) |
| `opnexus_host_gateway_up{gateway}` | 1, solange OPNsense das Gateway nicht als down führt |
| `opnexus_host_gateway_loss_percent`, `…_delay_seconds`, `…_stddev_seconds` `{gateway}` | Paketverlust, Laufzeit und Abweichung zum Monitor (fehlen ohne Messung) |
| `opnexus_host_api_rights_missing{read}` | 1, solange die Firewall den Lesezugriff `read` (gateways, services, swap, cpu) wegen fehlender API-Rechte verweigert; sonst fehlt die Zeile |
| `opnexus_host_service_running{service,instance}` | 1 = läuft, nur für Dienste aus der Überwachungsliste |
| `opnexus_host_compliance_score`, `opnexus_host_compliance_findings{severity}` | Sicherheitslage |
| `opnexus_host_dhcp_pool_size`, `…_used`, `…_used_ratio` `{host,service,pool}` | Adressen eines DHCP-Bereichs, davon vergeben, und der Anteil (letzte Messung, höchstens 15 Minuten alt) |
| `opnexus_host_dhcp_leases_active{host,service}` | Aktive Leases je DHCP-Dienst (fehlt, wenn unbekannt; statische ISC-Zuordnungen sind keine Leases und zählen nicht). Nach einer Änderung des Bereichs eines Pools werden nur die Pools der neuesten Messung ausgegeben |
| `opnexus_host_dns_queries{host}`, `opnexus_host_dns_cache_hit_ratio{host}` | Unbound: Anfragen seit seinem Start und Cache-Trefferquote |
| `opnexus_pending_actions{kind,status}` | Offene Aktionen wie auf dem Dashboard |
| `opnexus_problems_open{type}` | Offene Probleme der Benachrichtigungen |
| `opnexus_scheduled_maintenance_pending` | Noch nicht gelaufene geplante Wartungen |
| `opnexus_rollout_runs{status}` | Flotten-Rollouts nach Status (wartend, laufend, pausiert, erfolgreich, …) |
| `opnexus_baseline_state{host,cluster,state}` | Basislinien-Vergleich je Firewall: `clean`, `drift`, `no_baseline`, `stale`, `error`, `integrity` (immer 1 für den Zustand, der gilt) |
| `opnexus_baseline_deviations{host,cluster,severity}` | Bereiche, die von der Basislinie abweichen, nach Schwere `high`, `medium`, `low` (nur Hosts mit Abweichung; nicht die per Sync vom HA-Partner übernommenen Bereiche) |
| `opnexus_baseline_compared_timestamp_seconds{host}`, `opnexus_baseline_age_seconds{host}` | Zeit des letzten Vergleichs; Sekunden seit Freigabe der Basislinie |
| `opnexus_approval_requests_open{area}` | Offene Freigabe-Anträge nach Bereich (policy, vpn, certificates, network, accounts, system, plugins, ids) |
| `opnexus_rule_expiry_due{state}`, `opnexus_rule_review_due` | Regeln mit Ablauf im Warnfenster (`due`), überfällig (`overdue`) oder mit fehlgeschlagener Abschaltung (`problem`); Regeln mit fälliger Prüfung |

Ein fertiges **Grafana-Dashboard** liegt unter [`docs/grafana-opnexus.json`](grafana-opnexus.json)
(Grafana › Dashboards › Importieren, Prometheus-Datenquelle wählen): erreichbare Firewalls, offene Aktionen
und Probleme, Sicherheitswert und Befunde, Last, Speicher, Swap, Platte und CARP-Rolle sowie Gateways (erreichbar, Paketverlust, Latenz),
gestoppte Dienste, fehlende API-Rechte, Rollouts nach Status, DHCP-Bereichsauslastung und Unbound-Anfragen sowie (seit 1.47) eine Zeile *Basislinie und Freigaben* (Abweichungen von der Basislinie, Firewalls ohne Basislinie, offene Freigabe-Anträge, fälliger Regel-Ablauf, fällige Regelprüfungen, Alter der ältesten Basislinien-Prüfung).

### KI-Assistenten (MCP)

OPNexus spricht das Model Context Protocol, damit ein KI-Assistent die Flotte
ansehen kann, **nur lesend**: Er kann nichts ändern. Beispiel für Claude Code:

```
claude mcp add --transport http opnexus https://opnexus.example/api/mcp \
  --header "Authorization: Bearer opx_…"
```

Die Werkzeuge (zehn insgesamt). Jedes ist ein lesender Aufruf der OPNexus-API; die letzte Spalte nennt das Recht, das das Konto hinter dem Token dafür braucht:

| Werkzeug | Was es liefert | Braucht |
|---|---|---|
| `fleet_overview` | Jede Firewall mit Online-Zustand und CARP-Rolle, die ausstehenden Aktionen (fehlgeschlagene oder unbestätigte Ausrollungen, hängende Wartung; **keine Alarme**), die letzte Aktivität | `hosts.read` (die Aktivität: `audit.read`) |
| `list_hosts` | Alle Firewalls mit Kennung, Name, URL, Cluster und ob die Überwachung an ist (kein Konfigurationsstand) | `hosts.read` |
| `host_resources` | CPU-, Speicher- und Platten-Messwerte einer Firewall (`host_id`, `since_hours` 1 bis 720) | `hosts.read` |
| `carp_events` | Verlauf der CARP-Rollenwechsel | `hosts.read` |
| `recent_audit` | Das Audit-Protokoll, neueste zuerst (`limit` 1 bis 200, `kind`, `status`, `q`) | `audit.read` |
| `change_report` | Jede Änderung seit einem Stichtag: wer, was, welche Firewalls, Ergebnis, Kommentar (`since` ist Pflicht; `until`, `host_id`, `actor`, `kind`, `include_refused`) | `audit.read` |
| `search` | Textsuche über Firewalls, Regeln, Aliase, NAT, VPN, Zertifikate, Gruppen und die Richtlinien-Hierarchie (`q`, mindestens 2 Zeichen); keine DNS-Namen, keine Adressen | `hosts.read`, und Treffer nur aus den Bereichen, die das Konto lesen darf |
| `rule_match` | Welche Regel ein Paket auf jeder Firewall entscheidet: Urteil (erlaubt, blockiert, abgewiesen), entscheidende Regel und Sicherheit (`src` und `dst` sind Pflicht; `proto`, `dport`, `sport`, `icmptype`, `iface`, `egress`, `host_ids`, `group_id`) | `policy.read` |
| `rule_cleanup_candidates` | Regeln einer Firewall, die ungenutzt, verdeckt, doppelt oder lange abgeschaltet sind, je mit ihrer Sicherheit und ob sie entfernt werden könnte (`host_id`; `unused_days` 1 bis 3650, Standard 30) | `policy.read` |
| `api_get` | Jeder andere GET-Endpunkt (`path`, beginnt mit `/api/`, optional `query`); nützlich: `/api/plugins/fleet`, `/api/ids/fleet`, `/api/network/drift` | das Recht der jeweiligen Route |

Alles läuft mit den Rechten des Tokens: ein „Lesen“-Token sieht auch hier keine Geheimnisse. Eine Antwort über 60.000 Zeichen wird mit dem Hinweis abgeschnitten, die Anfrage einzuengen.
Ein durchgespieltes Beispiel mit Konto, Fragen und Grenzen steht im [Rezept weiter unten](#rezept-regeln-und-sicherheitslage-mit-einem-ki-assistenten-prüfen).

`api_get` verweigert einige Pfade selbst einem Token, das sie in OPNexus lesen darf: die Token-, Anmelde- und MCP-Pfade und alles, was zeigt, welches Gerät wo sitzt, oder ein Geheimnis enthalten kann (Lease-Tabelle, ISC-Migrationsbericht, CSV-Exporte, Adresssuche, wirksame Namen des Resolvers, die Prüfung hinter *Rückgängig machen*, gespeicherte Konfigurationen und ihr Vergleich, eine einzelne Blocklisten-Richtlinie). Die Liste steht in [DNS und DHCP: Rechte, Assistent, Datenschutz und Grenzen](#dns-und-dhcp-rechte-assistent-datenschutz-und-grenzen).

### Rezept: Regeln und Sicherheitslage mit einem KI-Assistenten prüfen

Ein KI-Assistent, der über MCP angebunden ist, kann lesen, was OPNexus über deine Firewalls schon weiß, und dir beim Lesen helfen: erklären, warum eine Regel zur Bereinigung aufgeführt ist, die Befunde der Sicherheitsprüfung danach sortieren, was zuerst zu beheben ist, eine Woche Änderungen zusammenfassen, beantworten „welche Regel lässt das durch?“. Er entscheidet nichts und ändert nichts. OPNexus hat keine KI eingebaut und schickt von sich aus nichts an einen KI-Anbieter: Daten verlassen deinen Server erst, wenn du einen Assistenten anbindest und er sie abfragt.

**Was das nicht kann: die Konfigurationsdatei prüfen.** MCP kann weder config.xml noch eine gespeicherte Sicherung noch den Vergleich zweier Sicherungen lesen (sie sind absichtlich gesperrt, weil sie jedes Geheimnis einer Firewall enthalten). „Prüfe meine Konfigurationsdatei“ geht also nicht. Lesen kann der Assistent die Ergebnisse, die OPNexus schon ausgerechnet hat: die Regel-Analyse (welche Regel entscheidet, Kandidaten zur Bereinigung), das gespeicherte Ergebnis der Prüfung der [Sicherheitslage](#sicherheitslage), die Regeln, Aliase und NAT-Einträge, wie OPNexus sie hält, das Audit-Protokoll und den Änderungsbericht.

**Schritt 1: ein eingeschränktes Konto für den Assistenten.** Ein Token hat die Rechte seines Kontos, also gib dem Assistenten ein Konto, das nur lesen kann, was die Prüfung braucht.

1. **Benutzer & Rollen › Rollen › Neue Rolle:** Name zum Beispiel *KI-Prüfung*, und `mcp.use`, `hosts.read`, `policy.read`, `audit.read` und `security.read` ankreuzen. Lass `audit.read` weg, wenn das Audit-Protokoll (es nennt deine Mitarbeitenden) nicht zum Assistenten gehen soll, und `security.read`, wenn er die Befunde nicht sehen soll. Ohne `mcp.use` weist der Endpunkt das Token ab; fehlt das Leserecht eines Bereichs, liefern die Werkzeuge dieses Bereichs den Fehler von OPNexus als Ergebnis (als Fehler markiert; der Text ist das JSON der Ablehnung mit dem Code `PERMISSION_MISSING` und dem Namen des fehlenden Rechts). Ein anderer Code erscheint, wenn nicht die Rolle, sondern das Token der Grund ist: `API_TOKEN_SCOPE_FORBIDDEN` (siehe die offenen Alarme unten).
2. **Verwaltung › Benutzer & Rollen:** ein Konto mit dieser Rolle anlegen und einmal damit im Browser anmelden.
3. **Verwaltung › API-Tokens › Neues Token:** Bereich **Lesen**, eine kurze Laufzeit (für eine Prüfung genügen wenige Tage), zur Bestätigung dein Passwort. Das Token beginnt mit `opx_` und wird **einmal** angezeigt. Ist die Prüfung vorbei, widerrufe es; die Tokenliste zeigt, wann es zuletzt benutzt wurde.

Dein eigenes Administrator-Token ginge auch, übergibt dem Assistenten aber alles, was dein Konto lesen darf. Tokens lassen sich nicht auf einzelne Firewalls beschränken: Was die Rolle lesen darf, darf das Token lesen, auf jeder Firewall.

**Offene Alarme liest ein Token mit Bereich Lesen nicht.** Das Recht `notifications.read` gilt als geheim (Benachrichtigungskanäle und -einstellungen können Adressen und Zugangsdaten zeigen) und gehört nie zu einem Token mit Bereich *Lesen* oder *Ausrollen*, auch wenn die Rolle es hat. `api_get` auf `/api/notifications/problems` antwortet deshalb mit `API_TOKEN_SCOPE_FORBIDDEN`, nicht mit `PERMISSION_MISSING`. Die offenen Alarme siehst du im [Wallboard](#wallboard-seit-146) und auf dem Dashboard der Oberfläche. Nur ein Token mit Bereich *Admin* eines Kontos, das `notifications.read` hat, kann sie lesen; das ist für ein Rezept, das nur lesen soll, nicht zu empfehlen, weil ein Admin-Token an anderer Stelle alles darf, was dein Konto darf. Das Werkzeug `fleet_overview` zeigt **keine Alarme**, sondern ausstehende Aktionen.

**Schritt 2: den Client anbinden.** Der Endpunkt ist `POST https://<opnexus>/api/mcp` (Streamable HTTP, einfache JSON-Antworten, kein Ereignisstrom; Protokollversionen 2025-06-18, 2025-03-26 und 2024-11-05). Mit Claude Code:

```
claude mcp add --transport http opnexus https://opnexus.example/api/mcp \
  --header "Authorization: Bearer opx_…"
```

Der Client muss dem Zertifikat von OPNexus vertrauen: importiere die Root-CA wie unter [Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls) beschrieben (bei einem Client auf Node.js-Basis kann die Variable NODE_EXTRA_CA_CERTS auf die heruntergeladene `opnexus-root-ca.crt` zeigen; der Download ist `https://opnexus.example/opnexus-ca.crt`, unter diesem Namen gespeichert). Das Token liegt beim Client meist im Klartext in seiner Konfiguration, und manche Clients zeigen es beim Auflisten der Server unmaskiert an (Claude Code: `claude mcp get`). Halte es deshalb kurzlebig; nach der Prüfung entfernst du den Server wieder aus dem Client (Claude Code: `claude mcp remove opnexus`) und widerrufst das Token in OPNexus. Meldet der Client nur „Failed to connect“ ohne Ursache, fehlt fast immer die CA. Läuft der Assistent ohne Oberfläche (Skript), gib ihm die Werkzeuge dieses Servers vorab frei, sonst wartet der Aufruf stumm auf eine Bestätigung, die nie kommt (Claude Code: `claude -p … --allowedTools mcp__opnexus`). Eine kurze Probe ohne Assistenten, die die zehn Werkzeuge auflistet:

```bash
curl --cacert opnexus-root-ca.crt -s https://opnexus.example/api/mcp \
  -H "Authorization: Bearer opx_…" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

**Schritt 3: fragen.** Fragen, die gut funktionieren, je mit dem Werkzeug, nach dem der Assistent greifen soll. Nenne das Werkzeug oder den Pfad, wenn der Assistent ihn nicht selbst findet.

| Du willst | Frag |
|---|---|
| Kandidaten zur Bereinigung verstehen | „Liste meine Firewalls auf. Rufe für *fw-berlin* `rule_cleanup_candidates` mit `unused_days` 90 auf und erkläre jeden Kandidaten: warum er aufgeführt ist, wie sicher OPNexus ist und was ich prüfen sollte, bevor ich ihn entferne. Lass alles mit der Sicherheit *unbekannt* weg.“ |
| Die Regel hinter einer Verbindung finden | „Welche Regel entscheidet eine TCP-Verbindung von 192.0.2.10 nach 198.51.100.20, Port 443? Nimm `rule_match` über alle Firewalls und nenne mir je Firewall Urteil, entscheidende Regel und Sicherheit.“ |
| Die Sicherheitsprüfung gewichten | „Lies mit `api_get` den Pfad `/api/compliance`, dann `/api/hosts/<id>/compliance` für die Firewalls mit der niedrigsten Punktzahl. Sortiere die Befunde danach, was ich zuerst beheben sollte, und begründe es.“ |
| Änderungen zusammenfassen | „Nimm `change_report` seit letztem Montag. Fasse je Firewall zusammen, wer was geändert hat, und weise auf alles hin, was fehlgeschlagen ist oder nicht bestätigt wurde.“ |
| Finden, wo etwas benutzt wird | „Suche mit `search` nach *vpn-gaeste* und sag mir, welche Regeln, Aliase und NAT-Einträge es erwähnen.“ |
| Plugins je Firewall vergleichen | „Lies mit `api_get` den Pfad `/api/plugins/fleet` (installierte Plugins je Firewall und die Unterschiede im HA-Paar) und `/api/ids/fleet` (Zustand von IDS/IPS). Welche Firewall hat ein Plugin, das dem Partner fehlt, und bei welcher kam keine Antwort?“ |
| Unterschiede in einem HA-Paar finden | „Lies mit `api_get` den Pfad `/api/network/drift`: Welche Unterschiede der Netzwerkkonfiguration gibt es je Cluster zwischen den Knoten? Nimm danach `carp_events`. Das Feld `version` einer Firewall ist ein Token zum Speichern und sagt nichts über die Konfiguration.“ |
| Ärger in einem Cluster erkennen | „Nimm `carp_events`: Welche Firewalls haben in den letzten 30 Tagen ihre CARP-Rolle gewechselt, und gibt es ein Muster?“ |

**Was das Rezept nicht beantwortet: offene Alarme.** „Welche Alarme sind offen?“ geht mit einem Token mit Bereich *Lesen* nicht (Begründung und Fehlercode in Schritt 1). Frag den Assistenten dann nach den Dingen, die er lesen kann (`fleet_overview`: ausstehende Aktionen, `carp_events`), und schau für die Alarme ins Wallboard. Liest er `/api/openapi.json`, wird die Antwort bei 60.000 Zeichen abgeschnitten: Nenne ihm stattdessen die Pfade aus der Tabelle.

**Die Antworten lesen.** Der Assistent erklärt, er beweist nichts. Halte dich an die **Sicherheit**, die OPNexus an einen Befund hängt (*sicher*, *vermutlich*, *unbekannt*, siehe [Regel-Analyse](#regel-analyse); die Werkzeuge nennen die erste `sure`): Verlass dich nicht auf eine Antwort, die bei etwas, das OPNexus als *unbekannt* kennzeichnet, sicher klingt. Sieh dir die Regel in OPNexus an (**Regelwerk › Analyse**), bevor du handelst, und ändere auf dem üblichen Weg, mit Vorschau, Bestätigung und dem Weg zurück (bei einer Bereinigung: der Reiter *Bereinigung* unter [Regel-Analyse](#regel-analyse), der erst deaktiviert, um Bestätigung bittet und von selbst zurücksetzt).

**Was der Assistent nicht lesen kann.** Alles, was MCP verweigert: Konfigurationsdateien und ihren Vergleich, die Lease-Tabelle, die DHCP-Übersicht, CSV-Exporte, die Adresssuche, lokale Daten des Resolvers, die Blocklisten-Adressen, Tokens und Anmeldedaten (die ganze Liste steht oben). Er kann keine Prüfung, keinen Rollout und keine Bereinigung starten: Alle Werkzeuge sind lesende Aufrufe.

**Datenschutz: was an den KI-Anbieter geht.** Jede Antwort eines Werkzeugs wird Teil des Gesprächs mit deinem KI-Anbieter. Das umfasst je nach Fragen: Namen und Verwaltungsadressen deiner Firewalls, Regelbeschreibungen, Quell- und Zieladressen, Ports und Alias-Namen, Schnittstellennamen, die Befunde der Sicherheitsprüfung und aus dem Audit-Protokoll Kontonamen und Kommentare. Nicht dabei sind Passwörter, API-Schlüssel und Geheimnisse der Firewalls, Konfigurationsdateien sowie MAC-Adressen und Gerätenamen aus DHCP. Interne IP-Adressen und Hostnamen verlassen dein Netz also. So hältst du es klein:

- Nimm das eingeschränkte Konto aus Schritt 1 und lass die Rechte weg, die die Prüfung nicht braucht (vor allem `audit.read`, wenn Kontonamen drinbleiben sollen).
- Halte das Token kurzlebig und widerrufe es danach.
- Stell enge Fragen (eine Firewall mit `host_id`, einen Zeitraum mit `since`), nicht „lies alles“.
- Prüfe die Bedingungen deines Anbieters, wie er Gespräche speichert und nutzt, und erwäge einen Assistenten, der auf eigener Hardware läuft, wenn interne Adressen die Firma nie verlassen dürfen.
- Wer die Antworten gelesen hat, behält sie im Gesprächsverlauf; lösche Gespräche, wie es deine Richtlinie verlangt.

*Geprüft:* Die Schritte oben wurden gegen eine laufende Testinstanz durchgespielt (Rolle, Konto, Lese-Token, `tools/list`, alle zehn Tools, Sperrlisten und Rechte). Noch nicht geprüft: ein Durchlauf mit einem echten KI-Assistenten; der Wortlaut der Beispielfragen ist ein Vorschlag, kein getestetes Skript.

---

## OPNexus betreiben

### Daten und Volumes

| Volume | Inhalt |
| --- | --- |
| `postgres_data` | die Datenbank (Hosts, Regeln, Verlauf, Audit, Benutzer) |
| `postgres_backups` | automatische und manuelle Datenbank-Sicherungen |
| `secrets` | API-Secrets der Firewalls |
| `backups` | Konfigurationssicherungen der Firewalls (XML) |
| `ipsec_psk_secrets`, `openvpn_key_secrets`, `wireguard_key_secrets` | VPN-Schlüssel |
| `cert_key_secrets`, `acme_secrets` | private Zertifikatsschlüssel, ACME-Kontodaten |
| `totp_secrets`, `notification_secrets` | Zwei-Faktor-Geheimnisse, Webhook-/SMTP-Zugangsdaten |
| `caddy_data`, `caddy_config` | Schlüssel der internen CA und Proxy-Konfiguration |
| `updater_state` | Token des Updaters (nur mit aktivem Updater) |

### Ausfall von OPNexus bemerken (Heartbeat)

Fällt OPNexus aus, schweigt auch jeder Alarm, den es senden würde. Dagegen hilft ein Überwacher außerhalb: Trage
unter **Einstellungen › Kanäle › Überwachung von außen und Mail** die Ping-Adresse eines solchen
Dienstes ein (healthchecks.io oder selbst gehostet, ein Push-Monitor in Uptime Kuma, ein ntfy-Thema). OPNexus ruft
sie nach **jedem erfolgreichen Prüfzyklus** der Benachrichtigungen per `GET` auf, also etwa einmal pro Minute.
Bleibt der Aufruf aus, ist OPNexus ausgefallen oder erreicht seine Datenbank nicht mehr; den Alarm schlägt dann der
Überwacher. Stell dessen Karenzzeit auf ein Mehrfaches des Prüfintervalls (z. B. 5 Minuten).

Erlaubt ist nur `https://`; lokale Adressen, Link-Local und Metadaten-Dienste sind wie bei den Benachrichtigungen
ausgeschlossen. Die Adresse enthält meist einen geheimen Schlüssel: sie wird nach dem Speichern nicht mehr angezeigt
und nie protokolliert. Alternativ geht `HEARTBEAT_URL` in der `.env` (hat dann Vorrang).

**Platte des OPNexus-Servers.** Läuft die Platte voll, auf der OPNexus läuft, bleibt die Datenbank stehen und mit ihr
jeder Alarm. Der Alarm „Platte des OPNexus-Servers fast voll“ (Einstellungen › Ereignisse, standardmäßig an,
ab 90 %) warnt vorher; die Metrik `opnexus_server_disk_used_percent` zeigt den Füllstand. Gemessen wird das
Dateisystem der Docker-Volumes (bei einer Standardinstallation dieselbe Platte wie die Datenbank).

### Mehrere Backends an einer Datenbank

Die Hintergrunddienste (Rücknahme unbestätigter Änderungen, Benachrichtigungen, Log-Abruf, Messwerte, geplante
Wartung und Rollouts, Sicherheitslage, Audit-Export, geplante Sicherungen, Regelverlauf) laufen immer nur in
**einem** Backend-Prozess, dem *Leader*. Er hält dafür eine Sperre in der Datenbank. Ein zweites Backend an
derselben Datenbank (etwa während eines Umzugs oder später als Reserve) beantwortet die API normal, wartet mit den
Hintergrunddiensten aber in *Bereitschaft*. Fällt der Leader aus oder verliert er die Verbindung zur Datenbank,
hält er seine Dienste sofort an; ein wartendes Backend übernimmt innerhalb einer halben Minute. An einer Datenbank, die
gerade Replica ist, startet nie ein Leader.

Welche Rolle ein Backend hat, zeigen `GET /api/health` (`"role": "leader"`, `"standby"`, `"takeover"`, `"replica"`)
und die Metrik `opnexus_leader`. Für eine einzelne Installation ändert sich nichts: ihr einziges Backend ist der
Leader, die Hintergrunddienste starten nach dem Hochfahren mit etwa 12 Sekunden Verzögerung.

### Sichern und Wiederherstellen

#### Automatisch

Der Dienst `postgres-backup` schreibt beim Start und danach alle
24 Stunden einen Dump nach `postgres_backups` und behält 14 Tage. Zusätzlich
entsteht vor jeder Schema-Migration ein Dump (die letzten 5 bleiben).
#### Manuell

`./opnexus backup` schreibt sofort `manual-<zeit>.dump`.

#### Vollsicherung (empfohlen)

Der Dump allein reicht nicht, um einen OPNexus-Server neu aufzubauen,
denn die Geheimnisse liegen in eigenen Volumes. `./opnexus backup --full [DATEI]` packt Datenbank
und alle Geheimnis-Volumes (Firewall-Zugänge, Zwei-Faktor, VPN- und Zertifikatsschlüssel,
Konfigurationssicherungen) in **eine mit Passphrase verschlüsselte Datei** (`.opxfull`). Die Passphrase
wird abgefragt (oder `OPNEXUS_BACKUP_PASSPHRASE`). Auf einer frischen Installation (gleiche oder
neuere Version) spielt `./opnexus restore DATEI` alles zurück: Es prüft die Datei, fragt nach, stoppt die
Dienste, legt eine Sicherheitskopie des jetzigen Zustands an, spielt Datenbank und Volumes ein und
startet neu. Nicht enthalten: Log-Erfassung und Messwerte. Datei und Passphrase getrennt vom Server aufbewahren.

Mit `--with-env` und `--with-ca` nimmt die Vollsicherung zusätzlich die `.env` und die interne CA des Proxys
(`caddy_data`) mit; `./opnexus restore DATEI --with-env --with-ca` spielt sie zurück. Von der `.env` übernimmt der
Restore alles **außer** den Datenbank-Zugangsdaten, der Version und den Adressen des Zielservers (`POSTGRES_*`,
`OPNEXUS_VERSION`, `OPNEXUS_IMAGE_REPO`, `OPNEXUS_SITES`, `OPNEXUS_DEFAULT_SNI`, `FRONTEND_ORIGIN`, `*_BIND_ADDRESS`,
`OPNEXUS_GUI_SITES`); er zeigt die übernommenen Namen und fragt nach. Die gesicherte Datei liegt danach vollständig
als `.env.from-backup` daneben, die vorherige als `.env.before-restore`. Mit der CA vertrauen Browser, die ihr schon
vertrauen, auch dem neuen Server. `./opnexus status` zeigt, wann die letzte Vollsicherung entstand.

#### Unbeaufsichtigte Vollsicherung (Cron)

`backup --full` läuft ohne Rückfragen, wenn die Passphrase in `OPNEXUS_BACKUP_PASSPHRASE` steht. Lege die Passphrase (mindestens 12 Zeichen) in eine
Datei, die nur root lesen kann, und bewahre eine zweite Kopie außerhalb des Servers auf. Das Beispiel nimmt `/opt/opnexus` als Installationsverzeichnis:

```bash
install -d -m 700 /var/backups/opnexus
install -m 600 /dev/null /root/.opnexus-backup-passphrase   # danach die Passphrase in diese Datei schreiben
```

`/etc/cron.d/opnexus-backup` (jede Nacht um 02:30, Dateien älter als 14 Tage werden entfernt):

```
30 2 * * * root OPNEXUS_BACKUP_PASSPHRASE="$(cat /root/.opnexus-backup-passphrase)" /opt/opnexus/opnexus backup --full /var/backups/opnexus/full-$(date -u +\%Y\%m\%d).opxfull --with-env --with-ca >> /var/log/opnexus-backup.log 2>&1
50 2 * * * root find /var/backups/opnexus -name 'full-*.opxfull' -mtime +14 -delete
```

Der Befehl überschreibt nie eine vorhandene Datei, und das Backend muss laufen. Eine Sicherung auf demselben Server hilft nicht, wenn der Server
verloren geht: Kopiere die Dateien woandershin und sieh ab und zu ins Log oder in `./opnexus status`. Bei HA richtest du das auf dem Primär ein.

#### Was nicht im Dump ist

- Die Tabellen der **Log-Erfassung** und der **Systemauslastung** (nur das Schema).
  Nach einer Wiederherstellung sind sie leer und füllen sich aus den Firewalls.
  Nächtliche Dumps (`opnexus-<Zeit>.dump`), die vor 1.48 geschrieben wurden, enthalten nicht einmal die
  Definition dieser beiden Tabellen. Seit 1.48 legt das Backend eine fehlende beim Start leer an, für das
  Zurückspielen eines solchen Dumps ist also nichts weiter nötig. Eine ältere Version kann das nicht: Spiele
  solche Dumps in 1.48 oder neuer zurück. Wer eine eigene Compose-Datei führt (angepasste Datei,
  Portainer-Stack), ersetzt im Dienst `postgres-backup` beide `--exclude-table=` durch `--exclude-table-data=`.
- **Geheimnisse** (API-Secrets, VPN- und Zertifikatsschlüssel, Zwei-Faktor): sie
  liegen in den eigenen Volumes. Für eine vollständige Sicherung `./opnexus backup --full` (siehe oben) verwenden.

**Wiederherstellen** in eine **leere** Datenbank (nicht mit `--clean` in eine
bestehende):

```bash
docker compose exec postgres-backup ls /backups                    # Dumps anzeigen
docker compose cp postgres-backup:/backups/<datei>.dump /tmp/restore.dump
docker compose cp /tmp/restore.dump postgres:/tmp/restore.dump
docker compose stop backend frontend
docker compose exec -e PGPASSWORD=<PASSWORT> postgres \
  psql -U opnexus -d postgres -c "DROP DATABASE opnexus" -c "CREATE DATABASE opnexus OWNER opnexus"
docker compose exec -e PGPASSWORD=<PASSWORT> postgres \
  pg_restore -h localhost -U opnexus -d opnexus /tmp/restore.dump
docker compose up -d backend frontend
```

Ein Dump lässt sich nur in einen Postgres derselben Hauptversion zurückspielen
(derzeit 16). Wer nach einem Update zurückrollt, nutzt am besten `./opnexus rollback`.

### Umzug und Notfall (Kaltreserve)

Fällt der OPNexus-Server aus, laufen die Firewalls unverändert weiter; nur Verwaltung, Alarme und geplante
Wartungen stehen still. Für diesen Fall hält man eine **Kaltreserve**: eine Vollsicherung mit `.env` und CA und
einen zweiten Server, auf dem OPNexus installiert werden kann.

#### Notfall (der alte Server ist weg)

neuen Server nach [Installation aus dem Release-Bundle](#installation-aus-dem-release-bundle)
mit gleicher oder neuerer Version einrichten, dann `./opnexus restore DATEI --with-env --with-ca`. Danach die Adresse
(virtuelle IP, DNS-Name) auf den neuen Server zeigen lassen. Unbestätigte Änderungen, deren Frist während des Ausfalls
abgelaufen ist, nimmt der neue Server sofort zurück: im Zweifel gilt der alte Stand.

#### Geplanter Umzug (beide Server laufen)

am alten Server

```bash
./opnexus migrate-host root@neuer-server            # --dir PFAD, wenn OPNexus dort woanders liegt
```

Voraussetzungen: Anmeldung per SSH-Schlüssel am Ziel, dort OPNexus installiert und gestartet (gleiche oder neuere
Version). Das Werkzeug prüft das Ziel, hält den alten Server an (ab da keine Änderungen mehr), erstellt eine
Vollsicherung mit `.env` und CA (zufällige Passphrase, die nur über die SSH-Verbindung geht), spielt sie am Ziel
zurück, vergleicht die Zahl der Firewalls und meldet die Dauer. Im Lab dauerte ein Umzug mit drei Firewalls
**90 Sekunden** von der Vorprüfung bis zum gesunden Ziel; der Rückweg auf den alten Server gut 30 Sekunden. Der alte Server bleibt angehalten, nicht gelöscht: zurück geht es mit `docker compose stop` am
Ziel und `docker compose up -d` am alten Server.

#### Danach zu prüfen

- Firewalls, die ihre API nur bestimmten Absendern öffnen, müssen die Adresse des neuen Servers erlauben.
- Mit [Management-Overlay](#firewalls-hinter-nat-management-tunnel) wählen sich Firewalls über eine öffentliche
  Adresse ein; sie muss auf den neuen Server zeigen (die Schlüssel kommen mit der Sicherung mit).
- Geöffnete Fenster der Firewall-Oberfläche über OPNexus brechen ab und werden neu geöffnet.

### Hochverfügbarkeit (Warmreserve)

> [!NOTE]
> Diese Seite handelt davon, **OPNexus selbst** ausfallsicher zu machen. Für Paare von **Firewalls** (CARP) siehe [HA-Cluster und CARP](#ha-cluster-und-carp).

Für einen Wechsel in Minuten statt Stunden betreibt man **zwei Knoten**: den **Primär** (Datenbank schreibbar, voller
Stack, hält die gemeinsame Adresse, die **VIP**) und den **Standby** (Datenbank als Streaming-Replica, nur `postgres` und
`backend` laufen). Die Datenbank wird über TLS repliziert und enthält auch die Logs. Gewechselt wird **nur von Hand** am
Standby (`opnexus ha promote`); es gibt bewusst kein automatisches Failover, denn zwei Knoten ohne dritten Zeugen können
einen Ausfall nicht von einer Netztrennung unterscheiden, und zwei Primäre mit Zugang zu denselben Firewalls richten mehr
Schaden an als ein ausgefallenes OPNexus (die Firewalls laufen ohne OPNexus unverändert weiter).

#### Voraussetzungen

zwei Linux-Server im selben Netz (L2), auf beiden OPNexus **derselben Version** aus dem Release-Bundle,
SSH-Anmeldung per Schlüssel vom Primär zum Standby (als root), `openssl`, NTP auf beiden, eine freie Adresse als VIP (`ha init` prüft, dass sie niemand verwendet). Auf dem
Standby genug Platz für die Datenbank (Datenbank plus Reserve; die Plattenwarnung des Servers gilt auf beiden Knoten). Betreibe die Verbindung zwischen
den beiden Knoten in einem Netz, in das kein anderes Gerät gelangt.
Die HA-Befehle laufen auf dem Host, nicht im Updater-Container (VIP und Cron brauchen den Host).

#### Einrichten ohne SSH (empfohlen, seit 1.37)

Auf dem **Standby** `./opnexus ha prepare` ausführen. Das schaltet den Updater und den HA-Gate ein
(Port 8445) und gibt einen **Kopplungscode** aus, 30 Minuten gültig und einmal verwendbar. Auf dem **Primär**:

```bash
./opnexus ha init --code 'OPNX1-…' --vip 192.168.2.22/24     # --node a --peer-node b --node-ip --vip-dev --yes
```

Der Befehl prüft vorab Version, Release-Modus, Platz am Partner, ob die VIP frei ist und ob der Proxy des Partners antwortet, koppelt dann beide Knoten (das
Zertifikat des Partners muss zum Pin im Code passen, bevor irgendetwas gesendet wird) und richtet das Paar ein. Voraussetzungen: gleiche Version auf beiden Knoten, NTP,
Port 8445 zwischen den Knoten offen (Zugriffslisten), `openssl` auf dem Primär (für das Zertifikat der Replikation).

SSH-Schlüssel, ein Root-Zugang zwischen den Knoten und der Cron entfallen:
Fencing, Übernahme, Resync, Abgleich und Update laufen über feste Verben des Agenten, der Abgleich der Geheimnisse und die VIP-Nachführung über seinen Zeitgeber.
Der Gate lauscht nur an der Adresse des Knotens (Zeile `HA_GATE_BIND` in der `.env`, vom Werkzeug gesetzt) und läuft ohne root. Er leitet nur die Pfade der Kopplung und der Partner-Verben an den Updater weiter; alles andere antwortet mit 404, ohne das Geheimnis mit 401.

Der Updater hat damit mehr Aufgaben als das
Aktualisieren und ist weiter nur aus dem Compose-Netz (Backend) und über das Gate (Partner) erreichbar. Schlägt das Einrichten nach der Kopplung fehl, genügt ein neuer Code
(`ha prepare` am Standby); die halbe Kopplung wird verworfen.

#### Einrichten und bedienen in der Oberfläche (seit 1.37)

Einstellungen › Hochverfügbarkeit. Auf dem künftigen Standby zuerst anmelden und „Diesen Server zum Standby vorbereiten“ wählen: die Karte zeigt den Kopplungscode
(30 Minuten, einmal verwendbar). Auf dem künftigen Primär „HA einrichten“: Code einfügen, die gemeinsame Adresse (VIP) mit Netzlänge eintragen (Name, Adresse und Schnittstelle des Knotens werden vorgeschlagen und lassen sich unter „ändern“ anpassen),
„Voraussetzungen prüfen“ (ändert nichts: Version, Platz, VIP frei, Partner erreichbar), dann „Jetzt einrichten“ (die Seite zeigt das Protokoll; das Backend startet dabei neu, der Dialog bleibt offen).

Mit Paar bietet die Karte
**Jetzt abgleichen**, **Standby neu aufbauen** (nach einem Wechsel oder wenn der Standby zurückliegt), **Zum Partner wechseln** (geplant, ohne Datenverlust) und **HA auflösen** (der Partner wird geleert und ist danach eine leere
Einzelinstallation mit Einrichtungsassistent). Jede Aktion fragt das Passwort des angemeldeten Administrators ab. Zeigt die Karte „Agent nicht erreichbar“, läuft der Updater-Container nicht (Profil `updater`). Benachrichtigung
„HA-Agent antwortet nicht“: der Agent dieses Knotens schweigt seit über 5 Minuten (Updater-Container prüfen).

#### Bestehendes SSH-Paar auf den Agenten umstellen

beide Knoten auf dieselbe Version mit Agent bringen (`./opnexus ha update`), dann an einem Knoten `./opnexus ha migrate-agent` (Port 8445 zwischen den Knoten offen). Der Befehl nutzt ein letztes Mal SSH,
koppelt beide Gates, prüft sie mit einem Ping und entfernt erst dann den Cron beider Knoten; schlägt etwas fehl, bleibt die SSH-Kopplung bestehen. Rollen, Epoche und Daten ändern sich nicht.

#### Einrichten über SSH (ältere Variante, bleibt höchstens zwei Minor-Versionen)

am künftigen Primär; der Standby wird dabei überschrieben:

```bash
./opnexus ha init root@192.168.1.21 --vip 192.168.1.22/24     # --node-ip, --peer-ip, --vip-dev, --peer-dir, --node, --peer-node
```

`ha init` erzeugt eine Cluster-CA und ein Serverzertifikat für die Datenbank (SAN: beide Knoten und die VIP), richtet am
Primär die Replikationsrolle, `pg_hba.conf`, den Replikationsslot und die Obergrenze für zurückgehaltenes WAL (`max_slot_wal_keep_size`
= 4 GB) ein, veröffentlicht den Datenbank-Port auf der LAN-Adresse (Datei `docker-compose.ha.yml`, ein kurzer Neustart der
Datenbank), legt einen gemeinsamen SSH-Schlüssel für beide Richtungen an, baut den Standby per Basissicherung auf, setzt die VIP und
richtet den Cron ein (`/etc/cron.d/opnexus-ha`: Abgleich alle 5 Minuten, VIP nach einem Neustart). `OPNEXUS_SITES` und
`FRONTEND_ORIGIN` enthalten danach die VIP; die Proxy-CA ist auf beiden Knoten dieselbe, Browser vertrauen also beiden.

#### Wo der Zustand liegt

`.opnexus-ha/state` im Installationsverzeichnis (Rolle, Knoten, Adressen, VIP, Replikationspasswort; nur root lesbar). Diese
Datei pflegt allein das Werkzeug, die `.env` muss man dafür nie anfassen. Dort stehen nur `COMPOSE_FILE` (damit ein von Hand ausgeführtes `docker compose up -d` den
Datenbank-Port nicht entfernt) und eine abgeleitete Zeile `HA_ROLE`, die ältere Werkzeuge brauchen; bei Abweichung gilt die Datei. Paare aus früheren Versionen werden beim
ersten HA-Befehl automatisch umgezogen. Die Datei gehört nicht in Sicherungen oder Umzüge (`migrate-host`): ein wiederhergestellter Server ist kein Paarknoten.

#### Betrieb

- `./opnexus ha status` zeigt beide Knoten: Rolle, Epoche, Version, Replikationsverzug, Slot-Füllstand, Alter des letzten
  Geheimnis-Abgleichs, Uhrenabstand und ob für jede Firewall und jedes Zwei-Faktor-Konto die Geheimnis-Datei vorhanden ist.
- `./opnexus ha sync` (am Primär, sonst vom Cron) überträgt die Geheimnisse (liegen nicht in der Datenbank), die Überlagerung,
  neue Konfigurationssicherungen der Firewalls, die Proxy-CA und eine feste Liste gemeinsamer `.env`-Einstellungen (Anmeldung, Cookie, Update-Prüfung, Zertifikatsprüfung; Ports, Adressen, Registry und Profile bleiben je Knoten). Die
  Geheimnisse sind also bis zu 5 Minuten alt; `ha promote` prüft vorher, ob für alles in der Datenbank eine Datei da ist.
- **Klick-Updates im Webinterface sind gesperrt**, solange HA eingerichtet ist, ebenso `opnexus update`. Aktualisiert wird mit
  `./opnexus ha update [VERSION]` am Primär: erst der Standby (Images ziehen, Signatur prüfen, Backend neu starten; er migriert
  nie), dann der Primär wie gewohnt (Sicherung, Migration, die per Replikation zum Standby läuft), zuletzt die Prüfung, dass
  beide Knoten dieselbe Version und Revision haben und der Standby streamt. Ein Auto-Rollback am Primär spielt einen Dump
  zurück; der Standby folgt von selbst, die Log-Historie ist danach auf beiden leer.

#### Übernehmen im Browser (Standby)

Auf dem Standby läuft der volle Stack. Wer dessen Adresse (nicht die VIP) aufruft, landet auf **/standby**. Dort meldet sich ein lokaler
Administrator an (Passwort und, falls eingerichtet, der Code der Authenticator-App; Wiederherstellungscodes gehen am Standby nicht; die Anmeldung gilt 15 Minuten). Die Seite zeigt den Zustand
des Paars und den Knopf „Jetzt übernehmen“. Ist der Agent des Partners erreichbar, wird der Partner zuerst angehalten (wie `ha promote`).

Läuft das Paar noch über SSH (ohne Agent-Kopplung), kann die Seite den Partner nicht anhalten und bietet die Übernahme nicht an: dann `./opnexus ha promote` im Terminal oder vorher `./opnexus ha migrate-agent`. Antwortet der Partner gar nicht, verlangt die Seite den
getippten Satz **alter Primaer ist aus**; Voraussetzung ist, dass er wirklich ausgeschaltet ist. Antwortet er noch als Leader (nur die Verbindung zu seinem Agenten fehlt), lehnt die Seite die
Übernahme ab. Nach etwa einer Minute ist dieser Knoten der Primär; wer übernommen hat, steht im Audit.

Das Terminal (`./opnexus ha promote`) bleibt der gleichwertige Rückweg, auch wenn kein
lokales Administrator-Konto mit abgeglichenem zweiten Faktor vorhanden ist (reine SSO-Konten können sich am Standby nicht anmelden).

#### VIP und alter Primär

Die VIP führt der Agent jede Minute nach. Sie gehört dem Primär nur, solange sein Backend nicht vom Partner-Wächter gesperrt ist (`fenced`) und der Partner nicht als
Leader mit **höherer Epoche** antwortet; ein alter Primär nach `promote --force` gibt sie also von selbst ab, sobald der neue erreichbar ist. Eine einzelne fehlgeschlagene Abfrage zählt nicht als
„kein Leader“ (es wird zweimal gefragt). Overlay- und GUI-Profil (`COMPOSE_PROFILES`) samt `GUI_PORTS`/`OVERLAY_PORT` gleicht `ha sync` zum Partner ab, damit nach einem Wechsel `wg-hub` und
`gui-gateway` dort laufen; `updater` und `ha` bleiben Sache des jeweiligen Knotens.

#### Wechsel (der Primär ist ausgefallen oder soll gewartet werden)

am Standby

```bash
./opnexus ha promote
```

Das Werkzeug prüft Replikationsstand und Geheimnisse, **hält zuerst den alten Primär an** (Fencing: alle Dienste stoppen, VIP
abgeben, `HA_ROLE=fenced`), stuft die Datenbank hoch, erhöht die **Epoche**, startet das Backend neu und die übrigen Dienste und
setzt die VIP. Ist der alte Primär nicht erreichbar, bricht es ab: dann ihn sicher abschalten (Strom, Hypervisor), prüfen, dass er
aus ist, und `./opnexus ha promote --force` aufrufen (verlangt die getippte Bestätigung „alter Primaer ist aus“).

Im Lab war
die VIP nach rund 12 Sekunden wieder erreichbar, die Hintergrunddienste (Alarme, geplante Wartungen) laufen nach etwa einer halben Minute.
**Den alten Primär** holt man mit `./opnexus ha resync` (dort ausgeführt) als neuen Standby zurück; zurückwechseln muss man nicht.
Nach einem erzwungenen Wechsel (`--force`) steht dort noch `HA_ROLE=primary`; dann gilt `./opnexus ha resync --from-peer`. Das läuft nur, wenn der
Partner eine höhere Epoche hat, also nachweislich später übernommen hat, und lässt sonst alles unberührt.

`ha promote --force` lehnt ab, solange der
Partner unter seiner Adresse noch als Leader antwortet (SSH allein ist dann nur gestört): erst ihn sicher abschalten.

#### Alarme und Metriken

Der Leader prüft fünf Dinge (ein Schalter unter Einstellungen › Ereignisse, Standard an): Standby
streamt seit 5 Minuten nicht, Replikationsverzug über 64 MB oder 60 s, Replikationsslot hält mehr als 50 % der Obergrenze zurück oder
fehlt/ist verloren („Standby neu aufbauen“), letzter Geheimnis-Abgleich älter als eine Stunde, Partner läuft als zweiter Primär
(Split-Brain). Auf dem Dashboard erscheinen sie bei den Gesundheitsproblemen. Für Prometheus gibt es `opnexus_ha_role`, `opnexus_ha_epoch`,
`opnexus_ha_replication_lag_bytes`, `opnexus_ha_slot_retained_bytes`, `opnexus_ha_sync_age_seconds` und `opnexus_ha_split_brain` (auch ein
gesperrter Knoten antwortet auf den Abruf). Einstellungen › Hochverfügbarkeit zeigt die Karte „Hochverfügbarkeit“ mit dem Zustand des Paars.

#### Schutz vor zwei Primären

Jedes Backend fragt den Partner (`https://PARTNER/api/health`, bei einem anderen `PROXY_HTTPS_PORT` mit dessen Port; `ha init` prüft die Adresse vorab) nach Rolle und Epoche, bevor es die
Hintergrunddienste startet, und dann alle 30 Sekunden. Meldet der Partner `leader` mit gleicher oder höherer Epoche, läuft dieser
Knoten im Zustand `fenced` ohne Hintergrunddienste und meldet `split_brain`, und er lehnt alle ändernden API-Aufrufe mit 503 ab (Lesen und Anmelden gehen weiter); ein nicht erreichbarer Partner ist kein Einwand
(Anhalten ist Aufgabe des Fencings). Nach einem Neustart setzt ein Primär die VIP nicht, solange der Partner Leader ist.

#### Laufende Arbeit beim Wechsel

Unbestätigte Änderungen mit abgelaufener Frist nimmt der neue Primär zurück. Überfällige
Rollout-Schritte werden in den 10 Minuten nach einem Wechsel **verschoben** statt als „nicht gestartet“ verworfen. Geplante
Wartungen, die beim Ausfall mitten im Start waren, schließt der neue Primär nach 15 Minuten als „unterbrochen“ ab (der Vorgang bleibt
gesperrt, bis jemand die Firewall geprüft hat; ein Rollout pausiert).

> [!NOTE]
> **Grenzen:** IPv4, ein Netz (L2) mit gemeinsamer VIP, genau zwei Knoten. Die Replikation ist asynchron: die letzten Sekunden vor einem
> Ausfall können fehlen (die Drift-Erkennung findet Abweichungen an den Firewalls). Fällt der Standby länger aus, als das
> zurückgehaltene WAL reicht (Obergrenze 4 GB, im Mittel rund 12 Stunden), verliert er seinen Slot; der Primär läuft weiter, und
> `ha resync` baut den Standby neu auf. Firewalls, die ihre API nur bestimmten Absendern öffnen, müssen beide Knoten-Adressen zulassen.

### OPNexus aktualisieren

Ein Update ersetzt nur den Code; die Daten bleiben im Volume, die Konfiguration in
der `.env`.

**Mit `opnexus`** (eine einzelne Bash-Datei, braucht nur Docker; im Verzeichnis mit
`docker-compose.yml` und `.env`, oder `OPNEXUS_DIR=…` setzen):

| Kommando | Wirkung |
| --- | --- |
| `opnexus status` | Version, Datenbank-Revision, Zustand der Container |
| `opnexus update [VERSION]` | zieht die neuen Images **bevor** etwas angefasst wird, wechselt, wartet bis alles „gesund“ ist, sonst automatischer Rollback |
| `opnexus rollback` | stellt Version und, falls das Update die Datenbank migriert hat, die Datenbank aus dem Backup vor dem Update wieder her |
| `opnexus backup` | Sofort-Sicherung der Datenbank |
| `opnexus password [BENUTZER]` | neues Zufallspasswort setzen und anzeigen |

`status`, `update` und `rollback` brauchen Release-Images (`OPNEXUS_IMAGE_REPO`
gesetzt); `backup` und `password` funktionieren in jeder Installation.

`OPNEXUS_VERSION` in der `.env` ist die **Spur**: `1.16.0` pinnt exakt, `1.16` folgt
Patch-Releases, `1` folgt allen 1.x. Ohne Argument holt `opnexus update` die neueste
Version der Spur, mit Argument wird die Spur umgestellt. Nach einem Rollback steht
die Version fest auf dem alten Stand.

#### Die Compose-Datei kommt mit (seit 1.34)

`opnexus update` übernimmt auch die `docker-compose.yml` des Zielreleases,
damit neue Einstellungen der Dienste ankommen. Sie stammt aus dem signierten Updater-Image (nur mit `cosign` und
`cosign.pub`, wie die CLI selbst). Die bisherige Datei bleibt als `docker-compose.yml.bak-<version>` liegen, ein
Rollback legt sie zurück. Hast du die Datei **selbst angepasst** (sie weicht von der zuletzt übernommenen ab), bleibt
sie unverändert; die neue Fassung liegt dann als `docker-compose.yml.new` daneben. Eigene Anpassungen gehören deshalb
in eine `docker-compose.override.yml` im selben Verzeichnis: Compose liest sie automatisch mit, und Updates können die
Hauptdatei weiter austauschen. Beim ersten Update mit dieser Funktion ist noch keine Prüfsumme bekannt; dann wird
getauscht und `diff docker-compose.yml.bak-<version> docker-compose.yml` zeigt, was sich geändert hat.
`OPNEXUS_NO_COMPOSE_REFRESH=1` schaltet das Übernehmen ab.

**Rollback mit Datenbank-Wiederherstellung** bedeutet: alles steht auf dem Stand vor
dem Update, was danach geschrieben wurde, ist weg, und Log-Historie und
Messwerte sind leer. Vorher legt das Werkzeug eine Sicherheitskopie des jetzigen
Zustands an (`pre-rollback-….dump`), prüft die Lesbarkeit der Sicherung und stellt
bei einem Fehler die Kopie wieder her. Hat das Update die Datenbank nicht
verändert, wird nichts zurückgespielt. `OPNEXUS_UPDATE_TIMEOUT` (Sekunden, Standard
240) verlängert die Wartezeit für lange Migrationen, `OPNEXUS_NO_AUTO_ROLLBACK=1`
schaltet das automatische Zurückrollen ab.

#### Registry wechseln (nur von Hand)

Bestehende Installationen bleiben bei der Registry, die in ihrer `.env`
(`OPNEXUS_IMAGE_REPO`) steht; weder `opnexus update` noch ein Rollback, ein Restore oder ein Bundle ändert sie je.
Wer von `git.opnexus.dev/opnexus` nach `ghcr.io/opnexus-dev` (oder zurück) wechseln will, tut das getrennt von einem
Versions-Update und prüft vorher die Signatur der laufenden Version in der neuen Registry:

```bash
opnexus status                                                  # laufende Version notieren
cosign verify --key cosign.pub --insecure-ignore-tlog=true \
  ghcr.io/opnexus-dev/opnexus-backend:<laufende Version>        # gleicher Digest wie in der alten Registry
sed -i 's|^OPNEXUS_IMAGE_REPO=.*|OPNEXUS_IMAGE_REPO=ghcr.io/opnexus-dev|' .env
docker compose pull && docker compose up -d --no-build         # gleiche Images; Compose kann Backend, Frontend und Proxy neu erstellen (kurze Unterbrechung)
```

Ein Rollback startet die Vorversion mit `docker compose up --no-build`; fehlt ihr Image lokal, lädt Compose es aus
der Registry der `.env` nach. Nach einem Wechsel muss dort also auch die Vorversion liegen; prüfe das mit demselben
`cosign verify` für die Vorversion, bevor du wechselst. Fehlt ein Tag, bricht ein Update mit „Pull fehlgeschlagen —
nichts wurde verändert“ ab, ein Rollback würde scheitern.

**Aus dem Quellcode gebaute Installationen** aktualisieren mit
`git pull && docker compose up -d --build`.

**Schema-Migrationen** laufen beim Start des Backends: Liegt die Datenbank hinter der
Code-Version, entsteht **zuerst** ein Dump; schlägt er fehl, wird nicht migriert und
der Start bricht mit klarer Meldung ab. Dann läuft die Migration in einer
Transaktion, ein Fehler rollt alles zurück. Hat eine **neuere** Version die
Datenbank bereits migriert, startet ein älterer Code nicht (neuere Version starten
oder Sicherung einspielen). Ein Downgrade des Schemas gibt es nicht, der Rückweg ist
die Sicherung. Installationen bis 1.8.x gehen zuerst auf 1.9.x.

**Das Update auf 1.44** legt von selbst drei kleine Tabellen an (Migrationen 0044 bis 0046): die gespeicherte Kopie des DNS- und DHCP-Bestands (`network_inventory`), den Zustand des Cluster-Vergleichs (`network_drift_seen`: Namen und Zeiten, nie Werte) und die Zahlen des Abtasters für Bereiche und DNS (`naming_samples`: nur Zahlen, nie eine Lease). Alle drei sind rein additiv und werden nach dem ersten Start von den Hintergrundaufgaben gefüllt. Zwei Dinge können dich gleich nach dem Update überraschen: *Netzwerk › Abgleich* und der Alarm „Netzwerk-Abweichung im Cluster“ beobachten auf HA-Paaren mehr Kategorien (DHCP-Bereiche, DNS-Weiterleitungen, den DHCP-Dienst, Kea-HA), eine alte Abweichung kann also zum ersten Mal einen Alarm auslösen, und das neue Recht `hosts.leases` bekommen deine eigenen Rollen nicht automatisch.

**Das Update auf 1.45** braucht keine Migration und kein neues Recht. Der Alarm *Kea-HA: Partner nicht erreichbar* ist standardmäßig an und wirkt nur auf einer Firewall eines Clusters, auf der Kea-HA eingeschaltet ist (und nur mit dem Recht, das Kea-Log zu lesen); das Register der Routen unter Freigabepflicht hat einen Eintrag mehr (*Konfiguration jetzt zum Partner kopieren*, insgesamt 41); und ein API-Benutzer mit schmalen Rechten braucht `page-diagnostics-logs-kea` für den Zustand des Kea-Paars (siehe [API-Rechte](API-RECHTE.md)).

### Hinweis auf neue Versionen

Optional zeigt OPNexus Administratoren oben einen Hinweis, wenn eine neuere Version
veröffentlicht ist. Eingeschaltet wird das unter **Einstellungen › OPNexus-Update**
(Schalter „Versionsprüfung aktivieren“, Feed-Adresse `https://updates.opnexus.dev/latest.json`)
— ein Eingriff in die `.env` ist nicht nötig. Wer die Prüfung zentral festlegen will, kann
stattdessen `UPDATE_CHECK_URL=https://updates.opnexus.dev/latest.json` in die `.env`
schreiben; dann ist der Schalter im Webinterface gesperrt.

Standardmäßig ist das **aus**, dann macht OPNexus keine ausgehende Anfrage. Eingeschaltet
geht höchstens alle 12 Stunden (`UPDATE_CHECK_INTERVAL_HOURS`) ein einzelnes `GET` mit
dem User-Agent `OPNexus/<Version>` hinaus, ohne Instanz- oder Nutzerdaten. Ein
unerreichbarer Feed bleibt unauffällig; Vorabversionen werden nie vorgeschlagen. Der
Hinweis installiert nichts.

### Updates per Klick (optional)

Statt `opnexus update` kann ein Admin unter **Einstellungen › OPNexus-Update**
Version und Release-Notes ansehen, aktualisieren, Fortschritt verfolgen und bei Bedarf
auf die Vorversion zurücksetzen. Ein fehlgeschlagenes Update rollt automatisch
zurück.

Das ist **bewusst aus** und muss aktiviert werden, weil es Docker-Zugriff braucht:

```bash
./opnexus updater enable
```

Das trägt `COMPOSE_PROFILES=updater` in die `.env` ein, zieht das Updater-Image
und startet den Container. Unter **Rootless Docker** erkennt es zusätzlich den
Socket-Pfad und legt ihn als `DOCKER_HOST_SOCKET` in der `.env` ab — ein dort
bereits stehender Wert hat Vorrang und wird nie überschrieben. Von Hand geht es
weiterhin mit `COMPOSE_PROFILES=updater` in die `.env` und
`docker compose pull && docker compose up -d --no-build`; ausgeschaltet wird
mit `./opnexus updater disable`.

Die Versionsprüfung (Feed) schaltest du dazu im Webinterface ein, siehe oben.

#### Sicherheitsmodell

- Der **Updater** ist der einzige Container mit dem Docker-Socket, was
  root-gleichen Rechten auf dem Host entspricht. Deshalb ist er optional und klein.
  Das Backend bekommt den Socket nie.
- Er hat keinen veröffentlichten Port und ist nur aus dem Compose-Netz mit einem
  selbst erzeugten Token erreichbar.
- Er kann nur „aktualisieren auf X.Y.Z“, „zurückrollen“ und „Status“, keinen
  beliebigen Befehl. Die Zielversion muss eine stabile, neuere Version mit derselben
  Hauptversion sein und die sein, die der Release-Feed als neueste stabile meldet.
- Nur Admin-Anfragen werden weitergereicht, jede steht im Audit-Log (Typ
  „OPNexus-System“).
- **Hauptversions-Sprünge** (1.x → 2.0) lassen sich bewusst nicht per Klick auslösen:
  Release-Notes lesen, dann `opnexus update 2.0.0`.

Voraussetzungen: Release-Images und ein aktiver Release-Feed. Ein Update wechselt die
Images, **nicht** die Compose-Datei; braucht eine Version neue Compose-Einträge,
steht das in den Release-Notes.

#### Was das Risiko wirklich ist, und wie du es verkleinerst

- Wer den Updater-Container übernimmt, hat damit **Root auf dem Docker-Host**. Das ist keine Schwäche, die sich wegfiltern ließe: Ein Update muss
  Container mit eigenen Einhängepunkten anlegen können, und das allein ist schon Root-gleich. Ein Filter vor dem Docker-Socket (ein „Socket-Proxy“) würde das
  nicht ändern und wird deshalb nicht angeboten.
- Der Updater ist dagegen so klein wie möglich gehalten: kein veröffentlichter Port, nur ein eigenes Token, nur Admin-Anfragen, nur die festen Handgriffe
  oben, und die Container-Einstellungen `no-new-privileges` und eine Prozessgrenze (`docker-compose.yml`). Fremde Anfragen erreichen ihn nur über das Backend.
- **Weglassen:** Der Updater ist standardmäßig aus. Ohne ihn aktualisierst du mit `./opnexus update` von der Konsole (gleiche Prüfungen, gleiche
  Signaturkontrolle, gleicher Rückweg). Wer den Docker-Socket auf diesem Rechner nicht weiterreichen will, bleibt dabei; `./opnexus updater disable` nimmt ihn wieder weg.
- **Besser betreiben: Rootless Docker.** Läuft Docker ohne Root-Rechte (Socket unter `/run/user/<UID>/docker.sock`, wird von `./opnexus updater enable`
  erkannt und als `DOCKER_HOST_SOCKET` eingetragen), ist „Root im Updater“ nur noch der eingeschränkte Benutzer, der Docker betreibt, nicht der Host. Das ist
  die Betriebsart mit dem kleinsten Schaden, wenn der Updater doch einmal missbraucht wird.

### Datenbank-Namen

Neue Installationen legen Datenbank und Benutzer als `opnexus` an (die Namen setzen
`POSTGRES_DB` und `POSTGRES_USER`, nur beim allerersten Start eines leeren Volumes).
Eine **ältere** Installation mit anderen Namen trägt diese unverändert in die `.env`
ein, dann läuft alles wie zuvor (nachsehen mit
`docker compose exec postgres psql -U <benutzer> -l`). Umbenennen: Dienste außer
`postgres` stoppen, per `psql -U <benutzer> -d postgres` `ALTER DATABASE <alt> RENAME TO
opnexus;` und `ALTER ROLE <alt> RENAME TO opnexus;` ausführen, `POSTGRES_DB` und
`POSTGRES_USER` auf `opnexus` setzen oder entfernen und neu starten. Vorher mit
`opnexus backup` sichern.

### Zweite Instanz auf demselben Rechner

Lege das Compose-File in ein eigenes Verzeichnis, mit eigener `.env`. Wichtig ist ein eigener
Projektname (`COMPOSE_PROJECT_NAME=opnexus2`): Die Compose-Datei nennt das Projekt fest `opnexus`, und
ohne eigenen Namen teilt sich der zweite Ordner Container und Volumes mit dem ersten. Dazu: anderes `POSTGRES_PASSWORD` und `ADMIN_PASSWORD`,
abweichende `PROXY_HTTPS_PORT` (z. B. 8443), `PROXY_HTTP_PORT`, `BACKEND_PORT`,
`FRONTEND_PORT` und passendes `FRONTEND_ORIGIN`. Browser trennen Cookies nicht nach
Port: Öffne zwei Instanzen unter derselben IP in getrennten Profilen oder Fenstern.

### Deinstallieren

Wer OPNexus entfernt, ändert nichts an den Firewalls: Regeln, Aliasse, NAT, VPN und alles andere, was ausgerollt wurde, bleiben dort und wirken weiter;
verwaltet werden sie dann wieder in OPNsense.

1. Offene Rollouts bestätigen oder zurückrollen lassen, solange OPNexus noch läuft.
2. Wer die Daten behalten will: `./opnexus backup --full` und die Datei woanders ablegen.
3. Nur bei einem HA-Paar: `./opnexus ha dissolve` auf dem Primär.
4. Im Installationsverzeichnis Container, Volumes und Images entfernen. **Das löscht die Datenbank, alle gespeicherten Zugangsdaten, Schlüssel und Konfigurationssicherungen:**

```bash
docker compose --profile updater --profile overlay --profile gui --profile ha down -v --rmi all --remove-orphans
```

5. Das Installationsverzeichnis (die `.env` darin enthält das Datenbank-Passwort) und das heruntergeladene Archiv löschen.
6. Auf jeder Firewall den API-Benutzer bzw. API-Schlüssel für OPNexus löschen (**System › Access › Users**). Stand die Firewall hinter NAT, auch den
   WireGuard-Peer und die Instanz des Management-Tunnels entfernen. Weitere Dinge prüfen, die über OPNexus eingerichtet wurden, etwa Cronjobs oder Log-Ziele.
7. Wer die Zertifizierungsstelle von OPNexus in Browser oder Betriebssystem importiert hat, entfernt sie dort.

### Speicherplatz

Ein voller Datenträger lässt Postgres abstürzen, und dann steht OPNexus. Behalte den Platz auf dem Server im Blick und wisse, was wächst:

| Was | Wo | Begrenzt durch |
|---|---|---|
| Gesammelte Firewall-Logs | Datenbank | Aufbewahrung und Limit unter Einstellungen › Log-Erfassung (siehe [Logs](#logs)) |
| Ressourcen-Messwerte (CPU, Speicher, Platte je Host) | Datenbank | *Messwerte aufbewahren* (standardmäßig 30 Tage) und *Jeden Messwert behalten* (7 Tage) unter Betrieb › Messungen und Aufbewahrung, siehe unten |
| Nächtlicher Dump der eigenen Datenbank von OPNexus | Docker-Volume `postgres_backups` | Dumps, die älter als 14 Tage sind, werden automatisch gelöscht; die Log- und Messwert-Tabellen sind nicht im Dump |
| Konfigurationssicherungen der Firewalls | Docker-Volume `backups` | Je Firewall bleiben die neuesten Sicherungen erhalten (standardmäßig 30, siehe [Konfigurationssicherungen](#konfigurationssicherungen-der-firewalls)) |
| Container-Logs | Docker | Jeder Container behält höchstens 3 Dateien à 10 MB |
| Alte Images und Build-Caches | Docker | Nicht begrenzt: von Zeit zu Zeit mit `docker image prune` und `docker builder prune` aufräumen |

**Messwerte ausdünnen (seit 1.48).** Jeden Messwert behält OPNexus 7 Tage (*Jeden Messwert behalten*); danach bleibt je Firewall einer je 15 Minuten
(der erste der Viertelstunde, ein gemessener Wert, kein Mittelwert) bis zum Ende der Aufbewahrung. Kurze Spitzen sind in diesem älteren Teil nicht mehr
zu sehen. Die Diagramme der Oberfläche (24 Stunden) und die Alarme sind nicht betroffen, wohl aber `GET /api/hosts/{id}/resource-samples` mit einem
langen Zeitraum. **Beim Update wird nichts ausgedünnt, was schon gespeichert war:** nur Messwerte ab der neuen Version; die älteren verschwinden wie
bisher mit der Aufbewahrung. Bei 50 Firewalls und den Voreinstellungen sind das im Dauerbetrieb etwa 0,8 GB statt 2,6 GB (Schätzung aus dem
Lasttest). Unter *Messungen und Aufbewahrung* steht, wie viel die Messwerte belegen und wie viel die gespeicherten Einstellungen ergeben. Gelöschten
Platz gibt Postgres nicht an das Dateisystem zurück, nutzt ihn aber wieder.

Ist der Datenträger schon voll, schaffe zuerst Platz (die Docker-Aufräumbefehle oben sind der sicherste Anfang), senke dann Aufbewahrung und Limit der Logs und starte
den Stack neu. Siehe auch [Fehlerbehebung](#fehlerbehebung).

### Versionierung

OPNexus nutzt [Semantic Versioning](https://semver.org/lang/de/) (`MAJOR.MINOR.PATCH`): Ein Patch-Release behebt Fehler, ein Minor-Release bringt Funktionen und bleibt
kompatibel, ein Major-Release darf die Kompatibilität brechen. Jede Minor-Version hat einen Codenamen, ein Patch-Release behält ihn. Bis 1.38 waren es Raubvögel; ab 1.39
sind es Städte in alphabetischer Reihenfolge (Amsterdam, Berlin, Copenhagen, Dublin, …). Die laufende Version steht im Footer, in den Einstellungen und auf der About-Seite;
alle Änderungen stehen im [Changelog](../CHANGELOG.md). Welchen Versionen eine Installation folgt, bestimmt `OPNEXUS_VERSION` (siehe [OPNexus aktualisieren](#opnexus-aktualisieren)).

---

## Sicherheit

- **Verschlüsselung:** HTTPS über den Proxy; Backend und Frontend lauschen nur
  lokal. Cookie `Secure`/`HttpOnly`/`SameSite=Lax`. Das Backend lehnt schreibende
  Anfragen ab, deren `Origin`/`Referer` nicht derselbe Host oder in `FRONTEND_ORIGIN`
  gelistet ist.
- **Header:** HSTS, `Content-Security-Policy` (nur eigener Ursprung),
  `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`;
  `Server` und `X-Powered-By` entfernt; API-Antworten `no-store`.
- **Firewall-Verbindungen:** nur HTTPS, Zertifikat festsetzbar (Pinning), Secrets
  nur als Dateien.
- **Passwörter:** Argon2id; Anmeldesperre; Passwortwechsel beendet alle Sitzungen. Optional: [Abmelden bei Untätigkeit](#anmeldung) und ein [vorgeschriebener zweiter Faktor](#zwei-faktor-anmeldung).
- **Geheimnisse außerhalb der Datenbank:** API-Secrets, VPN-Schlüssel,
  Zertifikatsschlüssel, ACME-Kontodaten, Zwei-Faktor, Webhook-/SMTP-Zugangsdaten.
  Im Verlauf und im Audit stehen nie Klartext-Geheimnisse.
- **Audit:** Einträge sind per Datenbank-Trigger gegen Ändern und Löschen geschützt; was nicht erfasst wird, steht unter [Audit](#audit).
- **Rollen:** der Nur-Lesen-Schutz gilt serverseitig, nicht nur in der Oberfläche.
- **Fremde Dateien:** Der Import von Konfigurationsdateien liest YAML nur als Daten
  (keine Anker, Tags, Merge-Schlüssel oder Mehrfach-Dokumente), begrenzt Größe und
  Tiefe, prüft jedes Feld streng und ist Admins vorbehalten.
- **Keine Telemetrie.** OPNexus verbindet sich nur mit deinen Firewalls und mit den
  Benachrichtigungszielen, die du einrichtest; der Versionshinweis ist optional.
- **Fehlerdetails:** Rohe Antworttexte der Firewalls bei Verbindungsfehlern werden nicht
  an Benutzer weitergegeben, auch nicht an Nur-Lesen-Konten.

Sicherheitslücken meldest du vertraulich an **security@opnexus.dev**
(siehe [SECURITY.md](../SECURITY.md)).

---

## Fehlerbehebung

| Symptom | Ursache und Lösung |
| --- | --- |
| Eine Seite sagt, dass OPNexus nicht erreichbar ist, und lädt sich selbst neu (seit 1.48) | Der Proxy läuft, aber das Backend oder seine Datenbank nicht (Neustart, Update, volle Platte). Warte; bleibt es, prüfe `docker compose ps`, die Protokolle und den freien Platz. `GET /api/health` meldet `db` als `ok` oder `down`. |
| Browser warnt vor dem Zertifikat | Die interne CA ist noch nicht importiert, siehe [Zugriff aus dem Netz und TLS](#zugriff-aus-dem-netz-und-tls). |
| Anmeldung schlägt trotz richtigem Passwort fehl, im Netzwerk-Tab steht ein CORS-Fehler | `FRONTEND_ORIGIN` passt nicht zur aufgerufenen Adresse. Exakten Ursprung eintragen (`https://…`, ohne Schrägstrich am Ende). |
| Passwort vergessen | `./opnexus password` |
| Zwei-Faktor-Gerät und Wiederherstellungscodes verloren | Anderer Admin setzt es zurück, sonst `docker compose exec backend python -m app.reset_2fa <benutzer>`. |
| Host „offline“, Detail nennt Verbindung/Zertifikat | Adresse, API-Key und Rechte prüfen; die Firewall muss die Weboberfläche vom OPNexus-Server aus erlauben. Meldet der Host „Zertifikat passt nicht zum festgesetzten“, hat die Firewall ihr Zertifikat erneuert: unter Firewalls › Bearbeiten erneut abrufen und bestätigen. |
| Firewall online, aber Firmware-Info oder Log-Erfassung schlagen fehl, im Log „beschädigte HTTP-Antwort“ / `malformed chunk footer` | Siehe [kTLS bei OPNsense 26.x](#ktls-bei-opnsense-26x). |
| Outbound-NAT-Rollout wird mit `OUTBOUND_MODE_BLOCKS_PUSH` abgelehnt | Gewollt: die Firewall steht auf „Automatic“. In OPNsense unter Firewall › NAT › Outbound auf „Hybrid“ stellen. |
| Änderung an der Schnittstellen-IP wird gesperrt | Die IP-Konfiguration per API gibt es erst ab OPNsense 26.7.6. |
| Nach einer Netzwerkänderung ist die Firewall nicht mehr erreichbar („angewendet, nicht prüfbar“) | Neue Adresse unter Firewalls › Bearbeiten eintragen. Notfalls die Sicherung vor der Änderung verwenden. |
| Aktion gesperrt, Meldung nennt offene Wartung, Wiederherstellung oder offenen Rollout | Zuerst den offenen Vorgang bestätigen, abschließen oder abbrechen. |
| Beide Knoten stehen im CARP-Wartungsmodus | An dem Knoten, der zuerst herabgestuft wurde, „Normalbetrieb herstellen“; hängt der Vorgang, „Vorgang abbrechen“. |
| Backend startet nicht, Meldung zur Datenbank-Revision | Die Datenbank wurde von einer neueren Version migriert. Neuere Version starten oder eine Sicherung einspielen. |
| Backend startet nicht, Migrations-Backup fehlgeschlagen | Platz auf `postgres_backups` und Version des Postgres-Servers prüfen (Dump und Server brauchen dieselbe Hauptversion). |
| `docker compose up -d` bricht ab („dependency failed to start“); Backend und `postgres-backup` starten in einer Schleife neu, im Log „password authentication failed“ | Das Datenbank-Volume stammt aus einem früheren Versuch und hat ein anderes Passwort (`POSTGRES_PASSWORD` gilt nur beim ersten Start; der Projektname `opnexus` ist für jeden Ordner derselbe). Ursprüngliches Passwort in die `.env` eintragen oder, ohne Daten, `docker compose down -v` und neu starten (löscht die Datenbank). |
| Backend startet nicht, Log: Datenbank-Host nicht auflösbar | `POSTGRES_PASSWORD` enthält Sonderzeichen, die in der Verbindungsadresse stören (neuere Versionen kodieren das Passwort selbst, ältere nicht). Sicher sind Buchstaben und Ziffern, z. B. `openssl rand -hex 24`. |
| Alles wird langsam oder Postgres startet neu | Datenträger voll: Platz schaffen, Log-Aufbewahrung und -Limit senken. |
| Zeitfilter in den Logs sind verschoben | Die Firewall steht nicht auf UTC, die Zeitstempel sind unkorrigiert. |

### kTLS bei OPNsense 26.x

**Symptom:** Firmware-Info und Log-Erfassung schlagen fehl, obwohl die Firewall online
ist und kleine Abfragen funktionieren; im Backend-Log steht `malformed chunk footer`
oder „beschädigte HTTP-Antwort“, in der Oberfläche ein 502.

**Ursache:** OPNsense 26.7 verschlüsselt TLS im Kernel (kTLS,
`kern.ipc.tls.enable=1`). In manchen Umgebungen (z. B. Proxmox/virtio) werden dadurch
Antworten ab etwa 64 KiB beim Abruf von einem *anderen* Rechner verfälscht. Das ist
kein Fehler in OPNexus.

**Lösung:** Auf der Firewall unter *System › Einstellungen › Tunables* den Eintrag
`kern.ipc.tls.enable` mit Wert `0` anlegen und anwenden. Er wirkt sofort und bleibt
nach einem Neustart erhalten. Alternativ legt ihn OPNexus unter
*Firewall-System › Grundeinstellungen › Tunables* an.

---

## Grenzen

- **Keine Mehrmandantenfähigkeit**, keine Organisationen.
- **Kein IP-Allowlisting, keine Passkeys/WebAuthn;** die Sitzungsdauer beträgt standardmäßig 30 Tage.
- **Regeln:** Export und Import als YAML gibt es für die zentralen Objekte
  ([Konfiguration als Code](#konfiguration-als-code-yaml-git-ci)); nicht dabei sind
  Hosts, VPN, Netzwerkobjekte und Zertifikate. Keine Konfigurations-Templates oder
  Policy-Pakete mit atomarem Commit auf den Firewalls. Der Regel-Drift-Abgleich nutzt
  einen Fingerabdruck und ist kein vollständiger Feld-für-Feld-Vergleich.
- **Automatischen Rollback** (eine Bestätigungsfrist) gibt es für das Ausrollen von Regeln (auch
  Hierarchie-Regeln, Verschieben der Reihenfolge und Regel-Bereinigung), Aliasen, Kategorien,
  Port-Forwards, 1:1-, Outbound- und NPTv6-NAT, Firewall-Konten und -Gruppen, IDS/IPS-Profilen sowie
  Tunables und Log-Zielen, die auf mehrere Firewalls ausgerollt werden; Blueprints und
  Basislinien-Korrekturen nutzen dieselben Fristen. Ein Laufzeit-Tunable, nach dem die Firewall nicht
  mehr gesund ist, wird sofort zurückgesetzt. Mit [Guarded Change](#guarded-change-beta) (Beta) auch
  für dessen Änderungsarten. Ohne das gibt es **keinen automatischen Rollback** beim Löschen einer
  Regel, eines Alias oder NAT-Eintrags, bei VPN, Zertifikaten, den übrigen Netzwerk-, DNS- und
  DHCP-Änderungen, Plugin-Aufträgen und Firmware-Updates.
- **Wiederherstellung** einer Firewall-Sicherung ist eine geführte Übergabe an
  OPNsense, keine Ausführung durch OPNexus.
- **Logs:** kein Live-Streaming (Polling im Sekundenbereich), die Freitextsuche ist
  eine einfache Teilstring-Suche ohne Index.
- **Geplante Wartung und Rollouts:** Rollouts kennen keine Zielversion „von außen“
  (OPNsense installiert immer die neueste angebotene). Den Rückweg zur alten Version gibt es
  nur auf Firewalls mit ZFS und nur geführt von Hand ([Rückweg](#zurück-zur-vorherigen-firmware)),
  er setzt auch die Konfiguration zurück; ein Rollout macht ihn nie von selbst.
  Major-Upgrade-Rollouts sind nur gegen eine nachgestellte Firewall getestet. Die
  Gesundheitsprüfung sieht die Firewall aus Sicht der Verwaltung; die optionalen
  Erreichbarkeitsproben prüfen, was die Firewall selbst erreicht, nicht den Verkehr
  durch sie hindurch.
- **Dienste:** keine Auswahlliste, alle Dienste sind steuerbar.
- **VPN:** Umfang je Verfahren siehe [VPN](#vpn-ipsec-openvpn-wireguard).
- **Zertifikate:** kein Ausrollen auf mehrere Hosts, keine Verwaltung von DNS-Providern
  und Nachbearbeitungs-Aktionen, kein eigener Erneuerungs-Scheduler.
- **Netzwerk:** keine Vorlagen über mehrere Firewalls (auch nicht für DNS und
  DHCP), kein automatisches Rolling-Apply auf CARP-Paaren (nur das Übertragen auf
  den Partner per Klick; auf der Sync-Quelle eines synchronisierten Unbound erledigt
  das die OPNsense-Synchronisation), keine Änderungen an Kea DHCPv6 (der Kea-DDNS-Agent und die DDNS-Felder von DHCPv4-Subnetzen lassen sich seit 1.46 ändern, nicht in einer Sammeländerung), und von der Kea-Hochverfügbarkeit nur die Peers und die drei HA-Felder. **DNS:** Host-Aliase
  (Alias-Namen eines Eintrags), Zugriffslisten, Blocklisten-Richtlinien und die Unbound-Einstellungen
  werden ab 1.44 verwaltet (die Blocklisten selbst, ihr Inhalt und die Typliste bleiben in OPNsense), und der Weiterleitungs-Test
  deckt nur einfache Weiterleitungen auf Port 53 ab, kein DNS over TLS. **DHCP:** Der
  ISC-Server wird nur angezeigt (keine Änderungen), einzelne Leases lassen sich nur bei Kea
  vergessen (seit 1.46, nicht bei ISC oder dnsmasq), die Prüfungen gelten nur für IPv4, und die Lease-Tabelle zeigt höchstens
  2.000 Leases. Das MCP-Werkzeug `search` liefert keine DNS-Namen. Die ganze Liste dessen, was nicht gebaut ist, steht in [DNS und DHCP: Rechte, Assistent, Datenschutz und Grenzen](#dns-und-dhcp-rechte-assistent-datenschutz-und-grenzen).
- **Übernommene Regeln** gelten je Firewall einzeln: wer eine übernommene Regel
  zusätzlich auf einen weiteren Host zielt, legt dort eine zweite, doppelte Regel an
  (die Vorschau zeigt „create“).

---

## Bedienung, Sprache, Barrierefreiheit

- **Navigation:** seit 1.48 sieben Gruppen (Flotte, Regelwerk, Netzwerk, VPN, Firewall-System, Überwachung, Verwaltung) mit Untermenü; unterhalb von etwa
  1150 px nur Symbole mit Tooltip. Auf dem Smartphone passen sich Formulare,
  Tabellen und Dialoge an.
- **Tabellen sortieren:** Klick auf die Spaltenüberschrift; wo Spalten eingeklappt sind (Telefon, Tablet), nimmst du *Sortieren nach*. Die DHCP-Listen
  sortieren nach Adresse, Netz, Hostname und MAC-Adresse, IPv4- und IPv6-Adressen nach ihrem Wert.
- **Schnellsuche:** `Strg`/`⌘` + `K` oder der Such-Knopf. Findet Seiten, Hosts und
  Inhalte (Regeln, Aliase, NAT, VPN, DNS-Namen, …) und springt direkt dorthin.
- **Hinweise** stehen als Info-Symbole und Tooltips statt als Textblöcke, sie
  erscheinen bei Hover, Tastaturfokus und Tippen und schließen mit `Esc`.
- **Darstellung:** Hell, Dunkel oder System, pro Konto gespeichert.
- **Präsentationsmodus:** `Alt+Shift+P` ersetzt Namen und Adressen durch Platzhalter für Screenshots und geteilte Bildschirme und sperrt Änderungen ([Präsentationsmodus](#präsentationsmodus-seit-146)).
- **Sprache:** Deutsch oder Englisch, pro Konto (Einstellungen › Passwort & 2FA › Sprache). Ohne gespeicherte Wahl folgt OPNexus
  der Browsersprache: Deutsch bei einem deutschen Browser, sonst Englisch. Die Wahl gilt sofort und wird auf allen Geräten übernommen. Alles, was OPNexus
  sagt, gibt es in beiden Sprachen: Seiten, Meldungen und Fehlertexte (auch die Fließtexte von Ausroll-Vorschauen, Wartung und Audit-Einträgen),
  Benachrichtigungen (eigene Einstellung, siehe Benachrichtigungen), der Befehl `opnexus` samt den Konsolenwerkzeugen
  dahinter (`OPNEXUS_LANG=de|en`, sonst die Locale) und der HA-Agent. Server-Logs sind englisch. Nur Texte, die OPNsense selbst
  zurückgibt (Fehlermeldungen der Firewall), bleiben so, wie die Firewall sie geschrieben hat.
- **Barrierefreiheit:** Ziel ist WCAG 2.2 AA: vollständige Tastaturbedienung mit
  Sprunglink, sichtbarem Fokus, Dialogen mit Fokusfalle, wechselnden Seitentiteln und
  Kontrasten in beiden Darstellungen. Ein Test mit einem echten Screenreader steht
  noch aus.

---

## Lizenz und Datenschutz

OPNexus steht unter der **GNU Affero General Public License v3.0** (AGPL-3.0, siehe [LICENSE](../LICENSE)),
einer von der OSI anerkannten Open-Source-Lizenz:

- **Erlaubt:** kostenlos herunterladen, Quellcode ansehen, anpassen, einsetzen und
  weiterverkaufen, auch geschäftlich: in einer Firma für die eigenen Firewalls oder als
  Dienstleister für die Firewalls deiner Kunden.
- **Bedingung:** Wer eine veränderte Version weitergibt oder anderen über ein Netzwerk
  zur Verfügung stellt (etwa als gehosteten Dienst), muss ihnen den Quelltext seiner
  Änderungen unter derselben Lizenz anbieten. Unverändert genutzt oder nur für das
  eigene Personal angepasst entsteht diese Pflicht nicht.
- **Vorgeschichte:** Die Versionen bis einschließlich 1.45.x standen unter der PolyForm
  Shield License 1.0.0; Kopien, die du schon hast, bleiben unter den Bedingungen, mit
  denen du sie bekommen hast.

Diese Zusammenfassung ersetzt nicht den Lizenztext. Beiträge: siehe `CONTRIBUTING.md` und `CLA.md`.

**Datenschutz:** OPNexus wird von dir selbst betrieben und hat keine Telemetrie. Alle
Daten liegen auf deinem Server. Ausgehende Verbindungen gehen nur zu deinen
Firewalls, zu eingerichteten Benachrichtigungszielen und, falls aktiviert, zum
Versionshinweis.

```
Required Notice: Copyright 2026 Julian Boldt (https://opnexus.dev)
```
