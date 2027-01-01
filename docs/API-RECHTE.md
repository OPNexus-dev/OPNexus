# OPNsense-Rechte für den API-Benutzer von OPNexus

OPNexus arbeitet mit dem API-Schlüssel eines OPNsense-Benutzers. Der einfachste Weg ist ein Benutzer in der Gruppe `admin`
(oder mit dem Recht **All pages**). Wer das nicht möchte, kann dem Benutzer einzelne Rechte geben. Diese Seite sagt, welche.

> **Wichtig:** OPNsense-Rechte gelten für ganze Bereiche und sind **nicht „nur lesend“**. „Firewall: Rules [new]“ erlaubt
> auch das Anlegen und Löschen von Regeln, „Diagnostics: Configuration History“ auch das Herunterladen der kompletten
> Konfiguration. Ein reines Lese-Profil lässt sich in OPNsense deshalb nicht bauen. Gib einem API-Benutzer nur die Rechte
> der Funktionen, die du in OPNexus wirklich nutzt.

## So gibst du die Rechte

In OPNsense unter **System › Access › Users** den Benutzer öffnen, bei **Effective Privileges** die Rechte aus der Tabelle
auswählen und speichern. Der Name steht in der Spalte „Recht“, die interne ID in der Spalte daneben. Bei einem HA-Paar
prüfst du, dass der Benutzer mit denselben Rechten auf **beiden** Knoten vorhanden ist: OPNexus trägt jeden Knoten mit
einem eigenen Schlüssel ein.

Fehlt ein Recht, zeigt OPNexus das als Alarm **„API-Rechte fehlen“** (siehe Handbuch, Alarme) mit dem Namen des Rechts.

## Die Rechte je Funktion

Ein Recht in der Tabelle genügt für alle genannten Aktionen der Funktion. Steht dort „oder“, reicht eines der Rechte.

### Verbindung, Status und Überwachung (Firewall anlegen, Messwerte, Alarme)

| Wofür | Recht | ID |
| --- | --- | --- |
| Firewall anlegen und Erreichbarkeit, CARP-Status | Interfaces: Virtual IPs: Status | `page-status-carp` |
| Speicher, Last, Datenträger, Swap, CPU, Verbindungsliste | Lobby: Dashboard | `page-system-login-logout` |
| Schnittstellen-Zähler | Diagnostics: Netstat | `page-diagnostics-netstat` |
| Schnittstellen-Übersicht | Status: Interfaces | `page-status-interfaces` |
| Gateway-Zustand | System: Gateways **oder** System: Static Routes | `page-system-gateways` / `page-system-staticroutes` |
| Dienste anzeigen (und starten, stoppen, neu starten) | Status: Services | `page-status-services` |
| Firewall-Log einlesen | Diagnostics: Logs: Firewall: Live View | `page-diagnostics-logs-firewall-dynamic` |

Das sind die Rechte, mit denen die Überwachung und die Alarme laufen.

Der Verbindungstest beim Anlegen einer Firewall (1.48) liest nur und prüft sechs dieser Rechte, jeweils als „vorhanden“, „fehlt“
oder „unklar“: Interfaces: Virtual IPs: Status, Firewall: Rules [new], Firewall: Aliases, Lobby: Dashboard, System: Gateways und
Status: Services. Alle übrigen Rechte prüft er nicht.

### Regeln, Aliase, NAT

| Wofür | Recht | ID |
| --- | --- | --- |
| Regeln lesen, anlegen, ändern, löschen, verschieben, anwenden | Firewall: Rules [new] | `page-filter-api` |
| Regel-Nutzung (Treffer-Verlauf, Regel-Analyse): Zähler je Regel | Firewall: Rules | `page-firewall-rules` |
| Regel-Nutzung: Regelwerk des Paketfilters | Diagnostics: Firewall statistics | `page-diagnostics-pf-info` |
| Aliase **lesen** | Firewall: Aliases **oder** Firewall: Alias: Edit | `page-firewall-aliases` / `page-firewall-alias-edit` |
| Aliase anlegen, ändern, löschen, anwenden | Firewall: Alias: Edit | `page-firewall-alias-edit` |
| Verwendung eines Alias suchen | Diagnostics: PF Table IP addresses | `page-diagnostics-tables` |
| GeoIP-Datenbank prüfen (1.48; `GET /firewall/alias/getGeoIP`) | Firewall: Aliases **oder** Firewall: Alias: Edit | `page-firewall-aliases` / `page-firewall-alias-edit` |
| Geladene Tabelle eines URL-/GeoIP-Alias prüfen (1.48; `findReferences`); ohne das Recht steht die eigene Adresse auf „nicht geprüft“ | Diagnostics: PF Table IP addresses | `page-diagnostics-tables` |
| Sperrliste: *Verbindungen beenden* (1.48; `POST /diagnostics/firewall/kill_states`) | Diagnostics: Show States | `page-diagnostics-showstates` |
| Sperrliste: einrichten, ausrollen und abgelaufene Sperren selbst aufheben (1.48; ein Alias und zwei Block-Regeln) | Firewall: Alias: Edit **und** Firewall: Rules [new] | `page-firewall-alias-edit`, `page-filter-api` |
| Sperrliste: beim Sperren prüfen, unter welcher Adresse die Firewall OPNexus sieht (1.48; `pf_states`, `query_states`); ohne das Recht muss man die Warnung dazu bestätigen | Diagnostics: Show States | `page-diagnostics-showstates` |
| Kapazitätsprüfung beim Alias-Ausrollen und Karte „Kapazität“ (seit 1.43): Tabellengrenze und belegte Einträge | Firewall: Aliases **oder** Firewall: Alias: Edit | `page-firewall-aliases` / `page-firewall-alias-edit` |
| Kapazitätsprüfung: Zustände aktuell und Grenze | Lobby: Dashboard | `page-system-login-logout` |
| Schnittstellen-Gruppen lesen | Firewall: Groups | `page-interfaces-groups-edit` |
| Port-Forwarding (Destination NAT) | Firewall: NAT: Destination NAT | `page-firewall-nat-portforward-edit` |
| 1:1-NAT | Firewall: NAT: 1:1 | `page-firewall-nat-1-1-edit` |
| NPTv6 (IPv6-Präfixübersetzung, seit OPNsense 24.1; lesen, anlegen, ändern, löschen, anwenden) | Firewall: NAT: NPTv6 | `page-firewall-nat-npt` |
| Outbound-NAT (Source NAT) | Firewall: NAT: Source NAT | `page-filter-snat-api` |
| Kategorien (seit 1.47; anlegen, ändern, löschen) | Firewall: Categories | `page-firewall-categories` |

NPTv6 gibt es erst ab OPNsense 24.1: Auf einer älteren Firewall zeigt die Vorschau „kennt kein NPTv6“ und rollt nicht aus. Fehlt nur das Recht
`page-firewall-nat-npt`, sagt die Vorschau das ebenfalls (die Firewall antwortet 403) und blockiert das Ausrollen auf diese Firewall.

Die Kategorien **lesen** geht auch mit den Rechten „Firewall: Rules“ oder „Destination NAT“ (die Firewall nennt die Leseschnittstelle dort, OPNexus fragt
beide Schreibweisen). Zum **Anlegen, Ändern und Löschen** braucht der API-Benutzer `page-firewall-categories`; fehlt es, sagt die Vorschau das und blockiert das
Ausrollen auf diese Firewall.

Das getrennte Recht „Firewall: Rules“ (ohne „[new]“) deckt die Regel-Endpunkte **nicht** ab, nur die Regel-Zähler und die
Kategorien. Ohne die zwei Rechte zur Regel-Nutzung fehlen Treffer-Verlauf und Regel-Analyse, der Rest läuft.

Die Kapazitätsprüfung braucht kein neues Recht. Fehlt das Recht für die Tabellengrenze, wird die Prüfung als „nicht prüfbar“ gezeigt und blockiert
nie; fehlt nur das Dashboard-Recht, fehlen allein die Zustände (sie ändern das Urteil nie). Die Rechte **in OPNexus** (zum Beispiel
`approvals.*`, `policy.recertify`) stehen nicht hier, sondern in der Rollentabelle des Handbuchs.

### Netzwerk (Schnittstellen, Routing, DNS, DHCP)

| Wofür | Recht | ID |
| --- | --- | --- |
| Schnittstellen zuweisen | Interfaces: Assign network ports | `page-interfaces-assignnetworkports` |
| VLAN | Interfaces: VLAN | `page-interfaces-vlan-edit` |
| Virtuelle IPs (CARP, Alias) anlegen und ändern | Interfaces: Virtual IPs: Settings | `page-firewall-virtualipaddress-edit` |
| Bridge / LAGG / Loopback / GRE / GIF / VXLAN | Interfaces: Bridge / LAGG: Edit / Loopback / GRE / GIF / VXLAN | `page-interfaces-bridge-edit`, `page-interfaces-lagg-edit`, `page-interfaces-loopback`, `page-interfaces-gre-edit`, `page-interfaces-gif-edit`, `page-interfaces-vxlan` |
| Gateways | System: Gateways | `page-system-gateways` |
| Gateway-Gruppen | System: Gateway Groups | `page-system-gatewaygroups` |
| Statische Routen | System: Static Routes | `page-system-staticroutes` |
| Dnsmasq (DHCP-Hosts, Bereiche, DNS-Weiterleitung) | Services: Dnsmasq DNS/DHCP: Settings | `page-services-dnsforwarder` |
| Kea DHCPv4 | Services: DHCP: Kea(v4) | `page-dhcp-kea-v4` |
| dnsmasq und Kea: Leases lesen (1.44) | dasselbe Recht wie in den zwei Zeilen darüber; dnsmasq und Kea haben kein reines Leserecht, ein Benutzer, der Leases lesen darf, darf dort auch schreiben (aus den ACL-Mustern `api/dnsmasq/*` und `api/kea/*` abgeleitet, nicht live geprüft) | – |
| DHCP-Optionen, Netzwerk-Boot und Tags anlegen, ändern, löschen (1.44) | dasselbe Recht wie die Zeilen „Dnsmasq“ und „Kea DHCPv4“ darüber, kein zusätzliches: Services: Dnsmasq DNS/DHCP: Settings (`dnsmasq/settings/*_option`, `*_boot`, `*_tag`) und Services: DHCP: Kea(v4) (`kea/dhcpv4/*_option`); beide Dienste lesen vor dem Löschen die Objekte, die auf eine Option oder ein Tag verweisen (Suche und einzelnes Abrufen), und der Hinweis „Clients nutzen die Boot-Werte“ liest die Leases mit den Regeln der Lease-Tabelle (nur Adressen, nichts wird gezeigt oder gespeichert). Die Aufrufnamen sind die der Firewall 26.7.10 in der Schreibweise `snake_case` (aus Modell und Controller; ein Lauf gegen eine echte Firewall steht aus: `UNCHECKED`) | `page-services-dnsforwarder`, `page-dhcp-kea-v4` |
| Kea-Einstellungen ändern (1.44) | dasselbe Recht wie „Kea DHCPv4“ darüber, kein zusätzliches: Services: DHCP: Kea(v4) (`kea/dhcpv4/get`, `kea/dhcpv4/set` mit vier Feldern, `kea/service/reconfigure`; in einem Laborlauf gegen eine echte Firewall bestätigt). Für die Schutzprüfung liest die Vorschau zusätzlich, was die Seiten ohnehin lesen: die Schnittstellen und Kea-Subnetze und -Reservierungen, die Dienste von dnsmasq und ISC (Status und Konfiguration, nur lesend), einzelne Subnetze (die alten Router-, DNS- und NTP-Werte) und, nur wenn ein Netz seinen Dienst verliert, die Leases mit den Regeln der Lease-Tabelle (nur Zahlen, nichts wird gezeigt oder gespeichert) | `page-dhcp-kea-v4` |
| Flotten-Einstellungen: Matrix der Systemeinstellungen, Benutzer und Gruppen (1.47; `GET /api/fleet-settings`, `GET /api/fleet-settings/accounts`) | **keine Rechte auf der Firewall und kein Aufruf bei ihr:** gelesen wird nur die zuletzt gespeicherte config.xml aus der Sicherung (siehe „ISC-DHCP: Bereiche …“: dieselbe Datei, dasselbe Recht beim Sichern). In OPNexus braucht die Matrix `hosts.read`, die Benutzer- und Gruppenzeilen zusätzlich `hosts.accounts` (Personendaten, geheim, kein Token unterhalb von *admin*, über MCP gesperrt; jeder Abruf wird ohne Inhalt im Audit festgehalten). Aus den Benutzern und Gruppen liest OPNexus nur Name, „deaktiviert“ und „hat einen zweiten Faktor“, nie Hash, Schlüssel oder OTP-Startwert | – |
| Basislinien: Vergleich der neuesten Sicherung mit einer freigegebenen Basislinie (1.47; `GET /api/baselines`, `GET /api/hosts/{id}/baseline`, `…/diff`, `POST`/`DELETE …/baseline`, `POST …/baseline/compare`) | **keine Rechte auf der Firewall und kein Aufruf bei ihr:** gelesen werden nur die in OPNexus gespeicherten Sicherungsdateien (dieselbe Datei und dasselbe Recht wie beim Sichern, siehe „ISC-DHCP: Bereiche …“); der nächtliche Vergleich und die Seite fragen keine Firewall. In OPNexus: Lesen `backups.read`, Setzen, Beenden und Vergleichen `backups.baseline`; die Werte von Benutzern und Gruppen zusätzlich `hosts.accounts` (Audit ohne Inhalt, über MCP gesperrt). Geheimnisse (Passwörter, Schlüssel) gibt die Seite nie aus, nur „Geheimnis geändert“ | – |
| Git-Export der Sicherungen (1.47; `GET`/`PUT /api/settings/git-export`, `POST /api/settings/git-export/run`) | **keine Rechte auf der Firewall und kein Aufruf bei ihr:** der Export liest nur die in OPNexus gespeicherten Sicherungsdateien und schreibt die bereinigte Konfiguration (Geheimnisse als Kennzeichen, Rohsicherungen nie) in ein Repository auf dem OPNexus-Server. In OPNexus: Lesen `settings.view`, Ändern und „Jetzt exportieren“ `backups.settings` (beides nur Administratoren; die Zugangsdaten zum Remote werden nie ausgegeben) | – |
| Berichte nach Zeitplan per E-Mail (1.47; `GET`/`POST /api/report-schedules`, `GET /api/report-schedules/summary`, `PUT`/`DELETE /api/report-schedules/{id}`, `POST /api/report-schedules/{id}/send`) | **keine Rechte auf der Firewall und kein Aufruf bei ihr:** Die Berichte werden aus den in OPNexus gespeicherten Daten gebaut (Audit, Sicherheitslage, Regel-Lebenszyklus, Basislinien). In OPNexus: Lesen `reports.read` (geheim: enthält Empfängeradressen, kein Token unterhalb des Admin-Umfangs), Planen, Ändern, Senden, Löschen `reports.plan`; zusätzlich das Leserecht des Berichts (`audit.read`, `security.read`, `policy.read`, `backups.read`), zur Fälligkeit mit den dann gültigen Rechten des planenden Kontos noch einmal geprüft. Empfänger außerhalb der bekannten Empfänger und die Gerätegruppe nur mit `settings.write`. Audit je Versand ohne Inhalt. Der Versand geht über den eingerichteten SMTP-Server, nicht über die Firewall | – |
| Basislinien: Abweichung korrigieren (1.47; `GET /api/hosts/{id}/baseline/fix-plan`, `POST …/baseline/fix/preview`, `POST …/baseline/fix`, `POST …/baseline/fix/{id}/confirm`, `POST …/baseline/fix/network-batch`) | **dieselben Rechte wie das Ausrollen des jeweiligen Objekts, kein zusätzliches:** Der Plan liest nur gespeicherte Sicherungsdateien (kein Aufruf bei der Firewall). Die Vorschau liest das Objekt mit derselben Suche, die auch die Übernahme verwendet (Regeln: Firewall: Rules; Aliase, Port-Forwarding, 1:1-NAT, NPTv6 und Outbound-NAT: dieselben Zeilen wie oben). Die Korrektur schreibt das Objekt mit denselben `set…`-Aufrufen und dem Anwenden wie das Ausrollen zurück, bei Outbound-NAT zusätzlich mit dem Lesen des NAT-Modus. Die DNS-Zeilen gehen als Sammeländerung durch die vorhandenen Rechte der Zeilen für Unbound weiter oben. In OPNexus: Plan `backups.read`, Vorschau und DNS-Zeilen `hosts.prepare`, Korrektur `policy.deploy` **und** `backups.baseline` (Freigabepflicht wie bei jedem Ausrollen), Bestätigen `policy.write` | – |
| ISC-DHCP: Leases lesen (Plugin, 1.44) | Services: ISC DHCPv4: Leases | `page-status-dhcpleases` |
| ISC-DHCP: Bereiche und statische Zuordnungen lesen (1.44) | Diagnostics: Configuration History (OPNexus lädt die config.xml und liest nur den DHCP-Abschnitt) | `page-diagnostics-configurationhistory` |
| ISC-DHCP: Migrationsbericht nach Kea oder dnsmasq (nur lesend, 1.44) | dasselbe Recht wie in der Zeile darüber (Diagnostics: Configuration History); OPNexus schreibt nichts. Im Bericht erscheinen Zuordnungen nur mit `hosts.leases` und die vorgeschlagenen Objekte (mit Optionswerten wie Boot-Datei, TFTP-Server, LDAP-URL) nur mit `hosts.prepare`; MCP `api_get` sperrt den Pfad `/api/hosts/{id}/dhcp/migration` | `page-diagnostics-configurationhistory` |
| ISC-DHCP: Kea-Objekte aus dem Migrationsbericht anlegen (Stufe 2, 1.44) | **keine zusätzlichen Rechte:** die Vorbereitung liest nur (ISC-Konfiguration wie in der Zeile darüber, Kea-Subnetze und -Reservierungen, Kea-Einstellungen, Kea-Dienststatus, Sync-Rolle) und schreibt nichts; das Anlegen läuft als gewöhnliche Sammeländerung (`network.batch_execute`, Quelle `migration`) mit den Rechten der Zeile „Kea DHCPv4“ (`kea/dhcpv4/set`, `kea/service/reconfigure`) und `hosts.prepare` bzw. der Freigabepflicht von OPNexus. Reservierungen (MAC-Adressen) nur mit `hosts.leases`; MCP `api_get` sperrt den Pfad `/api/hosts/{id}/dhcp/migration` auch hier; OPNexus schaltet Kea nicht ein | `page-dhcp-kea-v4` |
| Gespeicherte DHCP-Konfiguration alle 15 Minuten (1.44) | keine zusätzlichen Rechte: dieselben Lese-Aufrufe wie die Netzwerk-Seiten (Schnittstellen, virtuelle IPs, dnsmasq-Hosts und -Bereiche, Kea-Subnetze und -Reservierungen, Kea-Einstellungen, Dienstliste). Die ISC-Daten kommen aus der neuesten lokalen Sicherung (höchstens 7 Tage alt), nicht aus einem eigenen Download | – |
| Adressübersicht: live nach Leases suchen, freie Adressen mit Leases (1.44) | keine zusätzlichen Rechte: dieselben Lease-Aufrufe wie die Lease-Tabelle (siehe oben, nur mit `hosts.leases` in OPNexus; das gilt auch für `GET /api/hosts/{id}/dhcp/free`, das für ein Konto mit `hosts.leases` die Leases der Firewall live liest). Suche, Konflikte und freie Adressen ohne Leases lesen nur die gespeicherten Kopien und fragen die Firewall nicht | – |
| Unbound: Host-Überschreibungen lesen, anlegen, ändern, löschen | Services: Unbound DNS: Edit Host and Domain Override **oder** Services: Unbound | `page-services-dnsresolver-overrides` / `page-services-unbound` |
| CSV-Export und -Import für DNS und DHCP (1.44) | **keine zusätzlichen Rechte bei der Firewall:** Export und Einlesen benutzen nur die Such-Aufrufe, die die Netzwerk-Seiten schon verwenden (Unbound-Host-Überschreibungen, dnsmasq-Hosts, Kea-Subnetze und -Reservierungen; für den ISC-Export die config.xml wie oben). Der Import **schreibt nicht selbst**: Erst die Sammeländerung (Zeile unten) schreibt, mit den Rechten der jeweiligen Art. In OPNexus: `GET /api/hosts/{id}/csv/dns_host` braucht `hosts.read`; `GET /api/hosts/{id}/csv/kea_reservation`, `.../dhcp_host` und `.../isc_staticmap` brauchen `hosts.leases` (Geräte mit MAC-Adresse, im Audit-Log als `csv.export` ohne Inhalt; ein API-Token erst ab dem Bereich *admin*); `POST /api/hosts/{id}/csv/{kind}/parse` (liest die Datei, schreibt nichts) braucht `hosts.prepare` und zum Anzeigen der bisherigen Werte `hosts.read`. Das Werkzeug `api_get` des KI-Assistenten sperrt diese Pfade | – |
| Unbound: Überschreibungen **anwenden** (jede Änderung am DNS endet damit) | **nur** Services: Unbound | `page-services-unbound` |
| Unbound: Weiterleitungen und DNS over TLS lesen, anlegen, ändern, löschen | Services: Unbound | `page-services-unbound` |
| Unbound: Host-Aliase lesen, anlegen, ändern, löschen (1.44; Aufrufe `*_host_alias`) | Services: Unbound DNS: Edit Host and Domain Override **oder** Services: Unbound; ob das schmale Recht die Alias-Aufrufe in jeder Version abdeckt, ist nicht live geprüft (`UNCHECKED`): lehnt die Firewall ab, „Services: Unbound“ vergeben | `page-services-dnsresolver-overrides` / `page-services-unbound` |
| Unbound: Zugriffslisten (ACL) lesen, anlegen, ändern, löschen (1.44) | Services: Unbound | `page-services-unbound` |
| dnsmasq: Domain-Weiterleitungen und Einstellungen lesen, anlegen, ändern, löschen (1.44; Anwenden: `dnsmasq/service/reconfigure`) | Services: Dnsmasq DNS/DHCP: Settings | `page-services-dnsforwarder` |
| Unbound: Einstellungen ändern (1.44; `unbound/settings/get` und `set`, Anwenden mit `unbound/service/reconfigure`) | Services: Unbound; ob `reconfigure` für jedes Feld genügt, ist nicht live geprüft (`UNCHECKED`) | `page-services-unbound` |
| Unbound: DNS-Inventar (Einstellungen, Zugriffslisten, Blocklisten) für die Ansicht „Alle Firewalls“, die Suche und die Konsistenzprüfung (1.44) | Services: Unbound (Einstellungen von dnsmasq: Services: Dnsmasq DNS/DHCP: Settings) | `page-services-unbound` / `page-services-dnsforwarder` |
| Unbound: Blocklisten-Richtlinien lesen, anlegen, ändern, löschen (1.44; Aufrufe `*_dnsbl`, Anwenden mit `unbound/service/dnsbl`, lädt die Listen herunter, Zeitlimit 5 Minuten; beim Anwenden hält der Aufruf nur die Sperre dieser Firewall, nicht die globale Änderungssperre) | Services: Unbound; Antwort und Dauer von `dnsbl` sind nicht live geprüft (`UNCHECKED`) | `page-services-unbound` |
| Unbound: Statistik und Blocklisten-Test (1.44) | Services: Unbound | `page-services-unbound` |
| DNS-Diagnose „Namen auflösen“ und „Weiterleitung testen“ (1.44) | Interfaces: Diagnostics: DNS Lookup | `page-diagnostics-dns_diagnostics` |
| HA-Einstellungen lesen: Prüfung, ob ein Knoten Unbound, dnsmasq oder Kea per Sync empfängt (1.44) | System: High Availability | `page-system-hasync` |
| Kea-HA lesen und prüfen (Konfiguration; den Laufzustand liefert nur das Kea-Log, siehe unten) | Services: DHCP: Kea(v4) (`kea/dhcpv4/get`, `kea/dhcpv4/searchPeer`; die Antwortformen sind live gelesen); für „Kea im Konfigurations-Sync?“ zusätzlich System: High Availability. Seit 1.45 lesen die Prüfungen zusätzlich `kea/ctrl_agent/get` (Adresse und Port des Control Agents) und `kea/service/status` (läuft Kea?); angenommen wird dafür ein Kea-Leserecht (der Control Agent hat womöglich ein eigenes Recht, vermutlich `page-dhcp-kea-ctrl-agent`: nicht live geprüft, `UNCHECKED`). Fehlt es, stehen die Prüfungen, die diese Antworten brauchen, auf „nicht entscheidbar“ | `page-dhcp-kea-v4`, `page-system-hasync` |
| Kea-HA schreiben: Peers anlegen, ändern, löschen und die HA-Felder der Kea-Einstellungen (1.45; Aufrufe `kea/dhcpv4/addPeer`, `setPeer`, `delPeer`, `getPeer`, `kea/dhcpv4/set` mit `ha.enabled`, `ha.this_server_name`, `ha.max_unacked_clients`; Anwenden mit `kea/service/reconfigure`) | dasselbe Recht wie „Kea DHCPv4“ darüber, kein zusätzliches: Services: DHCP: Kea(v4). Der Körperschlüssel `peer` ist in einem Laborlauf bestätigt. OPNsense antwortet auf `setPeer` und `getPeer` mit einer unbekannten UUID nicht mit 404; OPNexus prüft die Existenz selbst. `kea/service/reconfigure` antwortet `ok`, auch wenn Kea danach nicht läuft: OPNexus liest `kea/service/status` nach dem Anwenden | `page-dhcp-kea-v4` |
| Kea-HA-Zustand aus dem Kea-Log lesen (1.45; `POST diagnostics/log/core/kea` mit dem Suchbegriff `HA_`; der Aufruf ist ein POST, ändert aber nichts) | Services: DHCP: Kea Log File. Dieses Recht genügt allein für das Log (mit ihm allein ist alles andere 403; umgekehrt liest das Kea-Recht das Log nicht). Fehlt es, zeigt die Karte „Zustand des Kea-Paars“ den Zustand „unbekannt“ und sagt warum, und der Alarm „Kea-HA: Partner nicht erreichbar“ öffnet nicht neu (ein offener bleibt, wie er ist). OPNexus ruft nie `diagnostics/log/core/kea/clear` (löscht das Log) auf. Weder Logzeilen noch MAC-Adressen oder Client-IDs werden gespeichert | `page-diagnostics-logs-kea` |
| Kea: Konfiguration jetzt zum Partner kopieren (1.45; `POST /api/hosts/{id}/ha-sync/restart` in OPNexus, bei der Firewall `core/hasync_status/restart/kea-dhcp` auf der Sync-Quelle; die Vorschau liest `core/hasync_status/services`) | Auf der **Quelle**: das Recht `page-status-habackup` (genügt für `core/hasync_status/services`, `version` und `restart/…`; **breit:** Der Benutzer darf damit jeden Dienst des Partners neu starten, deshalb braucht die Route in OPNexus `hosts.operate` und steht unter der Freigabepflicht) und für die Sync-Rolle System: High Availability (`page-system-hasync`). Auf dem **Partner**: der Benutzer, mit dem die Quelle sich anmeldet (Einstellung der Synchronisation), braucht `page-xmlrpclibrary`. Die Synchronisation kopiert **alle** angehakten Sync-Objekte, nicht nur Kea; die Aufrufe dauern etwa 10 Sekunden (OPNexus wartet bis zu 60) | `page-status-habackup`, `page-system-hasync`, `page-xmlrpclibrary` |
| Kea: Control Agent lesen und ändern (1.46; `kea/ctrl_agent/get`, `kea/ctrl_agent/set` mit `general.enabled`, `general.http_host`, `general.http_port`; Anwenden mit `kea/service/reconfigure`) | **Eigenes Recht:** Services: DHCP: Kea Ctrl Agent (`api/kea/ctrl_agent/*` und `api/kea/service/*`; aus `src/opnsense/mvc/app/models/OPNsense/Kea/ACL/ACL.xml` von 26.7.10 abgelesen, nicht live geprüft). Das Kea-Recht darüber deckt `kea/ctrl_agent/*` **nicht** ab. Seit 1.45 liest OPNexus `kea/ctrl_agent/get` schon für die HA-Prüfungen; ohne das Recht stehen sie auf „nicht entscheidbar“, und die Karte *Kea Control Agent* zeigt, dass sie nicht geladen werden konnte. Der Body schreibt `{"ctrlagent":{"general":{…}}}`. **OPNexus lässt nur 127.0.0.1 als Adresse zu:** der Control Agent hat bei OPNsense keine Anmeldung (`KeaCtrlAgent::generateConfig` schreibt keinen Authentifizierungsblock), jede andere Adresse wird in OPNexus mit dem Block `kea_ctrl_agent_not_loopback` abgelehnt. OPNexus ruft die Kea-Steuerschnittstelle selbst nie auf | `page-dhcp-kea-ctrl-agent` |
| Kea-DDNS: Agent lesen und ändern (1.46; `kea/ddns/get`, `kea/ddns/set` mit `general.enabled`, `general.server_ip`, `general.server_port`; Anwenden mit `kea/service/reconfigure`) | **Eigenes Recht:** Services: DHCP: Kea DDNS Agent (`api/kea/ddns/*` und `api/kea/service/*`; aus `src/opnsense/mvc/app/models/OPNsense/Kea/ACL/ACL.xml` von 26.7.10 abgelesen, **nicht live geprüft: `UNCHECKED`**). Das Kea-Recht „Kea DHCPv4“ deckt `kea/ddns/*` **nicht** ab. Der Body schreibt `{"ddns":{"general":{…}}}`. OPNexus lässt nur 127.0.0.1 als Adresse zu (Block `kea_ddns_not_loopback`: der Agent hat keine Anmeldung). Ohne das Recht zeigt die Karte *Kea-DDNS-Agent*, dass sie nicht geladen werden konnte. OPNexus ruft den DDNS-Agent selbst nie auf | `page-dhcp-kea-ddns` |
| Kea-DDNS: die zwölf `ddns_*`-Felder eines Subnetzes ändern (1.46; `kea/dhcpv4/setSubnet` mit nur diesen Feldern, Anwenden mit `kea/service/reconfigure`) | dasselbe Recht wie „Kea DHCPv4“ (`page-dhcp-kea-v4`), kein zusätzliches für das Schreiben. Die Vorschau liest zusätzlich: `kea/ddns/get` (ist der Agent an?), `unbound/settings/get` und `dnsmasq/settings/get` (läuft ein Resolver auf der Adresse und dem Port des DNS-Servers, und trägt er die festen Reservierungen ein?), `kea/dhcpv4/searchSubnet` und `kea/dhcpv6/searchSubnet` (nur die Schlüsselnamen der anderen Subnetze, nie ihre Geheimnisse; DHCPv6 braucht `page-dhcp-kea-v6`, ohne das Recht prüft OPNexus nur DHCPv4) und die Unbound-Weiterleitungen. Das Geheimnis `ddns_domain_key_secret` antwortet die Firewall im Klartext (auch in `searchSubnet` und `getSubnet`); OPNexus verwirft es sofort beim Lesen und schreibt es nie in Vorschau, Verlauf, Log, Freigabeantrag oder Rücknahmedaten. Dass `setSubnet` mit nur den `ddns_*`-Feldern alle anderen Felder des Subnetzes stehen lässt, ist **nicht live geprüft (`UNCHECKED`)** | `page-dhcp-kea-v4`, `page-dhcp-kea-ddns` |
| Kea: weitere Einstellungen (1.46; `kea/dhcpv4/set` mit `general.service_sockets_max_retries`, `general.service_sockets_retry_wait_time`, `general.decline_probation_period`, `general.dhcp_socket_type`, `general.compatibility` und sechs `lexpire.*`-Feldern) und neue Subnetz-Felder (`interface`, `match_code`, `match_encoding`, `match_data`, `allocator`, `option_data.v6_only_preferred`, `option_data.v4_dnr` über `kea/dhcpv4/setSubnet`/`addSubnet`) | dasselbe Recht wie „Kea DHCPv4“ darüber, kein zusätzliches: Services: DHCP: Kea(v4). Die Feldnamen, Typen und Grenzen stammen aus `KeaDhcpv4.xml` (Modell 1.0.7, Tag 26.7.10), die Namen der elf Einstellungen sind auf einer Testfirewall live gelesen; das Schreiben dieser Felder ist nicht live geprüft | `page-dhcp-kea-v4` |
| Kea: eine einzelne Lease löschen (1.46; `POST /api/hosts/{id}/dhcp/leases/delete` in OPNexus, bei der Firewall `POST kea/leases4/delLease/{ip}`, genau eine IPv4-Adresse) | dasselbe Recht wie „Kea DHCPv4“ darüber (`api/kea/leases4/*`), kein zusätzliches: Services: DHCP: Kea(v4). In OPNexus braucht die Route `hosts.operate` **und** `hosts.leases` (sie arbeitet auf Lease-Daten); sie steht unter der Freigabepflicht (das Register hat damit 42 Routen); die Vorschau (`POST …/dhcp/leases/delete/preview`) braucht `hosts.leases` und liest die Lease-Tabelle (`kea/leases4/search`) und die Kea-Subnetze. Aus Controller und Skript (`Leases4Controller`, `scripts/kea/del_kea_leases.py`) von 26.7.10 abgelesen, nicht live aufgerufen: Antwort `{"status":"ok"}`; bei einem Fehler von Kea wirft der Controller eine Ausnahme (OPNexus behandelt jeden 5xx als „Ausgang unklar“ und liest die Tabelle noch einmal). Es gibt keine Sicherung und kein Zurück: die Lease wird nirgends gespeichert | `page-dhcp-kea-v4` |
| Weitere DHCP-Dienste lesen (radvd, DHCP-Relay, Kea-DHCPv6, Kea-DDNS, dnsmasq-RA-Bereiche; nur Konfiguration, kein Schlüssel) | je Abschnitt ein eigenes Recht, fehlt es, steht der Abschnitt auf „nicht verfügbar“: Services: Router Advertisements: Settings (`radvd/settings/searchEntry`; deckt **nicht** `radvd/service/*`: Einträge speichern geht damit, `radvd/service/reconfigure` (Anwenden) braucht ein Recht mit Vollzugriff, im OPNsense-Quelltext 26.7.10 nennt kein anderes Recht `api/radvd/*`), Services: DHCRelay (`dhcrelay/settings/searchRelay`, `searchDest`), Services: DHCP: Kea(v6) (`kea/dhcpv6/get`, `searchSubnet`), Services: DHCP: Kea(v4) (`kea/dhcpv4/searchSubnet`), Services: DHCP: Kea DDNS Agent (`kea/ddns/get`; ein eigenes Recht, das Kea(v4)-Recht deckt es nicht), Services: Dnsmasq DNS/DHCP (`dnsmasq/settings/search_range`); die Namen und Muster sind aus dem ACL-Quelltext von 26.7.10 gelesen, die Antworten der Firewall mit einem eingeschränkten Benutzer nicht live geprüft: `UNCHECKED` | `page-services-router-advertisements`, `page-services-dhcprelay`, `page-dhcp-kea-v6`, `page-dhcp-kea-v4`, `page-dhcp-kea-ddns`, `page-services-dnsmasq` |
| DHCP-Relay schreiben (1.46 V3a; `dhcrelay/settings/addRelay|setRelay|delRelay|getRelay|searchRelay` mit Körperschlüssel `relay` und `addDest|setDest|delDest|getDest|searchDest` mit `destination`, in OPNexus zuerst die Schreibweise `add_relay`/`search_relay`, bei 403 oder 404 die andere; Anwenden mit `POST dhcrelay/service/reconfigure`) | **Ein** Recht für alles: Services: DHCRelay (`page-services-dhcprelay`, deckt `api/dhcrelay/*`, also Lesen, Schreiben und Anwenden; aus `src/opnsense/mvc/app/models/OPNsense/DHCRelay/ACL/ACL.xml` von 26.7.10 abgelesen, nicht live mit einem eingeschränkten Benutzer geprüft: `UNCHECKED`). Der Name steht in älteren Texten fälschlich als `page-services-dhcrelay`. Die Karte steht nicht in einer Sammeländerung (nur einzelne Änderungen, mit Vorschau, Bestätigung und Zurück). Vor dem Schreiben liest OPNexus zusätzlich die DHCP-Dienste der Firewall (die Rechte von Kea, dnsmasq und ISC, sonst steht der Befund auf „nicht entscheidbar“ und ist ein Risiko, kein Freibrief) und, wenn das Ziel eine andere von OPNexus verwaltete Firewall ist, deren Kea-Subnetze (`kea/dhcpv4/searchSubnet`). Der Knopf „DHCP-Relay jetzt zum Partner kopieren“ ruft auf der Quelle `core/hasync_status/restart/dhcrelay/{uuid}` (eine UUID je eingeschaltetem Relay, aus der Relay-Liste der Quelle; `HasyncStatusController::restartAction($service, $service_id)`) und liest `core/hasync_status/services`: dieselben Rechte wie beim Kea-Knopf (`page-status-habackup` auf der Quelle, `page-xmlrpclibrary` auf dem Partner, **breit**, siehe die Zeile oben). Die UUIDs der Relays und die Form der `id` in der Dienstliste des Partners sind nicht live geprüft | `page-services-dhcprelay`, `page-status-habackup`, `page-system-hasync`, `page-xmlrpclibrary` |
| DNS-Upstreams und wirksame Namen lesen (Upstream-Zustand `unbound/diagnostics/dumpinfra`, wirksame Namen `unbound/diagnostics/listlocaldata`, Live-Prüfung über die vorhandene DNS-Abfrage `diagnostics/dns_diagnostics/set`) | Services: Unbound (`page-services-unbound`, wie die übrigen Unbound-Diagnosen); für die Live-Prüfung zusätzlich das Recht der DNS-Abfrage (Interfaces: Diagnostics: DNS Lookup): fehlt es, steht die Live-Prüfung auf „nicht geprüft“, die Änderung selbst bleibt unberührt; die Rechte selbst nicht live geprüft: `UNCHECKED` | `page-services-unbound`, `page-diagnostics-dns_diagnostics` |

Für die Unbound-Weiterleitungen gibt es in OPNsense kein schmaleres Recht als „Services: Unbound“. Das schmale Recht „Edit Host and
Domain Override“ deckt nur die Aktionen für Host-Überschreibungen, Host-Aliase und Domain-Überschreibungen ab, **nicht** das Anwenden
(`unbound/service/reconfigure`) und nicht den Dienststatus: Mit nur diesem Recht würde eine Änderung gespeichert, aber nie wirksam.
OPNexus erkennt das in der Vorschau (der Abruf des Dienststatus wird mit 403 abgewiesen) und schreibt dann nichts.

Das DNS-Inventar (1.44) liest den ganzen Unbound mit einem Aufruf (`unbound/settings/get`); dafür braucht es „Services: Unbound“ (Muster
`api/unbound/*`, `ACL.xml` 26.7.10). Die Seite *Netzwerk › DNS* liest die Einträge und die zwei Weiterleitungslisten selbst live
(`search_host_override`, `search_forward`, `search_dot`); die beiden Weiterleitungslisten brauchen ebenfalls „Services: Unbound“. Hat der API-Benutzer nur
„Services: Unbound DNS: Edit Host and Domain Override“, liest OPNexus die Host-Überschreibungen samt Alias-Namen über `search_host_override`;
Weiterleitungen, Zugriffslisten, Blocklisten und Einstellungen stehen dann als „nicht verfügbar“ (die beiden Weiterleitungslisten sagen, dass das Recht fehlt).
Für den DNS-Teil von dnsmasq (`dnsmasq/settings/get`) gilt „Services: Dnsmasq DNS/DHCP: Settings“. Live geprüft am 09.12.2026 (OPNsense 26.7.10, Testfirewall,
Benutzer mit den Netzwerk-Rechten und dem schmalen Override-Recht, ohne „Services: Unbound“): Speichern einer Überschreibung 200, `service/reconfigure` und
`service/status` 403, die Vorschau in OPNexus blockiert mit „darf speichern, aber nicht anwenden“ und schreibt nichts; das Inventar fällt auf
`search_host_override/` zurück. `search_host_override/` und `search_host_alias/?host=…` antworten mit dem schmalen Recht nur **mit** dem Schrägstrich vor dem
Query-String (ohne: 403), die camelCase-Form `searchHostOverride/` ebenfalls 403.

Die DNS-Diagnose (1.44) braucht für die Statistik (`unbound/diagnostics/stats`) und den Blocklisten-Test (`unbound/diagnostics/test_blocklist`) „Services: Unbound“
(`page-services-unbound`) und für die Namensabfrage „Interfaces: Diagnostics: DNS Lookup“ (`page-diagnostics-dns_diagnostics`, dasselbe Recht wie die Abfrage unter
Host-System). Ohne das passende Recht zeigt die Karte „darf die Statistik nicht lesen“ bzw. die Firewall verweigert den Test. Die Statistik ist live auf einer
Testfirewall gelesen, die Antwort des Blocklisten-Tests ist nur aus dem Quellcode abgeleitet.

Die Vorschau einer DNS- oder DHCP-Änderung liest bei einem HA-Paar die HA-Einstellungen beider Knoten (`core/hasync/get`, Recht „System: High Availability“),
um zu erkennen, welcher Knoten Unbound, dnsmasq oder Kea per Sync bekommt. Fehlt das Recht auf dem Partner, blockiert OPNexus nicht: Bei DNS zeigt die Vorschau einen
Hinweis, dass der Sync-Zustand unbekannt ist, bei DHCP erscheint kein Hinweis. Das Synchronisationspasswort in der Antwort wird weder gespeichert noch angezeigt.

Welcher Knoten der Empfänger ist, entscheidet die Adresse, an die die Quelle synchronisiert (`synchronizetoip`): OPNexus vergleicht sie mit den Schnittstellenadressen der
Knoten (`interfaces/overview/interfacesInfo`, Recht „Status: Interfaces“, `page-status-interfaces`). Liegt das Ziel auf keinem Knoten, ist die Rolle „unbekannt“ und die Vorschau
warnt (DNS und DHCP). Das gilt nur, wenn die Schnittstellenliste **jedes** Knotens gelesen werden konnte. Fehlt das Recht (oder liegt das Ziel auf einer eigenen Sync-Leitung, die
OPNexus nicht kennt), bleibt es beim Verhalten davor: Der Knoten gilt als Empfänger, Unbound-Änderungen bleiben blockiert.

Die Sammeländerung (1.44, Schnittstelle `POST /api/hosts/{id}/network/batches`; die Oberfläche ist der CSV-Import) braucht keine neuen Rechte: Sie schreibt mit
denselben Rechten wie die Einzeländerungen oben, je nach Art der Zeile (Unbound, dnsmasq, Kea). Nach dem Anwenden fragt OPNexus den Dienststatus ab
(`unbound/service/status`, `dnsmasq/service/status`, `kea/service/status`). Ob die beiden letzten Aufrufe in 26.7.10 mit dem Recht des Dienstes antworten, ist
**UNCHECKED** (der Live-Test der Sammeländerung prüft es); antwortet der Aufruf mit einem Fehler (zum Beispiel 403, weil das Recht fehlt), ist der Zustand des Dienstes unbekannt: Die Sammeländerung endet dann als „Anwenden unsicher“ (`NETWORK_APPLY_UNCERTAIN`, 502), nicht als gelungen.

Die Sammeländerung kann seit 1.45 auch Einstellungszeilen (`kea_settings`, `unbound_settings`, `dnsmasq_settings`, immer die letzten Zeilen) und Kea-Peers (`kea_peer`) enthalten; das braucht keine neuen Rechte, die Zeilen schreiben mit denselben OPNsense-Rechten wie die Einzeländerung der jeweiligen Art. Mit `defer_apply` (nur Kea-Zeilen) wird gespeichert, ohne Kea neu zu konfigurieren; angewendet wird später mit der **neuen Route** `POST /api/hosts/{id}/network/batches/{batch_id}/apply`. Sie braucht `hosts.operate` und keine eigene Freigabe (das Freigabe-Register hatte 41 Routen, seit 1.46 sind es 42 wegen *Lease vergessen*; der freigegebene Schritt ist das Speichern). Der Assistent *HA einrichten* benutzt nur bestehende Routen (Lesen beider Firewalls, die Sammeländerung, `POST /api/hosts/{id}/ha-sync/restart`) und braucht keine weiteren Rechte.

Das Zurücknehmen aus dem Verlauf (1.44, `GET /api/hosts/{id}/network/undo/{eintrag}`) braucht `audit.read` (Routentabelle) sowie `hosts.read` und `hosts.prepare` (im Handler, wegen der Firewall-Abfrage; begrenzt wie die Vorschau) und liest nur; für MCP-Clients ist der Pfad gesperrt, weil die Antwort personenbezogene Verlaufsdaten enthält: Es holt den Verlaufseintrag, vergleicht das Objekt auf der Firewall mit dem, was die Änderung hinterlassen hat, und antwortet mit der Gegenänderung oder, wenn jemand das Objekt seitdem geändert hat, mit `409 NETWORK_UNDO_REFUSED` und einem `reason` (die Felder, die abweichen, ohne Werte). Die Gegenänderung selbst trägt in ihrem Verlaufseintrag die Markierung `undo_of` (der Ausführen-Aufruf und die Freigabeanforderung prüfen sie, `422 bad_marker` bzw. `409 already_undone`, und dass genau die Gegenänderung dieses Eintrags angewendet wird, sonst `422 marker_mismatch`) und läuft über die bekannten Routen mit deren Rechten (Vorschau `hosts.prepare`, Anwenden `hosts.operate`, Freigabepflicht wie bei jeder Änderung); es gibt keine neue schreibende Route.

### System

| Wofür | Recht | ID |
| --- | --- | --- |
| Tunables | System: Advanced: Tunables | `page-system-advanced-sysctl` |
| Cron-Jobs | System: Settings: Cron | `page-system-cron` |
| Syslog-Ziele | System: Settings: Logging | `page-diagnostics-logs-settings-targets` |
| Konfigurations-Backups lesen und herunterladen | Diagnostics: Configuration History | `page-diagnostics-configurationhistory` |
| Firmware-Stand, Updates, Upgrades | System: Firmware | `page-system-firmware-manualupdate` |
| Plugins: Plugin-Inventar und Paarvergleich (1.46; nur lesend, ein Aufruf `core/firmware/info`, derselbe wie für die Firmware-Anzeige: Er liefert die Listen `plugin` und `package`, daraus liest OPNexus die installierten und die eingetragenen `os-*`-Plugins mit Version und Sperre). Fehlt das Recht, zeigt die Seite für diese Firewall „Recht fehlt“, und im Paarvergleich gilt kein Plugin dieser Firewall als fehlend | System: Firmware | `page-system-firmware-manualupdate` |
| Plugins installieren, entfernen, sperren, entsperren (1.47, Flottenauftrag): OPNexus ruft nur `core/firmware/install/{os-…}`, `core/firmware/remove/{os-…}`, `core/firmware/lock/{os-…}` und `core/firmware/unlock/{os-…}` auf und liest `core/firmware/running`, `core/firmware/upgradestatus`, `core/firmware/info`, `core/firmware/status` und, für die HA-Prüfung, den CARP-Status. Das Recht *System: Firmware* deckt in OPNsense auch Update, Upgrade, Neustart und Ausschalten ab; OPNexus ruft diese Aktionen für Plugins nie auf (feste Liste von vier Aktionen und ein Namensmuster `os-…`, ein Test belegt es). OPNsense antwortet auf diese Aufrufe immer mit `{"status":"ok"}`, auch wenn nichts geschah; OPNexus belegt das Ergebnis deshalb mit einem frischen Lesen von `info`. Das Freigabe-Register hat dafür eine Route mehr (`plugin_jobs.start`, jetzt 49 Routen, Bereich *Plugins*) | System: Firmware | `page-system-firmware-manualupdate` |
| IDS/IPS: Status der Firewalls (Suricata, 1.46; nur lesend: `GET ids/service/status`, `ids/settings/get`, `ids/settings/listRulesets`, `ids/settings/searchPolicy` und die Suche `POST ids/settings/searchInstalledRules` mit einer Zeile, die nur die Anzahl der aktiven Regeln liefert, aber auf der Firewall den Regel-Zwischenspeicher neu aufbauen kann; sie läuft nur bei eingeschaltetem IDS. Zusätzlich, nur für den Zeitplan der Regelaktualisierung: `GET cron/settings/searchJobs` (ist der verknüpfte Cron-Job eingeschaltet?); dafür gilt das Recht *System: Settings: Cron* (`page-system-cron`), fehlt es, ist der Zeitplan „nicht bekannt“ und es erscheint kein Hinweis, alles andere bleibt lesbar. Nie gelesen: Alarme, `reconfigure`, `updateRules`, `set*`/`add*`/`del*`/`toggle*`. Aus dem Quelltext von opnsense/core (`IDS/Api/*Controller.php`, `IDS/ACL/ACL.xml`, Muster `api/ids/*`); die Antwortformen von `ids/*` live auf 26.7.10 bestätigt (2026-12-17), das Cron-Recht nicht mit einem eingeschränkten Benutzer geprüft: `UNCHECKED`) | Services: Intrusion Detection (optional: System: Settings: Cron) | `page-services-ids` (optional `page-system-cron`) |
| IDS/IPS-Profile (1.47; schreibend: `POST ids/settings/set` (allgemeine Einstellungen), `toggleRuleset`, `addPolicy`/`setPolicy`/`delPolicy`, `addUserRule`/`setUserRule`/`delUserRule`, `addPolicyRule`/`setPolicyRule`/`delPolicyRule` (Signatur-Ausnahmen), `POST ids/service/reconfigure` (bis 180 s) und `POST ids/service/updateRules` (bis 300 s, nur beim ersten Herunterladen eines Regelsatzes). Gelesen wird zusätzlich `getPolicy`, `searchUserRule`, `searchPolicyRule` und `ids/service/queryAlerts` nie. Seit B-3b zusätzlich: `POST cron/settings/setJob/{uuid}` und `POST cron/service/reconfigure` (der Download-Plan: der Job *ids rule updates* wird mit Befehl und Parametern unverändert neu gesetzt; dafür gilt das Recht *System: Settings: Cron*, `page-system-cron`, fehlt es, bleibt der Zeitplan unberührt und die Vorschau sagt es), `GET ids/settings/getRulesetproperties` (nur die Namen und ob ein Wert gesetzt ist, nie der Wert) und `POST ids/settings/setRulesetproperties` (das Download-Token wird geschrieben, nie gelesen oder angezeigt). Das Download-Token der Regelsätze liest OPNexus nie zurück. Aus dem Quelltext von opnsense/core; die Schreibaufrufe sind noch **nicht live geprüft**: `UNCHECKED`) | Services: Intrusion Detection (lesen **und** schreiben) | `page-services-ids` |
| ZFS-Snapshots | System: Snapshots | `page-snapshots` |
| HA-Einstellungen lesen | System: High Availability | `page-system-hasync` |
| Neustart der Firewall | Diagnostics: Reboot System | `page-diagnostics-rebootsystem` |
| CARP-Wartungsmodus umschalten | Interfaces: Virtual IPs: Status | `page-status-carp` |

Tunables und Syslog-Ziele schreiben (1.47, Einzeländerung und Ausrollen aus der Flottenmatrix, Routen `/api/setting-rollouts/*`): Tunables brauchen `page-system-advanced-sysctl` (Lesen `core/tunables/searchItem`, Schreiben `addItem`/`setItem`/`delItem`, danach `reconfigure`), Syslog-Ziele `page-diagnostics-logs-settings-targets` (`syslog/settings/searchDestinations`, `addDestination`/`setDestination`/`delDestination`, danach `syslog/service/reconfigure`). Dazu kommen bei jeder Änderung das Backup davor und, bei einem Tunable, die Gesundheitsprüfung danach: beides lädt die Konfiguration über `core/backup/download/this` (`page-diagnostics-configurationhistory`; fehlt das Recht, schlägt die Prüfung fehl und OPNexus nimmt den Wert zurück). Für die HA-Sperre liest OPNexus die HA-Einstellungen (`page-system-hasync`); ohne dieses Recht ist die Rolle der Firewall „unbekannt“ und die Vorschau sagt es als Warnung. Die Tunables-API gibt es ab OPNsense 25.1, eine ältere Firewall wird nicht beschrieben. Die neuen Routen brauchen `hosts.read` (Lesen), `hosts.prepare` (Entwurf, Bestätigen, Zurücknehmen einer Welle, Stoppen) und `hosts.operate` (Starten, Weitermachen); das Freigabe-Register hat dafür eine Route mehr (`setting_rollouts.start`, jetzt 50 Routen, Bereich *System*). Der Alarm *Einstellungs-API beschädigt* braucht kein Recht.

„System: Configuration: Backups“ (`page-diagnostics-backup-restore`) wird für die Backups **nicht** gebraucht: Es hat keine
API-Endpunkte.

### VPN und Zertifikate

| Wofür | Recht | ID |
| --- | --- | --- |
| IPsec: Verbindungen, Identitäten, Phase 2 | VPN: IPsec: Connections | `page-vpn-ipsec-connections` |
| IPsec: Pre-Shared Keys | VPN: IPsec: Edit Pre-Shared Keys | `page-vpn-ipsec-editkeys` |
| OpenVPN: Instanzen und Static Keys | VPN: OpenVPN: Instances | `page-openvpn-instances` |
| OpenVPN-Dienst neu laden | Status: OpenVPN | `page-status-openvpn` |
| WireGuard: Server und Peers | VPN: WireGuard: Configuration | `page-wireguard-config` |
| Zertifikate lesen, anlegen, löschen | System: Trust: Certificates | `page-system-certmanager` |
| Zertifizierungsstellen lesen | System: Trust: Authorities | `page-system-camanager` |

Das ACME-Plugin (`os-acme-client`) bringt eigene Rechte mit, die nicht im OPNsense-Kern stehen. Sie sind hier **nicht**
geprüft.

### Diagnose-Werkzeuge

| Wofür | Recht | ID |
| --- | --- | --- |
| Verbindungen (Zustände) ansehen | Diagnostics: Show States | `page-diagnostics-showstates` |
| Ping | Diagnostics: Ping | `page-diagnostics-ping` |
| Traceroute | Diagnostics: Traceroute | `page-diagnostics-traceroute` |
| Port-Test | Diagnostics: Test Port | `page-diagnostics-testport` |
| DNS-Abfrage | Interfaces: Diagnostics: DNS Lookup | `page-diagnostics-dns_diagnostics` |
| DNS-Erreichbarkeit prüfen: Karte „Wer nutzt diese Firewall als DNS?“ (1.46, Knopf *DNS-Erreichbarkeit prüfen*; dieselbe DNS-Abfrage `diagnostics/dns_diagnostics/set`, immer Port 53) | Interfaces: Diagnostics: DNS Lookup; fehlt es, steht der Test auf „nicht geprüft“. Das Berechnen der Karte selbst liest nur mit den Rechten, die die DNS- und DHCP-Seiten schon brauchen (Unbound, dnsmasq, Kea, ISC, Schnittstellen); ein Teil, der sich nicht lesen lässt, steht in der Karte unter „Nicht lesbar“. Nicht live geprüft: `UNCHECKED` | `page-diagnostics-dns_diagnostics` |

### Benutzer und Gruppen (1.47, Firewall-Konten)

| Wofür | Recht | ID |
| --- | --- | --- |
| Konten und Gruppen lesen und ausrollen: `auth/user/search`, `auth/user/get`, `auth/group/search`, `auth/priv/search`, `auth/user/searchApiKey` lesen; `auth/user/add`, `set`, `del`, `auth/group/add`, `set`, `del` und `auth/user/delApiKey` schreiben. Ohne dieses Recht zeigt OPNexus für die Firewall „Recht fehlt“ (`accounts_forbidden`) und liest oder schreibt nichts | System: Access: Users (und Groups) | `page-system-usermanager` |
| HA-Sync der Konten erkennen (nur lesend, `core/hasync/get`; fehlt das Recht, gilt der Stand als „unklar“ und es erscheint ein Hinweis) | System: High Availability | `page-system-hasync` |

**Wichtig:** `page-system-usermanager` ist **faktisch Vollzugriff** auf die Firewall: Wer Benutzer, Gruppen und deren Rechte
verwalten darf, kann sich selbst jedes andere Recht geben. Gib dieses Recht dem API-Benutzer von OPNexus nur, wenn du die
Seite *Konten* wirklich nutzt. Die Abfragen für Rechte-Listen und SSH-Schlüssel brauchen kein weiteres Recht. Das Passwort,
die API-Schlüssel und der zweite Faktor eines Kontos werden von OPNexus nie gelesen oder gespeichert; es wird nur gezählt,
ob sie da sind. Das Recht gilt auf OPNsense **ab 25.1** (dort gibt es die Benutzer-API); auf älteren Firewalls meldet OPNexus
`accounts_unsupported` und schreibt nichts.

**Aus dem Quelltext von opnsense/core abgeleitet, nicht live bestätigt:** welche Felder `auth/user/searchApiKey` liefert,
wie `auth/user/delApiKey` die Kennung des Schlüssels erwartet (Base64) und ob die Einschränkung „nur aus diesen Netzen“
einer Gruppe auch für die API gilt (`UNCHECKED`).

### Guarded Change (Beta, Plugin `os-guarded-change-alpha`)

Nur auf Firewalls mit dem Guarded-Change-Plugin. Die Rechte bringt das Plugin selbst mit; die geschützte Änderung schreibt
die Firewall lokal. Guarded Change braucht deshalb keine OPNsense-Seitenrechte für Regeln, Routen oder Schnittstellen.

**Achtung:** `page-guardedchange-operate` ist selbst ein Schreibzugriff. Damit lassen sich Regeln, Alias-Inhalte, statische
Routen, Gateways, virtuelle IPs, VLANs, Schnittstellen-Adressen und WireGuard-Peers ändern, auch wenn der Benutzer die
entsprechenden OPNsense-Rechte nicht hat. Behandle den API-Schlüssel wie einen Administrator-Zugang.

| Wofür | Recht | ID |
| --- | --- | --- |
| Geschützte Änderungen, Tests, Vorschau, Bestätigen, Abbrechen; Listen für die Formulare (Schnittstellen, WireGuard) | Guarded Change: write access to firewall rules and network settings | `page-guardedchange-operate` |
| Nur ansehen (Zustand, Vorgänge, Alarme) | Guarded Change: status (read only) | `page-guardedchange-status` |

Anwenden, Bestätigen und Abbrechen verlangen zusätzlich das Token des jeweiligen Vorgangs, das nur die OPNexus-Instanz kennt,
die ihn gestartet hat.

**Auch bei ausgeschaltetem Guarded Change (1.48):** Vor einem Schreibzugriff fragt OPNexus eine Firewall mit Plugin, ob dort ein
Vorgang einer *anderen* OPNexus-Installation offen ist (`GET /api/guardedchange/service/info`). Ohne
`page-guardedchange-status` (oder `page-guardedchange-operate`) sieht diese Installation die fremde Sperre nicht und schreibt wie
ohne Plugin. Wer dieselbe Firewall mit zwei Installationen verwaltet, gibt das Lese-Recht deshalb in beiden.

## Wie das geprüft wurde

Am 14.11.2026 auf einer OPNsense **26.7**: je ein Test-Benutzer mit **genau einem** Recht, 57 Rechte, jeweils alle
OPNexus-Endpunkte aufgerufen (mit und ohne Query-Zeichenkette), insgesamt 16.815 Abfragen. In jedem Fall passte das
Ergebnis zu dem, was die OPNsense-Rechte-Definitionen (ACL.xml) vorhersagen. Zusätzlich liefen alle lesenden Funktionen von
OPNexus mit einem Benutzer, der nur die schmalen Rechte hatte; mit einem Benutzer ohne passende Rechte schlug jede
Abfrage mit „403“ fehl.

**Nur aus den ACL-Definitionen abgeleitet, nicht live aufgerufen:** alles, was etwas auslöst: Neustart, Firmware-Update,
Snapshot aktivieren, CARP-Wartungsmodus, Dienste starten/stoppen, „Anwenden“ und „Neu laden“ der Bereiche sowie
Ping/Traceroute/Port-Test/DNS-Abfrage. Dazu gehört der Befund, dass das schmale Unbound-Recht „Edit Host and Domain Override“ das
Anwenden nicht abdeckt: Er stammt aus der Rechte-Definition (`ACL.xml`, Recht `page-services-dnsresolver-overrides` gegenüber
`page-services-unbound`) und ist seit dem 09.12.2026 live bestätigt (siehe Abschnitt Netzwerk). Schreibende Endpunkte wurden ohne Inhalt aufgerufen (OPNsense lehnt das ab, es
wird nichts angelegt); ob ein Anlegen mit gültigen Daten gelingt, hängt dann nur noch vom Recht ab.

Am 09.12.2026 (1.44, OPNsense 26.7.10, Testfirewall) zusätzlich die DHCP- und HA-Rechte mit je einem Test-Benutzer und **genau einem** Recht, nur lesend:
„Services: Dnsmasq DNS/DHCP: Settings“ liest Einstellungen, Hosts, Bereiche, Leases und Dienststatus von dnsmasq; „Services: DHCP: Kea(v4)“ liest Einstellungen,
Subnetze, Reservierungen, `kea/leases4/search` und den Kea-Dienststatus; „Services: ISC DHCPv4: Leases“ liest nur die ISC-Leases; „Status: Services“ nur die
Dienstliste; „System: High Availability“ nur `core/hasync/get`; „Diagnostics: Configuration History“ die config.xml. Jeweils beide Schreibweisen (camelCase und
`snake_case`) und mit Query-Zeichenkette 200, alles Fremde 403. „Diagnostics: ARP Table“ erlaubt `get_arp` und `search_arp`, aber nicht `getArp` (403).
`kea/leases/search` antwortet mit 404 für jeden Benutzer. Damit bestätigt: dnsmasq und Kea haben kein reines Leserecht, wer DHCP anzeigen lassen will, gibt das
volle Dienstrecht.

## Ältere OPNsense-Versionen

OPNsense prüft die Rechte gegen die Adresse **genau so, wie sie geschrieben ist**, und die Schreibweise in den
Rechte-Definitionen hat sich geändert: Bis OPNsense 25.1 stehen vier Diagnose-Abfragen (`systemResources`, `systemTime`,
`systemDisk`, `getInterfaceStatistics`) in `camelCase`, ab 25.7 in `snake_case`. OPNexus fragt die neuere Schreibweise zuerst
und weicht bei „403“ oder „404“ auf die ältere aus (ab Version 1.37.8). Auf Firewalls bis 25.1 wurde das nur mit
Nachbildungen getestet, nicht mit einer echten Firewall.
