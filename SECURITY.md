# Security policy / Sicherheitshinweise

**Please do not open a public issue for security problems.** Report them privately to **security@opnexus.dev** (German or English) with the affected version, steps to reproduce and the impact you see. Do not include real credentials or firewall data.

I will acknowledge your report as soon as I can, keep you informed about the fix and credit you in the changelog if you wish. This is a one-person project, so please allow some days for a first reply.

**Supported versions:** the latest release only.

---

**Bitte keine öffentlichen Issues für Sicherheitsprobleme.** Meldungen vertraulich an **security@opnexus.dev** (Deutsch oder Englisch), mit betroffener Version, Schritten zur Reproduktion und der Auswirkung. Bitte keine echten Zugangsdaten oder Firewall-Daten mitschicken.

Ich bestätige den Eingang so bald wie möglich, halte dich über die Behebung auf dem Laufenden und nenne dich auf Wunsch im Changelog. Es ist ein Ein-Personen-Projekt — für eine erste Antwort können ein paar Tage vergehen.

**Unterstützte Versionen:** nur das jeweils neueste Release.

---

## Image scanner findings / Befunde von Image-Scannern

Scanners such as Docker Scout or Trivy report CVEs per package, not whether the code uses the affected part. Since 1.42.2 the images carry no build-only tools (curl/gnupg in the backend, npm/yarn in the frontend) and are rebuilt on current Alpine/Debian packages. What can remain are findings in Debian base libraries for which Debian has published no fix yet (shown as "no fix available"); OPNexus does not run the affected services (no mail, no Kerberos server, no shell access from outside). If a scanner reports something you think is reachable, please write to security@opnexus.dev.

Image-Scanner wie Docker Scout oder Trivy melden CVEs je Paket, nicht ob der Code den betroffenen Teil benutzt. Seit 1.42.2 enthalten die Images keine reinen Bau-Werkzeuge mehr (curl/gnupg im Backend, npm/yarn im Frontend) und werden auf aktuellen Alpine-/Debian-Paketen gebaut. Übrig bleiben können Befunde in Debian-Basisbibliotheken, für die Debian noch keine Korrektur veröffentlicht hat („kein Fix verfügbar“); OPNexus betreibt die betroffenen Dienste nicht (kein Mail-Server, kein Kerberos-Server, kein Shell-Zugang von außen). Meldet ein Scanner etwas, das deiner Ansicht nach erreichbar ist, schreib bitte an security@opnexus.dev.

**PostgreSQL image / PostgreSQL-Image.** The database runs the official upstream image `postgres:16-alpine`, which OPNexus does not build. Scanners report findings in it that only upstream can fix (the `gosu` helper that drops privileges when the container starts, built with an older Go runtime, and `libxml2`, which PostgreSQL's XML functions use and OPNexus does not call). The release gate lists them for every release; `docker compose pull` fetches upstream's newer image as soon as it exists.
Die Datenbank läuft mit dem offiziellen Upstream-Image `postgres:16-alpine`, das OPNexus nicht selbst baut. Scanner melden darin Funde, die nur Upstream beheben kann (das Hilfsprogramm `gosu`, das beim Containerstart die Rechte abgibt und mit einer älteren Go-Laufzeit gebaut ist, sowie `libxml2` für die XML-Funktionen von PostgreSQL, die OPNexus nicht aufruft). Der Release-Gate listet sie bei jedem Release; `docker compose pull` holt das neuere Upstream-Image, sobald es existiert.

## Response targets / Reaktionsziele

These are targets, not guarantees. A fixable vulnerability in a part of OPNexus that is exposed and in use: a patch release as soon as possible, aiming at 7 days. A fixable finding in a component that OPNexus does not use or does not expose: in the next release that is due anyway, at the latest after 30 days. Findings for which the distributor has no fix yet are re-checked at every rebuild. Images are rebuilt on current Alpine/Debian packages for every release.

Das sind Ziele, keine Zusagen. Eine behebbare Schwachstelle in einem erreichbaren, genutzten Teil von OPNexus: Patch-Release so schnell wie möglich, Ziel 7 Tage. Ein behebbarer Fund in einer Komponente, die OPNexus nicht nutzt oder nicht erreichbar betreibt: im nächsten ohnehin fälligen Release, spätestens nach 30 Tagen. Funde, für die der Verteiler noch keine Korrektur hat, werden bei jedem Neubau erneut geprüft. Die Images werden zu jedem Release auf aktuellen Alpine-/Debian-Paketen gebaut.

## Updater and Docker socket / Updater und Docker-Socket

The optional updater service (off by default) holds the Docker socket, which is root-equivalent on the host. It is small on purpose (no published port, its own token, admin requests only, fixed actions only). If you do not want to hand the socket to a container, leave it off and update from the console with `./opnexus update`; for the smallest blast radius run Docker rootless. Details: `docs/HANDBUCH.md`, section "Updates per Klick".

Der optionale Updater-Dienst (standardmäßig aus) hält den Docker-Socket, und der ist auf dem Host Root-gleich. Er ist bewusst klein gehalten (kein veröffentlichter Port, eigenes Token, nur Admin-Anfragen, nur feste Handgriffe). Wer den Socket keinem Container geben will, lässt ihn aus und aktualisiert mit `./opnexus update` auf der Konsole; den kleinsten Schaden bei einem Missbrauch hat Rootless Docker. Einzelheiten: `docs/HANDBUCH.md`, Abschnitt „Updates per Klick“.
