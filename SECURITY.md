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
