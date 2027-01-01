# Changelog (Deutsch)

> **Archiv (Deutsch).** Vollständige deutsche Fassung bis 1.37.8. Ab 1.38.0 wird der Changelog auf Englisch
> geführt ([CHANGELOG.md](CHANGELOG.md)); dort stehen die Einträge ab 1.36.0 auch übersetzt.
> Die Einträge 1.48.0 und 1.43.0 stehen zusätzlich auf Deutsch ganz oben; die Versionen 1.38.0 bis 1.42.3 gibt es nur auf Englisch.

Alle nennenswerten Änderungen an OPNexus, mit Version und Datum. Für die
vollständige Feature-Beschreibung (Screenshots, Verifikationsnachweise,
v1-Scope-Grenzen) siehe die datierten Abschnitte in [Handbuch](docs/HANDBUCH.md)
— dieses Dokument ist die kurze Versions-/Namens-Übersicht, nicht der
Ersatz dafür.

## Versionierung

OPNexus folgt [Semantic Versioning](https://semver.org/lang/de/)
(`MAJOR.MINOR.PATCH`):

- **MAJOR** — Breaking Changes (z.B. inkompatible API-/Schema-Änderungen,
  entfernte Features).
- **MINOR** — neue Features, rückwärtskompatibel (der Regelfall bei einem
  Projekt, das noch aktiv wächst).
- **PATCH** — Bugfixes und kleine Korrekturen ohne neues Feature.

Zusätzlich bekommt **jede MINOR- und MAJOR-Version einen Codenamen** —
Raubvögel, alphabetisch aufsteigend über die Releases hinweg (ähnliches
Prinzip wie Ubuntus alliterierende Tier-Codenamen, nur ohne den doppelten
Anfangsbuchstaben-Zwang). Ein PATCH-Release behält den Codenamen seiner
MINOR-Version. Die aktuelle Version steht in `frontend/lib/version.ts`
(`APP_VERSION`/`APP_CODENAME`) und `backend/app/version.py` — beide von
Hand gepflegt, keine Build-Pipeline/kein Git-Hash-Tagging, bewusst analog
zur bisherigen Konvention (siehe Handbuch, "Login-Infos" 2026-09-09). Sichtbar
in der App auf der Login-Seite, im Footer jeder Seite, auf `/about` und in
den Einstellungen.

Nächste Codenamen (der Reihe nach, wenn die jeweils nächste MINOR-Version
ansteht): Florence, Geneva.

## [1.48.0] "Jena" — 2027-01-01

**Frohes neues Jahr!** 1.48 „Jena“ ist unser erstes Release 2027, und es geht um etwas, das fast jeder schon einmal erlebt hat: eine Firewall ändern und sie danach nicht mehr erreichen. Mit **Guarded Change** (optional, Beta) nimmt die Firewall eine solche Änderung selbst zurück. Dazu kommen eine Sperrliste für alle Firewalls, eine neu geordnete Oberfläche und Rollouts auf mehrere Firewalls gleichzeitig. Mehrere Punkte stammen direkt aus GitHub-Issue #9: danke für die geduldigen Rückmeldungen.

**Guarded Change ist eine Beta.**

- **Erst im Labor ausprobieren.** Noch nicht für produktive Firewalls gedacht.
- **Auf jeder Firewall, auf der du es nutzt, ist ein Plugin nötig,** einmalig über die Root-Konsole installiert. OPNexus zeigt die Zeile zum Kopieren.
- **Getestet mit OPNsense 26.7.10, 26.7.10p2 und 26.7.11p3.** Auf anderen Versionen macht das Plugin erst einen Selbsttest und erlaubt dann nur einzelne Regeln.
- **Es schützt vor eigenen Fehlern,** etwa vor einer Regel, die dich aussperrt. Es schützt nicht vor jemandem, der schon Zugang hat.
- **Sein Recht schreibt Firewall-Regeln und Netzwerkeinstellungen,** auch ohne die passenden OPNsense-Rechte. Schütze den API-Schlüssel wie einen Administrator-Zugang.
- **Nicht alles wurde mit dem aktuellen Plugin auf einer echten Firewall probiert.** Die Liste steht im englischen [Changelog](CHANGELOG.md) unter *Not yet verified on a real firewall*.

**Vor dem Update:** Die Datenbankmigrationen (bis `0081`) laufen von selbst. Führst du eine eigene `docker-compose.yml`, ergänze beim Dienst `proxy` die Zeile `OPNEXUS_PUBLIC_HTTPS_PORT: ${PROXY_HTTPS_PORT:-443}` (`PROXY_HTTP_BIND_ADDRESS` ist optional) und ersetze beim Dienst `postgres-backup` beide `--exclude-table=` durch `--exclude-table-data=`. Menüeinträge und Seiten sind umgezogen; alte Links und Lesezeichen funktionieren weiter. Guarded Change ist aus, bis du es einschaltest.

- **Vor dem Update:** Läuft OPNexus hinter einer eigenen Proxy-Kette, prüfe die Einstellung zum Vertrauen in den Proxy (`TRUST_PROXY_HEADERS`; siehe unten *Client-Adresse hinter einem Proxy*). Kategorien, die mit 1.47 von einem Alias übernommen wurden, haben in OPNexus eventuell keine Farbe: prüfe sie und setze die Farbe, bevor du sie ausrollst. Ein Host-Alias mit Präfixlänge (auch `/32`) wird beim nächsten Bearbeiten abgelehnt: korrigiere den Eintrag dann. Eine Hierarchie-Regel mit einer Adresse oder einem Port, die die neuen Prüfungen ablehnen, muss vor dem nächsten Speichern korrigiert werden. Eine Filter- oder Hierarchie-Regel mit falsch geschriebenem Platzhalter wie `{{lan_net}}` wird erst nach der Korrektur ausgerollt.
- **Abmelden bei Untätigkeit (optional, standardmäßig aus).** Unter *Einstellungen › Anmeldung* kannst du Sitzungen im Browser nach einer Zahl von Minuten ohne Eingabe beenden lassen (mindestens 5). Selbst nachladende Seiten zählen nicht, also wird auch ein unberührtes Wallboard abgemeldet, und die über OPNexus geöffnete Firewall-Oberfläche endet mit der Sitzung. API-Tokens sind nicht betroffen.
- **Zwei-Faktor-Pflicht für lokale Konten (optional, standardmäßig aus).** Ein Konto ohne zweiten Faktor kann ihn dann nur noch einrichten, sein Passwort ändern oder sich abmelden. Einschalten kann das nur ein Administrator, der selbst mit zweitem Faktor angemeldet ist. Bestehende API-Tokens funktionieren weiter, Konten aus Single Sign-on sind nicht betroffen. Kann niemand einen zweiten Faktor einrichten, schaltet `python -m app.reset_2fa <benutzer> --lift-requirement` auf dem Server die Pflicht ab.
- Unter *Einstellungen › Anmeldung* weist OPNexus darauf hin, wenn Anfragen über einen Proxy kommen, dem es nicht vertraut, und deshalb alle Fehlversuche auf eine Adresse zählen.
- **Die Vorschau vor dem Ausrollen vergleicht mit den Firewalls** (Regeln, Hierarchie-Regeln, Aliase): was von Hand geändert wurde oder fehlt, eine Kopie aus dem HA-Abgleich, eine offene geschützte Änderung, ob das Ausrollen dort schreibt, was die automatische Rücknahme wiederherstellt und welche Firewalls nicht verglichen wurden.
- **Filterregeln für IPv4+IPv6.** Regeln und Hierarchie-Regeln können für beide IP-Versionen gelten (eine Regel, eine UUID), und von Hand angelegte lassen sich übernehmen. Quelle und Ziel müssen dann `any`, ein Alias oder eine Schnittstelle sein; Guarded Change kann solche Regeln noch nicht prüfen, sie werden auf dem normalen Weg ausgerollt. Ein geschütztes Ausrollen wird auch für eine Regel abgelehnt, die auf der Firewall von Hand auf IPv4+IPv6 geändert wurde (OPNexus liest sie dort vorher, und ein geschützter Rollout wird als Ganzes abgelehnt, wenn eine Ziel-Firewall nicht lesbar ist). Die Regelvorschau zeigt schon, wenn eine solche Regel nicht ausgerollt werden kann, weil eine Variable eine feste Adresse ist. Exportierte Konfigurationsdateien mit `inet46` können 1.47 und älter nicht lesen.
- **Das Protokoll `IPV6-ICMP` wird nur noch mit der IP-Version IPv6 angenommen** (Regeln, Hierarchie-Regeln, Port-Weiterleitungen, ausgehendes NAT, Übernahme, Konfigurations-Import, Guarded Change). In einer Filterregel mit IPv4 konnte die Firewall ihr Regelwerk nicht mehr laden, obwohl das Ausrollen Erfolg meldete. Eine früher so gespeicherte Filterregel wird nicht mehr ausgerollt, mit einer Meldung, die den Grund nennt: ändern, abschalten oder entfernen. Ein Rollback, der eine solche Regel wiederherstellen würde, schreibt sie ausgeschaltet und sagt es; eine Reparatur aus der Basislinie lehnt sie ab.
- **Eine neue Adresse für eine Firewall verlangt API-Key und Secret erneut,** auch bei festgesetztem Zertifikat. Skripte, die `base_url` über die API ändern, schicken `api_key` und `api_secret` mit. Adressen werden jetzt in einer Schreibweise gespeichert (Host klein geschrieben, ohne Standard-Port und Schrägstrich am Ende, internationale Namen in ASCII-Form). Im Audit-Log stehen alte und neue Adresse, Zertifikatsprüfung und Pin.
- Ein Host-Alias nimmt keine Adresse mit Präfixlänge mehr an (auch nicht `/32`), weil OPNsense sie beim Ausrollen ablehnt; die Meldung sagt, was stattdessen einzutragen ist. Vorhandene Einträge mit Präfixlänge musst du beim nächsten Bearbeiten des Alias korrigieren.
- ASN-Aliase lassen sich auf IPv4 oder IPv6 beschränken. Aliase mit dieser Einschränkung kannst du jetzt von einer Firewall übernehmen.
- Hierarchie-Regeln nahmen `{{VARIABLE}}` an, füllten sie aber nie. Jede Firewall bekommt jetzt ihre eigenen Werte, ein fehlender Wert stoppt das Ausrollen, bevor etwas geschrieben wird. Adressen und Ports prüfen Hierarchie-Regeln wie normale Regeln.
- Regeln mit falsch geschriebenem Platzhalter wie `{{lan_net}}` werden abgelehnt, statt als Text an die Firewall zu gehen.
- Der Konfigurations-Import nennt jetzt den Grund einer Ablehnung statt nur „ungültiger Wert“ und nimmt Platzhalter in Hierarchie-Regeln an.
- Auf Tablets kannst du Tabellen auch nach Spalten sortieren, die in den Details stecken (*Sortieren nach*). DHCP-Leases und -Zuweisungen lassen sich nach Adresse, Netz, Hostname und MAC-Adresse sortieren; IPv4- und IPv6-Adressen werden nach ihrem Wert sortiert.
- Guarded Change wählt die erste bereite Firewall vor statt einfach die erste; ist keine bereit, steht das auf der Seite. Ein installiertes, aber nicht nutzbares Plugin wird nicht mehr als fehlend gemeldet, und nach *Behalten* oder *Zurücknehmen* fordert der Dialog nicht erneut zum Behalten auf.
- Ein geschützter Sammellauf mit ungültiger Prüfprofil-ID wird mit einer Meldung abgelehnt statt mit einem Serverfehler.
- **Sicherheit: Sicherungsvergleich.** Zugangsdaten, die Plugins unter ungewöhnlichen Feldnamen speichern (zum Beispiel die DNS-Anbieter-Einstellungen des ACME-Plugins), sind jetzt im Vergleich zweier Sicherungen, im Baseline-Vergleich und im Git-Export verborgen. Normale Einstellungen bleiben lesbar.
- **Sicherheit: Audit-Protokoll.** Änderungen am Management-Tunnel, an den Log-Einstellungen, an der Policy-Hierarchie und an der Regelreihenfolge sowie das Zurücknehmen einer unbestätigten Änderung werden jetzt protokolliert, auch wenn sie abgelehnt werden.
- **Lange Fehlermeldungen einer Firewall halten OPNexus nicht mehr auf.** Das Verbergen von Passwörtern und Schlüsseln in Fehlermeldungen und Firmware-Protokollen braucht jetzt nur noch Zeit im Verhältnis zur Textlänge; verborgen bleiben dieselben Werte wie bisher. Eine viel zu große oder zu tief verschachtelte Fehlerantwort wird nicht mehr angezeigt: an ihrer Stelle steht ein kurzer Hinweis.
- **Guarded Change: kein Kennzeichen mehr an neuen Routen, Gateways und virtuellen IPs (Plugin 0.1.53).** Nach dem Bestätigen blieb das Kennzeichen `[gc:…]` in der Beschreibung einer neuen statischen Route, eines Gateways oder einer virtuellen IP stehen; es wird jetzt wie bei Regeln entfernt, auch in Änderungspaketen. Bei einem neuen VLAN-Netz bleibt es noch in der Beschreibung des VLANs und seiner Schnittstelle.
- **Guarded Change: ein IP-Alias lässt sich löschen (Plugin 0.1.53).** Das Löschen einer virtuellen IP vom Typ IP-Alias brach auf der Firewall ab, bevor etwas gelöscht war, und der Vorgang endete nach Ablauf der Frist zurückgerollt; CARP-Adressen waren nicht betroffen.
- **Guarded Change: OPNsense 26.7.11p3 ist eine getestete Version (Plugin 0.1.54).** Auf zwei Labor-Firewalls mit 26.7.11p3 liefen über OPNexus: Regeln, Alias-Inhalte, statische Routen und Änderungspakete mit Basisschutz (behalten, durch Fristablauf zurückgenommen, nach Verlust des Zugangs zurückgenommen), Regeln mit Tests (behalten und durch einen fehlschlagenden Test zurückgerollt), der Selbsttest und ein Neustart mit offenem Änderungspaket. Auf 26.7.11p3 nicht erprobt: Gateways, virtuelle IPs, VLANs, Schnittstellenadressen, WireGuard-Peers, IPv6, Floating- und Outbound-Regeln, Sammelläufe und CARP.
- **Guarded Change: ein Test kann direkt nach dem Vorschlagen der Test-IP starten (Plugin 0.1.54).** Der Vorschlag hinterließ einen ungeklärten Adresseintrag und den State seines Pings, und ein innerhalb etwa einer Minute gestarteter Test war nicht schlüssig. Eine Adresse, für die ein Gerät antwortet, wird wie bisher abgelehnt.
- **Guarded Change: ein Zurückrollen beendet genau die Verbindungen, die die wiederhergestellten Regeln sperren (Plugin 0.1.58).**
  Gefunden im 72-Stunden-Test. Beim Zurückrollen eines Alias, den eine Sperrregel nutzt, endeten alle inzwischen geöffneten
  Verbindungen von und zu den betroffenen Adressen, auch wenn die Regel nur Ping sperrt. Umgekehrt blieben Verbindungen offen, die
  die wiederhergestellte Regel sperrt: nach dem Zurückrollen einer gelöschten oder geänderten Sperrregel mit Alias und nach dem
  Zurückrollen eines Alias, der in einer Sperrregel umgekehrt (*nicht dieser Alias*) genutzt wird. Jetzt zählen Protokoll, Port,
  Richtung, Schnittstelle und der tatsächliche Inhalt des Alias; kann die Firewall es nicht entscheiden, wird die Verbindung
  beendet. Verbindungen, die schon vor der Änderung offen waren, bleiben. Eine Regel auf Port 8080 (auch 3, 85, 150, 256) wurde als
  anderer Port gelesen: Ihr Zurückrollen ließ sich nicht bestätigen. Auch das ist behoben. OPNexus verlangt jetzt Plugin 0.1.58; ein Vorgang, der auf
  einem älteren Plugin schon offen ist, lässt sich noch bestätigen oder zurückrollen.
- **Guarded Change: die Firewall führt das Plugin wie jedes andere (Plugin 0.1.56).** Von Hand installiert stand das Paket auf der
  Plugin-Seite der Firewall als *misconfigured*. Es meldet sich jetzt selbst an und steht als *orphaned* da, was bei einem Paket
  ohne Paketquelle normal ist. Das Recht heißt jetzt *Guarded Change: write access to firewall rules and network settings*,
  weil es genau das gewährt, auch ohne die passenden OPNsense-Rechte: Schütze den API-Schlüssel wie einen Administrator-Zugang.
  Sonst hat sich am Plugin nichts geändert. Zum Installieren
  zeigt OPNexus eine Zeile zum Kopieren in die Shell der Firewall: Sie lädt das Paket vom Release, prüft und installiert es.
- **Sicherheit: Client-Adresse hinter einem Proxy.** Mit `TRUST_PROXY_HEADERS=true` zählt nur der letzte Eintrag von `X-Forwarded-For`, den dein Proxy anhängt. Bei mehreren Proxys hintereinander muss der unmittelbar vor OPNexus die Adresse des Clients weitergeben.
- **Sicherheit: Anmeldelimit.** Das Limit für Fehlversuche bei Anmeldung und Passwortbestätigung gilt jetzt auch für viele gleichzeitige Anfragen, und falsche Zwei-Faktor-Codes zählen zusätzlich je Konto, egal von welcher Adresse sie kommen. Werden für ein Konto gerade zu viele Versuche zugleich geprüft, werden weitere abgewiesen und können kurz darauf wiederholt werden.
- **Sicherheit: Single Sign-on.** Aufrufe des Anmelde-Rückwegs, die nicht zur eigenen Anmeldung des Browsers gehören, zählen nicht mehr für die Anmeldesperre.
- Übernahme: Eine von Hand angelegte Filterregel, die sich nur in den Kategorien von der zentralen Regel unterscheidet, lässt sich jetzt verknüpfen; du wählst, ob die Kategorien der Firewall oder die aus OPNexus gelten.
- Beim Übernehmen eines Alias bleibt die Farbe seiner Kategorien erhalten; ein späterer Rollout entfernt keine Farbe mehr von der Firewall, die OPNexus nie erfasst hat.
- Bitte nach dem Update prüfen: Kategorien ohne Farbe, die mit 1.47 übernommen wurden, haben auf der Firewall womöglich eine Farbe, die OPNexus nie erfasst hat. Setze die Farbe an der zentralen Kategorie, bevor du sie ausrollst.
- Am Telefon zeigt die Übernahme von Firewall-Konten die Einträge als Karten.
- Aliase, die es auf einer Firewall schon gibt: Weicht nur die Beschreibung ab, lässt sich der Alias verknüpfen, und du wählst, welche Beschreibung gilt, im Übernahme-Assistenten auch mit einem Klick für alle solchen Aliase.
- Standort-Variablen: Eine Regel oder ein NAT-Eintrag mit mehreren Ziel-Firewalls darf jetzt einen zentralen Alias mit Standort-Variable im Inhalt benutzen, auch wenn die Einträge je Standort verschieden sind. Der Alias muss zuerst auf alle Ziele ausgerollt und bestätigt sein, und jede Firewall muss genau das haben, was die aktuelle Definition für sie ergibt; sonst wird das Ausrollen wie bisher abgelehnt. Andere Aliase müssen weiter überall gleich sein. (GitHub-Issue #9)
- Übernahme von Aliasen: Dieselben Einträge in anderer Reihenfolge gelten als gleicher Inhalt (Verknüpfen, Übernahme-Assistent, Gleichheitsprüfung bei mehreren Ziel-Firewalls, Vergleich mit einer Definition mit Standort-Variablen, Live-Vergleich und Baseline-Vergleich). Sonst gilt nichts als gleich, und was auf eine Firewall geschrieben wird, behält seine Reihenfolge. (GitHub-Issue #9)
- Übernahme von Aliasen: Ein Alias, dessen Kategorien vom zentralen abweichen, lässt sich verknüpfen, und du wählst, ob die Kategorien der Firewall oder die zentralen gelten, auch zusammen mit einer abweichenden Beschreibung. Kategorien der Firewall, die OPNexus nicht abbilden kann, werden genannt, und dann wird der Alias nicht verknüpft. (GitHub-Issue #9)
- Übernahme: Die Liste bleibt nach **Verknüpfen** oder **Übernehmen** an ihrer Stelle, statt nach oben zu springen, auch wenn das erneute Lesen fehlschlägt; mehrere Texte sind klarer. (GitHub-Issue #9)
- Behoben: Beim Übernehmen von Konten bleibt nach dem Wechsel der Firewall nicht mehr die Liste der vorherigen anklickbar.
- Aliase mit Standort-Variablen: Die Vorschau zeigt auch eine von Hand geänderte Beschreibung und nennt sich nach dem Vergleich mit der Firewall nicht mehr „kein Live-Abgleich“.
- Standort-Variablen: Bei mehreren Ziel-Firewalls werden ein Alias mit Standort-Variable und die darin verschachtelten Aliase jetzt auch dann verglichen, wenn alle Ziele dieselben Einträge zeigen; ein Standort mit den Einträgen eines anderen wird also abgelehnt. Beim Ausrollen einer ausgeschalteten Regel oder eines ausgeschalteten NAT-Eintrags werden keine Aliase verglichen, eine abgelaufene Regel wird also auch dann abgeschaltet, wenn ein Alias noch nicht ausgerollt ist.
- Guarded Change: Das geschützte Ausrollen einer Regel lehnt jetzt ab, was auch das normale Ausrollen an Regel und Zielen ablehnt: eine Firewall, die kein aktives Ziel der Regel ist, eine Schnittstelle oder einen Alias, die auf einem anderen Ziel etwas anderes bedeuten (ausgenommen der Fall mit Standort-Variable oben), eine fehlende Schnittstellen-Rolle und einen noch nicht bestätigten Alias. Geprüft wird beim Start und noch einmal vor jedem späteren Schritt eines Sammellaufs. Geschütztes Entfernen ist nicht betroffen.
- Guarded Change: Das geschützte Ausrollen einer Regel verlangt jetzt denselben Pflicht-Kommentar wie das normale (im Dialog und im Sammellauf); er steht im Audit am Ausrollen. Ein von OPNexus verwalteter Alias lässt sich nicht mehr als direkte geschützte Änderung bearbeiten: er wird auf der Alias-Seite geändert. Von Hand angelegte Aliase bleiben bearbeitbar.
- Guarded Change: Eine Regel oder ein Alias, deren letztes Ausrollen zurückgenommen wurde oder fehlschlug, gilt weiter als von OPNexus verwaltet, solange sie auf der Firewall stehen, und lässt sich dort nicht mehr direkt geschützt ändern. Ein geschützter Sammellauf über mehrere Firewalls hält jetzt die Kategorien der Regel fest; vorher zeigte die Regel dauerhaft offene Änderungen.
- **Guarded Change (Beta): Basisschutz.** Eine Änderung lässt sich jetzt ohne Prüfprofil schützen: Die Firewall wendet sie an, und wenn niemand innerhalb der Frist *Behalten* drückt (Standard 3 Minuten, 2 bis 30), nimmt die Firewall sie selbst zurück. Vor dem *Behalten* prüft OPNexus, dass es die Firewall noch über eine neue Verbindung erreicht. Geprüft wird dein Zugang, nicht deine Dienste, und die Oberfläche sagt das auch. Wählbar in den Dialogen zum geschützten Ausrollen und Löschen einer Regel neben *Mit Tests*, im Assistenten für Änderungen, und vorausgewählt, wo es kein Prüfprofil gibt. Ein Rückbau erscheint als *Gestoppt und zurückgenommen*, nicht als Fehler. In einem Sammellauf über mindestens zwei Firewalls kann *Behalten* entfallen, sobald der Zugang nachgewiesen ist. Unter Vier-Augen-Freigabe muss nach dem Start durch den Freigebenden trotzdem jemand rechtzeitig *Behalten* drücken.
- **Guarded Change (Beta): eigene Unterseiten statt einer langen Seite.** *Firewalls* (Zustand jeder Firewall und der eine nächste Schritt, mit klaren Meldungen bei fehlendem Plugin oder Recht), *Tests* und *Verlauf*; eine neue Änderung läuft in vier Schritten, ein Prüfprofil in drei, jeder Vorgang hat eine eigene Adresse mit einer eigenen Seite für die Nachweise. Alte Links funktionieren weiter.
- **Guarded Change (Beta) in der Bestätigungsleiste.** Die Leiste auf jeder Seite listet offene geschützte Änderungen; eine, die auf *Behalten* wartet, lässt sich dort behalten oder zurücknehmen.
- Die Regelseite ist auch mit vielen Regeln schnell: Die Liste zeigt 50 Regeln je Seite (Suche, Filter und Sortierung gelten weiter für alle; „alle auswählen“ für die ganze Liste steht in der Auswahlleiste), die Firewalls werden erst beim Öffnen eines Editors nach den Auswahllisten gefragt, und die Seite zeichnet sich nicht mehr jede Sekunde neu, solange nichts auf eine Bestätigung wartet.
- Messwerte sind begrenzt: Jeder Messwert bleibt 7 Tage (neue Einstellung), ältere werden bis zum Ende der Aufbewahrung (30 Tage) auf einen je 15 Minuten ausgedünnt. Das Update selbst dünnt nichts aus, was schon gespeichert war. Die Einstellungen zeigen, was die Messwerte belegen und belegen werden.
- Die Log-Erfassung zeigt, wie viel ein Tag braucht, und warnt, wenn Speicherlimit oder freie Platte weniger fassen als die Aufbewahrung. Behoben: Nachdem Postgres die Log-Tabelle aufgeräumt hatte, konnte das Speicherlimit weiter Einträge löschen, bis die Tabelle fast leer war.
- Ist der Server oder seine Datenbank nicht erreichbar (Neustart, Update, volle Platte), zeigt der Proxy statt „Bad Gateway“ eine Seite auf Deutsch und Englisch, die sagt, was los ist, und sich selbst neu lädt; die Oberfläche unterscheidet Server weg und Netz weg, eine nicht darstellbare Seite und eine gescheiterte Abfrage sagen das in Worten und bieten einen neuen Versuch an.
- Der Log-Import pausiert, solange die Platte des Servers fast voll ist (unter 5 % oder 1 GB frei; er läuft über 8 % und 2 GB von selbst weiter). Die Log-Einstellungen zeigen den freien Platz. Behoben: Die Größengrenze der Log-Tabelle liest frische Tabellenstatistik, bevor sie handelt.
- Behoben: Ein auf halbem Weg gescheitertes Umsortieren der Hierarchie (etwa beim Zurücknehmen) konnte eine Block-Regel über ihrer Pass-Regel stehen lassen; die Reihenfolge wird jetzt von vorne aufgebaut.
- Eine neue Regel beginnt nicht mehr als „alles nach alles erlauben“: Quelle und Ziel müssen gewählt werden, und eine Regel, die alles durchlässt, sagt das.
- Änderungen, die auf eine Bestätigung warten, stehen als Leiste auf jeder Seite, mit Restzeit (auch im Tab-Titel), „Bestätigen“ und „Zurücknehmen“.
- Eine Firewall anzulegen ist eine eigene Seite in drei Schritten: Erst wird die Verbindung geprüft (erreichbar, Zertifikat, API-Schlüssel, Rechte); die apikey.txt kann eingelesen werden.
- Sicherheitsbefunde führen zu der Stelle, an der man sie behebt, in OPNexus oder in der Weboberfläche der Firewall.
- Behoben: Links zur Dokumentation folgen der Sprache der Oberfläche; der README-Befehl für den Zugriff aus dem Netz setzt auch `TRUST_PROXY_HEADERS=true`.
- Schneller bei vielen Firewalls: Die Abfragerunden (Messwerte, Logs, Abgleiche, Zertifikate) fragen die Firewalls gleichzeitig, die Startseite wartet nicht mehr auf eine nicht erreichbare Firewall, und die Verlaufsgrafiken laden etwa 50-mal weniger Daten.
- Neu: Alias-Typen **GeoIP**, **URL** und **URL-Tabelle**, jeder mit eigenen Feldern (Länderauswahl mit Regionen; Adressliste und Aktualisierungsintervall). Ein GeoIP-Alias wird nicht auf eine Firewall ohne GeoIP-Datenbank ausgerollt (er wäre dort leer), und solange die Änderung auf die Bestätigung wartet, zeigt OPNexus, was jede Firewall geladen hat, und warnt, wenn die eigene Adresse, die von OPNexus oder eine Verwaltungsadresse in der Tabelle steht.
- Adressen mit Zugangstoken sind überall maskiert (Oberfläche, API, Verlauf, Suche, Audit, Fehlertexte, Konfigurationsexport, Sicherungsvergleich); auch der Lizenzschlüssel einer GeoIP-Download-Adresse ist im Sicherungsvergleich und im Git-Export verborgen.
- Neu: **Sperrliste** - eine IP-Adresse oder ein Netz mit Grund und Ablauf (Standard 24 Stunden) auf allen Firewalls sperren. Ein Alias und zwei Sperrregeln werden einmal eingerichtet; Aussperr-Adressen werden abgelehnt, abgelaufene Einträge automatisch entfernt, offene Verbindungen auf Wunsch beendet, und Logzeilen sowie die häufigsten geblockten Quellen haben einen Sperren-Knopf.
- Installation in drei Befehlen: `./opnexus init` legt die `.env` mit einem Datenbank-Passwort an, fragt nach der Adresse, startet OPNexus und zeigt Adresse, Fingerabdruck der Zertifizierungsstelle und Admin-Passwort. `./opnexus address <IP-oder-Name>` ändert die Adresse später; der Befehl setzt auch die sicheren Cookies, und `TRUST_PROXY_HEADERS` nur, wenn der mitgelieferte Proxy der einzige Weg hinein ist.
- Zum Release-Bundle gibt es jetzt `SHA256SUMS` und eine cosign-Signatur; der öffentliche Schlüssel liegt auch auf opnexus.dev. `SECURITY.md` erklärt die Prüfung und sagt, was nicht geschützt ist; `security.txt` auf der Website.
- Handbuch: neuer Abschnitt „Deinstallieren“. Die Kommentare in `.env.example` und `docker-compose.yml` sind jetzt englisch.
- **Kategorien und NPTv6 (1.47, Korrekturen aus dem Live-Test).** Eine Ablehnung der Firewall ist jetzt ein lesbarer Satz (Feld und die eigene Meldung der Firewall) statt Rohdaten oder eines mitten im Text abgeschnittenen Satzes. Das Löschen einer Kategorie prüft zuerst auf jeder Firewall, auf der OPNexus sie löschen würde, ob noch eine Regel sie benutzt: Ist das irgendwo so, wird nirgends etwas gelöscht (`CATEGORY_IN_USE_ON_HOST`; `CATEGORY_USE_CHECK_FAILED`, wenn sich das nicht lesen lässt). Eine Farbe mit führendem `#` (`#3b82f6`) wird angenommen und ohne `#` gespeichert, eine falsche Farbe bekommt den Hinweis mit Beispiel. Ein Deployment, das zurückgenommen wurde, weil es niemand bestätigt hat, sagt das jetzt. Der Ausroll-Knopf einer Kategorie wartet auf die Prüfung der Ziel-Firewalls, damit der Hinweis „eine Kategorie dieses Namens wird übernommen“ vor dem Klick auf dem Bildschirm steht. Beim Übernehmen einer Regel steht, welche Kategorien auf der Firewall unverändert bleiben.
- **Netzwerk-Tabellen: Sortieren und nicht zugewiesene Schnittstellen.** Ein Klick auf eine Spaltenüberschrift sortiert Schnittstellen, VLANs, virtuelle IPs, Gateways, Routen und die übrigen Netzwerklisten (auf dem Telefon: *Sortieren nach*); die Schnittstellenliste kann nicht zugewiesene Geräte ausblenden und sagt, wie viele ausgeblendet sind. (GitHub-Issue #9)

- **Lizenz: AGPL-3.0 statt PolyForm Shield.** Ab dem nächsten Release steht OPNexus unter der GNU Affero General Public License v3.0 (Open Source, von der OSI anerkannt). Weiterverkauf und der Einsatz durch Dienstleister für die Firewalls ihrer Kunden sind erlaubt; wer eine veränderte Version weitergibt oder über ein Netzwerk anbietet, muss den Quelltext der Änderungen unter derselben Lizenz anbieten. Die Versionen bis 1.45.x bleiben für alle, die sie erhalten haben, unter PolyForm Shield. Neu: `CONTRIBUTING.md` und eine Beitragsvereinbarung (`CLA.md`), damit Beiträge später weiterlizenziert werden können.

- **Hostseite einer Rolle, die nur Hosts lesen darf.** Eine eigene Rolle mit `hosts.read`, aber ohne `policy.read`, sah auf *Hosts* „Deine Rolle enthält dieses Recht nicht“ statt ihrer Firewalls: Die Seite fragte die Hierarchie-Gruppen (nur eine Spalte und ein Formularfeld) zusammen mit der Hostliste ab, und deren Ablehnung ließ die ganze Seite scheitern. Ohne `policy.read` werden die Gruppen nicht mehr abgefragt.
- **Guarded Change auf einer OPNsense-Version, die nur der Selbsttest freigegeben hat**, sagt das jetzt: Die Ablehnung nennt die Version als nur für einzelne Regeln freigegeben (vorher hieß es, man solle das Plugin aktualisieren), *Neue Änderung* bietet dort nur Regeln an, und Prüfseite und Handbuch sagen es.
- **Guarded Change, Basisschutz:** Der Dialog, der die Änderung gestartet hat, sagt, dass du innerhalb der Frist *Behalten* drücken musst, und bietet *Behalten* und *Zurücknehmen* gleich dort an.
- **Von Hand auf einer Firewall geänderte Aliase mit Standort-Variablen** werden beim Ausrollen des Alias wieder geschrieben (vorher meldete das Ausrollen Erfolg und schrieb nichts); die Vorschau zeigt den Unterschied. Aliase ohne Variablen verhalten sich wie bisher.
- **Update-Center:** Nach einem Update oder Neustart zeigt die Karte nicht mehr das alte „Updates verfügbar“ und „Neustart nötig“, und während des Neustarts erscheint kein Quelltext einer Webseite als Fehler.
- **Guarded Change, Kleinigkeiten:** Meldungen zum Plugin sind übersetzt, Schalter zeigen ja/nein statt 1/0, Änderungsarten stehen in Worten da (im Verlauf mit Netz der Route und Name der Regel), der Selbsttest wird nur angeboten, wo er die Version freigeben kann, ein zu altes Plugin sagt, wie man es aktualisiert, und die Meldung zum Rückbau nach Verbindungsverlust besteht aus zwei Sätzen.
- Übernehmen: Die Bestätigung zählt ausgelassene Einträge getrennt von den nicht übernehmbaren. Eine wegen eines Alias abgelehnte Ausrollung nennt das Feld in deiner Sprache.
- Handbuch: welche Änderungsarten Guarded Change wegen des Management-Wegs vorab ablehnt (Routing, Adressen, Tunnel) und dass Firewall-Regeln und Aliase stattdessen zurückgenommen werden, wenn OPNexus nicht mehr bestätigen kann.

## [1.43.1] "Edinburgh" — 2026-12-07

- **Links auf den neuen Seiten waren im dunklen Design schlecht lesbar.** Die blauen Links auf *Blueprints* und *Freigaben* (und der *Zurück*-Link, der Objekt-Link in einem Antrag, die Links „Lauf fortsetzen“ und die Filter-Chips) behielten das dunkle Markenblau auf dunklem Grund und fielen durch die Kontrastprüfung. Sie haben jetzt das helle Markenblau wie die übrigen Links.
- **Regelseite: zweimal schnell `d` gedrückt.** Das Tastenkürzel, das den Entwurf einer Regel aus- oder einschaltet, nahm beim zweiten Druck vor dem erneuten Lesen der Liste Stand und Version der Regel von vor dem ersten Druck; die zweite Änderung ging mit alter Version hinaus (abgelehnt als „inzwischen geändert“ oder falsch herum). Es läuft jetzt immer nur ein Umschalten; der zweite Druck wartet auf das Neuladen.
- **`opnexus` ohne `.env`-Datei brach wortlos ab.** In einem Verzeichnis ohne `.env` (frischer Checkout, Doku-Build) endete jedes Kommando, auch `opnexus help` und `opnexus status`, stumm mit Status 2. Jetzt erscheinen die Hilfe oder die klare Meldung („docker-compose.yml nicht gefunden“). Installationen mit `.env` waren nicht betroffen.
- **Freigaben: Die Detailseite eines ausgeführten Antrags folgte dem Bestätigungsfenster schlecht.** Nachdem die Änderung auf der Seite des Objekts bestätigt (oder nach Ablauf zurückgesetzt) worden war, zeigte der Antrag weiter „Wartet auf Bestätigung“, den Countdown und „Jetzt bestätigen“. Die Detailseite zeigt jetzt den aktuellen Stand jeder Firewall.
- **Freigaben: Eine Firewall, die die ausgerollte Änderung abgelehnt hat, wurde als Erfolg gemeldet.** Das Ergebnis sagte grün „Freigegeben und ausgerollt“ neben einem roten Fehler-Kennzeichen, ohne Grund. Jetzt erscheint eine Warnung mit der Meldung der Firewall.
- **Dunkles Design: Die gelben Hinweise waren helle Kästen mit braunem Text** (laufendes Bestätigungsfenster, Entwürfe, Warnungen auf den Freigabe-Seiten). Sie haben jetzt die dunklen warmen Farben.
- **Menü und Dashboard einer Rolle, die nur Hosts lesen darf,** fragen den Server nicht mehr nach Freigaben und Governance-Einstellungen (zwei 403-Antworten bei jedem Laden).
- **Blueprint-Lauf: „Abbrechen und entfernen“ antwortete 404,** wenn eine Regel des Laufs inzwischen gelöscht worden war, und der Lauf ließ sich nicht beenden. Eine Regel, die es nicht mehr gibt, wird übersprungen.
- **Alias-Prüfung: Eine Liste mit hunderten Einträgen machte Karte und Dialog sehr lang,** die Kapazitätswarnung stand unten außerhalb des Bildes. Lange Listen zeigen die ersten Zeilen mit „Alle anzeigen“, die Kapazitätswarnung steht über den Änderungen.
- **Regel-Ablauf: Das Formular prüft die 5-Minuten-Grenze selbst.** Das Feld kennt nur volle Minuten und die Anfrage braucht einen Moment; eine Zeit „jetzt + 6 Minuten“ konnte deshalb vom Server noch abgelehnt werden. Das Formular verlangt jetzt etwas mehr Abstand, nennt die früheste mögliche Zeit, läuft mit der Uhr mit und prüft beim Speichern noch einmal.
- **Deutsche Oberfläche: eine Anredeform.** Texte der Seiten Freigaben, Lebenszyklus, Rollen, Bearbeitungskonflikt und Bereinigung mischten „du“ und „Sie“; alle sprechen jetzt mit „du“.
- **Dokumentation.** Das Handbuch beschreibt das neue Verhalten: das Ergebnis einer Freigabe, wenn eine Firewall abgelehnt hat, den frühesten Ablauf, den das Formular annimmt, und den Kapazitätshinweis über den Änderungen mit *Alle anzeigen* für lange Aliase.
- **Korrektur.** 1.43.0 erschien am 2026-12-06, nicht am 2026-12-05, wie die Überschrift sagte; die Überschrift ist berichtigt.

## [1.43.0] "Edinburgh" — 2026-12-06

*Zusammenarbeit im Team.* Freigaben nach dem Vier-Augen-Prinzip, eine Kapazitätsprüfung für Aliase, ein optionaler Regel-Lebenszyklus mit automatischem Abschalten zum Ablauf, die geführte Einrichtung einer neuen Firewall aus einem Blueprint, ein einheitlicher Hinweis bei Bearbeitungskonflikten und drei geschlossene Lücken bei eigenen Rollen.

- **Freigaben (Vier-Augen), optional, standardmäßig aus.** *Einstellungen › Anmeldung & Zugriff › Freigaben* (Admins): Der Modus ist *aus*, *alle Firewalls* oder *ausgewählte Firewalls*, und er gilt für alle oder nur für Konten, die sich nicht selbst freigeben dürfen. Ist er an, läuft eine Änderung, die eine Konfiguration an eine Firewall ausrollt (39 Routen: Regeln, Aliase, NAT, Schnittstellen und Netzwerkobjekte, VPN, Zertifikate, Hierarchie und weitere), nicht sofort, sondern wird ein **Antrag**, den jemand mit dem neuen Recht `approvals.decide` (nur Admins) unter *Freigaben* freigibt oder ablehnt. Der Freigeber **rollt im selben Schritt aus**, mit seiner eigenen Sitzung, sodass die üblichen Prüfungen und der automatische Rückweg wie bisher greifen; hat sich die Vorschau seit dem Antrag geändert, steht der Antrag auf *überholt* und es wird nichts geschrieben. Anträge laufen ab (Standard 72 Stunden), der Antragsteller kann sie zurückziehen, und sie werden automatisch zurückgezogen, wenn das Konto entfernt wird oder seine Rolle verliert oder ein Token widerrufen wird. Freigeben und Ablehnen gehen nur mit einer Browser-Sitzung, nie mit einem API-Token. Cluster-Partner sind immer mit dabei; Updates, Neustarts, Ausrollen von Plänen, geplante Wartung und die Regel-Bereinigung sind nicht erfasst. Sammelläufe fragen einmal und werden einmal freigegeben. Das Audit hält Antrag, Entscheidung und Ausführung fest; das Benachrichtigungsereignis *Freigabe-Anträge* und das Zähler-Abzeichen in der Seitenleiste informieren die Freigeber. Neue Rechte: `approvals.read`, `approvals.request`, `approvals.decide`. **Die Pflicht ändert nur ein Mensch:** `PUT /api/settings/approvals` wird für einen API-Token abgewiesen, auch das Einschalten, und bei aktiver Pflicht kann ein Token (auch mit Bereich *admin*) keine Konten oder Rollen mit `approvals.decide` anlegen, ändern, zurücksetzen oder löschen, keine SSO-Gruppe auf eine solche Rolle zeigen lassen, die Antragsmeldungen nicht stummschalten und keine Firewall durch Ändern oder Entfernen ihres Cluster-Namens oder Löschen einer gewählten Firewall aus der Pflicht nehmen; die Regel-Bereinigung wird unter der Pflicht für einen Token abgewiesen. Jede Abschwächung (Modus, *nur Konten ohne Freigaberecht*, Selbstfreigabe, eine Firewall aus der Auswahl, ein gelöster Cluster-Partner, eine gelöschte gewählte Firewall, eine leere Auswahl) wird protokolliert und als Benachrichtigung *Freigabepflicht abgeschwächt* gesendet, unabhängig vom Schalter der Antragsmeldungen. Freigeber sehen und entscheiden nur Anträge aus Bereichen, die sie lesen dürfen. Eine Firewall mit leerem Cluster-Namen hat keinen Cluster. **Grenzen:** Ein Admin-Token kann weiterhin die Benachrichtigungskanäle ändern, und das Vier-Augen-Prinzip schützt nicht vor einem böswilligen Administrator mit Browser-Sitzung.
- **Kapazitätsprüfung beim Ausrollen eines Alias.** Die Vorschau liest je Ziel-Firewall die Tabellengrenze und die belegten Einträge und warnt, wenn das Alias die Tabellen über einen einstellbaren Anteil hinaus füllen würde (Standard 80 %, *Einstellungen › Betrieb › Ausrollen und Firewall-Zugriff*, 50 bis 99). Das Ausrollen wird mit `CAPACITY_EXCEEDED` nur abgelehnt, wenn schon die sicheren Einträge die Grenze überschreiten; eine Firewall, die sich nicht lesen lässt, blockiert nie. Eine neue Karte *Kapazität* auf der Host-Seite zeigt Tabelleneinträge, Zustände und die größten Tabellen. Geprüft werden nur Aliase, weil pf für Regeln und Speicher keine lesbare Grenze liefert. Ein neues OPNsense-Recht ist nicht nötig.
- **Regel-Lebenszyklus: Besitzer, Ticket, Prüfdatum und Ablauf (optional, standardmäßig aus).** *Einstellungen › Anmeldung & Zugriff › Regel-Lebenszyklus* schaltet ihn ein. Zentrale Filterregeln tragen dann Besitzer, Ticket, *Prüfen bis* und einen Ablauf; die Regelseite bekommt Abzeichen, Filter und den Reiter **Lebenszyklus** mit CSV-Export, und *Als geprüft markieren* (einzeln und als Sammelaktion) hält fest, wer die Regel geprüft hat, und setzt das Datum weiter. Neues Recht `policy.recertify` (Admins und Operatoren). Ist die Einstellung aus, ändert sich weder die Oberfläche noch die API. Die Daten liegen in einer eigenen Tabelle und gehen nie an eine Firewall. Eine Regel mit Ablauf und dem Schalter *Regel zum Ablauf automatisch deaktivieren* schaltet ein Job (etwa einmal je Minute, nur auf dem aktiven Knoten eines Hochverfügbarkeits-Paars) **über das normale Ausrollen** ab: Alle üblichen Prüfungen greifen, und die Prüfung des Verwaltungswegs ist streng, eine unklare Antwort zählt also als Befund. Spricht etwas dagegen (eine offene Änderung, eine Wartung, ein abweichender Entwurf, eine Firewall, die nicht antwortet, ein Risiko für den Weg hinein), wird nichts geschrieben, der Grund wird angezeigt (*übersprungen*), und der Job versucht es alle 15 Minuten neu, 24 Stunden lang; danach ist der Zustand *fehlgeschlagen*, und **Erneut versuchen** plant ihn neu. Statt der Bestätigung durch eine Person liest ein **Maschinencheck** die Regel von jeder Firewall zurück; nur wenn alle sie als aus melden, schließt der Job das Bestätigungsfenster selbst, sonst nimmt das normale automatische Zurücksetzen die Änderung zurück. Zustände: geplant, läuft, wird geprüft, erledigt, übersprungen, fehlgeschlagen, verpasst (ein Ablauf, der in eine Zeit fiel, in der die Funktion aus war, oder den der Job erstmals mehr als 24 Stunden nach seinem Datum sieht, wird nicht ausgeführt; *Erneut versuchen* gilt dafür nicht, setze einen neuen Ablauf). Ein abgestürzter Lauf wird neu gestartet und ist nach 3 Neustarts oder 24 Stunden *fehlgeschlagen*; die Bestätigung ist alles oder nichts über alle Firewalls; bleibt die Regel auf einer in OPNexus deaktivierten Firewall aktiv, endet der Ablauf als *erledigt* mit der Warnung `disabled_host`, und der Alarm bleibt; der Job stellt die Hierarchie-Reihenfolge nie wieder her; der Deploy-Kommentar nennt die Person, die den Ablauf gesetzt hat. Akteur ist `system:rule-lifecycle`; unter Freigabepflicht dürfen nur Konten, die ohne Freigabe ausrollen dürfen, einen automatischen Ablauf setzen, verschieben oder entfernen, und *Erneut versuchen* braucht dasselbe (`RULE_EXPIRY_NEEDS_APPROVER`). Drei Benachrichtigungen (eine Sammelmeldung für fällige Prüfungen, Regel läuft ab, Ablauf nicht ausgeführt) teilen sich einen Schalter unter *Einstellungen › Benachrichtigungen*. Der Maschinencheck beweist den Weg von OPNexus zur Firewall, nicht den eigenen Zugang eines Administrators.
- **Neue Firewall aus einem Blueprint (optional, standardmäßig aus).** *Einstellungen › Anmeldung & Zugriff › Aufgabentrennung* hat den Schalter *Blueprints*. Ein **Blueprint** verweist auf Gerätegruppen (und höchstens eine Hierarchie-Gruppe) und trägt Anmerkungen zu den Variablen und Schnittstellen-Rollen, die aus deren Objekten gelesen werden (ein Beispiel ist nur Platzhaltertext, nie ein Wert). Ein wiederaufnehmbarer Assistent in sechs Schritten richtet eine **neue** Firewall ein (eine ohne jedes Deployment): anbinden oder wählen, Blueprint wählen, Werte eintragen, die **Vorschau** prüfen (ein Urteil je Objekt, die Reihenfolge, die Vorbedingungen und die Prüfung des Verwaltungswegs für den fertigen Zustand), dann in vier Stufen (Aliase, NAT, Regeln, Hierarchie-Regeln) in **Abschnitten** ausrollen, nach jedem eine Bestätigung; ein ablaufendes Fenster pausiert den Lauf. Vorher wird eine Sicherung der Firewall-Konfiguration erstellt, und die Firewall wird in einem Schritt Gruppenmitglied; ein sicherer Befund der Prüfung des Verwaltungswegs braucht den Haken **und** den getippten Firewall-Namen. *Prüfen* liest alles zurück und führt die Prüfungen des Blueprints von der Firewall aus. **Abbrechen** nimmt zurück, was auf Bestätigung wartet, und behält dann das Bestätigte oder baut alles wieder zurück (zweimal gefragt; das Entfernen einer Regel wird gegen den Verwaltungsweg geprüft). Bei eingeschalteten Freigaben ist der erste Lauf auf einer Firewall für Konten ausgenommen, die freigeben dürfen (`approvals.decide`), **aber nur mit Objekten, die schon mit gleichem Inhalt auf einer anderen Firewall bestätigt aktiv sind, die heute unter der Pflicht steht** (sonst der Vorschau-Blocker `BLUEPRINT_OBJECT_NEVER_APPROVED`; ein Beleg von einer Firewall, auf der die Pflicht erst später einsetzte, zählt trotzdem); alle anderen bekommen `APPROVAL_REQUIRED`, einen Antrag für einen ganzen Lauf gibt es nicht. Haken und getippter Name beim Start gelten nur für die damals angezeigten Befunde (ein neuer sicherer Befund pausiert den Lauf mit `MANAGEMENT_PATH_AT_RISK`). Ein Lauf, der ohne Pflicht begann, kann, sobald die Pflicht für seine Firewall gilt, nur von einem Freigeber fortgesetzt oder mit *Alles wieder zurückbauen* beendet werden (*Bestätigtes behalten* bleibt frei). *Alles wieder zurückbauen* fragt die Verwaltungsweg-Prüfung einmal für alle Regeln, zweimal zeitlich (vorher und unmittelbar vor dem Löschen, unter der Richtliniensperre). Grenzen: Die Sicherung am Start hält die Richtliniensperre ohne eigenes Zeitlimit, und *Prüfen* fragt den Verwaltungsweg nicht erneut. Starten, Fortsetzen, Bestätigen, Prüfen und Abbrechen brauchen eine Browser-Sitzung, nie einen API-Token. Grenzen: eine Firewall je Lauf, VPN-Objekte laufen nicht mit, keine Netzwerk-Stufe (VLANs und Adressen kommen vorher). Eine Einrichtungszeit wird nicht versprochen.

- **„Geändert von X um Y“ bei jedem Bearbeitungskonflikt.** Die Prüfung *inzwischen geändert* (`expected_version` / `expected_updated_at`) erfasst jetzt auch Gerätegruppen, die Rolle eines Kontos, eigene Rollen und die Einstellungen von Aufgabentrennung, Benachrichtigungen, Single Sign-on, System, GUI-Zugang, Backups, Audit-Export, Logs, Overlay mit Peers, Update-Prüfung und Freigaben. Die Antwort nennt, wer das Objekt wann geändert hat (`EDIT_CONFLICT_BY`), und das Formular sagt es, statt nur zum Neuladen aufzufordern. Der Parameter ist optional, bestehende Skripte laufen unverändert weiter.
- **Eigene Rollen: drei Lücken geschlossen.** *Suche* und *Dashboard* zeigen nur noch, was die Rolle lesen darf (der Aktivitätsfeed braucht `audit.read`), und eine geplante Wartung wird übersprungen, wenn das Konto, das sie geplant hat, `maintenance.execute` nicht mehr hat (Status *übersprungen*, ein Audit-Eintrag und die übliche Benachrichtigung). Eingebaute Rollen bleiben unverändert. Der Rechtekatalog hat 51 Rechte.
- **Rohe Übersetzungsschlüssel und falsche Beschriftungen in den Netzwerk- und System-Formularen.** Die Spalte *Port* der DNS-Weiterleitungen und der Syslog-Ziele zeigte den rohen Schlüssel `network.field.port` statt ihres Namens, die beiden LAGG-Optionen *Strict LACP* und *Use flow ID* hatten gar keine Beschriftung, und das Kästchen *aktiv* der Cron-Jobs, Syslog-Ziele, DNS-Einträge und der anderen Nicht-Routen-Objekte hieß „Route aktiv“. Alle drei tragen jetzt den richtigen Text auf Englisch und Deutsch.
- **Deutsches Wort in der englischen Zertifikatsliste.** Die Spalte *Issuer* unter **Zertifikate › Live-Übersicht** zeigte „Selbstsigniert“ für ein selbstsigniertes Zertifikat auch in der englischen Oberfläche; jetzt steht dort „Self-signed“ (und der Platzhalter für eine fehlende Beschreibung ist ebenfalls übersetzt).
- **`opnexus help` auf Deutsch war unvollständig.** Dem deutschen Hilfetext fehlten die Beschreibung von `export` und die ganzen Einträge zu `apply` und `status --porcelain`; der englische Text hatte sie. Beide Sprachen führen jetzt dieselben Befehle auf.
- **Dokumentation.** Das Handbuch hat Abschnitte zu Freigaben, Regel-Lebenszyklus (mit dem automatischen Abschalten), neuer Firewall aus einem Blueprint, Kapazitätsprüfung und dem Konflikt-Hinweis sowie die neuen Rechte in der Rollentabelle. Dazu kommen Feld-für-Feld-Referenzen für Regeln, Aliase, die drei NAT-Formulare und die IPsec-, OpenVPN- und WireGuard-Formulare, eine Seite zur Host-Seite, die drei Zertifikatszustände einer Firewall und die Windows- und macOS-Anleitungen am selben Ort; das Kapitel zu den Einstellungen folgt den sechs Bereichen der Einstellungsseite, mit jedem Standardwert und Bereich, und die Menüpfade im ganzen Handbuch stimmen damit überein.

## [1.37.8] "Shikra" — 2026-11-14

- **API-Benutzer mit eingeschränkten Rechten funktionieren (Issue #8, gemeldet von ccesario).** OPNsense prüft die Rechte eines API-Benutzers gegen die URL genau so, wie sie geschrieben ist, und die Rechte-Definitionen (ACL) verwenden `snake_case`. OPNexus rief mehrere Diagnose-Endpunkte aber in `camelCase` auf (z. B. `getVipStatus`); mit „All pages“ fiel das nicht auf, mit einem eingeschränkten Benutzer scheiterte schon das Anlegen der Firewall mit HTTP 403. Jetzt nutzt OPNexus die Schreibweise der ACL: `get_vip_status`, `system_swap`, `pf_statistics/rules`, `filter_util/rule_stats` und `pre_shared_keys`. Bei `system_resources`, `system_time`, `system_disk` und `get_interface_statistics` hat OPNsense die Schreibweise zwischen den Versionen gewechselt (bis 25.1 `camelCase`, ab 25.7 `snake_case`): dort wird die aktuelle zuerst versucht und bei 403/404 die ältere, die funktionierende wird je Firewall gemerkt. Ein fehlendes Recht bleibt ein 403 (der Rechte-Alarm bleibt aktiv). Dasselbe gilt für die Unbound-Host-Überschreibungen: Das schmale Recht „Services: Unbound DNS: Edit Host and Domain Override“ kennt nur `search_host_override` & Co. und (anders als das breite „Services: Unbound“) nur mit abschließendem Schrägstrich vor der Query-Zeichenkette. Gegen eine echte OPNsense 26.7 mit je einem Test-Benutzer pro Recht geprüft (57 Rechte, 16.815 Abfragen, alle wie von den Rechte-Definitionen vorhergesagt).
- **Neu: [OPNsense-Rechte für den API-Benutzer](docs/API-RECHTE.md) (Issue #7, Anregung von ccesario).** Eine Tabelle, welche Funktion von OPNexus welche OPNsense-Rechte braucht, aus den geprüften Daten erzeugt; das Handbuch verweist darauf.

## [1.37.7] "Shikra" — 2026-11-11

- **Updates per Klick funktionieren mit Rootless Docker.** Bisher hängte der Updater immer `/var/run/docker.sock` ein; unter Rootless Docker liegt der Socket aber unter `/run/user/<UID>/docker.sock`, und der Updater lief mit einem leeren Verzeichnis statt eines Sockets (gesund laut Gesundheitsprüfung, aber ohne Zugriff auf Docker).
  `opnexus updater enable` erkennt den Socket jetzt selbst (`DOCKER_HOST`, Docker-Kontext, klassischer Pfad, `$XDG_RUNTIME_DIR` bzw. `/run/user/<UID>`) und trägt ihn als `DOCKER_HOST_SOCKET` in die `.env` ein; ein von Hand gesetzter Wert hat Vorrang und wird nie überschrieben. `opnexus updater disable` schaltet den Updater wieder ab und lässt den restlichen Stack unberührt.
  Auch der Hilfscontainer der Selbst-Erneuerung nutzt den echten Host-Pfad (er liest ihn aus den Mounts des Updaters). Mit klassischem Docker ändert sich nichts. Diese Rootless-Unterstützung (Mount, Erkennung, `enable`/`disable`) stammt von [@electronicm](https://github.com/electronicm) (Pull Request #3), auf einer echten Rootless-Installation geprüft; er hat auch die Ursache gefunden (Issue #2).
  Ergänzt im Projekt: Der HA-Weg, der den Updater ebenfalls startet, nutzt die Erkennung jetzt auch; bei `opnexus update` läuft sie nicht mehr mit, weil sie dabei die `.env` anfasst, auch wenn der Updater gar nicht aktiv ist.
- **Updater: verständlichere Fehlerdiagnose.** @electronicm hat in Issue #4 drei Lücken gemeldet; behoben im Projekt. Die Signaturprüfung unterscheidet jetzt eine nicht erreichbare Registry (DNS, Netz, TLS) von einer fehlenden oder ungültigen Signatur und zeigt cosigns eigene Meldung. Die Selbst-Erneuerung meldet „gestartet“ statt „erneuert“, solange nur der Start belegt ist; scheitert der Hilfscontainer, stehen Exit-Code und Ausgabe im Protokoll.
  Protokoll und Ergebnis des letzten Updater-Auftrags bleiben im Webinterface nach Abschluss und nach einem Neuladen sichtbar; ein gescheiterter Teilschritt bei einem insgesamt erfolgreichen Auftrag wird hervorgehoben.

## [1.37.5] "Shikra" — 2026-11-05

- **Image-Bau übersteht gelegentliche Ausfälle der PostgreSQL-Spiegel.** Das Installationsskript für den Datenbank-Client lädt Schlüssel und Pakete jetzt mit Wiederholungen; vorher brach der Bau ab, wenn einer der Spiegel von `postgresql.org` die Verbindung beendete. Betrifft nur den Bau der Images, nicht den Betrieb.

- **Installation: eine einzige, überall gleiche Anleitung.** README (Deutsch/Englisch), Handbuch, `INSTALL.txt` im Bundle und die Website beschreiben jetzt denselben Weg: Release-Bundle laden, `.env` anlegen, eigenes Datenbank-Passwort erzeugen (`openssl rand -hex 24`), `docker compose up -d`, `./opnexus password`. Bauen aus dem Quellcode steht als eigener Abschnitt „nur für die Entwicklung“. Das Handbuch erklärt neu, dass `POSTGRES_PASSWORD` nur beim ersten Start mit leerem Volume gilt und dass der Compose-Projektname für jeden Ordner `opnexus` ist (Container und Volumes werden also zwischen Ordnern geteilt; für eine zweite Instanz `COMPOSE_PROJECT_NAME` setzen).
- **Neustart-Schleife von Backend und Datenbank-Sicherung behoben.** Lag noch ein Datenbank-Volume eines früheren Versuchs mit anderem Passwort vor (`docker compose up -d` in einem neuen Ordner nutzt wegen des festen Projektnamens dieselben Volumes), starteten Backend und `postgres-backup` endlos neu, ohne dass jemand den Grund erfuhr. Das Backend bricht jetzt mit einer klaren Meldung ab (Ursache und die zwei Auswege), und `postgres-backup` meldet den Fehler, wartet zehn Minuten und versucht es erneut, statt abzustürzen.
- **Passwörter mit Sonderzeichen** (`@ / # ? :` u. a.) in `POSTGRES_PASSWORD` führten zu „Datenbank-Host nicht auflösbar“ und einer Neustart-Schleife des Backends. Das Backend kodiert solche Passwörter jetzt selbst; Passwörter ohne Sonderzeichen bleiben unverändert.
- **Backend-Gesundheitsprüfung wartet beim ersten Start 3 Minuten** (vorher 10 Sekunden). Auf langsamen Rechnern (Raspberry Pi, kleine VM) dauert das Anlegen des Schemas länger; `docker compose up -d` brach vorher mit „dependency failed to start“ ab, obwohl das Backend noch startete.

## [1.37.3] "Shikra" — 2026-11-05

- **Regelformular: „Position“ nur noch für neue Regeln.** Bei einer schon ausgerollten Regel stand dort „Am Ende“, obwohl sie längst woanders sitzt. Jetzt zeigt das Formular dort einen Hinweis mit Link zur Ansicht „Live über alle Hosts“,
  wo die Position per Pfeil oder Ziehen geändert wird. Neue Regeln behalten das Feld (richtige Stelle schon beim ersten Ausrollen, auf allen Ziel-Hosts).

## [1.37.2] "Shikra" — 2026-11-05

- **Regeln: „Live über alle Hosts“ zeigt jetzt die echte Reihenfolge und lässt Regeln bearbeiten und verschieben.** Pro Firewall (ein HA-Paar zusammen, Einzel-Firewalls für sich) stehen alle Regeln in der Reihenfolge, in der die Firewall sie prüft:
  zentrale (Abzeichen „Zentral“), nur auf der Firewall angelegte („Nur lokal“), von der Hierarchie gesetzte und, auf Wunsch, Systemregeln, mit Haken je Firewall des Paars. **Verschieben** per Pfeilen (eine Stelle, ganz nach oben, ans Ende) oder per Ziehen;
  bei einem Paar gilt die Verschiebung auf beiden Firewalls. Eine neue Reihenfolge gilt nur **auf Probe**: Ohne Bestätigen innerhalb der Frist stellt OPNexus die alte wieder her (mehrere Verschiebungen nacheinander werden zusammen bestätigt oder zusammen,
  die neueste zuerst, zurückgenommen); schlägt das Zurücknehmen fehl, kommt eine Benachrichtigung, und weitere Verschiebungen und Ausrollen auf dem Host sind gesperrt, bis es geklärt ist. **Bearbeiten**: zentrale Regeln öffnen den normalen Editor; eine nur lokale Regel wird dabei
  zuerst zentral übernommen (nur ein Eintrag in OPNexus, nichts wird geschrieben; auf dem zweiten Host des Paars wird sie verknüpft) und dann wie üblich mit Vorschau, Bestätigung und Auto-Rollback geändert. Von der Hierarchie gesetzte Regeln und Systemregeln lassen sich hier nicht verschieben.
  Neue API `/api/rule-order/…` (Verschieben und Zurücknehmen wie Ausrollen berechtigt, Bestätigen nur im Browser). Migration 0036.
- **Position „Ganz oben“ gilt beim Anlegen und beim Ändern der Position, nicht bei jedem Ausrollen.** Wer eine Regel später verschiebt, behält diese Position auch nach einem erneuten Ausrollen (Wiederholung nach einem Fehler setzt die Position erneut).
- **Regeln: Übersicht der Regeln, die es nur auf einzelnen Firewalls gibt.** Unter der Liste der zentralen Regeln gibt es den aufklappbaren Abschnitt „Nur auf einzelnen Firewalls“: die von Hand direkt auf einer Firewall
  angelegten Regeln, nach Firewall gruppiert (ein HA-Paar zählt einmal), mit dem Hinweis „Nur hier“ oder „Auch auf: …“, wenn dieselbe Regel auf einer anderen Firewall steht. Die Firewalls werden erst beim Öffnen live abgefragt;
  eine, die nicht antwortet, zeigt nur ihre eigene Fehlermeldung. „Übernehmen …“ öffnet den bestehenden Übernehmen-Dialog direkt auf dieser Firewall (zentral verwalten oder mit einer zentralen Regel verknüpfen). Nichts davon schreibt auf die Firewalls.

## [1.37.1] "Shikra" — 2026-11-04

- **Regeln: Position in der Regelliste wählbar.** OPNsense hängt neue Regeln ans Ende ihrer Prioritätsgruppe; eine Block-Regel hinter einer „Alles erlauben“-Regel griff deshalb nie. Im Regelformular
  gibt es jetzt **Position**: „Am Ende“ (wie bisher, Standard) oder „Ganz oben“ (beim Ausrollen per `moveRuleBefore` vor die erste Regel der Gruppe; Regeln aus der Richtlinien-Hierarchie bleiben darüber).
  Neue Block-/Reject-Regeln schlagen „Ganz oben“ vor. Die Position steht in Vorschau, Verlauf und Konfiguration als Code (`placement: top`). Wird die Verschiebung abgelehnt, gilt der Push als Fehler
  und die Auto-Rollback-Frist bleibt scharf, statt eine falsch platzierte Block-Regel als Erfolg zu melden. Live auf einer Test-Firewall geprüft. Migration 0035.
- **Protokoll-Auswahl: TCP/UDP immer verfügbar.** In Regeln, Port-Weiterleitungen und Outbound-NAT stehen `any`, TCP, UDP, **TCP/UDP** und ICMP immer oben, auch wenn die Live-Liste der Firewall noch nicht
  geladen ist; ein gespeichertes „tcp“ wird als Eintrag „TCP“ gezeigt statt als Doppelgänger. Die Hierarchie-Regeln haben statt eines Freitextfelds dieselbe Auswahl.

## [1.37.0] "Shikra" — 2026-11-03

- **HA: Härtung nach dem Review der Oberfläche.** Das Übernehmen am Standby funktioniert auch für Konten mit Leerzeichen oder Umlauten im Namen (der Updater bekommt nur noch die Konto-ID); bei einem Paar, das noch über SSH läuft,
  bietet die Standby-Seite keine erzwungene Übernahme ohne Fencing an. „HA einrichten“ lehnt die falsche Richtung ab (der Partner hat Firewalls, dieser Server keine). Der HA-Gate lauscht nur noch an der Adresse des Knotens und läuft nicht
  mehr als root. `ha migrate-agent` nimmt den Partner bei einem lokalen Fehler zurück. Behoben: Bei mehreren Adressen an einer Netzwerkkarte hielt `ha` die VIP für nicht gesetzt (SIGPIPE bei `ip … | grep -q`).
- **HA in der Oberfläche einrichten und bedienen.** Einstellungen › System zeigt die HA-Karte auch ohne Paar: „HA einrichten“ (Kopplungscode des Partners und VIP eingeben, „Voraussetzungen prüfen“ ändert nichts,
  „Jetzt einrichten“ zeigt den Fortschritt) und „Diesen Server zum Standby vorbereiten“ (zeigt den Code). Mit Paar: Jetzt abgleichen, Standby neu aufbauen, Zum Partner wechseln und **HA auflösen** (der Partner wird
  zur leeren Einzelinstallation); jede Aktion verlangt das Passwort des angemeldeten Administrators. Neu im Terminal: `./opnexus ha dissolve` und `./opnexus ha migrate-agent` (stellt ein bestehendes SSH-Paar über
  die vorhandene SSH-Verbindung auf den Agenten um, entfernt den Cron beider Knoten und nimmt bei jedem Fehler alles zurück). Neue Benachrichtigung **HA-Agent antwortet nicht** (`ha_agent_down`). Gefunden im Lab:
  Eine veraltete ARP-Zeile galt als „VIP belegt“ (jetzt zählt nur ein bestätigter Eintrag).
- **HA: Übernehmen per Klick am Standby.** Der Standby betreibt jetzt den vollen Stack (Proxy, Frontend, Backend). Jede Seite, die dort aufgerufen wird, führt auf `/standby`:
  eine Anmeldung **ohne Schreibzugriff** (die Datenbank ist dort eine Replica) für lokale Administrator-Konten: Passwort gegen den replizierten Hash, zweiter Faktor aus der abgeglichenen
  TOTP-Datei (Wiederholschutz im Speicher; Wiederherstellungscodes gehen nicht, ihr Verbrauch wäre ein Schreibzugriff; fehlt die Datei noch, kommt das Konto nicht ohne Faktor hinein), Cookie
  `__Host-opnexus-standby` (15 Minuten, signiert, nirgends gespeichert). Die Seite zeigt den Zustand des Paars (Partner und sein Agent, Epoche, Replikation, letzte eingespielte Änderung,
  Abgleich, fehlende Geheimnis-Dateien) und bietet **Übernehmen**: normal, wenn der Agent des Partners antwortet (er wird zuerst angehalten); bei völlig stummem Partner nur nach dem getippten Satz
  „alter Primaer ist aus“; **abgelehnt**, solange der Partner noch als Leader antwortet. Den Modus entscheidet der Server, nicht der Browser. Das Backend stößt `ha promote` über den Updater
  des Knotens an; wer übernommen hat, steht danach im Audit des neuen Primärs. Alles andere an der API eines Standbys antwortet mit 503 `NODE_STANDBY` (Ausnahmen: Health, Metriken).
  `ha sync` startet nach einer neuen Proxy-CA den Proxy des Standbys neu.
- **HA einrichten ohne SSH und ohne Cron (Agent).** Der Updater-Container wird zum Agenten des Paars: `./opnexus ha prepare` (am künftigen Standby) schaltet Updater und den neuen
  **HA-Gate** (Profil `ha`, Proxy-Image mit eingebackener Konfiguration, Port 8445, TLS 1.3, ohne Docker-Socket und ohne Geheimnisse außer seinem Schlüssel) ein und gibt einen
  **Kopplungscode** aus (30 Minuten gültig, einmal verwendbar, nach 5 Fehlversuchen verbraucht; er trägt Adresse, Port und den Pin des Gate-Zertifikats). `./opnexus ha init --code CODE --vip IP/LÄNGE`
  am künftigen Primär prüft vorab (Version, Release-Modus, Platz, VIP frei, Proxy des Partners erreichbar), koppelt (der Pin wird geprüft, **bevor** das Geheimnis gesendet wird;
  der Partner fragt über das Gate zurück) und richtet dann alles ein; im Lab dauerte das 80 s. Danach laufen Fencing, Übernahme, Resync, Abgleich und Update über feste Verben
  (`/ha/peer/…`, kein Weg für freie Befehle; Clustergeheimnis plus Absenderadresse) statt über SSH. Der Agent gleicht die Geheimnisse alle 5 Minuten ab und führt die VIP nach
  (nur am Primär, nie solange der Partner Leader ist), der Cron entfällt. Fencing hält die Dienste an, aber nicht Updater und Gate; die VIP wird in einem kurzlebigen Hilfscontainer
  (`--network host`, nur `NET_ADMIN`/`NET_RAW`) gesetzt. Bestehende SSH-Paare laufen unverändert weiter. Entwurf: `docs/DESIGN-HA-UI.md`.
- **HA: `ha resync --from-peer` holt den alten Primär auch nach einem erzwungenen Wechsel zurück.** Nach `ha promote --force` konnte die `.env` des
  ausgefallenen Knotens nicht mehr auf `fenced` gesetzt werden und blieb `HA_ROLE=primary`; `ha resync` lehnte dort ab („Dieser Knoten ist Primär“), obwohl
  das Handbuch genau diesen Rückweg nennt. Mit `--from-peer` baut der Knoten sich als Standby neu auf, aber nur, wenn der Partner nachweislich später übernommen
  hat (Datenbank ist Primär, **höhere Epoche**, und er führt nicht diesen Knoten als Primär); sonst bricht es ab, ohne etwas anzufassen.
- **HA: `ha promote --force` übernimmt nicht, solange der Partner noch als Leader antwortet.** Ist nur SSH gestört, der Partner aber läuft (`/api/health`
  meldet `leader`), ergäbe der Wechsel zwei Primäre. Mit `--yes` wird das abgelehnt, ohne `--yes` muss der Satz „Partner laeuft noch“ getippt werden.
- **HA: `ha init` prüft, ob die VIP schon belegt ist** (Ping, sonst ARP-Eintrag), bevor irgendetwas verändert wird.
- **HA: Der Zustand liegt nicht mehr in der `.env`, sondern in `.opnexus-ha/state`** (Rolle, Knoten, Adressen, VIP, Replikationspasswort; Datei 0600, Verzeichnis 0700,
  atomar geschrieben, nie ausgeführt). Bestehende Paare werden beim ersten HA-Befehl automatisch umgezogen; in der `.env` bleiben nur `COMPOSE_FILE` und eine abgeleitete
  Zeile `HA_ROLE`, die allein dafür da ist, dass ein älteres Updater-Image oder eine alte CLI (etwa nach einem Rollback) Klick-Updates weiter sperren. Maßgeblich ist immer die Datei.
  Der Updater-Container liest die Rolle ebenfalls dort. `HA_VIP` und `HA_REPLICATION_PASSWORD` werden nicht mehr als `.env`-Schlüssel abgeglichen.
- **HA: `ha sync` überträgt nur noch ausdrücklich erlaubte `.env`-Schlüssel** (Erlaubnisliste statt Sperrliste). `COMPOSE_PROFILES`, `OPNEXUS_IMAGE_REPO`, Ports, Bind-Adressen und
  `OPNEXUS_RUN_AS_ROOT` bleiben Sache des jeweiligen Knotens; bisher wurden Ports und Bind-Adressen mitgeschickt.

## [1.36.1] "Harpy" — 2026-11-02

- **Korrektur: Die Backend-Images von 1.36.0 starten nicht.** Beim Bau der Release-Images waren alle Dateien im Image nur für root lesbar (Modus 600/700); das
  Backend läuft aber als unprivilegierter Benutzer und fand deshalb seinen eigenen Code nicht („Could not import module app.main“). Frontend und Updater hatten je eine
  nicht lesbare Datei. **1.36.0 bitte nicht verwenden**: wer es schon gezogen hat, bleibt bei 1.35.1 (das Update-Verfahren hätte bei dem nicht startenden Backend
  ohnehin automatisch zurückgerollt), alle anderen gehen direkt auf 1.36.1. Der Inhalt ist sonst unverändert (die Schnittstellen-Rollen aus 1.36.0).
  Ursache: Der Build-Kontext entstand mit `git archive | tar -x` unter dem restriktiven `umask 077` der Release-Pipeline, und das Gate prüft einen anderen Kontext (Checkout).
  Jetzt legt die Pipeline den Kontext mit `umask 022` an und verweigert den Bau bei nicht lesbaren Einträgen; zusätzlich zieht der Build-Host jedes fertige Image
  und startet es als Betriebsbenutzer (Dateien lesbar, Backend importiert als uid 10001), bevor gespiegelt oder veröffentlicht wird. Beide Schutzschichten haben Tests.

## [1.36.0] "Harpy" — 2026-11-02 — zurückgezogen, siehe 1.36.1

- **Schnittstellen-Rollen: zentrale Regeln für Firewalls mit unterschiedlichen Interfaces.** Bisher speicherte eine zentrale Regel den
  OPNsense-Bezeichner des Interfaces (`opt3`), und der muss auf allen Zielen dasselbe Netz meinen. Wer Firewalls mit unterschiedlich vielen
  Schnittstellen betrieb, musste Dummy-VLANs anlegen, damit die Nummern übereinstimmen. Jetzt gibt es **Rollen**: Auf der Host-Seite
  ordnet jede Firewall einer Rolle wie `GUEST` ihr eigenes Interface zu (`opt3` hier, `vlan0.20` dort), und Regeln, Portweiterleitungen,
  1:1- und Outbound-NAT wählen im Interface-Feld `{{IF_GUEST}}`. Eine Firewall ohne diese Rolle wird bei dem Objekt übersprungen, ohne Fehler
  (Vorschau: „Rolle nicht zugeordnet · übersprungen“); sind alle Ziele übersprungen, wird nichts ausgerollt. Der zugeordnete Bezeichner wird
  beim Setzen und vor dem Ausrollen live gegen die Firewall geprüft. Rollen sind freiwillig, Klartext-Bezeichner (`lan`, `opt3`) gelten
  unverändert samt der bisherigen Prüfung „gleiche Bedeutung auf allen Zielen“. Verknüpfen und Config-as-Code verstehen Rollen (die
  Auflösung je Host entscheidet, ob eine Regel exakt passt). **Übernehmen als Rolle:** Der Dialog bietet „Als Rolle GUEST übernehmen“, wenn die
  Firewall die Rolle diesem Interface zugeordnet hat; die zweite Firewall verknüpft die gleichartige Regel danach mit der zentralen. Auch
  **Hierarchie-Regeln** tragen Rollen (Reihenfolge je Firewall auf dem tatsächlichen Interface). Entwurf: `docs/DESIGN-1.36-INTERFACE-ROLES.md`.

## [1.35.1] "Bateleur" — 2026-10-27

- **Update-CLI: richtiger Digest für die Signaturprüfung.** `opnexus update` (CLI-Aktualisierung und Compose-Übernahme aus dem Updater-Image des Ziels) nahm bisher den
  ERSTEN Eintrag der `RepoDigests` des Images. Liegt dasselbe Image lokal unter mehreren Registry-Adressen (z. B. Gitea und GHCR, nach einem Registrywechsel oder bei
  Tests), konnte das ein Eintrag einer anderen Registry sein; cosign prüfte dann dort und meldete „Signatur des Updater-Images ungültig oder fehlt“, obwohl das Image
  in der konfigurierten Registry signiert war. Jetzt zählt nur der Digest unter der Registry aus `OPNEXUS_IMAGE_REPO` (Quelle: die „Digest:“-Zeile des Pulls, bestätigt durch
  `RepoDigests`), nie die Position. Ist er nicht eindeutig bestimmbar, wird die Übernahme sicher übersprungen; die Signaturprüfung bleibt strikt. Gleiches im Bau-Skript
  für die Signatur (`scripts/build_release_images.sh`, nur ohne `--multiarch`): exakte Repository-Übereinstimmung, bei mehreren Digests Abbruch statt Raten.
  Wirkt erst ab der Version, deren CLI diesen Fix enthält; ältere CLIs behalten das Verhalten, bis sie ersetzt sind. Betroffen sind nur Installationen, deren Updater-Image
  lokal unter mehreren Registry-Adressen vorliegt. Behelf mit einer älteren CLI: den überzähligen Namen entfernen (`docker rmi <andere-registry>/opnexus-updater:<version>`)
  oder die Übernahme mit `OPNEXUS_NO_CLI_REFRESH=1` / `OPNEXUS_NO_COMPOSE_REFRESH=1` abschalten.
- **Bau-Skript überschreibt keine Versions-Tags mehr:** `scripts/build_release_images.sh --push` prüft vor dem ersten Build, ob eines der vier Versions-Tags
  (`opnexus-{backend,frontend,proxy,updater}:X.Y.Z`) im Ziel schon existiert oder ob sich das nicht feststellen lässt (Netz, Anmeldung); dann bricht es ab, ohne etwas
  zu bauen, zu pushen oder zu signieren. Bisher schützte nur `copy_release_images.sh` vorhandene Tags, der Bau selbst nicht.
- **Release-Images in zwei Registries:** Die Images (`opnexus-backend`, `-frontend`, `-proxy`, `-updater`) liegen künftig
  digestgleich und mit derselben cosign-Signatur in `ghcr.io/opnexus-dev` (Standard für **neue** Installationen: Release-Bundle,
  `.env.example`, Release-Compose im Updater-Image, README, Handbuch, Website) und weiter in `git.opnexus.dev/opnexus`.
  - Sie werden nur einmal gebaut und signiert (`scripts/build_release_images.sh`) und dann mit `scripts/copy_release_images.sh` samt
    Signatur kopiert; `scripts/verify_release_images.sh` prüft beide Registries (Tags, amd64/arm64, Signatur, gleiche Digests,
    Release-Compose im Updater-Image), bevor Bundle, Release und Update-Feed entstehen.
  - Schwebende Tags (`X.Y`, `X`, `latest`) gibt es nur für stabile Versionen und nur, wenn es keine höhere Version gibt; eine
    Vorabversion oder ein nachgetragener älterer Stand verschiebt sie nie. Sie werden getrennt von den unveränderlichen
    Versions-Tags erst gesetzt (`scripts/promote_floating_tags.sh`), wenn alle vier Images, ihre Signaturen und die Release-Compose
    in beiden Registries geprüft sind; ein Fehler dabei setzt schon umgesetzte Tags zurück.
  - Beim Kopieren geht die Signatur dem Image voraus; ein bereits gültig signiertes Versions-Tag wird nie durch einen anderen
    Digest ersetzt (auch nicht mit `--force`), und ein nicht feststellbarer Zustand schützt das Tag ebenfalls.
  - Fehler der Registry-Werkzeuge werden mit Dienst, Registry und Schritt ausgegeben, bereinigt um Zugangsdaten.
  - Bestehende Installationen bleiben bei ihrer Registry (`OPNEXUS_IMAGE_REPO` in der `.env`); `opnexus update`, `rollback` und
    Restore ändern sie nie. Ein Wechsel geht nur von Hand, siehe Handbuch („Registry wechseln“).
  - Der GitHub-Workflow `release.yml` baut nichts mehr, sondern prüft nur noch veröffentlichte Versionen (von Hand gestartet).

## [1.35.0] "Bateleur" — 2026-10-25

- **Hochverfügbarkeit, Stufe H2a (Backend für die Warmreserve):**
  - Neue Tabelle `ha_state` (Epoche, Primär, Zeitpunkt des letzten Wechsels, Migration 0033). `/api/health` meldet zusätzlich
    `epoch` und `node`.
  - Alle Einstellungs-Zeilen (Governance, Audit-Export, SSO, Logs, GUI-Zugang, Overlay, Update-Hinweis, Backups,
    Benachrichtigungen) legt die Migration an; an einer schreibgeschützten Replica scheitert das Anlegen beim ersten Lesen nicht mehr
    (Standardwerte im Speicher). Damit sind Anmeldung und Einstellungen am Standby möglich.
  - `migrate.run` migriert eine Replica nie und behandelt eine neuere Revision dort nicht mehr als Fehler (nur Protokoll).
  - Partner-Wächter im Leader-Gate (`HA_PEER_IP`): meldet der Partner `leader` mit gleicher oder höherer Epoche, führt dieser Knoten
    keine Hintergrunddienste aus (Rolle `fenced`, Health `split_brain`); ein nicht erreichbarer Partner ist kein Einwand.
  - Nach einem Wechsel (10 Minuten Schonfrist) werden überfällige Rollout-Schritte verschoben statt als „nicht gestartet“ verworfen;
    geplante Wartungen, die ohne Phase hängen geblieben sind (Prozess beendet), schließt der neue Leader nach 15 Minuten als
    unterbrochen ab (Vorgang bleibt gesperrt, Benachrichtigung, Rollout pausiert).
  - Ein gesperrter Knoten (Rolle `fenced`) lehnt alle ändernden API-Aufrufe mit 503 (`NODE_FENCED`) ab; Lesen und Anmelden bleiben möglich.
    Der Aufräum-Lauf für hängende Wartungen läuft in jeder Runde, und `/api/health` wartet höchstens eine Sekunde auf die Datenbank.

- **Hochverfügbarkeit, Stufe H2b (Befehle für die Warmreserve):** `opnexus ha init | status | promote | resync | sync | update`.
  `ha init` richtet Replikation über TLS, Slot (Obergrenze für zurückgehaltenes WAL), VIP, Cluster-SSH-Schlüssel und Cron ein und baut
  den Standby auf; `ha promote` hält den alten Primär zuerst an (Fencing), stuft hoch und erhöht die Epoche; `ha resync` baut einen Knoten
  neu als Standby auf (die Standby-Konfiguration schreibt OPNexus selbst, kein `pg_basebackup -R`); `ha sync` gleicht Geheimnisse, Proxy-CA
  und `.env` zum Standby ab; `ha update` aktualisiert erst den Standby, dann den Primär. Klick-Updates im Webinterface und `opnexus update`
  sind gesperrt, solange HA eingerichtet ist. Der Partner-Wächter fragt den HTTPS-Port des Partner-Proxys (`HA_PEER_PORT`, `ha init` prüft die Adresse vorab). Neu: `docker-compose.ha.yml` (vom Werkzeug erzeugt), `python -m app.ha_check` (fehlen Geheimnis-Dateien?).

- **Hochverfügbarkeit, Stufe H2c (Alarme, Metriken, Anzeige):** Fünf neue Alarme für das HA-Paar (ein Schalter unter Einstellungen ›
  Benachrichtigungen, Standard an): Standby repliziert nicht (5 Minuten), Replikationsverzug (> 64 MB oder > 60 s), Replikationsslot hält
  mehr als die Hälfte der Obergrenze zurück oder fehlt/ist verloren, Geheimnis-Abgleich älter als eine Stunde, zweiter Primär (Split-Brain).
  Metriken `opnexus_ha_role`, `opnexus_ha_epoch`, `opnexus_ha_replication_lag_bytes`, `opnexus_ha_slot_retained_bytes`,
  `opnexus_ha_sync_age_seconds`, `opnexus_ha_split_brain`. Einstellungen › System zeigt die Karte „Hochverfügbarkeit“ (nur lesend: Rollen,
  Epoche, Verzug, Slot, letzter Abgleich, VIP); der Update-Abschnitt weist bei HA auf `opnexus ha update` hin. Migration 0034.
  Die Alarme teilen sich je Zyklus eine Messung, melden bei einer fehlgeschlagenen Abfrage nichts Neues (offene bleiben offen) und nutzen die Antwort des Partner-Wächters.

- **Proxy: Adresslisten ohne Leerzeichen (B20):** `OPNEXUS_SITES=a,b` (und `OPNEXUS_GUI_SITES`) ließ Caddy die Adressen ablehnen, der Proxy
  startete in einer Schleife neu. Das Proxy-Image glättet Kommas jetzt vor dem Start (`a,b` und `a, b` sind gleichwertig, leere Einträge entfallen); `opnexus update` schreibt die Listen außerdem in der `.env` in die Form `a, b`, damit auch ein Rollback auf ein älteres Proxy-Image startet.

## [1.34.1] "Griffon" — 2026-10-24

- **Einstellungen in Bereiche gegliedert:** Mein Konto, Benachrichtigungen, Anmeldung & Zugriff, Betrieb, Sicherung & Export und
  System, mit Navigation links (am Handy als wischbare Leiste). Die Betriebseinstellungen stehen jetzt beim jeweiligen Thema. Bestehende
  Links (z. B. aus dem Update-Hinweis) öffnen den passenden Bereich.
- **Git-Checkouts:** `opnexus update` lässt in einem Git-Checkout (Release-Modus aus dem Quellcode-Verzeichnis) die versionierte
  `docker-compose.yml` unangetastet; sie kommt dort mit `git pull`.

## [1.34.0] "Griffon" — 2026-10-24

- **Zum Update:** Das erste Update auf diese Version übernimmt auch die `docker-compose.yml` (siehe unten; braucht wie die
  CLI-Aktualisierung `cosign` und `cosign.pub`), migriert die Datenbank (Revision 0032; ein Rollback spielt die Sicherung davor
  zurück) und stellt das Backend auf einen unprivilegierten Benutzer um. Nichts davon braucht einen Handgriff.
- **Nur ein Backend führt die Hintergrunddienste aus (HA, Stufe H0):** Laufen zwei Backends an derselben Datenbank, verschickten
  beide jeden Alarm und brachen Zyklen mit `UniqueViolation` ab. Jetzt führt nur der Prozess mit der Leader-Sperre in der
  Datenbank die neun Hintergrundschleifen aus; die anderen warten in Bereitschaft und übernehmen innerhalb einer halben Minute,
  wenn der Leader ausfällt. Verliert der Leader seine Datenbankverbindung, hält er alle Schleifen sofort an (geprüft alle 5 Sekunden
  und vor jedem Durchlauf). An einer Replica startet kein Leader. Rolle in `GET /api/health` und als Metrik `opnexus_leader`.
  Zwei gleichzeitige Erststarts legen das Admin-Konto nur einmal an.
- **Umzug und Kaltreserve (HA, Stufe H1):** `opnexus backup --full --with-env --with-ca` nimmt zusätzlich die `.env` und die
  interne CA des Proxys mit, `opnexus restore DATEI --with-env --with-ca` spielt sie zurück (ohne Datenbank-Zugang, Version und
  Adressen des Zielservers; die CA bleibt dieselbe, Browser vertrauen weiter). Neu: `opnexus migrate-host BENUTZER@ZIEL` zieht
  eine Installation in einem Schritt auf einen anderen Server um (Vorprüfung, Quelle anhalten, Sicherung mit Zufalls-Passphrase,
  Restore, Kontrolle). Im Lab 90 Sekunden mit drei Firewalls. `opnexus status` zeigt das Alter der letzten Vollsicherung.
  Handbuch: „Umzug und Notfall“.
- **Betriebseinstellungen im Webinterface:** Was bisher nur in der `.env` oder gar nur im Code stand, lässt sich unter
  Einstellungen › Betriebseinstellungen ändern: Sitzungsdauer und Anmeldesperren, Bestätigungsfrist beim Ausrollen, Zeitlimit für
  Firewall-Anfragen, Messintervalle und Aufbewahrung, Intervall der Versionsprüfung, Heartbeat-Adresse, CA des Mailservers (PEM
  einfügen statt Datei einbinden), Zeitlimit Mailversand. Mit Grenzen, Standardwert, Zurücksetzen und Audit-Eintrag. Ein Wert in der
  `.env` hat weiter Vorrang und wird als „vom Server“ angezeigt. Adressen, TLS und Datenbank-Zugang bleiben bewusst in der `.env`.
- **Heartbeat für einen externen Überwacher:** Die Heartbeat-Adresse (nur `https://`) wird nach jedem erfolgreichen Prüfzyklus
  aufgerufen; bleibt der Aufruf aus, schlägt der Überwacher Alarm. Die Adresse wird nie angezeigt oder protokolliert.
- **Updates bringen die Compose-Datei mit:** Bisher tauschte `opnexus update` nur die Images; Änderungen an der
  `docker-compose.yml` (neue Variablen, Härtung) kamen bei bestehenden Installationen nie an. Jetzt übernimmt das Update die Datei
  des Zielreleases aus dem signierten Updater-Image, sichert die alte als `docker-compose.yml.bak-<version>` und legt sie beim
  Rollback zurück. Eine hier angepasste Datei wird nicht überschrieben (neue Fassung als `docker-compose.yml.new`); eigene
  Anpassungen gehören in `docker-compose.override.yml`.
- **Alarm „Platte des OPNexus-Servers fast voll“** (standardmäßig an, ab 90 %, einstellbar): eine volle Platte hält die Datenbank
  an und damit jeden anderen Alarm. Auch im Dashboard und als Metrik `opnexus_server_disk_used_percent`.
- **Härtung aus einem externen Audit:**
  - **Kein root mehr in den Containern:** Backend (uid 10001) und Frontend (`node`) laufen unprivilegiert, ohne neue Rechte (`no-new-privileges`), das Frontend zusätzlich
    ohne Capabilities. Das Backend startet über `backend/scripts/start.sh` noch kurz als root, stellt die vorhandenen Datenvolumes einmalig um und gibt dann alle Rechte ab:
    ein Update braucht keinen Handgriff, ein Rückweg auf eine ältere Version bleibt möglich. Notausgang für Sonderfälle: `OPNEXUS_RUN_AS_ROOT=1` in der `.env`.
    `wg-hub` (braucht root für WireGuard) und `gui-gateway` (läuft schon als nobody) sind unverändert. Der Proxy (Caddy) und der optionale Updater (Docker-Socket) laufen weiter wie bisher.
  - **Vollsicherung konsistent:** Ändern sich Geheimnisse, während die Sicherung läuft (jemand legt gerade ein Objekt an oder löscht eines), wird sie bis zu dreimal wiederholt;
    gelingt das nicht, bricht sie mit einer klaren Meldung ab, statt ein unstimmiges Archiv zu schreiben.
  - **Zieladress-Schutz überall:** Audit-Export (Webhook und Syslog), Offsite-S3 und der Update-Feed verbinden nur noch zu Adressen, die die Prüfung bestanden haben
    (kein Loopback, Link-Local, Metadaten-Dienst; auch nicht über DNS-Rebinding oder Weiterleitungen). Adressen im eigenen Netz bleiben erlaubt. Der Update-Feed wird beim Lesen auf 1 MB begrenzt, nicht erst danach.
- **Fehlende Basis-Rechte werden sichtbar:** Fehlen dem API-Schlüssel schon die Rechte für die Grundmessungen (Speicher, Last, Platte), schlug das ganze Sampling still fehl und der
  Rechte-Alarm konnte nie auslösen. Jetzt entsteht ein Befund „Grundwerte“ (Recht „Lobby: Dashboard“), der sich nach Korrektur von selbst schließt.
- **Installation:** Die `INSTALL.txt` im Bundle und die Anleitung auf der Website legen die `.env` jetzt mit `install -m 600` an (nur für dich lesbar), statt mit `cp`.
- **Oberfläche:** Die Aktionsknöpfe der Backup-Tabelle auf der Host-Seite werden auf schmalen Bildschirmen als Symbole gezeigt, statt abgeschnitten zu werden.

## [1.33.0] "Saker" — 2026-10-24

- **Aus dem Testlauf 1.31.0 behoben (T2 bis T6, B15):**
  - **Benutzerliste:** `GET /api/users` zeigte jedem angemeldeten Konto (auch Nur-Lese, auch per Token) alle Benutzernamen, Rollen, letzte Anmeldung und 2FA-Status.
    Jetzt sehen **nur Admins** die ganze Liste, alle anderen nur das eigene Konto.
  - **Hosts:** Dieselbe Adresse zweimal einzutragen wird abgelehnt (`HOST_URL_EXISTS`, auch beim Ändern der Adresse). Die Hosts-Seite und der Einrichtungsassistent
    prüfen die Verbindung beim Anlegen (Schlüssel abgelehnt / zu wenig Rechte / Zertifikat / keine Verbindung), speichern bei einem Fehler nichts und bieten
    „Trotzdem anlegen“. Über die API ist das `verify_connection: true` (Standard aus). **Löschen verlangt jetzt auch am Server den Hostnamen:**
    `DELETE /api/hosts/{id}?confirm_name=<Name>` (sonst 409); Skripte, die Hosts löschen, müssen das anpassen.
  - **Zertifikate:** `cert_type: v3_ca` wird nicht mehr angenommen (es entstand ein Zertifikat mit CA-Erweiterung, keine nutzbare CA); die Oberfläche bot es nie an.
  - **Traceroute:** Zwischenstationen ohne Antwort stehen als Zeile „keine Antwort“ in der Liste (vorher sprang die Zählung 1 → 3); ein Weg ganz ohne Antwort wird erklärt.
  - **Netzwerk:** Die Vorschau prüft Zahlenbereiche vorab (VLAN-Tag 1–4094, PCP 0–7, VHID 1–255, Basis 1–254, Skew 0–254, gegen das Modell der OPNsense gelesen): `422` mit dem
    Feldnamen statt `502` von der Firewall.
  - **Gruppen:** Eine Gruppe, die ein VPN-Objekt als Ziel hat, lässt sich nicht mehr löschen (die Verknüpfung fiel still weg).
  - Das Skript `scripts/verify_i18n.mjs` läuft jetzt auch gegen die HTTPS-Test-Instanz.
- **Regel-Bereinigung: OPNexus selbst ist automatisch geschützt (B10).** Beim Planen fragt die Bereinigung jede Firewall, von welcher Adresse sie OPNexus kommen sieht
  (die eigene API-Verbindung in der Zustandstabelle), und schützt diese Adresse zusätzlich zu den Verwaltungsquellen. Vorher konnte eine Regel abgeschaltet werden, über
  die nur OPNexus die Firewall erreicht, wenn in den Quellen nur Arbeitsplätze standen; dann scheiterte auch das automatische Zurücksetzen. Die Vorschau zeigt die Adresse
  je Firewall (nur Admins) oder sagt, dass sie sich nicht ermitteln ließ (API-Recht „Diagnose: Zustände“, Management-Tunnel).
- **Keine verlorenen Regeltreffer mehr (B11):** Jedes Anwenden setzt die Regelzähler der Firewall zurück. OPNexus liest sie jetzt unmittelbar vor jedem Anwenden, das es
  selbst auslöst (Regeln, NAT, Aliase, IPsec/OpenVPN/WireGuard, Netzwerk); vorher konnte eine Regel deshalb fälschlich als „ungenutzt“ gelten.
- **Einstellungen › Regel-Bereinigung:** schlägt die eigene Browser-Adresse als Verwaltungsquelle vor (B12). Geprüft: OPNsense 26.7 hat kein „savepoint“ zum Zurücknehmen
  durch die Firewall selbst (Quellcode und live 404), das automatische Zurücksetzen bleibt bei OPNexus.

- **Installation unter Windows:** Neue Anleitung auf der Website (`/docs/windows/`, auch auf Englisch) und im Handbuch: Docker Desktop mit WSL 2, Zertifizierungsstelle importieren, Zugriff aus dem Netz (Windows-Firewall), Updates mit `opnexus` in WSL und Fehlerbehebung. Entwickelt und getestet wird weiterhin unter Linux; die Anleitung sagt das offen.
- **Sicherheit und Stabilität (aus einer externen Prüfung):**
  - **Rückweg bleibt erhalten:** Wer nach „Konfiguration geschrieben, Anwenden fehlgeschlagen“ erneut ausrollte, überschrieb den ursprünglichen Rückweg; die automatische
    Rücknahme stellte dann den unbestätigten Stand wieder her. Jetzt bleibt der Rückweg der Stand vor dem ersten Versuch. Wartung, Regel-Bereinigung und
    „Konfiguration als Code“ behandeln eine solche Zeile wie eine offene Bestätigung. Gilt für Regeln, Aliase, Port-Forwards, 1:1-NAT, Outbound-NAT und Hierarchie-Regeln.
  - **Anmeldung und 2FA:** Eine Passwort-Anmeldung, die genau während der Aktivierung von 2FA lief, bekam eine Sitzung ohne zweiten Faktor. Jetzt wird sie mit `TOTP_REQUIRED` abgewiesen.
  - **Letzter Administrator:** Zwei Administratoren, die sich gleichzeitig herabstuften oder gegenseitig löschten, konnten alle Administratoren entfernen. Beides ist jetzt serialisiert.
  - **Operatoren:** Mit ausgeschaltetem „Operatoren dürfen ausrollen“ konnten sie noch Snapshots (Boot-Umgebungen) anlegen. Ein Test hält künftig jede schreibende Route
    fest, die keiner Rechte-Regel zugeordnet ist.
  - **Zertifikate und ACME:** Der Ziel-Host ist nach dem ersten Push fest (`409 ZIEL_HOST_NACH_AUSROLLEN_FEST`); vorher meldete ein Host-Wechsel Erfolg für einen Host, der nie
    etwas erhielt. Ein ACME-Konto mit Anfragen lässt sich nicht auf einen anderen Host verschieben (`ACME_KONTO_WIRD_VON_ANFRAGEN_VERWENDET`).
  - **VPN-Ausrollen:** IPsec, OpenVPN und WireGuard sichern jede von der Firewall vergebene Kennung sofort; bei einem Abbruch entstehen beim nächsten Versuch keine Duplikate.
    Pro VPN läuft nur ein Ausrollen oder Entfernen zugleich (`409 VPN_DEPLOY_LAEUFT_BEREITS`).
  - **Konfiguration als Code:** Gültiges YAML mit falsch geformtem Abschnitt (z. B. `aliases: 42`) ergibt `422 CONFIG_INVALID` statt eines Serverfehlers.
  - **`.env`:** Die Anleitungen legen sie mit `install -m 600` an; `opnexus update` und `opnexus status` setzen eine zu offene Datei auf 0600. `opnexus rollback` liest seinen
    Update-Zustand nur noch als Text und führt ihn nie aus.
  - **Abhängigkeiten:** Next.js 15.5.28, PyJWT 2.15.1.

## [1.32.1] "Merlin" — 2026-10-23

- **Korrektur: Rollouts erkannten die Zielversion bei anderen Release-Typen falsch.** OPNexus las die neue Version nur am Kernpaket `opnsense`. Bei der
  Business-Edition (`opnsense-business`) und beim Wechsel des Release-Typs (z. B. auf `opnsense-devel`, dann als neues Paket angeboten) fiel es auf
  `product_latest` zurück; das Gate hielt den Rollout dann fälschlich mit „Version passt nicht“ an. Live gefunden und belegt (Rollout mit Cluster in einer Welle).
- **Plan-Hinweis zu Alias-Namen ehrlich formuliert:** „kein zentraler Alias in OPNexus“ statt „kein Alias dieses Namens“ (von Hand auf der Firewall
  angelegte Aliase sind in Ordnung; der Planer fragt bewusst keine Firewall).

## [1.32.0] "Merlin" — 2026-10-23

- **Konfiguration als Code:** Unter **System › Konfiguration als Code** (und per `opnexus export` / `opnexus apply`) lassen sich Gerätegruppen, Hierarchiegruppen,
  Aliase, Filterregeln, Port-Forwards, 1:1-NAT, Outbound-NAT, Hierarchie-Regeln und Standort-Variablen als **eine YAML-Datei exportieren** (sortiert, ohne Zeitstempel,
  ohne Zugänge oder Schlüssel, für Git und Reviews) und wieder **importieren**: erst ein **Plan** (neu, geändert, entfernt, unverändert, blockiert, mit Hinweisen), dann
  das **Übernehmen** durch einen Administrator in einer Transaktion mit dem Token genau dieses Plans. **Der Import ändert nur die Entwürfe in OPNexus, nie eine Firewall**;
  ausgerollt wird wie immer über Vorschau → Ausrollen → Bestätigen. Ausgerollte oder noch verwendete Objekte entfernt er nie (Prune blockiert den Plan). Die Datei wird
  nur als Daten gelesen (keine Anker, Tags, Merge-Schlüssel, Mehrfach-Dokumente; 1 MiB, strenges Schema mit Zeile und Pfad bei Fehlern). Plan und Export gehen auch mit „Lesen“-Token
  und Nur-Lese-Konten, `opnexus apply --dry-run` liefert Exit-Codes für CI (0 / 2 / 3 / 4). Regeln und NAT-Objekte tragen dafür einen stabilen `key` (Migration, wird für
  Bestand automatisch vergeben). Gruppenänderungen stehen jetzt im Audit.
- **Rückweg zur vorherigen Firmware:** Vor jedem Firmware-Update und Major-Upgrade (manuell, geplant, Rollout, CARP-Übergabe) legt OPNexus auf der Firewall ein
  **ZFS-Boot-Environment** `opnexus-pre-<Version>-<Zeit>` als Rückweg-Punkt an (ohne den Punkt startet das Update nicht; ohne ZFS mit Hinweis). Neue Aktion **Zur vorherigen Firmware**
  (Host-Wartung): Vorschau, Hostname, Downtime-Bestätigung, vorher lokale Sicherung der Konfiguration, dann Aktivieren, Prüfung und Neustart (scheitert ein Schritt, wird das
  vorherige Boot-Environment wieder eingeschaltet). **Der Rückweg setzt auch die Konfiguration zurück** (live belegt): Ausrollvorgänge seit dem Punkt werden als unklar markiert,
  damit das nächste Ausrollen wirklich schreibt. Ein Rollout macht nie von selbst einen Rückweg.
- **Rollout-Gate: Erreichbarkeitsproben.** Bis zu zehn Ping-/TCP-Proben je Plan, von der Firewall selbst ausgeführt, vor der Welle und nach der Beobachtungszeit:
  vorher ok und jetzt nicht mehr hält den Rollout an, schon vorher gestört ist nur ein Hinweis. (Erreichbarkeit von der Firewall aus, nicht der Verkehr durch sie hindurch.)
- Migrationen 0030 (`config_key`) und 0031 (`gate_probes`).

## [1.31.1] "Vulture" — 2026-10-22

- **Korrektur: `opnexus password` und `reset_2fa` stürzten ab.** Seit den Standort-Variablen (1.22) brach das Zurücksetzen des Admin-Passworts
  (`./opnexus password`) bzw. der Zwei-Faktor-Anmeldung (`docker compose exec backend python -m app.reset_2fa <benutzer>`) mit einem
  SQLAlchemy-Fehler ab, weil ein Datenmodell nicht registriert war. Der Weg bei vergessenem Passwort oder verlorenem 2FA-Gerät funktioniert wieder;
  ein Regressionstest sichert ab, dass jedes Hilfsskript alle Modelle kennt.

## [1.31.0] "Vulture" — 2026-10-22

- **Regel-Bereinigung: Entfernen, Bestätigen, Löschen, Wiederherstellen:** Im Tab **Bereinigung** (Regelwerk › Regel-Analyse) lassen sich Kandidaten jetzt auswählen
  (Checkbox, höchstens so viele Regeln je Lauf wie in den Einstellungen; „vermutlich“ nur mit einer ausdrücklichen Einzelbestätigung je Regel, „unbekannt“ nie).
  **Vorschau** zeigt je Firewall (im Cluster zuerst der Backup) die Regeln mit Befund, Sicherheit und Schutzprüfung; **Ausrollen** deaktiviert die Regeln und wendet an.
  Danach läuft ein Countdown: **Bestätigen** heißt „ich erreiche die Firewall noch“, ohne Bestätigung setzt OPNexus **automatisch zurück**; bis dahin geht auch
  **Jetzt zurücksetzen**. Bestätigte Regeln lassen sich nach der Wartezeit (einstellbar, Standard 7 Tage) **löschen**; vorher sichert OPNexus den Regelinhalt, und
  unter **Verlauf der Bereinigungen** kommt die Regel mit **Wiederherstellen** deaktiviert und möglichst an alter Position zurück (sonst mit Hinweis am Ende der Gruppe);
  **Wieder aktivieren** hat wieder ein Bestätigungsfenster. Wichtig: **Ausrollen, Wiederholen und Wiederherstellen darf nur ein Administrator**, eine Vorschau gehört
  dem, der sie erstellt hat (ein Admin öffnet selbst eine neue); **Bestätigen geht nur in der Browser-Sitzung**, nie per API-Token. **Die Bereinigung bleibt gesperrt,
  bis unter Einstellungen die Verwaltungsquellen** (IP-Adressen oder Netze, von denen aus verwaltet wird) **eingetragen sind**: Regeln, die diesen Zugang treffen
  könnten, deaktiviert OPNexus nie. Dort stehen auch die Obergrenze je Lauf, die Wartezeit bis zum Löschen und **weitere Verwaltungsports** (zusätzlich zu
  API-Port, 443, 80, 22). Tragen Sie die Adresse ein, mit der OPNexus selbst bei den Firewalls ankommt (im Cluster für jeden Knoten). Quellen, Ports und
  Firewall-Adressen sehen nur Administratoren. Der Hinweis „Entfernen folgt“ entfällt.
- **Update: neuere CLI aus dem Zielrelease:** `opnexus update` (auch per Klick im Webinterface) holt sich nach dem Pull die CLI aus dem Updater-Image des
  Zielreleases und startet sich damit neu, damit Korrekturen am Update-Ablauf sofort greifen statt erst beim übernächsten Update. Das geschieht nur, wenn
  `cosign` und `cosign.pub` vorhanden sind und die Signatur des Image-**Digests** in diesem Lauf geprüft wurde (ausgeführt wird genau dieser Digest);
  sonst und bei jedem Fehler läuft das Update mit der vorhandenen CLI weiter. Abschalten: `OPNEXUS_NO_CLI_REFRESH=1`. Wirksam wird es ab dem Update
  *von* dieser Version.

## [1.30.0] "Owl" — 2026-10-22

- **Regel-Analyse: Bereinigung (nur Ansicht):** Auf **Regelwerk › Regel-Analyse** gibt es den Tab **Bereinigung** (`?tab=cleanup`). Er listet je Firewall die
  Regeln, die einen Blick wert sind: **ungenutzt** (OPNexus hat in 7/30/90/180 Tagen keinen Treffer gesehen), **verdeckt** (eine frühere Quick-Regel
  trifft schon alles, was sie trifft), **doppelt** und **lange deaktiviert**. Jeder Befund trägt eine Sicherheit (**sicher / vermutlich / unbekannt**, Tooltip mit
  dem Grund): „sicher“ gibt es nur mit vollständigen, frischen Belegen, bei einer Regel mit Zeitplan, ohne geladenen pf-Regelsatz oder bei Aliasen bleibt es
  höchstens „vermutlich“. Die Tabelle zeigt auch den letzten Treffer und ob die Regel entfernbar wäre (nicht: automatische Regeln, Regeln im Altformat, von OPNexus
  verwaltete Regeln – die entfernt man über die Regelseite). Es wird nur gelesen; **Entfernen folgt in einer späteren Version**. Die Sicherheitslage verlinkt ihre
  Befunde „ungenutzt/verdeckt/doppelt“ direkt dorthin; per API `GET /api/hosts/{id}/rule-analysis/cleanup?unused_days=30`, per MCP `rule_cleanup_candidates`.
- **Änderungsverlauf je Regel:** OPNexus liest alle 15 Minuten die Regeln jeder Firewall und merkt sich, was sich geändert hat – auch bei Regeln, die nicht von OPNexus
  stammen: angelegt, geändert (mit Vorher/Nachher), aktiviert, deaktiviert, entfernt, jeweils mit der Herkunft „über OPNexus“ (passender Audit-Eintrag) oder „extern“.
  Auf der Live-Regel-Ansicht (Regelwerk › Live über alle Hosts) öffnet die Zeilenaktion **Verlauf** die Ereignisse zusammen mit den gespeicherten Fassungen und dem Audit der
  verwalteten Regel. Die erste Beobachtung speichert nur den Ausgangszustand; der Verlauf wird 365 Tage aufbewahrt (`GET /api/hosts/{id}/live-rules/{uuid}/history`).
  Eine Umsortierung (andere Reihenfolge oder Gruppe) gilt als „verschoben“, nicht als Änderung. Eine leere oder unvollständige Antwort der Firewall (ohne
  automatische Regeln) wird verworfen; verschwinden mehr als die Hälfte der Regeln auf einmal, zählt erst die zweite gleiche Beobachtung. Die Herkunft „über OPNexus“
  erklärt nur Audit-Einträge seit der vorherigen Beobachtung, und jeder Eintrag nur eine Änderung.
  Schemaänderungen 0027 und 0028 (Tabellen und ein Feld für den Beobachtungszeitraum) laufen beim Start.
- **Regelnutzung genauer:** Die Zähler kommen jetzt aus `ruleStats` (von der Firewall schon je Regel summiert; ältere Versionen weiterhin über den pf-Regelsatz) und werden alle
  15 Minuten statt alle 6 Stunden gelesen. Regeln im Altformat (noch nicht migriert) werden ebenfalls erfasst. Das Beobachtungsfenster für „ungenutzt“ beginnt neu, wenn eine Regel eingeschaltet oder geändert wird, und nach einem pf-Neuladen mit langer Lücke bei den Zählern.
- **Verdeckt/doppelt in der Sicherheitslage genauer:** Der Vergleich kennt jetzt die echte Reihenfolge (Floating vor Interface-Gruppen vor Interface-Regeln), Netze und
  Portbereiche als Mengen (z. B. 10.1.0.0/16 liegt in 10.0.0.0/8), `inet46` und `tcp/udp`, und übergeht Regeln mit Zeitplan, Markierung oder Limits. Es findet dadurch
  mehr verdeckte Regeln als bisher, nie weniger belegte.

## [1.29.0] "Caracara" — 2026-10-22

- **Fehlende API-Rechte werden sichtbar:** Darf der API-Schlüssel einer Firewall den Gateway- oder Dienststatus nicht lesen (OPNsense antwortet
  mit 403), fiel das bisher niemandem auf, und der standardmäßig aktive Gateway-Alarm konnte nie auslösen. Jetzt zeigen die Host-Seite
  (Abschnitt „Gateways“) und die Dashboard-Karte „Fleet-/CARP-Gesundheit“ ein Warn-Badge „API-Rechte fehlen: Gateways, Dienste“; der Tooltip nennt die
  OPNsense-Berechtigung, die beim Benutzer oder bei der Gruppe fehlt (System: Gateways, Status: Services, Lobby: Dashboard). Zusätzlich gibt es
  den neuen Alarm **API-Rechte fehlen** (standardmäßig an, abschaltbar unter Einstellungen › Benachrichtigungen, gleiche Entprellung wie die
  anderen Messungs-Alarme) und die Prometheus-Metrik `opnexus_host_api_rights_missing{host,read}`. Nur eine ausdrückliche Ablehnung zählt;
  Zeitüberschreitungen oder Serverfehler bleiben „unbekannt“.
- **Gateway-Alarm pro Gateway abschaltbar:** In der Gateway-Liste der Host-Seite schaltet eine Glocke den Alarm für ein einzelnes Gateway aus
  (z. B. ruhendes Zweit-WAN oder tote IPv6-Gateways); ein „Alarm aus“-Badge zeigt es an. Ein offener Alarm dieses Gateways löst sich dabei
  auf. Nur Administratoren, die Änderung steht im Audit-Log. Das Dashboard zeigt bei mehr als acht Gateways „+ N weitere“.
- **Firewall-Oberfläche (GUI-Zugriff) härter:** Ein frei gewordener Platz wird für eine **andere** Firewall erst 5 Minuten nach dem Ende der letzten
  Sitzung vergeben (Schutz, falls dort noch ein Tab offen ist, der die Cookies des Platzes teilt); dieselbe Firewall bekommt ihn sofort wieder.
  Sind alle Plätze belegt oder noch in der Abkühlzeit, nennt die Meldung den Grund. Ändern sich Adresse, festgesetztes Zertifikat oder Tunnelweg
  einer Firewall, während ihre Oberfläche offen ist, endet die Sitzung spätestens nach 20 Sekunden. Das Limit von 64 gleichzeitigen Sitzungen
  verdrängt keine laufende Sitzung mehr: eine neue wird abgelehnt (mit Meldung), bis eine endet. **Hinweis:** Das GUI-Gateway-Image muss zur
  Backend-Version passen (wie bisher beim Update beider Container).
- **Anmeldung (Cookies) härter:** Das alte Sitzungs-Cookie `opnexus-session` wird bei HTTPS **nicht mehr akzeptiert**. **Alle, die sich seit der
  Umstellung auf 1.27 nicht neu angemeldet haben, müssen sich einmal neu anmelden**; Skripte mit rohem Sitzungs-Cookie brauchen den Namen
  `__Host-opnexus-session` (API-Tokens sind nicht betroffen, ohne HTTPS bleibt `opnexus-session` der normale Name). Beim Abmelden wird ein altes
  Cookie weiterhin gelöscht. Das Cookie, das die SSO-Anmeldung an den Browser bindet, heißt bei HTTPS jetzt `__Host-opnexus-oidc-state`; der
  Rückweg vom Anbieter wird nur noch als Seitenaufruf (Navigation) von einer fremden Seite zugelassen, und ohne dieses Cookie scheitert er immer.
- **Webhook, Benachrichtigungskanäle und SSO-Anbieter: Schutz vor DNS-Rebinding:** Bisher prüfte OPNexus die Adresse, auf die ein Name zeigt, und
  der HTTP-Client löste den Namen danach noch einmal auf; ein Server unter Fremdkontrolle konnte beim zweiten Mal eine interne Adresse liefern. Jetzt
  verbindet OPNexus genau zu der geprüften Adresse (Host-Name, TLS-Zertifikatsprüfung und Anfrage bleiben beim Namen); zeigt eine Antwort auch nur
  teilweise auf Loopback, Link-Local oder einen Cloud-Metadaten-Dienst (auch AWS-IPv6 und Alibaba), kommt keine Verbindung zustande und die Zustellung meldet „Zieladresse nicht
  erlaubt“. Private Netze bleiben erlaubt (eigener ntfy, Gotify, Matrix). Proxy-Umgebungsvariablen werden für diese Aufrufe nicht mehr beachtet.
- **Benachrichtigungen parallel zugestellt:** Webhook, E-Mail und alle Kanäle werden gleichzeitig bedient, jeder mit eigener Zeitgrenze (20 Sekunden),
  und ein Prüfdurchlauf sendet insgesamt höchstens 90 Sekunden. Ein hängender Kanal verzögert weder die anderen noch die nächsten Prüfungen; im Log
  steht dann „timed out“ (ohne Adresse oder Token). Wie bisher wird einmal je Ereignis zugestellt, ohne Wiederholung, **außer** der Durchlauf war so voll, dass
  für ein Ereignis noch gar kein Versuch stattfand: es wird im nächsten Durchlauf zugestellt. Die Zustellung beginnt jetzt nach allen Prüfungen
  eines Durchlaufs statt mitten darin.
- **Rollouts: Fingerabdruck, verantwortliche Person, überlappende Termine:** Der Fingerabdruck eines aktivierten Plans umfasst jetzt auch die
  ausgelassenen und verschobenen Termine seines Fensters: **wer einen Termin auslässt oder verschiebt, muss einen automatischen Plan danach neu
  aktivieren** (ohne solche Ausnahmen bleiben bestehende Aktivierungen gültig; **Pläne, deren Fenster schon Ausnahmen haben, nach dem Update
  einmal neu aktivieren**, sonst meldet der Plan „Plan geändert“ und startet nicht automatisch). Die verantwortliche Person (Aktivierende, Startende, Freigebende)
  wird zusätzlich als Konto-ID gespeichert (Migration 0026, bestehende Einträge werden über den Namen zugeordnet): ein gelöschtes und unter gleichem
  Namen neu angelegtes Konto gilt nicht mehr als dieselbe Person, der Lauf pausiert bzw. der automatische Start unterbleibt mit „Person darf nicht mehr
  ausrollen“. Angezeigt wird weiter der Benutzername. Überlappen sich zwei Termine eines Wartungsfensters, zählt der zuletzt begonnene (bisher der
  früheste), sodass ein älterer, längst abgeschnittener Termin keinen neuen Start mehr blockiert.
- **Kleinigkeiten:** Ressourcen-Alarme zeigen bei fehlendem Messwert keine Zahl mehr („None %“ entfällt). Der Dialog „Von Firewall übernehmen“ zeigt ohne aktive
  Firewall einen Hinweis statt dauerhaft „Lädt…“. Fehlermeldungen beim Übernehmen und Verknüpfen nennen die Gründe in Klartext (Deutsch/Englisch) statt
  roher Codes wie `name_exists`; dasselbe gilt für „GUI-Zugriff nicht eingerichtet“ und blockierte Netzwerkänderungen. Der Test-Knopf der
  Benachrichtigungskanäle ist für Nicht-Admins ausgeblendet (der Server verweigert den Test ohnehin). Der Tooltip der aktiven Plätze nennt keine
  Umgebungsvariable mehr. Eine Gateway-Sitzung, die der Gateway-Container nicht mehr bestätigt (Absturz), zählt für die Abkühlzeit der Plätze als
  beendet.
- **Grafana-Dashboard erweitert:** neue Felder für Gateways (erreichbar, Paketverlust, Latenz), Swap, gestoppte Dienste, fehlende API-Rechte und
  Rollouts nach Status; dazu die Metrik `opnexus_rollout_runs{status}`.

## [1.28.0] "Sparrowhawk" — 2026-10-21

- **Übernehmen: mit vorhandenem zentralem Objekt verknüpfen:** Dieselbe von Hand angelegte Regel, derselbe Alias oder dieselbe NAT-Regel auf mehreren
  Firewalls (z. B. beide HA-Knoten) wird nicht mehr als zweites Objekt übernommen. Im Dialog „Von Firewall übernehmen“ erscheint bei exakter
  Übereinstimmung (nach Einsetzen der Host-Variablen, bei Aliasen inkl. Verweisen) die Aktion **Verknüpfen**: die Firewall wird weiteres Ziel des
  vorhandenen Objekts, die Vorschau zeigt „keine Änderung“, und der nächste Rollout aktualisiert alle Firewalls an einem Objekt. Auf der Firewall wird
  dabei nichts geändert. Unterscheidet sich ein gleichnamiges Objekt, zeigt der Dialog die abweichenden Felder; verknüpft wird dann nie. „Alle
  übernehmbaren“ fragt vorher nach („3 verknüpfen, 2 neu übernehmen, 1 nicht übernehmbar“). Aliase, die bisher wegen „Name existiert“ abgelehnt wurden,
  lassen sich so übernehmen.
  Wartet das vorhandene Objekt gerade auf eine Bestätigung, wird nicht verknüpft; „Alle übernehmbaren“ lässt den Eintrag dann aus. Verknüpfen
  macht ein gerade geöffnetes Bearbeiten-Formular des Objekts ungültig, damit die neue Firewall nicht versehentlich wieder aus den Zielen fällt.

- **Tooltips überarbeitet:** Der deaktivierte Button „Oberfläche öffnen“ nennt jetzt den Grund im Klartext samt nächstem Schritt (statt nur einer
  Variablen wie `GUI_GATEWAY_TOKEN`); dasselbe gilt für ausgeschaltete Funktion, deaktivierte Firewall, Nicht-HTTPS-Adresse und ausgeschaltete
  Zertifikatsprüfung. Texte durchgehend in Du-Form, kürzere VPN-Einleitungen, verständlichere Hinweise bei gesperrten Buttons (Zertifikate, Benutzer,
  Dienste). Icon-Buttons (Bearbeiten, Löschen, Schließen, Reihenfolge) zeigen beim Darüberfahren ihren Namen.

## [1.27.2] "Buzzard" — 2026-10-21

- **`opnexus update` prüft den Proxy vor dem Wechsel:** Nach dem Ziehen der Images validiert das Werkzeug die Caddy-Konfiguration des neuen
  Proxy-Images mit den Umgebungsvariablen *dieser* Installation. Ist sie ungültig, bricht das Update ab, bevor etwas gewechselt wurde.
  Der Fall aus 1.27.0 (Compose-Datei mit leerem `OPNEXUS_GUI_SITES`) wird dabei automatisch repariert: Das Werkzeug trägt den Platzhalter
  `OPNEXUS_GUI_SITES=https://localhost:9441` in die `.env` ein und sagt es. Installationen, die noch die Compose-Datei aus 1.27.0 haben,
  müssen also nur einmal `opnexus update` ausführen.
- **`opnexus update` erkennt einen abstürzenden Proxy:** Ein Dienst ohne Healthcheck (der Proxy) gilt jetzt erst nach 10 Sekunden
  durchgehender Laufzeit als gesund. Bisher meldete das Update „Fertig“, obwohl der Proxy in einer Neustart-Schleife hing, und das
  automatische Zurückrollen griff nicht.

## [1.27.1] "Buzzard" — 2026-10-21

- **Fix (1.27.1): Proxy startete mit der neuen Compose-Datei nicht.** Mit der `docker-compose.yml` aus 1.27.0 gab Compose die Variable
  `OPNEXUS_GUI_SITES` als leeren Text an den Proxy weiter; Caddy nutzt seinen Standardwert aber nur bei *nicht gesetzter* Variable und
  brach mit „server block without any key“ ab, OPNexus war dann nicht mehr erreichbar. Die Compose-Datei setzt jetzt einen gültigen
  Platzhalter als Standard. Betroffen waren nur Installationen, die die neue Compose-Datei aus 1.27.0 übernommen hatten (ohne
  `OPNEXUS_GUI_SITES` in der `.env`); wer nur die Images aktualisiert hatte, war nicht betroffen. Sofort-Abhilfe ohne Update:
  `OPNEXUS_GUI_SITES=https://localhost:9441` in die `.env` eintragen und `docker compose up -d proxy` ausführen.

## [1.27.0] "Buzzard" — 2026-10-21

Vorgesehen als MINOR-Release **1.27.0** „Firewall-Oberfläche über OPNexus“.

- **Firewall-Oberfläche über OPNexus:** Auf der Host-Seite öffnet **Oberfläche öffnen** die Weboberfläche der Firewall
  in einem neuen Tab, auch bei Firewalls hinter NAT im Management-Tunnel. Nur für Admins; jede Firewall läuft in einer
  eigenen Browser-Origin (Platz = Port), Cookies bleiben auf dem Server, das Ticket gilt einmalig 30 Sekunden,
  Inaktivitäts- und Gesamtlimit sind einstellbar, Ticket, Start und Ende stehen im Audit (Art „GUI-Zugriff“).
  Standardmäßig **aus**: braucht das Compose-Profil `gui`, `OPNEXUS_GUI_SITES`, `GUI_PORTS`, `GUI_GATEWAY_TOKEN`,
  `COOKIE_SECURE=true` und den Schalter unter Einstellungen (Handbuch, „Firewall-Oberfläche über OPNexus“).
  Live getestet auf OPNsense 26.7.
- **Einschränkungen:** kein WebSocket, keine automatische Anmeldung, höchstens 4 Plätze gleichzeitig. OPNexus-Adresse
  vorher in die Whitelist des Anmeldeschutzes (sshguard) der Firewall eintragen, sonst können Fehlanmeldungen die
  API-Zugriffe von OPNexus aussperren. Nach einem Neustart des wg-hub braucht der Tunnel 2 bis 4 Minuten.
- **Hinweis für Betreiber mit eigenen Skripten:** Bei HTTPS heißt das Sitzungs-Cookie jetzt `__Host-opnexus-session`
  (bestehende Sitzungen werden ohne Abmelden übernommen), und Cookie-Anfragen an `/api` mit `Sec-Fetch-Site: same-site/cross-site`
  werden abgelehnt. Zugriffe mit API-Token sind nicht betroffen.

## [1.26.0] "Kite" — 2026-10-21

Geplant als MINOR-Release **1.26.0** (Regel-Analyse). Backend, MCP und Oberfläche.

- **Regel-Analyse „Welche Regel greift?“ (API):** `GET /api/hosts/{id}/rule-analysis/match` und
  `GET /api/rule-analysis/match` (ganze Flotte, Auswahl oder Gerätegruppe) beantworten für Quelle, Ziel, Protokoll
  und Port, ob eine Firewall das erste Paket einer neuen Verbindung durchlässt oder blockiert, welche Regel das
  entscheidet und warum (Prüfprotokoll Regel für Regel). Grundlage ist der tatsächlich geladene pf-Regelsatz
  inklusive automatischer Regeln, Floating- und Gruppenregeln, `quick`/letzter Treffer, Negation, verschachtelter
  Aliase (pf-Tabellentest der Firewall), Port-Aliase und Adressfamilien. Jede Antwort trägt eine ehrliche
  Konfidenz **sicher / vermutlich / unbekannt** mit Begründungscodes; was nicht belegbar ist (z. B. `tagged`,
  nicht auflösbare Aliase, geratenes Interface, NAT in der Nähe), wird nie als „sicher“ gemeldet. Nur lesend,
  auch mit `read`-Token nutzbar; es wird nichts gespeichert und nichts an der Firewall geändert.
- **MCP:** neues Werkzeug `rule_match` für KI-Assistenten (gleiche Abfrage, ohne Prüfprotokoll).
- **Seite „Regel-Analyse“ (Regelwerk):** Formular für Hosts oder Gerätegruppe, Quell-/Ziel-IP, Protokoll, Ports,
  Eingangs-Interface („automatisch“ oder Liste) und optional die Ausgangsseite. Die Abfrage steht in der Adresszeile
  (teilbar, wird beim Öffnen sofort ausgeführt). Je Firewall eine Karte mit Erlaubt/Blockiert/Abgewiesen, Sicherheit
  des Urteils, entscheidender Regel und Hinweisen; ein „unbekannt“-Ergebnis erscheint bewusst nicht als Urteil.
  Aufklappbares „Warum?“ zeigt jede geprüfte Regel mit ✓/✗/? je Feld, überstimmte Regeln durchgestrichen. Auch mit
  Nur-Lesen-Rolle nutzbar.

## [1.25.0] "Goshawk" — 2026-10-21

Geplant als MINOR-Release **1.25.0** (Flotten-Rollout).

- **Rollouts in Wellen (System › Rollouts):** Firmware-Updates für die ganze Flotte in Ringen, z. B. erst
  `ring-canary`, dann `ring-pilot`, dann `ring-prod` (Wellen aus Gerätegruppen). Jeder Host läuft über die
  bestehende geplante Wartung (Backup vor dem Update, CARP-Übergabe für den MASTER, Audit), immer nur ein Host
  gleichzeitig und nur ein Rollout zur selben Zeit; im Cluster zuerst der BACKUP, dann der MASTER. Nach jeder Welle
  folgen eine Beobachtungszeit und eine **Gesundheitsprüfung** (erreichbar, Zielversion installiert, CARP je VHID,
  Gateways und Dienste wie vorher, keine offenen Sperren, optional Sicherheits-Score). Rot hält den Rollout an
  (nach einer Nachprüfung zwei Minuten später) und meldet sich. Anhalten, Fortsetzen (prüft zuerst alles bisher
  Aktualisierte erneut), Welle freigeben, Host überspringen und Abbrechen auf der Lauf-Seite; die Seite zeigt
  Wellen, Hosts (Version vorher → nachher, aktueller Schritt) und die Prüfmatrix.
- **Sicherheitsnetz:** Weicht die angebotene Version in einem späteren Ring von der des ersten Rings ab, hält der
  Rollout an (OPNsense installiert immer die neueste). Ein Host ohne Update wird übersprungen, ein fehlgeschlagener
  nie von selbst wiederholt. Angehalten wird auch, wenn die verantwortliche Person das Recht zum Ausrollen verliert,
  eine fremde Wartung im Cluster länger als 15 Minuten offen ist, der MASTER ohne Übergabe dran wäre oder ein Lauf
  älter als 14 Tage ist. Höchstens 10 Wellen und 100 Hosts je Plan.
- **Wiederkehrende Wartungsfenster:** wöchentlich oder monatlich (n-ter Wochentag, letzter, fester Tag) in einer
  Zeitzone, mit Sommerzeit-Regel, Abschneidezeit („neue Hosts nur in den ersten N Minuten“) und einzelnen Terminen
  zum Auslassen oder Verschieben. Ein Plan mit Fenster startet neue Hosts nur darin; mit **automatischem Start**
  (nur stabile Updates) beginnt er zu jedem Termin von selbst, aber nur, solange Plan, Gruppen und Fenster seit
  der Aktivierung unverändert sind. Jede Änderung deaktiviert ihn.
- **Geplante Wartung prüft sich selbst:** Neue Option „Ergebnis automatisch prüfen und abschließen“ (im Dialog
  vorausgewählt, bei Rollouts immer an). Nach dem Auftrag prüft OPNexus, ob die Firmware wieder bereit ist, der
  erwartete Neustart stattfand und die Version lesbar ist, und schließt die Wartung dann selbst ab. Bisher blieb
  sie auf „übergeben“ und sperrte Host und Cluster, bis jemand sie von Hand abschloss.
- **Benachrichtigungen:** „Rollout angehalten“ und „Rollout nicht automatisch gestartet“ (ein Schalter, standardmäßig an).
- **Rechte:** Rollout starten/aktivieren/fortsetzen/freigeben/überspringen/abbrechen und Wartungsfenster ändern
  gelten als Ausrollen (Aufgabentrennung); **Anhalten** darf jeder mit Schreibrecht. Update Center: Hosts im
  laufenden Rollout sind für manuelle Firmware-Aktionen gesperrt. Ein OPNexus-Update während eines Rollouts ist
  sicher, wird aber angekündigt.
- **Getestet:** live auf den Test-Firewalls (OPNsense 26.7): automatischer Start im Fenster, Canary-Update
  26.7.1_1 → 26.7.7, absichtlich gestoppter Dienst → Gate rot → angehalten (zweiter Ring unberührt,
  Benachrichtigung), Fortsetzen, Pilot-Update 26.7.6 → 26.7.7 auf dem damaligen MASTER mit CARP-Übergabe und einem
  Neustart des OPNexus-Backends mitten im Auftrag (genau ein Update-Auftrag), Freigabe, Host ohne Update
  übersprungen, Anhalten/Fortsetzen/Abbrechen von Hand, Termin auslassen. **Nur gemockt:** Major-Upgrade als
  Rollout, ein Cluster in *einer* Welle, Cluster-Prüfung vor dem zweiten Knoten, abweichende Zielversion,
  Zeitüberschreitungen, Rechteverlust, Fenster schließt mitten im Lauf; die Sommerzeit-Regeln sind Rechentests.

## [1.24.0] "Merlin" — 2026-10-21

- **Alarme für Gateways, Ressourcen und Dienste:** Neue Ereignisse in Einstellungen › Benachrichtigungen.
  **Gateway gestört** (standardmäßig **an**) meldet ein Gateway, das OPNsense als „down“ führt oder dessen Paketverlust (ab 20 %) bzw.
  Latenz (ab 500 ms) über der Schwelle liegt; bewusst abgeschaltete und nicht überwachte Gateways bleiben still. **Ressourcen-Schwelle**
  (standardmäßig aus) prüft Festplatte (ab 90 %), Arbeitsspeicher (ab 95 %), Swap (ab 50 %) und CPU-Last (ab 2 pro Thread), **Dienst ausgefallen**
  (standardmäßig aus) eine einstellbare Liste (Unbound, Dnsmasq, DHCP, NTP, OpenVPN, WireGuard, IPsec …) und meldet nur Dienste, die zuvor
  liefen. Alle drei stützen sich auf die Minutenmessung und lösen erst aus, wenn die letzten 3 (Ressourcen: 5) Messungen übereinstimmen, und
  enden erst, wenn alle wieder in Ordnung sind: Einzelspitzen und flackernde Verbindungen schicken nichts. Der Gateway-Status (Verlust, Latenz,
  Abweichung) steht außerdem auf der Host-Seite, als Kachel auf dem Dashboard und als Prometheus-Metriken (`opnexus_host_gateway_*`,
  `opnexus_host_swap_used_percent`, `opnexus_host_service_running`). Die Messung speichert dafür zusätzlich Swap, CPU-Threads, Gateways
  und Dienste in der vorhandenen Messreihe (keine neue Tabelle).
- **Weitere Benachrichtigungskanäle:** ntfy, Gotify, Telegram, Microsoft Teams (Workflows-/Incoming-Webhook) und Matrix, beliebig viele
  je Typ, mit „Testen“-Knopf pro Kanal. Zugangsdaten (Tokens, die Teams-Adresse) liegen wie das SMTP-Passwort in der Geheimnis-Ablage, nie
  in der Datenbank oder in Antworten, und tauchen nicht in Fehlermeldungen oder Logs auf. Webhook und neue Kanäle prüfen die Zieladresse:
  nur http(s), keine Zugangsdaten in der Adresse, keine lokalen/Link-Local-/Metadaten-Adressen; Weiterleitungen werden nicht verfolgt.
  Betrifft die bestehende Webhook-Adresse: `localhost`, Loopback, 169.254.x.x und Zugangsdaten in der Adresse (`https://user:pass@…`)
  werden jetzt abgelehnt. Eine solche gespeicherte Adresse wird nicht mehr beliefert (nur ein Log-Eintrag), und die
  Benachrichtigungs-Einstellungen lassen sich erst wieder speichern, wenn sie korrigiert oder geleert ist (die Meldung nennt den Grund).
  Neue Einstellungen kommen mit Migration 0020.

- **Bestand übernehmen für Aliase und NAT:** Auf den Seiten Aliase und NAT (Port Forward, 1:1, Outbound) gibt es jetzt **Von Firewall übernehmen**
  wie bei den Regeln. Der Dialog zeigt, was von Hand in OPNsense angelegt wurde, einzeln zum Übernehmen oder mit „Alle übernehmbaren“ in einem Schritt;
  verschachtelte Aliase werden in der richtigen Reihenfolge übernommen. Die Übernahme schreibt nichts auf die Firewall: Die Vorschau zeigt direkt
  danach „keine Änderung“, der nächste Rollout aktualisiert dasselbe Objekt (kein Duplikat). Nicht übernommen werden OPNsense-eigene Aliase,
  Typen, die OPNexus nicht kennt (z. B. URL, GeoIP), Aliase mit Verweis auf nicht übernommene Aliase sowie NAT-Regeln, die das Modell verfälschen würden
  (z. B. „Kein Redirect“, verknüpfte Filterregel, mehrere Schnittstellen, „Kein NAT“); die Oberfläche nennt den Grund je Objekt.
  Outbound-NAT lässt sich nur übernehmen, wenn der Modus der Firewall Hybrid oder Manuell ist. Einstellungen, die OPNexus nicht verwaltet (Protokollierung,
  Pool-Optionen, Tags, Kategorien), bleiben unverändert und werden angezeigt.

- **Images für ARM:** Alle Release-Images (backend, frontend, proxy, updater) gibt es jetzt für `linux/amd64` und `linux/arm64`
  (Raspberry Pi 4/5, ARM-Server, Apple-Silicon-Docker).

## [1.23.11] "Harrier" — 2026-10-20

- **Updates per Klick prüfen jetzt ebenfalls die Signatur:** Der Updater-Container enthält `cosign` (feste Version, Prüfsumme beim Bau
  geprüft) und verifiziert die neuen Images vor dem Wechsel, wenn `cosign.pub` im Projektverzeichnis liegt. Das Image wird dadurch größer
  (rund 266 statt 123 MB).

## [1.23.10] "Harrier" — 2026-10-20

- **Signierte Release-Images:** Die Images (backend, frontend, proxy, updater) werden mit cosign signiert, beginnend mit 1.23.9. Der öffentliche
  Schlüssel liegt als `cosign.pub` im Repository und im Release-Bundle. `opnexus update` prüft die Signaturen vor dem Wechsel, wenn `cosign`
  installiert ist. Anleitung: Handbuch, „Images prüfen“.

## [1.23.9] "Harrier" — 2026-10-20

- Update-Karte: Der Hinweis für Installationen ohne Release-Images nennt jetzt die tatsächliche Ursache („OPNEXUS_IMAGE_REPO ist nicht gesetzt“)
  statt „baut aus dem Quellcode“.
- `cosign.pub`: öffentlicher Schlüssel für die Signaturen der Release-Images (das Release-Skript kann Images jetzt signieren).

## [1.23.8] "Harrier" — 2026-10-20

- **Einstellungen › OPNexus aktualisieren:** Auf einer Installation, die aus dem Quellcode gebaut wird (kein `OPNEXUS_IMAGE_REPO`), erscheint nicht mehr
  die Anleitung zum Aktivieren des Updaters – Updates per Klick gibt es dort ohnehin nicht –, sondern nur der Hinweis auf `git pull` und
  `docker compose up -d --build`. Das Backend erkennt den Modus jetzt selbst (neue Umgebungsvariable im Compose-File).

## [1.23.7] "Harrier" — 2026-10-20

- Hinweistext der Versionsprüfung verweist auf den Schalter „oben“ statt „unten“.

## [1.23.6] "Harrier" — 2026-10-20

- **Versionsprüfung im Webinterface:** Unter Einstellungen › OPNexus aktualisieren lässt sich die Prüfung auf neue Versionen jetzt per Schalter
  und Feed-Adresse einstellen – kein Eingriff in die `.env` mehr nötig (Migration `0019`). Standardmäßig bleibt sie aus. Ein gesetztes
  `UPDATE_CHECK_URL` in der `.env` hat weiter Vorrang und sperrt den Schalter (mit Hinweis).

## [1.23.5] "Harrier" — 2026-10-20

- **Fix (Ursache des Vorfalls vom 20.10. in 1.23.4):** OPNsense merkt ein CARP-VIP zum Löschen vor, wenn eine Änderung kein `interface` mitschickt,
  und der anschließende „Anwenden“-Schritt entfernt es dann live, ohne es wieder anzulegen. OPNexus schickt bei jeder VIP-Änderung jetzt die
  bisherige Schnittstelle mit (wie schon die Adresse). Auf dem Test-Cluster mit echten Firewalls nachgestellt und bestätigt.
- **Einstellungen › OPNexus aktualisieren:** Die Anleitung zum Aktivieren nennt jetzt alles Nötige in einem Block (auch `UPDATE_CHECK_URL`) und weist
  darauf hin, dass Updates per Klick Release-Images brauchen; wer aus dem Quellcode baut, aktualisiert mit `git pull` und `docker compose up -d --build`.

## [1.23.4] "Harrier" — 2026-10-20

- **Fix (Produktiv-Vorfall 2026-10-20):** Das Ändern der Beschreibung eines CARP-VIP wendete das VIP neu an und ließ es auf beiden Firewalls
  im Zustand INIT hängen – OPNexus zeigte trotzdem „alles in Ordnung“. Nur die Beschreibung zu ändern, wendet jetzt nichts mehr an. Nach jeder
  anderen CARP-VIP-Änderung prüft OPNexus den Live-Zustand (MASTER/BACKUP), wendet bei Bedarf einmal erneut an und meldet sonst „Angewendet,
  Prüfung weicht ab“.
- **CARP-Überwachung je VHID:** Neue Warnungen `vip_down` (ein VIP ist auf einem Node nicht aktiv) und `role_mismatch` (ein Node ist nur für
  einen Teil der VIPs MASTER). Bisher zählte der Host schon als MASTER, sobald ein einziges VIP MASTER war.

## [1.23.3] "Harrier" — 2026-10-20

- **SSO:** Liefert der Anbieter `preferred_username`/`email` nicht im ID-Token (Authelia), fragt OPNexus sie beim Userinfo-Endpunkt ab; der neue
  Benutzer heißt dann `alice` statt wie die kryptische Benutzerkennung des Anbieters. Geprüft gegen Keycloak 26 und Authelia 4.39; S3-Offsite gegen
  Garage, MinIO, RustFS und Versity S3 Gateway.

## [1.23.2] "Harrier" — 2026-10-20

- **SSO-Fix (gefunden beim Test gegen ein echtes Keycloak):** Die Standard-Scopes enthalten nicht mehr `groups` – Keycloak und Entra ID
  lehnten die Anmeldung damit mit `invalid_scope` ab. Bestehende Einstellungen mit dem alten Standardwert werden umgestellt (Migration
  `0018`); Anbieter wie Okta tragen `groups` bei Bedarf selbst ein (Hinweis in den Einstellungen).

## [1.23.1] "Harrier" — 2026-10-20

- **Sicherheit (Ergebnis eines unabhängigen Reviews der Versionen 1.18–1.23):**
  - Aufgabentrennung: Mit „nur Admins rollen aus“ ist jetzt auch das Löschen verwalteter Objekte (entfernt sie von den Firewalls), Zertifikat-/ACME-Push, Dienste starten/stoppen und „Reihenfolge erneut durchsetzen“ den Admins vorbehalten, nicht nur `/deploy`.
  - Backup-Änderungsansicht: weitere Geheimnis-Felder (`otp_seed`, `pass`, `pwd`, …) werden ausgeblendet, die Platzhalter sind pro Abruf gesalzen (kein Wörterbuchabgleich, kein Vergleich über Abrufe/Firewalls).
  - SSO: der Anmeldeversuch ist per Cookie an den Browser gebunden (kein Login-CSRF, abgefangene Code/State-Paare sind nutzlos); SSO-Sitzungen dauern 12 Stunden statt 30 Tage; Gruppen-Strings werden nur an Komma/Zeilenumbruch getrennt (Gruppen mit Leerzeichen); Fehlertext des Anbieters wird für das Log bereinigt.
  - Das Ändern des eigenen Passworts widerruft jetzt auch die eigenen API-Tokens.
  - Management-Tunnel: der Hub routet nicht mehr zwischen Firewalls oder ins Compose-Netz (`FORWARD` verworfen, `ip_forward=0`); loopback-/link-local-Netze sind als Tunnel-Netz nicht erlaubt.
  - Sicherheitslage: eine defekte `config.xml` stoppt die Prüfung der übrigen Firewalls nicht mehr; die Auswertung läuft außerhalb der Ereignisschleife.
  - Behoben: S3-Offsite mit Port 443 im Endpunkt (Signatur passte nicht); Variablenwerte mit angehängtem Zeilenumbruch werden abgelehnt.
- Fertiges **Grafana-Dashboard** (`docs/grafana-opnexus.json`) für die Prometheus-Metriken von OPNexus.

## [1.23.0] "Harrier" — 2026-10-20

- **Sicherheitslage im Alltag**: Dashboard-Karte mit den Firewalls mit dem niedrigsten Wert; Benachrichtigung bei kritischen und hohen
  Befunden (je Firewall und Prüfung, mit „behoben“-Meldung; standardmäßig aus; Migration `0017`); druckbarer **Sicherheitsbericht**
  (Knopf „Bericht“, Drucken/PDF über den Browser).

## [1.22.0] "Peregrine" — 2026-10-20

- **Standort-Variablen**: `{{NAME}}`-Platzhalter in Regeln, Aliasen, Portweiterleitungen, 1:1- und Outbound-NAT, je Host mit eigenem Wert
  (Host-Seite › Standort-Variablen, listet die verwendeten Platzhalter automatisch). Je Host aufgelöst in Vorschau, Ausrollen, Zählern und
  Audit; fehlt ein Wert, wird nichts gesendet (Vorschau „Variable fehlt“, Ausrollen wird vor jedem Schreiben abgelehnt, zusätzlich eine
  Sperre im API-Client). Neue Tabelle `host_variables` (Migration `0016`).

## [1.21.0] "Osprey" — 2026-10-20

- **Management-Tunnel** (System › Management-Tunnel): Firewalls hinter NAT/CGNAT verwalten. Ein optionaler WireGuard-Hub auf dem
  OPNexus-Server (Compose-Profil `overlay`, Container `wg-hub` aus dem Backend-Image mit `NET_ADMIN`) nimmt die Firewalls entgegen, die sich
  nach außen einwählen; OPNexus erreicht deren API über einen kleinen CONNECT-Proxy des Hubs, der nur ins Tunnel-Netz verbindet. Je Firewall
  eine Tunnel-Adresse und ein eigener Pre-Shared Key, Anleitung mit kopierbaren Werten, Live-Status (Handshake, Datenmenge). Der Hub nimmt
  keine neuen Verbindungen aus dem Tunnel an. Ende-zu-Ende gegen eine echte OPNsense 26.7 geprüft (Handshake, API, Zertifikat festsetzen).
  Neue Tabellen `overlay_settings`, `overlay_peers` (Migration `0015`); das Backend-Image enthält jetzt `wireguard-tools`, `iproute2`, `iptables`.

## [1.20.0] "Lilli" — 2026-10-20

- **Single Sign-on (OIDC)**: Anmeldung über Authentik, Keycloak, Entra ID, Google u. a. (Authorization Code mit PKCE). Die Rolle
  kommt bei jeder Anmeldung aus den Gruppen des Anbieters, ohne zugeordnete Gruppe kommt niemand hinein; SSO-Konten werden nie mit
  lokalen Konten verknüpft; lokale Anmeldung bleibt als Notzugang. ID-Token werden streng geprüft (Signatur nur asymmetrisch, Aussteller,
  Zielgruppe, Ablauf, Nonce, einmaliger State), gegen einen nachgebauten Anbieter getestet (inkl. Fälschungsversuche). Neue Tabellen
  `oidc_settings`, `oidc_login_states`, Spalten `admin_users.auth_source/oidc_subject` (Migration `0013`). Neue Abhängigkeit: PyJWT.
- **Behoben:** `opnexus backup --full` und `opnexus restore` (Vollsicherung, in 1.19.0 beschrieben) fehlten im 1.19.0-Bundle und -Updater-Image,
  weil die Änderung am Skript nicht mit eingecheckt war; sie sind erst ab dieser Version enthalten.
- **Aufgabentrennung**: Schalter, mit dem nur Admins ausrollen dürfen, Operatoren aber vorbereiten (Migration `0014`).

## [1.19.0] "Lanner" — 2026-10-20

Backups, Governance, Regelnutzung. Auf einem Test-Stack mit drei Test-Firewalls geprüft; die Vollsicherung Ende-zu-Ende
(sichern, Schaden anrichten, zurückspielen), siehe Handbuch „Konfigurationssicherungen“, „Sichern und Wiederherstellen“.

- **Rolle „Operator“**: rollt aus und betreibt (Regeln, NAT, VPN, Wartung, Sicherungen), verwaltet aber keine
  Benutzer, Einstellungen oder Hosts und lädt keine Roh-Backups herunter. Abgelehnte Versuche stehen im Audit.
  Tokens eines Operators gehen bis zum Bereich „Ausrollen“.
- **Audit-Export** (Einstellungen): Syslog (RFC 5424, UDP/TCP/TLS) und/oder signierter Webhook, mindestens
  einmal zugestellt, ohne Objektinhalte. Neue Tabelle `audit_export_settings` (Migration `0010`).
- **Geplante Backups** mit Aufbewahrung, **verschlüsseltem Offsite-Ziel** (S3-kompatibel, AES-256-GCM,
  Passphrase bleibt auf dem Server), Benachrichtigungen bei Problemen und einer **Änderungsansicht** zwischen
  zwei Sicherungen (Geheimnisse nur als Hash). Neue Tabellen `backup_settings`, `backup_uploads`, Spalte
  `notification_settings.backup_failed_enabled` (Migration `0011`). Die S3-Signatur ist gegen die offiziellen
  AWS-Beispiele geprüft; ein Lauf gegen einen echten Anbieter steht noch aus.
- **Vollsicherung** `opnexus backup --full` und `opnexus restore`: Datenbank und alle Geheimnis-Volumes in einer
  verschlüsselten Datei; Ende-zu-Ende auf dem Test-Stack geprüft (Sichern, Schaden anrichten, Zurückspielen).
- **Regelnutzung**: wann hat jede Regel zuletzt etwas getroffen (aus den pf-Zählern, überlebt Neuladen und
  Neustart); Befund „Regeln in Benutzung“ in der Sicherheitslage nach 30 Tagen ohne Treffer. Neue Tabelle
  `rule_hits` (Migration `0012`).
- Änderungen an Einstellungen (`/api/settings/…`) und das Auslösen von Sicherungen stehen jetzt im Audit.

## [1.18.0] "Kestrel" — 2026-10-19

Automatisierung und Sicherheitslage. Ende-zu-Ende gegen einen Test-Stack und drei Test-Firewalls geprüft,
siehe Handbuch „Sicherheitslage“ und „Automatisierung“.

- **API-Tokens** (System › API-Tokens): persönliche Tokens für Skripte, CI, Prometheus und KI-Assistenten,
  Bereiche *Lesen*, *Ausrollen*, *Admin*. Nur als Hash gespeichert, einmal angezeigt, widerrufbar, mit
  Ablaufdatum; Anlegen verlangt das Passwort. Ein Token überschreitet nie die Rechte seines Besitzers.
  Tokens verwalten und das eigene Konto geht nur in einer normalen Anmeldung. Geheimnisse (Roh-Backups,
  Benachrichtigungseinstellungen) liest nur der Bereich *Admin*. Das Audit nennt das Token. Neue Tabelle
  `api_tokens` (Migration `0008`).
- **Prometheus-Metriken** unter `GET /api/metrics` (Host erreichbar, Last, Speicher, Platte, CARP-Rolle,
  offene Aktionen und Probleme, Sicherheitswert), nur aus der Datenbank, ohne Anfragen an die Firewalls.
- **MCP-Endpunkt** `POST /api/mcp` (nur lesend) für KI-Assistenten: Flottenübersicht, Hosts, Auslastung, CARP-Ereignisse,
  Audit, Suche und ein Leser für jeden GET-Endpunkt, mit den Rechten des Tokens.
- **OpenAPI-Schema** jetzt unter `/api/openapi.json` (bisher unter `/openapi.json`, vom Proxy nicht
  erreichbar); die Swagger-/ReDoc-Seiten entfallen (ihre CDN-Skripte verbietet die CSP).
- **Sicherheitslage** (Monitoring › Sicherheitslage): Härtungs- und Regel-Hygiene-Prüfungen je Firewall mit Wert
  0–100: Allow-all am WAN, HTTPS, SSH, SNMP, verdeckte/doppelte/unbeschriftete Regeln, Zeitserver, externe
  Logs, Firmware, Backup-Alter. Liest die Konfiguration nur lesend, speichert sie nicht, alle 6 Stunden und
  auf Knopfdruck. Neue Tabelle `compliance_results` (Migration `0009`).
- Behoben: Änderungen am Benutzer in einer Anfrage (z. B. 2FA aktivieren) gingen verloren, wenn die
  Middleware den Benutzer aus einer anderen Datenbank-Sitzung lieferte; er wird jetzt in der Sitzung der
  Anfrage neu geladen.

## [1.17.0] "Imperial" — 2026-10-19

Geplante Wartung: Fehler zeigen sich sofort statt erst um 3 Uhr nachts, und der Master lässt sich
unbeaufsichtigt aktualisieren. Auf einem Test-Cluster live geprüft (Neustart und ein echtes Update
mit Umschaltung), siehe Handbuch „Geplante Wartung“.

- **Rollenprüfung beim Einplanen:** Ein Host, der in einem Cluster gerade CARP-MASTER ist,
  lässt sich nicht mehr einplanen (Neustart/Update/Major-Upgrade). Bisher wurde der Plan
  angenommen und scheiterte erst zur Uhrzeit. Der Planungsdialog zeigt den Grund an und
  sperrt den Button. Ist die Rolle nicht feststellbar (Host gerade nicht erreichbar), wird
  weiter angenommen; die volle Prüfung läuft wie bisher zum Zündzeitpunkt.
- **Benachrichtigung „Geplante Wartung nicht ausgeführt“:** Eine fehlgeschlagene geplante
  Wartung meldet sich per Webhook/E-Mail (einzeln schaltbar in den Einstellungen, standardmäßig
  an). Offen für drei Tage nach dem geplanten Zeitpunkt, dann ohne „behoben“-Meldung geschlossen.
  Neue Spalte `notification_settings.scheduled_maintenance_failed_enabled` (Migration `0006`).
- **Automatische CARP-Umschaltung (Option pro Plan, standardmäßig aus):** Ein geplanter Neustart,
  Update oder Major-Upgrade auf dem MASTER schaltet vorher auf den Partner um, prüft die
  Übernahme, führt die Aktion aus, wartet auf die Rückkehr des Hosts und schaltet zurück. Fehler
  vor dem Start der Aktion stellen den Normalbetrieb wieder her; danach bleibt der Host bewusst im
  Wartungsmodus (Partner trägt den Verkehr) und es kommt eine Benachrichtigung. Der Ablauf steht in
  der Datenbank und überlebt einen Neustart des Backends. Neue Spalten an `scheduled_maintenance`
  (Migration `0007`).
- **Backup vor geplantem Update:** Ein geplantes Update oder Major-Upgrade zieht unmittelbar vor
  dem Start selbst ein Konfigurationsbackup (nur lesend auf der Firewall). Bisher scheiterte jeder
  Plan, der mehr als 24 Stunden in der Zukunft lag, an der Backup-Aktualität. Schlägt das Backup
  fehl, wird nicht aktualisiert.

## [1.16.0] "Hobby" — 2026-10-10

Erste Schritte nach der Installation. Ende-zu-Ende gegen einen isolierten Stack getestet, siehe
Handbuch „Einrichtungsassistent und Passwort-Reset“:

- **Einrichtungsassistent** (`/setup`, System › Einrichtung): vier Schritte mit Erklärungen —
  Willkommen und Sprache, Konto (eigenes Passwort, Zwei-Faktor-Anmeldung), erste Firewall
  verbinden (inklusive Anleitung für den API-Key in OPNsense, Zertifikat festsetzen,
  Verbindungsstatus) und eine Übersicht, was als Nächstes sinnvoll ist. Auf einer frischen
  Installation ohne Hosts öffnet er sich nach der ersten Anmeldung von selbst; „Assistent
  überspringen“ merkt sich das pro Benutzer, erneut öffnen geht jederzeit über System › Einrichtung
  oder die Einstellungen. Nur für Admins. Neue Spalte `user_preferences.setup_done`
  (Migration `0005`).
- **`opnexus password [NAME]`** setzt ein neues Zufallspasswort für den Admin und zeigt es an
  (`--yes` ohne Rückfrage; Rückfrage nur, wenn sich schon jemand angemeldet hat). Ersetzt das
  Suchen im Backend-Log nach dem beim ersten Start erzeugten Passwort und taugt zugleich für ein
  vergessenes Admin-Passwort. Alle Sitzungen des Kontos enden. Dahinter steht
  `python -m app.reset_password`. Die Meldung beim ersten Start verweist darauf.

## [1.15.0] "Gyrfalcon" — 2026-10-10

Updates aus dem Webinterface. Auf Klick, mit Fortschritt und automatischem Rollback; ein eigener,
optionaler Container erledigt die Arbeit. Ende-zu-Ende mit echten Images getestet, siehe Handbuch
„Update aus dem Webinterface (optional)“:

- **Updates aus dem Webinterface (optional):** Einstellungen › „OPNexus aktualisieren“ zeigt die
  neueste Version samt Release-Notes und aktualisiert auf Klick — mit Fortschrittsanzeige,
  automatischem Rollback bei einem fehlgeschlagenen Update und „Auf Vorversion zurücksetzen“
  (mit Hinweis, ob dabei Daten verloren gehen). Dahinter arbeitet ein eigener, kleiner
  **Updater-Container** (`updater/`, Compose-Profil `updater`, mit `COMPOSE_PROFILES=updater`
  in `.env` aktivieren), der dieselbe Logik wie `opnexus update` ausführt. Er ist standardmäßig
  **aus** und der einzige Container mit Docker-Socket; das Backend bekommt ihn nie. Der Updater
  hat keinen veröffentlichten Port, ist nur mit einem selbst erzeugten Token ansprechbar und kann
  ausschließlich „aktualisieren auf die vom Release-Feed gemeldete neueste stabile Version“,
  „zurückrollen“ und „Status“. Hauptversions-Sprünge bleiben der Kommandozeile vorbehalten.
  Anfragen stehen im Audit-Log (neuer Typ „OPNexus-System“). Gilt nur für Release-Images.
- `opnexus` (jetzt in `updater/opnexus`, `scripts/opnexus` ist ein Symlink): `status --porcelain`,
  Exit-Code 3 für „fehlgeschlagen und sauber zurückgerollt“. Release-Images und -Bundle enthalten
  zusätzlich `opnexus-updater`.
- Der Banner „Neue Version verfügbar“ verlinkt auf den neuen Abschnitt in den Einstellungen.

## [1.14.0] "Eagle" — 2026-10-09

Diagnose von der Firewall aus sowie VXLAN und GIF. Gegen die OPNsense-Core-Quellen
geprüft und live auf den Test-Firewalls getestet, siehe Handbuch „Erweiterung 1.14.0“:

- **Host-System › Diagnose:** Ping, Traceroute, Port-Prüfung und DNS-Abfrage, ausgeführt von der
  ausgewählten Firewall. Nur für Admins, strenge Eingabeprüfung, jeder Lauf im Audit-Log,
  Ping-Jobs werden immer wieder aufgeräumt, der Banner der Gegenstelle wird nicht weitergegeben.
  Packet-Capture gibt es bewusst nicht (Mitschnitte enthalten fremde Nutzdaten).
- **Netzwerk › Geräte:** VXLAN und GIF-Tunnel (anlegen, ändern, löschen) über dieselbe abgesicherte
  Engine wie die übrigen Geräte.
- **Fehlerkorrektur:** Auf den Host-System-Seiten war „Übersicht › Hosts“ markiert und der Seitentitel
  falsch, weil `/hostsystem` mit `/hosts` beginnt.

## [1.13.0] "Buzzard" — 2026-10-09

Mehr Verwaltung pro Firewall und ein Abgleich der Cluster-Knoten. Alles über
dieselbe abgesicherte Engine wie in 1.12.0 und live auf drei Test-Firewalls
geprüft, siehe Handbuch „Erweiterung 1.13.0“:

- **Netzwerk › Geräte:** LAGG, Bridge, Loopback und GRE. Dazu Gateway-Gruppen,
  DNS-Weiterleitungen (Unbound) und DHCP-Bereiche (dnsmasq).
- **Neue Gruppe „Host-System“:** Tunables (immer mit Bestätigung, Vorgaben nur per
  „Überschreiben“), Cron, Syslog-Ziele und ZFS-Snapshots (anlegen und löschen; der
  aktive Snapshot ist geschützt, das Aktivieren bleibt OPNsense selbst überlassen).
- **Netzwerk › Abgleich:** zeigt Unterschiede in der Netzwerk-Konfiguration zwischen den
  Knoten eines Clusters. Neuer Alarm „Netzwerk-Abweichung im Cluster“ (Einstellungen ›
  Benachrichtigungen, Migration 0004).
- **Auf den Partner übertragen:** Nach dem Anlegen eines Objekts lässt es sich mit
  einem Klick auch auf dem anderen Cluster-Knoten anlegen (eigene Vorschau, eigenes Backup).
- **Kopfzeile:** Mit acht Gruppen zeigt die Navigation die Namen ab 1150 px, darunter
  nur Icons, damit Suche und Abmelden in einer Zeile bleiben.

## [1.12.0] "Condor" — 2026-10-09

Netzwerk-Verwaltung und Übernahme von Hand angelegter Regeln. Alles gegen die
OPNsense-Core-Quellen geprüft und live auf drei Test-Firewalls (26.7.1 und
26.7.6) getestet, siehe Handbuch „Netzwerk, DNS und DHCP“:

- **Neuer Bereich „Netzwerk“:** Inventar je Firewall (Schnittstellen mit
  Adressen und CARP-Zustand, VLANs, virtuelle IPs, Gateways, Routen, DNS-Einträge,
  DHCP) und Änderungen daran: anlegen, bearbeiten, löschen für VLANs, virtuelle
  IPs, Gateways, statische Routen, Schnittstellen-Zuweisung samt IP-Konfiguration,
  Unbound-DNS-Einträge, dnsmasq-Hosts sowie Kea-Subnetze und -Reservierungen.
- **Abgesichert:** Jede Änderung läuft über eine Vorschau mit Diff und einem Token,
  der den Firewall-Stand erfasst. Vor dem Schreiben wird ein Konfig-Backup
  gespeichert (ohne Backup keine Änderung), danach angewendet und zurückgelesen.
  OPNexus erkennt, über welche Schnittstelle es die Firewall erreicht; Änderungen,
  die diese Verbindung kappen können (Verwaltungs-Schnittstelle, Standard-Gateway,
  Standardroute, Route über die Firewall-Adresse), brauchen eine ausdrückliche
  Bestätigung mit Eingabe des Firewall-Namens. Es gibt bewusst **keinen**
  automatischen Rollback: OPNexus kann eine Änderung nicht zurücknehmen, wenn sie
  seine eigene Verbindung trennt. Das Backup vor der Änderung ist der Rückweg.
- **Schnittstellen-Löschen:** OPNsense entfernt dabei selbst alle Regeln, die die
  Schnittstelle nutzen. Die Vorschau listet sie, die Bestätigung ist Pflicht.
  Bereits auf der Firewall vorgemerkte Änderungen blockieren eine neue Änderung.
- **IP-Konfiguration per API gibt es erst ab OPNsense 26.7.6.** Auf 26.7.1 ist die
  Zuweisungsliste nur lesbar; OPNexus erkennt das an den Daten und sperrt die
  Änderung mit Begründung.
- **Von der Firewall übernehmen:** Regeln, die direkt in OPNsense angelegt wurden,
  lassen sich in OPNexus übernehmen, bearbeiten und ausrollen. Die Übernahme schreibt
  nichts auf die Firewall. Regeln, die das Modell verfälschen würde (invertierte
  Quelle/Ziel, mehrere Schnittstellen, keine Quick-Regel, …), werden mit Grund
  abgelehnt. Neu: Regeln haben ein Protokollieren-Flag (`log`, Migration 0003),
  damit es beim Bearbeiten nicht still verloren geht; nicht modellierte Felder
  (Gateway, Zustandsoptionen, …) bleiben auf der Firewall unverändert.
- **Geheimnisse:** Das CARP-Passwort (liefert OPNsense im Klartext) und der
  Kea-DDNS-Schlüssel werden nie zurückgegeben, gespeichert oder auditiert.
- **Host-Adresse änderbar:** Hosts › Bearbeiten hat jetzt das Feld „Adresse“. Nach
  einer Änderung der Verwaltungs-IP muss der Host nicht mehr gelöscht und neu
  angelegt werden; Verlauf und Zuordnungen bleiben erhalten. Meldet eine Änderung
  „angewendet, aber nicht prüfbar“, weist die Oberfläche darauf hin.
- **Fehler aus den Live-Tests, die Mocks nicht gezeigt haben:** Jede Änderung einer
  virtuellen IP muss die Adresse (`network`) wiederholen, sonst leert OPNsense sie
  bzw. lehnt ab; die Prüfung nach dem Anwenden vergleicht jetzt den vollständigen
  Soll-Zustand statt nur der gesendeten Felder. Dazu: Gateway-Priorität als Zahl,
  Routen mit `enabled` statt `disabled`, Beschreibungsmuster der Schnittstellen,
  gesperrte Schnittstellen, Pflicht-Backup vor jeder Änderung.
- **Hinweis zu den Versionen:** Die IP-Konfiguration von Schnittstellen per API gibt
  es erst ab OPNsense 26.7.6. Mit 26.7.5 (die Prod-Firewalls) sind VLANs, virtuelle
  IPs, Gateways, Routen, DNS und DHCP verwaltbar, Schnittstellen nur lesbar.

## [1.11.1] "Merlin" — 2026-10-09

Fehler aus dem ersten Live-Test der bisher nur gemockten Funktionen auf drei
echten OPNsense-Firewalls (alle in den Tests mit Mocks unsichtbar geblieben).
Live bestätigt sind jetzt auch das Major-Upgrade über den Update Center
(25.7 → 26.1 → 26.7, je mit Backup und Abschluss-Bestätigung), WireGuard,
OpenVPN, IPsec, Zertifikate, ACME (Staging), hierarchische Policies,
Benachrichtigungen und der HA-Config-Sync:

- **Zertifikate (Trust-Store) und ACME ließen sich nicht pushen:** Die URLs
  endeten auf `…Action` (`/trust/cert/addAction`), OPNsense kennt aber nur
  `/trust/cert/add`, `set`, `del` bzw. `/acmeclient/…/add`, `update`, `del` (404).
  Die Mocks hatten denselben Tippfehler. Ein neuer Test prüft den Client-Quelltext
  gegen dieses Muster.
- **OpenVPN-Deploy scheiterte immer:** Die Firewall verlangt `vpnid` und vergibt
  es nicht selbst. OPNexus wählt jetzt die nächste freie. Außerdem erwarten
  `cert`/`ca` (OpenVPN) und `caref` (Zertifikat signieren) die **refid** der
  Trust-Store-Einträge, der Picker lieferte die Zeilen-UUID. Die Listen
  `/hosts/{id}/certificates` und `/cas` liefern jetzt `refid`; im
  Zertifikatsformular gibt es ein CA-Dropdown statt eines Freitextfelds.
- **WireGuard meldete „Erfolg“ ohne laufenden Tunnel:** Ist der globale Dienst
  (VPN › WireGuard › Allgemein) aus, entsteht trotz geschriebener Konfiguration
  kein Interface. Der Deploy schaltet den Dienst jetzt ein.
- **Dienststeuerung:** Das Backend prüfte weder, ob der Dienst existiert, noch ob
  er gesperrt ist (pf, webgui, routing …). Beides war nur in der UI gesperrt;
  unbekannte Namen meldete die Firewall trotzdem als „ok“. Jetzt 404
  `SERVICE_NOT_FOUND` bzw. 409 `SERVICE_LOCKED`.
- **Fehlertexte der Firewall unleserlich:** Die Redaktion maskierte jede
  Validierungsmeldung, deren Feldname `cert`, `crt` oder `auth` enthält
  („instance.cert: [redacted]“). In `validations` lösen diese drei Namen die
  Maskierung nicht mehr aus; echte Geheimnisfelder bleiben maskiert. Das
  Löschen eines benutzten Zertifikats nennt jetzt den Grund der Firewall
  („Item in use by OpenVPN …“) statt eines allgemeinen Fehlers.
- **Drift-Alarme flackerten beim Neustart eines Cluster-Mitglieds:** Mit nur
  einem erreichbaren Host gab es nichts zu vergleichen, offene Regel-/NAT-Drift-
  und Zertifikatsprobleme wurden „gelöst“ und danach neu geöffnet (je ein
  Meldungspaar pro Problem). Offene Probleme bleiben jetzt unverändert, solange
  sie nicht beurteilbar sind.
- **IPsec lief nach dem Deploy nicht:** Der globale IPsec-Schalter war aus, die
  Verbindungen wurden gespeichert, `reconfigure` antwortete „ok“, OPNexus meldete
  „Erfolg“ (gleiche Klasse wie bei WireGuard). Der Deploy schaltet ihn jetzt ein;
  zwischen zwei Test-FWs steht der Tunnel (Phase 1 verbunden).
- **Löschen scheiterte ohne Grund:** Wenn die Firewall ein Löschen ablehnt (Alias
  noch in einer Regel, Zertifikat in Benutzung), nennt die Meldung jetzt den Grund
  der Firewall (`UPSTREAM_REJECTED`) statt „Anfrage fehlgeschlagen“.
- **Kaputte Eingaben:** Ein NUL-Zeichen in einem Textfeld ergab einen 500er samt
  abgebrochener Verbindung, ebenso ein langes oder NUL-haltiges Pfadsegment (der
  Audit-Eintrag übernahm es ungeprüft in `VARCHAR(36)`). Jetzt 422 bzw. 404/422;
  ein Fuzz-Lauf über alle 188 Routen findet keine 5xx mehr.
- **`opnexus rollback` landete auf der falschen Version:** Zurückgesetzt wurde auf
  die vom Backend gemeldete Programmversion statt auf den vorher eingestellten
  Image-Tag. Bei Release-Candidates (rc1-Images melden schon `1.11.0`) führte das
  auf das neuere Release. Jetzt wird der vorherige exakte Tag wiederhergestellt.
- **Handy-Ansicht (375px) zoomte aus:** Die ausgeblendete Überschrift der
  Aktionsspalte (`sr-only`, absolut positioniert) lag außerhalb der scrollbaren
  Tabellenkarte und machte die Seite bis zu doppelt so breit (Hosts, Benutzer,
  Host-Details). Scroll-Container sind jetzt der Bezugsrahmen.
- **Überschriften-Reihenfolge:** Kartentitel in den Listen (OpenVPN, IPsec,
  WireGuard, NAT) sind `h2` statt `h3`, sichtbar erst mit Daten; axe meldet auf
  allen Seiten, hell und dunkel, nichts mehr.

- **CARP-Wartungsfenster mit Auto-Revert:** Nach dem automatischen Zurückschalten
  blieb die Aktion „CARP-Übergabe“ (`carp_enter`) offen. Sie ließ sich nicht mehr
  bestätigen (der Host ist ja nicht mehr im Wartungsmodus) und blockierte alle
  Deploys und Updates im Cluster (`OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY`), bis
  jemand sie von Hand abbrach. Der Auto-Revert schließt die Aktion jetzt selbst
  (Status „abgebrochen“, Audit-Eintrag). Schlägt das Zurückschalten fehl, bleibt
  sie bewusst offen. Gefunden beim Live-Test gegen zwei OPNsense-26.7-Firewalls.
- **Update Center, Protokoll-Fenster:** Nach einem Update mit Neustart ist das
  Protokoll der Firewall leer; angezeigt wurde dann nur das Wort „error“, obwohl
  das Update erfolgreich war. Jetzt steht dort ein erklärender Hinweis.

## [1.11.0] "Merlin" — 2026-10-07

Sicherheitsüberprüfung vom 2026-10-07, umgesetzte Korrekturen.
**Verhaltensänderungen**, die beim Update auffallen können:

- **Backup-Rohdownload nur für Admins**. Nur-Lese-Konten sehen weiter die
  Liste der Snapshots, bekommen die `config.xml` (enthält Passwort-Hashes, VPN-Schlüssel)
  aber nicht mehr; jeder Versuch steht im Audit-Verlauf (neuer Status „abgelehnt“).
- **Passwortwechsel/-reset beendet alle Sitzungen** des Kontos; ebenso
  2FA-Reset durch einen Admin. 2FA aktivieren/deaktivieren beendet die *anderen* Sitzungen.
- **SMTP über SSL/STARTTLS prüft Zertifikat und Hostname**. Mailserver mit
  privater CA: `SMTP_CA_FILE` setzen. SMTP-Anmeldung ohne Verschlüsselung ist gesperrt
  (`ALLOW_INSECURE_SMTP_AUTH=true` hebt das bewusst auf).
- **Firewalls nur noch per `https://`** — beim Anlegen und bei jeder Anfrage;
  ein vorhandener `http://`-Host zeigt „offline“, statt Zugangsdaten im Klartext zu senden
  (`ALLOW_INSECURE_FIREWALL_URLS=true` nur für Labor-Setups).
- **VPN-Push (IPsec/OpenVPN/WireGuard) verlangt das Vorschau-Token** und das
  Token ändert sich, sobald nur das Geheimnis (PSK/Schlüssel) rotiert wurde. Die Vorschau
  zeigt „unverändert“ jetzt korrekt, statt jeden Tunnel dauerhaft als geändert.
- **Host löschen** ist auch bei VPN-, Zertifikats- und ACME-Objekten auf der Firewall
  gesperrt, bis diese entfernt sind; Schlüsseldateien nie bereitgestellter
  Entwürfe werden mit entfernt.
- Benachrichtigungs-Geheimnisse liegen jetzt im Volume `notification_secrets`
 . Ohne lesbares Signatur-/SMTP-Geheimnis wird **nichts** mehr gesendet
  (vorher: unsigniert/ohne Login). Wer Geheimnisse gesetzt hat, muss sie nach dem
  Update einmal neu eingeben, falls der Container zwischenzeitlich ersetzt wurde.

Weitere Korrekturen:

- Oberfläche: Der „Bestätigen“-Button steht jetzt am Ende der Deploy-Ergebnis-Zeile statt
  in der Aktionszeile (Regeln, Aliase, Port-Forwards, 1:1-NAT, Outbound-NAT,
  Hierarchie-Regeln); die Aktionszeile springt nicht mehr, wenn ein Deployment offen wird.

- **Deployments hinterlassen vor dem ersten Firewall-Aufruf eine dauerhafte Spur**
  (gemeinsamer Ablauf `deploy_flow.py` für Regeln, Aliase, Port-Forwards, 1:1-NAT,
  Outbound-NAT und Hierarchie-Regeln): Bei Absturz, verlorener Antwort oder Timeout bleibt
  die Rollback-Frist erhalten und der Sweeper macht die Änderung rückgängig. Wo die Firewall
  eine neue Regel möglicherweise angelegt hat, ohne dass eine UUID bekannt ist, steht der
  Eintrag auf „Rollback fehlgeschlagen“ mit dem Hinweis „Ausgang unklar“ (blockiert
  erneutes Deployen, löst die Benachrichtigung aus); „Rollback wiederholen“ entfernt ihn.
  Von der Firewall beantwortete Ablehnungen und Verbindungsfehler bleiben einfache Fehler.
- TOTP- und Recovery-Codes sind auch bei gleichzeitigen Anfragen genau einmal
  verwendbar (Zeilensperre).
- Login-Sperre: begrenzter Speicher, Argon2 läuft außerhalb des Event-Loops mit
  Parallelitätsgrenze, 2FA-Einrichtung/-Aktivierung/-Deaktivierung und Passwortwechsel
  haben ein Versuchslimit; offene 2FA-Einrichtung läuft nach 15 Minuten ab; Proxy
  begrenzt API-Anfragen auf 2 MB.
- Fehlermeldungen der Firewall werden vor Speicherung/Anzeige von Geheimnissen
  bereinigt und gekürzt; Validierungsfehler (422) geben Eingaben nicht mehr
  zurück; Webhook-URLs (oft mit Token) sieht ein Nur-Lese-Konto nur noch als
  Host.
- Audit: MFA/Passwort, VPN, Zertifikate/ACME, Benachrichtigungen und Backup-Exporte
  werden aufgezeichnet, ebenso abgelehnte Schreibversuche von Nur-Lese-Konten.
- Same-Origin-Prüfung berücksichtigt das Schema bei `COOKIE_SECURE=true`;
  Warnung beim Start, wenn `FRONTEND_ORIGIN` https ist, das Cookie aber nicht `Secure`
 . Geheimnisdateien werden atomar mit Modus 0600 angelegt.
- Frontend-Abhängigkeiten (`sharp`, `source-map-js`, `brace-expansion`) aktualisiert.
  Offen: `braces`/`postcss-selector-parser` nur in Build-Werkzeugen (Tailwind 3 /
  ESLint), nicht im Laufzeit-Image; für `braces` gibt es keine gepatchte Version.

## [1.10.1] "Lanner" — 2026-10-06

PATCH-Release (Bugfixes, Dokumentation, Lizenz/Repo-Umstellung) nach dem ersten Live-Test
gegen frische OPNsense-26.7-Firewalls; löst die Release Candidates
`1.10.0-rc1`/`-rc2` ab.

- **Fehlerbehebung aus dem ersten Live-Test mit OPNsense 26.7:**
  - Beschädigte HTTP-Antworten einer Firewall (bekannter kTLS-Fehler in
    OPNsense 26.x) werden als solche gemeldet, mit dem Workaround
    `kern.ipc.tls.enable=0` im Log (vorher nur „Verbindung fehlgeschlagen“).
  - Die Log-Ingest-Warnung nennt den echten Grund statt pauschal „nicht
    erreichbar?“ – die Firewall war in diesem Fall erreichbar.
  - `BACKEND_PORT`/`FRONTEND_PORT` in der `.env`, damit eine zweite (Test-)Instanz
    auf demselben Rechner ohne Änderung am Compose-File läuft.
  - Neues Handbuch-Kapitel „Fehlerbehebung“ (kTLS, zweite Instanz,
    `OUTBOUND_MODE_BLOCKS_PUSH`, Erkennungstakt der CARP-Historie) und zwei
    Regressionstests.
- **Datenbank-Namen:** Standard für Datenbank und Benutzer ist jetzt `opnexus`
  (`POSTGRES_DB`/`POSTGRES_USER` in der `.env`, auch von Backup-Dienst,
  `opnexus`-Kommando und CI gelesen). Ältere Installationen tragen ihre
  bisherigen Namen in der `.env` ein (Handbuch, „Datenbank-Namen“). Alte
  Projektnamen sind aus Quelltext, Handbuch und Changelog entfernt.
- **Lizenzwechsel zur PolyForm Shield License 1.0.0** (siehe Handbuch, „Lizenz“):
  Download, Quellcode-Einsicht und eigener Einsatz bleiben kostenlos, der
  Weiterverkauf und konkurrierende Produkte durch Dritte sind ausgeschlossen.
  Bereits unter AGPL-3.0 veröffentlichte Stände bleiben unter der AGPL.
- Website: „Open Source“-Aussagen entfernt, Texte zur Lizenz angepasst.
- **Öffentliches Repo** `git.opnexus.dev/opnexus/opnexus`: pro Release ein sauberer
  Snapshot-Commit (`scripts/publish_public.sh`), Images in der Registry derselben
  Gitea (`scripts/build_release_images.sh`).
- **Neue kurze `README.md`** (Englisch) und `README.de.md`; die ausführliche
  Dokumentation ist jetzt das **Handbuch** `docs/HANDBUCH.md`. Dazu `SECURITY.md`.
- Update-Feed liegt unter `website/latest.json` (ausgeliefert als
  `https://updates.opnexus.dev/latest.json`); Website-Auslieferung über
  Cloudflare Pages (`website/_headers`).

## [1.10.0] "Lanner" — 2026-10-05

Update-Fähigkeit, Teil 2: Release-Images (siehe Handbuch „Release-Images & CI“):

- **CI-Workflows** (`.github/workflows/`): Tests bei Push/PR; bei einem Tag
  `vX.Y.Z` baut der Release-Workflow Multi-Arch-Images (amd64/arm64) für
  Backend, Frontend und Proxy und pusht sie. Die Registry ist reine
  Repository-Konfiguration (GitHub oder Forgejo).
- **`docker-compose.yml`:** jeder Dienst hat `build:` und `image:`
  (`OPNEXUS_IMAGE_REPO`/`OPNEXUS_VERSION`, Image-Namen `opnexus-backend`/`-frontend`/`-proxy`); Update aus Release-Images ist
  `docker compose pull && docker compose up -d --no-build`.
- **Proxy-Image** mit eingebackener Caddyfile statt Bind-Mount.
- `scripts/check_version.sh` prüft Tag, Versionsdateien und CHANGELOG.

Update-Fähigkeit, Teil 3: Update-Werkzeug (siehe Handbuch „Update und Rollback mit
`opnexus`“):

- **`scripts/opnexus`** mit `status`, `update`, `rollback`, `backup`: Pull vor
  dem Eingriff, Warten auf „gesund“, automatisches Zurückrollen, Rollback
  schließt die Datenbank-Wiederherstellung aus dem Pre-Upgrade-Backup ein.
- **Behoben — Pre-Upgrade-Backup war nicht zurückspielbar:** das Backend-Image
  hatte `pg_dump` 17 (Debian 13) gegen einen Postgres-16-Server, solche Dumps
  lassen sich dort nicht einspielen. Das Image installiert jetzt den Client 16
  (`backend/scripts/install_pg_client.sh`); der Start bricht vor der Migration ab,
  wenn Client- und Server-Hauptversion nicht übereinstimmen. Ein neuer Test
  spielt das Backup tatsächlich zurück.
- `PROXY_HTTPS_PORT` und `PROXY_HTTP_PORT` machen die Proxy-Ports konfigurierbar.
- **Compose getrennt:** `docker-compose.yml` nur mit Images (= Release-Compose),
  `docker-compose.override.yml` mit den Build-Kontexten für den Repo-Checkout.
- **`scripts/make_release_bundle.sh`** erzeugt ein Release-Bundle (Compose mit
  eingebackener Registry/Version, `.env.example`, `opnexus`, Anleitung).
- ESLint ignoriert die generierte `next-env.d.ts`.

Update-Fähigkeit, Teil 4: Hinweis auf neue Versionen:

- **„Neue Version verfügbar“-Banner** für Administratoren. Quelle ist ein
  Release-Feed im Format von GitHub/Forgejo `releases/latest`
  (`UPDATE_CHECK_URL`); ohne URL ist die Funktion aus und OPNexus macht keine
  ausgehende Anfrage. Neuer Endpunkt `GET /api/system/version-check`
  (Ergebnis 12 Stunden gecacht, Fehler werden leise abgefangen und nicht
  sofort wiederholt, Vorabversionen werden nie angeboten, nur http(s)-Links
  werden weitergegeben). Pro Version wegklickbar. Aktualisiert wird nie
  automatisch, sondern mit `opnexus update`.

## [1.9.0] "Kite" — 2026-10-04

Update-Fähigkeit, Teil 1: Schema-Migrationen (siehe Handbuch „Schema-Migrationen &
Upgrade“):

- **Alembic ersetzt `schema_patches.py`.** Das Schema wird versioniert
  (`backend/migrations/`); `app/migrate.py` migriert beim Start unter einem
  Advisory-Lock und in einer Transaktion. Frische Installationen bauen das
  Schema aus der Baseline `0001` auf, Installationen bis 1.8.x werden einmalig
  überbrückt und gestempelt (`0002` gleicht dabei fehlende Server-Defaults und
  einen fehlenden Index an).
- **Automatisches Backup vor jeder Migration:** `pg_dump` nach
  `/backups/pre-upgrade-…dump`; schlägt es fehl, wird nicht migriert.
- Eine Datenbank, die von einer neueren Version migriert wurde, wird nicht mehr
  stillschweigend weiterbenutzt — der Start bricht mit klarer Meldung ab.
- `app/schema_patches.py` ist jetzt `app/legacy_schema_patches.py`
  (eingefroren, nur noch die Brücke).
- Neue Tests (`tests/test_migrations.py`): Frisch-Aufbau gleicht den Modellen,
  Altinstallation behält ihre Daten, Backup-Pflicht, parallele Starts.
- Server-Defaults, die bisher nur auf gepatchten Installationen existierten,
  stehen jetzt auch in den Modellen.

## [1.8.1] "Harris" — 2026-10-04

- **Laufende Aktionen sind sichtbar:** Während ein Push, Speichern oder eine
  andere Aktion läuft, zeigt der Button jetzt einen drehenden Spinner vor dem
  Text („Push läuft…“) statt nur den Text zu wechseln (neue Prop `loading` an
  `Button`, gesetzt in allen Review-Dialogen, Formularen und Bestätigungen).
  Lade-Hinweise („Wird geladen…“) nutzen die neue Komponente
  `components/ui/Loading.tsx` mit Spinner. Bei „Bewegung reduzieren“ im
  Betriebssystem bleibt der Spinner stehen.

## [1.8.0] "Harris" — 2026-10-04

Barrierefreiheit (siehe Handbuch „Barrierefreiheit“):

- **Kontrast:** Die Grautöne für Nebentext (`slate-400`/`slate-500`) erfüllen
  im Hellmodus jetzt WCAG AA (4,5:1); Links in `sky-700` statt `sky-600`;
  im Dunkelmodus war der aktive Menüpunkt hell auf hell (Kontrast 1,99) und
  ist behoben.
- **Tastatur:** sichtbarer Fokusring für alle Elemente, „Zum Inhalt springen“-
  Link, `aria-current` im Menü, Bereichsnavigation als eigene Landmarke,
  scrollbare Tabellenbereiche per Tab erreichbar.
- **Screenreader:** sprechende Seitentitel pro Seite („Regeln · OPNexus“),
  genau eine `h1` je Seite (Login und Über-Seite hatten keine),
  korrekte Überschriftenreihenfolge in Regeln, Aliasen und Logs, Icons nur
  dekorativ, leere Tabellenköpfe tragen „Aktionen“, Host-Status wird
  jetzt übersetzt statt fest deutsch.
- Neues Prüfskript `scripts/verify_a11y.mjs` (axe-core, alle Seiten, Hell/
  Dunkel/Mobil): 0 Verstöße.

## [1.7.0] "Goshawk" — 2026-10-04

Sichere Übertragung (siehe Handbuch „Sichere Übertragung“):

- **HTTPS-Proxy (Caddy)** mit interner CA: Zertifikate auch für reine IPs,
  Zugriff per IP und Namen ohne DNS, CA-Download unter `/opnexus-ca.crt`.
  Backend/Frontend nur noch auf `127.0.0.1`; API same-origin.
- **Zertifikats-Pinning pro Firewall** (Hosts → Bearbeiten, Fingerprint-
  Bestätigung); `verify_tls=false` ist nicht mehr nötig. Neue Spalte
  `opnsense_hosts.tls_ca_pem`, Endpunkt `POST /api/hosts/tls-probe`.
- **Zwei-Faktor-Anmeldung (TOTP)** optional pro Benutzer mit
  Wiederherstellungscodes, Replay-Schutz, Admin-Reset und Notfall-CLI
  `python -m app.reset_2fa`. Neue Spalten `admin_users.totp_*`.
- **Origin-Prüfung** gegen CSRF, **Sicherheits-Header** (HSTS, CSP, …),
  `FRONTEND_ORIGIN` akzeptiert mehrere Ursprünge, API-Antworten `no-store`.
- Login-Screen fragt bei aktivem 2FA den Code ab; Hosts zeigen ein Schild für
  den TLS-Status.
- Abhängigkeiten: PostCSS-Lücken per `overrides` behoben (`npm audit`: 0),
  `pip-audit`: keine bekannten Lücken; neue Abhängigkeiten `cryptography`
  (Backend) und `qrcode` (Frontend).
- Tests laufen unabhängig von den Transport-Einstellungen in `.env`.
- Fehler behoben: Kehrte ein bereits gelöstes Problem zurück (z. B. „Rollback
  fehlgeschlagen“), scheiterte die Benachrichtigungsprüfung an der
  Unique-Constraint, und der Alarm ging verloren. Die Zeile wird jetzt
  wiederverwendet (`notification_dedup.py`).

## [1.6.0] "Peregrine" — 2026-10-04

Bedienbarkeit: Hinweise statt Textblöcke.

- Neue Tooltip-Komponente (`components/ui/Tooltip.tsx`): erscheint bei Hover,
  Tastaturfokus und Tippen, schließt mit Esc, wird nie von Karten oder
  Dialogen abgeschnitten und funktioniert auch auf deaktivierten Buttons.
- Update Center: Die großen Hinweis- und Sperrgrund-Kästen sind entfallen.
  Warum „Update vorbereiten“ gesperrt ist, steht jetzt im Tooltip des
  Buttons (mit Schloss-Symbol); Intro, Backup-Regel, Neustart- und
  CARP-Hinweise sind Tooltips bzw. kompakte Badges. Erfolgsmeldungen
  erscheinen als Toast. Die Bestätigungsdialoge (Hostname + Häkchen) bleiben
  unverändert, sind aber kürzer, fokussieren das Eingabefeld und sagen am
  deaktivierten Button, was noch fehlt.
- Dauerhafte Hinweisabsätze auf Audit, Einstellungen, Host-Wartung,
  Live-NAT, Review-Verläufen und in Formularen (Hierarchie, Private Key)
  sind zu Info-Tooltips geworden (`FieldGroup` hat dafür ein `hint`).
- Zeilenaktionen vereinheitlicht (Regeln, NAT, Aliase, VPN, Hosts, Benutzer):
  eine Hauptaktion („Prüfen & Push“), Bearbeiten als Outline-Button, Löschen
  dezent in Rot, Verlauf/Duplizieren als Icon mit Tooltip. Deploy-Ergebnisse
  stehen kompakt in einer Zeile.
- Seitenintros auf allen Seiten sind Info-Tooltips am Seitentitel; der
  Push-Hinweis (Bestätigungsfrist, automatischer Rollback) ist eine kurze
  Zeile mit Tooltip.
- Host-Detail: Live-Regeln und Live-Aliase sind einklappbar (mit Anzahl) und
  scrollen intern; die Seite ist von ~10.900 px auf ~2.300 px geschrumpft.
- Restore-Wizard: ein Schritt statt zwei, Warnung bleibt sichtbar, Übergabe
  nur nach Eingabe des Hostnamens.
- Dashboard-Aktivität zeigt lesbare Aktionsnamen („Update-Suche“ statt
  `check-updates`); große Zahlen in den Logs sind mit Tausendertrennung.
- Log-Erfassung: neues Größenlimit in GB (Einstellungen → Log-Erfassung,
  Standard 10 GB, 0 = unbegrenzt). Ist es erreicht, werden die ältesten
  Einträge gelöscht; die Einstellungen zeigen den belegten Speicher mit
  Balken. Neue Spalte `log_settings.max_size_gb` (per `schema_patches.py`).
  Beschriftungen klargestellt: „gespeichert“ (ganze Tabelle) in den
  Einstellungen, „Treffern“ (aktueller Filter) auf der Logs-Seite.
- UI-Korrekturen: Karten in Regel-/Alias-/NAT-Listen haben wieder Abstand
  (`space-y` wirkte nicht über `fieldset.contents`), `Input`/`Select`
  behalten ihre Standardstyles auch mit eigener `className`, alle Buttons
  sind gleich hoch, Einstellungen mit klaren Feldabständen.
- Dark Mode jetzt in neutralem Anthrazit statt Navy-Blau (Skala zentral in
  `globals.css`); Info-/Neutral-Badges, Toasts und der Sekundär-Button sind
  entsättigt, der Dialog-Hintergrund ist ein dunkler Schleier.
- Login-Screen: animierter Netzwerk-Hintergrund (Knoten, Verbindungen,
  wandernde Datenpakete – blau = erlaubt, gelegentlich orange = blockiert),
  gestaffelte Eingangsanimation, Schütteln bei falschen Zugangsdaten,
  Ausblenden nach erfolgreichem Login. Respektiert `prefers-reduced-motion`
  (dann statisch) und pausiert bei verstecktem Tab.
- Dialoge halten den Tastaturfokus (Tab-Falle) und geben ihn beim Schließen
  zurück; Login-Felder haben Autocomplete-Attribute.

## [1.5.0] "Osprey" — 2026-09-19

Mehrsprachigkeit (Deutsch/Englisch) vollständig — siehe Handbuch,
"Mehrsprachigkeit (Deutsch/Englisch)":

- Alle Seiten und Komponenten der Oberfläche sind auf Katalogschlüssel
  umgestellt (vorher nur Login, Navigation, Dashboard, Hosts und ein Teil
  der Regeln); Datums-/Zeitformate folgen der gewählten Sprache.
- API-Fehler bleiben sprachneutral (`detail: {code, params}`): die letzten
  rohen `HTTPException`s in `services/` sowie die Middleware-Antworten
  (401 „nicht angemeldet“, 403 „Nur-Lese“) liefern jetzt ebenfalls Codes.
- Deutsche Fließtexte in Erfolgsantworten (Deploy-Vorschau-Warnungen,
  Wartungs-/Deploy-Meldungen, Revisionsnotizen, Validierungsfehler) werden im
  Client über `frontend/lib/i18n/serverMessages.ts` ins Englische übersetzt.
- Neu: `scripts/check_i18n.py` prüft Katalog-Parität, Platzhalter,
  `ErrorCode`-Abdeckung und referenzierte Schlüssel.
- `tsconfig.json`: `target` auf ES2018 (nur Typprüfung, `noEmit`) wegen
  benannter Regex-Gruppen.

378 Backend-Tests grün, `tsc --noEmit`/`next build` sauber.
- **Eigene Rollen: Menü, Schaltflächen und Meldungen passen zur Rolle.** Das Menü behielt nach einem Wechsel des Kontos die Seiten des vorherigen Kontos, bis die Seite neu geladen wurde (bis zu einer Minute); eine eingeschränkte Rolle sah kurz alle Gruppen. Es wird jetzt bei jeder An- und Abmeldung neu abgefragt. Das Menü blendet eine Gruppe aus, wenn keine ihrer Seiten gelesen werden darf, und auch Dashboard und Management-Tunnel, wenn das passende Leserecht fehlt; entschieden wird weiter auf dem Server, ein direkter Link öffnet die Seite mit ihrer Meldung. Die Schaltflächen Neu, Übernehmen und Bearbeiten auf Regeln, Aliasen, Gruppen, NAT, Hierarchie, VPN, Zertifikaten und den Netzwerkseiten sind für eine Rolle ohne das passende Schreibrecht ausgegraut (vorher waren sie für jede Rolle frei, die irgendwo anders etwas ändern darf, und wurden erst danach abgelehnt). Die Ablehnung nennt jetzt in Worten, was fehlt, wie im Rollen-Editor: „Ihre Rolle enthält dieses Recht nicht: „Regeln, Aliase, NAT und die Regel-Analyse sehen“.“ statt des rohen Schlüssels. Das Dashboard fragt Compliance, Benachrichtigungen, Firmware-Stand und die Versionsprüfung nicht mehr ab, wenn die Rolle sie nicht lesen darf (keine stillen 403), und lässt die Karten weg, die sie bräuchten.

## [1.4.0] "Merlin" — 2026-09-17

Lizenz und dritte Härtungsrunde:

- **AGPL-3.0** als Projektlizenz festgelegt — komplett kostenlos nutzbar,
  Netzwerk-Klausel verhindert unveränderten/leicht angepassten Weiterverkauf
  als proprietären Hosted-Dienst (siehe Handbuch, "Lizenz").
- `/docs`, `/redoc`, `/openapi.json` erfordern jetzt eine Anmeldung statt
  öffentlich erreichbar zu sein.
- Login-Sperrschutz kann jetzt optional (`TRUST_PROXY_HEADERS`) die echte
  Client-IP aus `X-Forwarded-For` lesen, für den Betrieb hinter einem
  Reverse-Proxy — standardmäßig aus, nur mit explizitem Vertrauen in den
  Proxy zu aktivieren.

378 Backend-Tests grün.

## [1.3.0] "Kestrel" — 2026-09-17

Zweite Härtungsrunde, ausgelöst durch das Live-Rollout von 1.2.0 selbst
(siehe Handbuch, "Zweite Härtungsrunde"):

- Keine rohen OPNsense-Fehlertexte mehr in 502-Antworten (Info-Leckage
  an `read_only`-Nutzer).
- Healthchecks für Backend/Frontend ergänzt; dabei einen echten Next.js-
  Bindungs-Bug gefunden und behoben (`HOSTNAME=0.0.0.0`).
- Nächtliches Backup der eigenen OPNexus-Datenbank (neuer
  `postgres-backup`-Service), plus Fix für zu kleines Postgres-`/dev/shm`.
- Log-Erfassungs-Einstellungen (Intervall/Aufbewahrung) erstmals über
  UI/API sicht- und editierbar; Default-Aufbewahrung 30→7 Tage.
- Realer Disk-Vorfall behoben: `firewall_log_entries` war bei den zwei
  echten Firewalls in 9 Tagen auf ~9,7GB angewachsen, hat zusammen mit
  Rebuilds zweimal kurz die Disk gefüllt — bereinigt, keine Datenverluste.

375 Backend-Tests grün, `tsc --noEmit`/`next build` sauber.

## [1.2.0] "Harrier" — 2026-09-17

Sicherheits- und Stabilitäts-Härtung vor dem geplanten öffentlichen
Release, aus einem vollständigen Audit (siehe Handbuch, "Sicherheits- und
Stabilitäts-Härtung vor dem öffentlichen Release"):

- CORS-Default auf `localhost`/`127.0.0.1` verengt, neue `FRONTEND_ORIGIN`-
  Variable für alle anderen Deployments.
- `POSTGRES_PASSWORD` ohne unsicheren Fallback — muss explizit gesetzt sein.
- Ports standardmäßig nur auf `127.0.0.1`, steuerbar über neue
  `BIND_ADDRESS`-Variable statt manuellem Editieren von
  `docker-compose.yml`.
- TLS-/Reverse-Proxy-Betrieb dokumentiert (Caddy-Beispiel).
- Backend-Logging aktiviert (war zuvor komplett stumm) + Log-Rotation für
  alle Container.
- Neuer automatischer Schema-Patch-Mechanismus (`app/schema_patches.py`)
  ersetzt die bisherigen manuellen `ALTER TABLE`-Schritte bei jedem Start.
- Reproduzierbare Builds: Frontend-Lockfile committet (`npm ci`),
  Backend-Abhängigkeiten exakt gepinnt.

Live auf der Produktivinstanz ausgerollt und verifiziert, 371 Backend-Tests
grün.

## [1.1.0] "Goshawk" — 2026-09-17

Vier funktionale Lücken gegenüber DynFi Manager geschlossen (dem einzigen
echten Software-Wettbewerber in der Nische zentrales OPNsense-Fleet-
Management) — Multi-Tenancy/MSP-Betrieb bewusst ausgeklammert, Zielgruppe
bleiben Privatleute/kleine Unternehmen mit eigener Firewall:

- **Direct-View-Link**: Ein-Klick-Button öffnet die native OPNsense-GUI
  eines Hosts in einem neuen Tab.
- **Generische Dienst-Steuerung**: Beliebigen von OPNsense gemeldeten
  Dienst direkt aus OPNexus starten/stoppen/neustarten.
- **Resource-Monitoring**: Kompakte 24h-Zeitverlaufs-Charts für CPU-Last,
  Speicher- und Plattenbelegung je Host, eigene minimale
  Inline-SVG-Sparkline-Komponente, live gegen die reale Flotte im
  Hintergrund alle 60s abgetastet.
- **Geplante Wartung**: Neustart/Update/Major-Upgrade auf einen
  zukünftigen Zeitpunkt statt sofort legen (einmalig, kein Recurring).

14 neue Backend-Tests (371 gesamt grün). Siehe Handbuch, "Direct-View-Link,
Dienst-Steuerung, Resource-Monitoring, geplante Wartung".

## [1.0.0] "Falcon" — 2026-09-17

Erstes Release unter dem neuen Versionsschema — markiert den aktuellen,
bereits sehr ausgereiften Stand des Projekts (siehe Handbuch für die lange
Vorgeschichte des Projekts). Fasst
zwei zuvor unversionierte Arbeits-Batches zusammen, die mit diesem Release
erstmals committet wurden:

- **Fleet-Dashboard, neue UI-Bausteine, Konsistenz-Pass & Toast-Feedback**
  (`/dashboard` als neue Startseite; `Badge`/`Tabs`/`Table`/`EmptyState`/
  `Toast`-Primitives; CSS-Variablen-basierter Dark Mode für die
  Slate-Palette; Erfolgs-Toasts für praktisch alle schreibenden Aktionen
  inkl. aller Deploy-Push-Overlays). Siehe Handbuch, "Fleet-Dashboard, neue
  UI-Bausteine und Konsistenz-Pass".
- **CARP/HA vertieft**: Ereignis-Historie pro Cluster, Split-Brain-/
  Kein-Master-Alarm, NAT-Drift-Erkennung (Port Forward/1:1/Outbound),
  optionaler Auto-Revert-Timer für den CARP-Wartungsmodus. Siehe Handbuch,
  "CARP/HA vertiefen".
- **Versionierung & Update-System** (dieses Release selbst): Semantic
  Versioning mit Raubvogel-Codenamen, `CHANGELOG.md`, Versionsanzeige an
  vier Stellen in der App (Login, Footer, `/about`, Einstellungen),
  Backend-`FastAPI`-App trägt dieselbe Version. Kleiner Nebenfund dabei
  behoben: Login leitete nach erfolgreicher Anmeldung noch auf `/hosts`
  weiter statt auf die seit dem Dashboard-Release neue Startseite
  `/dashboard`.

357 Backend-Tests grün, `tsc --noEmit`/`next build` sauber. Details, offene
Punkte und Verifikationsstand: siehe docs/HANDBUCH.md.
