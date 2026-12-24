"""The words of a scheduled report e-mail (1.47, A-8) in English and German.

English is the source; the German table has the same keys (``tests/test_report_texts.py`` compares them). A placeholder is written as ``{name}``. There are no
plural forms: counts are shown as a label and a number ("Operations: 5"), so no sentence depends on a count.
"""

LANGUAGES = ("en", "de")

EN = {
    "title.changes": "Change report",
    "title.security": "Security report",
    "title.recertification": "Rule recertification",
    "title.baselines": "Baseline deviation",
    "subject": "OPNexus report: {title}",
    "scope.all": "All firewalls",
    "scope.group": "Device group: {name}",
    "period": "Period: {since} to {until} (UTC)",
    "asof": "As of: {when} (UTC)",
    "created": "Created by OPNexus {version} for the schedule “{name}”.",
    "planned": "Planned in OPNexus by {who}. Change or end it under Monitoring › Reports.",
    "attachment": "The attachment holds the complete table as CSV. “Print as PDF” is in OPNexus: open the report page and print it.",
    "truncated": "The table shows the first {shown} of {total} rows; the attachment holds all of them.",
    "truncated_source": "The report was cut at the maximum number of operations; narrow it down in the web interface.",
    "empty": "Nothing to report.",
    "count.operations": "Operations",
    "count.firewalls": "Firewalls",
    "count.rules": "Rules",
    "count.review_due": "Review due",
    "count.review_overdue": "Review overdue",
    "count.expiring": "Expiring",
    "count.expired": "Expired",
    "count.deviating": "Deviating",
    "count.clean": "Without deviation",
    "count.no_baseline": "Without baseline",
    "count.cannot_judge": "Cannot be judged",
    "cell.none": "—",
    "col.time": "Time (UTC)", "col.account": "Account", "col.type": "Type", "col.action": "Action", "col.object": "Object", "col.firewalls": "Firewalls",
    "col.result": "Result", "col.comment": "Comment",
    "col.firewall": "Firewall", "col.score": "Score", "col.grade": "Grade", "col.critical": "Critical", "col.high": "High", "col.medium": "Medium", "col.low": "Low",
    "col.checked": "Checked (UTC)",
    "col.rule": "Rule", "col.interface": "Interface", "col.owner": "Owner", "col.ticket": "Ticket", "col.review_on": "Review due", "col.reviewed": "Last reviewed (UTC)",
    "col.expires": "Expires (UTC)", "col.expiry_state": "Expiry",
    "col.state": "State", "col.level": "Level", "col.areas": "Deviating areas", "col.compared": "Compared (UTC)", "col.approved_by": "Baseline approved by",
    "col.approved_at": "Baseline approved (UTC)",
    "state.clean": "No deviation", "state.drift": "Deviates", "state.no_baseline": "No baseline", "state.no_backup": "No backup", "state.stale": "Backup too old",
    "state.baseline_integrity": "Baseline file damaged", "state.error": "Cannot be compared", "state.disabled": "Switched off", "state.pending": "Not compared yet",
    "level.high": "high", "level.medium": "medium", "level.low": "low",
    "expiry.none": "—", "expiry.pending": "Planned", "expiry.done": "Done", "expiry.failed": "Failed", "expiry.skipped": "Skipped", "expiry.running": "Running",
    "review.overdue": "overdue", "review.due": "due",
}

TEXT_DE = {
    "title.changes": "Änderungsbericht",
    "title.security": "Sicherheitsbericht",
    "title.recertification": "Rezertifizierung der Regeln",
    "title.baselines": "Abweichung von der Basislinie",
    "subject": "OPNexus-Bericht: {title}",
    "scope.all": "Alle Firewalls",
    "scope.group": "Gerätegruppe: {name}",
    "period": "Zeitraum: {since} bis {until} (UTC)",
    "asof": "Stand: {when} (UTC)",
    "created": "Erstellt von OPNexus {version} für den Zeitplan „{name}“.",
    "planned": "In OPNexus von {who} geplant. Ändern oder beenden unter Monitoring › Berichte.",
    "attachment": "Der Anhang enthält die vollständige Tabelle als CSV. „Als PDF drucken“ gibt es in OPNexus: die Berichtsseite öffnen und drucken.",
    "truncated": "Die Tabelle zeigt die ersten {shown} von {total} Zeilen; der Anhang enthält alle.",
    "truncated_source": "Der Bericht wurde bei der H\u00f6chstzahl an Vorg\u00e4ngen abgeschnitten; im Webinterface weiter eingrenzen.",
    "empty": "Nichts zu berichten.",
    "count.operations": "Vorgänge",
    "count.firewalls": "Firewalls",
    "count.rules": "Regeln",
    "count.review_due": "Prüfung fällig",
    "count.review_overdue": "Prüfung überfällig",
    "count.expiring": "Laufen bald ab",
    "count.expired": "Abgelaufen",
    "count.deviating": "Mit Abweichung",
    "count.clean": "Ohne Abweichung",
    "count.no_baseline": "Ohne Basislinie",
    "count.cannot_judge": "Nicht beurteilbar",
    "cell.none": "—",
    "col.time": "Zeit (UTC)", "col.account": "Konto", "col.type": "Art", "col.action": "Aktion", "col.object": "Objekt", "col.firewalls": "Firewalls",
    "col.result": "Ergebnis", "col.comment": "Kommentar",
    "col.firewall": "Firewall", "col.score": "Punkte", "col.grade": "Note", "col.critical": "Kritisch", "col.high": "Hoch", "col.medium": "Mittel", "col.low": "Niedrig",
    "col.checked": "Geprüft (UTC)",
    "col.rule": "Regel", "col.interface": "Schnittstelle", "col.owner": "Besitzer", "col.ticket": "Ticket", "col.review_on": "Prüfung fällig", "col.reviewed": "Zuletzt geprüft (UTC)",
    "col.expires": "Läuft ab (UTC)", "col.expiry_state": "Ablauf",
    "col.state": "Zustand", "col.level": "Stufe", "col.areas": "Abweichende Bereiche", "col.compared": "Verglichen (UTC)", "col.approved_by": "Basislinie freigegeben von",
    "col.approved_at": "Basislinie freigegeben (UTC)",
    "state.clean": "Keine Abweichung", "state.drift": "Weicht ab", "state.no_baseline": "Keine Basislinie", "state.no_backup": "Keine Sicherung", "state.stale": "Sicherung zu alt",
    "state.baseline_integrity": "Basislinien-Datei beschädigt", "state.error": "Nicht vergleichbar", "state.disabled": "Ausgeschaltet", "state.pending": "Noch nicht verglichen",
    "level.high": "hoch", "level.medium": "mittel", "level.low": "niedrig",
    "expiry.none": "—", "expiry.pending": "Geplant", "expiry.done": "Erledigt", "expiry.failed": "Fehlgeschlagen", "expiry.skipped": "Übersprungen", "expiry.running": "Läuft",
    "review.overdue": "überfällig", "review.due": "fällig",
}


def tr(key: str, language: str, **params) -> str:
    """The text of ``key``; an unknown language is English, an unknown key is the key itself (visible, never an exception in the middle of a send)."""
    table = TEXT_DE if language == "de" else EN
    text = table.get(key, EN.get(key, key))
    return text.format(**params) if params else text
