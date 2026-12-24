FROM python:3.12-slim

WORKDIR /app

# pg_dump/pg_restore für das automatische Sicherheits-Backup vor Schema-
# Migrationen (app/migrate.py) — bewusst in der Hauptversion des Servers
# (siehe das Skript für das Warum).
COPY scripts/install_pg_client.sh /tmp/install_pg_client.sh
RUN /tmp/install_pg_client.sh 16 && rm /tmp/install_pg_client.sh

# curl und gnupg braucht nur das Skript oben (Schlüssel der Postgres-Quelle holen und prüfen); zur Laufzeit nutzt sie nichts.
# Sie bleiben sonst im Image und bringen rund 30 Befunde der Image-Scanner mit. Danach die Debian-Pakete auf den neuesten
# Stand bringen, weil das Basisimage den Sicherheitskorrekturen hinterherhinkt.
RUN apt-get update \
    && apt-get purge -y --auto-remove curl gnupg \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Management-Overlay (nur der wg-hub-Container nutzt das, siehe app/overlay_hub.py).
# git und openssh-client: der Git-Export der Sicherungen (app/services/git_export_service.py, 1.47) schreibt die bereinigte Konfiguration in ein
# Repository und schiebt es optional zu einem Remote (https oder ssh).
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-tools iproute2 iptables git openssh-client \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Unprivilegierter Benutzer. Der Container startet über scripts/start.sh noch als
# root, stellt die Datenvolumes um und gibt die Rechte dann ab (Begründung dort).
# wg-hub und gui-gateway überschreiben den Befehl und umgehen das Skript bewusst:
# der Hub braucht root für die WireGuard-Schnittstelle, das Gateway läuft per
# Compose als nobody.
RUN groupadd --system --gid 10001 opnexus \
    && useradd --system --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin opnexus \
    && chmod +x /app/scripts/start.sh

CMD ["/app/scripts/start.sh", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
