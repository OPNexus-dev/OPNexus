# Caddy mit eingebackener Caddyfile, damit ein Release-Image ohne
# Repo-Checkout lauffähig ist (nur docker-compose.yml + .env nötig).
FROM caddy:2-alpine
# openssl: das Webzertifikat für alle Adressen (docker-entrypoint.sh)
# `apk upgrade` zuerst: das Basisimage hinkt den Sicherheitskorrekturen von Alpine oft ein paar Tage hinterher.
RUN apk upgrade --no-cache && apk add --no-cache openssl
COPY Caddyfile /etc/caddy/Caddyfile
# Konfiguration des HA-Gate (Dienst `ha-gate` in docker-compose.ha.yml, startet dieses Image mit dieser Datei).
COPY Caddyfile.ha-gate /etc/caddy/Caddyfile.ha-gate
# Glättet Kommas in OPNEXUS_SITES/OPNEXUS_GUI_SITES, bevor Caddy startet (B20); `docker run IMAGE caddy validate ...` läuft ebenso darüber.
COPY docker-entrypoint.sh /usr/local/bin/opnexus-proxy-entrypoint
ENTRYPOINT ["/usr/local/bin/opnexus-proxy-entrypoint"]
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
