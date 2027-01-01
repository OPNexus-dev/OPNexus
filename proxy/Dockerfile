# Caddy mit eingebackener Caddyfile, damit ein Release-Image ohne
# Repo-Checkout lauffähig ist (nur docker-compose.yml + .env nötig).
# Caddy wird hier mit Go 1.27.5 und aktuellen Bibliotheken selbst gebaut (xcaddy, gleicher Quelltext wie das offizielle Image 2.11.9, keine Zusatzmodule):
# das offizielle Image ist mit Go 1.27.3 gebaut und enthält die Go-Lücken vom 10.12.2026 (CVE-2026-97044 ff.), x/net 0.64.0 und compress 1.20.3 liegen vor.
# Die Übersetzung läuft auf der Build-Plattform (Kreuzübersetzung), damit der arm64-Build nicht unter QEMU kompilieren muss.
FROM --platform=$BUILDPLATFORM caddy:2.11.9-builder-alpine AS caddy-build
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" xcaddy build v2.11.9 \
      --replace golang.org/x/net=golang.org/x/net@v0.64.0 \
      --replace github.com/klauspost/compress=github.com/klauspost/compress@v1.20.3 \
      --output /out/caddy

FROM caddy:2.11.9-alpine
COPY --from=caddy-build /out/caddy /usr/bin/caddy
# openssl: das Webzertifikat für alle Adressen (docker-entrypoint.sh)
# `apk upgrade` zuerst: das Basisimage hinkt den Sicherheitskorrekturen von Alpine oft ein paar Tage hinterher.
RUN apk upgrade --no-cache && apk add --no-cache openssl
COPY Caddyfile /etc/caddy/Caddyfile
# Konfiguration des HA-Gate (Dienst `ha-gate` in docker-compose.ha.yml, startet dieses Image mit dieser Datei).
COPY Caddyfile.ha-gate /etc/caddy/Caddyfile.ha-gate
# Page the proxy shows when the backend does not answer (handle_errors in the Caddyfile).
COPY errors /usr/share/opnexus/errors
# Glättet Kommas in OPNEXUS_SITES/OPNEXUS_GUI_SITES, bevor Caddy startet (B20); `docker run IMAGE caddy validate ...` läuft ebenso darüber.
COPY docker-entrypoint.sh /usr/local/bin/opnexus-proxy-entrypoint
ENTRYPOINT ["/usr/local/bin/opnexus-proxy-entrypoint"]
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
