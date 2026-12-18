# Optionaler Updater-Dienst (Compose-Profil "updater"). Er enthält Docker-CLI
# und Compose, damit das Webinterface ein Update auslösen kann, ohne dass das
# Backend je den Docker-Socket sieht (siehe server.py und Handbuch).
# cosign wird aus dem Quelltext der festen Version mit Go 1.27.5 gebaut: die fertigen Programme von sigstore sind mit Go 1.27.3 gebaut und
# enthalten die Go-Lücken vom 10.12.2026 (CVE-2026-97044 ff.). Das Quelltext-Archiv ist per Prüfsumme festgelegt; go.sum sichert die Abhängigkeiten.
# Die Übersetzung läuft auf der Build-Plattform (Kreuzübersetzung), damit der arm64-Build nicht unter QEMU kompilieren muss.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS cosign-build
ARG COSIGN_VERSION=v3.1.7
ARG COSIGN_SRC_SHA256=e938433179f2aef9ae8a24cb26bdb06e75714d407795630e26122b9f97151b88
ARG TARGETOS
ARG TARGETARCH
RUN set -e; apk add --no-cache curl; \
    curl -fsSL -o /tmp/cosign.tgz "https://github.com/sigstore/cosign/archive/refs/tags/${COSIGN_VERSION}.tar.gz"; \
    echo "${COSIGN_SRC_SHA256}  /tmp/cosign.tgz" | sha256sum -c -; \
    mkdir /src && tar -xzf /tmp/cosign.tgz -C /src --strip-components=1; \
    cd /src && CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" go build -trimpath -ldflags "-s -w" -o /out/cosign ./cmd/cosign

FROM python:3.12-alpine

# openssl: Zertifikat des HA-Gate; iproute2/iputils (arping, ping): VIP und Nachbarn im Hilfscontainer des HA-Agenten (--network host).
# `apk upgrade` zuerst: das Basisimage hinkt den Sicherheitskorrekturen von Alpine oft ein paar Tage hinterher (krb5-libs).
RUN apk upgrade --no-cache && apk add --no-cache bash docker-cli docker-cli-compose openssl iproute2 iputils

# cosign prüft vor einem Update die Signatur der neuen Images (cosign.pub liegt im gemounteten
# Projektverzeichnis, siehe scripts/opnexus). Version und Prüfsumme des Quelltexts sind fest eingetragen (Stufe cosign-build oben).
ARG COSIGN_VERSION=v3.1.7
COPY --from=cosign-build /out/cosign /usr/local/bin/cosign

# Die Release-Fassung der Compose-Datei legt scripts/build_release_images.sh in den Build-Kontext; `opnexus update`
# übernimmt sie von hier (B18). Bei einem lokalen Build ohne sie bleibt /usr/share/opnexus leer. (Zwei Quellen, damit
# das Muster auch ohne Treffer gültig ist.)
COPY opnexus docker-compose.release.y[m]l /tmp/opx/
COPY server.py ha_agent.py ha_net.py ha_cli.py lang.py /app/
RUN install -m 0755 /tmp/opx/opnexus /usr/local/bin/opnexus \
    && mkdir -p /usr/share/opnexus \
    && if [ -f /tmp/opx/docker-compose.release.yml ]; then install -m 0644 /tmp/opx/docker-compose.release.yml /usr/share/opnexus/docker-compose.yml; fi \
    && rm -rf /tmp/opx

WORKDIR /app
ENV PYTHONUNBUFFERED=1 OPNEXUS_DIR=/project UPDATER_STATE_DIR=/state

HEALTHCHECK --interval=10s --timeout=5s --retries=5 --start-period=5s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"

CMD ["python", "/app/server.py"]
