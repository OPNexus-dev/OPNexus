# Optionaler Updater-Dienst (Compose-Profil "updater"). Er enthält Docker-CLI
# und Compose, damit das Webinterface ein Update auslösen kann, ohne dass das
# Backend je den Docker-Socket sieht (siehe server.py und Handbuch).
FROM python:3.12-alpine

# openssl: Zertifikat des HA-Gate; iproute2/iputils (arping, ping): VIP und Nachbarn im Hilfscontainer des HA-Agenten (--network host).
# `apk upgrade` zuerst: das Basisimage hinkt den Sicherheitskorrekturen von Alpine oft ein paar Tage hinterher (krb5-libs).
RUN apk upgrade --no-cache && apk add --no-cache bash docker-cli docker-cli-compose openssl iproute2 iputils

# cosign prüft vor einem Update die Signatur der neuen Images (cosign.pub liegt im gemounteten
# Projektverzeichnis, siehe scripts/opnexus). Version und Prüfsummen sind fest eingetragen.
ARG COSIGN_VERSION=v3.1.6
ARG TARGETARCH
RUN set -e; arch="${TARGETARCH:-amd64}"; \
    case "$arch" in \
      amd64) sha=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 ;; \
      arm64) sha=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334 ;; \
      *) echo "Architektur $arch nicht unterstützt" >&2; exit 1 ;; \
    esac; \
    python -c "import urllib.request; urllib.request.urlretrieve('https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-${arch}', '/usr/local/bin/cosign')"; \
    echo "$sha  /usr/local/bin/cosign" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/cosign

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
