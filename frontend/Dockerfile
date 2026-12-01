# deps und builder laufen immer auf der Build-Plattform (nativ schnell, `next build` unter QEMU-Emulation
# hängt); das Ergebnis (.next/standalone) ist reines JavaScript und gilt für jede Zielarchitektur.
FROM --platform=$BUILDPLATFORM node:24-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM --platform=$BUILDPLATFORM node:24-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:24-alpine AS runner
ARG TARGETARCH
ARG BUILDARCH
WORKDIR /app
ENV NODE_ENV=production
# Zur Laufzeit läuft nur `node server.js`. npm, npx, corepack und yarn aus dem Basisimage werden nicht gebraucht; ihre
# eingebauten Abhängigkeiten (tar, minimatch, glob, …) waren die meisten Befunde der Image-Scanner. Alpine-Pakete (openssl,
# musl, zlib) werden auf den neuesten Stand gebracht, weil das Basisimage hinterherhinkt.
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules /opt/yarn-v* \
    && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
# Beim Cross-Build liegen die nativen sharp-Binärdateien der Build-Architektur im Standalone-Ordner; die App nutzt
# next/image nicht, sie wären nur totes Gewicht.
RUN if [ "$TARGETARCH" != "$BUILDARCH" ]; then rm -rf node_modules/@img node_modules/sharp; fi

# Läuft als unprivilegierter Benutzer des Node-Images (uid 1000); die App schreibt
# nichts in ihr eigenes Verzeichnis.
USER node

EXPOSE 3000
CMD ["node", "server.js"]
