FROM node:22-trixie-slim

ARG FORC_VERSION=v0.9.4
ARG FORC_BINARY_URL=""
ARG FORC_BINARY_SHA256=""

# Optional distinct pinned compiler binaries (NEVER aliased onto the primary binary, R5-2)
ARG FORC_V0_8_7_BINARY_URL=""
ARG FORC_V0_8_7_BINARY_SHA256=""
ARG FORC_V0_8_8_BINARY_URL=""
ARG FORC_V0_8_8_BINARY_SHA256=""
ARG FORC_V0_8_9_BINARY_URL=""
ARG FORC_V0_8_9_BINARY_SHA256=""
ARG FORC_V0_8_10_BINARY_URL=""
ARG FORC_V0_8_10_BINARY_SHA256=""
ARG FORC_V0_8_11_BINARY_URL=""
ARG FORC_V0_8_11_BINARY_SHA256=""
ARG FORC_V0_9_0_BINARY_URL=""
ARG FORC_V0_9_0_BINARY_SHA256=""
ARG FORC_V0_9_4_BINARY_URL=""
ARG FORC_V0_9_4_BINARY_SHA256=""

RUN apt-get update && \
    apt-get install -y --no-install-recommends bubblewrap ca-certificates curl tar && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install primary & optional distinct pinned `forc` compiler binaries — FAIL BUILD if SHA-256 fails (FORTSCAN-007)
RUN set -eu; \
    install_forc() { \
      ver="$1"; url="$2"; sha="$3"; required="$4"; \
      if [ -z "$url" ]; then \
        if [ "$required" = "1" ]; then echo "ERROR: FORC_BINARY_URL build-arg is required" >&2; exit 1; fi; \
        return 0; \
      fi; \
      test -n "$sha" || (echo "ERROR: SHA256 build-arg required for ${ver}" >&2 && exit 1); \
      tmp="/tmp/forc-${ver}.dl"; \
      curl -fsSL "$url" -o "$tmp"; \
      echo "${sha}  ${tmp}" | sha256sum -c -; \
      case "$url" in \
        *.tar.gz|*.tgz) \
          ex="/tmp/forc-${ver}-extract"; \
          mkdir -p "$ex"; \
          tar -xzf "$tmp" -C "$ex"; \
          bin_path=$(find "$ex" -type f -name forc | head -n 1); \
          test -n "$bin_path" || (echo "ERROR: forc binary not found in tarball for ${ver}" >&2 && exit 1); \
          cp "$bin_path" "/usr/local/bin/forc-${ver}"; \
          rm -rf "$ex" "$tmp"; \
          ;; \
        *) \
          mv "$tmp" "/usr/local/bin/forc-${ver}"; \
          ;; \
      esac; \
      chmod 0755 "/usr/local/bin/forc-${ver}"; \
      "/usr/local/bin/forc-${ver}" --version; \
    }; \
    install_forc "$FORC_VERSION" "$FORC_BINARY_URL" "$FORC_BINARY_SHA256" "1"; \
    ln -sf "/usr/local/bin/forc-${FORC_VERSION}" /usr/local/bin/forc; \
    install_forc "v0.8.7" "$FORC_V0_8_7_BINARY_URL" "$FORC_V0_8_7_BINARY_SHA256" "0"; \
    install_forc "v0.8.8" "$FORC_V0_8_8_BINARY_URL" "$FORC_V0_8_8_BINARY_SHA256" "0"; \
    install_forc "v0.8.9" "$FORC_V0_8_9_BINARY_URL" "$FORC_V0_8_9_BINARY_SHA256" "0"; \
    install_forc "v0.8.10" "$FORC_V0_8_10_BINARY_URL" "$FORC_V0_8_10_BINARY_SHA256" "0"; \
    install_forc "v0.8.11" "$FORC_V0_8_11_BINARY_URL" "$FORC_V0_8_11_BINARY_SHA256" "0"; \
    install_forc "v0.9.0" "$FORC_V0_9_0_BINARY_URL" "$FORC_V0_9_0_BINARY_SHA256" "0"; \
    install_forc "v0.9.4" "$FORC_V0_9_4_BINARY_URL" "$FORC_V0_9_4_BINARY_SHA256" "0"; \
    FORC_VERSION="$FORC_VERSION" node -e ' \
      const fs = require("node:fs"); \
      const primary = process.env.FORC_VERSION; \
      const map = { [primary]: `/usr/local/bin/forc-${primary}` }; \
      for (const ver of ["v0.8.7", "v0.8.8", "v0.8.9", "v0.8.10", "v0.8.11", "v0.9.0", "v0.9.4"]) { \
        const p = `/usr/local/bin/forc-${ver}`; \
        if (ver !== primary && fs.existsSync(p)) map[ver] = p; \
      } \
      fs.writeFileSync("/app/forc-bin-map.json", JSON.stringify(map, null, 2) + "\n"); \
    '

COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY dist ./dist

ENV HOST=0.0.0.0
ENV FORC_BIN=/usr/local/bin/forc-${FORC_VERSION}
ENV DEFAULT_FORC_VERSION=${FORC_VERSION}
ENV FORC_BIN_MAP_FILE=/app/forc-bin-map.json
ENV VERIFIER_USE_BWRAP=1

USER node
EXPOSE 8787
CMD ["node", "dist/index.js"]
