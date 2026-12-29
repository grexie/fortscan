FROM node:22-alpine

ARG FORC_VERSION=v0.8.7
ARG FORC_BINARY_URL=""
ARG FORC_BINARY_SHA256=""

RUN apk add --no-cache bubblewrap ca-certificates curl

# Install pinned `forc` compiler binary — FAIL BUILD if build args are missing or binary verification fails (FORTSCAN-007)
RUN test -n "$FORC_BINARY_URL" || (echo "ERROR: FORC_BINARY_URL build-arg is required" >&2 && exit 1) && \
    test -n "$FORC_BINARY_SHA256" || (echo "ERROR: FORC_BINARY_SHA256 build-arg is required" >&2 && exit 1) && \
    curl -fsSL "$FORC_BINARY_URL" -o /usr/local/bin/forc && \
    echo "${FORC_BINARY_SHA256}  /usr/local/bin/forc" | sha256sum -c - && \
    chmod 0755 /usr/local/bin/forc && \
    /usr/local/bin/forc --version

WORKDIR /app
COPY package.json tsconfig.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY dist ./dist

ENV HOST=0.0.0.0
ENV FORC_BIN=/usr/local/bin/forc
ENV DEFAULT_FORC_VERSION=${FORC_VERSION}
ENV VERIFIER_USE_BWRAP=1

USER node
EXPOSE 8787
CMD ["node", "dist/index.js"]
