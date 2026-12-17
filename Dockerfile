# syntax=docker/dockerfile:1.7
# Standalone multi-arch image for hermes-p2p (D13, D17).
# Base: pinned Debian Trixie slim Node 26 (no Alpine — udx-native requires glibc).

ARG NODE_IMAGE=node:26-trixie-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389

FROM ${NODE_IMAGE} AS deps
WORKDIR /opt/hermes-p2p
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts \
 && npm cache clean --force

FROM ${NODE_IMAGE} AS runtime
ARG APP_VERSION=1.0.0

# Verify /usr/bin/flock (util-linux) and Node LICENSE exist, preserve Node's LICENSE,
# strip npm/corepack from the runtime image (D4, D13), and pre-create mount points with
# default non-root ownership/modes matching USER 10000:10000.
RUN test -x /usr/bin/flock \
 && test -f /usr/local/LICENSE \
 && mkdir -p /opt/hermes-p2p/licenses /usr/local/share/hermes-p2p /p2p-state /run/hermes-p2p /relay \
 && cp /usr/local/LICENSE /opt/hermes-p2p/licenses/NODEJS-LICENSE \
 && chmod 0644 /opt/hermes-p2p/licenses/NODEJS-LICENSE \
 && rm -rf \
      /usr/local/lib/node_modules/npm \
      /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm \
      /usr/local/bin/npx \
      /usr/local/bin/corepack \
 && printf '%s\n' "${APP_VERSION}" > /usr/local/share/hermes-p2p/version \
 && chmod 0755 /opt/hermes-p2p /opt/hermes-p2p/licenses /usr/local/share/hermes-p2p /relay \
 && chown 10000:10000 /p2p-state /run/hermes-p2p \
 && chmod 0700 /p2p-state /run/hermes-p2p \
 && chmod 0644 /usr/local/share/hermes-p2p/version

WORKDIR /opt/hermes-p2p
COPY --from=deps --chown=root:root /opt/hermes-p2p/node_modules ./node_modules
COPY --chown=root:root package.json LICENSE THIRD_PARTY_NOTICES ./
COPY --chown=root:root licenses/ ./licenses/
COPY --chown=root:root src/ ./src/
COPY --chown=root:root bin/ ./bin/
COPY --chown=root:root test/p2p-invite-vectors.json ./test/p2p-invite-vectors.json

RUN chmod 0755 /opt/hermes-p2p/bin/hermes-p2p \
 && chmod 0644 /opt/hermes-p2p/src/*.mjs /opt/hermes-p2p/test/p2p-invite-vectors.json /opt/hermes-p2p/licenses/* \
 && ln -sf /opt/hermes-p2p/bin/hermes-p2p /usr/local/bin/hermes-p2p \
 && test -x /usr/bin/flock \
 && test -f /opt/hermes-p2p/licenses/NODEJS-LICENSE \
 && test -f /opt/hermes-p2p/licenses/qrcodegen-MIT.txt \
 && /usr/local/bin/node --check /opt/hermes-p2p/src/forward.mjs \
 && /usr/local/bin/node --check /opt/hermes-p2p/src/ticket-relay.mjs \
 && /usr/local/bin/node --check /opt/hermes-p2p/src/init-docker.mjs \
 && /usr/local/bin/node --check /opt/hermes-p2p/src/pairing-link.mjs \
 && /usr/local/bin/node --check /opt/hermes-p2p/src/qrcodegen.mjs \
 && /usr/local/bin/node --check /opt/hermes-p2p/src/qr-render.mjs \
 && /usr/local/bin/node --check /opt/hermes-p2p/src/cli.mjs \
 && /usr/local/bin/node /opt/hermes-p2p/src/server.mjs --smoke-test

ENV PATH="/usr/local/bin:/usr/bin:/bin" \
    HOME="/tmp" \
    NODE_PATH="" \
    HERMES_P2P_CONTAINER="1" \
    HERMES_P2P_STATE="/p2p-state" \
    HERMES_P2P_TICKET_SOCK="/run/hermes-p2p/tickets.sock"

# Non-root by default (matches stock Hermes default UID/GID 10000; overridable at runtime).
USER 10000:10000
ENTRYPOINT ["/usr/local/bin/node", "/opt/hermes-p2p/src/server.mjs"]
