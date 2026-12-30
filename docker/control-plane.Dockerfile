# Stages (build the one you need with --target; the LAST stage is the default and is unchanged
# behaviour for the fleet cells, the research broker and the Kubernetes images):
#   builder        compiles server and web
#   source         the repo files the console re-stages onto the NAS for compose/Terraform
#   runtime-base   node + app + git
#   console        runtime-base + OpenTofu + docker CLI/compose + staged sources + healthcheck
#                  (the Synology bootstrap image: deploy/synology/docker-compose.yml)
#   control-plane  (default) = runtime-base
FROM node:22-alpine AS builder

WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json ./
COPY server/package.json ./server/package.json
COPY web/package.json ./web/package.json

RUN npm ci --workspaces

COPY server ./server
COPY web ./web
COPY scope.example.yaml ./scope.example.yaml

# The commit shown as the console version (rail footer); .git is not in the build context.
# docker build --build-arg BUILD_REV=$(git rev-parse HEAD) ...  (empty: version without commit)
ARG BUILD_REV=""
RUN BUILD_REV="$BUILD_REV" npm --workspace=web run build && npm --workspace=server run build

# Source tree the console copies onto a bind mount (ARTREKHA_STAGE_DIR) at start: compose bind
# mounts and build contexts are resolved by the Docker host, so they must exist there.
FROM node:22-alpine AS source
WORKDIR /src
COPY package.json package-lock.json tsconfig.base.json scope.example.yaml .dockerignore ./
COPY server ./server
COPY web ./web
COPY docker ./docker
COPY deploy ./deploy

FROM node:22-alpine AS runtime-base

WORKDIR /app
ENV NODE_ENV=production

COPY --from=builder /app/package.json /app/package.json
COPY --from=builder /app/scope.example.yaml /app/scope.example.yaml
COPY --from=builder /app/node_modules /app/node_modules
COPY --from=builder /app/server/package.json /app/server/package.json
COPY --from=builder /app/server/dist /app/server/dist
COPY --from=builder /app/web/dist /app/web/dist

# git backs the fleet repo (version control, Fleet > Changes).
RUN apk add --no-cache git

# /etc/artrekha/{keys,policy} are the cell control plane's volume mount points (compose.cell.yml).
# They must exist here, owned by node: Docker gives an empty named volume the owner of the image
# directory it is mounted on, and a missing directory is created root-owned, so the control plane
# (non-root, cap_drop ALL) could not write its signing key and crash-looped on EACCES.
RUN mkdir -p /app/data /app/runtime/policy /etc/artrekha/policy && \
    mkdir -p -m 0700 /etc/artrekha/keys && \
    chown -R node:node /app /etc/artrekha

USER node
EXPOSE 8790 8791

CMD ["node", "server/dist/index.js"]

# ---------------------------------------------------------------------------------------------
FROM runtime-base AS console

USER root

# Docker CLI + compose plugin (the Alpine builds follow the image's Alpine release, multi-arch).
# The console reaches the engine through docker-socket-proxy (DOCKER_HOST=tcp://...), never the socket.
# openssl backs ensure-tls.sh (self-signed console cert, on by default) and egress-gateway signature checks.
RUN apk add --no-cache ca-certificates openssl docker-cli docker-cli-compose docker-cli-buildx && \
    docker --version && docker compose version && docker buildx version && openssl version

# OpenTofu, pinned and checksum-verified (checksums from the release's tofu_<v>_SHA256SUMS).
# ARTREKHA_IAC=tofu makes the wizard default to it. Terraform is not installed (BUSL licence).
ARG TARGETARCH
ARG TOFU_VERSION=1.12.12
ARG TOFU_SHA256_AMD64=723df4d3044ca2e1fd8469d715a24869889c53e7f45458b1f2ea2e40e344789d
ARG TOFU_SHA256_ARM64=77d73e8cc262d6d065779741e6d429abbfa587db6fd50184ba36f7c154d8595b
RUN set -eu; \
    arch="${TARGETARCH:-}"; \
    if [ -z "$arch" ]; then case "$(uname -m)" in x86_64) arch=amd64;; aarch64) arch=arm64;; esac; fi; \
    case "$arch" in amd64) sha="$TOFU_SHA256_AMD64";; arm64) sha="$TOFU_SHA256_ARM64";; *) echo "unsupported arch '$arch'" >&2; exit 1;; esac; \
    wget -q -O /tmp/tofu.zip "https://github.com/opentofu/opentofu/releases/download/v${TOFU_VERSION}/tofu_${TOFU_VERSION}_linux_${arch}.zip"; \
    echo "${sha}  /tmp/tofu.zip" | sha256sum -c -; \
    unzip -q /tmp/tofu.zip tofu -d /usr/local/bin; \
    rm -f /tmp/tofu.zip; \
    chmod 0755 /usr/local/bin/tofu; \
    tofu version

COPY --from=source /src /opt/artrekha-src
COPY docker/console-entrypoint.sh /usr/local/bin/artrekha-entrypoint.sh
COPY docker/ensure-tls.sh /usr/local/bin/artrekha-ensure-tls.sh
RUN sed -i 's/\r$//' /usr/local/bin/artrekha-entrypoint.sh /usr/local/bin/artrekha-ensure-tls.sh && \
    chmod 0755 /usr/local/bin/artrekha-entrypoint.sh /usr/local/bin/artrekha-ensure-tls.sh

# Filesystem: the ARTEX layout. Everything lives under /app; the host binds three sibling folders of
# ARTREKHA_HOME (see deploy/synology/docker-compose.yml):
#   /app/data       runtime data: state, policy output, staged deploy tree, setup workspace, tfstate, fleet repo
#   /app/keys       policy signing keys and secrets (0700), kept out of data/ like ARTEX's jwt.key/secret.key
#   /app/artex-src  the ARTEX source the cells are built from (read-only)
RUN mkdir -p /app/data /app/artex-src && mkdir -p -m 0700 /app/keys && chown node:node /app/data /app/keys

# Non-root: compose runs the container as the NAS user that owns ARTREKHA_HOME (user: UID:GID).
# HOME is a scratch dir so git and docker find a writable home under any UID.
ENV HOME=/tmp \
    DOCKER_CONFIG=/tmp/.docker \
    ARTREKHA_IAC=tofu \
    ARTREKHA_TF_SHELL=sh \
    CONTROL_PLANE_BIND=0.0.0.0 \
    CONTROL_PLANE_PORT=8790 \
    DATA_DIR=/app/data \
    ARTREKHA_KEYS_DIR=/app/keys \
    POLICY_OUTPUT_DIR=/app/data/policy \
    ARTREKHA_STAGE_DIR=/app/data/stage \
    ARTREKHA_ARTEX_SRC=/app/artex-src
VOLUME ["/app/data", "/app/keys"]
USER node

# HTTPS is the default (ensure-tls.sh), so the healthcheck tolerates either scheme on loopback.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${CONTROL_PLANE_PORT:-8790}/api/health" || \
      wget -q --no-check-certificate -O /dev/null "https://127.0.0.1:${CONTROL_PLANE_PORT:-8790}/api/health" || exit 1

# ensure-tls.sh (self-signed cert on by default, unless ARTREKHA_TLS_DISABLE=1 or a cert is supplied)
# chains in front of the data-staging entrypoint, which execs the console.
ENTRYPOINT ["/usr/local/bin/artrekha-ensure-tls.sh", "/usr/local/bin/artrekha-entrypoint.sh"]
CMD ["node", "server/dist/index.js"]

# ---------------------------------------------------------------------------------------------
# Default target: the slim image (fleet cells, broker, Kubernetes).
FROM runtime-base AS control-plane
