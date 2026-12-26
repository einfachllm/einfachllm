# einfachllm gateway image: one static-ish Rust binary plus the admin SPA, the
# documentation site and the example config, on a slim Debian base. Runs as a
# non-root user. Config and DATABASE_URL come from the environment (see
# docker-compose.yml).

# Build the admin SPA (Vite) — it ships in the image so /admin/app works.
FROM node:26-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389 AS frontend
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build   # outputs to /frontend/dist via vite.config.ts


# Build the documentation site (VitePress) — it ships in the image so /docs
# works. The base path must match the mount, or every asset link 404s.
FROM node:26-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389 AS site
WORKDIR /site
COPY site/package.json site/package-lock.json ./
RUN npm ci
COPY site/ ./
# The reference pages are generated from docs/ at build time; the release
# notes page is generated from the root CHANGELOG.md.
COPY docs/ /docs/
COPY CHANGELOG.md /CHANGELOG.md
RUN SITE_BASE=/docs/ npm run build


# Build the gateway (rust/dataplane, a cargo workspace: the einfachllm-core
# library plus the einfachllm binary). Same Debian release as the runtime
# stage, so the glibc it links against is the one it runs on.
FROM rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS gateway
WORKDIR /gateway
COPY rust/dataplane/Cargo.toml rust/dataplane/Cargo.lock ./
COPY rust/dataplane/core ./core
COPY rust/dataplane/dataplane ./dataplane
RUN cargo build --release --locked


FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
# TLS roots for the upstreams, the IdP and the S3 archives; tzdata for the
# calendar-period budgets. The base image lags Debian security updates, so
# upgrade in place: the Trivy gate fails the build on a fixable HIGH.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 app
# AGPL §4: the license text travels with the distributed (object-form) image.
COPY LICENSE NOTICE /usr/share/doc/einfachllm/
LABEL org.opencontainers.image.title="einfachllm" \
    org.opencontainers.image.description="Self-hosted, OpenAI-compatible AI and Agent gateway" \
    org.opencontainers.image.source="https://github.com/einfachllm/einfachllm" \
    org.opencontainers.image.licenses="AGPL-3.0-only"
WORKDIR /app
COPY --from=gateway /gateway/target/release/einfachllm /usr/local/bin/einfachllm
COPY --from=frontend /frontend/dist /app/static/app
COPY --from=site /site/.vitepress/dist /app/static/docs
COPY config ./config
# The VitePress stage and COPY inherit the build host's umask (0002 here, 0077
# under a locked-down umask), so the images under img/ and the copied config
# arrive as 0600 root:root while the gateway runs as `app` — every image 404s
# on /docs and the seed config cannot be read. npm-built files (assets/,
# *.html) are world-readable; only the copied public/ assets need the read bits
# set. chmod, not COPY --chown: the runtime user reads, never writes.
RUN chmod -R a+rX /app/static/docs /app/config
ENV EINFACHLLM_CONFIG_DIR=/app/config \
    EINFACHLLM_SPA_DIR=/app/static/app \
    EINFACHLLM_DOCS_DIR=/app/static/docs
USER app
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=12 \
    CMD ["einfachllm", "health"]
# `einfachllm gateway` migrates the database (creating it when empty), seeds
# the config's tenancy into an empty one and serves. Kubernetes runs the same
# command; its migrate initContainer / Job runs `einfachllm migrate` first so
# replicas never race on the schema.
#
# FORWARDED_ALLOW_IPS names the proxies whose X-Forwarded-* headers are
# trusted. It MUST NOT be "*": that trusts X-Forwarded-For from ANY peer,
# letting a client spoof its address and bypass a key's source-IP allowlist.
# Default to loopback only; operators terminating TLS at a proxy set it to
# that proxy's address.
ENV FORWARDED_ALLOW_IPS=127.0.0.1
CMD ["einfachllm", "gateway", "--host", "0.0.0.0", "--port", "8000"]
