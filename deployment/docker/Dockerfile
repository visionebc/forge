# FORGE server image. Build context = repository root (see scripts/build-docker.sh).
# Stage `dev` = toolchain + test configuration, used by scripts/dev-docker.sh.
FROM rust:1.100-bookworm AS dev
RUN apt-get update && apt-get install -y --no-install-recommends libpcre2-dev postgresql-client-15 \
 && groupadd -g 1090 forge && useradd -u 1090 -g 1090 -d /var/lib/forge forge \
 && mkdir -p /etc/forge /root/.cargo && ln -s /usr/local/cargo/bin /root/.cargo/bin && head -c 32 /dev/urandom > /etc/forge/secret.key
COPY deployment/docker/forge-test.toml /etc/forge/forge-test.toml
ENV FORGE_CONFIG=/etc/forge/forge-test.toml
WORKDIR /opt/forge

FROM dev AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY migrations migrations
RUN cargo build --release --locked && strip -o /forge target/release/forge && strip -o /forge-runner target/release/forge-runner

# ARES runner (docker build --target runner): it runs on another machine and holds no FORGE data.
# Chromium is the ordinary visitor of the bot tests.
FROM debian:bookworm-slim AS runner
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates chromium libpcre2-8-0 \
 && rm -rf /var/lib/apt/lists/* && useradd -u 1091 -d /tmp -s /usr/sbin/nologin runner
COPY --from=build /forge-runner /usr/local/bin/forge-runner
ENV HOME=/tmp ARES_CHROMIUM_NO_SANDBOX=1
USER 1091
ENTRYPOINT ["forge-runner"]
CMD ["run"]

FROM debian:bookworm-slim
# curl = PoC requests, openssl/bash = TLS pinning, postgresql-client-15 = backups (same major as the database).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl libpcre2-8-0 postgresql-client-15 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 1090 forge && useradd -u 1090 -g 1090 -d /var/lib/forge -s /usr/sbin/nologin forge
COPY --from=docker:29-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=build /forge /usr/local/bin/forge
# The Documentation Center (/docs) analyses the source tree live, so the tree ships with the image.
COPY . /opt/forge
COPY deployment/docker/entrypoint.sh /usr/local/bin/forge-entrypoint
EXPOSE 8090
# axum's graceful shutdown listens to SIGINT only.
STOPSIGNAL SIGINT
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s CMD curl -fsS http://127.0.0.1:8090/healthz
ENTRYPOINT ["forge-entrypoint"]
CMD ["serve"]
