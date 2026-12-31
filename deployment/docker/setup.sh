#!/bin/bash
# Install or update the FORGE Docker stack. Safe to re-run: secrets, settings and data are kept.
#   ./setup.sh [version]
# First run only, from the environment (afterwards edit .env and run it again):
#   FORGE_BASE_URL  public address       (default https://<this host>:8090)
#   FORGE_BIND      published address    (default 0.0.0.0:8090)
#   FORGE_PROXY_BIND  address of the Manual-Lab proxy (default 0.0.0.0:8081)
#   COMPOSE_PROJECT_NAME  another name for a second stack on the same server (default forge)
#   FORGE_TLS_DIR   directory with fullchain.pem + privkey.pem (default ./tls, self-signed if empty)
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
docker compose version >/dev/null || { echo "Docker with the compose plugin is required" >&2; exit 1; }

VERSION=${1:-$(cat VERSION 2>/dev/null || sed -n 's/^version = "\(.*\)"/\1/p' ../../Cargo.toml | head -1)}
if [ ! -f .env ]; then
  BIND=${FORGE_BIND:-0.0.0.0:8090}
  printf 'FORGE_VERSION=%s\nFORGE_BASE_URL=%s\nFORGE_BIND=%s\nFORGE_TLS_DIR=%s\n' "$VERSION" \
    "${FORGE_BASE_URL:-https://$(hostname -f 2>/dev/null || hostname):${BIND##*:}}" "$BIND" "${FORGE_TLS_DIR:-./tls}" > .env
  for v in FORGE_PROXY_BIND COMPOSE_PROJECT_NAME; do if [ -n "${!v:-}" ]; then echo "$v=${!v}" >> .env; fi; done
fi
PROJECT=${COMPOSE_PROJECT_NAME:-$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' .env)}
sed -i "s/^FORGE_VERSION=.*/FORGE_VERSION=$VERSION/" .env

# The directory is 0700; the files are readable so that each container's own user can read what it is given.
mkdir -p -m 0700 secrets
if [ ! -f secrets/secret_key ]; then
  # A new key or password next to an existing database would lock FORGE out of its own data.
  if docker volume inspect "${PROJECT:-forge}_pgdata" >/dev/null 2>&1; then
    echo "volume ${PROJECT:-forge}_pgdata exists but secrets/ is empty: restore secrets/ (or remove the volume to start over)" >&2; exit 1
  fi
  openssl rand -hex 24 > secrets/db_superuser
  openssl rand -hex 24 > secrets/db_password
  head -c 32 /dev/urandom > secrets/secret_key
fi
# The Manual-Lab proxy's shared token (added 0.15.0); generated once, kept across updates.
[ -f secrets/proxy_token ] || openssl rand -hex 32 > secrets/proxy_token

TLS=$(sed -n 's/^FORGE_TLS_DIR=//p' .env)
if [ "$TLS" = ./tls ] && [ ! -f tls/fullchain.pem ]; then
  mkdir -p tls
  NAME=$(sed -n 's#^FORGE_BASE_URL=https://\([^:/]*\).*#\1#p' .env)
  KIND=DNS; [[ $NAME =~ ^[0-9.]+$ ]] && KIND=IP
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$NAME" -addext "subjectAltName=$KIND:$NAME" \
    -keyout tls/privkey.pem -out tls/fullchain.pem 2>/dev/null
  chmod 0600 tls/privkey.pem
  echo "self-signed certificate for $NAME in tls/ (replace both files with your own)"
fi

# Settings › Software update: FORGE (user 1090 in its container) writes staging/ and requests/, only root writes status/.
mkdir -p updates/staging updates/requests updates/status
if [ "$(id -u)" = 0 ]; then
  chown root:root updates updates/status update-keys; chown 1090:1090 updates/staging updates/requests
  chmod 0755 updates updates/status; chmod 0700 updates/staging updates/requests; chmod 0644 update-keys
fi

if [ -f images.tar.gz ]; then docker load -i images.tar.gz; fi
docker compose up -d --wait

# The lab daemon has no network: its two engine images are handed over from this host.
MODSEC=owasp/modsecurity:nginx-alpine CORAZA=forge/coraza-caddy:local
for img in "$MODSEC" "$CORAZA"; do
  docker compose exec -T lab docker image inspect "$img" </dev/null >/dev/null 2>&1 && continue
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    if [ "$img" = "$CORAZA" ]; then docker build -t "$img" coraza; else docker pull "$img"; fi
  fi
  docker save "$img" | docker compose exec -T lab docker load
done

if [ "$(docker compose exec -T postgres psql -U postgres -d forge -tAc 'SELECT count(*) FROM users' </dev/null)" = 0 ]; then
  PW=$(openssl rand -base64 18)
  FORGE_PASSWORD=$PW docker compose exec -T -e FORGE_PASSWORD forge forge user-add admin admin </dev/null
  (umask 077; echo "$PW" > secrets/admin_password)
  echo "administrator: admin, password in $PWD/secrets/admin_password (change it after signing in)"
fi
# The host's half of Settings › Software update: root starts updater.sh when FORGE leaves a request.
UNIT=${PROJECT:-forge}-docker-updater
rm -f updates/status/host-updater
if [ "$(id -u)" = 0 ] && [ -d /run/systemd/system ]; then
  cat > "/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=FORGE update in Docker (verify, back up, update, check, roll back): $PWD
StartLimitIntervalSec=0

[Service]
Type=oneshot
Environment=HOME=/root
ExecStart=/bin/bash "$PWD/updater.sh"
TimeoutStartSec=3600
EOF
  cat > "/etc/systemd/system/$UNIT.path" <<EOF
[Unit]
Description=FORGE update requests (Settings > Software update): $PWD

[Path]
PathExistsGlob=$PWD/updates/requests/*.json

[Install]
WantedBy=multi-user.target
EOF
  if systemctl daemon-reload && systemctl enable -q "$UNIT.path" && systemctl restart "$UNIT.path"; then
    echo "$VERSION" > updates/status/host-updater; chmod 0644 updates/status/host-updater
  fi
fi
[ -f updates/status/host-updater ] || echo "updates from the web are off: they need systemd and setup.sh run as root" >&2
echo "FORGE $VERSION is up: $(sed -n 's/^FORGE_BASE_URL=//p' .env)"
