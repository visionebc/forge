#!/bin/bash
# FORGE installer / upgrader for Debian 12. Idempotent: safe to re-run for upgrades.
# Prereqs (bootstrap): build-essential pkg-config libssl-dev libpcre2-dev postgresql docker.io nginx rustup.
# Usage: scripts/install.sh            (build release, migrate via service start, restart)
set -euo pipefail
REPO=${REPO:-/opt/forge}
CARGO=${CARGO:-/root/.cargo/bin/cargo}
ETC=/etc/forge
DATA=/var/lib/forge

id forge >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin forge
usermod -aG docker forge   # the validation lab drives the local Docker daemon (lab containers only)
install -d -o forge -g forge -m 0750 "$DATA" "$DATA/lab" "$DATA/test-results" "$DATA/backups" "$DATA/update-staging" "$DATA/update-requests" "$DATA/update-status"
install -d -o root -g root -m 0700 /var/lib/forge-update
install -d -o root -g forge -m 0750 "$ETC"

if [ ! -f "$ETC/secret.key" ]; then
  head -c 32 /dev/urandom > "$ETC/secret.key"
  chown root:forge "$ETC/secret.key"; chmod 0640 "$ETC/secret.key"
  echo "generated $ETC/secret.key (BACK IT UP: without it, stored secrets cannot be decrypted)"
fi

# PostgreSQL role + databases (password kept in /etc/forge/db.password, 0640 root:forge)
if [ ! -f "$ETC/db.password" ]; then
  openssl rand -hex 24 > "$ETC/db.password"; chown root:forge "$ETC/db.password"; chmod 0640 "$ETC/db.password"
fi
PW=$(cat "$ETC/db.password")
su postgres -c "psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='forge'\"" | grep -q 1 \
  || su postgres -c "psql -c \"CREATE ROLE forge LOGIN PASSWORD '$PW'\""
su postgres -c "psql -c \"ALTER ROLE forge PASSWORD '$PW'\"" >/dev/null
for db in forge forge_test; do
  su postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='$db'\"" | grep -q 1 || su postgres -c "createdb -O forge $db"
done

write_cfg() { # $1 file, $2 db, $3 workers, $4 cookie_secure
  cat > "$1" <<EOF
bind = "127.0.0.1:8090"
database_url = "postgres://forge:$PW@127.0.0.1:5432/$2"
data_dir = "$DATA"
secret_key_file = "$ETC/secret.key"
templates_dir = "$REPO/templates"
static_dir = "$REPO/static"
docs_dir = "$REPO/docs"
repo_dir = "$REPO"
cookie_secure = $4
base_url = "https://forge.example.com"
workers = $3
EOF
  chown root:forge "$1"; chmod 0640 "$1"
}
write_cfg "$ETC/forge.toml" forge true true
write_cfg "$ETC/forge-test.toml" forge_test false false

cd "$REPO"
$CARGO build --release --locked 2>/dev/null || $CARGO build --release
install -m 0755 target/release/forge /usr/local/bin/forge
install -m 0644 deployment/forge.service /etc/systemd/system/forge.service
install -m 0644 deployment/forge-updater.service /etc/systemd/system/forge-updater.service
install -m 0644 deployment/forge-updater.path /etc/systemd/system/forge-updater.path
install -m 0644 deployment/forge-tls.service /etc/systemd/system/forge-tls.service
install -m 0644 deployment/forge-tls.path /etc/systemd/system/forge-tls.path
# Software-update trust anchor: public keys only, root-owned (the runner refuses anything else).
[ -f "$ETC/update-keys" ] || echo "# FORGE update signing public keys (base64 ed25519), one per line" > "$ETC/update-keys"
chown root:root "$ETC/update-keys"; chmod 0644 "$ETC/update-keys"
install -m 0644 deployment/nginx-forge.conf /etc/nginx/sites-available/forge
ln -sf /etc/nginx/sites-available/forge /etc/nginx/sites-enabled/forge
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx
systemctl daemon-reload
systemctl enable forge >/dev/null
systemctl enable --now forge-updater.path forge-tls.path >/dev/null
systemctl restart forge
timeout 60 bash -c 'until curl -sf http://127.0.0.1:8090/healthz >/dev/null; do sleep 1; done' \
  && echo "FORGE is up: $(curl -s http://127.0.0.1:8090/healthz)" \
  || { echo "FORGE did not come up"; journalctl -u forge -n 40 --no-pager; exit 1; }
