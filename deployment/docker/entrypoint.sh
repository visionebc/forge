#!/bin/bash
# Writes /etc/forge from the mounted secrets, then runs forge as the unprivileged user.
set -euo pipefail
for s in db_password secret_key; do
  [ -s "/run/secrets/$s" ] || { echo "missing secret $s: run ./setup.sh in the stack directory" >&2; exit 78; }
done
install -d -o root -g forge -m 0750 /etc/forge
install -m 0640 -o root -g forge /run/secrets/secret_key /etc/forge/secret.key
install -m 0640 -o root -g forge /run/secrets/db_password /etc/forge/db.password
install -d -o forge -g forge -m 0750 /var/lib/forge /var/lib/forge/{lab,backups,test-results}
install -m 0640 -o root -g forge /dev/null /etc/forge/forge.toml
cat > /etc/forge/forge.toml <<EOF
bind = "0.0.0.0:8090"
database_url = "postgres://forge:$(cat /run/secrets/db_password)@postgres:5432/forge"
data_dir = "/var/lib/forge"
secret_key_file = "/etc/forge/secret.key"
templates_dir = "/opt/forge/templates"
static_dir = "/opt/forge/static"
docs_dir = "/opt/forge/docs"
repo_dir = "/opt/forge"
cookie_secure = true
base_url = "${FORGE_BASE_URL:?}"
workers = true
trusted_proxies = ["nginx"]
EOF
exec setpriv --reuid=forge --regid=forge --init-groups env HOME=/var/lib/forge /usr/local/bin/forge "$@"
