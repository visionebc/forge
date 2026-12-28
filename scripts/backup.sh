#!/bin/bash
# FORGE backup: database dump + secret key + config, in one tarball.
# The secret key is REQUIRED to decrypt stored secrets and the package signing key:
# protect the archive like a credential (mode 0600, encrypted transport/storage).
set -euo pipefail
DEST=${1:-/var/lib/forge/backups}
TS=$(date -u +%Y%m%dT%H%M%SZ)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
su postgres -c "pg_dump -Fc forge" > "$WORK/forge.dump"
cp /etc/forge/secret.key /etc/forge/forge.toml /etc/forge/db.password "$WORK/"
git -C /opt/forge rev-parse HEAD > "$WORK/commit.txt" 2>/dev/null || true
mkdir -p "$DEST"
tar -C "$WORK" -czf "$DEST/forge-backup-$TS.tar.gz" .
chmod 0600 "$DEST/forge-backup-$TS.tar.gz"
sha256sum "$DEST/forge-backup-$TS.tar.gz"
