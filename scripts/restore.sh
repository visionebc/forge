#!/bin/bash
# Restore a FORGE backup into a database (default: forge_restore_check, i.e. a DRY RUN
# that never touches production). To restore production: restore.sh <archive> forge --i-mean-it
set -euo pipefail
ARCHIVE=${1:?usage: restore.sh <archive> [db] [--i-mean-it]}
DB=${2:-forge_restore_check}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
tar -C "$WORK" -xzf "$ARCHIVE"
if [ "$DB" = "forge" ] && [ "${3:-}" != "--i-mean-it" ]; then echo "refusing to overwrite production without --i-mean-it"; exit 2; fi
[ "$DB" = "forge" ] && systemctl stop forge
su postgres -c "dropdb --if-exists $DB" && su postgres -c "createdb -O forge $DB"
cp "$WORK/forge.dump" /tmp/forge-restore.dump && chmod 0644 /tmp/forge-restore.dump
su postgres -c "pg_restore -d $DB --no-owner --role=forge /tmp/forge-restore.dump"
rm -f /tmp/forge-restore.dump
if [ "$DB" = "forge" ]; then
  install -m 0640 -o root -g forge "$WORK/secret.key" /etc/forge/secret.key
  systemctl start forge
fi
echo "restored into $DB. The package-signing key is not in backups: create a new one in Settings > Package signing keys, then pin it in SATOM. Row counts:"
su postgres -c "psql -d $DB -tAc \"SELECT 'cves', count(*) FROM cves UNION ALL SELECT 'signatures', count(*) FROM signatures UNION ALL SELECT 'packages', count(*) FROM packages UNION ALL SELECT 'audit_log', count(*) FROM audit_log\""
