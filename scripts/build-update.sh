#!/bin/bash
# Build a signed FORGE software-update package for Settings > Software update.
# Usage: scripts/build-update.sh [signing-key] [out-dir]
#   signing-key  default /etc/forge/update-signing.key (create once: forge update-keygen <file>,
#                then put the printed public key line into /etc/forge/update-keys on every node)
#   env          FORGE_UPDATE_NOTES="…"  FORGE_UPDATE_MIN_FROM=0.2.0 (oldest version allowed to upgrade)
# Output: <out-dir>/forge-update-<version>.tar.gz (+ .sha256)
set -euo pipefail
REPO=${REPO:-/opt/forge}
CARGO=${CARGO:-/root/.cargo/bin/cargo}
KEY=${1:-/etc/forge/update-signing.key}
OUT=${2:-$REPO/dist}
cd "$REPO"
$CARGO build --release 2>&1 | grep -E "^(warning|error)" | sort | uniq -c || true
BIN=target/release/forge
VERSION=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
NAME=forge-update-$VERSION
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/$NAME/payload/bin"
strip -o "$STAGE/$NAME/payload/bin/forge" "$BIN"
for t in templates static docs scripts deployment; do cp -a "$t" "$STAGE/$NAME/payload/$t"; done
find "$STAGE/$NAME/payload" -type l -delete   # regular files only (the runner rejects anything else)
FORGE_UPDATE_COMMIT=$(git rev-parse HEAD 2>/dev/null || echo unknown) \
  "$BIN" update-sign "$STAGE/$NAME" "$KEY"
mkdir -p "$OUT"
tar -C "$STAGE" --owner=0 --group=0 -czf "$OUT/$NAME.tar.gz" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
ls -la "$OUT/$NAME.tar.gz"; cat "$OUT/$NAME.tar.gz.sha256"
