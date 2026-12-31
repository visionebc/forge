#!/bin/bash
# Run the full FORGE test suite (unit + HTTP end-to-end on the disposable forge_test DB)
# and record the ACTUAL result for the Documentation Center.
set -uo pipefail
REPO=${REPO:-/opt/forge}
OUT=/var/lib/forge/test-results
mkdir -p "$OUT"
TS=$(date -u +%Y%m%dT%H%M%SZ)
LOG="$OUT/test-$TS.log"
cd "$REPO"
# The ARES test runs the real runner against this FORGE; the runner only accepts https:// or a host called "forge".
getent hosts forge >/dev/null || echo "127.0.0.1 forge" >> /etc/hosts
/root/.cargo/bin/cargo build --release -p forge-runner || exit 1
FORGE_TEST_CONFIG=/etc/forge/forge-test.toml FORGE_CONFIG=/etc/forge/forge-test.toml \
  /root/.cargo/bin/cargo test --workspace --release -- --test-threads=1 2>&1 | tee "$LOG"
RC=${PIPESTATUS[0]}
P=$(grep -Eo '[0-9]+ passed' "$LOG" | awk '{s+=$1} END {print s+0}')
F=$(grep -Eo '[0-9]+ failed' "$LOG" | awk '{s+=$1} END {print s+0}')
I=$(grep -Eo '[0-9]+ ignored' "$LOG" | awk '{s+=$1} END {print s+0}')
COMMIT=$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)
OK=$([ "$RC" -eq 0 ] && echo true || echo false)
printf '{"ok": %s, "passed": %s, "failed": %s, "ignored": %s, "commit": "%s", "finished_at": "%s", "log": "%s"}\n' \
  "$OK" "$P" "$F" "$I" "$COMMIT" "$(date -u +%FT%TZ)" "$(basename "$LOG")" > "$OUT/summary.json"
chown -R forge:forge "$OUT" 2>/dev/null || true
cat "$OUT/summary.json"
exit "$RC"
