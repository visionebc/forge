#!/bin/bash
# Rebuild + restart FORGE after a code change (templates/static/docs need no rebuild).
set -euo pipefail
cd /opt/forge
/root/.cargo/bin/cargo build --release 2>&1 | grep -E "^(warning|error)" | sort | uniq -c || true
test target/release/forge -nt /usr/local/bin/forge && install -m 0755 target/release/forge /usr/local/bin/forge
systemctl restart forge
timeout 60 bash -c 'until curl -sf http://127.0.0.1:8090/healthz >/dev/null; do sleep 1; done' \
  && echo "up: $(curl -s http://127.0.0.1:8090/healthz)" \
  || { journalctl -u forge -n 40 --no-pager; exit 1; }
