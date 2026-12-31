#!/bin/bash
# Run a development command in a container, against a throwaway PostgreSQL (nothing but Docker on the host):
#   scripts/dev-docker.sh bash scripts/run-tests.sh
#   scripts/dev-docker.sh cargo run --release --bin forge -- docs-snapshot
# Results land in the stack's data volume, where the Documentation Center reads them.
set -euo pipefail
[ $# -gt 0 ] || { sed -n 2,5p "$0"; exit 2; }
cd "$(dirname "$(readlink -f "$0")")/.."
docker build -q --target dev -t forge-dev -f deployment/docker/Dockerfile . >/dev/null
docker network inspect forge-dev >/dev/null 2>&1 || docker network create forge-dev >/dev/null
docker rm -f forge-dev-db >/dev/null 2>&1 || true
trap 'docker rm -f forge-dev-db >/dev/null 2>&1' EXIT
docker run -d --name forge-dev-db --network forge-dev --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_USER=forge -e POSTGRES_PASSWORD=forge -e POSTGRES_DB=forge_test postgres:15-bookworm >/dev/null
timeout 60 bash -c 'until docker exec forge-dev-db pg_isready -q -h 127.0.0.1 -U forge -d forge_test; do sleep 1; done'
docker run --rm --network forge-dev -v "$PWD:/opt/forge" -v forge-dev-target:/opt/forge/target \
  -v forge-dev-cargo:/usr/local/cargo/registry -v forge_data:/var/lib/forge forge-dev \
  bash -c 'install -d -o forge -g forge -m 0750 /var/lib/forge/{lab,backups,test-results,update-staging,update-requests,update-status,tls-requests,tls-status}; exec "$@"' _ "$@"
