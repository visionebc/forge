#!/bin/bash
# Build the FORGE image and the installable bundle dist/forge-docker-<version>.tar:
# the stack directory + images.tar.gz (FORGE and the two lab engines; postgres, nginx and
# docker:dind come from Docker Hub). On the target: extract, ./setup.sh
set -euo pipefail
REPO=${REPO:-/opt/forge}
cd "$REPO"
VERSION=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
MODSEC=owasp/modsecurity:nginx-alpine CORAZA=forge/coraza-caddy:local
docker build -t "forge:$VERSION" -f deployment/docker/Dockerfile .
docker image inspect "$MODSEC" >/dev/null 2>&1 || docker pull "$MODSEC"
docker image inspect "$CORAZA" >/dev/null 2>&1 || docker build -t "$CORAZA" deployment/docker/coraza
STAGE=$(mktemp -d); trap 'rm -rf "${STAGE:?}"' EXIT
D=$STAGE/forge-docker-$VERSION
mkdir "$D"
cp -r deployment/docker/{compose.yaml,nginx.conf,setup.sh,initdb.d,coraza,proxy} "$D/"   # named one by one: never .env, secrets/ or tls/
cp LICENSE "$D/"; echo "$VERSION" > "$D/VERSION"
chmod -R go+rX "$D"   # the containers read these files as their own users, whatever umask built them
docker save "forge:$VERSION" "$MODSEC" "$CORAZA" | gzip -1 > "$D/images.tar.gz"
mkdir -p dist
tar -C "$STAGE" --owner=0 --group=0 -cf "dist/forge-docker-$VERSION.tar" "forge-docker-$VERSION"
(cd dist && sha256sum "forge-docker-$VERSION.tar" | tee "forge-docker-$VERSION.tar.sha256")
ls -la "dist/forge-docker-$VERSION.tar"
