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
cp -r deployment/docker/{compose.yaml,nginx.conf,setup.sh,updater.sh,update-keys,initdb.d,coraza,proxy} "$D/"   # named one by one: never .env, secrets/ or tls/
cp LICENSE "$D/"; echo "$VERSION" > "$D/VERSION"
chmod -R go+rX "$D"   # the containers read these files as their own users, whatever umask built them
docker save "forge:$VERSION" "$MODSEC" "$CORAZA" | gzip -1 > "$D/images.tar.gz"
# Signed, the same file also updates from Settings › Software update. KEY: see docs/FORGE_SOFTWARE_UPDATE.md
KEY=${KEY:-/etc/forge/update-signing.key}
if [ -f "$KEY" ]; then
  docker run --rm --network none -v "$D:/w" -v "$KEY:/key:ro" --entrypoint forge \
    -e FORGE_UPDATE_COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)" -e FORGE_UPDATE_NOTES -e FORGE_UPDATE_MIN_FROM "forge:$VERSION" update-sign /w /key
else echo "no $KEY: the package is not signed, so Settings › Software update will refuse it" >&2; fi
mkdir -p dist
tar -C "$STAGE" --owner=0 --group=0 -cf "dist/forge-docker-$VERSION.tar" "forge-docker-$VERSION"
(cd dist && sha256sum "forge-docker-$VERSION.tar" | tee "forge-docker-$VERSION.tar.sha256")
# The ARES runner goes to another machine, so it is a bundle of its own.
docker build -t "forge-runner:$VERSION" --target runner -f deployment/docker/Dockerfile .
R=$STAGE/forge-runner-$VERSION
cp -r deployment/docker/runner "$R"; cp LICENSE "$R/"; printf 'RUNNER_VERSION=%s\n' "$VERSION" > "$R/version.env"
chmod -R go+rX "$R"
docker save "forge-runner:$VERSION" | gzip -1 > "$R/image.tar.gz"
tar -C "$STAGE" --owner=0 --group=0 -cf "dist/forge-runner-$VERSION.tar" "forge-runner-$VERSION"
(cd dist && sha256sum "forge-runner-$VERSION.tar" | tee "forge-runner-$VERSION.tar.sha256")
ls -la "dist/forge-docker-$VERSION.tar" "dist/forge-runner-$VERSION.tar"
