#!/bin/bash
# Install or update FORGE with Docker, on a Linux x86_64 server.
#   curl -fsSL https://github.com/visionebc/forge/releases/latest/download/install.sh | sudo bash
#   … | sudo bash -s -- --url https://forge.example.com
# Options: --help. Running it again updates; settings, secrets, certificate and data are kept.
set -euo pipefail

REPO=https://github.com/visionebc/forge
die() { echo "install.sh: $*" >&2; exit 1; }

in_use() { (exec 3<>"/dev/tcp/127.0.0.1/${1##*:}") 2>/dev/null; }

main() {
  local url="" bind="" proxy="" dir=/opt/forge-docker version="" file=""
  while [ $# -gt 0 ]; do
    case $1 in
      -h|--help) usage; exit 0 ;;
      --url|--bind|--proxy-bind|--dir|--version|--file) [ -n "${2:-}" ] || die "$1 needs a value"
        case $1 in --url) url=${2%/} ;; --bind) bind=$2 ;; --proxy-bind) proxy=$2 ;; --dir) dir=$2 ;; --version) version=${2#v} ;; --file) file=$2 ;; esac
        shift 2 ;;
      *) die "unknown option $1 (see --help)" ;;
    esac
  done
  [ -z "$url" ] || [[ $url =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || die "--url must be https://host or https://host:port"
  local b; for b in $bind $proxy; do [[ $b =~ ^[0-9.]+:[0-9]+$ ]] || die "$b must be ADDRESS:PORT, for example 127.0.0.1:8090"; done
  [ -z "$version" ] || [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version must look like 0.28.0"

  [ "$(uname -s)/$(uname -m)" = Linux/x86_64 ] || die "the package is for Linux x86_64; on other systems build the image from source (docs/FORGE_DOCKER.md)"
  local c; for c in docker openssl tar sha256sum curl; do command -v "$c" >/dev/null || die "$c is missing: install it first"; done
  docker info >/dev/null 2>&1 || die "Docker does not answer: start it, or run this with sudo"
  docker compose version >/dev/null 2>&1 || die "the Docker Compose plugin (v2) is missing: https://docs.docker.com/compose/install/linux/"
  local root free; root=$(docker info -f '{{.DockerRootDir}}'); free=$(df -Pk "$root" 2>/dev/null | awk 'NR==2 {print $4}')
  [ "${free:-9999999}" -ge 4000000 ] || die "less than 4 GB free in $root"

  local first=""; [ -f "$dir/.env" ] || first=1
  if [ -n "$first" ]; then
    if in_use "${bind:-:8090}"; then die "port $(p=${bind:-:8090}; echo "${p##*:}") is in use: choose another with --bind 0.0.0.0:PORT"; fi
    if in_use "${proxy:-:8081}"; then die "port $(p=${proxy:-:8081}; echo "${p##*:}") is in use: choose another with --proxy-bind 0.0.0.0:PORT"; fi
  elif [ -n "$url$bind$proxy" ]; then
    die "already installed in $dir: change the address in $dir/.env and run $dir/setup.sh"
  fi

  WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
  if [ -n "$file" ]; then
    [ -f "$file" ] || die "no file $file"
    if [ -f "$file.sha256" ]; then (cd "$(dirname "$file")" && sha256sum -c --quiet "$(basename "$file").sha256") || die "$file is damaged"; fi
  else
    if [ -z "$version" ]; then
      version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$REPO/releases/latest") || die "cannot reach $REPO"
      version=${version##*/v}
      [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "no published version found in $REPO"
    fi
    local name=forge-docker-$version.tar
    echo "Downloading FORGE $version"
    curl -fL --retry 3 -o "$WORK/$name" "$REPO/releases/download/v$version/$name" || die "download failed"
    curl -fsSL --retry 3 -o "$WORK/$name.sha256" "$REPO/releases/download/v$version/$name.sha256" || die "download failed"
    (cd "$WORK" && sha256sum -c --quiet "$name.sha256") || die "the download is damaged: run it again"
    file=$WORK/$name
  fi

  mkdir "$WORK/pkg"; tar -xf "$file" -C "$WORK/pkg" --strip-components=1 --no-same-owner || die "$file is not a FORGE package"
  [ -s "$WORK/pkg/VERSION" ] && [ -s "$WORK/pkg/images.tar.gz" ] || die "$file is not a FORGE package"
  version=$(cat "$WORK/pkg/VERSION")
  docker load -q < "$WORK/pkg/images.tar.gz"
  rm "$WORK/pkg/images.tar.gz"
  mkdir -p "$dir"; rm -f "$dir/images.tar.gz"
  cp -R "$WORK/pkg/." "$dir/"
  cd "$dir"
  if [ -n "$url" ]; then export FORGE_BASE_URL=$url; fi
  if [ -n "$bind" ]; then export FORGE_BIND=$bind; fi
  if [ -n "$proxy" ]; then export FORGE_PROXY_BIND=$proxy; fi
  ./setup.sh "$version" </dev/null
}

usage() { cat <<'H'
Install or update FORGE with Docker, on a Linux x86_64 server.
  --url URL         public address (first install only; default https://<this host>:<port>)
  --bind ADDR:PORT  published address (first install only; default 0.0.0.0:8090)
  --proxy-bind A:P  address of the Manual-Lab proxy (first install only; default 0.0.0.0:8081)
  --dir DIR         where the stack lives (default /opt/forge-docker)
  --version X.Y.Z   a given version instead of the latest
  --file FILE       use this package, already downloaded (no Internet)
Running it again updates. Settings, secrets, certificate and data are kept.
H
}

main "$@"   # last line, so that a download cut in half runs nothing
