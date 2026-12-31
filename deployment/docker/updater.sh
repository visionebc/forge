#!/bin/bash
# The host's half of Settings › Software update, for FORGE in Docker. Root runs it through
# <project>-docker-updater.path (written by setup.sh) when FORGE leaves a request in updates/requests/.
#
# FORGE has no Docker socket: it can only write updates/staging/ and updates/requests/. Nothing in there is
# trusted. The package is copied to a root-only directory and checked by `forge update-verify` of the
# INSTALLED image with the INSTALLED update-keys. Then: database dump, copy of the stack's files, setup.sh of
# the new version, health check. A failure after that point puts the previous version back.
# Each step goes to updates/status/<id>.json, which the page shows; the full output goes to the journal.
set -uo pipefail
umask 077
cd "$(dirname "$(readlink -f "$0")")" || exit 1
WORK=$PWD/updates/work KEEP=5
ID="" PKG="" WHO="" ASKED="" STATE=running STEPS="" CUR="" SINCE="" STARTED="" FROM="" TARGET="" KIND="" SIGNER="" ERR="" BACK=false OK=null

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
js() {  # a JSON string, or null when empty
  [ -n "$1" ] || { printf null; return; }
  local s; s=$(printf %s "$1" | tr '\000-\037' ' '); s=${s//\\/\\\\}; printf '"%s"' "${s//\"/\\\"}"
}
field() { sed -n "s/^ *\"$1\": *\"\([^\"]*\)\".*/\1/p" "$WORK/request.json" | head -1; }

save() {
  local cur=null tmp=updates/status/.$ID.part applied=""
  [ -z "$CUR" ] || cur="{\"name\":$(js "$CUR"),\"since\":$(js "$SINCE")}"
  [ "$STATE" != success ] || applied=$TARGET
  printf '{"id":%s,"state":%s,"package":%s,"requested_by":%s,"requested_at":%s,"started_at":%s,"updated_at":%s,"previous_version":%s,"target_version":%s,"applied_version":%s,"kind":%s,"signed_by":%s,"error":%s,"rolled_back":%s,"recovered":%s,"current":%s,"steps":[%s]}\n' \
    "$(js "$ID")" "$(js "$STATE")" "$(js "$PKG")" "$(js "$WHO")" "$(js "$ASKED")" "$(js "$STARTED")" "$(js "$(now)")" "$(js "$FROM")" "$(js "$TARGET")" \
    "$(js "$applied")" "$(js "$KIND")" "$(js "$SIGNER")" "$(js "$ERR")" "$BACK" "$OK" "$cur" "$STEPS" > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "updates/status/$ID.json"
}

step() {  # step NAME COMMAND…   keeps the last line printed, or the last ones of a failure
  local name=$1 ok=true detail; shift
  CUR=$name SINCE=$(now); save
  "$@" > "$WORK/out" 2>&1 < /dev/null || ok=false
  cat "$WORK/out"
  detail=$(grep -v '^ *$' "$WORK/out" | tail -n "$([ $ok = true ] && echo 1 || echo 6)" | cut -c1-400)
  STEPS+="${STEPS:+,}{\"name\":$(js "$name"),\"ok\":$ok,\"detail\":$(js "${detail:-done}"),\"at\":$(js "$(now)")}"
  CUR=""; [ $ok = true ] || [ -n "$ERR" ] || ERR="$name: ${detail:-failed}"
  save; [ $ok = true ]
}

take() {
  [ -f "updates/staging/$PKG" ] && [ ! -L "updates/staging/$PKG" ] || { echo "$PKG is not uploaded"; return 1; }
  local d free; for d in "$PWD" "$(docker info -f '{{.DockerRootDir}}')"; do
    free=$(df -Pk "$d" 2>/dev/null | awk 'NR==2 {print $4}')
    [ "${free:-9999999}" -ge 1500000 ] || { echo "less than 1.5 GB free in $d"; return 1; }
  done
  cp --no-dereference "updates/staging/$PKG" "$WORK/$PKG" && [ -f "$WORK/$PKG" ] && [ ! -L "$WORK/$PKG" ] || { echo "$PKG is not a plain file"; return 1; }
  echo "copied to a directory only root can read"
}

verify() {
  local a=(); grep -q '^ *"allow_downgrade": true' "$WORK/request.json" && a=(--allow-downgrade)
  docker run --rm --network none -v "$WORK:/work" -v "$PWD/update-keys:/etc/forge/update-keys:ro" --entrypoint forge \
    "forge:$FROM" update-verify "/work/$PKG" /work/x "${a[@]}" > "$WORK/verdict" || return 1
  [[ $(cat "$WORK/verdict") =~ ^(upgrade|reinstall|downgrade)\ [0-9]+\.[0-9]+\.[0-9]+\ [0-9a-f]+$ ]] || { echo "unexpected answer of update-verify"; return 1; }
  [ "$(cat "$WORK/x/${PKG%.tar}/VERSION")" = "$(cut -d' ' -f2 "$WORK/verdict")" ] || { echo "VERSION is not the signed version"; return 1; }
  echo "signature, files and version are right: $(cat "$WORK/verdict")"
}

backup() {
  mkdir -p -m 0700 backups
  local f n; f=backups/forge-$FROM-$(date -u +%Y%m%d-%H%M%S)
  docker compose exec -T postgres pg_dump -U postgres -Fc forge > "$f.dump" || { rm -f "$f.dump"; echo "pg_dump failed: nothing was changed"; return 1; }
  n=$(docker compose exec -T postgres pg_restore --list < "$f.dump" | grep -c 'TABLE DATA')
  [ "$n" -ge 10 ] || { echo "the dump holds only $n tables: nothing was changed"; return 1; }
  cp .env "$f.env"
  # Only this script's own copies, the oldest first.
  ls -1t backups/forge-*.dump | tail -n +$((KEEP + 1)) | while read -r old; do rm -f "$old" "${old%.dump}.env"; done
  echo "$PWD/$f.dump ($n tables)"
}

snapshot() {
  mkdir "$WORK/before" || return 1
  local e; for e in $(ls -A "$NEW"); do
    if [ "$e" != images.tar.gz ] && [ -e "$e" ]; then cp -a "$e" "$WORK/before/" || return 1; fi
  done
  echo "files of $FROM kept until the end"
}

replace() { rm -f images.tar.gz && cp -a --remove-destination "$NEW/." ./ && echo "$(find "$NEW" -type f | wc -l) files"; }
start() { (umask 022; exec timeout 1500 bash ./setup.sh "$1"); }

healthy() {
  local i a=""; for i in $(seq 30); do
    a=$(docker compose exec -T forge curl -fsS -m 3 http://127.0.0.1:8090/healthz 2>&1)
    [[ $a == *'"status":"ok"'* && $a == *"\"version\":\"$1\""* ]] && { echo "FORGE $1 answers"; return 0; }
    sleep 2
  done
  echo "no healthy $1: $a"; return 1
}

restore() { rm -f images.tar.gz; cp -a --remove-destination "$WORK/before/." ./ && start "$FROM" && healthy "$FROM"; }

finish() {
  STATE=$1 CUR=""; save; ID=""
  rm -rf "$WORK"
  ls -1t updates/status/*.json | tail -n +21 | while read -r old; do rm -f "$old"; done
  [ "$STATE" = success ]; exit
}

stopped() { [ -z "$ID" ] || { ERR=${ERR:-"the updater was stopped before the end"}; STATE=failed CUR=""; save; }; }

main() {
  exec 9> updates/.lock; flock -n 9 || exit 0
  local req; req=(updates/requests/*.json); [ -e "${req[0]}" ] || [ -L "${req[0]}" ] || exit 0
  rm -rf "$WORK"; mkdir -m 0700 "$WORK" || exit 1
  # Taken out first, whatever it is: a bad request never comes back.
  if [ -f "$req" ] && [ ! -L "$req" ]; then head -c 4096 "$req" > "$WORK/request.json"; fi
  rm -rf -- "$req"; [ -s "$WORK/request.json" ] || exit 1
  local id; id=$(field id); [[ $id =~ ^[A-Za-z0-9-]{1,40}$ ]] || { echo "request without a valid id"; exit 1; }
  ID=$id STARTED=$(now) PKG=$(field package) ASKED=$(field requested_at) WHO=$(field requested_by | cut -c1-100)
  FROM=$(sed -n 's/^FORGE_VERSION=//p' .env)
  trap stopped EXIT; trap 'exit 1' TERM INT
  if ! [[ $PKG =~ ^forge-docker-[0-9]+\.[0-9]+\.[0-9]+\.tar$ ]]; then PKG=""; ERR="the request names no FORGE package"; finish failed; fi
  NEW=$WORK/x/${PKG%.tar}

  step "copy the package" take && step "verify" verify || finish failed
  read -r KIND TARGET SIGNER < "$WORK/verdict"
  step "back up the database" backup && step "keep the current files" snapshot || finish failed
  if step "replace the files" replace && step "start FORGE $TARGET" start "$TARGET" && step "check that it answers" healthy "$TARGET"; then
    rm -f images.tar.gz "updates/staging/$PKG" "updates/staging/$PKG.preflight.json"   # the images are in Docker now
    finish success
  fi
  BACK=true
  if step "go back to $FROM" restore; then OK=true; else OK=false; fi
  finish failed
}

main "$@"; exit
