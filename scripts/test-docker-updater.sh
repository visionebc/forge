#!/bin/bash
# deployment/docker/updater.sh without Docker: a stand-in `docker` and `setup.sh` in a throwaway directory.
# Checks a good update, a version that does not start (goes back), a bad signature, a link and a bad request.
set -uo pipefail
SRC=$(dirname "$(readlink -f "$0")")/../deployment/docker/updater.sh
T=$(mktemp -d); trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/bin" "$T/stack"
cat > "$T/bin/docker" <<'D'
#!/bin/bash
case "$*" in
  info*) echo / ;;
  run*update-verify*) [ ! -f "$STACK/bad-signature" ] || { echo "Error: signature does not match any trusted key" >&2; exit 1; }
    w="$STACK/updates/work"; d="$w/x/forge-docker-2.0.0"; mkdir -p "$d/proxy"
    echo 2.0.0 > "$d/VERSION"; echo new > "$d/compose.yaml"; echo new > "$d/proxy/a.py"; echo img > "$d/images.tar.gz"
    cp "$STACK/setup.sh" "$STACK/updater.sh" "$d/"; echo "upgrade 2.0.0 abc123" ;;
  *pg_dump*) echo dump ;;
  *pg_restore*) for i in $(seq 12); do echo "$i TABLE DATA public t$i"; done ;;
  *healthz*) v=$(cat "$STACK/running"); [ "$v" = "$(cat "$STACK/broken" 2>/dev/null)" ] && exit 1; echo "{\"status\":\"ok\",\"version\":\"$v\"}" ;;
  *) echo "unexpected: docker $*" >&2; exit 9 ;;
esac
D
printf '#!/bin/bash\nexit 0\n' > "$T/bin/sleep"
chmod +x "$T/bin/docker" "$T/bin/sleep"
export STACK=$T/stack PATH=$T/bin:$PATH
bad=0; ok() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: '$2', expected '$3'"; bad=1; fi; }
state() { python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])); print(*[s[k] for k in sys.argv[2:]])' "$STACK/updates/status/$1.json" "${@:2}"; }

run() {  # run ID [PACKAGE] on a clean 1.0.0
  rm -rf "$STACK"; mkdir -p "$STACK"/{proxy,updates/{staging,requests,status}}; cp "$SRC" "$STACK/updater.sh"
  printf '#!/bin/bash\ncd "$(dirname "$0")"; echo "$1" > running; sed -i "s/^FORGE_VERSION=.*/FORGE_VERSION=$1/" .env; echo "FORGE $1 is up"\n' > "$STACK/setup.sh"
  echo FORGE_VERSION=1.0.0 > "$STACK/.env"; echo 1.0.0 | tee "$STACK/running" > "$STACK/VERSION"; echo old | tee "$STACK/compose.yaml" > "$STACK/proxy/a.py"
  echo pkg > "$STACK/updates/staging/forge-docker-2.0.0.tar"
  printf '{\n  "id": "%s",\n  "package": "%s",\n  "allow_downgrade": false,\n  "requested_by": "ann \\"x"\n}\n' "$1" "${2:-forge-docker-2.0.0.tar}" > "$STACK/updates/requests/$1.json"
  ${BEFORE:-true}; bash "$STACK/updater.sh" > "$T/log" 2>&1
}

run good; ok "good update" "$(state good state applied_version kind) $(cat "$STACK/running" "$STACK/compose.yaml" "$STACK/proxy/a.py" | xargs)" "success 2.0.0 upgrade 2.0.0 new new"
ok "good update: cleaned, with a backup" "$(ls "$STACK/updates/requests" "$STACK/updates/staging" | grep -c tar) $(ls "$STACK/backups" | wc -l) $(ls -d "$STACK/updates/work" "$STACK/images.tar.gz" 2>/dev/null | wc -l)" "0 2 0"
break_new() { echo 2.0.0 > "$STACK/broken"; }
BEFORE=break_new run broken; ok "version that does not start" "$(state broken state rolled_back recovered) $(cat "$STACK/running" "$STACK/compose.yaml" "$STACK/VERSION" | xargs) $(grep -c 1.0.0 "$STACK/.env")" "failed True True 1.0.0 old 1.0.0 1"
sign_bad() { touch "$STACK/bad-signature"; }
BEFORE=sign_bad run forged; ok "bad signature: nothing touched" "$(state forged state rolled_back) $(cat "$STACK/compose.yaml") $(ls -d "$STACK/backups" 2>/dev/null)" "failed False old "
link() { ln -sf /etc/hostname "$STACK/updates/staging/forge-docker-2.0.0.tar"; }
BEFORE=link run link; ok "link instead of a package" "$(state link state) $(cat "$STACK/compose.yaml")" "failed old"
run name ../../etc/shadow.tar; ok "bad package name" "$(state name state package) $(ls "$STACK/updates/requests" | wc -l)" "failed None 0"
trap_dir() { rm "$STACK/updates/requests/dir.json"; mkdir "$STACK/updates/requests/dir.json"; }
BEFORE=trap_dir run dir; ok "request that is a directory is removed" "$(ls "$STACK/updates/requests" | wc -l)" 0
[ $bad = 0 ] || { tail -20 "$T/log"; exit 1; }
