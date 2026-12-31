<!-- group: 8 · Operations -->
# Docker deployment

FORGE as a Docker Compose stack, for a host that already runs other containers (since 0.13.0).
A native install (systemd, `scripts/install.sh`) stays supported; both run the same binary.

## Install
You need a Linux x86_64 server with Docker, the Compose plugin (`docker compose version` must answer), `curl`, `openssl`,
4 GB of free disk space, 4 GB of memory, and ports 8090 and 8081 free.
```bash
curl -fsSL https://github.com/visionebc/forge/releases/latest/download/install.sh | sudo bash
```
With your own address:
```bash
curl -fsSL https://github.com/visionebc/forge/releases/latest/download/install.sh | sudo bash -s -- --url https://forge.example.com
```
The installer checks the server, downloads the package, compares its checksum, creates `/opt/forge-docker` and starts the
stack. At the end it prints the address and the file with the administrator's password.

| Option | Use |
|---|---|
| `--url URL` | address people type; also the name in the first certificate. Default `https://<this host>:8090` |
| `--bind ADDR:PORT` | where the web is published. Default `0.0.0.0:8090`; use `127.0.0.1:8090` behind a proxy on the same server |
| `--proxy-bind ADDR:PORT` | where the Manual Lab proxy is published. Default `0.0.0.0:8081` |
| `--dir DIR` | another directory. Default `/opt/forge-docker` |
| `--version X.Y.Z` | a given version. Default: the latest |
| `--file FILE` | a package you already have |

`--url`, `--bind` and `--proxy-bind` count only the first time. Afterwards edit `.env` and run `sudo ./setup.sh`.

### First steps
1. `sudo cat /opt/forge-docker/secrets/admin_password`, open the address and sign in as `admin`. The browser warns until you put your own certificate.
2. Change the password and turn on two-factor authentication in your profile. Then delete that file.
3. Create a second user: whoever writes a signature cannot approve it.
4. Optional: an AI provider in Settings › AI, SATOM and VEYRS in Settings › Integrations. Without VEYRS, CVEs come from CISA, FIRST and NVD.
5. Keep a copy of `secrets/secret_key` outside the server. Without it no stored credential can be read.

### Server without Internet
On a computer with Internet and Docker:
```bash
V=0.28.4
B=https://github.com/visionebc/forge/releases/download/v$V
curl -fLO $B/install.sh -fLO $B/forge-docker-$V.tar -fLO $B/forge-docker-$V.tar.sha256
I="postgres:15-bookworm nginx:alpine docker:29-dind mitmproxy/mitmproxy:11.1.3"
for i in $I; do docker pull --platform linux/amd64 $i; done
docker save $I | gzip > base-images.tar.gz
```
Copy the four files to the server and run there:
```bash
sudo docker load < base-images.tar.gz
sudo bash install.sh --file forge-docker-0.28.4.tar
```

### Install from the source code
The Compose stack is in `deployment/docker`. The first build compiles everything and takes several minutes.
```bash
git clone https://github.com/visionebc/forge && cd forge
docker build -t forge:0.28.4 -f deployment/docker/Dockerfile .
cd deployment/docker && sudo ./setup.sh
```
Run `setup.sh` instead of `docker compose up` the first time: it creates the secrets and the certificate that
`compose.yaml` mounts. Afterwards every `docker compose` command works as usual.

## Files
```
/opt/forge-docker
├── compose.yaml            the stack
├── compose.override.yaml   your own changes (optional, you create it)
├── .env                    version, addresses and ports
├── nginx.conf              TLS and proxy to the server
├── setup.sh                first run, update and change of settings
├── updater.sh              the host's half of Settings › Software update
├── update-keys             public keys that may sign an update
├── updates/                uploaded packages, requests and results
├── backups/                database before each update from the web
├── initdb.d/               creates the database role, first run only
├── proxy/                  scope check of the Manual Lab proxy
├── coraza/                 how the Coraza engine image is built
├── secrets/                created by setup.sh, mode 0700
└── tls/                    fullchain.pem and privkey.pem
```
An update never touches `.env`, `secrets/`, `tls/` or `compose.override.yaml`.

## Services
| Service | Image | Role |
|---|---|---|
| `nginx` | `nginx:alpine` | HTTPS, published on port 8090 |
| `forge` | `forge:<version>` | web UI, API, job workers; runs as the unprivileged user `forge` |
| `postgres` | `postgres:15-bookworm` | database, on an internal network; FORGE uses a role that is not superuser |
| `lab` | `docker:29-dind` | validation lab: its own Docker daemon for the disposable ModSecurity and Coraza containers |
| `proxy` | `mitmproxy/mitmproxy:11.1.3` | interception proxy of the Manual Lab, published on port 8081: asks for a password and only lets through what the active engagement allows |

**Why the lab has its own daemon:** mounting the host's `docker.sock` would let FORGE control every other container
on the machine. `lab` is a **privileged** container (Docker in Docker needs it), has no network, and is reached only
through a socket in a shared volume. On a shared production host, run the stack in its own VM or LXC.

## Settings in .env
| `.env` | Default | Meaning |
|---|---|---|
| `FORGE_VERSION` | bundle version | image tag; set by `setup.sh` |
| `FORGE_BASE_URL` | `https://<host>:8090` | public address used in links |
| `FORGE_BIND` | `0.0.0.0:8090` | published address and port |
| `FORGE_PROXY_BIND` | `0.0.0.0:8081` | published address and port of the Manual Lab proxy |
| `COMPOSE_PROJECT_NAME` | `forge` | another name, for a second stack on the same server |
| `FORGE_TLS_DIR` | `./tls` | directory with `fullchain.pem` + `privkey.pem`; `./tls` gets a self-signed pair if empty |

FORGE is HTTPS only (session cookies are `Secure`). nginx reloads every 6 hours, so a renewed certificate needs no action.

## The ARES runner

The runner is a package of its own, `forge-runner-<version>.tar`. It sends the traffic of the ARES tests, so it goes on another machine, on the network of the tests, never on the FORGE server. `demo.yaml` inside it is a complete bench on one machine, without any device. Both are explained in [ARES](FORGE_ARES.md).

## Update
**From the web** (since 0.37.0): **Settings › Software update**, upload `forge-docker-<version>.tar`, click **Apply**. The host then:
1. copies the package to a directory only root can read, and checks its signature, its files and its version with the image that is installed;
2. saves the database and `.env` in `backups/` (the last five are kept);
3. replaces the files, runs `setup.sh` and waits for the new version to answer;
4. if that fails, puts the previous files and image back. The database is not restored: migrations are additive.

`setup.sh` installs the service that does this, `forge-docker-updater.path`. It needs systemd and root. FORGE itself has no
access to Docker: it can only leave the package and a request in `updates/`. To see the whole output: `journalctl -u forge-docker-updater`.
If FORGE is behind your own proxy, let it accept 512 MB on `/settings/update/upload`.

**From the server**: run the install command again. `.env`, `secrets/`, the certificate and the volumes are kept. By hand, with a package you built:
```bash
tar -xf forge-docker-<new>.tar --strip-components=1 -C /opt/forge-docker
cd /opt/forge-docker && ./setup.sh
```
This way does not make a backup: take one first. To go back: `./setup.sh <previous version>` (its image is still on the host; migrations are additive).
**Settings › Web certificate** changes nothing in Docker: the certificate is the pair of files in `tls/`.

## Backup
Three things are needed: the database, `secrets/` (without `secret_key` no stored credential can be decrypted) and `.env`.
```bash
docker compose exec -T postgres pg_dump -U postgres -Fc forge > forge.dump
tar -czf forge-secrets.tar.gz secrets .env          # protect it like a password
```
Restore on a new host: extract the bundle, put `secrets/` and `.env` back, then
```bash
docker compose up -d --wait postgres
docker compose exec -T postgres pg_restore -U postgres -d forge --clean --if-exists < forge.dump
./setup.sh
```
Settings › System › Backup (encrypted, collected by SATOM) works the same as in a native install.

## Behind a reverse proxy, and other local changes
Local changes go in `compose.override.yaml` next to `compose.yaml`: Compose merges it by itself and updates never touch it.

Behind another proxy, FORGE must trust the client address that proxy sends; otherwise trusted hosts and the sign-in
throttle see the proxy instead of the user. Create `realip.conf` with the proxy's address and mount it:
```nginx
set_real_ip_from 192.0.2.10;
real_ip_header X-Real-IP;
```
```yaml
services:
  nginx:
    volumes: ["./realip.conf:/etc/nginx/conf.d/00-realip.conf:ro"]
```
FORGE itself accepts `X-Real-IP` only from the `nginx` container (`trusted_proxies`, written by `entrypoint.sh`).

**Subnets:** Docker picks `172.x.0.0/16` ranges for its networks. If one of them is a real network of yours, that network
becomes unreachable from the host. Set `default-address-pools` in `/etc/docker/daemon.json`, or `networks: … ipam` in the override.

**SATOM:** a server that SATOM manages (Web Server Manager) can never open a connection to SATOM (its host guard drops it).
Do not run a FORGE that uses SATOM on such a server.

## Move a native install to Docker
Same FORGE version on both sides. Stop the native service first, so that only one FORGE runs jobs.
```bash
# old host
systemctl disable --now forge
su postgres -c "pg_dump -Fc forge" > forge.dump
# new host: bundle extracted, before the first ./setup.sh
mkdir -m 0700 secrets
cp <old>/etc/forge/secret.key secrets/secret_key          # decrypts every stored credential
openssl rand -hex 24 > secrets/db_password; openssl rand -hex 24 > secrets/db_superuser
export FORGE_VERSION=<version> FORGE_BASE_URL=https://<public name>
docker load -i images.tar.gz; docker compose up -d --wait postgres
docker compose exec -T postgres pg_restore -U postgres -d forge --no-owner --role=forge < forge.dump
FORGE_BASE_URL=https://<public name> ./setup.sh
docker cp <old>/var/lib/forge/. forge-forge-1:/var/lib/forge/ && docker compose exec forge chown -R forge:forge /var/lib/forge
```

## Development
```bash
scripts/dev-docker.sh bash scripts/run-tests.sh                 # full test suite
scripts/dev-docker.sh cargo run --release --bin forge -- docs-snapshot      # Documentation Center snapshot
REPO=$PWD bash scripts/build-docker.sh                          # image + package in dist/
```

## Everyday commands
```bash
docker compose ps                       # state and health
docker compose logs -f forge            # JSON log
docker compose exec lab docker images   # engines known to the lab
FORGE_PASSWORD=… docker compose exec -e FORGE_PASSWORD forge forge user-add <name> operator
docker compose exec forge forge user-unlock <name>
docker compose down                     # stop; data stays in the volumes ("down -v" destroys it)
```
