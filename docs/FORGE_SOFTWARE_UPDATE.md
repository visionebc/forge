<!-- group: 8 · Operations -->
# FORGE software update, Settings and access levels

Since 0.2.0 FORGE follows SATOM's layout and update flow: top bar (navigation toggle, brand, search,
user menu with Profile / Documentation / Theme / Sign out), sidebar with **Settings** at the bottom
(admins only), footer with version, and one Settings area with a left section menu.

## Settings map

| Group | Page | What lives there |
|---|---|---|
| System | Software update `/settings/update` | this node, trust anchor, runner state, upload / check / apply, live progress, recent updates with step log |
| Access & Identity | Users `/settings/users` | create users, level, permissions, reset password, activate/deactivate |
| | Permissions `/settings/permissions` | permission catalog: what each key allows, admin vs operator |
| | API tokens `/settings/tokens` | every token of every user, revoke |
| Integrations | SATOM & devices `/settings/integrations` | pairing (inspect → confirm), sync, disconnect, device inventory |
| Lab & engines | Lab device `/settings/lab` | lab FortiWeb host/credentials, pinned certificate |
| AI | Providers & data policy `/settings/ai` | providers (test, default, delete, add), hosted-data policy |
| Release | Package signing keys `/settings/signing` | Ed25519 keys of signature packages |

Every user has **Profile** (`/account`, user menu): own password, own permissions, own API tokens.

## Access levels and permissions

Two levels:

- **admin** — every permission, including the admin-only ones (`settings.manage`, `users.manage`,
  `system.update`). Only admins see Settings.
- **operator** — only the permissions an admin ticks. No permission = read-only.

Operator-grantable permissions (`area.action`): `cves.manage`, `research.edit`, `signatures.edit`,
`signatures.validate`, `signatures.review`, `lab.probe`, `packages.manage`, `coverage.edit`, `ai.run`.
New operators start with the defaults (everything except `signatures.review` and `packages.manage`).
Separation of duties is unchanged: the author of a signature version can never approve it, not even an
admin. Anti-lockout: an admin cannot drop their own level or deactivate themselves. Permissions are
read on every request, so a change applies on the user's next click. API tokens: a write-scoped token
carries its owner's permissions; a read token carries none.

Migration `0003_access_levels` mapped the old roles: `researcher` → operator with the editing
permissions, `reviewer` → operator with `signatures.review` + `packages.manage`, `viewer` → operator
without permissions.

## Software update

```mermaid
sequenceDiagram
  participant A as Admin<br/>browser
  participant W as forge serve<br/>user forge
  participant P as forge-updater.path
  participant R as forge update-run<br/>root
  A->>W: Upload the package
  W->>W: Preflight: layout, signature, hashes, version rules
  A->>W: Apply
  W->>P: Preflight again, then write the request file
  P->>R: Start the runner
  R->>R: Copy to a root-only directory, verify again
  R->>R: Backup, then snapshot of binary and files
  R->>R: Install, restart, check the new version
  Note over R: Any failure restores the snapshot and restarts
  R-->>W: Status file with every step
```

**Package** `forge-update-<version>.tar.gz`: one top directory `forge-update-<version>/` with
`manifest.json` (`schema forge.update-package/1`, product, version, commit, built_at,
min_from_version, notes, `files {path: sha256}`), `manifest.sig` (base64 Ed25519 over the exact
manifest bytes) and `payload/` (`bin/forge`, `templates/`, `static/`, `docs/`, `scripts/`,
`deployment/`). Only regular files; an unlisted, missing or changed file rejects the package.

**In Docker** the package is the file FORGE is installed with, `forge-docker-<version>.tar`: the same manifest (with
`target: docker`) and signature, beside the files of the stack and without `payload/`. The root half is
`deployment/docker/updater.sh` on the host, started by `<project>-docker-updater.path`:

| Step | What it does |
|---|---|
| copy the package | regular file only, into `updates/work/` (0700, root) |
| verify | `forge update-verify` of the **installed** image, without network and with the **installed** `update-keys` |
| back up the database | `pg_dump` into `backups/`, refused if the dump holds fewer than 10 tables |
| replace the files, start, check | files of the package, `setup.sh <version>`, `/healthz` must report the new version |
| go back | after a failure in the previous row: old files, `setup.sh <previous>`, `/healthz` |

The container has no Docker socket. It writes `updates/staging/` and `updates/requests/`; `updates/status/` is mounted
read-only, so a queued update is the request file itself.

**Version rules**: newer = upgrade (respecting `min_from_version`); same = reinstall and older =
downgrade, both only with "allow reinstall / downgrade" ticked.

**Trust anchor** `/etc/forge/update-keys`: base64 Ed25519 public keys, one per line; must be owned by
root and not group/world-writable. Database migrations must stay additive: a rolled-back binary keeps
running on the newer schema (the migrator ignores migrations it does not know).

**Build and sign** (build host, as root):

```bash
forge update-keygen /etc/forge/update-signing.key   # once; prints the public key line
echo '<printed line>' >> /etc/forge/update-keys      # on every node that should accept the packages
FORGE_UPDATE_NOTES="what changed" bash scripts/build-update.sh   # -> dist/forge-update-<version>.tar.gz
FORGE_UPDATE_NOTES="what changed" bash scripts/build-docker.sh   # -> dist/forge-docker-<version>.tar, signed with the same key
```

For Docker the trusted keys are in `deployment/docker/update-keys`. If you build your own packages, put your public key there before you build.

**Runner units**: `deployment/forge-updater.path` (watches `/var/lib/forge/update-requests/*.json`)
→ `deployment/forge-updater.service` (oneshot, root, `forge update-run`, 30 min timeout). Installed and
enabled by `scripts/install.sh`. If the path unit is not active, Settings › Software update says so.
