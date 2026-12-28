<!-- group: 4 · Integrations -->
# FORGE ↔ SATOM integration contract (v1)

**Direction implemented**: FORGE → SATOM, read-only.

| Step | FORGE call | Success | Failure mapping (integration state) |
|---|---|---|---|
| TLS identity | `openssl s_client` leaf SHA-256 | equals pinned value | changed → `trust_error` (fatal until re-authorised) |
| Identity | `GET /api/v1/ping` | 200 `{ok:true,…}` | 401/403 → pairing refused / `auth_failed` |
| Inventory | `GET /api/v1/appliances` | 200 `{appliances:[…]}` | 401/403 → `auth_failed`; other → `degraded` (retried with back-off) |
| Deployments (SATOM 4.20+) | `GET /api/v1/forge/deployments` | 200 `{items:[…]}` incl. `verdict`, `steps`, `override` | 404/401/403 recorded in `deployments_error`, never fails the sync |
| PoC evidence (SATOM 4.20+) | `GET /api/v1/forge/attack-log?import_id=&since=&marker=` | 200 `{rows:[…], rule_name, appliance}`: the FortiWeb attack-log rows of FORGE's tagged PoC requests, read live by SATOM | 502 (`unavailable` = FortiWeb log endpoint moved) / 404 / 403 → PoC run *error*, case returns to its previous status |

- Timeouts 20 s per call; job retries max 3 with exponential back-off; sync is idempotent (`UNIQUE(integration_id, remote_id)` upsert; vanished devices marked `present=false`, not deleted).
- Scheduler re-syncs every 10 minutes while enabled; manual "Sync now".
- Data kept: SATOM device id, name, kind, host, model, **verbatim firmware**, firmware_checked_at, status, raw JSON, synced_at. No credentials or configurations are requested (SATOM's API does not expose them to read tokens).
- Disable: Disconnect erases the token in FORGE and disables sync. SATOM has no token-revocation API → the admin must also revoke it in SATOM (the UI says so).
- Contract versioning: there is no SATOM API version endpoint; FORGE validates response shape (`ok`, `appliances` array) and fails closed on anything else.
