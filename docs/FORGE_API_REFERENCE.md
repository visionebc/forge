<!-- group: 2 · API & data -->
# API reference (/api/v1)

Machine-readable: `GET /api/v1/openapi.json`. Generated endpoint inventory (every route incl. UI): Documentation → Endpoints.

**Auth**: `Authorization: Bearer forge_<id>_<secret>` (create in Profile › My API tokens; admins see all tokens in Settings › API tokens; plaintext shown once; only SHA-256 stored). Scopes: `read`, `read+write`. A token never exceeds its owner's role. Browser sessions also work; session POSTs need `X-CSRF-Token`. Errors: `{"error": "…"}` with 401/403/404/422/500.

| Method | Path | Scope | Notes |
|---|---|---|---|
| GET | `/api/v1/health` | none | DB + job queue status |
| GET | `/api/v1/cves?q=&kev=1&class=&limit=&offset=` | read | limit ≤ 500, ordered by EPSS |
| GET | `/api/v1/cves/{id}` | read | includes `history` and `coverage` |
| GET | `/api/v1/signatures` | read | current version doc + state |
| GET | `/api/v1/signatures/{id}` | read | versions, validation runs, reviews, compatibility |
| GET | `/api/v1/packages` | read | |
| GET | `/api/v1/packages/{id}` | read | signed envelope |
| POST | `/api/v1/packages/verify` | read | body = envelope; checks sha256, Ed25519 vs trusted keys, expiry, revocation |
| GET | `/api/v1/coverage` | read | |
| POST | `/api/v1/findings` | write | Pentest intake → research case; `Idempotency-Key` header replays the same case id |

Threat feeds, outside `/api/v1`: `GET /feeds/address.txt`, `domain.txt`, `category.txt` (URLs) and `malware.txt` (hashes) — one value per line; `Authorization: Bearer <key>` or Basic with the key as password.

Example:
```bash
curl -s -H "Authorization: Bearer $FORGE_TOKEN" https://forge.example.com/api/v1/cves?kev=1\&limit=5
curl -s -X POST -H "Authorization: Bearer $FORGE_TOKEN" -H "Idempotency-Key: pentest-42" -H "Content-Type: application/json" \
  -d '{"title":"SQLi in /search","summary":"…","cves":[],"evidence":"GET /search?q=1%27%20or%201=1","source_ref":"pentest#42"}' \
  https://forge.example.com/api/v1/findings
```
