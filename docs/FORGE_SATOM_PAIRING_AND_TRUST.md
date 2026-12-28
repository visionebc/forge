<!-- group: 4 · Integrations -->
# SATOM pairing & trust

```mermaid
sequenceDiagram
  participant A as FORGE admin
  participant F as FORGE
  participant S as SATOM
  A->>S: create API token (scope read) in SATOM UI
  A->>F: Integrations → URL + token → Inspect
  F->>S: TLS handshake (WebPKI) → leaf SHA-256
  F->>S: GET /api/v1/ping (Bearer)
  S-->>F: owner, scopes, capabilities, product
  F->>F: refuse admin scope · store pending pairing (token encrypted, 10 min TTL)
  F-->>A: show URL, fingerprint, token id/name, owner, scopes, capabilities, product, exactly what FORGE will call
  A->>F: Confirm
  F->>S: re-check fingerprint (must be unchanged)
  F->>F: save integration (token encrypted, fingerprint pinned) · audit · queue first sync
```

"One click" here means one guided confirmation after an explicit review — never anonymous trust. Least privilege: read scope only, admin tokens rejected; the token can be bound to a product in SATOM.

Not implemented: SATOM-side "Connect to FORGE" (needs a SATOM code change), QR/deep-link handoff.
