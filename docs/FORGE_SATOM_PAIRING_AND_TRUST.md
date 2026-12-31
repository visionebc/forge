<!-- group: 4 · Integrations -->
# SATOM pairing & trust

```mermaid
sequenceDiagram
  participant A as FORGE admin
  participant F as FORGE
  participant S as SATOM
  A->>S: Create a read key in SATOM
  A->>F: Integrations: address and key, Inspect
  F->>S: TLS handshake, SHA-256 of the certificate
  F->>S: GET /api/v1/ping
  S-->>F: Owner, scopes, capabilities, product
  F->>F: Refuse an admin key, keep the pairing 10 minutes (key encrypted)
  F-->>A: Show address, fingerprint, key, scopes and every call FORGE will make
  A->>F: Confirm
  F->>S: Fingerprint again, it must be the same
  F->>F: Save (key encrypted, fingerprint pinned), audit, first sync
```

"One click" here means one guided confirmation after an explicit review — never anonymous trust. Least privilege: read scope only, admin tokens rejected; the token can be bound to a product in SATOM.

Not implemented: SATOM-side "Connect to FORGE" (needs a SATOM code change), QR/deep-link handoff.
