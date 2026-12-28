<!-- group: 5 · Security -->
# Security architecture

Only controls that exist in code are listed; each cites where.

| Control | Implementation | Where |
|---|---|---|
| Passwords | argon2id, ≥ 12 chars, constant-time dummy verify for unknown users | `auth.rs` |
| Login throttling | 5 failures / 5 min per username | `auth.rs::login` |
| Sessions | random 256-bit token in HttpOnly, Secure, SameSite=Lax cookie; DB stores SHA-256 only; 12 h expiry; logout and password change delete sessions | `auth.rs` |
| CSRF | per-session token, constant-time compare, checked on every POST form; `X-CSRF-Token` for session API writes | `auth.rs::check_csrf`, every POST handler |
| RBAC | two levels: admin (all permissions) / operator (only granted `area.action` permissions, catalog `forge_core::access`); checked server-side per handler; permissions re-read on every request | `User::need`, `User::need_admin` |
| Software update | Ed25519-signed packages, trust anchor `/etc/forge/update-keys` (root-only), web queues / root runner verifies, backs up, installs, health-checks, rolls back | `update.rs` |
| Separation of duties | approver ≠ version author, enforced even for admins; AI never holds a gate | `forge-core/lifecycle.rs` |
| Release gate | pending approval requires a passed validation of the CURRENT version; editing resets to draft | `web/sig.rs::transition`, `new_version` |
| API tokens | `forge_<id>_<secret>`, SHA-256 at rest, read / write scope bounded by owner role, revocable | `auth.rs::from_token` |
| Security headers | CSP `default-src 'self'` (no inline script), X-Frame-Options DENY, nosniff, Referrer-Policy; HSTS at your reverse proxy | `web/mod.rs`, proxy vhost |
| Output encoding | minijinja auto-escape; Markdown raw HTML escaped | templates, `docs.rs::render_markdown` |
| SQL injection | parameterised queries only (dynamic SQL only for fixed ORDER BY whitelist) | all handlers |
| Secrets at rest | XChaCha20-Poly1305 with key file `/etc/forge/secret.key` (0640 root:forge) outside DB | `secretbox.rs` |
| Package integrity | Ed25519 over canonical JSON + SHA-256; trust only own keys; revocation and expiry checked; DB rule prevents edits | `package.rs`, migration rule |
| Lab isolation | `--network none`, read-only rootfs, tmpfs, 256 MB, 1 CPU, 64 pids, no-new-privileges, removed in every path | `lab.rs` |
| Lab device trust | TLS leaf fingerprint pinned at configuration, re-checked every job | `fortiweb.rs::Lab::load` |
| Integration trust | WebPKI validation + pinned leaf fingerprint, re-check at confirm and each sync; admin-scoped SATOM tokens refused | `satom.rs` |
| AI data protection | redaction before any provider call; context wrapped as untrusted; hosted providers disabled by default | `ai.rs`, `redact.rs` |
| Audit | append-only `audit_log` for every state change (users, AI, system, integrations) | `audit.rs` |
| Body limits | 4 MB request body; nginx 8 MB | `web/mod.rs`, nginx |
