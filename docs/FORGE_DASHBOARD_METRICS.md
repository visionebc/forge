<!-- group: 3 · Research & protection -->
# Dashboard metric definitions

All values are SQL over FORGE's own tables at page load (`web/pages.rs::dashboard`).

| Metric | Definition |
|---|---|
| CVEs tracked | `count(*) FROM cves` |
| in CISA KEV | `cves.kev = true` (from the KEV catalogue) |
| enriched from NVD | `cves.nvd_fetched_at IS NOT NULL` |
| New KEV (7 days) | `kev_date_added >= current_date - 7` (CISA's dateAdded, not FORGE's ingest time) |
| Open research cases | `research_cases.status <> 'closed'` |
| Signatures / pending approval | `count(signatures)` / `state = 'pending_approval'` |
| Validation runs | `validation_runs` by status (`passed`, `failed`, `error`) |
| Signed packages / revoked | `packages.revoked_at IS NULL` / `IS NOT NULL` |
| AI proposals awaiting review | `ai_tasks.status='succeeded' AND review_state='pending'` |
| Measured firmware profiles | `capability_profiles.source_kind='probe'` |
| Coverage verified by test | `coverage.state='verified_by_test'` |
| CVEs by mitigation applicability | `GROUP BY cves.mitigation_class` (heuristic unless `mitigation_source='human'`) |
| FP/FN per day | sum of `summary.fp` / `summary.fn_` of passed+failed runs per day of `finished_at` |
| Mean p95 latency | mean of `summary.p95_ms` of runs finished in the last 7 days — curl `time_total` measured inside the lab container (engine + loopback), not production latency |
