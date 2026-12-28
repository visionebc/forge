<!-- group: 6 · AI -->
# AI workflow reference

AI assistance is embedded in each module (panel "AI assistance" on CVE, research case and signature pages), not a separate chatbot.

| Lifecycle stage | Where | Typical agent | Output → effect after human acceptance |
|---|---|---|---|
| CVE triage | CVE page | cve-researcher | note |
| Research planning | Research case | **atlas** | plan → delegated specialist tasks |
| Vulnerability analysis | Research case | vulnerability-analyst | research note |
| Lab preparation | Research case | poc-engineer | research note (plan only, never executed) |
| Pattern extraction | Research case / signature | attack-pattern-analyst | note |
| Signature generation | CVE / research / signature | signature-engineer | new signature (generated) / new version (draft) |
| Compatibility review | Signature | compat-engineer | note (sees adapter renderings + compat results) |
| Test design | Signature | qa-engineer | test cases added to the corpus |
| Result analysis | Signature (context includes last runs with per-case evidence) | qa-engineer / security-reviewer | note |
| Release readiness | Signature | security-reviewer / workflow-orchestrator | note (cannot approve) |
| Documentation | any | docs-engineer | note |

## Task states

`queued → running → succeeded | failed | cancelled`, review `pending → accepted | rejected`. Transient provider errors are retried by the job queue (back-off); `fatal:` errors (policy refusal, unknown agent) fail immediately. Tasks interrupted by a restart are re-queued.

## Delegation (ATLAS)

ATLAS output is validated (`validate_plan`). Accepting it creates one child `ai_task` per delegated item with `parent_task_id`, same subject, instruction carrying the objective and acceptance criterion. Children are visible on the parent task page and each needs its own human review.
