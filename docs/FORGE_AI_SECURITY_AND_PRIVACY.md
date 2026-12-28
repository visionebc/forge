<!-- group: 6 · AI -->
# AI security & privacy

| Risk | Control (implemented) |
|---|---|
| Prompt injection from advisories, request samples, logs, model output | Policy prompt is separate and authoritative; all record data wrapped in `<untrusted>`; operator instruction labelled trusted; **no tools are exposed to models** — a model can only return text |
| Model output changing state | Impossible directly: outputs are stored as proposals; accept is a human POST with CSRF + RBAC; structured artifacts validated server-side; lifecycle gates still apply |
| Self-approval by AI | AI is never a lifecycle actor; accepted AI artifacts are authored by the accepting human, who then cannot approve them (SoD) |
| Secrets in context | `forge_core::redact` before every call; count stored per task; secrets live encrypted and are never loaded into context builders |
| Knowledge base showing something the reader may not see | it holds only what every signed-in user can already open (docs, controls, capabilities, cases, signatures, CVEs); chats, HTTP history and findings are never indexed; passages are redacted when stored and wrapped as `<untrusted>` |
| Restricted data to hosted providers | hosted providers refused unless `ai.allow_hosted`; default off |
| Untraceable AI actions | every task: initiator, agent, provider, model, prompt hash, subject, tokens, duration, redactions, reviewer, decision; audit rows `ai.task.*` |
| Hallucinated facts | policy demands citations of record fields; reviewer sees output next to the source record; rejection reason stored |

Not implemented: golden-dataset evaluation harness and automated prompt-regression scoring (acceptance/rejection counts per model are tracked on the AI page as a first quality signal).
