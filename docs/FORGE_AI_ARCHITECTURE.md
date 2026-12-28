<!-- group: 6 · AI -->
# AI architecture

```mermaid
sequenceDiagram
  participant H as Human (researcher)
  participant W as FORGE web
  participant Q as Job queue (PostgreSQL)
  participant R as ai::run_task
  participant P as Provider (Ollama / OpenAI-compatible / Anthropic)
  H->>W: Run agent on subject (CSRF + RBAC)
  W->>Q: ai_tasks row + job (audited)
  Q->>R: claim (SKIP LOCKED, retries, survives restart)
  R->>R: policy check (hosted allowed?) · build context · REDACT · wrap <untrusted>
  R->>P: system = POLICY + agent prompt (hash recorded)
  P-->>R: text + token usage
  R->>R: extract JSON · validate (signature schema / tests / plan)
  R-->>Q: output + artifact + issues + tokens + ms (audited)
  H->>W: Accept / Reject (accept blocked if artifact invalid)
  W->>W: Accept → draft artifact authored by H (lifecycle gates still apply) · ATLAS plan → delegated tasks enqueued
```

- Providers: `crates/forge-server/src/ai.rs` (`chat`, `test_provider`). Capability matrix stored per provider from the last test; FORGE uses chat + prompted JSON, and embeddings for the knowledge base (no tool calling, no streaming).
- Agents: `crates/forge-server/src/agents.rs` — 12 agents, skills and prompts in code, versioned by hash and upserted into `ai_agents` at start.
- Knowledge base of the ATLAS chat (`crates/forge-server/src/knowledge.rs`, table `knowledge`): job `knowledge_index` (every scheduler tick, 10 min) cuts documentation, controls, capabilities, cases, signatures and CVEs into passages, redacts them, and embeds only what changed. `chat::answer` calls `knowledge::search` before the model: the nearest passages by cosine plus PostgreSQL full text, merged by rank (words count half), 8 passages, at most 4 of them CVEs. Vectors are plain `real[]` compared in the server: no extension, no extra service. Without an embedding provider only the words remain.
- Every task records: initiator, agent, provider, model, prompt hash, subject, instruction, redaction count, output, artifact, issues, tokens, duration, reviewer, decision.
- Tested with `qwen3:14b` and `qwen2.5-coder:32b` on a self-hosted Ollama.

Verified run (2026-12-20, qwen3:14b): ATLAS plan 30 s (1072/313 tokens) → accepted → 3 delegated specialist tasks executed; CVE Researcher 22 s; QA Engineer 52 s → **rejected by the human reviewer** (duplicated the benign corpus, malformed PoC).
