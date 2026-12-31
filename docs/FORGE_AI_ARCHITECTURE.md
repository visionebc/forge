<!-- group: 6 · AI -->
# AI architecture

```mermaid
sequenceDiagram
  participant H as Researcher
  participant W as FORGE web
  participant Q as Job queue<br/>PostgreSQL
  participant R as ai::run_task
  participant P as AI provider
  H->>W: Run an agent (CSRF + permission)
  W->>Q: Task and job, audited
  Q->>R: Claim (survives a restart)
  R->>R: Policy check, build context, REDACT, wrap as untrusted
  R->>P: Policy + agent prompt (its hash is kept)
  P-->>R: Text and token count
  R->>R: Extract the JSON and validate it
  R-->>Q: Output, artifact, problems, tokens, time
  H->>W: Accept or reject (an invalid artifact cannot be accepted)
  W->>W: Accept: a draft in the person's name, or the tasks of an ATLAS plan
```

- Providers: `crates/forge-server/src/ai.rs` (`chat`, `test_provider`). Capability matrix stored per provider from the last test; FORGE uses chat + prompted JSON, and embeddings for the knowledge base (no tool calling, no streaming).
- Agents: `crates/forge-server/src/agents.rs` — 12 agents, skills and prompts in code, versioned by hash and upserted into `ai_agents` at start.
- Knowledge base of the ATLAS chat (`crates/forge-server/src/knowledge.rs`, table `knowledge`): job `knowledge_index` (every scheduler tick, 10 min) cuts documentation, controls, capabilities, cases, signatures and CVEs into passages, redacts them, and embeds only what changed. `chat::answer` calls `knowledge::search` before the model: the nearest passages by cosine plus PostgreSQL full text, merged by rank (words count half), 8 passages, at most 4 of them CVEs. Vectors are plain `real[]` compared in the server: no extension, no extra service. Without an embedding provider only the words remain.
- Every task records: initiator, agent, provider, model, prompt hash, subject, instruction, redaction count, output, artifact, issues, tokens, duration, reviewer, decision.
- Tested with `qwen3:14b` and `qwen2.5-coder:32b` on a self-hosted Ollama.

Verified run (2026-12-20, qwen3:14b): ATLAS plan 30 s (1072/313 tokens) → accepted → 3 delegated specialist tasks executed; CVE Researcher 22 s; QA Engineer 52 s → **rejected by the human reviewer** (duplicated the benign corpus, malformed PoC).
