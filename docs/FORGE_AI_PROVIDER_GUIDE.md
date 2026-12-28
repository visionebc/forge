<!-- group: 6 · AI -->
# AI provider guide (hosted vs self-hosted)

| Kind | Endpoint FORGE calls | Works with | Key |
|---|---|---|---|
| `ollama` | `POST {base}/api/chat` (`think:false`, temperature 0.2) · embeddings `POST {base}/api/embed` · test `GET /api/tags` | Ollama | none |
| `openai` | `POST {base}/v1/chat/completions` · embeddings `POST …/embeddings` · test: one word to the model, then `GET …/models` | OpenAI, vLLM, LocalAI, Ollama `/v1`, any compatible gateway | optional Bearer, or OAuth 2.0 client credentials |
| `anthropic` | `POST {base}/v1/messages` (`anthropic-version: 2023-06-01`) · test `GET /v1/models` | Anthropic API | `x-api-key` |

Add: AI & agents → Add provider (admin), or CLI `FORGE_AI_KEY=… forge provider-add <name> <kind> <base_url> <model> [hosted]`. Keys are encrypted at rest and never displayed again. **Test connection** records the model list and whether the configured model exists.

## A gateway with its own path, or with a client ID and secret

**Base URL** of an `openai` provider can be:

| You type | FORGE calls |
|---|---|
| `https://host` | `https://host/v1/chat/completions` |
| `https://host/any/path/v1` | `https://host/any/path/v1/chat/completions` |
| `https://host/any/path/chat/completions` | exactly that URL |

When it answers **404**, **Test** asks the usual paths (none, `/v1`, `/openai/v1`, `/openai`, `/api/v1`) under that address and its parents, on the same host and with the same credential. The first one that answers is saved as Base URL, and the audit log keeps the test result. If none answers, the message lists what it asked; if one exists with other model IDs, it lists them: delete the provider and add it again with the right **Model**.

**Client ID and secret** (Keycloak and similar): open *The gateway gives a client ID and a secret*, fill **Token URL** and **Client ID**, and put the secret in *API key or client secret*. FORGE sends `grant_type=client_credentials`, keeps the token in memory for 90 % of its `expires_in` (300 s when the answer does not say), and on a 401 signs in once more. The CLI cannot create this kind of provider.

If the gateway's certificate comes from a company CA, import that CA first in Settings → Trust store.

## Data policy

- Providers marked **hosted** are refused unless an admin enables "Allow sending (redacted) records to hosted providers".
- Before any call: regex redaction (private keys, `password=`/`token=`/`api_key=` values, Bearer tokens, `fmk_`/`forge_` tokens, `sk-` keys, AWS keys) — count stored per task.
- FORGE makes no claim about a hosted provider's retention/training terms: check the provider's current contract before enabling hosted use.
- Cost: FORGE records the tokens the provider reports and does **not** estimate money (self-hosted has no per-token price; hosted prices change).

## Tested configuration

Ollama with `qwen3:14b` (default) and `qwen2.5-coder:32b`, for example at `http://ollama.example.com:11434`; hosted providers disabled. If the model server is off, tasks fail with a connection error and are retried with back-off.
