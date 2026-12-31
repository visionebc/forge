<!-- group: User manual -->
<!-- screen: research_trace.html -->
# Full trace

The complete record of a case: every request FORGE sent, every answer it received and every decision, in order and with the time. Use it when you need to understand or to show exactly what happened.

> **Where to find it:** inside a research case › *PoC on a FortiWeb* › **Full trace**.  
> **Who can use it:** everybody.

![The trace of a case](../static/manual/trace.webp)

1. **Download JSON.** Saves everything in a file, for an auditor or for support.
2. **Calls step by step.** Click a line to open it.
3. **Jobs, AI agents, Lab validations and Audit trail.** The rest of the record, further down.

## How to read a line

Each line says when, what kind of step, who asked whom, the answer and how long it took. The most common steps:

| Step | What happened |
|---|---|
| `poc.start` | Somebody started a proof |
| `poc.request` | FORGE sent one request through the FortiWeb |
| `satom.attack_log` | SATOM gave FORGE the log of the device |
| `satom.fortiweb` | What SATOM asked the FortiWeb for that |
| `fortiweb.backend` | Where the FortiWeb sends the visitors. Read from its settings |
| `poc.verdict` | The decision, with its reason |
| `ai.chat` | A question to the AI and its answer |

## Example: why did a proof fail?

1. Look for the last `poc.verdict`. It says which request failed.
2. Open the `poc.request` with that number. You see what was sent and what came back.
3. Open `satom.attack_log`. If the request is not there, the device did not see an attack in it.
