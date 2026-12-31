<!-- group: User manual -->
<!-- screen: research.html · Inside a research case · The folder of one investigation: your analysis, the rules that came from it, notes, and the proof on a real device. Work from top to bottom; when the proof passes, somebody approves and closes the case. -->
# Inside a research case

The folder of one investigation. Here you write what you learn, create the rule, prove it and close the case.

> **Where to find it:** Research › Research cases › click a title.  
> **Who can use it:** everybody can look. Changing needs `research.edit`; closing needs `research.close`.

![A research case](../static/manual/case.webp)

1. **Analysis.** Status, how sure you are, and five boxes to fill.
2. **Linked CVEs.** The holes this case is about.
3. **Signatures from this case.** The rules, and the button to write a new one.
4. **Notes.** A diary. Notes accepted from the AI are marked.
5. **PoC on a FortiWeb.** The proof on a real device.

## Work through a case

1. Set **Status** to *analysis* and fill the boxes. You do not need all of them on the first day:

| Box | The question it answers |
|---|---|
| **Summary** | What happens, in two sentences? |
| **Affected / fixed versions** | Which versions have the hole, and which one repairs it? |
| **Root cause** | What is the mistake in the program? |
| **Attack preconditions** | What does the attacker need: an account, a certain setting? |
| **Mitigation feasibility** | Can a WAF, an IPS or a setting stop it? |

2. Click **Save**.
3. Click **New signature for this case**, or ask the AI in **AI assistance**. The *Vulnerability Analyst* helps with the root cause and the *Signature Engineer* proposes a rule.
4. Write what you find in **Notes** and click **Add note**.
5. When the rule is approved, packed and installed by SATOM, [prove it on a FortiWeb](MANUAL_POC.md).
6. When the status is **checked**, a person with permission reads the proof and clicks **Approve & close**.

## If something goes wrong

- **I cannot choose *poc* or *checked*.** FORGE sets them by itself when a proof runs.
- **I cannot close the case.** Only a checked case can be approved. An administrator can close one without a proof, and that is recorded.
