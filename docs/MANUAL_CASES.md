<!-- group: User manual -->
<!-- screen: research_list.html -->
# Research cases

The list of investigations. Each case is a folder about one security hole: what you learned, the rules you wrote and the proofs. Open one to continue, or start a new one.

> **Where to find it:** Research › Research cases.  
> **Who can use it:** everybody can look. Creating needs `research.edit`.

![The list of research cases](../static/manual/cases.webp)

1. **Active cases only.** Hides the closed ones. FORGE remembers it for you.
2. **New research case.**
3. **Title.** Click it to open the case.
4. **Status.** How far the work is.
5. **Review.** AI proposals that wait for a person.

## Start a case

1. Click **New research case**.
2. Write a title that everybody understands, for example *Apache 2.4.49: reading private files*.
3. Write the CVE numbers, with a comma between them.
4. Explain in **Summary** why it matters to you.
5. Click **Create case**.

It is easier from the [page of a CVE](MANUAL_CVE.md): the number is already filled in.

## What each status means

| Status | Meaning |
|---|---|
| **open** | Somebody has to begin |
| **analysis** | It is being studied |
| **mitigation** | The rule is being written |
| **poc** | FORGE is proving it on a device right now |
| **checked** | The device stopped the attack. Somebody has to approve it |
| **closed** | Finished |

Cases are closed, never deleted.
