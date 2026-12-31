<!-- group: User manual -->
<!-- screen: run.html -->
# Validation run

The result of one test of a rule. It shows every request that was sent and whether the rule did the right thing, so you can see exactly where it failed.

> **Where to find it:** Engineering › Signatures › a signature › *Validation* › click a run.  
> **Who can use it:** everybody.

![The result of a validation run](../static/manual/validation.webp)

1. **The verdict.** *passed* or *failed*.
2. **The four numbers.** See the next table.
3. **Per-case evidence.** One line for each request.

## The four numbers

| Number | Meaning | You want |
|---|---|---|
| **True positives** | Attacks that were stopped | all the attacks |
| **True negatives** | Normal requests that got through | all the normal ones |
| **False positives** | Normal requests stopped by mistake | **0** |
| **False negatives** | Attacks that got through | **0** |

## Find the mistake

1. Look in the column **Outcome** for **FP** or **FN**.
2. Read the name of that example, and go back to the signature.
3. For **FP**, make the rule more precise. For **FN**, make it see that form of the attack.
4. Save the new version and test again.

*not evaluated (parser 400)* means that the server refused the request before the rule saw it. It does not count. Write the example in another way.
