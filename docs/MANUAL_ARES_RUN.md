<!-- group: User manual -->
<!-- screen: ares_run.html · One ARES test · The result of one test: the verdict with its reason, every request with what happened to it, and the state of the device at that moment. From here you repeat it, compare it or download the proof. -->
<!-- screen: ares_compare.html · Compare two tests · Two tests side by side, to see what is better or worse now. Compare the same test before and after a change in the device; different tests cannot be compared well. -->
# Read the result of a test

This page tells you if the protection works and how ARES knows it. Read the sentence at the top first; the rest of the page is the proof.

> **Where to find it:** Validation › ARES › Tests › click a number.  
> **Who can use it:** everybody can look.

![The result of a test](../static/manual/ares_run.webp)

1. **Verdict** and **reason.**
2. **Test again**, or download the proof as PDF, CSV or signed file.
3. **Every request.** What was sent and what happened to it.
4. **Outcome.**

## What the outcome of a request means

| Outcome | In plain words | Good? |
|---|---|---|
| **blocked** | The attack was stopped, and the device wrote it in its log | Yes |
| **got through** | A normal request reached the server | Yes |
| **blocked, not logged** | Stopped, but the log says nothing. Nobody would notice an attack | Not quite |
| **only detected** | The device saw it and let it in | Only if you wanted it so |
| **not detected** | The attack arrived and nobody noticed | **No** |
| **false positive** | A normal visitor was refused | **No** |
| **unknown** | ARES could not find out | Repeat the test |

## A test failed. What now?

1. Find the lines **not detected** or **false positive**.
2. Open the text in **Logged** to see which rule of the device acted.
3. Correct the device in SATOM. The most frequent causes: the policy only watches, the type of attack is switched off, or an exception is too wide.
4. Click **Test again**.
5. If it cannot be solved today, click **Create a finding**, so that nobody forgets it.

*Ask the AI*, at the bottom, explains the result in other words. The verdict does not come from the AI.

## A test is inconclusive

| Reason you may read | What to do |
|---|---|
| The log of the device could not be read | Check in *Settings › Integrations* that SATOM answers |
| The runner was too slow | Test with fewer requests per second |
| Nothing arrived, not even the normal requests | The application is down, or the address of the asset is wrong |

## Compare before and after

At the bottom choose the older test in **Compare with** and click **Side by side**.

![Two tests side by side](../static/manual/ares_compare.webp)

1. The two tests, each with its verdict.
2. The lines marked **different** are what changed.
