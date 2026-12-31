<!-- group: User manual -->
<!-- screen: ares_runs.html -->
# List of tests

Every test that ARES has done or is doing now, the newest first. Use the filters to find those that failed or those that wait for an approval.

> **Where to find it:** Validation › ARES › **Tests**.  
> **Who can use it:** everybody.

![The list of ARES tests](../static/manual/ares_runs.webp)

1. **Filters:** verdict or state, kind and asset.
2. **Verdict** and **Reason.** The reason says in one sentence what happened.
3. **The number.** Click it to open the test.

## What the states mean

| State | Meaning |
|---|---|
| **awaiting approval** | Another person has to say yes |
| **queued** | It waits for the runner |
| **running** | It is sending |
| **collecting** | Finished. FORGE waits for the log of the device |
| **done** | There is a verdict |
| **stopped** | A person or a safety limit stopped it |
| **rejected**, **expired** | Nobody approved it |

## Every morning

1. Choose **failed** in *Verdict or state*.
2. Open each one and read the reason.
3. A mark **worse** means that it worked before and does not now: look at what changed in the device.
