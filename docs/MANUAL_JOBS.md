<!-- group: User manual -->
<!-- screen: jobs.html -->
# Background jobs

The work FORGE does behind the scenes: fetching lists, testing rules, asking the AI. Look here when something you started seems to take too long.

> **Where to find it:** the list icon at the bottom of the menu, beside *Settings*.  
> **Who can use it:** everybody can look.

![The list of background jobs](../static/manual/jobs.webp)

1. **Kind.** What the job does.
2. **Status.** How it is going.
3. **Attempts.** FORGE tries again by itself when something fails, up to the second number.
4. **Last error.** Why it failed.

You have nothing to press here. The page refreshes every 10 seconds.

## What the kinds mean

| Kind | What it does |
|---|---|
| `kev_sync`, `epss_sync`, `nvd_enrich` | Fetch the public lists of security holes |
| `validate_…` | Tests a signature or a control |
| `ai_task`, `ai_chat` | Waits for the answer of the AI |
| `poc_send`, `poc_check` | Sends a proof to a FortiWeb and reads its log |
| `fuzz_run` | A run of the fuzzer |
| `knowledge_index` | Updates what ATLAS knows |

## What to do with a failed job

1. Read **Last error**. It usually says it clearly: no connection, wrong password, no answer.
2. Correct the cause.
3. Start the action again from its own screen. Jobs that send traffic never start again by themselves.
