<!-- group: User manual -->
<!-- screen: ai_review.html -->
<!-- screen: ai_task.html · One AI task · One answer of an AI agent. Read it, compare it with the real data, and decide: Accept uses it in your name, Reject puts it aside. Nothing changes until you decide. -->
# AI review

The answers of the AI that wait for a person. Nothing that the AI writes takes effect before somebody reads it here and accepts it.

> **Where to find it:** Research › AI review. A mark in the menu says that something is waiting.  
> **Who can use it:** everybody can look. Deciding needs `ai.run`.

![The list of AI proposals](../static/manual/ai_review.webp)

1. **Agent.** Which specialist wrote it.
2. **Subject.** The CVE, case or signature it is about.
3. **Review.** Opens the answer.

## Decide about an answer

![One answer of an agent](../static/manual/ai_task.webp)

1. **Model output.** What the AI wrote.
2. **Accept** or **Reject**.

Do this:

1. Read the answer slowly. Compare numbers, versions and names with the CVE or the case.
2. If it proposes a new signature, write a short name in **Slug for the new signature**.
3. Click **Accept** if it is right, or write a reason and click **Reject**.

## What happens when you accept

| The agent wrote | Then |
|---|---|
| A note | It is added to the notes of the case |
| A signature | A new draft in your name. You still have to test it, and **another person** approves it |
| Test cases | They are added to the signature |
| A plan of ATLAS | Each specialist of the plan starts its part. Each answer comes back here |

*Accept* is grey when the proposal has mistakes in its format. Reject it, or ask the agent again.

## Ask an agent for help

At the bottom of every CVE, case and signature there is a box called **AI assistance**. Choose the agent, write what you want it to look at, and click **Run**.

| You need | Agent |
|---|---|
| A summary of the hole | CVE Researcher |
| Why it happens and what can stop it | Vulnerability Analyst |
| A rule | Signature Engineer |
| Examples to test a rule | QA Security Engineer |
| A second look before the approval | Security Reviewer |
| You do not know | ATLAS: it makes a plan and shares the work |
