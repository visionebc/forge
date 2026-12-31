<!-- group: User manual -->
<!-- screen: findings.html -->
<!-- screen: finding.html · One finding · One problem: what it is, what can happen, how to repair it and the proofs. When it is complete, move it to ready, and a person with permission confirms or rejects it. -->
# Findings

The list of the problems that were found in the tests. Each one says what it is, how serious it is, how to repair it and with which proof. The report for the client is made from this list.

> **Where to find it:** Pentest › Findings.  
> **Who can use it:** everybody can look. Writing needs `engagements.edit`; confirming needs `findings.validate`.

![The list of findings](../static/manual/findings.webp)

1. **New finding.**
2. **Severity.** How serious it is.
3. **Status.** Only *validated* is confirmed.
4. **Source.** Found by a person, by a tool or proposed by the AI.

## Write one

1. Click **New finding**. Choose the engagement and write a title that says the problem, for example *Any customer can read the orders of others*.
2. Click **Create** and complete it:

![One finding](../static/manual/finding.webp)

1. **Lifecycle.** The buttons that move it on.
2. **Description.** How to repeat it, step by step.
3. **Impact.** What somebody could do with it.
4. **Recommendation.** How to repair it.
5. **Evidence.** Choose a proof and click **Attach evidence**.

Then:

1. Click **Save**, and then **Move to ready**.
2. A person with permission reads it, tries it and clicks **Move to validated** or **Move to rejected**.

## How serious is it?

| Severity | Example |
|---|---|
| **critical** | Anybody can take over the server |
| **high** | Anybody can read the data of the customers |
| **medium** | It needs an account, or the help of a victim |
| **low** | It gives an attacker some information |
| **info** | Not a danger today, but good to know |
