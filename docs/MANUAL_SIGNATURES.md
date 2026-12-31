<!-- group: User manual -->
<!-- screen: signatures.html -->
# Signatures

The library of all the rules your team has written: signatures that recognise an attack, and device controls such as limits or lists. Each line shows how far the rule is on its way to a device.

> **Where to find it:** Engineering › Signatures.  
> **Who can use it:** everybody can look. Writing needs `signatures.edit`.

![The list of signatures](../static/manual/signatures.webp)

1. **New signature** writes a rule from an example. **New device control** opens the list of other protections.
2. **Slug.** The short name. Click it to open the rule.
3. **For.** The device it is made for.
4. **State.** How far it is.
5. **Last run.** The result of the newest test.

## The way of a rule

```mermaid
flowchart LR
  A[draft] --> B[testing] --> C[validated] --> D[pending approval] --> E[approved] --> F[published]
  D -. rejected .-> A
  class A,B app
  class C lab
  class D,E human
  class F app
```

| State | Meaning | Who moves it on |
|---|---|---|
| **draft** | Just written, or changed | The author, by testing it |
| **testing** | A test runs, or the last one failed | FORGE |
| **validated** | It passed the test | The author asks for approval |
| **pending approval** | It waits for a second person | A reviewer who is not the author |
| **approved** | It may go into a package | Whoever builds packages |
| **published** | It is in a signed package | SATOM installs it |
| **revoked** | Withdrawn. Do not use it | – |

If you change a rule, it becomes a **draft** again. That is on purpose: nobody can change a rule after it was approved.

## What to do here

- Look for lines in **pending approval**: they wait for a person.
- Look for **failed** in *Last run*: they need a correction.
- To write a new rule, see [New signature](MANUAL_NEW_SIGNATURE.md).
