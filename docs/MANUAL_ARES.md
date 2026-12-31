<!-- group: User manual -->
<!-- screen: ares.html -->
# ARES: prove that a protection works

ARES sends small, authorised tests to your lab devices and tells you if the protection really works. This page is the summary: what passed, what failed and what has to be tested again.

> **Where to find it:** Validation › ARES.  
> **Who can use it:** everybody can look. Testing needs `range.run`.

![The ARES overview](../static/manual/ares.webp)

1. **New test** and **Stop everything**. The second one stops all tests of everybody, at once.
2. **The menu of ARES.**
3. **The numbers** of the last 30 days.
4. **Proven protection.** For each application, what is proven.

## Why it exists

A device can say "protected" and still let an attack through: a policy that is not used, a mode that only watches, a rule that was switched off. ARES does what an inspector does with a fire door. It does not read the label; it tries the door.

## The parts

```mermaid
flowchart LR
  F[FORGE<br/>gives the order] --> R[Runner<br/>sends the requests] --> D[Your device<br/>stops or lets through] --> T[Target<br/>notes what arrived]
  T --> V[Verdict]
  D -- its log --> V
  class F app
  class R lab
  class D ext
  class T lab
  class V app
```

| Part | What it is |
|---|---|
| **Runner** | A small program on another computer. It sends the test traffic |
| **Asset** | The application to test, with its device in front |
| **Target** | A harmless test server behind the device. It says what really arrived |
| **Scenario** | A ready set of test requests |
| **Test** | One run of all that, with a verdict |

## What the verdict means

| Verdict | Meaning | What to do |
|---|---|---|
| **passed** | The protection did what it should | Nothing |
| **failed** | It did not | Open the test and read why |
| **inconclusive** | ARES could not be sure | Read the reason, correct it and repeat. **It is never a pass** |

A proof does not last for ever. When the firmware or the settings of the device change, or after 90 days, the table asks you to repeat it.

## The first time

1. An administrator registers a [runner](MANUAL_ARES_RUNNERS.md) and switches ARES on.
2. Somebody creates an [asset](MANUAL_ARES_ASSETS.md).
3. You make [your first test](MANUAL_ARES_NEW.md).
