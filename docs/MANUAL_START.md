<!-- group: User manual -->
# User manual: start here

This manual explains every screen of FORGE for somebody who has never used it. You do not need to be a security expert. Each page says what the screen is for, shows a picture of it with numbers, and tells you step by step what to do.

## What FORGE does, in plain words

Programs have security holes. When a hole becomes known, it gets a public number, for example **CVE-2021-41773**. The maker of the program repairs it with an update, called a *patch*, but installing patches takes time.

Meanwhile, a security device in front of the program (a **FortiWeb**, a **FortiGate** or a **FortiADC**) can stop the attack at the door. For that it needs a rule that recognises the attack.

FORGE is the workshop where that rule is made:

1. it tells you **which holes matter** most,
2. it helps you **write the rule**, with help from AI if you want,
3. it **tests** that the rule stops the attack and lets normal visitors in,
4. it makes **a second person approve** it,
5. it packs the rule in a **signed package** that SATOM installs on the device,
6. it **proves** afterwards that the protection really works.

```mermaid
flowchart TB
  A[A security hole is published<br/>CVE intelligence] --> B[You study it<br/>Research case]
  B --> C[You write the rule<br/>Signature or device control]
  C --> D[FORGE tests it<br/>Validation]
  D --> E[Another person approves it<br/>Review]
  E --> F[FORGE signs it<br/>Package]
  F --> G[SATOM installs it on the device]
  G --> H[ARES proves that it works]
  class A,C,F app
  class B,E human
  class D,H lab
  class G ext
```

## Which page do I read?

| I want to… | Read |
|---|---|
| Learn where things are | [Getting around](MANUAL_GETTING_AROUND.md) |
| Make a protection from beginning to end | [Your first protection](MANUAL_FIRST_PROTECTION.md) |
| Know what a word means | [Words used in FORGE](MANUAL_GLOSSARY.md) |
| See if a new hole is dangerous | [CVE intelligence](MANUAL_CVES.md) |
| Ask a question in my own words | [ATLAS chat](MANUAL_ATLAS.md) |
| Prove that a protection works | [ARES overview](MANUAL_ARES.md) |
| Test a client's website by hand | [Manual Lab](MANUAL_LAB.md) |
| Add a person or change a setting | [Users](MANUAL_USERS.md) and the other *Settings* pages |
| Solve a problem | [When something does not work](MANUAL_PROBLEMS.md) |

## Help inside every screen

Beside the title of every screen there is an **ⓘ** icon. Put the mouse on it, or tap it, and FORGE tells you what the screen is for. The link inside opens the page of this manual for that screen.

![A FORGE screen with the information box open](../static/manual/help.webp)

1. The ⓘ icon beside the title.
2. The explanation, with the link to the manual.

## Three things to know before you begin

- **You cannot break a device from here.** FORGE never changes a production device. SATOM installs the packages, and its operator decides. The only devices FORGE writes to are the *lab devices* that an administrator registered for tests.
- **A button is missing?** Your account does not have that permission. See [Profile](MANUAL_PROFILE.md).
- **A rule is not a repair.** It gives you time. The program still needs its patch.
