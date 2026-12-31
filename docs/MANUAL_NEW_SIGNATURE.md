<!-- group: User manual -->
<!-- screen: signature_new.html -->
# New signature

Here you write a new rule. The page is already filled with a working example, so you never start from zero: change the example, give it a name and create the draft.

> **Where to find it:** Engineering › Signatures › **New signature**, or the button inside a research case.  
> **Who can use it:** `signatures.edit`.

![The form of a new signature](../static/manual/new_signature.webp)

1. **Slug.** A short name with small letters, digits and hyphens, for example `apache-dot-segments`.
2. **Research case.** The case it belongs to.
3. **Canonical document.** The rule itself, written as JSON.
4. **Create draft.**

> **You do not write JSON?** Let the AI do it. In a [research case](MANUAL_CASE.md), run the **Signature Engineer** and accept its proposal in [AI review](MANUAL_AI_REVIEW.md). You get the same draft.

## Write it by hand

1. Write the **Slug** and choose the **Research case**.
2. In the document, change these parts of the example:

| Part | What to write |
|---|---|
| `name` | A title for people |
| `description` | What it stops, in one or two sentences |
| `severity` | `low`, `medium`, `high` or `critical` |
| `references` | The CVE number and the page of the maker |
| `detection` | Where to look and what to look for. See below |

3. Click **Create draft**. If something is wrong, FORGE says exactly what, and nothing is lost.

## The heart of the rule: where and what

A rule is one or more questions about the request. Each question has three parts:

| Part | The question | Examples |
|---|---|---|
| **target** | Where do I look? | the address, a parameter, a header, the body |
| **transformations** | Do I clean the text first? | decode `%2e` to a dot, change to small letters |
| **operator** and **pattern** | What do I look for? | a text, or a regular expression |

For our example the rule asks: *in the address, exactly as it arrived, is there `.%2e/`?*

All parts and allowed values are in the [signature format](FORGE_SIGNATURE_FORMAT.md).

## Tips for a good rule

- Look for what **every** attack needs, not for one example of it.
- Look in **one place**. A rule that searches everywhere stops normal visitors.
- Add test examples right away: [One signature](MANUAL_SIGNATURE.md) › *Test corpus*.
