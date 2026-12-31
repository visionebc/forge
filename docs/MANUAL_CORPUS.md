<!-- group: User manual -->
<!-- screen: corpus.html -->
# Test corpus

All the example requests that FORGE uses to test rules. Some are attacks that must be stopped; many are normal requests that must get through. This page is for looking; you add examples in each signature.

> **Where to find it:** Engineering › Test corpus.  
> **Who can use it:** everybody.

![The test corpus](../static/manual/corpus.webp)

1. **Column filters.** Choose what you want to see.
2. **Request.** What is sent.
3. **Expect.** *block* or *allow*.

## What the two collections are

| Collection | What it is |
|---|---|
| **benign-baseline** | Normal requests that come with FORGE. **Every** rule is tested against all of them |
| **signature** | Examples that somebody wrote for one rule |

## Use it to learn

Before you write your own examples, look at those of others: in the column **Kind** choose **evasion**. You see in how many ways the same attack can be written.

To add one, open the [signature](MANUAL_SIGNATURE.md) and use *Add test case*.
