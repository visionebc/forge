<!-- group: User manual -->
<!-- screen: manual.html -->
# Manual Lab

The start page for testing a website by hand. Choose the permission you work with, and you see what you may test, the tools, and what was done last.

> **Where to find it:** Pentest › Manual Lab.  
> **Who can use it:** everybody can look. The tools need `engagements.edit` and an authorised engagement.

![The Manual Lab](../static/manual/lab.webp)

1. **Engagement.** The permission you work with.
2. **Scope.** What you may test.
3. **Tools.**
4. **Ask ATLAS.** Suggests the next step.
5. **Recent activity.**

## Which tool do I use?

| I want to… | Tool |
|---|---|
| Record what my browser does | [Proxy](MANUAL_PROXY.md) |
| Change one request and send it again | [Repeater](MANUAL_REPEATER.md) |
| Try many values in the same place | [Fuzzer](MANUAL_FUZZER.md) |
| See everything that was sent | [HTTP history](MANUAL_HISTORY.md) |
| Keep a proof | [Evidence](MANUAL_EVIDENCE.md) |
| Write down a problem | [Findings](MANUAL_FINDINGS.md) |

## The usual way

1. Prepare the [engagement](MANUAL_ENGAGEMENTS.md).
2. Start the [proxy](MANUAL_PROXY.md) and use the website as a normal visitor.
3. In the [history](MANUAL_HISTORY.md) look for something interesting: a form, a number in the address, a search box.
4. Send it to the [Repeater](MANUAL_REPEATER.md) and change one thing.
5. If the answer is strange, save it as [evidence](MANUAL_EVIDENCE.md) and write a [finding](MANUAL_FINDINGS.md).
6. At the end, print the [report](MANUAL_PENTEST_REPORT.md).
