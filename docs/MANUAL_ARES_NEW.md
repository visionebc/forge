<!-- group: User manual -->
<!-- screen: ares_new.html -->
<!-- screen: ares_plan.html · The plan of a test · Nothing has been sent yet. This page says exactly what the test will do, how much it will send and when it stops by itself. Read it, and then start the test or go back. -->
# Make a new test

Choose what you want to know about a protection, and ARES prepares the test. Nothing is sent when you fill in this page: first you see a plan, and you decide after reading it.

> **Where to find it:** Validation › ARES › **New test**.  
> **Who can use it:** `range.run`. The asset must have an authorised [engagement](MANUAL_ENGAGEMENTS.md).

![The form of a new test](../static/manual/ares_new.webp)

1. **The kind of test.** What do you want to know?
2. **Asset.** What is tested.
3. **Scenarios.** Which attacks are tried.
4. **How much.** Leave the values that are there.
5. **It stops by itself when.** The safety limits.
6. **See the plan.**

## Your first test

1. Leave **Security checks** selected. It is the most useful one and sends only some dozens of requests.
2. Choose the **Asset**.
3. Leave everything else as it is, and click **See the plan**.
4. Read the plan.

![The plan of a test](../static/manual/ares_plan.webp)

1. **The size** of the test: R0 is a few requests, R1 is moderate load, R2 needs another person.
2. **What** will be done, and to which address.
3. **Checks.** All must be green.
4. **Start.**

5. Click **Start**. The page of the [test](MANUAL_ARES_RUN.md) opens and shows the result after a short time.

## Which kind of test?

| Your question | Kind |
|---|---|
| Does the device stop attacks, and let everybody else in? | **Security checks** |
| How does it behave with many visitors? | **Load** |
| What happens when a server behind it fails? | **Failure of a server** |
| Does the limit of requests work? | **Rate limit** |
| Does it tell people from robots? | **Bot mitigation** |
| Are encryption and certificate in order? | **TLS** |
| Does it refuse calls that break the rules of the API? | **API contract** |
| How fast is the network? | **TCP**, **UDP**, **DNS** |

## When a second person is needed

Tests marked **R2** look for the limit of the device or simulate a failure. The button says **Ask for approval**, and another person decides on the page of the test.

## If something goes wrong

- **A check in the plan is red.** It says why: the authorisation has ended, the address is outside the scope, no runner reaches it. Correct that first.
- **There is no asset in the list.** Create one in [Assets](MANUAL_ARES_ASSETS.md).
