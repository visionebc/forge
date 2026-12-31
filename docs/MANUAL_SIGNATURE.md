<!-- group: User manual -->
<!-- screen: signature.html · One signature · Everything about one rule: its text, its tests, how it looks for each device, its approval and its history. Work through the page from the examples to the test and then to the approval. -->
# One signature

The page of one rule. Here you add test examples, run the tests, ask for approval, and see how the rule looks on each device.

> **Where to find it:** Engineering › Signatures › click a name.  
> **Who can use it:** everybody can look. The buttons need `signatures.edit`, `signatures.validate` or `signatures.review`.

![The top of the page of a signature](../static/manual/signature.webp)

1. **State** and version.
2. **The next step.** A button for each step that is possible now.
3. **The parts of the page.** Click one to jump to it.
4. **The document.** *Edit → new version* changes it.

## Step 1. Add test examples

Go to **Test corpus** and open **Add test case**.

![Adding a test example](../static/manual/signature_corpus.webp)

1. **Name.** What the example shows.
2. **Kind.**
3. **The request:** method, path, query, headers and body.
4. **Add.**

| Kind | What it is | Must be |
|---|---|---|
| **positive** | The attack | stopped |
| **evasion** | The attack in disguise | stopped |
| **negative** | A normal request that looks similar | let through |
| **regression** | A case that went wrong once | what you choose in *Expected* |

FORGE always adds its own collection of normal requests. Your rule has to let all of them through.

## Step 2. Test it

![The tests of a signature](../static/manual/signature_validation.webp)

1. **Validate on modsecurity** and **Validate on coraza** test in a closed laboratory. Nothing leaves the server.
2. **Test on the lab FortiWebs** writes the rule to a lab device, reads it back and removes it.
3. **The runs.** Click one to see every request.

The rule passes only when every attack was stopped and no normal request was. Then the state becomes **validated**.

## Step 3. Ask for approval

1. Click **→ pending approval** at the top.
2. Tell your colleague. They open this page, go to **Review**, read the rule and its tests, and click **Approve** or **Reject**. To reject, they write the reason.

You cannot approve your own rule.

## How it looks on each device

**Renderings** shows the rule in the language of every device.

- **exportable**: it can go to that device.
- **not exportable**: the red lines say why.
- **measured**: FORGE has tried that firmware on a lab device.

## If something goes wrong

| What you see | What to do |
|---|---|
| *→ pending approval* does not appear | The current version has not passed a test yet |
| A normal request was stopped | The rule is too wide. Make the pattern more precise and test again |
| An attack got through | Look at the request in the run: is it written in another way than you expected? Add a transformation |
| After a change it is a draft again | That is right: test it and ask for approval again |
