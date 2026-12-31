<!-- group: User manual -->
# Prove a rule on a FortiWeb (PoC)

A rule that passed in the laboratory may still fail on your device, for example because no policy uses it. The proof sends the attack through the real FortiWeb and reads its log. It only passes if **your** rule stopped every attack and no normal request.

> **Where to find it:** inside a research case › *PoC on a FortiWeb*.  
> **Who can use it:** `research.edit` and `signatures.validate`.

![The proof of a case, with the result of each request](../static/manual/poc.webp)

1. **Where.** The rule and the FortiWeb where SATOM installed it.
2. **Target.** The website behind that FortiWeb.
3. **Request to prove.** Optional: the exact attack you want to see stopped.
4. **Run the PoC.**
5. **The result.** One line for each request.

## Before you start

- SATOM has installed the package with your rule on the FortiWeb.
- The website is registered as an [asset in ARES](MANUAL_ARES_ASSETS.md), and its engagement is authorised.

## Run it

1. Choose **Where** and **Target**.
2. If you have the real attack, write it in **Request to prove**, for example `GET /cgi-bin/.%2e/.%2e/etc/hosts`. FORGE sends it exactly as you wrote it.
3. Click **Run the PoC**. The case changes to **poc**.
4. Wait up to two minutes. The device writes its log a little later, and FORGE reads it several times.

## Read the result

| Result | Meaning | What now |
|---|---|---|
| The case is **checked** | Every attack was stopped by your rule, nothing normal was touched | Ask for the approval |
| Back to **analysis**, *not blocked* | The device saw the attack and let it through | The rule only warns, or the policy is in monitor mode. Correct it in SATOM |
| Back to **analysis**, an attack is missing | The rule did not recognise it | Correct the rule |
| Back to **analysis**, a normal request was stopped | The rule is too strict | Make it more precise |
| **error** | FORGE could not read the log | Nothing was decided. Try again |
