<!-- group: User manual -->
# Your first protection, from beginning to end

This page follows one real example through all of FORGE. Read it once to understand the way; each step has a link to the page with the details.

**The example.** Version 2.4.49 of the Apache web server has a hole, CVE-2021-41773. An attacker writes `.%2e/` in the address of the page and reads files that should be private. You want your FortiWeb to stop those requests.

You need two people: one who writes the rule and one who approves it. FORGE does not let the same person do both.

## 1. Find the hole

1. Open **Research › CVE intelligence**.
2. Write `CVE-2021-41773` in **Search** and press Enter.
3. Click the number.

Look at *Mitigation applicability*. **waf mitigable** means that a web firewall can stop it. Good: it is worth going on. ([One CVE](MANUAL_CVE.md))

## 2. Open a case

1. On the same page, click **Open research case**.
2. Give it a title and click **Create case**.

The case is the folder where everything about this hole stays together. ([Inside a case](MANUAL_CASE.md))

## 3. Write the rule

You have two ways.

- **With AI, the easy way.** In the case, go to *AI assistance*, choose **Signature Engineer** and click **Run**. After a minute, open the task, read the proposal, write a short name in *Slug for the new signature* and click **Accept**. ([AI review](MANUAL_AI_REVIEW.md))
- **By hand.** Click **New signature for this case** and change the example. ([New signature](MANUAL_NEW_SIGNATURE.md))

Either way you now have a **draft**.

## 4. Add examples for the test

Open the draft and go to **Test corpus**. Add at least:

- one **positive**: a request that is the attack, and must be stopped;
- one **evasion**: the same attack written in another way;
- one **negative**: a normal request that looks similar and must get through.

## 5. Test it

In **Validation**, click **Validate on modsecurity** and then **Validate on coraza**. Both must say **passed**. If one says *failed*, the page of the run shows which request went wrong. Correct the rule or the example and test again. ([Validation run](MANUAL_VALIDATION.md))

## 6. Ask for approval

At the top of the signature, click **→ pending approval**.

Now **the other person** opens the same signature, goes to **Review**, reads it and clicks **Approve**. ([One signature](MANUAL_SIGNATURE.md))

## 7. Make the package

1. Open **Release › Packages**.
2. Tick the signature, write a name and a version such as `1.0.0`.
3. Click **Build & sign**. ([Packages](MANUAL_PACKAGES.md))

## 8. Install it, in SATOM

This step is not in FORGE. In SATOM, open *WAF › FORGE › Signatures*, choose the FortiWeb and install the package.

## 9. Prove it

- Back in the case, use **PoC on a FortiWeb**: FORGE sends the attack and reads in the log of the device whether *your* rule stopped it. ([Prove a rule on a FortiWeb](MANUAL_POC.md))
- Or test the whole device with [ARES](MANUAL_ARES.md).

## 10. Write it down

In **Release › Coverage**, record that the hole is covered, where, and how you know. ([Coverage](MANUAL_COVERAGE.md)) Then approve and close the case.
