<!-- group: User manual -->
# When something does not work

Find what you see in the table. If it is not here, click the ⓘ of the screen and open its page: most pages end with their own list.

| What you see | Why, and what to do |
|---|---|
| A button is missing | Your account does not have that permission. Look in [Profile](MANUAL_PROFILE.md) › *My permissions* and ask an administrator |
| I do not see *Settings* | Only administrators see it |
| Something I started does not finish | Open [Background jobs](MANUAL_JOBS.md) and read *Last error* |
| The list of CVEs is empty | Nothing has been fetched yet. In [CVE intelligence](MANUAL_CVES.md) click **Sync KEV** |
| The signature cannot go to *pending approval* | Its current version has no passed test. Go to its **Validation** part |
| I cannot approve a signature | You wrote it. Another person has to approve it |
| My signature does not appear in *Build package* | It is not approved yet |
| The FortiWeb version of my rule is *not exportable* | FORGE has not measured that firmware, or the rule uses something that device cannot do. The red box says which. See [Capabilities & lab](MANUAL_CAPABILITIES.md) |
| *Run the PoC* does not appear | SATOM has not installed the rule on a device yet, or no asset is registered in ARES |
| The proxy, the Repeater or the Fuzzer refuses everything | Start the [proxy](MANUAL_PROXY.md) on an authorised engagement, and check that the address is in its scope |
| *ARES is off* | An administrator switches it on in [Runners](MANUAL_ARES_RUNNERS.md) |
| An ARES test says *inconclusive* | The test could not tell. Read the reason in the page of the test. It does not mean that the protection works |
| The AI does not answer | An administrator presses **Test** in [AI providers](MANUAL_AI_PROVIDERS.md) |
| I want to know who changed something | An administrator looks in the [Audit trail](MANUAL_AUDIT.md) |
| Nobody can sign in as administrator | On the server: `forge user-unlock <user>` clears the code of the phone and the trusted addresses |
