<!-- group: User manual -->
<!-- screen: ares_scenarios.html -->
# Scenarios: what ARES tries

The catalogue of the attacks that ARES imitates, with every request it sends. They are harmless textbook examples: they show if the device recognises the attack, and they damage nothing.

> **Where to find it:** Validation › ARES › **Scenarios**.  
> **Who can use it:** everybody. Nobody can change it here.

![The catalogue of scenarios](../static/manual/ares_scenarios.webp)

1. **A scenario.** Click it to open it.
2. **What it is**, and its number in the public catalogue MITRE ATT&CK.
3. **Expected.** *stopped* for the attacks, *gets through* for the normal requests.

## Why every scenario has normal requests

A device that stops everything would also stop all attacks, and all your customers. That is why each scenario mixes both, and ARES only says *passed* if the attacks were stopped **and** the normal requests got through.

## Can I add my own?

No. The list is part of FORGE, so nobody can use ARES to send something dangerous. To try your own request, use the [proof of a case](MANUAL_POC.md) or the [Repeater](MANUAL_REPEATER.md).
