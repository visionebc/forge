<!-- group: User manual -->
<!-- screen: coverage.html -->
# Coverage

The list that says, for each security hole, how well you are really protected and how you know it. It separates "we have a rule" from "we proved that the rule stops the attack", which are very different things.

> **Where to find it:** Release › Coverage.  
> **Who can use it:** everybody can look. Changing needs `coverage.edit`.

![The coverage list](../static/manual/coverage.webp)

1. **How many** holes are in each state.
2. **The list.** One line for each hole and place.
3. **Record coverage.** Writes a new line.

## The states, from less to more

| State | In plain words |
|---|---|
| **unknown** | Nobody has looked |
| **signature installed** | The rule is on the device, but not switched on |
| **signature enabled** | It is switched on, but no policy uses it yet |
| **attached to policy** | A policy uses it |
| **traffic covered** | The visitors of the application really pass through that policy |
| **verified by test** | We sent the attack and it was stopped |
| **mitigated compensating** | Something else reduces the danger, for example a closed port |
| **patched** | The program was repaired. This is the real solution |

## Record a line

1. Write the **CVE**.
2. In **Scope** write the device or the application. Leave *global* only if it is true everywhere.
3. Choose the **State**, and the signature or the package.
4. In **Evidence** write how you know it. For *verified by test* FORGE insists on it: name the run, for example `ARES run #41`.
5. Click **Save**.

Be honest with the state. This list is what you show when somebody asks *are we protected?*
