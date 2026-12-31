<!-- group: User manual -->
<!-- screen: ips.html · FortiGate IPS · Which security holes each FortiGate already blocks, which ones it only sees or ignores, and what to do about each. SATOM reads the FortiGates every hour. -->
# FortiGate IPS

A FortiGate carries thousands of attack signatures made by Fortinet. That is its **IPS**. Having a signature is not the same as being protected: a policy must use it, and it must block. This screen says, for each security hole and each FortiGate, which of those things is true today.

> **Where to find it:** Release › FortiGate IPS.  
> **Who can use it:** everybody can look. Preparing a change needs `signatures.edit`.

![The FortiGates and what each one does with every CVE](../static/manual/ips.webp)

1. **Your FortiGates.** The version and the date of the IPS database, and how many holes it blocks, only detects, or leaves without use.
2. **The list.** One line for each hole and FortiGate. The boxes under the titles are filters. The ones a FortiGate has a signature for come first.
3. **Protected networks.** The networks behind the policies that block it, and below each one, what still gets past.
4. **What to do.** The next step.

## What each word means

| Today | In plain words | What to do |
|---|---|---|
| **IPS: blocks** | A policy uses the signature and stops the attack | Nothing, or close what still gets past |
| **IDS: only detects** | The attack is written in the log and goes through | Set it to block |
| **not in use** | The FortiGate has the signature, but no policy uses it | Switch it on |
| **no signature** | The FortiGate does not know this attack | Old database: update FortiGuard. Current database: write a signature |
| **not known** | SATOM has not read the FortiGate for more than 26 hours | Read it again in SATOM |

*no signature* does not mean that you are in danger. Look first in [the page of the CVE](MANUAL_CVE.md) whether you use that program at all.

## Switch on a signature the FortiGate already has

1. Click **Prepare the change**. FORGE opens a draft that names the signature by its CVE.
2. Click **Save**, then **Validate**, and put it in a [package](MANUAL_PACKAGES.md).
3. In SATOM, open *FortiGate › FORGE signatures*, choose the FortiGate and the policy, and look at the plan before you apply it.

SATOM adds the signature at the top of the sensor the policy already has. It does not replace the sensor, and it reads the FortiGate again to be sure that it stayed. If other policies use the same sensor, it tells you which.

## What still gets past

A line below a network is a hole in the protection. The most common ones:

- **Encrypted traffic is not opened.** The attack travels inside HTTPS and the IPS cannot see it. The policy needs *deep inspection*.
- **Another policy lets the traffic in without IPS.** The attacker takes that door.

## Remember

- The IPS stops only what crosses the FortiGate. It does not see two machines that talk inside the same network.
- It gives you time. The solution is to repair the program. VEYRS lowers the risk while the IPS blocks, and keeps the finding open until the patch is there.
- If the signature is removed, or a policy stops using it, the line changes by itself after the next reading.
