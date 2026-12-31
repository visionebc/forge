<!-- group: User manual -->
# Words used in FORGE

Short explanations, without technical detail.

## Security holes

| Word | Meaning |
|---|---|
| **Vulnerability** | A mistake in a program that lets somebody do what they should not |
| **CVE** | The public number of a vulnerability, for example CVE-2021-41773 |
| **CVSS** | How serious it is, from 0 to 10 |
| **EPSS** | How likely it is that somebody uses it in the next 30 days, in percent |
| **KEV** | The official list of the holes that criminals **already use**. If it is in KEV, it is urgent |
| **NVD** | The public library with the details of every CVE |
| **CWE** | The type of mistake, for example CWE-89 is SQL injection |
| **Patch** | The update of the maker that repairs the hole |

## Protection

| Word | Meaning |
|---|---|
| **WAF** | A firewall for websites. It reads each request and stops the bad ones. FortiWeb is one |
| **IPS** | The part of a firewall such as FortiGate that recognises attacks in any traffic |
| **Signature** | A rule that recognises an attack by how it looks |
| **Device control** | Any other protection of the device: a limit, a list, a check of files |
| **Mitigation** | Something that reduces the danger without repairing the hole |
| **Policy** | The settings the device applies to a website. A rule only works when a policy uses it |
| **Firmware build** | The exact version of the software of the device |
| **Package** | A file with approved rules, signed by FORGE so that nobody can change it |

## Tests

| Word | Meaning |
|---|---|
| **Positive** | A test that is an attack: it must be stopped |
| **Negative** | A test that is normal: it must get through |
| **Evasion** | An attack in disguise |
| **False positive (FP)** | A normal request that was stopped by mistake. Visitors complain |
| **False negative (FN)** | An attack that got through. The rule missed it |
| **TP, TN** | Attack stopped, normal request let through. Both are correct |
| **Precision** | Of everything the rule stopped, how much was really an attack |
| **Recall** | Of all the attacks, how many the rule stopped |
| **Latency, p95** | How long an answer takes. p95: 95 of 100 answers are faster than this |
| **PoC** | *Proof of concept*: showing on a real device that the attack is stopped |

## People and permission

| Word | Meaning |
|---|---|
| **Engagement** | The written permission of an owner to test their systems, with its dates and limits |
| **Scope** | The addresses you are allowed to test. Everything else is refused |
| **Finding** | A problem that you found, with its evidence |
| **Evidence** | Exactly what was seen, kept so that nobody can change it |
| **Operator** | A user who can do what an administrator ticked for them |
| **Administrator** | A user who can do everything, and sees *Settings* |

## Names

| Name | What it is |
|---|---|
| **ATLAS** | The AI assistant of FORGE |
| **ARES** | The part of FORGE that proves protections with small tests |
| **SATOM** | Another product: it manages the devices and installs the packages of FORGE |
| **VEYRS** | Another product: it follows the risks of a company |
