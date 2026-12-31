<!-- group: User manual -->
<!-- screen: vendor_signatures.html · Fortinet signatures · The attack signatures your FortiWebs, FortiGates and FortiADCs already have, made by Fortinet. Look here before you write a new one. -->
# Fortinet signatures

Fortinet writes thousands of attack signatures and puts them in your devices. SATOM reads them from each device and FORGE keeps a copy. This screen lets you search all of them in one place.

> **Where to find it:** Release › Fortinet signatures.  
> **Who can use it:** everybody.

![The devices and the signatures they have](../static/manual/vendor_signatures.webp)

1. **Your devices.** How many signatures each one has, the version of its database and when SATOM read it.
2. **The list.** One line for each signature. The boxes under the titles are filters.
3. **The CVE.** Click it to open the page of that security hole.
4. **Devices that have it.** Devices with the same database share one line.

## Before you write a signature

1. Write the CVE in the box below **CVE**, or a word of the attack in the box below **Signature**.
2. If something appears, Fortinet already made it. Switch it on in your device: it is faster and Fortinet maintains it.
3. If nothing appears, look at the database of your device. **never updated** or an old date means that it does not know new attacks.
4. If the database is current and nothing appears, write your own in [Signatures](MANUAL_SIGNATURES.md) or [Device controls](MANUAL_CONTROLS.md).

## Having it is not using it

A signature protects only when a policy uses it. For a FortiGate, [FortiGate IPS](MANUAL_IPS.md) says what happens today with each security hole. For FortiWeb and FortiADC, FORGE does not know it yet: check the policy in SATOM.

## If something does not look right

| You see | What it means |
|---|---|
| **SATOM has not read it yet** | Wait an hour, or click *Read now* in SATOM |
| **SATOM keeps the signatures of another version** | SATOM reads the list from one FortiWeb, and this one has another version. Update it from FortiGuard |
| **never updated** or **no licence for updates** | The device does not learn new attacks |
| A FortiWeb signature without severity | FortiWeb does not say it. The action is in the policy |
