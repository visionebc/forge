<!-- group: User manual -->
<!-- screen: cve.html · One CVE · Everything FORGE knows about one security hole: what it is, how dangerous it is, what can stop it, and what your team has already done about it. From here you open a research case. -->
# One CVE

Everything about one security hole on one page, and the place where the work on it begins.

> **Where to find it:** Research › CVE intelligence › click a number.  
> **Who can use it:** everybody can look. Changing needs `cves.manage` or `research.edit`.

![The page of a CVE](../static/manual/cve.webp)

1. **Known exploited.** If you see this mark, criminals already use it.
2. **Description.** What the hole is, with its scores.
3. **Mitigation applicability.** What can be done against it, and how sure FORGE is.
4. **Controls that answer it.** Protections of your devices that fit this type of hole.
5. **Open research case.** Starts the work.

## Decide in one minute

1. Is it marked **Known exploited**? Then it is urgent.
2. Do you use the program in **Vendor / product**, and is your version in **Affected configurations**? If not, you are finished: it does not concern you.
3. Does *Mitigation applicability* say **waf mitigable** or **ips mitigable**? Click **Open research case**.
4. Does it say **vendor patch**? A rule will not help. Ask for the update.

## Look whether a FortiGate already stops it

**FortiGate IPS** shows each FortiGate that your SATOM manages, and what its IPS does with this hole.

![The section FortiGate IPS of one CVE](../static/manual/cve_ips.webp)

1. **The FortiGate.**
2. **What it does today.**
3. **A protected network**, and below it what still gets past.
4. **Another FortiGate**, with its own next step.

What each word means:

- **IPS: blocks**: it is covered. Read the lines below the network: they say what still gets past.
- **IDS: only detects** or **not in use**: the signature is there. Click **Prepare the change** and SATOM applies it.
- **no signature**: update FortiGuard if the database is old. If it is current, Fortinet has nothing for this hole, and **Write one** opens the controls you can write.

The complete list is in [FortiGate IPS](MANUAL_IPS.md).

**FortiWeb and FortiADC signatures** lists the signatures of Fortinet that name this hole and which of your devices have them. FORGE does not know if a policy uses them: check it in SATOM. All of them are in [Fortinet signatures](MANUAL_VENDOR_SIGNATURES.md).

## Correct the classification

1. In **Override class**, choose the right one and how sure you are.
2. Write why in **Evidence**, at least ten characters.
3. Click **Save classification**.

*— back to heuristic —* returns to what FORGE guessed.

## Create a protection directly

In **Controls that answer it**, click the name of a control. FORGE opens a draft with this CVE already written in it. See [Device controls](MANUAL_CONTROLS.md).

## Ask the AI

In **AI assistance**, at the bottom, choose **CVE Researcher** and click **Run**. It summarises the hole and says what is missing. Its answer waits for you in [AI review](MANUAL_AI_REVIEW.md).
