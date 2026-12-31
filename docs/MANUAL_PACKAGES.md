<!-- group: User manual -->
<!-- screen: packages.html -->
<!-- screen: package.html · One package · One signed package: what it contains, who approved it, and on which devices SATOM installed it. Download it here, or revoke it if it must not be used any more. -->
# Packages

Here approved rules are packed into one signed file. The signature is like a seal: SATOM sees that the file comes from your FORGE and that nobody changed it. From here SATOM installs the rules on the devices.

> **Where to find it:** Release › Packages.  
> **Who can use it:** everybody can look. Building needs `packages.manage`.

![The packages, with the form to build one](../static/manual/packages.webp)

1. **The packages** you have. Click one to open it.
2. **Build package.** Tick the rules that go in.
3. **Name** and **Version.**
4. **Build & sign.**
5. **Verify a package file.** Checks a file that somebody gave you.

## Build a package

1. Tick one or more rules. Only approved and published ones appear.
2. Write a name, for example `web-protection`, and a version such as `1.0.0`. The next time use `1.1.0`.
3. Click **Build & sign**.

A package never changes afterwards. For a correction, build a new version.

## Follow it to the devices

![One package and where it is installed](../static/manual/package.webp)

1. **signature valid.** The seal is right.
2. **Download signed package.** Only needed when SATOM cannot reach FORGE.
3. **Revoke.** Withdraws it for ever.
4. **Contents.** Each rule, with its tests and its approval.
5. **Deployed via SATOM.** On which devices it is, and if the check after the installation went well.

FORGE does not install. In SATOM open *WAF › FORGE › Signatures*, choose the device and install.

## If something goes wrong

- **My rule is not in the list.** It is not approved yet.
- **There is a mistake in a package that is already in use.** Click **Revoke** and write the reason, build a corrected version, and install it in SATOM. Revoking does not remove the rule from the devices.
