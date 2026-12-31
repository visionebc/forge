<!-- group: User manual -->
<!-- screen: settings/signing.html -->
# Package signing keys

FORGE signs its packages with a secret key, like a seal on a letter. SATOM knows the seal and refuses everything that does not have it. Here you create the key or replace it.

> **Where to find it:** Settings › Release › Package signing keys.  
> **Who can use it:** administrators.

![The signing keys](../static/manual/set_signing.webp)

1. **Create** or **Replace the key.**
2. **Keys.** *active* signs new packages. *retired* only proves the old ones.
3. **Revoke.** Only if somebody stole the key.

## The first time

1. Click **Create signing key**.
2. In SATOM open *Settings › Connected products*, and click **Save and pin signing keys**.

Without step 2, SATOM refuses the packages.

## When do I replace it?

- After restoring a [backup](MANUAL_BACKUP.md), because the key is not in it.
- When the rules of your company ask for it, for example once a year.

Then repeat step 2 in SATOM. The packages you already have stay valid.

## Somebody may have copied the key

1. First **Replace** it.
2. Then **Revoke** the old one, and write the reason. FORGE offers to sign its valid packages again.
3. Pin the new key in SATOM.
