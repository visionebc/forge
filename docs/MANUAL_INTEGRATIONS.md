<!-- group: User manual -->
<!-- screen: settings/integrations.html -->
# SATOM & devices

Connects FORGE with SATOM, the product that manages your devices. FORGE then knows which devices you have and with which firmware, and sees where its rules are installed. FORGE only reads.

> **Where to find it:** Settings › Integrations › SATOM & devices.  
> **Who can use it:** administrators.

![The connection with SATOM](../static/manual/set_integrations.webp)

1. **Connect to SATOM.**
2. **Connections.** The state, and *Sync now*.
3. **Fortinet devices from SATOM.** What FORGE knows about them.

## Connect it

1. In SATOM open *Settings › API tokens* and create a token with the scope **read**.
2. In FORGE write the address of SATOM and the token, and click **Inspect**.
3. FORGE shows who answers. Check that the certificate and the name are the right ones.
4. Click **Confirm & connect**.

So that SATOM can also fetch the packages of FORGE, connect the other direction in SATOM: *Settings › Connected products*.

## If something goes wrong

- **The certificate changed.** SATOM has a new certificate. If you know why, disconnect and connect again. If you do not, ask first.
- **The token is refused.** It has too many permissions. FORGE accepts only a token for reading.
- **not measured** beside a device: see [Capabilities & lab](MANUAL_CAPABILITIES.md).
