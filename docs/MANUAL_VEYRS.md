<!-- group: User manual -->
<!-- screen: settings/veyrs.html -->
# VEYRS · CVE source

Decides from where FORGE gets the lists of security holes: directly from the Internet, or from VEYRS, if you have it. With VEYRS, the server of FORGE needs no Internet.

> **Where to find it:** Settings › Integrations › VEYRS · CVE source.  
> **Who can use it:** administrators.

![The source of the CVEs](../static/manual/set_veyrs.webp)

1. **Direct.** FORGE asks the public sources.
2. **Via VEYRS.** VEYRS gives them.
3. **VEYRS connection.**
4. **Recent CVE syncs.** Whether the last ones went well.

## Which one?

| Your situation | Choose |
|---|---|
| You do not have VEYRS | Direct |
| You have VEYRS | Via VEYRS |
| FORGE has no Internet | Via VEYRS |

For **Direct**, ask for a free **NVD API key** with the link on the page. The details of the holes arrive ten times faster.

## Connect VEYRS

1. In VEYRS open *Administration › API keys* and create a key with only `cve:read`.
2. Write the address and the key here, and click **Connect**.
3. Choose **Via VEYRS** and click **Save**.
