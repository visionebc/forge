<!-- group: User manual -->
<!-- screen: settings/proxy.html -->
# Outbound proxy

In many companies a server can only reach the Internet through a proxy. If yours is one of them, write its address here, so that FORGE can fetch the lists of security holes.

> **Where to find it:** Settings › System › Outbound proxy.  
> **Who can use it:** administrators.

![The outbound proxy](../static/manual/set_proxy.webp)

1. **Use an outbound proxy.** On or off.
2. **Proxy URL.** For example `http://proxy.example.com:3128`.
3. **The exceptions.** Servers that FORGE reaches directly, such as SATOM.
4. **Save.**

## Set it up

1. Ask your network team for the address and the port, and whether it needs a user.
2. Fill in the fields, tick the box and click **Save**.
3. In **Test** click **Test connection**. FORGE shows the answer, or the exact error.

This is not the [proxy](MANUAL_PROXY.md) of the Pentest menu. That one is for testing websites.
