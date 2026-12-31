<!-- group: User manual -->
<!-- screen: settings/trust_store.html -->
# Trust store

The list of the certificate authorities that FORGE believes. If a server in your company uses a certificate of its own, FORGE refuses to connect until you add the authority of your company here.

> **Where to find it:** Settings › System › Trust store.  
> **Who can use it:** administrators.

![The trust store](../static/manual/set_trust.webp)

1. **Import a CA.**
2. **Test a server.** Shows if FORGE trusts it.
3. **Trusted CAs.** What you added.

## You see a certificate error. Do this

1. In **Test a server** write the name of the server and click **Test**. FORGE tells you what is missing.
2. Ask the person who manages your certificates for the **certificate of the CA**. It is not the certificate of the server itself.
3. Choose the file, write a note and click **Import**.
4. Test again.

## Good to know

- Never upload a private key. FORGE refuses it.
- When the state is **expiring**, ask for the new one in time.
