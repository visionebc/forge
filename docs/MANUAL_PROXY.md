<!-- group: User manual -->
<!-- screen: proxy.html -->
# Proxy

The proxy sits between your browser and the website, and writes down every request. It is also the guard: it refuses everything outside the permission. All the test tools go through it, so start it first.

> **Where to find it:** Pentest › Proxy.  
> **Who can use it:** starting it needs `engagements.edit`.

![The proxy while it is running](../static/manual/proxy.webp)

1. **Session.** Start and stop it here.
2. **Connect a client.** What you write in your browser.
3. **Scope in force.** What it lets through.

## Start it

1. Choose the **Engagement**. Only authorised ones can be chosen.
2. Click **Start proxy**.

The **Repeater** and the **Fuzzer** work now. For them you do not need the next part.

## Connect your browser

Use a separate browser, or a separate profile, only for tests.

1. In the network settings of the browser, set the HTTP and HTTPS proxy to the address of FORGE and the port of this page.
2. Click **download CA** and import the file in the browser as a trusted authority. Without it, every secure page shows a warning.
3. Open the website. The browser asks for a user and a password: they are on this page.
4. Look in [HTTP history](MANUAL_HISTORY.md): your requests are there.

When you finish, click **Stop proxy**, and remove the certificate and the setting from the browser.

## If something goes wrong

| What you see | What to do |
|---|---|
| Every page is refused | The proxy is stopped, or the address is not in the scope |
| A warning about the certificate | The file of step 2 is missing |
| It asks for the password again and again | It was copied with a space |
