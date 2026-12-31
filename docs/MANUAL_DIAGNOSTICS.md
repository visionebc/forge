<!-- group: User manual -->
<!-- screen: settings/diagnostics.html -->
# Diagnostics

FORGE examines itself and says what is right and what is not, with the solution beside each problem. It is the first page to open when something behaves strangely. It changes nothing.

> **Where to find it:** Settings › System › Diagnostics.  
> **Who can use it:** administrators.

![The diagnostics](../static/manual/set_diagnostics.webp)

1. **The summary.** Look first at *failed*.
2. **Also test the CVE feeds over the network.** Slower. Use it if the lists do not arrive.
3. **State** of each check.
4. **Fix.** What to do.

## Use it

1. Look for lines **failed**, and do what *Fix* says.
2. Then look at the **warning** lines: they are not urgent, but do not forget them.
3. Reload the page to see if it is right now.

When you ask for help, send the result: click **JSON** and save the page. Read it before sending, because it has the name of your server.
