<!-- group: User manual -->
<!-- screen: repeater.html -->
# Repeater

Send one request, look at the answer, change something and send it again. It is the most used tool to understand how a website reacts.

> **Where to find it:** Pentest › Repeater, or **Send to Repeater** in a recorded request.  
> **Who can use it:** `engagements.edit`, while the [proxy](MANUAL_PROXY.md) is running.

![The Repeater with an answer](../static/manual/repeater.webp)

1. **Session.** The permission in use.
2. **Request.** Method, address, headers and body. You can change everything.
3. **Send.**
4. **Response.** What the website answered.
5. **Recent sends.** *load* brings one back.

## Example: does the shop check the number of the order?

1. In [HTTP history](MANUAL_HISTORY.md) open the request of your own order, for example `/orders?id=1001`.
2. Click **Send to Repeater**, and then **Send**. You see your order. That is normal.
3. Change `1001` to `1002` and click **Send**.
4. Read the answer:
   - *403* or *not found*: good, the shop checks it.
   - You see the order of somebody else: that is a serious problem. Open the request in the history, save it as evidence and write a [finding](MANUAL_FINDINGS.md).

## A tip

Change **one** thing each time. If you change three and the answer is different, you do not know which one it was. To see small differences, use [Compare](MANUAL_HISTORY.md).
