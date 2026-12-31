<!-- group: User manual -->
<!-- screen: history.html -->
<!-- screen: flow.html · One recorded request · Exactly what was sent and what the website answered. From here you send it to another tool, or keep it as evidence. -->
<!-- screen: compare.html · Compare two answers · Shows the differences between two recorded answers, line by line. Useful when you sent the same request twice with one small change. -->
# HTTP history

Everything that went through the proxy, from every tool, in one list. Nothing is lost: also the requests that were refused are here, with the reason.

> **Where to find it:** Pentest › HTTP history.  
> **Who can use it:** everybody.

![The HTTP history](../static/manual/history.webp)

1. **Filters.** For example write `500` in *Status* to see only errors.
2. **Tool.** Who sent it.
3. **Host.** Click it to open the request.
4. **Scope.** *in*: allowed. *blocked*: refused, it never left FORGE.

## What to do with a request

![One recorded request](../static/manual/flow.webp)

1. **Send to Repeater**: change it and send it again.
2. **Send to Fuzzer**: try many values.
3. **Compare**: see the difference with another one.
4. **Save as evidence**: keep it as proof.
5. **Request** and **Response**, complete.

## Compare two answers

1. Open the first request and click **Compare**.
2. Choose the second one in **B** and click **Compare**.

![Two answers compared](../static/manual/compare.webp)

Lines with `-` are only in A, lines with `+` only in B.
