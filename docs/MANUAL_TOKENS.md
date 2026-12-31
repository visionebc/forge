<!-- group: User manual -->
<!-- screen: settings/tokens.html -->
# API keys

Keys for programs that talk to FORGE, for example a script or SATOM. A program must never use the password of a person; it gets a key of its own, with an end date.

> **Where to find it:** Settings › Access & Identity › API keys.  
> **Who can use it:** administrators.

![The API keys](../static/manual/set_tokens.webp)

1. **Issue a key.**
2. **Account.** Best is *New service account*: an account only for that program.
3. **All keys**, with the last time each one was used.
4. **Revoke.**

## Create a key for a program

1. Write a **Key name** that says who uses it, for example `satom-packages`.
2. Leave **write scope** off, unless the program has to change something.
3. In **Account** leave *New service account* and write a name such as `svc-satom`.
4. Click **Issue key** and copy the key. **It is shown only once.**

## Keep it clean

Twice a year look at **Last used**. Revoke the keys that nobody has used for months. If a key was sent by mail or seen by somebody, revoke it now and create another.
