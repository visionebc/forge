<!-- group: User manual -->
<!-- screen: engagements.html -->
<!-- screen: engagement.html · One engagement · The permission to test one system: who gave it, until when, and which addresses are allowed. Without a valid authorisation and a scope, no tool of FORGE sends anything. -->
# Engagements: the permission to test

Testing a system without permission is illegal. An engagement is the written permission in FORGE: whose system it is, which addresses you may test, and until when. Without it, no test tool works.

> **Where to find it:** Pentest › Engagements.  
> **Who can use it:** everybody can look. Creating needs `engagements.edit`; authorising needs `engagements.authorise`.

![The list of engagements](../static/manual/engagements.webp)

1. **New engagement.**
2. **Name.** Click it to open it.
3. **Authorised.** *yes* only while the permission is valid.

## Prepare one, step by step

![One engagement](../static/manual/engagement.webp)

1. **Details.** Who the client is and what is tested.
2. **Authorisation.** Another person records it, with the last day.
3. **Scope.** The addresses that are allowed.
4. **Report** and **Findings.**

Do this:

1. Click **New engagement**, write a name and the client, and click **Create**.
2. In **Scope**, add what you may test:

| You may test | Type | Host | Ports |
|---|---|---|---|
| One website | include | `shop.example.com` | `443` |
| The website and all its subdomains | include | `.example.com` | `443` |
| A network | include | `10.20.30.0/24` | `*` |
| But not this computer | **exclude** | `10.20.30.5` | `*` |

3. **Another person**, who did not write any of this, opens the page, chooses the **Last day** and authorises it. They must have seen the written permission of the owner.

## Good to know

- **Exclude always wins.** What is not in the list is forbidden.
- **If you widen the scope, the authorisation ends**, and somebody has to give it again.
- On the last day, testing stops by itself.
- For a website behind a content network (CDN) choose *The name is enough*, because its address changes.
