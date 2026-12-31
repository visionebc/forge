<!-- group: User manual -->
<!-- screen: audit.html -->
# Audit trail

The diary of FORGE: who did what, and when. Nobody can change or delete a line, not even an administrator. Use it to answer the question "who changed this?".

> **Where to find it:** Settings › System › Audit trail.  
> **Who can use it:** administrators.

![The audit trail](../static/manual/set_audit.webp)

1. **chain intact.** Nobody touched the diary.
2. **Filter.** Write a user, an action or a name.
3. **The lines**, the newest first.

## Find something

| You want to know | Write in the filter |
|---|---|
| What a person did | their user name |
| Who failed to sign in | `auth.login_failed` |
| Who approved rules | `review` |
| Who changed the proxy | `proxy` |

## If it says "The chain breaks"

Somebody changed the database outside FORGE. Do not ignore it: keep a copy, compare it with a [backup](MANUAL_BACKUP.md), and tell the person responsible for security.
