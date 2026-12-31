<!-- group: User manual -->
<!-- screen: settings/auth_sources.html -->
# Sign-in sources

Lets people sign in to FORGE with the same user and password they use in the company, so they do not need another one. FORGE can ask Active Directory, LDAP or a FortiAuthenticator.

> **Where to find it:** Settings › Access & Identity › Sign-in sources.  
> **Who can use it:** administrators.

![The sign-in sources](../static/manual/set_sources.webp)

1. **Order now.** Who is asked first. Local accounts always come first.
2. **New directory users.** What a new person may do.
3. **Active Directory**, **LDAP** and **FortiAuthenticator.** One box for each.

## Connect Active Directory

1. Ask the person who manages it for the **name of the server**, the **domain** and the **Base DN**.
2. Write them in the box *Active Directory*. Tick **LDAPS** and **Verify the server certificate**.
3. Click **Save**, still without *Enabled*.
4. Below, write a user and a password and click **Test saved settings**.
5. If the test is right, tick **Enabled** and save again.

## Who may come in?

- Tick **Require approval**: a new person can only work after you activate them in [Users](MANUAL_USERS.md).
- Or write a **Group filter**, so that only the members of one group can sign in.

## If something goes wrong

- **Certificate error.** Import the CA of the company in the [Trust store](MANUAL_TRUST_STORE.md).
- **no TLS** in red. The passwords travel unprotected. Use LDAPS.
- **The company server is down.** Local accounts still work. Keep one local administrator.
