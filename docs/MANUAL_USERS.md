<!-- group: User manual -->
<!-- screen: settings/users.html -->
# Users

Here you create the accounts of people, decide what each one may do, and close the account of somebody who leaves.

> **Where to find it:** Settings › Access & Identity › Users.  
> **Who can use it:** administrators.

![The users](../static/manual/set_users.webp)

1. **The accounts**, with their level.
2. **Edit.** Everything you can change in an account.
3. **2FA.** Whether it asks for a code of the phone.
4. **Add user.**

## Add a person

1. In **Add user** write the user name and the name of the person.
2. Choose **operator**. Only one or two people need to be *admin*.
3. Write a first password. FORGE asks them to change it when they sign in.
4. Tick what they may do:

| Their work | Tick |
|---|---|
| Only look | Nothing |
| Write and test rules | `cves.manage`, `research.edit`, `signatures.edit`, `signatures.validate`, `ai.run` |
| Approve the rules of others | `signatures.review`, `research.close` |
| Build packages | `packages.manage` |
| Run ARES tests | `range.run`; to approve the big ones, `range.approve` |
| Test websites by hand | `engagements.edit`; to authorise, `engagements.authorise` |

5. Click **Create user**.

Give the permission to write and the permission to approve to **different people**. All permissions are in [Permissions](MANUAL_PERMISSIONS.md).

## Other things you do here

- **Somebody forgot the password:** *Edit* › **Reset password**.
- **Somebody lost the phone:** *Edit* › **Reset 2FA**.
- **Somebody leaves:** *Edit* › **Deactivate**. They are out at once. The account is not deleted, so that the diary still says who did what.
