<!-- group: User manual -->
<!-- screen: settings/trusted_hosts.html -->
# Trusted hosts

Says from which computers each account may sign in. If somebody steals a password, it does not work from another place.

> **Where to find it:** Settings › Access & Identity › Trusted hosts.  
> **Who can use it:** administrators.

![The trusted hosts](../static/manual/set_trusted.webp)

1. **Your address now.** Your own list has to include it.
2. **Allowed sources.** *any* means from everywhere.
3. **Edit.** One address or network per line.

## Limit an account

1. Find the account.
2. Write the addresses, for example `10.20.30.0/24` for the whole office, or `192.0.2.10` for one computer.
3. Click **Save**.

Begin with the administrators and the service accounts.

## If you lock yourself out

On the server run `forge user-unlock <user>`. It clears the list and the code of the phone of that account.
