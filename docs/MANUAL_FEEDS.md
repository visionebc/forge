<!-- group: User manual -->
<!-- screen: feeds.html -->
# Threat feeds

Lists of dangerous addresses, domains and files that a FortiGate reads from FORGE by itself. Add an entry here and every firewall that uses the list blocks it some minutes later, without touching the firewall.

> **Where to find it:** Engineering › Threat feeds.  
> **Who can use it:** everybody can look. Changing needs `signatures.edit`.

![The threat feeds](../static/manual/feeds.webp)

1. **Addresses to configure.** The link of each list, for the firewall.
2. **Add entries.** What to block, why and for how long.
3. **Entries.** What is in the lists now.

## Block something

1. Choose the **Feed**: addresses, domains, web addresses or files.
2. Write the entries, one per line.
3. In **Remove after** write a number of days. Bad addresses change owner; a block without an end causes trouble one day.
4. Write the **Reason** and click **Add**.

## Connect a FortiGate, only once

1. Create a key in [Profile](MANUAL_PROFILE.md) › *My API tokens*, **without** write scope.
2. In the FortiGate open *Security Fabric › External Connectors* and create a threat feed.
3. Copy the link of the list from this page. As user write any name, and as password the key.
4. Use the feed in a policy, a DNS filter, a web filter or an antivirus profile. **Without this step the list does nothing.**

## If something goes wrong

- **The FortiGate says it cannot connect.** The key was revoked or has ended, or the firewall does not trust the certificate of FORGE.
- **It is in the list but not blocked.** No policy uses the feed.
