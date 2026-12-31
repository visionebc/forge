<!-- group: User manual -->
<!-- screen: dashboard.html -->
# Dashboard

The first page after you sign in. It shows in numbers what FORGE knows and what is waiting for somebody, so you can decide where to start today.

> **Where to find it:** the first line of the menu.  
> **Who can use it:** everybody.

![The dashboard with numbers on its parts](../static/manual/dashboard.webp)

1. **The tiles.** One number each. Put the mouse on a title to see how it is counted.
2. **CVEs by mitigation applicability.** How many holes a firewall can stop, and how many only a patch repairs.
3. **Signatures by lifecycle state.** How many rules are drafts, tested, approved or published.
4. **Highest-EPSS known-exploited CVEs.** The holes that criminals already use and that are most likely to be used again. **Start here** if you do not know what to work on.
5. **Data sources.** When FORGE last fetched the public lists, and if it went well.

## What to look at each morning

1. **New KEV (7 days)**: new holes that are being used in real attacks. If the number is not 0, open [CVE intelligence](MANUAL_CVES.md) and order by *KEV date*.
2. **AI proposals awaiting review**: answers of the AI that wait for a person. Click the number.
3. **Signatures › pending approval**: rules that wait for a second person.
4. **Jobs › failed in 24 h**: work that did not finish. Open [Background jobs](MANUAL_JOBS.md).

## If the numbers are zero

On a new installation nothing has been fetched yet. Open **CVE intelligence** and click **Sync KEV**, then **Sync EPSS**.
