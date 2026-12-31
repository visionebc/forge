<!-- group: User manual -->
<!-- screen: cves.html -->
# CVE intelligence

The list of known security holes (CVEs), brought from official public sources. Use it to find out which ones are dangerous today and which ones your firewall can stop.

> **Where to find it:** Research › CVE intelligence.  
> **Who can use it:** everybody can look. Fetching data needs `cves.manage`.

![The list of CVEs with its parts numbered](../static/manual/cves.webp)

1. **Sources.** When each list was fetched last, and buttons to fetch it now.
2. **Track a specific CVE.** Brings one hole that is not in the list.
3. **Search and Sort.** Look for a number, a maker, a product or a word.
4. **Column filters.** A box under each title.
5. **The number.** Click it to open the hole.
6. **Applicability.** What can be done against it.

## Find what matters today

1. In the **KEV** column choose **in KEV**. Only the holes that are used in real attacks remain.
2. In **Applicability** choose **waf mitigable**. Now you see those a web firewall can stop.
3. In **Sort** choose **EPSS**. The most likely ones come first.
4. In **Vendor / product** write the name of a program that you use.

What remains is your list of work.

## What the columns say

| Column | How to read it |
|---|---|
| **CVSS** | How serious: 9 or more is critical, 7 or more is high |
| **EPSS** | Chance that somebody uses it in the next 30 days. 50 % is very high |
| **KEV** | It is already used in attacks, and since when |
| **Applicability** | See the next table |
| **NVD** | *yes*: the details are already here |

| Applicability | Meaning |
|---|---|
| **waf mitigable** | A web firewall can stop it. Write a signature |
| **ips mitigable** | A FortiGate can recognise it in the traffic |
| **configuration** | A setting solves it |
| **application layer** | The program itself has to change |
| **vendor patch** | Only the update of the maker repairs it |
| **not network mitigable** | A firewall cannot help |
| **research required** | FORGE does not know. A person has to look |

FORGE decides this from the type of the hole. It is a first guess, not a verdict; you can correct it in the page of the CVE.

## Bring the newest data

Click **Sync KEV**, then **Sync EPSS**. FORGE also does it by itself. *Enrich 40 from NVD* fetches the details of 40 more holes; it takes some minutes, because the public library is slow on purpose.
