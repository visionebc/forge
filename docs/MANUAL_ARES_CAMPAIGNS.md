<!-- group: User manual -->
<!-- screen: ares_campaigns.html -->
# Campaigns: test every night

A campaign is a list of tests that run one after another, by hand or every night by themselves. It tells you the next morning if something that worked yesterday does not work today.

> **Where to find it:** Validation › ARES › **Campaigns**.  
> **Who can use it:** everybody can look. Changing needs `range.run`.

![A campaign](../static/manual/ares_campaigns.webp)

1. **Start now** and **Switch off.**
2. **Tests** of this campaign, in order.
3. **Last launches.** Click one to see its tests.
4. **New campaign.**

## Watch an application every night

1. Go to **New campaign** and write a name, for example *Nightly: shop*.
2. In **When** choose *every day*, and choose the **Hour**. It is UTC, not your local time.
3. In **Start with the nightly watch of** choose the application.
4. Click **Create**.

Next morning look at **Last launches**. *worse* means that something stopped working.

## Add another test

Prepare it in [New test](MANUAL_ARES_NEW.md). On the page of the plan, choose the campaign in **Or add it to a campaign** and click **Add**.

## If a campaign did not run

The text **Last time** says why. Usually the authorisation of the engagement has ended, or no runner was connected.
