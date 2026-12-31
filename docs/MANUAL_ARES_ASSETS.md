<!-- group: User manual -->
<!-- screen: ares_assets.html -->
<!-- screen: ares_asset.html · One asset · One application that ARES may test: what is proven about it, its tests over time, and its settings, such as the address and the device in front of it. -->
# Assets: what may be tested

An asset is an application with the device that protects it. ARES only tests what is in this list, and only while the permission of its owner is valid.

> **Where to find it:** Validation › ARES › **Assets**.  
> **Who can use it:** everybody can look. Changing needs `range.assets`.

![The list of assets](../static/manual/ares_assets.webp)

1. **New asset.**
2. **Asset.** Click the name to open it.
3. **Engagement.** The permission it belongs to.
4. **Last.** The verdict of the newest test.
5. **Disable.** Nobody can test it any more until you enable it again.

## Create an asset

First you need an [engagement](MANUAL_ENGAGEMENTS.md) that is authorised and has the address in its scope.

1. Click **New asset**.

![The settings of an asset](../static/manual/ares_asset.webp)

2. Fill in the form:

| Field | What to write |
|---|---|
| **Name** | A name everybody knows, for example *Shop, laboratory* |
| **Engagement** | The permission |
| **Address, through the device** | The address the visitors use, for example `https://shop.lab.example` |
| **Direct address** | The test server, without the device. Needed for load tests |
| **ARES targets behind the device** | The addresses of the test servers |
| **Platform** | FortiWeb, FortiADC, FortiGate… |
| **The policy must block** | On: attacks must be stopped. Off: it is enough that the device sees them |
| **Log of the device** | *read through SATOM* is the usual choice |
| **Device in SATOM** and **policy** | Which device and which policy. FORGE then notices when they change |

3. Click **Save**, and then **Test this asset**.

## If something goes wrong

- **The address is refused.** It is not in the scope of the engagement, or it is a public address. ARES only tests private addresses.
- **Every test is inconclusive.** Without *Log of the device* or *targets*, ARES cannot know what happened.
