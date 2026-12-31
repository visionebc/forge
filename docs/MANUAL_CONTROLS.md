<!-- group: User manual -->
<!-- screen: controls.html -->
# Device controls

A catalogue of protections that are not signatures: limits for sign-in attempts, checks of uploaded files, lists of allowed addresses and more. Choose one and FORGE writes the settings for the device.

> **Where to find it:** Engineering › Device controls.  
> **Who can use it:** everybody can look. Creating needs `signatures.edit`.

![The catalogue of device controls](../static/manual/controls.webp)

1. **Choose the device.** FortiGate, FortiWeb or FortiADC.
2. **Control.** Its name.
3. **When to use it.** The situation it is made for. A warning sign tells you about something to watch.
4. **Create draft.**

## Create one

1. Click the device you have.
2. Read **When to use it** until you find your situation. For example: *many sign-in attempts* leads to a rate limit.
3. Click **Create draft**. You get a page like [New signature](MANUAL_NEW_SIGNATURE.md), already filled for this control.
4. Change the values. **Fields each object accepts**, at the bottom, lists every field and its limits.
5. Leave names that begin with `$` as they are: SATOM fills them in for each device.
6. Click **Create draft** and continue as with a signature: test, approval, package.

## What the marks mean

| Mark | Meaning |
|---|---|
| **needs data of the device** | Whoever installs it has to give some data, for example which certificate |
| **turn it on in the device** | FORGE only recommends it. Somebody switches it on in the device |
| **from 8.0** | It needs at least that firmware |

## What is really tested

A lab FortiWeb tests controls with real traffic. For FortiGate and FortiADC, FORGE checks that every field and value is right for the version, but no device runs it. The page of each test says so.
