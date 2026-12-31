<!-- group: User manual -->
<!-- screen: capabilities.html -->
<!-- screen: capability.html · One capability profile · What FORGE measured on one exact firmware: how long a pattern can be, what it accepts and what it refuses, with every step of the measurement as proof. -->
# Capabilities & lab

What each device and firmware can really do. Versions differ: one accepts long patterns, another cuts them without telling you. FORGE measures it on a lab device and never exports a rule that the device would not understand.

> **Where to find it:** Engineering › Capabilities & lab.  
> **Who can use it:** everybody can look. Measuring needs `lab.probe`.

![The capability profiles](../static/manual/capabilities.webp)

1. **Firmware / build.** The exact version. Click it for the details.
2. **Source.** *measured*: tried on a real lab device. Otherwise it comes from the documentation.
3. **The limits** of that version.
4. **Lab FortiWebs.** The devices used for measuring.
5. **Measure every lab build.**

## When to measure

- When you update a lab FortiWeb to a new firmware.
- When a signature says *not exportable* because the build has no profile.

Click **Measure every lab build** and wait some minutes. The page refreshes by itself. FORGE creates test rules whose names begin with `forge-probe-` and removes them again.

## Which devices

Only lab devices, registered by an administrator in [Lab devices](MANUAL_LAB_DEVICES.md). FORGE never measures on a production device.
