<!-- group: User manual -->
<!-- screen: settings/lab.html -->
# Lab devices

Here you register the FortiWebs that FORGE may use for tests. FORGE writes rules to them, tries them and removes them again. Never register a device that protects real visitors.

> **Where to find it:** Settings › Lab & engines › Lab devices.  
> **Who can use it:** administrators.

![The lab devices](../static/manual/set_lab.webp)

1. **Configured devices.** One for each firmware.
2. **Build.** The exact version.
3. **Add or replace a lab device.**

## Add one

1. In the FortiWeb create an administrator account only for FORGE, with permission to use the REST API.
2. Here write the address of the device, the VDOM (usually `root`), the user and the password.
3. Click **Save & verify**. FORGE signs in and reads the version.
4. Go to [Capabilities & lab](MANUAL_CAPABILITIES.md) and click **Measure every lab build**.

**Bench address** and **Bench policy name** are optional. With them FORGE also sends real test traffic through the device, and not only checks that it accepts the rule.
