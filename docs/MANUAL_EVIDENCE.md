<!-- group: User manual -->
<!-- screen: evidence.html -->
<!-- screen: evidence_item.html · One piece of evidence · Exactly what was seen, with its digital fingerprint. It cannot be changed. If it has passwords or personal data, make a sanitized copy before you share it. -->
# Evidence

The safe where you keep proofs. What enters here cannot be changed, and has a digital fingerprint that shows it. A finding without evidence convinces nobody.

> **Where to find it:** Pentest › Evidence.  
> **Who can use it:** everybody can look. Adding needs `engagements.edit`.

![The list of evidence](../static/manual/evidence.webp)

1. **Engagement.** Show only one permission.
2. **Add a note.** Write something down as proof.
3. **Label.** Click it to open it.
4. **sha256.** The fingerprint.

## Save a proof

- **A request:** open it in [HTTP history](MANUAL_HISTORY.md) and click **Save as evidence**.
- **A text:** open **Add a note** here, give it a name, write the text and click **Save note**.

## Before you share it

Requests often contain passwords or session keys.

1. Open the evidence.

![One piece of evidence](../static/manual/evidence_item.webp)

2. Click **Sanitize (redacted copy)**. FORGE makes a copy without the secrets it recognises. The original stays.
3. **Read the copy yourself** before sending it: a program does not recognise every personal detail.
