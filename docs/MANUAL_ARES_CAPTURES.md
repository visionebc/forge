<!-- group: User manual -->
<!-- screen: ares_captures.html -->
# Traffic captures

Reads a recording of network traffic and shows how it was: how much, how fast, and if the network lost something. The content is thrown away. You can use the rhythm of real traffic for a load test.

> **Where to find it:** Validation › ARES › **Captures**.  
> **Who can use it:** everybody can look. Uploading needs `range.run`.

![A traffic capture](../static/manual/ares_captures.webp)

1. **Capture.** The file: `.pcap` or `.pcapng`, up to 100 MB. Your firewall or the program Wireshark can make one.
2. **The numbers** of the recording.
3. **Second by second.** Move the mouse over it to read a value.
4. **Load test with this rhythm.**

## What the numbers tell you

| Number | Good | Bad |
|---|---|---|
| **Retransmitted** | Under 1 % | More: the network loses data |
| **TCP handshake p95** | Some milliseconds | Hundreds: far away, or overloaded |
| **zero window** | 0 | A server cannot keep up |

## Compare two recordings

Open the first one. In the list, click **Compare** beside the second one. It is useful before and after a change in the network.

## Privacy

FORGE keeps no content and no addresses. The computers are called *host-1*, *host-2* and so on.
