<!-- group: User manual -->
<!-- screen: fuzzer.html -->
<!-- screen: fuzz_run.html · Result of a fuzzer run · One line for each value that was tried, with the answer of the website. Look for the line that is different from the others: another status, or another length. -->
# Fuzzer

Tries a list of values in the same place of a request, one after another, and shows the answers in a table. It saves you from doing the same thing fifty times in the Repeater.

> **Where to find it:** Pentest › Fuzzer.  
> **Who can use it:** `engagements.edit`, while the [proxy](MANUAL_PROXY.md) is running.

![The Fuzzer](../static/manual/fuzzer.webp)

1. **Request**, with the word `FUZZ` where the value goes.
2. **Payloads.** The values, one per line.
3. **Max requests** and **Delay.** How many and how slowly.
4. **Start fuzzing.**

## Do it

1. In the address write `FUZZ` in the place you want to test, for example `http://shop.lab.example/products?page=FUZZ`.
2. In **Payloads** write the values: `1`, `0`, `-1`, `99999`, `abc`.
3. Leave the limits as they are and click **Start fuzzing**.

## Read the result

![The result of a run](../static/manual/fuzz_run.webp)

1. **By status code.** How many answers of each kind.
2. **Response lengths seen.**
3. **Results.** One line for each value.

Look for **the one that is different**. If 49 answers have 1,200 bytes and one has 8,000, open that one. A `500` means that the program did not expect that value.

## Be careful

Each value is a real request. Do not use it on pages that send mails, buy or delete something. *Stop* ends a run at once.
