<!-- group: User manual -->
<!-- screen: ares_runners.html -->
# Runners

A runner is the small program that sends the test traffic. It lives on another computer, never on the server of FORGE. Here an administrator registers runners and switches ARES on or off.

> **Where to find it:** Validation › ARES › **Runners**.  
> **Who can use it:** administrators.

![The runners](../static/manual/ares_runners.webp)

1. **ARES is on / off.** When it is off, nothing can be sent.
2. **State.** *connected* or not.
3. **Networks it may reach.** The limit is set on the runner itself, so FORGE cannot change it.
4. **Register** a new runner.

## Install a runner

You need a computer with Docker in the network of the laboratory.

1. Write a name and click **Register**.
2. Copy the text that FORGE shows. **The token is shown only once.**
3. On the other computer save it as `compose.yaml`.
4. In `ARES_NETWORKS` write the networks it may test, for example `10.0.40.0/24`. Only the laboratory.
5. Run `docker compose up -d`.
6. Come back here: after some seconds the state is **connected**.
7. Switch ARES **On**.

## If something goes wrong

| What you see | What to do |
|---|---|
| **disconnected** | Is the computer on? Does it reach the address of FORGE? |
| **other scenarios: update it** | The runner has another version than FORGE. Use the image of the same version |
| It is connected, but a test says it cannot reach the address | The network is not in `ARES_NETWORKS` |
| Something strange is happening | Switch ARES **off**. Every test stops within a second |
