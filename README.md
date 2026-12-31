# FORGE

**Firewall Optimization, Research & Generation Engine.** From a vulnerability to a WAF or IPS rule that is proven to block it: research, write, test, review, sign and deliver.

![FORGE](assets/forge-logo.png)

- **CVE intelligence**: CISA KEV, FIRST EPSS and NVD, with the kind of protection that answers each weakness.
- **Signatures and device controls** for FortiWeb, FortiGate and FortiADC, checked against the limits of each firmware.
- **Validation lab**: every signature runs against ModSecurity and Coraza, with attacks and with normal traffic, before anyone can approve it.
- **Separation of duties**: whoever writes a signature cannot approve it. Packages are signed with Ed25519.
- **Manual Lab**: authorised pentests with a written scope, an interception proxy, a repeater and a fuzzer.
- **AI agents** that propose and never decide, on your own Ollama or on another provider. Optional.

## Install

On a Linux x86_64 server with Docker and the Compose plugin:

```
curl -fsSL https://github.com/visionebc/forge/releases/latest/download/install.sh | sudo bash
```

At the end it prints the address and the file with the administrator's password. The same command updates.

Prefer to do it by hand? The Compose stack is in [`deployment/docker`](deployment/docker): see [Install from the source code](docs/FORGE_DOCKER.md#install-from-the-source-code).

> The stack includes one privileged container, the validation lab, which has no network. Give FORGE its own server or virtual machine.

## Documentation

It is also inside the application, in **Docs**.

| Document | For |
|---|---|
| [Docker: install, update, backup](docs/FORGE_DOCKER.md) | Whoever runs the server |
| [Product overview](docs/FORGE_PRODUCT_OVERVIEW.md) · [Features](docs/FORGE_PRODUCT_FEATURES.md) | What it does |
| [User manual](docs/MANUAL_START.md) · [Manual Lab](docs/FORGE_MANUAL_LAB.md) | Daily work |
| [ARES](docs/FORGE_ARES.md) | Proving that the protection acts |
| [Signature format](docs/FORGE_SIGNATURE_FORMAT.md) · [Device controls](docs/FORGE_CONTROL_FORMAT.md) | Writing protections |
| [AI providers](docs/FORGE_AI_PROVIDER_GUIDE.md) · [Agents](docs/FORGE_AI_AGENT_REFERENCE.md) | Connecting a model |
| [API](docs/FORGE_API_REFERENCE.md) | Other products |
| [Security architecture](docs/FORGE_SECURITY_ARCHITECTURE.md) · [System overview](docs/FORGE_SYSTEM_OVERVIEW.md) · [Developer guide](docs/FORGE_DEVELOPER_GUIDE.md) | Reviewing or changing the code |
| [Changelog](CHANGELOG.md) | What is new |

## Develop

Rust (axum, sqlx), PostgreSQL 15 and minijinja. Only Docker is needed:

```
scripts/dev-docker.sh bash scripts/run-tests.sh
```

## License

[Elastic License 2.0](LICENSE): use it, change it and run it in your own organisation, also in production and for commercial work. You may not offer it to others as a hosted or managed service. FortiWeb, FortiGate and FortiADC are trademarks of Fortinet, Inc.; FORGE is not affiliated with it.
