# Security Policy

## Reporting a vulnerability

Report privately through
[GitHub Security Advisories](https://github.com/hyperi-io/edge-integration-windows/security/advisories/new).
Please don't open a public issue for a vulnerability.

Tell us what you can: what the problem is, how to reproduce it, which Windows release you saw it on, and what an attacker could do with it. A partial report is still worth sending.

We aim to acknowledge within a few working days. Once there's a fix we'll credit you in the advisory unless you'd rather stay anonymous.

This repo configures what Windows hosts audit and forward. The things worth reporting are:

- An event the docs say is forwarded that a host does not forward.
- A group policy setting here that grants more access than event forwarding needs.
- Anything in the tree that ships a credential, an internal hostname or a private registry URL.

Gaps in Sysmon, Windows Event Forwarding or Windows itself belong with Microsoft. If our configuration makes one worse, that part is ours.

Fixes land on `main` and ship in the next release. There are no maintained release branches, so please check a problem still exists on `main` before reporting it.
