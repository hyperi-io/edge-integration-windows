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
- A way for an account other than an administrator to change what the TLS check runs, or for one other than an administrator or its own to write to its log.
- Anything in the tree that ships a credential, an internal hostname or a private registry URL.

Gaps in Sysmon, Windows Event Forwarding or Windows itself belong with Microsoft. If our configuration makes one worse, that part is ours.

## The TLS check

The optional [TLS check](docs/tls.md#what-stops-misuse) is a scheduled task on each host, under the virtual account `NT SERVICE\HyperITlsCheck`. Two things about it aren't vulnerabilities:

- An accepted risk: the account starts with `SeImpersonatePrivilege`, as every Windows service account does. Task Scheduler rejects a virtual account's task that asks to drop it (`RequiredPrivileges`, error 0x80041316, on Windows Server 2022 and 2025). Using it takes a client that connects. The script opens no pipe, COM server or socket. The service that holds the account is disabled, and administrators alone can change it. A change to the script that accepts a connection breaks this, so please report one.
- A limit: an administrator on the host can change the script, its results and its log. The check can't stop them. The Sysmon configs here log a change to the script, to the results by another account, and to the registry keys of the log and service. They don't see events written to the log.

## Supported versions

Fixes land on `main` and ship in the next release. There are no maintained release branches, so please check a problem still exists on `main` before reporting it.
