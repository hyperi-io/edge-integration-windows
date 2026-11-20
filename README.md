# edge-integration-windows

Windows endpoint audit for EdgeStream Hub: Sysmon on each host, and Windows Event Forwarding (WEF) set up by group policy.

> **Agents are a last resort.** Nobody running IT infrastructure wants yet another agent on every host. So we collect in this order, and drop to the next only where the one before cannot reach:
>
> 1. Agentless: what the platform already sends, set up centrally. Windows Event Forwarding, syslog.
> 2. Platform-native, opinionated and automated: the platform's own logging, configured and deployed by us. Sysmon and the Windows audit policy (edge-integration-windows), auditd and rsyslog (edge-integration-linux).
> 3. An agent, for what neither reaches: hosts outside a domain, log files, and channels WEF cannot carry, such as DNS server analytic logging. Ours is hyperi-agent. Third-party agents a site already runs, such as Elastic Beats, are taken natively too.

[![CI](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml) [![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat)](LICENSE)

This is the Windows sibling of [edge-integration-linux](https://github.com/hyperi-io/edge-integration-linux). It is early. The Sysmon configs and installer, the WEF event selection and the audit policy are here. The group policy tooling is written and waits on a lab domain to be tested.

## What is here

| Path | Holds |
|---|---|
| `sysmon/Install-HyperiSysmon.ps1` | Installs Sysmon from Microsoft with one of the configs below, and keeps it current. See [Sysmon](docs/sysmon.md) and [deploying](docs/deploying.md). |
| `sysmon/hyperi-sysmon-{low,medium,high}.xml` | The Sysmon configs, one per level. |
| `sysmon/dns/`, `sysmon/overlays/` | DNS logging tiers, and overlays for domain controllers, web servers and SQL Server. |
| `wef/hyperi-wef-subscription.xml` | The default WEF event selection, 54 queries. |
| `wef/hyperi-wef-subscription-basic.xml` | A smaller selection for where event volume has to come down, 39 queries. |
| `wef/*.ps1` | Group policy and the hub's Kerberos identity, headless or through `Start-HyperiWefSetup.ps1`. See [WEF](docs/wef.md), or [by hand](docs/wef-manual.md). |
| `wef/hyperi-windows-audit-policy.csv` | The advanced audit policy, 21 subcategories, in the CSV format Group Policy imports. It turns on the Security events the selections forward. |

Both selections forward the whole `Microsoft-Windows-Sysmon/Operational` channel, so a host with Sysmon installed sends its Sysmon events with no change to the subscription.

EdgeStream Hub is HyperI's log receiver (https://hyperi-io.github.io/edgestream-hub/).

## Getting help

Open an issue at https://github.com/hyperi-io/edge-integration-windows/issues.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
