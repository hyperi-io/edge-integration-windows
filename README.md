# edge-integration-windows

Windows endpoint audit for EdgeStream Hub: Sysmon on each host, and Windows Event Forwarding (WEF) set up by group policy.

[![CI](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml) [![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat)](LICENSE)

This is the Windows sibling of [edge-integration-linux](https://github.com/hyperi-io/edge-integration-linux). It replaces the Windows endpoint integration of HyperCollector 2.x. The table below maps each part 2.x shipped for Windows endpoints to what replaces it here, bar the Beats installer.

## Migrating from HyperCollector 2.x

The 2.x lineage and version trail are in [docs/history.md](docs/history.md).

| In HyperCollector 2.x | Here | Status |
|---|---|---|
| WEF event selections, default and basic | `wef/hyperi-wef-subscription.xml` and `wef/hyperi-wef-subscription-basic.xml` | Migrated |
| Advanced audit policy CSV | `wef/hyperi-windows-audit-policy.csv` | Migrated |
| Sysmon config `hs-sysmon.xml` | A [sysmon-modular](https://github.com/olafhartong/sysmon-modular) configuration that keeps the 2.x exclusions still worth having | To do |
| Sysmon deploy script and bundled `Sysmon64.exe` | A PowerShell installer that downloads Sysmon from Microsoft, then installs, upgrades or changes the config in place. Deployment by Ansible, Configuration Manager, Intune and group policy | To do |
| WEF procedure (PDF): the audit and WEF client group policies | A PowerShell tool that creates both group policies, and docs that replace the PDF | To do |
| WEF procedure (PDF): building a Windows WEC server | EdgeStream Hub is the WEF collector | Replaced |
| NXLog CE on a WEC server | Goes with the WEC server | Replaced |
| NXLog CE on a standalone host | A route to the hub for hosts outside a domain: WEF over TLS, or an agent | Open |
| Beats installer | None. The installer is specific to HyperSec's hosted service | Not migrating |

## What is here

| Path | Holds |
|---|---|
| `wef/hyperi-wef-subscription.xml` | The default WEF event selection. |
| `wef/hyperi-wef-subscription-basic.xml` | The basic WEF event selection, for where event volume has to come down. |
| `wef/hyperi-windows-audit-policy.csv` | The advanced audit policy in the CSV format Group Policy imports. It turns on the Security events the selections forward. |

The default and basic selections forward the whole `Microsoft-Windows-Sysmon/Operational` channel, so a host with Sysmon installed sends its Sysmon events with no change to the subscription.

EdgeStream Hub is HyperI's log receiver (https://hyperi-io.github.io/edgestream-hub/).

## Getting help

Open an issue at https://github.com/hyperi-io/edge-integration-windows/issues.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
