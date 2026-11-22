# History

This repo continues the Windows endpoint integration of HyperCollector 2.x. HyperCollector was HyperSec's log collector. HyperSec became HyperI, and EdgeStream Hub took over from the collector. 

The HyperCollector Integration Repository formed on 2023-11-08, when four deployment repos merged into one. Its last release was 2.7.1, on 2024-11-07. It held six directories:

| 2.x directory | Held | Went to |
|---|---|---|
| `collector-endpoint-linux` | The Ansible deployment of auditd and rsyslog | [edge-integration-linux](https://github.com/hyperi-io/edge-integration-linux) |
| `collector-endpoint-windows-sysmon` | The Sysmon config, the Sysmon binary and a deploy script | This repo |
| `collector-wef` | The WEF event selections, the audit policy and the WEF procedure as a PDF | This repo |
| `collector-endpoint-windows-nxlog` | NXLog CE configs, the NXLog installer and deploy scripts for a WEC server and a standalone host | This repo, for the standalone host |
| `collector-beats` | A PowerShell installer for Beats, written for HyperSec's hosted service | Not migrated |
| `cloud` | Azure log setup scripts | Outside this repo |

Where each 2.x part went:

| In HyperCollector 2.x | Here | Status |
|---|---|---|
| WEF event selections, default and basic | `wef/hyperi-wef-queries.xml`, generated into the low, medium and high levels and the dc overlay, with domain controller auditing added | Migrated |
| Advanced audit policy CSV | `wef/hyperi-windows-audit-policy.csv` | Migrated |
| Sysmon config `hs-sysmon.xml` | Three levels merged from sysmon-modular, Nextron, the ACSC and the 2.x config, plus DNS tiers and overlays. See [Sysmon](sysmon.md) | Migrated |
| Sysmon deploy script and bundled `Sysmon64.exe` | `sysmon/Install-HyperiSysmon.ps1`, which downloads Sysmon from Microsoft and never ships it, deployed by Configuration Manager, Intune or Ansible. See [Deploying](deploying.md) | Migrated |
| WEF procedure (PDF): the audit and WEF client group policies | `wef/New-HyperiWefGpo.ps1` and the setup window, and [Setting up WEF by hand](wef-manual.md) in place of the PDF | Migrated, lab test pending |
| WEF procedure (PDF): building a Windows WEC server | EdgeStream Hub is the WEF collector | Replaced |
| NXLog CE on a WEC server | Goes with the WEC server | Replaced |
| NXLog CE on a standalone host | A route to the hub for hosts outside a domain: WEF over TLS, or hyperi-agent | Open |
| Beats installer | None. The installer is specific to HyperSec's hosted service, and the hub takes Beats a site already runs | Not migrating |

## Version trail

Releases of the 2.x repo, newest first:

| Version | Date | Change |
|---|---|---|
| v2.7 | 2024-11-07 | The hosted-service components merged in. Sysmon and its config updated for Sysmon 15. |
| v1.9 | 2023-11-27 | Stand-alone Sysmon deployment split out of the NXLog deployment. |
| v1.8 | 2023-11-20 | The Beats installer merged in. |
| v1.7 | 2023-11-08 | The Linux endpoint, WEC deploy, Sysmon deploy and NXLog deploy repos merged. |

Each Windows part as 2.x left it:

| Part and last version | Date | Built on |
|---|---|---|
| Sysmon config, `hs-sysmon.xml` v1.5 | 2023-04-20 | [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) with 13 exclusion rules added. Its header credits the [ACSC Sysmon config](https://github.com/AustralianCyberSecurityCentre/windows_event_logging) as well. Sysmon schema 4.50. |
| WEF event selections v1.6 | 2023-09-04 | Microsoft's WEF best-practice subscription queries. |
| WEF procedure, PDF 1.7.1 | 2024-01-22 | Versions 1.6 and 1.6.1 came before it. |
| NXLog configs 2.7.1 | 2023-11-09 | NXLog CE 3.2.2329. |
| Beats installer v4.3.1 | 2021-10-01 | |

The Sysmon config's changelog, from the header of `hs-sysmon.xml`:

| Version | Date | Change |
|---|---|---|
| v1.5 | 2023-04-20 | Sysmon 15 update. |
| v1.4 | 2022-05-30 | Expanded exclude list, Sysmon 13 updates, process tampering inclusions. |
| v1.3 | 2022-04-02 | First config enabled for small and medium sites. |
| v1.2 | 2022-03-23 | Merge fixes. |
| v1.1 | 2021-08-02 | Merged the ACSC and SwiftOnSecurity configs. |
| v1.0 | 2021-02-01 | Initial fork. |

The agent has a trail of its own. Where an agentless or platform-native route can't reach, hyperi-agent does, and it's the third generation of our Windows agent, each sharper than the last.

| Generation | Repo | Years | What it brought |
|---|---|---|---|
| Go agent | hyperi-io/hypersec-agent-windows | 2024 to 2026, last release v1.0.10 on 2026-08-05 | Built for the HyperSec private cloud, much of it by JK Gunnink. It read Event Log channels and tailed files, filtered with a YAML rules engine, and shipped gzip JSON batches over HTTPS with client certificates, a failover endpoint and its own self-updater. |
| Rust, first build | catinspace-au/hypersec-agent | 2026-01-13 | Moved the agent to Rust, HyperI's language for anything on the hot path, and laid out the design that stuck: a shared core with one crate per operating system. |
| Rust rebuild | https://github.com/hyperi-io/hyperi-agent | 2026-11-20 on | The agent as it ships now, Apache-2.0 and built on scalo-rs. Delivery is at-least-once, and a test proves it: it kills the pipeline seven times mid-stream and checks no line is lost. Windows comes first, then Linux and macOS. |

The rebuild fixed what the Go agent couldn't. Go was the only Go code in a Python and Rust shop, the agent ran as a console app with no Windows service or installer, and a crash could drop events in flight. The Rust agent delivers every event at least once and shares its runtime with the rest of the HyperI stack, and a Windows service and installer are next on its list.
