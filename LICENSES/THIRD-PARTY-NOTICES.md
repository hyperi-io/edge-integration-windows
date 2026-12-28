# Third-party notices

The Sysmon configurations in `sysmon/` are built from these sources. Each module file under `sysmon/modules/` names the one it adapts.

| Source | Licence | Used for |
|---|---|---|
| [sysmon-modular](https://github.com/olafhartong/sysmon-modular), Olaf Hartong and contributors | MIT, text in `LICENSES/sysmon-modular-MIT.txt` | The module framework, the merge tool and most modules, some adapted. A copy in `sysmon/modules/` names the module it adapts. The build adapts the image load rules that test `OriginalFileName`, makes the changes in `sysmon/corrections.yaml` and names rules from `sysmon/attack.csv` |
| [sysmon-config](https://github.com/NextronSystems/sysmon-config), Florian Roth and Nextron Systems, forked from SwiftOnSecurity's sysmon-config | Creative Commons Attribution 4.0, as stated in its header | Rules in `sysmon/modules/*/include_nextron_*.xml` |
| [windows_event_logging](https://github.com/AustralianCyberSecurityCentre/windows_event_logging), Australian Cyber Security Centre | BSD-3-Clause, text in `LICENSES/windows_event_logging-BSD-3-Clause.txt` | Rules in `sysmon/modules/*/include_acsc_*.xml` |
| [MITRE ATT&CK](https://attack.mitre.org/), The MITRE Corporation | ATT&CK terms of use, text in `shared/attack/LICENSE-MITRE.txt` | `shared/attack/attack.json`, technique ids in `shared/rules/labels/windows.json`, `sysmon/attack.csv` and `wef/hyperi-wef-attack.csv`, and ids and names in `sysmon/corrections.yaml`, `sysmon/modules/` and the configs |
| [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS) | GPL-3.0 | Read by a test at a pinned commit, never copied in |

`sysmon/sources.yaml` pins each source by commit, bar MITRE ATT&CK. It also has the sha256 of the merge tool and of the Nextron and ACSC configs. `shared/pin.json` has the hash of the ATT&CK copy. `sysmon/ledger.csv` records the decision on every Nextron and ACSC rule.

The event queries in `wef/*.xml` and `shared/rules/collect/windows.json` are built on the two sample subscriptions in Microsoft's [Use Windows Event Forwarding to help with intrusion detection](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection). The page's source was published in MicrosoftDocs/windows-itpro-docs, with its code under MIT. Copyright (c) Microsoft Corporation, text in `LICENSES/windows-itpro-docs-MIT.txt`.
