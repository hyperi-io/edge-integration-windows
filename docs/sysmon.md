# Sysmon

`sysmon/Install-HyperiSysmon.ps1` installs Microsoft's Sysmon with a HyperI config, and reloads or upgrades it when the config or the binary changes. You pick a level for how deep it logs, optionally a DNS tier, and any overlays for what the host does. The installer composes those into one config on the host and loads it:

```mermaid
flowchart LR
    accTitle: L4 Detail -- Sysmon config on a host
    accDescr: The installer takes one level config, an optional DNS tier and any overlays, composes them into one staged config, and loads it into Sysmon from Microsoft's binary.

    level["Level config"]
    dns["DNS tier (optional)"]
    overlay["Overlays (any)"]
    binary["Sysmon from Microsoft"]
    installer["Installer"]
    staged[("Staged config")]
    sysmon["Sysmon driver"]

    level --> installer
    dns --> installer
    overlay --> installer
    binary --> installer
    installer --> staged
    staged --> sysmon

    classDef default fill:#F8FAFC,stroke:#64748B,stroke-width:1px,color:#0F172A
    classDef core fill:#DCEBF7,stroke:#0072B2,stroke-width:2px,color:#0B2A3F
    classDef store fill:#DDF3EC,stroke:#00785A,stroke-width:1px,color:#0B3327
    classDef ext fill:#EEF0F2,stroke:#6B7280,stroke-width:1px,stroke-dasharray:4 3,color:#1F2937
    class installer core
    class staged store
    class binary,sysmon ext
```

*Figure 1. L4 Detail -- Sysmon config on a host.* Up: [README](../README.md).

Why the configs look the way they do is in [Sysmon design notes](sysmon-design-notes.md). Deploying with Configuration Manager, Intune or Ansible is in [deploying](deploying.md).

Run the installer from an elevated Windows PowerShell session, in a copy of the `sysmon` folder:

```powershell
.\Install-HyperiSysmon.ps1 -ConfigPath .\hyperi-sysmon-medium.xml -DnsTier standard -Overlay webserver -AcceptEula
```

| Parameter | Does |
|---|---|
| `-ConfigPath` | The level config to load. |
| `-SysmonSource` | The HTTPS URL of `Sysmon.zip`, or a path to `Sysmon.zip`, the executable or a folder holding it. Default `https://download.sysinternals.com/files/Sysmon.zip`. |
| `-DnsTier` | `targeted`, `standard` or `full`, in place of the level's own DNS logging. |
| `-Overlay` | Any of `dc`, `webserver` and `sql`. |
| `-AttackLabels` | `on` or `off`, see [ATT&CK labels](#attck-labels). |
| `-UseBuiltIn` | Turns on Windows' built-in Sysmon and uses it, uninstalling a Sysinternals Sysmon first. |
| `-AcceptEula` | Accepts the Sysinternals licence terms for the organisation that runs the host. The script stops without it. |
| `-Uninstall` | Uninstalls Sysmon and removes what the script recorded. Takes no other parameter. |
| `-WhatIf` | Shows what it would do. |

We never ship the Sysmon binary. The script downloads it from Microsoft, or takes the copy an administrator put at `-SysmonSource`. Either way it checks the Authenticode signature chains to Microsoft Root Certificate Authority 2010 or 2011 before running it.

Windows 11, Windows Server 2022 and Windows Server 2025 have Sysmon of their own, an optional feature that is off by default and can't run beside the Sysinternals one ([Microsoft](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon)). Where that feature is on and no Sysinternals Sysmon is installed, the script installs or reconfigures the built-in Sysmon and never downloads. Windows Update keeps it patched. The built-in Sysmon's log can need a restart to appear, and the script then returns `RestartNeeded` true.

It can run on a schedule. Absent, it installs. Older than the binary it was given, it upgrades. A different config, or a `Rules` registry value someone edited, it reloads. Otherwise it changes nothing.

Sysmon 15.31 can run without its rules for a few seconds after it loads a config. Process starts are then logged with no rule name, and file events are missed. On test hosts that started processes nonstop, 4 of 960 loads did this and each lasted under 4 seconds.

The script returns `Action` (`Installed`, `Upgraded`, `ConfigUpdated`, `Unchanged`, `Uninstalled` or `NotInstalled`), the Sysmon `Version`, `BuiltIn`, the loaded `ConfigHash`, `RestartNeeded`, `DnsTier`, `Overlay` and `AttackLabels`. `-Uninstall` returns the first two and `ConfigHash`. To check an install, run the same command again: it returns `Action` `Unchanged`. Then `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5` shows the newest events.

## When a run fails

An upgrade uninstalls the old Sysmon first and so does `-UseBuiltIn`. If the new one doesn't install, the script puts the old one back with the new config and reports the failure. If the old one doesn't install with that config, it goes back with Sysmon's default config. If that fails too, the host has no Sysmon and the error says so. The next run tries again.

Both leave Sysmon as it was while another program holds its file open. Close that program and run the script again.

The host also has no Sysmon if Windows can't delete Sysmon's service, because it crashed while it stopped or a program holds it open. Restart the host and run the script again, as the error says.

## ATT&CK labels

Sysmon writes the name of the rule that matched in each event's `RuleName`. For most rules that is `rule=` and the module file it came from. `-AttackLabels on` puts the rule's [MITRE ATT&CK](https://attack.mitre.org/) technique ahead of it. A rule that fits no technique has no name, or one of its own, either way. An event no include rule matched, such as a named pipe at high, has no name. The rules log the same events either way.

| `-AttackLabels` | `RuleName` of `whoami.exe` starting |
|---|---|
| `on` | `technique_id=T1033,technique_name=System Owner/User Discovery,rule=include_living_off_the_land` |
| `off` | `rule=include_living_off_the_land` |

Without the parameter a host keeps its last choice. A host that never had one is off. The configs have both parts. With labels off the installer takes the technique out of its own copy (a config of your own included). Where the config had labels, the `ConfigHash` it returns is then not the file's.

## What it logs

Each level logs everything the level below it does, except some DNS lookups. `test_heavier_level_logs_what_the_lighter_does` holds it to that. Low logs every lookup by the programs it names, such as PowerShell, and every lookup of the tunnelling and paste services it names. Medium and high leave out OCSP and CRL hosts, the local machine and Windows' connectivity check, whatever the program. Medium leaves out reverse lookups too, and every lookup by Chrome, Firefox, SentinelOne and Windows Search. So a browser's lookup of `pastebin.com` is logged at low and high but not at medium.

Medium logs every process start bar its exclusions. High does the same for network connections, remote threads and named pipes, and logs every WMI event and raw disk read. The rules themselves are in `sysmon/hyperi-sysmon-<level>.xml`.

| Event | low | medium | high |
|---|---|---|---|
| Process start (1) | include rules | every start, bar exclusions | as medium |
| Network connection (3) | include rules | as low | every connection, bar exclusions |
| Driver load (6) | every load | every load | every load |
| Raw disk read (9) | off | off | every read |
| Image load (7) | include rules, bar exclusions | as low | as low |
| File create (11) | include rules | as low | as low |
| Registry (12, 13, 14) | include rules | as low | as low |
| Named pipe (17, 18) | include rules | as low | every pipe, bar exclusions |
| WMI (19, 20, 21) | subscriptions created | as low | every event |
| DNS query (22) | `targeted` tier | `standard` tier | `full` tier |
| Executable written (29) | include rules | as low | as low |

DNS logging is picked apart from the level, from `sysmon/dns_tiers.yaml`. Sysmon sees lookups made through the Windows DNS client only. A DNS server's query log, its debug log or analytic channel, is read by [hyperi-agent](https://github.com/hyperi-io/hyperi-agent), because WEF can carry neither.

- `targeted`: lookups by script hosts and tools attackers use, and of tunnelling, dynamic DNS and paste services.
- `standard`: as `full`, without reverse lookups and those by Chrome, Firefox, SentinelOne and Windows Search at their install paths.
- `full`: every lookup except those by Defender for Endpoint (`MsSense.exe`) and those of OCSP and CRL hosts, the local machine and Windows' connectivity check.

An overlay adds logging for what a host does, on top of any level. It never takes any away: the build rejects an overlay with an exclusion rule, and `test_overlay_never_logs_less` checks every level with every overlay. Each overlay's modules are listed in `sysmon/overlays.yaml`.

- `dc`: every raw disk read. Writes to `C:\Windows\NTDS\`, any `ntds.dit` and `\SYSVOL\`.
- `webserver`: every process IIS (`w3wp.exe`), Apache, nginx, PHP or Tomcat starts, and every executable they write. Writes of `.cshtml`, `.vbhtml`, `.svc` and `.phtml`.
- `sql`: every process SQL Server or SQL Agent starts, xp_cmdshell included, and every executable they write.

Every level already logs writes of `.aspx`, `.asp`, `.asa`, `.ashx`, `.asmx`, `.jsp` and `.php` files in any folder, of `web.config` under `\inetpub\` or `\wwwroot\`, and of `applicationHost.config`.

## What it costs

`test/Measure-Sysmon.ps1` runs one workload with Sysmon off, then at each level: 200 process starts, file writes and registry writes, 50 DNS lookups and 50 tries at a TCP connection. Medians of five rounds (`-Repeat 5`) in the `bench` job of `.github/workflows/windows.yml`, on a GitHub-hosted Windows Server 2025 runner ([the run](https://github.com/hyperi-io/edge-integration-windows/actions/runs/52132935110)):

| Level | Workload (ms) | Sysmon CPU (ms) | Events |
|---|---:|---:|---:|
| off | 2,568 | 0 | 0 |
| low | 3,018 | 359 | 522 |
| medium | 3,296 | 328 | 518 |
| high | 3,073 | 312 | 933 |

The three levels' CPU times overlap from round to round. Each round measured Sysmon off, ran the workload once on low unmeasured, then measured low, medium and high. The counts include a few events from Windows itself, which is why low's can pass medium's. This is one host and one workload, too little to size a host from.

## Where the rules come from

The configs are built on [sysmon-modular](https://github.com/olafhartong/sysmon-modular) at a pinned commit. The build changes its own copy of a module. `sysmon/corrections.yaml` fixes rules that match the wrong thing or name the wrong technique. `sysmon/attack.csv` gives a technique to a rule that has none. [Rule names and order](sysmon-design-notes.md#rule-names-and-order) says how rules are named. An image load rule that includes one `OriginalFileName` becomes a test on the end of the file's path. The build stops on any other `OriginalFileName` test there, so an exclusion needs a module of its own. HyperI modules hold the rules kept from Nextron Systems' sysmon-config and the ACSC's Windows event logging config. Sources, commits and licences are in `sysmon/sources.yaml` and the [third-party notices](../LICENSES/THIRD-PARTY-NOTICES.md).

| File | Records |
|---|---|
| `sysmon/selection.csv` | Each module, which levels take it, and why. |
| `sysmon/ledger.csv` | Each Nextron and ACSC rule, kept or dropped, and why. |
| `sysmon/modules/` | HyperI modules. Each says what it logs, or names the module it adapts. |
| `sysmon/corrections.yaml` | Each text changed in a sysmon-modular module and why. |
| `sysmon/attack.csv` | The ATT&CK technique of each rule whose module gives none. |

The level configs are generated. After a change to a module, `shared/attack/attack.json` or any file here but `ledger.csv`, run `uv run --locked python sysmon_build.py render` in `test/`. The same goes for `dns_tiers.yaml` and `overlays.yaml`. A config that is out of date fails the tests.

The Python tests run on Linux. Each config must be current and pass the merge tool's schema check for the Sysmon version pinned in `sysmon/sources.yaml`, and each level must log what the level below it does. No exclusion may trust a binary listed by [LOLBAS](https://lolbas-project.github.io/). Each Sigma Sysmon log category must have its event on, bar raw disk reads at low and medium. `test/Sysmon.Tests.ps1` runs on a GitHub Windows runner: it installs Sysmon at each level, DNS tier and overlay, fires detections and reads each event back from `Microsoft-Windows-Sysmon/Operational`.
