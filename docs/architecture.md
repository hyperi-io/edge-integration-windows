# edge-integration-windows architecture

Windows endpoint audit for EdgeStream Hub: Sysmon on each host, configured by us, and Windows Event Forwarding (WEF) set up by domain group policy, so the host forwards its own logs without an agent. An hourly check of the host's TLS settings can use the same forwarding.

```mermaid
flowchart LR
    accTitle: L3 Components -- edge-integration-windows
    accDescr: The Sysmon configs and the event queries are built from the Sysmon modules and the rules shared with hyperi-agent. The TLS lists are copied from hyperi-agent. The installer loads a config into Sysmon on each Windows host. The setup scripts give a Windows Event Collector the event queries and point the host's WEF client at it. The TLS check compares the host's settings with a shared profile. The collector receives the events of all three.

    modules[("Sysmon modules")]
    shared[("Shared rules")]
    configs[("Configs, queries and lists")]
    installer["Installer"]
    gpo["WEF setup scripts"]
    tls["TLS check"]
    winhost["Windows host"]
    hub["WEC collector"]

    modules --> configs
    shared --> configs
    configs --> installer
    configs --> gpo
    configs --> tls
    installer --> winhost
    gpo --> winhost
    gpo --> hub
    tls --> winhost
    winhost --> hub

    classDef default fill:#F8FAFC,stroke:#64748B,stroke-width:1px,color:#0F172A
    classDef store fill:#DDF3EC,stroke:#00785A,stroke-width:1px,color:#0B3327
    classDef ext fill:#EEF0F2,stroke:#6B7280,stroke-width:1px,stroke-dasharray:4 3,color:#1F2937
    class modules,shared,configs store
    class hub ext
```

*Figure 1. L3 Components -- edge-integration-windows.* Up: top of edge-integration-windows.

## How data flows

1. `test/sysmon_build.py` merges the Sysmon modules into three level configs and the overlays. CI fails a config that is out of date.
2. The installer loads one level config into Sysmon on each host, with any overlays. Configuration Manager, Intune, Ansible or an administrator runs it.
3. The GPO scripts create the audit policy GPO and the WEF client GPO in Active Directory, and give a Linux collector its Kerberos identity. The collector script sets up a Windows one.
4. The collector's subscriptions hold the event queries `test/wef_build.py` writes from the shared rules and its own TLS query. Each host connects out to the collector, reads its subscriptions and sends the events they select.
5. Where it's installed, the TLS check runs hourly by default and writes its results to a log of its own. It writes none where hyperi-agent runs, as the agent reports them. The collector script adds a subscription for that log when `tls-check` is in its `-Profiles`.

## Components

| Part | Role | Page |
|---|---|---|
| Sysmon modules | sysmon-modular modules, HyperI modules and the selection and ledger that decide what each level takes | [Sysmon design notes](sysmon-design-notes.md) |
| Configs, queries and lists | The Sysmon levels and overlays, the event queries and the TLS lists | [Sysmon](sysmon.md), [What hosts send](wef-events.md) |
| Installer | Installs, upgrades, reloads or uninstalls Sysmon, and loads the config into built-in Sysmon | [Sysmon](sysmon.md), [Deploying](deploying.md) |
| WEF setup scripts | The audit and WEF client GPOs, a Windows collector, a Linux collector's Kerberos identity, and the checks before and after | [WEF](wef.md) |
| TLS check | Compares the host's TLS settings with a profile on a schedule | [TLS check](tls.md) |
| Shared rules | The event queries, noise filter, technique labels, ATT&CK data and TLS profiles, copied from hyperi-agent into `shared/` | [Shared rules](#shared-rules) |
| Windows host | Runs Sysmon and the WEF client. No agent | [WEF by hand](wef-manual.md) |
| WEC collector | Receives what hosts forward | [WEF](wef.md) |

## External dependencies

- Sysmon itself, from Microsoft's download, an administrator's share, or the Windows optional feature. Never shipped here.
- Active Directory and Group Policy, for WEF and Kerberos.
- A WEF collector: a Windows Server running the Windows Event Collector service, or a Linux collector such as EdgeStream Hub once it takes WEF. The GPO scripts take its address and nothing else.
- `shared/`, copied from hyperi-agent: [Shared rules](#shared-rules). The pull request check on it and the weekly update read that repo from GitHub.
- The pinned sources in `sysmon/sources.yaml`, read at build time only.

## Shared rules

hyperi-agent holds the rules its endpoint integrations share: which events to collect, drop and label, and the TLS profiles. They are edited there. This repo has an unedited copy of the Windows event rules and the TLS profiles, so both report a host the same way, and it works without the others.

- `shared/pin.json` names the hyperi-agent version and the hash of every file. A test checks each hash.
- Each week a workflow takes the newest release, writes the files made from it with `scripts/regenerate-shared.sh`, and opens a pull request that says what changes on a host. It can't change a workflow. Copy `shared/rules/workflow/shared-files.yml` into `.github/workflows/` by hand when a test asks for it.
- An id under `hold` in the pin leaves a noise rule out of the build. Other fixes go to hyperi-agent.

The levels, overlays, services and settings have the same names in hyperi-agent and the Linux and macOS integrations. Each has the ones that suit its hosts. Sysmon rules aren't shared, as an event gets one rule name and the order of the rules decides it.

## Deployment variants

- Domain hosts forward over WEF with Kerberos. Hosts outside a domain need WEF over TLS with client certificates, or hyperi-agent.
- Sysmon goes on by any of Configuration Manager, Intune, Ansible or by hand. All of them run the same installer.
- Windows 11, Server 2022 and Server 2025 may run Windows' built-in Sysmon, which takes our config in place.

## Design considerations

- Security: no Sysmon exclusion trusts a name, folder or command line an attacker can set, and none trusts a LOLBAS binary. The installer checks Microsoft's signature to the root and holds its files locked from check to load. The TLS check runs under an account of its own, and only where administrators alone can change its files and task.
- Reliability: the installer changes nothing on a host that is already right, so it can run on a schedule and repair drift.
- Operations: nothing listens on a host. The client connects out, so no inbound port opens.

## Why it's built this way

- Agentless first. Nobody running IT infrastructure wants another agent, so Windows' own logging and forwarding carry everything they can.
- Sysmon is downloaded, never bundled, because the Sysinternals licence does not allow redistribution.
- The configs are a ledgered merge, not a copy of one public config, so every kept and dropped rule has a recorded reason.
- The WEF setup is a PowerShell port of the C# WEF wizard in DFE/XDR 2.1 and HyperCollector 2.x (https://github.com/hyperi-io/edge-wef-wizard). The wizard is a WPF app on .NET Framework 4.6.1, built in Visual Studio and shipped with its NuGet libraries. The port runs in the Windows PowerShell 5.1 every supported host has, so there is nothing to build, sign or install, and each step can be read before it runs. It gives up a little: the wizard's styled window, and its OU browser, which linked the GPOs. Linking stays with your change process.

## Diagram map

- Figure 1, L3 Components -- edge-integration-windows (this page)
  - L4 Detail -- Sysmon config on a host, in [Sysmon](sysmon.md)
  - L4 Detail -- TLS check on a host, in [TLS check](tls.md)

## What's next

Settings are in [Sysmon](sysmon.md), [WEF](wef.md) and [TLS check](tls.md). Commands, layout and what tends to bite are in the [Context section of CONTRIBUTING.md](../CONTRIBUTING.md#context).
