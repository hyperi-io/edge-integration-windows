# edge-integration-windows

Windows endpoint audit with Sysmon and Windows Event Forwarding for EdgeStream Hub.

![edge-integration-windows installing Sysmon with a tuned config, running again with nothing changed, then five Sysmon events](https://hyperi.io/wp-content/uploads/capture/edge-integration-windows.adede2bd.gif)

More at <https://hyperi.io/open-source/edge-integration-windows/>.

> **Agents are a last resort.** Nobody running IT infrastructure wants yet another agent on every host. So we collect in this order, and drop to the next only where the one before cannot reach:
>
> 1. Agentless: what the platform already sends, set up centrally. Windows Event Forwarding, syslog.
> 2. Platform-native, opinionated and automated: the platform's own logging, configured and deployed by us. Sysmon and the Windows audit policy (edge-integration-windows), auditd and rsyslog (edge-integration-linux), Endpoint Security and the unified log (edge-integration-macos).
> 3. An agent, for what neither reaches: hosts outside a domain, log files, and channels WEF cannot carry, such as DNS server analytic logging. Ours is hyperi-agent. Third-party agents a site already runs, such as Elastic Beats, are taken natively too.

> **Why we build it this way:** "If you want people to do the right thing, make that the easy option"
>
> The best setup is the one you get for free by default. Name a collector and you get group policies that point each host at it and open no port, unlinked until you link them.

[![CI](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml) [![Licence](https://img.shields.io/github/license/hyperi-io/edge-integration-windows)](https://github.com/hyperi-io/edge-integration-windows/blob/main/LICENSE)

## What it does

- Installs Microsoft's Sysmon with one of three configs, low, medium or high, merged from sysmon-modular, Nextron and the ACSC. It never ships the Sysmon binary.
- Adds what suits a host's job on top of any level, such as a domain controller, a web server or a SQL server.
- Loads its config into Windows' built-in Sysmon where that already runs, rather than replacing it.
- Sets up Windows Event Forwarding by domain group policy: an audit policy GPO, a WEF client GPO and the collector, checked before and after. The collector is a Windows Event Collector server, or a Linux one such as EdgeStream Hub once it takes WEF.
- Deploys through Configuration Manager, Intune, Ansible or by hand, and [comes off again](docs/deploying.md#removing-it). It's the Windows sibling of [edge-integration-linux](https://github.com/hyperi-io/edge-integration-linux).
- Checks each host's Windows TLS settings against CNSA 2.0 or [your own profile](docs/tls.md), hourly and opt-in.
- Carries forward everything worth keeping from HyperCollector 2.x. [History](docs/history.md) shows where each 2.x part went.

## Quick start

On a Windows host, in an elevated Windows PowerShell, from the `sysmon` folder of the release zip:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\Install-HyperiSysmon.ps1 -AcceptEula
.\Install-HyperiSysmon.ps1 -AcceptEula
```

The first line lets this one window run downloaded scripts. On a host with no Sysmon the first run returns `Action` `Installed`, and the second `Unchanged`. A Sysmon already there is updated to this config. Restart the host where `RestartNeeded` is true. `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5` then shows the events arriving.

For WEF, run `.\wef\Start-HyperiWefSetup.ps1` from the zip's top folder, on a host with the Group Policy and AD tools. Use an elevated Windows PowerShell and run the same first line there. [The window](docs/wef-setup-app.md) only previews until you untick **Preview only**.

## Configuration

The scripts share one set of profile names. A run sets the profiles it is given, so give the whole list each time. Leaving `tls-check` out doesn't delete its group policy, see [Removing it](docs/deploying.md#removing-it). The settings most sites change:

| Setting | Does |
|---|---|
| `-Profiles` | Sysmon's and the collector's installers and the GPO script: how much to log, `low`, `medium` (default) or `high` |
| `-Profiles medium,web` | Sysmon's installer: a level and what the host does |
| `-SysmonSource` | Sysmon's installer: Microsoft (default) or your share |
| `-ProfileGroups` | Collector's installer: what an AD group's hosts send too |
| `-SubscriptionManager` | GPO script: [the collector](docs/wef.md#setting-it-up) |
| `-Profiles medium,tls-check` | Collector's installer and GPO script: the [TLS check](docs/tls.md) too |

More settings are in [Sysmon](docs/sysmon.md), [WEF](docs/wef.md), [What hosts send](docs/wef-events.md), [What each kind of server sends](docs/wef-servers.md) and [TLS check](docs/tls.md). Ansible's are in [Deploying](docs/deploying.md#ansible-settings) and the role defaults it links.

## Documentation

- [Sysmon](docs/sysmon.md): install, levels and overlays. [Design notes](docs/sysmon-design-notes.md) say why the configs look the way they do.
- [Deploying](docs/deploying.md): Configuration Manager, Intune, Ansible and removing it all.
- [WEF](docs/wef.md): the setup scripts and window. [By hand](docs/wef-manual.md) is the same without scripts, and [signing in](docs/wef-sign-in.md) covers HTTPS and Linux collectors.
- [What hosts send](docs/wef-events.md): event levels, delivery and the noise filter.
- [What each kind of server sends](docs/wef-servers.md): the events and what to set up first.
- [TLS check](docs/tls.md): the hourly check, its profiles, what it sends and what stops misuse.
- [Architecture](docs/architecture.md): how the parts fit and why it's built this way.
- [Endpoint alignment](https://github.com/hyperi-io/hyperi-agent/blob/main/docs/endpoint-alignment.md): the settings and names our four endpoint projects share.
- [History](docs/history.md): what came over from HyperCollector 2.x, and where the agent came from.

## Getting help

Open an issue at https://github.com/hyperi-io/edge-integration-windows/issues.

## Contributing

Open a pull request against `main`. CI runs the config and selection checks on Linux and the Sysmon, WEF and TLS tests on a Windows runner, and both must pass.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
