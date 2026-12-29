# edge-integration-windows

Windows endpoint audit with Sysmon and Windows Event Forwarding for EdgeStream Hub.

![edge-integration-windows installing Sysmon with a tuned config, running again with nothing changed, then five Sysmon events](https://hyperi.io/wp-content/uploads/capture/edge-integration-windows.adede2bd.gif)

More at <https://hyperi.io/open-source/edge-integration-windows/>.

> **Agents are a last resort.** Nobody running IT infrastructure wants yet another agent on every host. So we collect in this order, and drop to the next only where the one before cannot reach:
>
> 1. Agentless: what the platform already sends, set up centrally. Windows Event Forwarding, syslog.
> 2. Platform-native, opinionated and automated: the platform's own logging, configured and deployed by us. Sysmon and the Windows audit policy (edge-integration-windows), auditd and rsyslog (edge-integration-linux), Endpoint Security and the unified log (edge-integration-macos).
> 3. An agent, for what neither reaches: hosts outside a domain, log files, and channels WEF cannot carry, such as DNS server analytic logging. Ours is hyperi-agent. Third-party agents a site already runs, such as Elastic Beats, are taken natively too.

[![CI](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml) [![Licence](https://img.shields.io/github/license/hyperi-io/edge-integration-windows)](https://github.com/hyperi-io/edge-integration-windows/blob/main/LICENSE)

## What it does

- Installs Microsoft's Sysmon with one of three configs, low, medium or high, merged from sysmon-modular, Nextron, the ACSC and HyperCollector 2.x. It never ships the Sysmon binary.
- Adds a DNS logging tier and overlays for domain controllers, web servers and SQL Server on top of any level.
- Loads its config into Windows' built-in Sysmon where that already runs, rather than replacing it.
- Sets up Windows Event Forwarding by domain group policy: an audit policy GPO, a WEF client GPO and the collector, checked before and after. The collector is a Windows Event Collector server, or a Linux one such as EdgeStream Hub once it takes WEF.
- Deploys through Configuration Manager, Intune, Ansible or by hand. It's the Windows sibling of [edge-integration-linux](https://github.com/hyperi-io/edge-integration-linux).
- Checks each host's Windows TLS settings against CNSA 2.0 or [your own profile](docs/tls.md), hourly and opt-in.
- Carries forward everything worth keeping from HyperCollector 2.x. [History](docs/history.md) shows where each 2.x part went.

## Quick start

On a Windows host, in an elevated Windows PowerShell, from the `sysmon` folder of the release zip:

```powershell
.\Install-HyperiSysmon.ps1 -ConfigPath .\hyperi-sysmon-medium.xml -AcceptEula
.\Install-HyperiSysmon.ps1 -ConfigPath .\hyperi-sysmon-medium.xml -AcceptEula
```

The first run returns `Action` `Installed`, and the second `Unchanged`. `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5` shows the events arriving. For WEF, run `wef\Start-HyperiWefSetup.ps1` on a host with the Group Policy and AD tools.

## Configuration

| Setting | Does |
|---|---|
| `-ConfigPath` | The level: `hyperi-sysmon-low.xml`, `-medium` or `-high`. |
| `-DnsTier` | `targeted`, `standard` or `full` DNS logging, in place of the level's own. |
| `-Overlay` | Any of `dc`, `webserver` and `sql`. |
| `-SysmonSource` | Where Sysmon comes from. Microsoft's download by default, or a share an administrator fills. |
| `-SubscriptionManager` | For WEF: the collector address the client GPO points hosts at. |
| `-TlsCheck` | For a domain: creates an unlinked GPO that installs the hourly TLS check. On the collector, takes its results. |

Every setting is in [Sysmon](docs/sysmon.md), [WEF](docs/wef.md) and [TLS compliance](docs/tls.md).

## Documentation

- [Sysmon](docs/sysmon.md): install, levels, DNS tiers and overlays. [Design notes](docs/sysmon-design-notes.md) say why the configs look the way they do.
- [Deploying](docs/deploying.md): Configuration Manager, Intune and Ansible.
- [WEF](docs/wef.md): the setup scripts and window. [By hand](docs/wef-manual.md) is the same without scripts.
- [What hosts send](docs/wef-events.md): event levels, delivery and the noise filter.
- [DNS, certificate, web and SQL servers](docs/wef-servers.md): the logs to add for each.
- [TLS compliance](docs/tls.md): the hourly check, its profiles, what it sends and what stops misuse.
- [History](docs/history.md): what came over from HyperCollector 2.x, and where the agent came from.

## Getting help

Open an issue at https://github.com/hyperi-io/edge-integration-windows/issues.

## Contributing

Open a pull request against `main`. CI runs the config and selection checks on Linux and the Sysmon, WEF and TLS tests on a Windows runner, and both must pass.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
