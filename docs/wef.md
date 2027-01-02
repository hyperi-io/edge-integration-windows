# Windows Event Forwarding

Hosts push their events to a Windows Event Collector (WEC) with Windows Event Forwarding (WEF), set up by group policy. Nothing listens on the host. The collector is a Windows Server running the Windows Event Collector service, or a Linux collector such as EdgeStream Hub once it takes WEF.

The scripts in `wef/` run headless in the Windows PowerShell 5.1 built into Windows 10, 11 and Server 2016 onwards (Server 2012 R2 needs WMF 5.1), and `wef\Start-HyperiWefSetup.ps1` opens a window over them ([step by step](wef-setup-app.md)). They port the C# WEF wizard of DFE/XDR 2.1 and HyperCollector 2.x (https://github.com/hyperi-io/edge-wef-wizard) to PowerShell, see [why](architecture.md#why-its-built-this-way). By hand: [Setting up WEF by hand](wef-manual.md).

- `Install-HyperiWecServer.ps1` sets up the collector service, WinRM on 5985 and its URL ACLs, the ForwardedEvents size and the subscriptions. Run it on an admin host against collectors over WinRM (`-ComputerName`), or on the collector itself. `-Profiles` says what every host sends, and `tls-check` in it adds the [TLS check](tls.md#what-it-sends)'s results.
- `New-HyperiWefGpo.ps1` creates the audit policy GPO and the WEF client GPO, unlinked. Run it on a host with GPMC and the AD module. Three switches [change the domain itself](#domain-changes), and `tls-check` in `-Profiles` creates the GPO for the [TLS check](tls.md), alone or beside the other two.
- `Test-HyperiWefFlow.ps1` proves a marker event reaches the collector before any GPO is linked, then restores the pilot. Run it on the pilot host itself (`-PilotHost localhost`), or on an admin host when the pilot has WinRM on.
- `New-HyperiCollectorIdentity.ps1` creates a Linux collector's Kerberos account and its keytab, or its password with `-PasswordFile`. Run it in an elevated session with the AD module, and ktpass for a keytab.
- `Sync-HyperiWefGroup.ps1` compares an AD group with a list of hosts, and fills it with `-Fill`.
- `Test-HyperiWefSetup.ps1` checks the collector's address before the GPOs (`-Stage Preflight`), a collector (`-Stage Collector`) or a host (`-Stage Host`).

A server's job adds [events of its own](wef-servers.md): domain controllers, web, SQL, file, VPN and jump servers. To change which events hosts send, how soon they arrive or which noise is left out, see [What hosts send](wef-events.md).

## Setting it up

Roll out in stages: a few test hosts, then servers, then workstations, then domain controllers.

1. Set up the collector. On a Windows collector:

   ```powershell
   .\Install-HyperiWecServer.ps1 -ComputerName wec1.example.com, wec2.example.com -Profiles medium -LogSizeGB 8
   .\Test-HyperiWefSetup.ps1 -Stage Collector
   ```

   Run the check on each collector, see [Windows Server 2019 and later](#windows-server-2019-and-later). `-ReadExistingEvents` has each host send the matching events it already holds. Leave it off a large rollout, as every host sends its backlog at once.

   For a Linux collector, create its [Kerberos identity](wef-sign-in.md) instead, in an elevated session. Give the keytab to its admin and delete your copy:

   ```powershell
   .\New-HyperiCollectorIdentity.ps1 -CollectorFqdn wec.example.com -KeytabPath .\hosts-wec.keytab
   ```

   Prove events flow from one pilot host before any GPO is linked. Run it on the pilot itself, as Windows clients ship with WinRM off. It turns WinRM on for the run and back off if it was off. For a Linux collector add `-SkipCollectorCheck` and search the collector's events for the marker it prints. The run can take 20 minutes. Raise `-WaitMinutes` where the collector takes delivery every 10 minutes or more:

   ```powershell
   .\Test-HyperiWefFlow.ps1 -PilotHost localhost -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
   ```

2. Create the GPOs, pointing the client GPO at the collector. The script checks the collector's address first, and `-SkipPreflight` leaves that out where the collector isn't up yet. The last three switches [change the domain itself](#domain-changes), whatever is linked:

   ```powershell
   .\New-HyperiWefGpo.ps1 -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -AuditReplication -AuditDirectoryChanges -DomainControllerReaders
   ```

3. Link them to each stage's OU in turn:

   ```powershell
   New-GPLink -Name 'HyperI audit policy' -Target 'OU=WEF test,DC=example,DC=com'
   New-GPLink -Name 'HyperI WEF client' -Target 'OU=WEF test,DC=example,DC=com'
   ```

4. Restart each host once the GPOs apply. NETWORK SERVICE picks up its Event Log Readers membership at the restart. Restart Windows 10 and 11 rather than shut them down, as [a power-on with Fast Startup skips start-up scripts](https://learn.microsoft.com/en-us/archive/blogs/keithmayer/supporting-windows-8-fast-startup-with-group-policy).

## Running it again, and removal

Both scripts can run any number of times. A second run changes only what differs. `New-HyperiWefGpo.ps1` writes a mark in each GPO's comment, with the version it left. What a run does depends on the GPO it finds:

| The GPO | A run |
|---|---|
| Holds what the run asks for | leaves it alone, linked or not |
| Holds something else and isn't linked | updates it in place |
| Holds something else and is linked | stops, and changes it with `-UpdateLinked` |
| Was edited by hand, or isn't this script's | stops, and replaces those settings with `-UpdateLinked` |

A run that stops here changes none of them. One that fails later has changed some, and the next run finishes it. Hosts take an update to a linked GPO at their next refresh, and to a start-up script at their next restart. So `-UpdateLinked` belongs in your change window. The same settings have to be given each time, as a run without `-SecurityLogSizeMB` puts its default back.

Removing it all is [five steps](deploying.md#removing-it), as a host keeps some settings after a GPO goes. `New-HyperiWefGpo.ps1 -Uninstall` deletes the GPOs it made, and none while one is still linked. `Install-HyperiWecServer.ps1 -Uninstall` removes the subscriptions it made and puts the collector's services, firewall rules and log size back, unless other subscriptions use them.

## Domain changes

Three switches of `New-HyperiWefGpo.ps1` change the domain and not a GPO. Without `-SubscriptionManager` they do that alone, for a domain whose GPOs are already there.

- `-DomainControllerReaders` adds NETWORK SERVICE to the domain's built-in Event Log Readers, as domain controllers have no local groups for the client GPO to change. It is live on every DC at its next WinRM restart. With `-Uninstall` it takes it out again.
- `-AuditReplication` and `-AuditDirectoryChanges` add audit entries to the domain at once, the second to its DNS zones and the forest's too. To take them away, run `.\New-HyperiWefGpo.ps1 -RemoveDomainAudit -AuditReplication -AuditDirectoryChanges`, or give both with `-Uninstall`. Leave them where Microsoft Defender for Identity runs or someone audited the same objects by hand. Windows joins such entries into one and the script can't tell whose it was.

## Several collectors

`New-HyperiWefGpo.ps1 -SubscriptionManager` takes several values, each in its own quotes: `'Server=<first>,Refresh=60', 'Server=<second>,Refresh=60'`. Each host sends all its events to every one of them. They share no load. To share it, give each collector its own client GPO linked to its share of the hosts. Run the script once for each with another `-Prefix` and leave the second audit policy GPO unlinked. The host check with that `-Prefix` then warns that the other audit policy is the one applied.

When a group policy changes a host's list of collectors, the host drops its subscriptions to every collector and makes them again (the ones that didn't change included). Whether that repeats or loses events is untested.

## What the GPOs set

The audit policy GPO applies `wef/hyperi-windows-audit-policy.csv` and forces subcategory settings over the legacy audit categories. Windows clears a host's own audit settings first. A subcategory with no row in the file goes off unless another GPO sets it. `compliance` in `-Profiles` adds `wef/hyperi-windows-audit-policy-compliance.csv`, which is what the DISA STIGs and CIS benchmarks ask for beyond that. Its row takes the place of the first file's for the same subcategory.

The WEF client GPO sets the subscription manager, sets WinRM to start automatically, and adds NETWORK SERVICE to Event Log Readers, so WinRM can read the Security and Sysmon logs. It adds the group membership without replacing the group's other members.

It runs `Set-HyperiWefHost.ps1` when a host starts. That turns on the DriverFrameworks-UserMode, LSA and TaskScheduler Operational logs, which Windows ships off and the subscription reads. It lets Event Log Readers read the SMBClient Operational and SMBServer Audit logs, which Windows ships without that access. It notes what each log was, and `-Uninstall` puts it back. DNS-Client Operational stays off, because it logs every lookup.

With `high`, `jump`, `sshd` or `rd-gateway` in `-Profiles`, or with `-ScriptBlocks true`, it has PowerShell log the text of every script and gives that log at least 64 MB (`-PowerShellLogSizeMB`). A script can hold a password. `-CommandLines true` puts the command line in event 4688 on every host the GPO reaches, which one without Sysmon needs. A command line can hold a password too.

A host's own logs are the only buffer while the collector is away. The host sends what they still hold once it's back. The client GPO's start-up script gives the Security log 192 MB, about 11 hours at 5 KB a second, and leaves a larger one as it is. Windows ships it at 20 MB, about 70 minutes. `-SecurityLogSizeMB` sets another size, and 0 leaves each host its own. For a longer outage, multiply the busiest rate by the outage and add half again.

Neither GPO opens a WinRM listener or a firewall rule. A source-initiated subscription has the host connect out to the collector, so nothing needs to reach it.

## File audit on developers' machines

`New-HyperiWefGpo.ps1 -FileAudit` has hosts write event 4663 each time a program reads a saved login in somebody's profile, such as `.aws\credentials`, `.npmrc` or `.kube\config`. It also logs each change to the hosts file, OpenSSH's `administrators_authorized_keys` and PowerShell's profiles for all users. Sysmon logs those files only when one is made or replaced and not when a line is added. It's off by default. Make developers' machines a set of policies with its own `-Prefix` and use the switch there. Ansible's setting is `hyperi_wef_gpo_file_audit`.

The switch turns on Windows' File System auditing. At startup and daily, `Set-HyperiFileAudit.ps1` puts an audit entry on each file it lists and never changes who can open one. The collector asks for the events with `developer` in `-Profiles`, or `developer=<group>` in `-ProfileGroups`.

- Most of these reads are a tool reading its own file, such as `npm` at every command. Look for one program that reads several tools' files. Backup tools and secret scanners do that too.
- A Windows update then fills the host's Security log, as Windows audits its own files too. A large one logged 165,000 events, 139 MB. Give `-SecurityLogSizeMB` 384 there.
- A file made since the last run isn't logged until the next one.
- The collector's `developer` list asks for reads of any file and for changes to the computer's files alone. Where you have audit entries on other files, their reads come too.
- A change to one of the computer's files is missed where a program reaches it by a hard link from elsewhere, where its name has unusual capitals, or where Windows isn't on C:.
- Some login files are left out: one that is a link, sits behind a link or has a second name on the disk, one a setting or an environment variable keeps elsewhere, and those of a profile on a server share or on a volume mounted as a folder.
- To turn it off, run the same `New-HyperiWefGpo.ps1` command without the switch. Add `-UpdateLinked` where the policy is linked. Unlinking the policy turns it off too. Once a host has the change, its next daily run takes the entries off. The task tries a file that fails again the next day and goes once all are done.

## Checking a host

To check a host the GPOs apply to, read its forwarding log, or run `Test-HyperiWefSetup.ps1 -Stage Host` on it:

```powershell
Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 10 | Format-Table TimeCreated, Id, Message -Wrap
```

- Event 104: the host reached the subscription manager. Windows doesn't write one each time.
- Event 100: it created the subscription, so it reached a collector.
- Event 101: it created the subscription but can't read some of its channels. Either Sysmon or the TLS check isn't installed, NETWORK SERVICE isn't in Event Log Readers yet, or the host hasn't restarted since the WEF client GPO applied. A host that sends everything but Security events needs that restart. A domain controller needs `-DomainControllerReaders` before it. Windows never reads a log made after it subscribed, so the Sysmon and TLS check installers run `gpupdate /target:computer /force` when they make theirs. In a start-up script they restart WinRM instead, as Windows drops a refresh asked for there. Restart a host instead where no domain controller answers it or its collector's address doesn't come from a group policy.
- Event 102: it couldn't create the subscription and tries again by itself. With error 15001 Windows can't read the query: run `Install-HyperiWecServer.ps1` from the newest release with the same settings as before. With error 5004 it can read none of the subscription's logs. Ours each read one that every host has on a Windows collector.
- Event 103: it left the subscription.
- Event 105: it couldn't reach the subscription manager. The message gives the address and an error code. Code 5 (access denied) usually means the subscription doesn't allow the host's group. With 2150859263 a Server 2025 collector takes nothing from the host, because the host couldn't make one of its subscriptions. Event 102 names that one. Turn it off on the collector with `wecutil ss <subscription> /e:false`, and the others start again by themselves. That stops it for every host, so put it right and turn it on again with `/e:true`.
  - A domain controller can log a 105 with code 1311 at each start, before it can sign itself in. An event 100 or 104 after it means it has reached a collector since.
- Event 107: it has no certificate from the CA that `IssuerCA` names and doesn't use that address.
- No events at all: the GPO probably hasn't applied to the host. `gpresult /r /scope computer` shows whether both GPOs applied.

The script also warns where Defender has logged nothing since it started over a day ago. After an update of its own it can find malware and log none of it. Restart that host.

## Signing in

Domain hosts sign in with Kerberos over HTTP on 5985. A collector can take Kerberos inside HTTPS or client certificates on 5986 instead. Each way has [its own setup steps](wef-sign-in.md).

## Windows Server 2019 and later

On Windows Server 2019 and later with over 3.5 GB of memory, WinRM and the collector service run in separate processes. The collector then receives nothing until both WinRM URLs, 5985 and 5986, grant the collector service, and hosts log event 105 with error 2150859027 ([Microsoft's article](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/events-not-forwarded-by-windows-server-collector)). Server 2016 and earlier run both services in one process by default. `Install-HyperiWecServer.ps1` grants it on every version, and `Test-HyperiWefSetup.ps1 -Stage Collector` reports whether the processes are separate and fails when the grant is missing.
