# Windows Event Forwarding

Hosts push their events to a Windows Event Collector (WEC) with Windows Event Forwarding (WEF), set up by group policy. Nothing listens on the host. The collector is a Windows Server running the Windows Event Collector service, or a Linux collector such as EdgeStream Hub once it takes WEF.

The scripts in `wef/` run headless in the Windows PowerShell 5.1 built into Windows 10, 11 and Server 2016 onwards (Server 2012 R2 needs WMF 5.1), and `wef\Start-HyperiWefSetup.ps1` opens a window over them ([step by step](wef-setup-app.md)). They port the C# WEF wizard of DFE/XDR 2.1 and HyperCollector 2.x (https://github.com/hyperi-io/edge-wef-wizard) to PowerShell, see [why](architecture.md#why-its-built-this-way). By hand: [Setting up WEF by hand](wef-manual.md).

| Script | Run on | Does |
|---|---|---|
| `Install-HyperiWecServer.ps1` | An admin host, against collectors over WinRM (`-ComputerName`), or the collector itself | Sets up the collector service, WinRM on 5985 and its URL ACLs, the ForwardedEvents size and the subscriptions. `-TlsCheck` adds the subscription for the [TLS check](tls.md#what-it-sends). |
| `New-HyperiWefGpo.ps1` | A host with GPMC and the AD module | Creates the audit policy GPO and the WEF client GPO, unlinked. `-AuditReplication` and `-AuditDirectoryChanges` add the domain-root audit entries DCSync and directory changes need, and `-DomainControllerReaders` lets domain controllers forward. `-TlsCheck` creates the GPO for the [TLS check](tls.md), alone or beside the other two. |
| `Test-HyperiWefFlow.ps1` | The pilot host itself (`-PilotHost localhost`), or an admin host when the pilot has WinRM on | Proves a marker event reaches the collector before any GPO is linked, then restores the pilot. |
| `New-HyperiCollectorIdentity.ps1` | An elevated session with the AD module, and ktpass for a keytab | Creates a Linux collector's Kerberos account and its keytab, or its password with `-PasswordFile`. |

To set it up, roll out in stages: a few test hosts, then servers, then workstations, then domain controllers.

1. Set up the collector. On a Windows collector:

   ```powershell
   .\Install-HyperiWecServer.ps1 -ComputerName wec1.example.com, wec2.example.com -Level medium -LogSizeGB 8
   .\Test-HyperiWefSetup.ps1 -Stage Collector
   ```

   Run the check on each collector, see [Windows Server 2019 and later](#windows-server-2019-and-later).

   For a Linux collector, create its [Kerberos identity](wef-sign-in.md) instead, in an elevated session. Give the keytab to its admin and delete your copy:

   ```powershell
   .\New-HyperiCollectorIdentity.ps1 -CollectorFqdn wec.example.com -KeytabPath .\hosts-wec.keytab
   ```

   Prove events flow from one pilot host before any GPO is linked. Run it on the pilot itself, as Windows clients ship with WinRM off. It turns WinRM on for the run and back off if it was off. For a Linux collector add `-SkipCollectorCheck` and search the collector's events for the marker it prints. The run can take 20 minutes. Raise `-WaitMinutes` where the collector takes delivery every 10 minutes or more:

   ```powershell
   .\Test-HyperiWefFlow.ps1 -PilotHost localhost -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
   ```

2. Create the GPOs, pointing the client GPO at the collector. The last three switches [change the domain itself](#domain-changes), whatever is linked:

   ```powershell
   .\New-HyperiWefGpo.ps1 -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -AuditReplication -AuditDirectoryChanges -DomainControllerReaders
   ```

3. Link them to each stage's OU in turn:

   ```powershell
   New-GPLink -Name 'HyperI audit policy' -Target 'OU=WEF test,DC=example,DC=com'
   New-GPLink -Name 'HyperI WEF client' -Target 'OU=WEF test,DC=example,DC=com'
   ```

4. Restart each host once the GPOs apply. NETWORK SERVICE picks up its Event Log Readers membership at the restart.

## Domain changes

Three switches of `New-HyperiWefGpo.ps1` change the domain and not a GPO. Without `-SubscriptionManager` they do that alone, for a domain whose GPOs are already there.

- `-DomainControllerReaders` adds NETWORK SERVICE to the domain's built-in Event Log Readers, as domain controllers have no local groups for the client GPO to change. It is live on every DC at its next WinRM restart. Take it out of that group to undo it.
- `-AuditReplication` and `-AuditDirectoryChanges` add audit entries to the domain at once, the second to its DNS zones and the forest's too. To take them away, run `.\New-HyperiWefGpo.ps1 -RemoveDomainAudit -AuditReplication -AuditDirectoryChanges`. Leave them where Microsoft Defender for Identity runs or someone audited the same objects by hand. Windows joins such entries into one and the script can't tell whose it was.

## Several collectors

`New-HyperiWefGpo.ps1 -SubscriptionManager` takes several values, each in its own quotes: `'Server=<first>,Refresh=60', 'Server=<second>,Refresh=60'`. Each host sends all its events to every one of them. They share no load. To share it, give each collector its own client GPO linked to its share of the hosts. Run the script once for each with another `-Prefix` and leave the second audit policy GPO unlinked. The host check with that `-Prefix` then says the audit policy GPO isn't applied, which is expected.

When a group policy changes a host's list of collectors, the host drops its subscriptions to every collector and makes them again (the ones that didn't change included). Whether that repeats or loses events is untested.

## What the GPOs set

The audit policy GPO applies `wef/hyperi-windows-audit-policy.csv` and forces subcategory settings over the legacy audit categories. Windows clears a host's own audit settings first. A subcategory with no row in the file goes off unless another GPO sets it.

The WEF client GPO sets the subscription manager, sets WinRM to start automatically, and adds NETWORK SERVICE to Event Log Readers, so WinRM can read the Security and Sysmon logs. It adds the group membership without replacing the group's other members.

It turns on the CAPI2, DriverFrameworks-UserMode, LSA and TaskScheduler Operational logs, which Windows ships off and the subscription reads. `New-HyperiWefGpo.ps1` never changes a GPO you already have, so add a missing log to it by hand with [step 5 of the manual](wef-manual.md#the-wef-client-gpo). It lets Event Log Readers read the SMBClient and CAPI2 Operational logs, which Windows ships without that access. DNS-Client Operational stays off, because it logs every lookup. Turn it on where you want DNS lookups with `wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true`.

A host's own logs are the only buffer while the collector is away. The host sends what they still hold once it's back. `New-HyperiWefGpo.ps1 -SecurityLogSizeMB` sets the largest size of the Security log and no other. Windows ships it at 20 MB (about 70 minutes at 5 KB a second). For a longer outage, multiply the busiest rate by the outage and add half again. At that rate 8 hours needs about 215 MB.

Neither GPO opens a WinRM listener or a firewall rule. A source-initiated subscription has the host connect out to the collector, so nothing needs to reach it.

## Checking a host

To check a host the GPOs apply to, read its forwarding log, or run `Test-HyperiWefSetup.ps1 -Stage Host` on it:

```powershell
Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 10 | Format-Table TimeCreated, Id, Message -Wrap
```

- Event 104: the host reached the subscription manager. Event 100: it created the subscription.
- Event 101: it created the subscription but can't read some of its channels. Either Sysmon isn't installed, NETWORK SERVICE isn't in Event Log Readers yet, or the host hasn't restarted since the WEF client GPO applied. A host that sends everything but Security events needs that restart. A domain controller needs `-DomainControllerReaders` before it.
- Event 102: it couldn't create the subscription and tries again by itself. With error 15001 Windows can't read the query: run `Install-HyperiWecServer.ps1` again. For `hyperi-wef-tls`, with error 5004, the [TLS check](tls.md) usually isn't installed there yet.
- Event 103: it left the subscription.
- Event 105: it couldn't reach the subscription manager. The message gives the address and an error code. Code 5 (access denied) usually means the subscription doesn't allow the host's group.
- Event 107: it has no certificate from the CA that `IssuerCA` names and doesn't use that address.
- No events at all: the GPO probably hasn't applied to the host. `gpresult /r /scope computer` shows whether both GPOs applied.

## DNS servers

`Install-HyperiWecServer.ps1` puts the dc overlay in a subscription of its own, `hyperi-wef-dc`, delivered every 5 minutes. It has:

- Kerberos tickets asked for or denied
- directory and computer account changes
- directory replication requests (4662), as DCSync makes
- a new Directory Services Restore Mode password (4794)
- certificate sign-ins with no strong mapping, or for another account
- denied Netlogon connections
- a database moved, created or detached, as a copy of the directory made with ntdsutil does
- the DNS server's zones, records and plug-ins

A host without the DNS Server role has no such logs and would report them unreadable (event 101), so domain controllers alone join this one.

A DNS server that isn't a domain controller can't hold AD-integrated zones, only file-backed ones. To include it:

1. Create an AD security group, for example `HyperI WEF DNS servers`, and add the server's computer account.
2. Run `Install-HyperiWecServer.ps1 -DnsServerGroup 'HyperI WEF DNS servers'` on each collector.
3. Restart the server, or run `klist -li 0x3e4 purge` and `Restart-Service WinRM` on it, so the Kerberos ticket WinRM uses carries the new group.
4. On the server, `Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 5` shows event 100 for `hyperi-wef-dc`.

The DNS Server Audit log records changes made through the DNS server. A record written straight into AD over LDAP doesn't appear in it, so `New-HyperiWefGpo.ps1 -AuditDirectoryChanges` also audits DNS records in AD-integrated zones: such a write logs 5137 in the Security log. Each record change made through the DNS server logs 3 to 5 of 5136 and 5137 as well.

## Certificate and federation servers

The medium level forwards AD CS events (4868 to 4900) and the high level forwards AD FS security audits. Every level has the OCSP responder's 5122 to 5124. Both land in the Security log, so they need no extra subscription. The audit policy GPO turns on Audit Certification Services and Audit Application Generated, but each server must turn on its own auditing too:

- On each certification authority, run `certutil -setreg CA\AuditFilter 127`, then `certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD`, then `Restart-Service certsvc`. Without an audit filter the CA logs none of these events. The second command turns on 4899 and 4900, written when a changed template is next used to enrol.
- On each AD FS server, check that Success audits and Failure audits are ticked, under AD FS Management, Edit Federation Service Properties, Events. `(Get-AdfsProperties).LogLevel` lists them as SuccessAudits and FailureAudits, and Server 2022 sets both by default. AD FS also needs the "Generate security audits" user right, which setup grants to NT SERVICE\adfssrv ([Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/troubleshooting/ad-fs-tshoot-logging)). A sign-in then logs 1202, and a wrong password 1203.

## Web and SQL servers

Two more overlays go to web and SQL servers, each to an AD group you name. A host without a log the overlay selects reports it unreadable (event 101), so `Install-HyperiWecServer.ps1` leaves each one out until its group is given. Restart each server once it's in the group, or run `klist -li 0x3e4 purge` and `Restart-Service WinRM` on it. Give the groups on every run of the installer: a run without one removes that subscription.

- `-WebServerGroup` adds `hyperi-wef-webserver`: ASP.NET ViewState failures (1316) and unhandled exceptions (1309), IIS worker crashes and hangs, and IIS configuration changes (29). A 1316 whose reason is "Viewstate was invalid" means a payload signed with the site's machine key was accepted (a sign of code injection with a stolen key). Windows ships the IIS-Configuration Operational log off and readable by Administrators alone. On each server, turn it on and let Event Log Readers read it, then restart WinRM:

  ```powershell
  wevtutil sl Microsoft-IIS-Configuration/Operational /e:true '/ca:O:BAG:SYD:(A;;FA;;;BA)(A;;0x1;;;S-1-5-32-573)'
  ```

  The log doesn't record a hand edit of `applicationHost.config`.
- `-SqlServerGroup` adds `hyperi-wef-sql`: failed logins (18456), `sp_configure` changes such as turning on xp_cmdshell (15457), and blocked xp_cmdshell calls (15281). SQL Server logs all three by default. SQL Server Audit records (33205) come too, from an audit whose target is the Application or Security log. The Security log needs the SQL Server service account, `NT SERVICE\MSSQL$<instance>`, to hold "Generate security audits", and SQL Server restarted after the grant.

## Signing in

Domain hosts sign in with Kerberos over HTTP on 5985. A collector can take Kerberos inside HTTPS or client certificates on 5986 instead. Each way has [its own setup steps](wef-sign-in.md).

## Windows Server 2019 and later

On Windows Server 2019 and later with over 3.5 GB of memory, WinRM and the collector service run in separate processes. The collector then receives nothing until both WinRM URLs, 5985 and 5986, grant the collector service, and hosts log event 105 with error 2150859027 ([Microsoft's article](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/events-not-forwarded-by-windows-server-collector)). Server 2016 and earlier run both services in one process by default. `Install-HyperiWecServer.ps1` grants it on every version, and `Test-HyperiWefSetup.ps1 -Stage Collector` reports whether the processes are separate and fails when the grant is missing.

## Delivery and format

The event selection comes in three levels, as the Sysmon configs do: `wef/hyperi-wef-low.xml`, `-medium.xml` (the default) and `-high.xml`, each holding the one below. `-Level` picks one. The queries are hyperi-agent's, copied into `shared/rules/`, bar the TLS check's. `test/wef_build.py` holds that one and writes the level and overlay files.

`wef/hyperi-wef-attack.csv` lists the [MITRE ATT&CK](https://attack.mitre.org/) techniques of the forwarded events that suggest one, for a SIEM to look up by `channel`, `provider` and `event_id`. Windows forwards an event as it was written. A host can't add them. An empty `provider` matches any. One that ends in `*` matches by its start. Compare `provider` without regard to case. `shared/attack/attack.json` has each technique's name and tactics. Events that fit no single technique, such as process starts, successful logons, service tickets and directory access, have no row. Sysmon events aren't listed, as a technique depends on the rule that matched. It's in the event's `RuleName` where [labels are on](sysmon.md#attck-labels).

`Install-HyperiWecServer.ps1` splits the selection the way Microsoft advises for large estates ([performance article](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/configure-eventlog-forwarding-performance)). Queries marked `<!-- urgent -->` in `wef/` go in `hyperi-wef-urgent`, delivered every 5 minutes. The rest go in `hyperi-wef`, delivered every 2 hours. `-DeliveryMode MinLatency` puts everything in one subscription delivered within 30 seconds, as HyperCollector 2.x did, which suits a few hundred hosts. `-ContentFormat Events` sends events without their message text, at about 60% of the size: a registry change (4657) is 1.3 KB in place of 2.2 KB. When a level has no urgent queries, or none that aren't, the installer leaves that subscription out, because hosts can't create one with no queries.

## Noise filter

Where the shared rules call an event noise, hosts leave it out before they send. The filter is on from the first run. Each of those rules is a `Suppress` in `wef/` with `<!-- noise <id> -->` above it. `Test-HyperiWefSetup.ps1 -Stage Collector` lists the ones running and the version of the rules. [The rules' file](https://github.com/hyperi-io/edge-integration-windows/blob/main/shared/rules/noise/windows.json) says what each one hides and the share of events it saved on six hosts.

- `Install-HyperiWecServer.ps1 -NoiseFilterExcept <id>, <id>` has hosts send those rules' events again. The list replaces the last one. `@()` clears it.
- `-NoiseFilter Off` has them send all the noise. `-NoiseFilter On` turns the filter back on.

Each collector keeps both choices. A later run that doesn't name them changes neither. `-SubscriptionPath` neither reads nor changes them, so name both on that run. A `Suppress` with no such comment is part of its query and always applies.
