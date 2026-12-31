# What each kind of server sends

A server's job gives it logs that other hosts don't have. This page says which events `Install-HyperiWecServer.ps1` collects from each kind and what the server needs first. For the rollout itself see [Windows Event Forwarding](wef.md).

`-Profiles` is what every host sends: a level (`low`, `medium` or `high`, and `medium` with none named) and `tls-check`. `-ProfileGroups` gives an AD group's hosts more, and domain controllers get theirs with nothing named:

```powershell
.\Install-HyperiWecServer.ps1 -Profiles medium,tls-check -ProfileGroups 'iis=CORP\Web servers','mssql=CORP\SQL servers','high=CORP\Tier 0'
```

| Overlay | Services in it | Hosts |
|---|---|---|
| `directory` | `ad-ds`, `ad-fs` | domain controllers by themselves, AD FS by group |
| `dns` | `dns-server` | domain controllers by themselves, others by group |
| `web` | `iis` | by group |
| `database` | `mssql` | by group |
| `file` | `file-server` | by group |
| `vpn` | `nps`, `rras` | by group |
| `jump` | `sshd`, `rd-gateway` | by group |

- Name the overlay or one service of it. `high` for one group sends that group the high level.
- `no-sysmon=<group>` is for hosts without Sysmon, whose program starts then come from the Security log. With no level above `low` in the command it sends Defender's setting changes alone.
- `-LeaveOut` takes one off, such as `-LeaveOut dns-server`.
- `wef/hyperi-profiles.json` has every name the endpoint integrations share. One with nothing to forward here is skipped with a line, and any other name stops the run.
- Give the groups on every run, as one without a group removes that group's subscription.

A query that two groups' lists share has a subscription open to both. Naming the second group moves the query there, and what a host hasn't delivered of it by then (up to 2 hours of events) may be lost.

A host sees a new AD group after a restart. `Restart-Service WinRM` after `klist -li 0x3e4 purge` does it without one. `Sync-HyperiWefGroup.ps1` says which hosts of a list aren't in a group.

## Domain controllers and DNS servers

Domain controllers send `ad-ds` and `dns-server`, which have:

- Kerberos tickets asked for or denied
- directory and computer account changes
- directory replication requests (4662), as DCSync makes
- a new Directory Services Restore Mode password (4794)
- certificate sign-ins with no strong mapping, or for another account
- denied Netlogon connections
- a database moved, created or detached, as a copy of the directory made with ntdsutil does
- the DNS server's zones, records and plug-ins

A host without the DNS Server role has no such logs and would report them unreadable (event 101), so only domain controllers and the hosts of your group send it.

A DNS server that isn't a domain controller can't hold AD-integrated zones, only file-backed ones. To include it:

1. Create an AD security group, for example `HyperI DNS`, and add the server's computer account.
2. Run `Install-HyperiWecServer.ps1` with `-ProfileGroups 'dns-server=CORP\HyperI DNS'` on each collector.
3. Restart the server.
4. On the server, `Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 5` shows event 100 for the subscription.

The DNS Server Audit log records changes made through the DNS server. A record written straight into AD over LDAP doesn't appear in it, so `New-HyperiWefGpo.ps1 -AuditDirectoryChanges` also audits DNS records in AD-integrated zones: such a write logs 5137 in the Security log. Each record change made through the DNS server logs 3 to 5 of 5136 and 5137 as well.

## Certificate and federation servers

The medium level forwards AD CS events (4868 to 4900), and every level has the OCSP responder's 5122 to 5124. AD FS security audits need the servers' AD group: `-ProfileGroups 'ad-fs=CORP\Federation'`. The audit policy GPO turns on Audit Certification Services and Audit Application Generated, but each server must turn on its own auditing too:

- On each certification authority, run `certutil -setreg CA\AuditFilter 127`, then `certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD`, then `Restart-Service certsvc`. Without an audit filter the CA logs none of these events. The second command turns on 4899 and 4900, written when a changed template is next used to enrol.
- On each AD FS server, check that Success audits and Failure audits are ticked, under AD FS Management, Edit Federation Service Properties, Events. `(Get-AdfsProperties).LogLevel` lists them as SuccessAudits and FailureAudits, and Server 2022 sets both by default. AD FS also needs the "Generate security audits" user right, which setup grants to NT SERVICE\adfssrv ([Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/troubleshooting/ad-fs-tshoot-logging)). A sign-in then logs 1202, and a wrong password 1203.

## Web and SQL servers

A host without a log the profile selects reports it unreadable (event 101), so each of these goes to an AD group alone.

- `iis`: ASP.NET ViewState failures (1316) and unhandled exceptions (1309), IIS worker crashes and hangs, and IIS configuration changes (29). A 1316 whose reason is "Viewstate was invalid" means a payload signed with the site's machine key was accepted (a sign of code injection with a stolen key). Windows ships the IIS-Configuration Operational log off and readable by Administrators alone. On each server, turn it on and let Event Log Readers read it, then restart WinRM:

  ```powershell
  wevtutil sl Microsoft-IIS-Configuration/Operational /e:true '/ca:O:BAG:SYD:(A;;FA;;;BA)(A;;0x1;;;S-1-5-32-573)'
  ```

  The log doesn't record a hand edit of `applicationHost.config`.
- `mssql`: failed logins (18456), `sp_configure` changes such as turning on xp_cmdshell (15457), and blocked xp_cmdshell calls (15281). SQL Server logs all three by default. SQL Server Audit records (33205) come too, from an audit whose target is the Application or Security log. The Security log needs the SQL Server service account, `NT SERVICE\MSSQL$<instance>`, to hold "Generate security audits" and full control of the registry key `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security` ([Microsoft](https://learn.microsoft.com/en-us/sql/relational-databases/security/auditing/write-sql-server-audit-events-to-the-security-log)). Restart SQL Server after both.

## File, VPN and jump servers

- `file-server`: shares opened (5140), bar `IPC$`, SYSVOL and NETLOGON, and shares made, changed or removed. Clients that can't sign SMB come too (3021, and 3027 for SMB 1) once "Audit client does not support signing" is on, in Group Policy under Administrative Templates, Network, Lanman Server ([Microsoft](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview)).
- `nps`: network access granted, denied or locked out (6272 to 6280).
- `rras`: VPN users signed in, given an address and disconnected (20250, 20274, 20275).
- `sshd`: everything in Windows' own OpenSSH log. Network sign-ins (4624), sign-ins with other credentials (4648) and the text of each PowerShell script come with it.
- `rd-gateway`: those three without the OpenSSH log.

PowerShell writes the text of every script only where a group policy turns it on, so give `New-HyperiWefGpo.ps1` `jump` in `-Profiles` for these servers too. `-ScriptBlocks false` leaves that text out, bar the scripts Windows warns of.
