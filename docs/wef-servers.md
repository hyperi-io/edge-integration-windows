# Events from DNS, certificate, web and SQL servers

Servers with these roles have logs that other hosts don't. This page says which ones `Install-HyperiWecServer.ps1` collects and what each server needs first. For the rollout itself see [Windows Event Forwarding](wef.md).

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
- `-SqlServerGroup` adds `hyperi-wef-sql`: failed logins (18456), `sp_configure` changes such as turning on xp_cmdshell (15457), and blocked xp_cmdshell calls (15281). SQL Server logs all three by default. SQL Server Audit records (33205) come too, from an audit whose target is the Application or Security log. The Security log needs the SQL Server service account, `NT SERVICE\MSSQL$<instance>`, to hold "Generate security audits" and full control of the registry key `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security` ([Microsoft](https://learn.microsoft.com/en-us/sql/relational-databases/security/auditing/write-sql-server-audit-events-to-the-security-log)). Restart SQL Server after both.
