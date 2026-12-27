# Windows Event Forwarding

Hosts push their events to a Windows Event Collector (WEC) with Windows Event Forwarding (WEF), set up by group policy. Nothing listens on the host. The collector is a Windows Server running the Windows Event Collector service, or a Linux collector such as EdgeStream Hub once it takes WEF.

The scripts in `wef/` run headless in the Windows PowerShell 5.1 built into Windows 10, 11 and Server 2016 onwards (Server 2012 R2 needs WMF 5.1), and `wef\Start-HyperiWefSetup.ps1` opens a window over them ([step by step](wef-setup-app.md)). They port the C# WEF wizard of DFE/XDR 2.1 and HyperCollector 2.x (https://github.com/hyperi-io/edge-wef-wizard) to PowerShell, see [why](architecture.md#why-its-built-this-way). By hand: [Setting up WEF by hand](wef-manual.md).

| Script | Run on | Does |
|---|---|---|
| `Install-HyperiWecServer.ps1` | An admin host, against collectors over WinRM (`-ComputerName`), or the collector itself | Sets up the collector service, WinRM on 5985 and its URL ACLs, the ForwardedEvents size and the subscriptions. `-TlsCheck` adds the subscription for the [TLS check](tls.md#what-it-sends). |
| `New-HyperiWefGpo.ps1` | A host with GPMC and the AD module | Creates the audit policy GPO and the WEF client GPO, unlinked. `-AuditReplication` and `-AuditDirectoryChanges` add the domain-root audit entries DCSync and directory changes need, and `-DomainControllerReaders` lets domain controllers forward. `-TlsCheck` creates the GPO for the [TLS check](tls.md), alone or beside the other two. |
| `Test-HyperiWefFlow.ps1` | The pilot host itself (`-PilotHost localhost`), or an admin host when the pilot has WinRM on | Proves a marker event reaches the collector before any GPO is linked, then restores the pilot. |
| `New-HyperiCollectorIdentity.ps1` | A host with the AD module and ktpass | Creates a Linux collector's Kerberos service account and the keytab its admin installs, or with `-PasswordFile` a password for Kerberos inside HTTPS |

To set it up, roll out in stages: a few test hosts, then servers, then workstations, then domain controllers. Link the GPOs to each stage's OU in turn.

1. Set up the collector. On a Windows collector:

   ```powershell
   .\Install-HyperiWecServer.ps1 -ComputerName wec1.example.com, wec2.example.com -Level medium -LogSizeGB 8
   .\Test-HyperiWefSetup.ps1 -Stage Collector
   ```

   Run the check on each collector, see [Windows Server 2019 and later](#windows-server-2019-and-later).

   For a Linux collector, create its Kerberos identity instead, and give the keytab to its admin:

   ```powershell
   .\New-HyperiCollectorIdentity.ps1 -CollectorFqdn wec.example.com -KeytabPath .\hosts-wec.keytab
   ```

   Prove events flow from one pilot host before any GPO is linked. Run it on the pilot itself: Windows clients ship with WinRM off, and the test turns it on for the run and back off afterwards. For a Linux collector add `-SkipCollectorCheck`, and search the collector's events for the marker it prints:

   ```powershell
   .\Test-HyperiWefFlow.ps1 -PilotHost localhost -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
   ```

2. Create the GPOs, pointing the client GPO at the collector:

   ```powershell
   .\New-HyperiWefGpo.ps1 -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -AuditReplication -AuditDirectoryChanges -DomainControllerReaders
   ```

   Domain controllers have no local groups, so the client GPO can't add NETWORK SERVICE to Event Log Readers there. `-DomainControllerReaders` adds it to the domain's built-in group, live on every DC at its next WinRM restart. Without `-SubscriptionManager` it does that alone, for a domain whose GPOs are already there.

   The two `-Audit` switches change the domain itself straight away, before any GPO is linked. They run without `-SubscriptionManager` too, and create no GPO then. To take their entries away again, run `.\New-HyperiWefGpo.ps1 -RemoveDomainAudit -AuditReplication -AuditDirectoryChanges`. Leave them where Microsoft Defender for Identity runs or someone audited the same objects by hand, as Windows joins such entries into one and the script can't tell whose it was.

   `-SubscriptionManager` takes several values, each in its own quotes: `'Server=<first>,Refresh=60', 'Server=<second>,Refresh=60'`. Each host then sends all its events to every one of them, so a second shares no load.

3. Link them to the first stage's OU, which `New-GPLink` does:

   ```powershell
   New-GPLink -Name 'HyperI audit policy' -Target 'OU=WEF test,DC=example,DC=com'
   New-GPLink -Name 'HyperI WEF client' -Target 'OU=WEF test,DC=example,DC=com'
   ```

4. Restart each host once the GPOs apply. NETWORK SERVICE picks up its Event Log Readers membership at the restart.

## What the GPOs set

The audit policy GPO applies `wef/hyperi-windows-audit-policy.csv` and forces subcategory settings over the legacy audit categories. The WEF client GPO sets the subscription manager, sets WinRM to start automatically, and adds NETWORK SERVICE to Event Log Readers, so WinRM can read the Security and Sysmon logs. It adds the group membership without replacing the group's other members. It turns on the CAPI2, DriverFrameworks-UserMode, LSA and TaskScheduler Operational logs, which Windows ships off and the subscription reads. `New-HyperiWefGpo.ps1` never changes a GPO you already have, so add a missing log to it by hand with [step 5 of the manual](wef-manual.md#the-wef-client-gpo). It lets Event Log Readers read the SMBClient and CAPI2 Operational logs, which Windows ships without that access. DNS-Client Operational stays off, because it logs every lookup. Turn it on where you want DNS lookups with `wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true`.

A host's own logs are the only buffer while the collector is away. The host sends what they still hold once it's back. `-SecurityLogSizeMB` raises the Security log's limit, which Windows ships at 20 MB, about 70 minutes at 5 KB a second. For a longer outage, multiply the busiest rate by the outage and add half again. At that rate 8 hours needs about 215 MB.

Neither GPO opens a WinRM listener or a firewall rule. A source-initiated subscription has the host connect out to the collector, so nothing needs to reach it.

## Checking a host

To check a host the GPOs apply to, read its forwarding log, or run `Test-HyperiWefSetup.ps1 -Stage Host` on it:

```powershell
Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 10 | Format-Table TimeCreated, Id, Message -Wrap
```

- Event 104: the host reached the subscription manager. Event 100: it created the subscription.
- Event 101: it created the subscription but can't read some of its channels. Either Sysmon isn't installed, NETWORK SERVICE isn't in Event Log Readers yet, or the host hasn't restarted since the GPO set a log's access. A host that sends everything but Security events needs that restart.
- Event 102: it couldn't create the subscription, and tries again by itself. For `hyperi-wef-tls`, with error 5004, the [TLS check](tls.md) usually isn't installed there yet.
- Event 105: it couldn't reach the subscription manager. The message gives the address and an error code. Code 5, access denied, usually means the subscription doesn't allow the host's group.
- Event 107: it has no certificate from the CA that `IssuerCA` names, and doesn't use that address.
- No events at all: the GPO hasn't applied to the host. `gpresult /r /scope computer` shows whether both GPOs applied.

## DNS servers

`Install-HyperiWecServer.ps1` adds a third subscription, `hyperi-wef-dc`, for the dc overlay: Kerberos, directory changes and the DNS Server Audit log (zones and records created, changed and deleted), delivered every 5 minutes. A host without the DNS Server role has no such log and would report it unreadable (event 101), so domain controllers alone join this one.

A DNS server that isn't a domain controller can't hold AD-integrated zones, only file-backed ones. To include it:

1. Create an AD security group, for example `HyperI WEF DNS servers`, and add the server's computer account.
2. Run `Install-HyperiWecServer.ps1 -DnsServerGroup 'HyperI WEF DNS servers'` on each collector.
3. Restart the server, or run `klist -li 0x3e4 purge` and `Restart-Service WinRM` on it, so the Kerberos ticket WinRM uses carries the new group.
4. On the server, `Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 5` shows event 100 for `hyperi-wef-dc`.

The DNS Server Audit log records changes made through the DNS server. A record written straight into AD over LDAP doesn't appear in it, so `New-HyperiWefGpo.ps1 -AuditDirectoryChanges` also audits DNS records in AD-integrated zones: such a write logs 5137 in the Security log. Each record change made through the DNS server logs 3 to 5 of 5136 and 5137 as well.

## Certificate and federation servers

The medium level forwards AD CS events (4868 to 4898) and the high level forwards AD FS security audits. Both land in the Security log, so they need no extra subscription. The audit policy GPO turns on Audit Certification Services and Audit Application Generated, but each server must turn on its own auditing too:

- On each certification authority, run `certutil -setreg CA\AuditFilter 127`, then `Restart-Service certsvc`. Without an audit filter the CA logs none of these events.
- On each AD FS server, check that Success audits and Failure audits are ticked, under AD FS Management, Edit Federation Service Properties, Events. `(Get-AdfsProperties).LogLevel` lists them as SuccessAudits and FailureAudits, and Server 2022 sets both by default. AD FS also needs the "Generate security audits" user right, which setup grants to NT SERVICE\adfssrv ([Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/troubleshooting/ad-fs-tshoot-logging)). A sign-in then logs 1202, and a wrong password 1203.

## Web and SQL servers

Two more overlays go to web and SQL servers, each to an AD group you name. A host without a log the overlay selects reports it unreadable (event 101), so `Install-HyperiWecServer.ps1` leaves each one out until its group is given. Restart each server once it's in the group, or run `klist -li 0x3e4 purge` and `Restart-Service WinRM` on it. Give the groups on every run of the installer: a run without one removes that subscription.

- `-WebServerGroup` adds `hyperi-wef-webserver`: ASP.NET ViewState failures (1316) and unhandled exceptions (1309), IIS worker crashes and hangs, and IIS configuration changes (29). A 1316 whose reason is "Viewstate was invalid" means a payload signed with the site's machine key was accepted, the shape of a stolen-key code injection. Windows ships the IIS-Configuration Operational log off and readable by Administrators alone. On each server, turn it on and let Event Log Readers read it, then restart WinRM:

  ```powershell
  wevtutil sl Microsoft-IIS-Configuration/Operational /e:true '/ca:O:BAG:SYD:(A;;FA;;;BA)(A;;0x1;;;S-1-5-32-573)'
  ```

  The log doesn't record a hand edit of `applicationHost.config`.
- `-SqlServerGroup` adds `hyperi-wef-sql`: failed logins (18456), `sp_configure` changes such as turning on xp_cmdshell (15457), and blocked xp_cmdshell calls (15281). SQL Server logs all three by default. SQL Server Audit records (33205) come too, from an audit whose target is the Application or Security log. The Security log needs the SQL Server service account, `NT SERVICE\MSSQL$<instance>`, to hold "Generate security audits", and SQL Server restarted after the grant.

## Kerberos or HTTPS

Domain hosts use Kerberos over HTTP on 5985, and WinRM encrypts the traffic. A Windows collector accepts it through its own computer account. A Linux collector needs the account and keytab `New-HyperiCollectorIdentity.ps1` creates. The keytab holds `host/<collector FQDN>@<REALM>` alone, so the collector must accept as that principal. Hosts ask for `http/` tickets, and the same key decrypts them. In OpenWEC that is `service_principal_name = "host/wec.example.com@EXAMPLE.COM"`, and an `http/` name stops it starting. The client GPO's value is `Server=http://<collector FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=60`.

A collector can also take Kerberos inside HTTPS, on 5986. Leave `IssuerCA` out of the value, `Server=https://<collector FQDN>:5986/wsman/SubscriptionManager/WEC,Refresh=60`, and a host signs in with its computer account and no client certificate. Such a collector makes its key from the account's password:

```powershell
.\New-HyperiCollectorIdentity.ps1 -CollectorFqdn wec.example.com -PasswordFile .\wec.password
.\New-HyperiCollectorIdentity.ps1 -Check -CollectorFqdn wec.example.com
```

- Run it in an elevated session. It creates the account with `http/<collector FQDN>` alone, and writes a random password to a new file only administrators can open. Copy that to the collector's secret store, then delete the file.
- It returns the realm, the account, the salt and `CheckValue`: 8 hex digits of an HMAC-SHA384 under the key. A collector that shows the same digits was given the same password, realm and account.
- Matching digits don't prove the salt. Active Directory can keep another one for an account that was renamed or has a userPrincipalName, and `-Check` warns of both.
- To change the password, run `-Rotate -PasswordFile .\new.password` and give the collector the new password beside the old one. A host the collector turns away can go quiet until its subscription next changes, as one on Windows Server 2025 did. Then run `-Rotate -Apply -PasswordFile .\new.password`, delete the file, and run `-Check` until it says every domain controller has the new password. It gives the time the old one can go, once hosts' tickets under it have run out. Until then a host keeps sending its old ticket, and a 401 doesn't make it ask for a new one.
- `-Remove -CollectorFqdn wec.example.com` deletes the account, if nothing else uses it.

## HTTPS with client certificates

Hosts outside a domain, or a collector that asks for it, use HTTPS with client certificates on 5986. The value ends in the CA's thumbprint: `Server=https://<collector FQDN>:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=<CA thumbprint>`. Issuing the certificates is your PKI's job, and `Install-HyperiWecServer.ps1` sets up Kerberos only, so a Windows collector takes these steps by hand ([Microsoft](https://learn.microsoft.com/en-us/windows/win32/wec/setting-up-a-source-initiated-subscription)):

1. Give each host a machine certificate with Client Authentication from the CA, the Computer template for example. The template's Enroll and Autoenroll permissions must name Domain Controllers beside Domain Computers, which leaves domain controllers out. In certlm.msc, under the certificate's All Tasks, Manage Private Keys, give NETWORK SERVICE Read.
2. Give the collector a certificate for its FQDN with Server Authentication, an HTTPS listener on it, and an inbound firewall rule for TCP 5986.
3. Turn on certificate authentication (`Set-Item WSMan:\localhost\Service\Auth\Certificate $true`) and map the CA's certificates to a local account in Administrators (`New-Item WSMan:\localhost\ClientCertificate -Issuer <CA thumbprint> -Subject * -URI * -Credential <account>`). Anyone who holds a certificate from that CA can then sign in to WinRM as that account, so use a CA that issues to these hosts alone and a server that does nothing else.
4. Make each subscription accept certificates: `TransportName` HTTPS, and an `AllowedSourceNonDomainComputers` block listing the CA's thumbprint under `AllowedIssuerCAList` and the hosts' names under `AllowedSubjectList`, `*.example.com` for example.
5. Where an intermediate CA issues the host certificates, set `ClientAuthTrustMode=2` too.

`Test-HyperiWefSetup.ps1 -Stage Preflight` with an HTTPS address reads the collector's certificate, and reports its name, key, days left and whether this computer trusts it. A collector that turns away a computer with no client certificate can end the connection first, which gives a warning.

A collector reached through a CNAME or a load balancer needs its SPNs on that name as well: `http/`, and `host/` with a keytab.

When a group policy changes a host's list of collectors, the host drops its subscriptions to every collector and makes them again, the ones that didn't change included. Whether that repeats or loses events is untested.

## Windows Server 2019 and later

On Windows Server 2019 and later with over 3.5 GB of memory, WinRM and the collector service run in separate processes. The collector then receives nothing until both WinRM URLs, 5985 and 5986, grant the collector service, and hosts log event 105 with error 2150859027 ([Microsoft's article](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/events-not-forwarded-by-windows-server-collector)). Server 2016 and earlier run both services in one process by default. `Install-HyperiWecServer.ps1` grants it on every version, and `Test-HyperiWefSetup.ps1 -Stage Collector` reports whether the processes are separate and fails when the grant is missing.

## Delivery and format

The event selection comes in three levels, as the Sysmon configs do: `wef/hyperi-wef-low.xml`, `-medium.xml` (the default) and `-high.xml`, each holding the one below. `-Level` picks one. The source is `wef/hyperi-wef-queries.xml`, each query tagged with its level or its overlay (dc, webserver, sql or tls), and `test/wef_build.py` generates the level files from it.

`Install-HyperiWecServer.ps1` splits the selection the way Microsoft advises for large estates ([performance article](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/configure-eventlog-forwarding-performance)). Queries marked `<!-- urgent -->` in `wef/` go in `hyperi-wef-urgent`, delivered every 5 minutes. The rest go in `hyperi-wef`, delivered every 2 hours. `-DeliveryMode MinLatency` puts everything in one subscription delivered within 30 seconds, as HyperCollector 2.x did, which suits a few hundred hosts. `-ContentFormat Events` sends events without their message text, at about 60% of the size: a registry change (4657) is 1.3 KB in place of 2.2 KB. When a level has no urgent queries, or none that aren't, the installer leaves that subscription out, because hosts can't create one with no queries.
