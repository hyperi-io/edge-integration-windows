# Windows Event Forwarding

Hosts forward their events to a Windows Event Collector (WEC) with Windows Event Forwarding (WEF), set up by group policy. Each host reads the subscription from the collector and pushes the events it selects. Nothing listens on the host, and no inbound firewall port opens on it.

Any collector that takes source-initiated WEF works. That's a Windows Server running the Windows Event Collector service, or a Linux collector such as EdgeStream Hub once it takes WEF. These scripts only need its address.

The scripts in `wef/` do the setup. Each runs headless, in Windows PowerShell 5.1, and `wef\Start-HyperiWefSetup.ps1` opens a window over the setup scripts for anyone who prefers to fill in fields. They are ported from the WEF wizard of XDR 2.0 and 2.1 and HyperCollector 2.x (https://github.com/hyperi-io/edge-wef-wizard). Doing the same by hand is in [Setting up WEF by hand](wef-manual.md).

| Script | Run on | Does |
|---|---|---|
| `Install-HyperiWecServer.ps1` | An admin host against one or more collectors over WinRM (`-ComputerName`), or the collector itself | Starts the collector service, makes sure WinRM listens on 5985, lets the collector service share WinRM's URLs, sizes the ForwardedEvents log and creates the subscription from a `wef/` selection. |
| `New-HyperiWefGpo.ps1` | A host with GPMC and the AD module | Creates the audit policy GPO and the WEF client GPO, unlinked. `-AuditReplication` adds the domain-root audit entry DCSync needs. |
| `New-HyperiHubIdentity.ps1` | A host with the AD module and ktpass | For a Linux collector: creates its Kerberos service account, maps `host/<collector FQDN>` and `http/<collector FQDN>` to it and writes the keytab its admin installs. |

To set it up, roll out in stages: a few test hosts, then servers, then workstations, then domain controllers. Link the GPOs to each stage's OU in turn.

1. Set up the collector. On a Windows collector:

   ```powershell
   .\Install-HyperiWecServer.ps1 -ComputerName wec1.example.com, wec2.example.com -Selection Full -LogSizeGB 8
   .\Test-HyperiWefSetup.ps1 -Stage Collector
   ```

   Run the check on each collector, see [Windows Server 2019 and later](#windows-server-2019-and-later).

   For a Linux collector, create its Kerberos identity instead, and give the keytab to its admin:

   ```powershell
   .\New-HyperiHubIdentity.ps1 -HubFqdn wec.example.com -KeytabPath .\hosts-wec.keytab
   ```

2. Create the GPOs, pointing the client GPO at the collector:

   ```powershell
   .\New-HyperiWefGpo.ps1 -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -AuditReplication
   ```

3. Link them to the first stage's OU, which `New-GPLink` does:

   ```powershell
   New-GPLink -Name 'HyperI audit policy' -Target 'OU=WEF test,DC=example,DC=com'
   New-GPLink -Name 'HyperI WEF client' -Target 'OU=WEF test,DC=example,DC=com'
   ```

4. Restart each host once the GPOs apply. NETWORK SERVICE picks up its Event Log Readers membership at the restart.

To check a host the GPOs apply to, read its forwarding log:

```powershell
Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 10 | Format-Table TimeCreated, Id, Message -Wrap
```

Event 104 means the host reached the subscription manager, and event 100 that it created the subscription. Event 105 means it could not, and its message gives the address and an error code. No events at all means the GPO has not applied to the host. `gpresult /r /scope computer` shows whether both GPOs applied.

The audit policy GPO applies `wef/hyperi-windows-audit-policy.csv` and forces subcategory settings over the legacy audit categories. The WEF client GPO sets the subscription manager, sets WinRM to start automatically, and adds NETWORK SERVICE to Event Log Readers, so WinRM can read the Security and Sysmon logs. It adds the group membership without replacing the group's other members.

Neither GPO opens a WinRM listener or a firewall rule. A source-initiated subscription has the host connect out to the collector, so nothing needs to reach it.

## Kerberos or HTTPS

Domain hosts use Kerberos over HTTP on 5985, and WinRM encrypts the traffic. A Windows collector accepts it through its own computer account. A Linux collector needs the account and keytab `New-HyperiHubIdentity.ps1` creates. The client GPO's value is `Server=http://<collector FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=60`.

Hosts outside a domain, or a collector that asks for it, use HTTPS with client certificates on 5986. The value becomes `Server=https://<collector FQDN>:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=<CA thumbprint>`. Each host needs a machine certificate with Client Authentication from that CA, and NETWORK SERVICE needs read access to its private key. Issuing those certificates is your PKI's job, not these scripts'. A Windows collector also needs a server certificate for its FQDN, an HTTPS listener, certificate authentication turned on in WinRM and a certificate mapping, and `ClientAuthTrustMode=2` when an intermediate CA issues the host certificates ([Microsoft](https://learn.microsoft.com/en-us/windows/win32/wec/setting-up-a-source-initiated-subscription)). `Install-HyperiWecServer.ps1` sets up Kerberos only. A collector reached through a CNAME or a load balancer needs its `http/` and `host/` SPNs on that name as well.

## Windows Server 2019 and later

On Windows Server 2019 and later with over 3.5 GB of memory, WinRM and the collector service run in separate processes. The collector then receives nothing until both WinRM URLs, 5985 and 5986, grant the collector service, and hosts log event 105 with error 2150859027 ([Microsoft's article](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/events-not-forwarded-by-windows-server-collector)). Server 2016 and earlier run both services in one process by default. `Install-HyperiWecServer.ps1` grants it on every version, and `Test-HyperiWefSetup.ps1 -Stage Collector` reports whether the processes are separate and fails when the grant is missing.
