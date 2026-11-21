# Windows Event Forwarding

Hosts forward their events to EdgeStream Hub with Windows Event Forwarding (WEF), set up by group policy. Each host reads the subscription from the hub and pushes the events it selects. Nothing listens on the host, and no inbound firewall port opens on it.

The scripts in `wef/` do the setup. Each runs headless, in Windows PowerShell 5.1, and `wef\Start-HyperiWefSetup.ps1` opens a window over both for anyone who prefers to fill in fields. They are ported from the WEF wizard of XDR 2.0 and 2.1 and HyperCollector 2.x (https://github.com/hyperi-io/edge-wef-wizard), less its Windows collector stage: the hub receives WEF itself. Doing the same by hand is in [Setting up WEF by hand](wef-manual.md).

| Script | Run on | Does |
|---|---|---|
| `New-HyperiWefGpo.ps1` | A host with GPMC and the AD module | Creates the audit policy GPO and the WEF client GPO, unlinked. `-AuditReplication` adds the domain-root audit entry DCSync needs. |
| `New-HyperiHubIdentity.ps1` | A host with the AD module and ktpass | Creates the hub's Kerberos service account, maps `host/<hub FQDN>` to it and writes the keytab the hub admin installs. |

To set it up, roll out in stages: a few test hosts, then servers, then workstations, then domain controllers. Link the GPOs to each stage's OU in turn.

1. Create the hub's Kerberos identity, and give the keytab to the hub admin:

   ```powershell
   .\New-HyperiHubIdentity.ps1 -HubFqdn hub.example.com -KeytabPath .\hosts-wec.keytab
   ```

2. Create the GPOs, pointing the client GPO at the hub:

   ```powershell
   .\New-HyperiWefGpo.ps1 -SubscriptionManager 'Server=http://hub.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -AuditReplication
   ```

3. Link them to the first stage's OU, which `New-GPLink` does:

   ```powershell
   New-GPLink -Name 'HyperI audit policy' -Target 'OU=WEF test,DC=example,DC=com'
   New-GPLink -Name 'HyperI WEF client' -Target 'OU=WEF test,DC=example,DC=com'
   ```

4. Restart each host once the GPOs apply. NETWORK SERVICE picks up its Event Log Readers membership at the restart.

The hub's WEC source defaults to TLS client certificates on 5986. The example is the Kerberos path on 5985, so set the source to `kerberos` on that port.

To check a host the GPOs apply to, read its forwarding log:

```powershell
Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 10 | Format-Table TimeCreated, Id, Message -Wrap
```

Event 104 means the host reached the subscription manager, and event 100 that it created the subscription. Event 105 means it could not, and its message gives the address and an error code. No events at all means the GPO has not applied to the host. `gpresult /r /scope computer` shows whether both GPOs applied.

The audit policy GPO applies `wef/hyperi-windows-audit-policy.csv` and forces subcategory settings over the legacy audit categories. The WEF client GPO sets the subscription manager, sets WinRM to start automatically, and adds NETWORK SERVICE to Event Log Readers, so WinRM can read the Security and Sysmon logs. It adds the group membership without replacing the group's other members.

Neither GPO opens a WinRM listener or a firewall rule. A source-initiated subscription has the host connect out to the hub, so nothing needs to reach it.

## OpenWEC as the collector

Where the hub's own WEC source isn't installed, OpenWEC (https://github.com/cea-sec/openwec) takes WEF on the hub host instead. We don't ship it. `wef/openwec/openwec.conf.toml` is its server config: Kerberos on 5985 with the keytab from `New-HyperiHubIdentity.ps1`, and the `http/` SPN as its principal. `hyperi-wef.toml` and `hyperi-wef-basic.toml` are its subscriptions. Each holds the matching `wef/` QueryList as is, Suppress rules included, and writes events in NXLog JSON. Load one with `openwec subscriptions load <file>`. Load only one, or hosts send their events twice.

The subscriptions are built from the QueryLists, and a test fails if they drift. After editing a QueryList, run `uv run --locked python openwec_build.py render` in `test/`.
