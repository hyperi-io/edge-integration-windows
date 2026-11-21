# Setting up WEF by hand

The steps `wef/New-HyperiWefGpo.ps1` and `wef/New-HyperiHubIdentity.ps1` take, done in Group Policy Management and at a command prompt instead. Use it where scripts can't run, or to check what they did. It replaces the HyperCollector WEF SOP 1.7.1, written by Elisa Pevere and Ian Mulry, with the Windows collector steps removed: EdgeStream Hub collects WEF itself, from a future EdgeStream Hub release.

You need an account that can create GPOs, users and SPNs, a host with Group Policy Management and the AD tools, and the files in `wef/`. Endpoints need TCP 5985 open to the hub, with the hub's WEC source set to `kerberos` on that port. The hub's WEC source will default to TLS client certificates on 5986, so change it first.

## The two GPOs

The audit policy GPO turns on the Security events the event selection forwards. Agree it with the team that owns your Windows servers first, because it may overlap a policy they already set.

1. In Group Policy Management, under Group Policy Objects, create a GPO named `HyperI audit policy`. Do not link it yet.
2. Edit it, and go to Computer Configuration, Policies, Windows Settings, Security Settings, Advanced Audit Policy Configuration, Audit Policies.
3. Right-click Audit Policies, choose Import Settings, and pick `wef/hyperi-windows-audit-policy.csv`. A message confirms the import.
4. Go to Security Settings, Local Policies, Security Options, and enable "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings". Without it, a legacy category setting elsewhere can switch the subcategories back off.
5. Under Computer Configuration, Policies, Windows Settings, Scripts (Startup/Shutdown), open Startup, choose the PowerShell Scripts tab and add `wef/Set-HyperiRunKeyAudit.ps1`. It adds Run and RunOnce write auditing without changing who can use those keys. Don't use Security Settings, Registry for this: it replaces each key's whole permission list.

On domain controllers, DCSync is only logged once the domain root carries an audit entry for the replication rights. In Active Directory Users and Computers, with Advanced Features on, open the domain's properties, then Security, Advanced, Auditing. Add a Success entry for Everyone covering "Replicating Directory Changes", "Replicating Directory Changes All" and "Replicating Directory Changes In Filtered Set".

The WEF client GPO points hosts at the hub and lets them read the logs they forward.

1. Create a GPO named `HyperI WEF client`. Do not link it yet.
2. Under Computer Configuration, Policies, Administrative Templates, Windows Components, Event Forwarding, enable "Configure target Subscription Manager". Add one value: `Server=http://<hub FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=60`.
3. Under Security Settings, Restricted Groups, add `NETWORK SERVICE`. Under "This group is a member of", add `Event Log Readers`. This adds the one member and leaves the group's others alone. The 2.x SOP set the group's members instead, which removes anyone else in it.
4. Under Security Settings, System Services, set Windows Remote Management (WS-Management) to Automatic.

The 2.x SOP also turned on a WinRM listener, a compatibility HTTP listener and inbound firewall rules for 5985 and 5986 on every host. Leave all of them out. With a source-initiated subscription the host connects out to the hub, so nothing needs to reach the host. Its "Configure log access" step re-applied each log's default access, which changes nothing, so leave that out too.

## The hub's Kerberos identity

The hub needs an AD account and a keytab to accept Kerberos from the hosts.

1. In Active Directory Users and Computers, create a user, for example `hyperi-wec`. Set "Password never expires", and under Account options tick "This account supports Kerberos AES 128 bit encryption" and "AES 256 bit".
2. At an elevated prompt, map the hub's SPN to it and write the keytab. `+rndpass` sets a random password, so none is typed:

   ```console
   ktpass /princ host/hub.example.com@EXAMPLE.COM /mapuser EXAMPLE\hyperi-wec /pass +rndpass /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL /answer + /out hosts-wec.keytab
   ```

   The name before the `@` is the hub's FQDN in lower case. The realm after it is the domain in upper case.
3. Add the `http/` SPN that WinRM clients ask for. Its tickets use the same key, so the keytab covers it:

   ```console
   setspn -S http/hub.example.com EXAMPLE\hyperi-wec
   ```

4. Restrict the keytab file to Administrators, and give it to the hub admin. Running ktpass again issues a new key, and the hub then needs the new keytab.

If `setspn -Q host/hub.example.com` or `setspn -Q http/hub.example.com` shows the SPN on another account, remove it there first with `setspn -D`. Otherwise Kerberos fails for both.

## Rolling out and checking

Link both GPOs one stage at a time. Right-click each OU, choose "Link an Existing GPO", and pick both. Go in this order, checking each stage before the next:

1. Test hosts.
2. Servers on the hub's local network.
3. Servers across the WAN, a few at a time.
4. Workstations on the local network.
5. Workstations across the WAN and on the internet.

Hosts pick the GPOs up within about 90 minutes, or straight away with `gpupdate /force`. Restart each host once, so NETWORK SERVICE gets its Event Log Readers membership.

To check a host, open Event Viewer on it at, Applications and Services Logs, Microsoft, Windows, Eventlog-ForwardingPlugin, Operational, or run:

```powershell
Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 10 | Format-Table TimeCreated, Id, Message -Wrap
```

| Event | Means |
|---|---|
| 104 | The host reached the subscription manager. |
| 100 | It created the subscription and is forwarding. |
| 105 | It could not reach the subscription manager. The message gives the address and an error code. Code 5, access denied, usually means the hub does not allow the host's group. |
| none | The GPO has not applied. `gpresult /r /scope computer` lists the GPOs that did. |

If it goes wrong, check these first: the GPOs are linked to the host's OU, NETWORK SERVICE is in Event Log Readers after a restart, the hub's SPN and keytab match its FQDN, and the hub's subscription includes the Sysmon channel where Sysmon is installed.
