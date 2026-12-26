# Setting up WEF by hand

The steps the `wef/` scripts take, done in Group Policy Management and at a command prompt instead. Use it where scripts can't run, or to check what they did. It replaces the HyperCollector WEF SOP 1.7.1, written by Elisa Pevere and Ian Mulry.

You need an account that can create GPOs, users and SPNs, a host with Group Policy Management and the AD tools, and the files in `wef/`. Endpoints need TCP 5985 open to the collector. This guide covers the Kerberos path. The others are in [Kerberos or HTTPS](wef.md#kerberos-or-https) and [HTTPS with client certificates](wef.md#https-with-client-certificates).

## The audit policy GPO

The audit policy GPO turns on the Security events the event selection forwards. Agree it with the team that owns your Windows servers first, because it may overlap a policy they already set.

1. In Group Policy Management, under Group Policy Objects, create a GPO named `HyperI audit policy`. Do not link it yet.

   ![Both HyperI GPOs under Group Policy Objects](images/manual/gpmc-gpos.png)
2. Edit it, and go to Computer Configuration, Policies, Windows Settings, Security Settings, Advanced Audit Policy Configuration, Audit Policies.
3. Right-click Audit Policies, choose Import Settings, and pick `wef/hyperi-windows-audit-policy.csv`. A message confirms the import, and each category, such as Logon/Logoff, shows its settings.

   ![Logon/Logoff settings after the import](images/manual/audit-import.png)
4. Go to Security Settings, Local Policies, Security Options, and enable "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings". Without it, a legacy category setting elsewhere can switch the subcategories back off.

   ![The force subcategory setting, Enabled](images/manual/audit-force.png)
5. Under Computer Configuration, Policies, Windows Settings, Scripts (Startup/Shutdown), open Startup, choose the PowerShell Scripts tab and add `wef/Set-HyperiRunKeyAudit.ps1`. It adds Run and RunOnce write auditing without changing who can use those keys. Don't use Security Settings, Registry for this: it replaces each key's whole permission list.

   ![Set-HyperiRunKeyAudit.ps1 on the PowerShell Scripts tab](images/manual/audit-startup.png)

## The WEF client GPO

The WEF client GPO points hosts at the collector and lets them read the logs they forward.

1. Create a GPO named `HyperI WEF client`. Do not link it yet.
2. Under Computer Configuration, Policies, Administrative Templates, Windows Components, Event Forwarding, enable "Configure target Subscription Manager". Add one value: `Server=http://<collector FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=60`.

   ![Configure target Subscription Manager, Enabled](images/manual/client-manager.png)
3. Under Preferences, Control Panel Settings, Local Users and Groups, add a Local Group: action Update, group `Event Log Readers (built-in)`, member `NT AUTHORITY\NETWORK SERVICE`. It keeps the group's other members. Restricted Groups fails here with error 1332, because it can't map NETWORK SERVICE back to its SID.

   ![The Event Log Readers local group item](images/manual/client-group.png)
4. Under Preferences, Control Panel Settings, Services, add a service: startup Automatic, service name `WinRM`, service action Start service. It starts WinRM at the next policy refresh, where System Services would wait for a restart.

   ![The WinRM service item](images/manual/client-service.png)
5. Under Preferences, Windows Settings, Registry, set `Enabled` = 1 (DWORD, Update) in `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\<log>` for `Microsoft-Windows-CAPI2/Operational`, `Microsoft-Windows-DriverFrameworks-UserMode/Operational`, `Microsoft-Windows-LSA/Operational` and `Microsoft-Windows-TaskScheduler/Operational`. Windows ships them off.

   ![Three of the four Enabled registry items](images/manual/client-registry.png)
6. In the same Registry branch, set `ChannelAccess` (String) to `O:BAG:SYD:(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)` on `Microsoft-Windows-SMBClient/Operational`, and `O:BAG:SYD:(A;;0x7;;;BA)(A;;0x2;;;AU)(A;;0x1;;;S-1-5-32-573)` on `Microsoft-Windows-CAPI2/Operational`. Windows ships both without read for Event Log Readers. Type the value by hand: Set-GPPrefRegistryValue drops its last bracket.

The 2.x SOP also turned on WinRM listeners, inbound rules for 5985 and 5986, and a "Configure log access" step that re-applied the defaults. Leave them out: the host connects out to the collector.

## Domain controllers

Domain controllers need four audit settings in AD. The first three go on the domain in Active Directory Users and Computers with Advanced Features on, under Security, Advanced, Auditing.

- DCSync (4662): a Success entry for Everyone covering "Replicating Directory Changes", "Replicating Directory Changes All" and "Replicating Directory Changes In Filtered Set".
- Directory changes (5136, 5139, 5141): a Success entry for Everyone on descendant user, group, computer and managed service account objects, with every right except List contents, Read permissions and Read all properties.
- Creation (5137): a Success entry for Everyone, applying to this object and all descendants, for creating and deleting each of those object classes.
- DNS records in AD-integrated zones: the same two entries for the `dnsNode` class on `CN=MicrosoftDNS` in the DomainDnsZones and ForestDnsZones partitions (ADSI Edit), because entries on the domain don't reach those partitions.

![The domain's auditing entries](images/manual/aduc-auditing.png)

Add NETWORK SERVICE to Event Log Readers in the Builtin container too. The client GPO's local-group item doesn't apply on a DC.

## A Windows collector

On a domain member server, at an elevated prompt:

1. Start the collector service, delayed automatic: `wecutil qc /q`.
2. Check WinRM listens on HTTP: `winrm enumerate winrm/config/listener`. If it doesn't, run `winrm quickconfig -q`. Make sure the "Windows Remote Management (HTTP-In)" firewall rule is on. Quick config also sets `LocalAccountTokenFilterPolicy` to 1, which gives local administrator accounts full rights over the network. Note what `reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy` shows before, and put it back after: `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d <old value> /f`, or `reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /f` where it showed nothing.
3. Let the collector service share WinRM's URLs, HTTP and HTTPS. Without it, hosts connect and the collector receives nothing:

   ```console
   netsh http delete urlacl url=http://+:5985/wsman/
   netsh http add urlacl url=http://+:5985/wsman/ sddl=D:(A;;GX;;;S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970)(A;;GX;;;S-1-5-80-4059739203-877974739-1245631912-527174227-2996563517)
   netsh http delete urlacl url=https://+:5986/wsman/
   netsh http add urlacl url=https://+:5986/wsman/ sddl=D:(A;;GX;;;S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970)(A;;GX;;;S-1-5-80-4059739203-877974739-1245631912-527174227-2996563517)
   ```

4. Size the log the events land in: `wevtutil set-log ForwardedEvents /enabled:true /maxsize:4294967296` for 4 GB.
5. Write the subscription files. `Install-HyperiWecServer.ps1 -SubscriptionPath .\subscriptions` writes them and changes nothing else: `hyperi-wef-urgent.xml` delivers the queries marked urgent every 5 minutes, and `hyperi-wef.xml` the rest every 2 hours, as Microsoft advises for large estates. Both are source-initiated and allow Domain Computers and Domain Controllers. `hyperi-wef-dc.xml` carries the dc overlay (Kerberos, directory changes and the DNS Server Audit log) every 5 minutes from Domain Controllers alone, see [DNS servers](wef.md#dns-servers). `-WebServerGroup` and `-SqlServerGroup` add `hyperi-wef-webserver.xml` and `hyperi-wef-sql.xml` for those groups, see [Web and SQL servers](wef.md#web-and-sql-servers). Create each with `wecutil cs <file>`.

The 2.x SOP took Domain Computers from the subscription's own dialog. The file sets the same groups. `wecutil gr hyperi-wef-urgent` lists the hosts that have connected.

Size each collector for about 3,000 events a second and 2,000 to 4,000 hosts, with at least 4 CPUs and 16 GB of memory, and put ForwardedEvents on its own fast disk ([Microsoft](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection)). Keep one subscription with many queries: every extra subscription adds a connection from every host. For more hosts, add collectors, and give each its own client GPO linked to its share of the hosts. A host sends all its events to every subscription manager value it has, so two values in one GPO make a copy and share no load.

Prefer Windows Server 2022 for the collector. Forum reports, not acknowledged by Microsoft, describe Server 2025 collectors losing sources after an in-place upgrade until the subscription is recreated.

## A Linux collector's Kerberos identity

A collector that doesn't run Windows needs an AD account and a keytab to accept Kerberos from the hosts. A Windows collector uses its computer account, so skip this for one.

1. In Active Directory Users and Computers, create a user, for example `hyperi-wec`. Set "Password never expires", and under Account options tick "This account supports Kerberos AES 256 bit encryption". Leave AES 128 bit clear, as the keytab below has an AES-256 key alone.
2. At an elevated prompt, map the collector's SPN to it and write the keytab. `+rndpass` sets a random password, so none is typed:

   ```console
   ktpass /princ host/wec.example.com@EXAMPLE.COM /mapuser EXAMPLE\hyperi-wec /pass +rndpass /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL /answer + /out hosts-wec.keytab
   ```

   The name before the `@` is the collector's FQDN in lower case. The realm after it is the domain in upper case.
3. Add the `http/` SPN that WinRM clients ask for. Its tickets use the same key, so the keytab covers it:

   ```console
   setspn -S http/wec.example.com EXAMPLE\hyperi-wec
   ```

4. Restrict the keytab file to Administrators, and give it to the collector's admin. Running ktpass again issues a new key, and the collector then needs the new keytab.
5. On the collector, set the principal it accepts as to `host/wec.example.com@EXAMPLE.COM`, the one entry in the keytab. A collector set to the `http/` name finds no key for it.

If `setspn -Q host/wec.example.com` or `setspn -Q http/wec.example.com` shows the SPN on another account, remove it there first with `setspn -D`. Otherwise Kerberos fails for both.

## Rolling out and checking

Link both GPOs one stage at a time. Right-click each OU, choose "Link an Existing GPO", and pick both. The OU then lists them under Linked Group Policy Objects.

![Both GPOs linked to a test OU](images/manual/gpmc-linked.png)

Go in this order, checking each stage before the next:

1. Test hosts.
2. Servers on the collector's local network.
3. Servers across the WAN, a few at a time.
4. Workstations on the local network.
5. Workstations across the WAN and on the internet.

Hosts pick the GPOs up within about 90 minutes, or straight away with `gpupdate /force`. Restart each host once, so NETWORK SERVICE gets its Event Log Readers membership. On domain controllers, add the member by hand first, see [Domain controllers](#domain-controllers).

To check a host, open Event Viewer on it at Applications and Services Logs, Microsoft, Windows, Eventlog-ForwardingPlugin, Operational, or run:

```powershell
Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 10 | Format-Table TimeCreated, Id, Message -Wrap
```

![The forwarding log on a domain controller](images/manual/forwarding-log.png)

| Event | Means |
|---|---|
| 104 | The host reached the subscription manager. |
| 100 | It created the subscription and is forwarding. |
| 101 | It created the subscription but can't read some of its logs. Sysmon isn't installed, NETWORK SERVICE isn't in Event Log Readers yet, or the host hasn't restarted since the GPO set a log's access. |
| 102 | It couldn't create the subscription. For `hyperi-wef-tls`, with error 5004, the TLS check isn't installed there yet. |
| 105 | It could not reach the subscription manager. The message gives the address and an error code. Code 5, access denied, usually means the subscription does not allow the host's group. |
| none | The GPO has not applied. `gpresult /r /scope computer` lists the GPOs that did. |

If it goes wrong, check these first: the GPOs are linked to the host's OU, NETWORK SERVICE is in Event Log Readers after a restart, a Linux collector's SPN and keytab match its FQDN, and the subscription includes the Sysmon channel where Sysmon is installed.
