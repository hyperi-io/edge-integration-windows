# Deploying

The Sysmon package is the `sysmon` folder from the release zip: the installer, the level configs, `overlays/` and `hyperi-profiles.json`. It holds no Sysmon binary. Each host downloads Sysmon from Microsoft, or reads it from a share you name with `-SysmonSource`, which every computer account must be able to read.

Configuration Manager and Intune run the same two commands as SYSTEM, from the package folder, and the Ansible collection runs the same installer, so a host ends up the same whichever tool deploys it. The install command for a web server at the medium level:

```console
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-HyperiSysmon.ps1 -Profiles medium,web -AcceptEula
```

The uninstall command:

```console
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-HyperiSysmon.ps1 -Uninstall
```

Both exit 0 on success and 1 on any failure. A host needs a restart in three cases:

- The first turn-on of Windows' built-in Sysmon. Its log can need the restart to appear, and the output's `RestartNeeded` is then true.
- The built-in Sysmon is turned on but its `sysmon.exe` isn't there yet. The run exits 1. Restart, then run it again.
- Windows can't delete the old Sysmon's service. The run exits 1 and the host has no Sysmon. Restart, then run it again ([when a run fails](sysmon.md#when-a-run-fails)).

`-ExecutionPolicy Bypass` applies to that one PowerShell process. Where policy is `AllSigned`, sign `Install-HyperiSysmon.ps1` with your own code-signing certificate and leave the switch off. A host that enforces App Control needs a policy that trusts these scripts, with Ansible too.

## Configuration Manager and Intune

Both detect the install by registry. After a run that leaves the config loaded, the installer writes these values under `HKEY_LOCAL_MACHINE\SOFTWARE\HyperI\Sysmon`, always in the 64-bit registry view:

| Value | Holds |
|---|---|
| `ConfigFileHash` | The SHA256 of the level's config file, in upper case |
| `OverlayFileHash` | The same for each overlay, joined with commas |
| `Profiles` | The level or `custom`, then each overlay, joined with commas |
| `AttackLabels` | `true` or `false`, as `-AttackLabels` |

Detect on `ConfigFileHash` equal to the hash of the level file you deploy, which this prints:

```powershell
(Get-FileHash .\hyperi-sysmon-medium.xml -Algorithm SHA256).Hash
```

Add a second clause that the key `SYSTEM\CurrentControlSet\Services\SysmonDrv` exists. That puts back a Sysmon someone uninstalled by hand. Add a `Profiles` clause too. It holds `medium,web` for the command above, where `iis` counts as `web`. Add one for `AttackLabels`, `false` where the command doesn't pass it, and with overlays one for `OverlayFileHash`, which has the hash of each one's file in `overlays\<level>` in the order of `Profiles`. A release with a changed config has a different hash. The old detection then fails and the tool runs the install again. `-Uninstall` removes the key.

In Configuration Manager, create an application with a Script Installer deployment type. Point the content location at the `sysmon` folder and use the two commands above. Set the detection method to a registry setting:

- Hive `HKEY_LOCAL_MACHINE`, key `SOFTWARE\HyperI\Sysmon`, value `ConfigFileHash`, data type String.
- "This registry setting must satisfy the following rule": Equals, the hash.
- Leave "This registry key is associated with a 32-bit application on 64-bit systems" clear.

Set the installation behaviour to Install for system, and the logon requirement to Whether or not a user is logged on.

In Intune, wrap the folder with Microsoft's Win32 Content Prep Tool:

```console
IntuneWinAppUtil.exe -c .\sysmon -s Install-HyperiSysmon.ps1 -o .\out
```

Upload `out\Install-HyperiSysmon.intunewin` as a Windows app (Win32), with the two commands above and install behaviour System. Add a manual detection rule of type Registry:

- Key path `HKEY_LOCAL_MACHINE\SOFTWARE\HyperI\Sysmon`, value name `ConfigFileHash`.
- Detection method String comparison, operator Equals, the hash.
- Associated with a 32-bit app on 64-bit clients: No.

Deploy the application as Required to keep it on. To repair drift between deployments, such as a config someone reloaded by hand, run the install command on a schedule as well. It changes nothing on a host that is already right.

## Ansible

Each release has a collection, `hyperi.windows`. It needs ansible-core 2.16 or later and brings in `ansible.windows`:

```console
ansible-galaxy collection install https://github.com/hyperi-io/edge-integration-windows/releases/download/v<version>/hyperi-windows-<version>.tar.gz
```

Put each host in `windows` and in a group for each job it does. A group's profiles go in `hyperi_profiles_<group>`, and a host gets the lists of all its groups. They add up in any order and the highest level counts.

```yaml
# inventories/production/hosts.yml
all:
  children:
    windows: { hosts: { web01.example.com: , db01.example.com: , dc01.example.com: } }
    windows_collectors: { hosts: { wec01.example.com: } }
    windows_gpo: { hosts: { dc01.example.com: } }
    webservers: { hosts: { web01.example.com: } }
    sqlservers: { hosts: { db01.example.com: } }
```

```yaml
# inventories/production/group_vars/all.yml
hyperi_profiles_all: [medium, tls-check]
hyperi_windows_accept_eula: true
hyperi_wef_gpo_collectors: [wec01.example.com]
hyperi_wef_gpo_domain_controller_readers: true
hyperi_ad_groups:
  webservers: CORP\HyperI web
  sqlservers: CORP\HyperI SQL
# inventories/production/group_vars/webservers.yml
hyperi_profiles_webservers: [web]
# inventories/production/group_vars/sqlservers.yml
hyperi_profiles_sqlservers: [mssql]
```

```console
ansible-playbook -i inventories/production hyperi.windows.fleet --check
ansible-playbook -i inventories/production hyperi.windows.fleet
```

`hyperi_wef_gpo_domain_controller_readers` changes the domain at once, linked or not: it adds NETWORK SERVICE to Event Log Readers, which domain controllers need to forward their Security log.

## Rolling out with Ansible

The play checks every host's settings before it changes one. It sets up the collectors, makes the group policies and then rolls out to one host, a tenth, half and the rest. It stops at the first batch in which a host fails or stops answering. `-e hyperi_max_fail_percentage=5` lets 5% of a batch fail, or 5% of the hosts stop answering. That one works on the command line alone, not in the inventory. A host that didn't answer from the start is named at the end and the run exits with an error.

The machine you run it from downloads Sysmon once for each batch and copies it to the hosts, so they need no internet access. A path in `hyperi_windows_sysmon_source` has them read a share instead.

`--limit canary` runs it for the hosts of one group and leaves the collectors and group policies alone. `-e hyperi_hosts=canary` does those too. The [group policies](wef.md#setting-it-up) are made and never linked, because linking is your change control step.

## Ansible settings

These have the same name and meaning in hyperi-agent and the Linux and macOS integrations:

| Setting | Default | Does |
|---|---|---|
| `hyperi_profiles_<group>` | none, which is `medium` | Levels, overlays and services for a group's hosts |
| `hyperi_leave_out` | `[]` | Overlays and services no host gets |
| `hyperi_attack_labels` | `false` | Puts the MITRE ATT&CK technique in a Sysmon rule name |
| `hyperi_noise_filter` | `true` | Leaves out the events the shared rules call noise |
| `hyperi_noise_filter_except` | `[]` | Noise rules to turn off, by id |
| `hyperi_tls_check_profile` | `cnsa2` | What `tls-check` compares with: a name or your own mapping |
| `hyperi_forward` | `true` | `false` where hyperi-agent reports the TLS check |

Two more are shared by the roles here:

- `hyperi_ad_groups` names the AD group of each inventory group. The collector sends that group's events to it.
- `hyperi_script_blocks` says whether PowerShell logs the text of every script and hosts send it, `true` or `false`. Left empty, `high` and `jump` in `hyperi_profiles_all` do. A script can hold a password. With `false` hosts still send the scripts Windows itself warns of, as every level has those.

Each role has its own settings under its name, listed with their defaults in [`ansible/roles`](../ansible/roles): `hyperi_windows` for the hosts, `hyperi_wec_server` for the collectors and `hyperi_wef_gpo` for the group policies.

The play lists each host that is in an inventory group and not in its AD group, or the other way round. `hyperi_wef_gpo_fill_ad_groups: true` has it make the AD groups and match them to the inventory. It changes a group it made and no other. A host sees a new group after a restart.

### Several collectors or policies

Each host sends everything to every collector its group policy names. To share the load, give each collector policies of its own. List the domain controller in `windows_gpo` once for each, under another name with the same `ansible_host`. Each has its own `hyperi_wef_gpo_prefix` and `hyperi_wef_gpo_collectors`.

The play also names an inventory group whose profile needs a policy that `hyperi_profiles_all` doesn't, such as `high` or `compliance`. A second prefix with `hyperi_wef_gpo_profiles` makes that one too.

### Connecting

The collection reaches hosts over OpenSSH, which Windows Server 2019 and later include, with `ansible_connection: ssh` and `ansible_shell_type: cmd`. WinRM works too, with `ansible_connection: psrp`.

An update is a newer collection and another run. Where it changes a group policy that is linked, the play stops there, with the collectors done and the hosts as they were. In your change window, `-e hyperi_wef_gpo_update_linked=true` lets it through. A second run of the same collection changes nothing.

## TLS check

The [TLS check](tls.md) is a package of its own: the `tls` folder with `shared/compliance/compliance.json` copied into it, and your `profile.json` if you have one. Add `-TlsCheckProfilePath .\profile.json` to the install command for that one. The install and uninstall commands, run as SYSTEM:

```console
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-HyperiTlsCheck.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-HyperiTlsCheck.ps1 -Uninstall
```

Both exit 0 on success and 1 on a failure, with no restart. The install exits 1 where the check is booked and its first run failed. It exits 0 with a warning where Windows hasn't finished that run after a minute. Configuration Manager and Intune detect it with this script, which holds the hash of the release you deploy and the settings you chose:

```powershell
$folder = 'C:\Program Files\HyperI\TlsCheck'
$task = Get-ScheduledTask -TaskPath '\HyperI\' -TaskName TlsCheck -ErrorAction SilentlyContinue
if ((Get-FileHash "$folder\Invoke-HyperiTlsCheck.ps1" -ErrorAction SilentlyContinue).Hash -eq '<hash>' -and
    $task.State -in 'Ready', 'Running', 'Queued' -and $task.Actions.Arguments -like '*-TlsCheckProfile cnsa2 -IntervalSeconds 3600' -and
    -not (Test-Path "$folder\profile.json")) { 'Installed' }
```

`(Get-FileHash .\Invoke-HyperiTlsCheck.ps1).Hash` prints the hash. With a profile of your own, compare the hash of `$folder\profile.json` in place of the last test, or a changed profile isn't deployed. In Ansible, `tls-check` in a group's profiles installs it.

## Removing it

Every part comes off again and, Sysmon aside, puts back what it changed. A setting somebody has changed since stays, and the output names it. Take the parts off in this order:

1. Unlink the group policies. Windows then takes their own settings off each host by itself.
2. Run `New-HyperiWefGpo.ps1 -RemoveFromHosts` and link the policy it makes, `HyperI removal`, in their place. At its next start each host turns its event logs back, takes NETWORK SERVICE out of Event Log Readers and removes the Run key auditing and the TLS check. Windows audits nothing once an audit policy goes, so where no other policy sets one, the host is given the settings Windows ships with. The TLS check's records stay unless you add `-Purge`. Where the policy is already linked, add `-UpdateLinked` too.
3. Once every host has restarted, unlink that one and run `New-HyperiWefGpo.ps1 -Uninstall`. It deletes the policies. Add `-AuditReplication`, `-AuditDirectoryChanges` and `-DomainControllerReaders` where you used them, and it undoes those in the domain. Leave one out where Defender for Identity or somebody else set [the same thing](wef.md#domain-changes), as the script can't tell whose it was.
4. Run `Install-HyperiSysmon.ps1 -Uninstall` on each host. It takes Sysmon off altogether, one that was there before ours included. An earlier config or an earlier Sysinternals Sysmon isn't put back. The file with Sysmon's events stays, and the output's `Kept` names it.
5. Run `Install-HyperiWecServer.ps1 -Uninstall` on each collector. The events in ForwardedEvents stay, and the output says how many. While another subscription is left, the collector's services and firewall rules stay too.

A Linux collector's account goes with `New-HyperiCollectorIdentity.ps1 -Uninstall -CollectorFqdn <name>`.

With Ansible, unlink the group policies and run this once. It does the rest on every host it reaches. The TLS check's log stays with its records, and `-e hyperi_windows_purge=true` removes it. Where the check was on, run it once more after a restart, as Windows holds the folder of the check's account until then. Then take the hosts out of the inventory:

```console
ansible-playbook -i inventories/production hyperi.windows.fleet -e hyperi_windows_state=absent -e hyperi_wec_server_state=absent -e hyperi_wef_gpo_state=absent
```

AD groups that `hyperi_wef_gpo_fill_ad_groups` made stay, as something else may use them by then.
