# Deploying

The Sysmon package is the `sysmon` folder from the release zip: the installer, the level configs, `overlays/` and `hyperi-profiles.json`. It holds no Sysmon binary. Each host downloads Sysmon from Microsoft, or reads it from a share you name with `-SysmonSource`, which every computer account must be able to read.

Configuration Manager and Intune run the same two commands as SYSTEM from the package folder. The Ansible collection runs the same installer. The install command for a web server at the medium level:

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

Add a second clause that the key `SYSTEM\CurrentControlSet\Services\SysmonDrv` exists. That puts back a Sysmon someone uninstalled by hand. Add a `Profiles` clause too. It holds `medium,web` for the command above, where `iis` counts as `web`. Add one for `AttackLabels`, which is `false` where the command doesn't pass it. With overlays add one for `OverlayFileHash`: the hash of each overlay's file in `overlays\<level>`, in the order of `Profiles`. For a new release, replace the package and the hashes in the detection together. Hosts with the old config then fail it and the tool runs the install again. `-Uninstall` removes the key.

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

Each release has a collection, `hyperi.windows`. It brings in `ansible.windows`, and `ansible/meta/runtime.yml` has the oldest ansible-core it runs on:

```console
ansible-galaxy collection install https://github.com/hyperi-io/edge-integration-windows/releases/download/v<version>/hyperi-windows-<version>.tar.gz
```

Put each host in `windows` and in a group for each job it does. A group's profiles go in `hyperi_profiles_<group>`, and a host gets the lists of all its groups. They add up in any order and the highest level counts. The example leaves out [how to connect](#connecting). It also changes the domain as soon as it runs: `hyperi_wef_gpo_domain_controller_readers` adds NETWORK SERVICE to Event Log Readers, which domain controllers need to forward their Security log. Leave that line out where you don't want it.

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

The play stops where an AD group in `hyperi_ad_groups` doesn't exist. Make them first, or add `hyperi_wef_gpo_fill_ad_groups: true` and it makes and fills them.

## Rolling out with Ansible

The play checks every host's settings before it changes one. It sets up the collectors, makes the group policies and then rolls out to one host, a tenth, half and the rest. A host that doesn't answer at the start is named and left out. After that the play stops at the first batch in which a host fails or stops answering. In each case the run exits with an error. With `--check` it takes those hosts all at once and goes on past one that fails. A fault on a collector or a policy host still ends the preview there.

`-e hyperi_max_fail_percentage=5` has it go on while no more than 5% of a batch failed and no more than 5% of the hosts so far failed or stopped answering. The first host it sets up still stops it. Give this and `hyperi_hosts` with `-e`, as Ansible doesn't read all of either from the inventory.

The machine you run it from downloads Sysmon once and copies it to the hosts. They need no internet access. A path in `hyperi_windows_sysmon_source` has them read a share instead.

`--limit canary` runs it for the hosts of one group. It leaves the collectors and group policies alone where no collector or `windows_gpo` host is in that group. `-e hyperi_hosts=canary` does those too. The [group policies](wef.md#setting-it-up) are made and never linked, because linking is your change control step.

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
| `hyperi_forward` | `true` | `false` where hyperi-agent reports the TLS check. It takes ours off |

Two more are shared by the roles here:

- `hyperi_ad_groups` names the AD group of each inventory group. The computers in it may send the collector that group's extra events.
- `hyperi_script_blocks` says whether PowerShell logs the text of every script and hosts send it, `true` or `false`. Left empty, `high` in `hyperi_profiles_all` turns both on. A group with `high`, `jump`, `sshd` or `rd-gateway` needs [a policy of its own](#several-collectors-or-policies) for the logging. A script can hold a password. With `false` hosts still send the first part of each script Windows itself warns of.

Each role has its own settings under its name, listed with their defaults in [`ansible/roles`](../ansible/roles): `hyperi_windows` for the hosts, `hyperi_wec_server` for the collectors and `hyperi_wef_gpo` for the group policies.

The play lists each host that is in an inventory group and not in its AD group, or the other way round. `hyperi_wef_gpo_fill_ad_groups: true` has it make the AD groups and match them to the inventory, bar a host in through another group. It takes nobody out of a group while one of that group's hosts has no account it can find. It changes no group it didn't make. A host sees a new group after a restart.

### Several collectors or policies

Each host sends everything to every collector its group policy names. To share the load, give each collector policies of its own. List the domain controller in `windows_gpo` once for each, under another name with the same `ansible_host`. Each has its own `hyperi_wef_gpo_prefix` and `hyperi_wef_gpo_collectors`.

The play also names each inventory group with a profile that needs a policy the run doesn't make, such as `high` or `compliance`. A second prefix with `hyperi_wef_gpo_profiles` makes that one too.

### Connecting

The collection reaches hosts over Windows' own OpenSSH server with `ansible_connection: ssh` and `ansible_shell_type: cmd`. Our tests do that on Windows Server 2022 and 2025. WinRM works too, with `ansible_connection: psrp`. [Ansible's guide](https://docs.ansible.com/ansible/latest/os_guide/windows_ssh.html) has the set-up and the versions it supports. The user has to be an administrator.

A `windows_gpo` host reads and writes Active Directory. An ssh session that signs in with a key has no credentials for that. Give that host `ansible_become: true` with `ansible_become_method: runas` and a domain account that may make group policies, as `test/domain/hosts.yml` does.

Where a connection drops, the script it started carries on by itself on the host. Run the play again: it waits up to 5 minutes for that script to end.

An update is a newer collection and another run. Where it changes a group policy that is linked, the play stops there, with the collectors done and the hosts as they were. In your change window, `-e hyperi_wef_gpo_update_linked=true` lets it through. A second run of the same collection changes nothing, unless Microsoft has a newer Sysmon or somebody has changed a setting since.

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

Every part comes off again and, Sysmon aside, puts back what it changed. A setting or policy somebody has changed since stays, and the output names it. A subscription goes, edited or not. Two settings go to what Windows ships, whoever set them: NETWORK SERVICE leaves Event Log Readers, and WinRM on Windows 10 and 11 goes back to manual where it has no listener. Take the parts off in this order:

1. Unlink the group policies. Windows then takes their own settings off each host by itself.
2. Run `New-HyperiWefGpo.ps1 -RemoveFromHosts` and link the policy it makes, `HyperI removal`, in their place. At its next start each host turns its event logs back, takes NETWORK SERVICE out of Event Log Readers and removes the Run key auditing, the file auditing and the TLS check. Windows audits nothing once an audit policy goes, so where no other policy sets one, the host is given the settings Windows ships with. The TLS check's records stay unless you add `-Purge`. Where the policy is already linked, add `-UpdateLinked` too.
3. Once every host has restarted, unlink that one and run `New-HyperiWefGpo.ps1 -Uninstall`. It deletes the policies, bar one somebody has edited. Add `-AuditReplication`, `-AuditDirectoryChanges` and `-DomainControllerReaders` where you used them, and it undoes those in the domain. Leave one out where Defender for Identity or somebody else set [the same thing](wef.md#domain-changes), as the script can't tell whose it was.
4. Run `Install-HyperiSysmon.ps1 -Uninstall` on each host. It takes Sysmon off altogether, one that was there before ours included. An earlier config or an earlier Sysinternals Sysmon isn't put back. The file with Sysmon's events stays, and the output's `Kept` names it.
5. Run `Install-HyperiWecServer.ps1 -Uninstall` on each collector. The events in ForwardedEvents stay, and the output says how many. While another subscription is left, the collector's services and firewall rules stay too.

A Linux collector's account goes with `New-HyperiCollectorIdentity.ps1 -Uninstall -CollectorFqdn <name>`.

With Ansible, unlink the group policies and run this once. It has each host refresh its policies first, then does the rest. The TLS check's log stays with its records, and `-e hyperi_windows_purge=true` removes it. Where the check was on, run it once more after a restart, as Windows holds the folder of the check's account until then. Then take the hosts out of the inventory:

```console
ansible-playbook -i inventories/production hyperi.windows.fleet -e hyperi_windows_state=absent -e hyperi_wec_server_state=absent -e hyperi_wef_gpo_state=absent
```

AD groups that `hyperi_wef_gpo_fill_ad_groups` made stay, as something else may use them by then.
