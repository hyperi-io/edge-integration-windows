# Deploying

The Sysmon package is the `sysmon` folder from the release zip: the installer, the level configs, `dns/`, `overlays/` and `unlabelled/`. It holds no Sysmon binary. Each host downloads Sysmon from Microsoft, or reads it from a share you name with `-SysmonSource`, which every computer account must be able to read.

Configuration Manager and Intune run the same two commands as SYSTEM, from the package folder, and the Ansible role runs the same installer, so a host ends up the same whichever tool deploys it. The install command for a medium host:

```console
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-HyperiSysmon.ps1 -ConfigPath .\hyperi-sysmon-medium.xml -AcceptEula
```

The uninstall command:

```console
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-HyperiSysmon.ps1 -Uninstall
```

`-File` hands `dc,webserver` to the script as one string, which `-Overlay` rejects. For more than one overlay, use `-Command`:

```console
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& .\Install-HyperiSysmon.ps1 -ConfigPath .\hyperi-sysmon-medium.xml -Overlay dc,webserver -AcceptEula"
```

Both exit 0 on success and 1 on any failure. A host needs a restart in three cases:

- The first turn-on of Windows' built-in Sysmon. Its log can need the restart to appear, and the output's `RestartNeeded` is then true.
- The built-in Sysmon is turned on but its `sysmon.exe` isn't there yet. The run exits 1. Restart, then run it again.
- Windows can't delete the old Sysmon's service. The run exits 1 and the host has no Sysmon. Restart, then run it again ([when a run fails](sysmon.md#when-a-run-fails)).

`-ExecutionPolicy Bypass` applies to that one PowerShell process. Where policy is `AllSigned`, sign `Install-HyperiSysmon.ps1` with your own code-signing certificate and leave the switch off.

## Configuration Manager and Intune

Both detect the install by registry. After a run that leaves the config loaded, the installer writes these values under `HKEY_LOCAL_MACHINE\SOFTWARE\HyperI\Sysmon`, always in the 64-bit registry view:

| Value | Holds |
|---|---|
| `ConfigFileHash` | The SHA256 of the `-ConfigPath` file, in upper case. |
| `DnsTier` | The `-DnsTier` value, or empty. |
| `Overlay` | The `-Overlay` values, sorted and joined with commas, or empty. |
| `AttackLabels` | `on` or `off`: the `-AttackLabels` value, or what the host had. |

Detect on `ConfigFileHash` equal to the hash of the level file you deploy, which this prints:

```powershell
(Get-FileHash .\hyperi-sysmon-medium.xml -Algorithm SHA256).Hash
```

Add a second clause that the key `SYSTEM\CurrentControlSet\Services\SysmonDrv` exists, so a Sysmon someone uninstalled by hand is put back. Add `DnsTier`, `Overlay` and `AttackLabels` clauses when the command passes them. A release with a changed config has a different hash, so the old detection fails and the tool runs the install again. `-Uninstall` removes the key.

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

The `hyperi_sysmon` role copies the installer, the level config, `dns/`, `overlays/` and `unlabelled/` to `C:\Program Files\HyperI\Sysmon`, which only administrators can write to, then runs the installer. It reports changed when the installer's `Action` is anything but `Unchanged`. It needs the `ansible.windows` collection:

```console
ansible-galaxy collection install -r collections/requirements.yml
ansible-playbook -i environments/example/hosts.yml site.yml -e hyperi_sysmon_accept_eula=true
```

| Variable | Default | Does |
|---|---|---|
| `hyperi_sysmon_level` | `medium` | `low`, `medium` or `high`. |
| `hyperi_sysmon_dns_tier` | empty | `targeted`, `standard` or `full`. Empty keeps the level's. |
| `hyperi_sysmon_overlays` | `[]` | Any of `dc`, `webserver` and `sql`. |
| `hyperi_sysmon_attack_labels` | empty | `on` or `off`, as `-AttackLabels`. Empty keeps the labels of a host that has them and is off elsewhere. |
| `hyperi_sysmon_source` | Microsoft's `Sysmon.zip` URL | Where each host gets Sysmon, as `-SysmonSource`. |
| `hyperi_sysmon_use_builtin` | `false` | `true` turns on Windows' built-in Sysmon and uses it, as `-UseBuiltIn`. |
| `hyperi_sysmon_accept_eula` | `false` | Must be `true`: accepts the Sysinternals licence terms for your organisation. |
| `hyperi_sysmon_state` | `present` | `absent` uninstalls Sysmon and removes the folder. |

The example inventory reaches hosts over OpenSSH, which Windows Server 2019 and later include. WinRM works too, with `ansible_connection: psrp`. The role skips its install task in check mode.

## TLS check

The [TLS check](tls.md) is a package of its own: the `tls` folder with `compliance.json` from the `compliance` folder copied into it, and your `profile.json` if you have one. Add `-ProfilePath .\profile.json` to the install command for that one. The install and uninstall commands, run as SYSTEM:

```console
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-HyperiTlsCheck.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-HyperiTlsCheck.ps1 -Uninstall
```

Both exit 0 on success and 1 on a failure, with no restart. The install exits 1 where the check is booked and its first run failed. It exits 0 with a warning where Windows hasn't finished that run after a minute. Configuration Manager and Intune detect it with this script, which holds the hash of the release you deploy and the settings you chose:

```powershell
$folder = 'C:\Program Files\HyperI\TlsCheck'
$task = Get-ScheduledTask -TaskPath '\HyperI\' -TaskName TlsCheck -ErrorAction SilentlyContinue
if ((Get-FileHash "$folder\Invoke-HyperiTlsCheck.ps1" -ErrorAction SilentlyContinue).Hash -eq '<hash>' -and
    $task.State -in 'Ready', 'Running', 'Queued' -and $task.Actions.Arguments -like '*-ProfileName cnsa2 -IntervalSeconds 3600' -and
    -not (Test-Path "$folder\profile.json")) { 'Installed' }
```

`(Get-FileHash .\Invoke-HyperiTlsCheck.ps1).Hash` prints the hash. With a profile of your own, compare the hash of `$folder\profile.json` in place of the last test, or a changed profile isn't deployed. The Ansible role doesn't install the check.
