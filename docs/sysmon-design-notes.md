# Sysmon design notes

Why the Sysmon configs and `Install-HyperiSysmon.ps1` look the way they do. What each level logs and how to install it is in [Sysmon](sysmon.md). How the 2.x config got here is in [history](history.md).

## No exclusion an attacker can satisfy

Sysmon drops an event that matches an exclusion, and malware picks its own file name, folder, parent, command line and pipe name. So an exclusion stays when it matches something an attacker cannot set without being an administrator first:

- an image matched with `is` or `begin with` under a folder that needs administrator rights to write, such as `C:\Program Files\` or `C:\Windows\System32\`
- a read-only access mask, for process access
- a kernel pseudo-image, such as `System`
- one of those paired with a narrower condition in an AND rule

That rule removed a lot. Upstream modules that trust an image by `end with` or `contains`, a parent process, a bare command line, a pipe name or a per-user install folder were dropped, or replaced by a `*_pinned.xml` copy that anchors each image to its install path. 297 Nextron and ACSC exclusions went the same way. Per-user installs (`AppData`, OneDrive, Teams) are out because malware running as the user can write there.

None of the 13 exclusions the HyperCollector 2.x config added survived it. Three trusted retired collectors, three matched user-writable paths loosely, three trusted a command line, two matched OneDrive by name, and one trusted the Defender platform folder, which holds `MpCmdRun.exe`. The 13th, Edge, is handled by a pinned module. A few compound rules keep a loose image because their other condition is narrow. Each is in `sysmon/selection.csv` with its reason, the AcroRd32 process exclusion among them.

[LOLBAS](https://lolbas-project.github.io/) lists Windows binaries attackers run because they are signed and present on every host. An exclusion that trusts one by image, at a path LOLBAS documents, hides the activity it is listed for. `test_no_exclusion_trusts_a_lolbas_binary` fails on any such exclusion at any level or DNS tier, image loads of its 17 libraries such as `comsvcs.dll` included. LOLBAS is GPL-3.0, so the test reads it at a pinned commit and nothing of it is copied in. It is why the Defender exclusion is a copy without `MpCmdRun.exe`, `ConfigSecurityPolicy.exe` and `OfflineScannerShell.exe`, and why `conhost.exe` is excluded for its exact normal command line and nothing else.

## What is logged in full, and in what order

Some events are cheaper to log whole than to filter well. Every driver load (event 6) is logged with its hashes, and so is every `.sys` file written (event 29). Known-bad drivers are matched against [LOLDrivers](https://www.loldrivers.io/) downstream, in the hub or SIEM, which also catches a driver written before LOLDrivers listed it. Hashes are md5, sha256 and IMPHASH, the set 2.x used.

Raw disk reads (event 9) cost CPU on a busy disk, so high and the `dc` overlay log them and low and medium do not. A copy of `ntds.dit` read through the raw volume shows up as one.

DNS exclusions keep names an attacker cannot use: OCSP and CRL hosts, reverse lookups and the local machine. Exclusions for Microsoft, Office 365, CDN and advertising names were dropped, because attackers host payloads and command channels on those services too.

Sysmon tags an event with the `RuleName` of the first include rule that matches it. Medium and high log every process start through a catch-all, `1_process_creation/include_every_process.xml`. Merged first, it tagged every process start with nothing. `CATCH_ALL` in `test/sysmon_build.py` merges it last, so `whoami.exe` keeps its T1033 tag at every level, and a fire test checks that.

Overlays add, never remove. An overlay's include rules join a level's include filter for that event where the level has one. Where the level logs the event in full, an include filter would narrow it to the overlay's rules, so none is added. An empty exclude in an overlay logs that event in full, which is how `dc` turns on raw disk reads. Any exclusion rule fails the build. `compose()` in `test/sysmon_build.py` and `Add-Overlay` in the installer apply the same rules.

Some domain controller attacks are not Sysmon's to see. DCSync is a directory replication request, logged as Security event 4662 when Directory Service Access auditing is on. That belongs in the WEF event selection.

## The installer trusts nothing it did not check

The installer stages the config and binary under `%SystemRoot%\Temp`, in a folder SYSTEM and Administrators can write and nobody else can. It holds a read-only lock on each file from the moment it hashes or checks it until Sysmon has loaded it, so nothing can swap a file in between. The binary needs a valid Authenticode signature from Microsoft Corporation, chained to Microsoft Root Certificate Authority 2010 or 2011 by thumbprint.

Sysmon keeps its compiled rules in the `Rules` value under `HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters`, and `ConfigHash` does not change when someone edits `Rules` there. So the installer records a hash of `Rules` under `HKLM\SOFTWARE\HyperI\Sysmon` and reloads the config when they differ. A Pester test edits `Rules` and checks the next run puts it back.
