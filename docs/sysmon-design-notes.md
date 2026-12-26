# Sysmon design notes

What each level logs and how to install it is in [Sysmon](sysmon.md). What HyperCollector 2.x shipped, and what moved here, is in [history](history.md).

## No exclusion an attacker can satisfy

Sysmon drops an event that matches an exclusion, and malware picks its own file name, folder, parent, command line and pipe name. So an exclusion stays when it matches something an attacker cannot set without being an administrator first:

- an image matched with `is` or `begin with` under a folder that needs administrator rights to write, such as `C:\Program Files\` or `C:\Windows\System32\`
- a read-only access mask, for process access
- a kernel pseudo-image, such as `System`
- one of those paired with a narrower condition in an AND rule

So no exclusion trusts an image by `end with` or `contains`, a parent process, a bare command line, a pipe name or a per-user install folder. Where an upstream module did, a `*_pinned.xml` copy anchors each image to its install path, or the module is not used. Per-user installs (`AppData`, OneDrive, Teams) are out because malware running as the user can write there.

The exclusions the HyperCollector 2.x config added fail the same test, so none of them are here. A compound rule can keep a loose image where its other condition limits what it can exclude. Each one is in `sysmon/selection.csv` with its reason, the AcroRd32 process exclusion among them.

[LOLBAS](https://lolbas-project.github.io/) lists signed Windows binaries attackers run, because they ship with Windows or common software. An exclusion that trusts one by image, at a path LOLBAS documents, hides the activity it is listed for. `test_no_exclusion_trusts_a_lolbas_binary` fails on any such exclusion at any level or DNS tier, image loads of its libraries such as `comsvcs.dll` included. LOLBAS is GPL-3.0, so the test reads it at a pinned commit and nothing of it is copied in. It is why the Defender exclusion is a copy without `MpCmdRun.exe`, `ConfigSecurityPolicy.exe` and `OfflineScannerShell.exe`, and why `conhost.exe` is excluded for its exact normal command line and nothing else.

## What is logged in full, and in what order

Some events are cheaper to log whole than to filter well. Every driver load (event 6) is logged with its hashes, and so is every `.sys` file written (event 29). Known-bad drivers are matched against [LOLDrivers](https://www.loldrivers.io/) downstream, in the hub or SIEM, which also catches a driver written before LOLDrivers listed it. Hashes are md5, sha256 and IMPHASH.

Raw disk reads (event 9) cost CPU on a busy disk, so high and the `dc` overlay log them and low and medium do not. A copy of `ntds.dit` read through the raw volume shows up as one.

DNS exclusions keep names an attacker cannot use: OCSP and CRL hosts, reverse lookups and the local machine. Lookups of Microsoft, Office 365, CDN and advertising names stay logged, because attackers host payloads and command channels on those services too.

Sysmon tags an event with the `RuleName` of the first include rule that matches it. Medium and high log every process start through a catch-all, `1_process_creation/include_every_process.xml`. Merged ahead of the tagged rules, it would match first and every process start would lose its tag. `CATCH_ALL` in `test/sysmon_build.py` merges it and the rule on every service key last, so `whoami.exe` keeps its T1033 tag at every level, and a fire test checks that.

With labels on, a rule's name has its ATT&CK technique, as sysmon-modular's do: `technique_id=T1033,technique_name=...`. Where a module gives a rule none, `sysmon/attack.csv` does, and the build adds it to its own copy of the module. A row names a module and a piece of the rule's text, and the first row that matches wins. An empty id records that no technique fits, such as a rule on a file type alone. `test_every_rule_has_an_attack_decision` fails on a rule with no row, so a new sysmon-modular pin can't bring one in unnoticed.

Sysmon can't change a rule's name as it runs, so each config is built twice, and the copy in `sysmon/unlabelled/` names each of those rules after its module file. Sites search on those names. `test/sysmon_rule_names.txt` lists them, and a test fails when one changes. The installer records whether a host has labels. Without a record, from an earlier release or a config loaded by hand, it looks for `technique_id=` in the rules Sysmon has loaded.

Overlays add, never remove. An overlay's include rules join a level's include filter for that event where the level has one. Where the level logs the event in full, an include filter would narrow it to the overlay's rules, so none is added. An empty exclude in an overlay logs that event in full, which is how `dc` turns on raw disk reads. Any exclusion rule fails the build. `compose()` in `test/sysmon_build.py` and `Add-Overlay` in the installer apply the same rules.

DCSync is a directory replication request, logged as Security event 4662 when Directory Service Access auditing is on. That belongs in the WEF event selection.

## The installer trusts nothing it did not check

The installer stages the config and binary under `%SystemRoot%\Temp`, in a folder SYSTEM and Administrators can write and nobody else can. It holds a read-only lock on each file from the moment it hashes or checks it until Sysmon has loaded it, so nothing can swap a file in between. The binary needs a valid Authenticode signature from Microsoft Corporation, chained to Microsoft Root Certificate Authority 2010 or 2011 by thumbprint.

Sysmon keeps its compiled rules in the `Rules` value under `HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters`, and `ConfigHash` does not change when someone edits `Rules` there. So the installer records a hash of `Rules` under `HKLM\SOFTWARE\HyperI\Sysmon` and reloads the config when they differ. A Pester test edits `Rules` and checks the next run puts it back.
