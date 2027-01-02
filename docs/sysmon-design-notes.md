# Sysmon design notes

What each level logs and how to install it is in [Sysmon](sysmon.md). What HyperCollector 2.x shipped, and what moved here, is in [history](history.md).

## No exclusion an attacker can satisfy

Sysmon drops an event that matches an exclusion, and malware picks its own file name, folder, parent, command line and pipe name. So an exclusion tests something an attacker can't set without being an administrator:

- the image of the process acting, or the file it writes, in an administrator-only folder. An image load needs the file loaded there as well. In a tampering event the image is the victim, so it doesn't count
- a kernel pseudo-image, such as `System`
- a machine registry path (`HKLM`), whole or from its start. The end of a path doesn't count, as a `Run` value's name can hold any text
- `csrss.exe` as the parent, with its command line, as no program can name a protected process as a false parent. An excluded `svchost.exe` start needs `services.exe`, protected too, as its parent

Three more stay although any program can match them:

- a DNS name whose owner is trusted, and at medium reverse lookups, both covered below
- a process opened with one of four access masks that can only query it or wait for it to end
- a registry key being created, as the value set in it is logged. Keys that work empty are logged: `MiniNt`, which stops the event log, and those that register an AMSI, credential or pre-logon provider, a browser helper object, an Internet Explorer bar or a shell handler such as a context menu

`test_no_exclusion_is_loose` fails on an exclusion with none of these. Where an upstream module has one, a copy in `sysmon/modules/` (most are named `*_pinned.xml`) pins it to an install path, or the module isn't used. None of the exclusions the HyperCollector 2.x config added are here, as they trusted something an attacker can set.

[LOLBAS](https://lolbas-project.github.io/) lists signed Windows binaries attackers run, because they ship with Windows or common software. An exclusion that trusts one by image, at a path LOLBAS documents, hides the activity it is listed for. `test_no_exclusion_trusts_a_lolbas_binary` fails on any such exclusion at any level, image loads of its libraries such as `comsvcs.dll` included. LOLBAS is GPL-3.0, so the test reads it at a pinned commit and nothing of it is copied in. It is why the Defender exclusion is a copy without `MpCmdRun.exe`, `ConfigSecurityPolicy.exe` and `OfflineScannerShell.exe`, and why `conhost.exe` is excluded for its exact normal command line and nothing else.

## What is logged in full

Every driver load (event 6) is logged with its hashes. So is every program file written with a name that ends in `.sys` (event 29) at medium and high. Low logs that write as a file create (11), which has no hash. Known-bad drivers are matched against [LOLDrivers](https://www.loldrivers.io/) downstream, in the hub or SIEM, which also catches a driver written before LOLDrivers listed it. Hashes are md5, sha256 and IMPHASH.

Raw disk reads (event 9) cost CPU on a busy disk. Only high and the `directory` overlay log them. A copy of `ntds.dit` read through the raw volume shows up as one.

DNS exclusions are for names an attacker can't use: OCSP and CRL hosts, the local machine and Windows' connectivity check (`msftncsi.com`). An exclusion of one program's lookups names it at its install path, as for Defender for Endpoint. Low and medium exclude reverse lookups for their volume, so DNS tunnelling through a reverse zone an attacker owns needs `high` or the `dns-lookups` overlay. High logs lookups of other Microsoft names, Office 365, CDNs and advertising, because attackers host payloads and command channels there too. Medium does as well, bar those by the browsers, SentinelOne and Windows Search.

An overlay adds to a level and takes nothing off it. Its include rules join a level's include filter for that event, where the level has one. Where the level logs the event in full, an include filter would narrow it to the overlay's rules, so none is added. An empty exclude in an overlay logs the whole event, bar the level's exclusions: `directory` turns on raw disk reads that way. An exclude with rules takes the place of the level's filters, which is how `dns-lookups` logs what high does. Each overlay is built once a level, as low has event 29 off and an overlay logs an executable there as a file create.

`compose()` in `test/sysmon_build.py` and `Add-Overlay` in the installer apply the same rules.

DCSync is a directory replication request, logged as Security event 4662 when Directory Service Access auditing is on. That belongs in the WEF event selection.

## Rule names and order

Sysmon tags an event with the `RuleName` of the first include rule that matches it. Medium and high log every process start through a catch-all, `1_process_creation/include_every_process.xml`. Merged ahead of the tagged rules, it would match first and every process start would lose its tag. `CATCH_ALL` in `test/sysmon_build.py` merges it last with the other broad rules, such as any executable written and any start of a shell. `whoami.exe` then keeps its T1033 tag at every level, which a fire test checks.

`FIRST` merges the rules that name one technique ahead of the broad ones, such as `reg save` of the SAM hive (T1003.002) before any other use of `reg.exe`. The rules on the event log's and security services' keys come before the one on any `Start` value, which keeps their T1685 tags. An overlay's rule with a technique goes ahead of the level's, so a program `w3wp.exe` starts is tagged as a web shell's. One without a technique goes after the level's named rules and hides no other's name. A last rule with no name, such as medium's for every process start, stays last.

Sysmon also takes a name from a condition that matched when the rest of its rule didn't. So the build puts an `and` rule's name on its last condition, which `test_a_half_matched_rule_names_no_event` checks.

`sysmon/corrections.yaml` changes sysmon-modular rules that match the wrong thing or name the wrong technique, in the build's own copy. It covers names matched as part of another word, such as `at.exe` in `netstat.exe`, rules that skip a program by a path anyone can copy, and rules that can match nothing. The build fails when a new pin no longer has the text.

With labels on, a rule's name has its ATT&CK technique, as sysmon-modular's do: `technique_id=T1033,technique_name=...,rule=...`. Where a module gives a rule none, `sysmon/attack.csv` does. The build adds it to its own copy of the module. A row names a module and a piece of the rule's text. The first row that matches wins. The technique's name comes from `shared/attack/attack.json`. An empty id records that no technique fits, such as the rule on `.rtf` files. `test_every_rule_has_an_attack_decision` fails on a rule with no row. A row with no text takes every rule its module has left. Read the configs' diff after a new sysmon-modular pin.

Each of those names ends in `rule=` and the module's file, bar the AI agent hook rules that sysmon-modular names itself. With labels off, the installer takes the technique out and leaves that. `test/sysmon_rule_names.txt` lists them, and a test fails when one goes or a new one isn't there.

## Names as Sysmon writes them

Sysmon writes the name of what Windows opened, and a rule on any other spelling never logs:

| Written in a rule | What Sysmon writes |
|---|---|
| `HKLM\SOFTWARE\Classes\...` | `HKCR\...`, or `HKU\<SID>_Classes\...` for one person's |
| `C:\Users\All Users\...` | `C:\ProgramData\...` |
| A key with a backslash at its end | The key without it |
| The pipe `\svcctl` or `\samr` | `\ntsvcs` or `\lsass`, the pipe it is another name of |
| `0x0820` as an access mask | `0x820`. A mask with `0x400` has `0x1000` as well, and one with `0x200` has `0x2000` |

`as_written` in `test/sysmon_fire.py` has the whole list. `test_every_rule_logs_an_event` works out an event for each rule and fails on a rule that none can match.

The `sysmon-rules` workflow then causes those events on Windows Server 2022 and 2025 and Windows 11 on ARM64, and fails where a rule stays silent. A small program of ours does one harmless thing at a time under the name each rule looks for. `test/sysmon_unfired.yaml` lists the rules nobody can set off there, each with its reason, such as a write to a key only Defender may change.

## Image loads are matched by path

Image load rules (event 7) test a file's path, never the name stored inside it (`OriginalFileName`). One `OriginalFileName` test makes Sysmon check the signature of the files Windows loads, whatever their name. On fresh GitHub runners that was 48 files on Windows Server 2022 and 24 on 2025. With path tests alone it was none.

The cost is that these rules miss a Windows library copied under another name. The build turns sysmon-modular's `OriginalFileName` includes into path tests. It stops on one in an exclusion, because a file of that name in any folder would then be excluded. `test_image_load_rules_read_no_stored_name` fails on any other field.

Three rules also test `SignatureStatus`, for libraries on shares and in folders a user can write. A Python package's modules (`.pyd` under `site-packages`) are left out. `sysmon/selection.csv` says which broader modules these rules replaced: in 18 everyday jobs that took image loads at low and medium from 456 to 5. Sysmon writes no event 7 at all for a .NET library loaded by `regsvr32.exe` or `rundll32.exe`, on Windows Server 2022 and 2025.

## The installer trusts nothing it did not check

The installer stages the config and binary under `%SystemRoot%\Temp`, in a folder SYSTEM and Administrators can write and nobody else can. It holds a read-only lock on each file from the moment it hashes or checks it until Sysmon has loaded it, so nothing can swap a file in between. The binary needs a valid Authenticode signature from Microsoft Corporation, chained to Microsoft Root Certificate Authority 2010 or 2011 by thumbprint.

Sysmon keeps its compiled rules in the `Rules` value under `HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters`, and `ConfigHash` doesn't change when someone edits `Rules` there. So the installer records a hash of `Rules` under `HKLM\SOFTWARE\HyperI\Sysmon` and reloads the config when they differ. A Pester test edits `Rules` and checks the next run puts it back.
