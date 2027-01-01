# TLS check

A scheduled task compares the TLS settings Windows gives its applications with a profile, at start and hourly. It writes the results to an event log that Windows Event Forwarding (WEF) collects. It needs no agent and changes no setting. It's off until you install it.

```mermaid
flowchart LR
    accTitle: L4 Detail -- TLS check on a host
    accDescr: The hourly task reads the host's Schannel settings and a profile, compares them, and writes one JSON record an event to its log. Windows Event Forwarding sends that log to the collector.

    schannel[("Schannel settings")]
    profile["Profile"]
    task["Hourly TLS check"]
    log[("HyperI-Compliance log")]
    collector["WEC collector"]

    schannel --> task
    profile --> task
    task --> log
    log --> collector

    classDef default fill:#F8FAFC,stroke:#64748B,stroke-width:1px,color:#0F172A
    classDef core fill:#DCEBF7,stroke:#0072B2,stroke-width:2px,color:#0B2A3F
    classDef store fill:#DDF3EC,stroke:#00785A,stroke-width:1px,color:#0B3327
    classDef ext fill:#EEF0F2,stroke:#6B7280,stroke-width:1px,stroke-dasharray:4 3,color:#1F2937
    class task core
    class schannel,log store
    class collector ext
```

*Figure 1. L4 Detail -- TLS check on a host.* Up: [README](../README.md).

## Install it

On one host, in an elevated Windows PowerShell, from the `tls` folder of the release zip:

```powershell
.\Install-HyperiTlsCheck.ps1
Get-WinEvent -LogName HyperI-Compliance -MaxEvents 6 | Format-List TimeCreated, Id, Message
```

It returns `Action` `Installed` and `LastResult` 0. The log then holds the first results. Where Windows hasn't finished the first run after a minute, as on a slow start, it warns and `LastResult` is empty. A second run returns `Unchanged`.

| Parameter | Does |
|---|---|
| `-TlsCheckProfile` | `cnsa2`, the default, or `cnsa2-strict` |
| `-TlsCheckProfilePath` | A profile of your own, in place of `-TlsCheckProfile` |
| `-IntervalMinutes` | How often it runs, 5 to 60. The default is 60 and the GPO always books that |
| `-Uninstall` | Removes everything but a log that has records |
| `-Purge` | With `-Uninstall`, removes the log and its records too |
| `-WhatIf` | Shows what it would do |

For a domain, create a GPO that runs the installer at startup:

```powershell
..\wef\New-HyperiWefGpo.ps1 -Profiles tls-check
```

`-TlsCheckProfile` picks the other built-in profile, and `-TlsCheckProfilePath` takes one of your own. The GPO, `HyperI TLS check`, is left unlinked. Link it to one OU at a time. Hosts install the check at their next restart. For an update, run the same command from the new release with `-UpdateLinked`. Name the TLS profile again, as a run without one goes back to `cnsa2`. Configuration Manager and Intune are in [Deploying](deploying.md#tls-check).

To remove it, unlink the GPO first, as a startup puts the check back. Then run `New-HyperiWefGpo.ps1 -RemoveFromHosts -Profiles tls-check` and link the GPO it makes. Each host removes the check at its next restart. On one host, run `.\Install-HyperiTlsCheck.ps1 -Uninstall` from the release's `tls` folder. The log stays, as it can hold the only copy of the results. The output's `Kept` says how many records there are. While the host still forwards, a collector gets the ones it hasn't had. Add `-Purge` to remove them too. Windows holds the account's user folder and a purged log's empty file until a restart. Run the uninstall again after one to delete them.

To see every result for a host, run `.\Invoke-HyperiTlsCheck.ps1 -Show` elevated from `C:\Program Files\HyperI\TlsCheck`. It prints the records and writes none. Add `-TlsCheckProfile cnsa2-strict` to try the other built-in profile, where the folder has no `profile.json`.

## What it reads

Each check covers what Windows' TLS library, Schannel, would use on this host:

| Check | Setting |
|---|---|
| `tls.versions` | TLS versions, for server and client |
| `tls.ciphers` | Cipher suites |
| `tls.groups` | Key exchange groups |
| `tls.signatures` | Signature algorithms |

A policy wins over a local setting, as it does in Schannel. An unset version takes the default Microsoft publishes for that Windows build. Where Microsoft hasn't published one, the result is unknown, unless another version already fails. `Enabled` set to 0 or `DisabledByDefault` set to 1 turns a version off, whatever the other says. An application that asks for the version by name can't use it either, as handshakes on Windows Server 2022 and 2025 show.

These are the settings an application gets when it sets none. It doesn't cover an application with its own TLS settings or library, such as Java or OpenSSL. It reads no certificates and makes no test connection. The older `SCHANNEL\Ciphers`, `Hashes` and `KeyExchangeAlgorithms` keys aren't read either: a cipher turned off there still shows. Microsoft's way is the cipher suite order, which is read.

## Profiles

`cnsa2` takes TLS 1.3 with `TLS_AES_256_GCM_SHA384`, and warns on P-384 until its end date. `cnsa2-strict` takes the post-quantum algorithms alone. Both are in [shared/compliance/profiles](../shared/compliance/profiles). A host with Windows' default settings fails `cnsa2`, because TLS 1.2 is on.

To fix a host, compare what `-Show` prints with the profile, then change the setting Microsoft's way: [versions](https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings), [cipher suites and group order](https://learn.microsoft.com/en-us/windows-server/security/tls/manage-tls), and the [groups each Windows version has](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later). Try it on one host first, as an application or peer that needs TLS 1.2 stops connecting. Then restart the host. The check's next run reports the change even before the restart. Until then a running program can keep its old TLS versions and Windows keeps the old cipher suite and group order.

A site's own profile is JSON. This one adds two things to `cnsa2`, each with an end date:

```json
{
  "schema": 1,
  "name": "site-servers",
  "version": "2027.1",
  "extends": "cnsa2",
  "versions": { "until": [{ "name": "TLSv1.2", "date": "2027-12-31" }] },
  "groups": { "until": [{ "name": "secp256r1", "date": "2027-06-30" }] }
}
```

New guidance is a changed profile: edit your own, or take the release that updates the built-in ones. A mistake in one stops the check and sends a summary with `status_code` `profile_error` that says what is wrong. The [profile rules](../shared/compliance/profile-rules.md) say what each list does, and [profile.schema.json](../shared/compliance/schema/profile.schema.json) has every key.

## What it sends

The log has three kinds of record:

| Record | Event ID | When |
|---|---|---|
| One result a check | 2003 | At start, daily and on a change |
| Summary, with the counts | 2003 | Every run |
| Product and its version | 6002 | At start and daily |

Between daily runs an unchanged host sends one event an hour. Each event is one JSON record of up to 7,000 bytes, in the Open Cybersecurity Schema Framework (OCSF) layout of [record.schema.json](../shared/compliance/schema/record.schema.json). `compliance.status_id` is the result: 1 pass, 2 a warning with an end date, 3 fail, 0 unknown and 99 not applicable. `report.interval_secs` tells the receiver how often to expect a summary. Alert after a few missed ones, as a host with the check removed sends no more records.

To collect the log, name `tls-check` in `-Profiles` on every run of `Install-HyperiWecServer.ps1`, beside the level the collector has. It adds a subscription of its own, `hyperi-wef-tls-check`, which hosts send to in batches of up to 2 hours. Allow for that in an alert on missed summaries. A host that joins it sends what the log already holds, up to 4 MB, because the first results are written before it can join. A host without the check's log joins too, logs [event 101](wef.md#checking-a-host) and sends nothing for it. A Linux collector takes the query from `wef/hyperi-wef-tls-check.xml`. A host without the log can't join there and logs event 102.

## What stops misuse

Only these accounts can change each part:

| Part | Written by |
|---|---|
| Script, lists, profile, task | Administrators |
| Last results, in `HKLM\SOFTWARE\HyperI\TlsCheck` | Administrators and the task's account |
| `HyperI-Compliance` log | Administrators and the task's account |

- The account is `NT SERVICE\HyperITlsCheck`. It has no password, isn't an administrator, and no other program runs as it. A disabled service of the same name holds it and never starts.
- Each run looks at the script, its lists, your `profile.json`, its task and every folder above them. Where another account could change one, it compares no settings, sends one summary with `status_code` `untrusted` and exits with 1. An unexpected error does the same with `error`.
- It opens no connection, pipe or port, starts no program and holds no secret. A value in a profile is compared, never run.
- The script can't vouch for itself: one that was replaced can say anything. The [Sysmon configs](sysmon.md) log a file added to or replaced in its folder, at medium and high one deleted from it, and a change to its results or to the registry keys of its log and service. They don't see events written to the log. A result's `report.checker_hash` is the script's hash, to compare with the release's, and the script rejects lists it wasn't built with.

One risk is accepted. Windows gives every service account the right to impersonate a client that connects to it (`SeImpersonatePrivilege`). Task Scheduler can take it from a task that runs as LOCAL SERVICE, and rejects the same setting for a service's virtual account with error 0x80041316. LOCAL SERVICE is shared with Windows' services, so it stays the worse choice. The script accepts no connections, so it has no client to impersonate. [SECURITY.md](../SECURITY.md#the-tls-check) lists what to report.

## Limits

- A group policy that sets "Log on as a service" without `NT SERVICE\ALL SERVICES` stops the task. An install that changes something then fails after a minute and names the right. Add that name to the policy.
- Where hyperi-agent's service is installed and not disabled, the check exits and sends nothing, because the agent reports the host.
- Windows may never start the task. `Get-ScheduledTaskInfo -TaskPath '\HyperI\' -TaskName TlsCheck` then still gives a `LastTaskResult` of 267011 two hours after the install. Such a host can't report it, so look for hosts that never sent a summary.
- On one Windows 11 26H2 evaluation host with nobody signed in, Windows queued the task and never started it. After a sign-in, Windows' own service account tasks there ran at their next trigger, the first ones over 5 minutes late. The check itself hasn't been run there after a sign-in. Windows 11 25H2 with a user signed in runs it.
- Our tests run on Windows Server 2022 and 2025 and Windows 11 25H2 (ARM64). A domain controller as the host is untested.
- Where execution policy is `AllSigned`, sign both scripts with your own certificate.
