# Contributing

This guide covers this repository, which is licensed Apache-2.0 as its LICENSE file says.

Open a pull request against `main`. A `fix:` merge releases the next 2.x patch, and `docs:`, `test:` and `chore:` merges release nothing. CI runs the checks below, and both the Linux and the Windows jobs must pass.

## Issues

- Pick the form that fits: bug report, feature request or task. A maintainer triages it, so leave labels alone.
- Search open and closed issues first. Add to an existing one rather than opening a duplicate.
- Security problems never go in a public issue. Follow the [security policy](https://github.com/hyperi-io/.github/blob/main/.github/SECURITY.md).

## Pull requests

1. Open or find the issue first. One issue, one pull request. No drive-by changes alongside it.
2. Fork and branch from `main`. Members of the organisation branch in the repository itself.
3. Name the issue it fixes, as in `Fixes #NNN`.
4. Title it as a Conventional Commit, such as `fix: handle an empty config file`. A squash merge uses the title as the commit subject.
5. The type sets the release. `fix:` ships a patch and `feat:` a minor, and most changes are `fix:`. Leave versions, tags and the changelog alone, because CI writes them.
6. Don't add a dependency unless the issue asked for one.
7. Run the repository's own checks before you push. Repositories with a `.hyperi-ci.yaml` use `hyperi-ci check`. Read the workflow files too, as some repos add their own steps.

In repositories that use hyperi-ci, pull requests from forks skip CI and every check reads as passed. A maintainer runs the full checks before merging.

## Tests

Change the fewest tests that prove the fix, in this order.

1. Run the existing tests and find the one that should have caught it.
2. Amend that test, or add a case to its table.
3. Write a new test only when nothing existing covers the behaviour.

Test the failure cases, not only the happy path: bad input, empty input, the boundary. Test data is made up or scrubbed. No real hostnames, addresses, tokens, customer names or log lines.

## Using AI tools

You can use AI tools here. Most of us do. But a person opens the issue or pull request, and that person answers for every line of it. So leave AI attribution out: no co-author trailer and no tool named in the change. An agent never files, comments or pushes on its own.

Agents get the cause wrong far more often than they get the code wrong. They see a symptom, find something nearby that looks guilty, and fix that. So whether you are a person or an agent, the rules below are the same.

**Reproduce a bug first.** Run it on the latest release or `main`, and write down the version or commit you ran. If you can't reproduce it, say so.

**Write the root cause out step by step.** From the input to the wrong output, one step a line, each pointing at a file and line or a command you ran. "Probably a race in X" is a guess, not a cause.

**Keep facts and guesses apart.** Facts are things you ran or read, with the output. Guesses are labelled as guesses, with how confident you are and what result would prove them wrong.

**Review your own change before anyone else sees it.** Assume it is wrong. Re-read the diff and every caller of every function you changed, then run the checks again. With an agent, start a fresh session for this, so it isn't marking its own homework.

**Don't push straight away.** Open the pull request only once the cause is written out, the checks pass and the review is done. A draft pull request is fine for asking a question.

Pull requests that skip these get closed without review. Not personal. Reviewer time is the scarce part.

## Licence

Your contribution is licensed under this repository's LICENSE, the same terms everyone receives it under. Section D.6 of GitHub's Terms of Service says so for any licence, and section 5 of the Apache License 2.0 says it again for an Apache repository. There is no sign-off and no contributor agreement to sign.

## Context

### What this is

The Windows half of HyperI's endpoint audit for EdgeStream Hub: Sysmon configs and their installer, Windows Event Forwarding set up by domain group policy, and an optional hourly check of the host's TLS settings. It ships no agent and no Sysmon binary. The agent is hyperi-io/hyperi-agent, and WEF goes to any Windows Event Collector: a Windows Server, set up by `wef/Install-HyperiWecServer.ps1`, or a Linux collector.

### Where things live

| Path | Holds |
|---|---|
| `sysmon/Install-HyperiSysmon.ps1` | The installer, `-Uninstall` and how overlays join a level |
| `sysmon/hyperi-sysmon-*.xml`, `sysmon/overlays/`, `*/hyperi-profiles.json` | Generated. Never edit them by hand |
| `sysmon/modules/`, `sysmon/selection.csv`, `sysmon/ledger.csv`, `sysmon/corrections.yaml`, `sysmon/attack.csv`, `sysmon/overlays.yaml`, `sysmon/narrowed.yaml`, `sysmon/sources.yaml` | What the configs are built from, which module each level and overlay takes, what a level leaves out, the decision on each Nextron and ACSC rule, the changes to sysmon-modular rules, the ATT&CK technique of each rule whose module gives none, and the pins |
| `test/sysmon_build.py` | Renders the configs with the pinned sysmon-modular merge tool |
| `test/sysmon_fire.py`, `test/Invoke-SysmonRule.ps1`, `test/Fire.cs` | Cause the event each Sysmon rule is for, on a Windows runner |
| `test/triggers.json`, `test/Triggers.Tests.ps1` | A real command for each Sysmon rule goal at `low`, and the suite that runs it and hyperi-agent's own for each event query, in `shared/tests/triggers/windows.json`. `test/test_triggers.py` says why a goal has none |
| `wef/` | Event selections, the audit policy CSV, and the collector, GPO, Linux collector identity, check and window scripts |
| `tls/` | The TLS check, one script that reads, compares and reports, and its installer |
| `shared/` | Event rules, MITRE ATT&CK's techniques and the TLS profiles, copied from the hyperi-agent release or commit that `shared/pin.json` names. Never edit them here |
| `scripts/regenerate-shared.sh` | Writes the WEF files, the Sysmon configs and the TLS check's hash from `shared/` |
| `ansible/` | The `hyperi.windows` collection. `test/collection_build.py` builds it |
| `test/domain/` | Active Directory tests in VMs on a GitHub runner |
| `test/*.Tests.ps1` | Pester tests that run on a Windows runner |

### Commands that test a change

```console
cd test
uv run --locked python sysmon_build.py render
uv run --locked --group lint pytest -q
uv run --locked --group lint ruff check .
cd ..
export ANSIBLE_COLLECTIONS_PATH="$(mktemp -d)"
uv run --project test --locked --group lint ansible-galaxy collection install -r collections/requirements.yml -p "$ANSIBLE_COLLECTIONS_PATH"
uv run --project test --locked --group lint python test/collection_build.py --folder "$ANSIBLE_COLLECTIONS_PATH/ansible_collections/hyperi/windows"
uv run --project test --locked --group lint ansible-lint --offline
```

`render` after a change to anything in `sysmon/` the configs are built from, or `test_configs_are_current` fails. After a change in `shared/`, run `scripts/regenerate-shared.sh`. Where `shared/rules/workflow/shared-files.yml` changed, copy it into `.github/workflows/` too.

An event query and its technique label are in hyperi-agent's `rules/`. Take its commit with `uv run shared/scripts/shared_files.py update shared/pin.json --commit <sha> --report <file>`, then run `scripts/regenerate-shared.sh`. The TLS check's own query is in `test/wef_build.py`.

The PowerShell side runs in CI: PSScriptAnalyzer and Pester, which install Sysmon, fire detections and read the events back. A public repo runs them on GitHub's windows-2025, windows-2022 and windows-11-arm. The WEF tests don't run on ARM64. A private one uses the `windows-x64` runner in the `HYPERCI_RUNNERS` variable. The Pester tests tagged `Desktop` need a 1080-high desktop session, so an ssh run on a lab VM excludes that tag.

A change to `sysmon/` also starts `sysmon-rules.yml`, which causes an event for every rule of every level. The PowerShell tests run when `sysmon/`, `wef/`, `tls/` or one of their scripts in `test/` changes. `test/Tls.Tests.ps1` runs from its own workflow when it, `tls/` or `shared/compliance/` changes: every shared case but those for a site's own checks, the installer, and the booked task on a real host. A dispatched run (`gh workflow run windows.yml --ref <branch>`) also runs the bench and photographs the setup window.

A change to `ansible/` or a script it runs starts `ansible.yml`, which installs, installs again and removes with the hosts' role on Windows Server 2022 and 2025. `domain.yml` makes a domain of Windows VMs, does the same with every role, checks that events reach a Windows collector and dfe-receiver, and takes everything off again. It runs each night and when dispatched, never on a pull request, as a VM under nested KVM sometimes freezes. Dispatch it on your branch after a change to the collector's or the group policies' role.

The screens in `docs/images/manual/` come from `test/Save-WefManualScreens.ps1`, run in an interactive, elevated session on a domain controller that holds the GPOs. CI runners aren't domain-joined, so the lab runs it from a scheduled task.

### What tends to bite

| Don't | Do | Why |
|---|---|---|
| Add a Sysmon exclusion on an image name, `contains`, a parent or a command line | Anchor the image with `is` or `begin with` under an administrator-only folder | Malware picks its own names and folders, and the LOLBAS test fails anything else |
| Put a catch-all include anywhere but `CATCH_ALL` | Let it merge last | Sysmon names an event after the first rule that matches. A catch-all merged earlier hides the ATT&CK label of each narrower rule after it |
| Write a registry rule on `HKLM\SOFTWARE\Classes` | Write `HKCR` and `Classes` | Sysmon never writes the long name, so [the rule never logs](docs/sysmon-design-notes.md#names-as-sysmon-writes-them) |
| Rename a Sysmon module file | Keep the name | It is in the rule's name and sites search on it |
| Edit a file in `wef/` that `test/wef_build.py` writes | Change its rule in hyperi-agent, then take that commit | The next build would undo it |
| Take a new query and stop there | Check `wef/hyperi-windows-audit-policy.csv` turns on the subcategory `shared/rules/windows-audit.json` gives each Security event it selects | Windows never writes an audited event our policy leaves off |
| Read a script parameter only inside a function | Pass it in as a parameter | PSScriptAnalyzer reports it unused and CI fails |
| Cast a binary's `FileVersion` to `[version]` | Build it from `FileMajorPart` and the other numeric parts | Windows' own binaries append a build label, as built-in Sysmon does |
| Set registry key security through a GPO's Registry setting | Add only the audit entry | That setting replaces the whole descriptor, and Windows' defaults differ by build |
| Take new TLS lists and stop there | Run `scripts/regenerate-shared.sh`, which writes their hash into the check | The check rejects lists other than the ones it was built with and sends `untrusted` |
| Give the TLS check a pipe, a COM server, a socket or a child process | Read the registry and files it trusts | Its account can impersonate a client that connects, see [SECURITY.md](SECURITY.md#the-tls-check) |
| Quote counts or versions the files hold | Link the file | They drift on the next change |

### Where this sits

| Repo | Relationship |
|---|---|
| hyperi-io/edge-integration-linux | The Linux sibling. Shares the README structure and the agents banner, whose hash a test checks in both |
| hyperi-io/edge-integration-macos | The macOS sibling, same banner and structure |
| hyperi-io/hyperi-agent | The agent for what WEF and Sysmon can't reach. Owns the rules in `shared/` |
| hyperi-io/edge-wef-wizard | The C# WEF wizard of DFE/XDR 2.1 that `wef/` ports to PowerShell |
| EdgeStream Hub | A Linux WEF collector once it takes WEF. No script here needs it |
| olafhartong/sysmon-modular, NextronSystems/sysmon-config, AustralianCyberSecurityCentre/windows_event_logging, LOLBAS-Project/LOLBAS | Pinned sources in `sysmon/sources.yaml`. A new pin of a config source needs `selection.csv`, the ledger, `corrections.yaml` and `attack.csv` brought up to date |
