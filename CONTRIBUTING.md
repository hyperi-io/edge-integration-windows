# Contributing

Open a pull request against `main`. A `fix:` merge releases the next 2.x patch, and `docs:`, `test:` and `chore:` merges release nothing. CI runs the checks below, and both the Linux and the Windows jobs must pass.

## Context

### What this is

The Windows half of HyperI's endpoint audit for EdgeStream Hub: Sysmon configs and their installer, and Windows Event Forwarding set up by domain group policy. It ships no agent and no Sysmon binary. The agent is hyperi-io/hyperi-agent, and WEF goes to any Windows Event Collector: a Windows Server, set up by `wef/Install-HyperiWecServer.ps1`, or a Linux collector.

### Where things live

| Path | Holds |
|---|---|
| `sysmon/Install-HyperiSysmon.ps1` | The installer, `-Uninstall`, DNS tiers and overlays |
| `sysmon/hyperi-sysmon-*.xml`, `sysmon/dns/`, `sysmon/overlays/` | Generated configs. Never edit them by hand |
| `sysmon/modules/`, `sysmon/selection.csv`, `sysmon/ledger.csv`, `sysmon/sources.toml` | What the configs are built from, which module each level takes, and the decision on each Nextron and ACSC rule |
| `test/sysmon_build.py` | Renders the configs with the pinned sysmon-modular merge tool |
| `wef/` | Event selections, the audit policy CSV, and the collector, GPO, Linux collector identity, check and window scripts |
| `roles/hyperi_sysmon/`, `site.yml` | The Ansible role |
| `test/*.Tests.ps1` | Pester tests that run on a Windows runner |

### Commands that test a change

```console
cd test
uv run --locked python sysmon_build.py render
uv run --locked --group lint pytest -q
uv run --locked --group lint ruff check .
cd .. && uv run --project test --locked --group lint ansible-lint
```

`render` after any module or `selection.csv` change, or `test_reference_is_current` fails. The PowerShell side runs in CI: PSScriptAnalyzer and Pester, which install Sysmon, fire detections and read the events back. A public repo runs them on GitHub's windows-2025 and windows-2022. A private one uses the runner the `GH_RUNNER_WINDOWS` repo variable names, else windows-2025. The Pester tests tagged `Desktop` need a 1080-high desktop session, so an ssh run on a lab VM excludes that tag. They run when `sysmon/`, `wef/` or a `.ps1` changes. A dispatched run (`gh workflow run windows.yml --ref <branch>`) also runs the bench and photographs the setup window. The screens in `docs/images/manual/` come from `test/Save-WefManualScreens.ps1`, run in an interactive, elevated session on a domain controller that holds the GPOs. CI runners aren't domain-joined, so the lab runs it from a scheduled task.

### What tends to bite

| Don't | Do | Why |
|---|---|---|
| Add a Sysmon exclusion on an image name, `contains`, a parent or a command line | Anchor the image with `is` or `begin with` under an administrator-only folder | Malware picks its own names and folders, and the LOLBAS test fails anything else |
| Put a catch-all include anywhere but `CATCH_ALL` | Let it merge last | Sysmon tags an event with the first matching rule, so a catch-all merged first strips every ATT&CK tag |
| Read a script parameter only inside a function | Pass it in as a parameter | PSScriptAnalyzer reports it unused and CI fails |
| Cast a binary's `FileVersion` to `[version]` | Build it from `FileMajorPart` and the other numeric parts | Windows' own binaries append a build label, as built-in Sysmon does |
| Set registry key security through a GPO's Registry setting | Add only the audit entry | That setting replaces the whole descriptor, and Windows' defaults differ by build |
| Quote counts or versions the files hold | Link the file | They drift on the next change |

### Where this sits

| Repo | Relationship |
|---|---|
| hyperi-io/edge-integration-linux | The Linux sibling. Shares the README structure and the agents banner, whose hash a test checks in both |
| hyperi-io/edge-integration-macos | The macOS sibling, same banner and structure |
| hyperi-io/hyperi-agent | The agent for what WEF and Sysmon cannot reach. Reads the WEF selections in `wef/` |
| hyperi-io/edge-wef-wizard | The C# WEF wizard of DFE/XDR 2.1 that `wef/` ports to PowerShell |
| EdgeStream Hub | A Linux WEF collector once it takes WEF. No script here needs it |
| olafhartong/sysmon-modular, NextronSystems/sysmon-config, AustralianCyberSecurityCentre/windows_event_logging, LOLBAS-Project/LOLBAS | Pinned sources in `sysmon/sources.toml`. A new pin needs `selection.csv` and the ledger brought up to date |
