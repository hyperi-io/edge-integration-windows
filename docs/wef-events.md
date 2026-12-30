# What hosts send

How to pick which events hosts forward, how soon they arrive and which noise they leave out. For the rollout see [Windows Event Forwarding](wef.md).

## Delivery and format

The event selection comes in three levels, as the Sysmon configs do: `wef/hyperi-wef-low.xml`, `-medium.xml` (the default) and `-high.xml`, each holding the one below. `-Level` picks one. It's a separate choice from Sysmon's level. Only medium and high forward Sysmon's log, so with `-Level low` its events stay on the host. The queries are hyperi-agent's, copied into `shared/rules/`, bar the TLS check's. `test/wef_build.py` holds that one and writes the level and overlay files.

`wef/hyperi-wef-attack.csv` lists the [MITRE ATT&CK](https://attack.mitre.org/) techniques of the forwarded events that suggest one, for a SIEM to look up by `channel`, `provider` and `event_id`. Windows forwards an event as it was written. A host can't add them. An empty `provider` matches any. One that ends in `*` matches by its start. Compare `provider` without regard to case. `shared/attack/attack.json` has each technique's name and tactics. Events that fit no single technique, such as process starts, successful logons, service tickets and directory access, have no row. Sysmon events aren't listed, as a technique depends on the rule that matched. It's in the event's `RuleName` where [labels are on](sysmon.md#attck-labels).

`Install-HyperiWecServer.ps1` splits the selection the way Microsoft advises for large estates ([performance article](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/configure-eventlog-forwarding-performance)). Queries marked `<!-- urgent -->` in `wef/` go in `hyperi-wef-urgent`, delivered every 5 minutes. The rest go in `hyperi-wef`, delivered every 2 hours. `-DeliveryMode MinLatency` puts everything in one subscription delivered within 30 seconds, as HyperCollector 2.x did, which suits a few hundred hosts. `-ContentFormat Events` sends events without their message text, at about 60% of the size: a registry change (4657) is 1.3 KB in place of 2.2 KB. When a level has no urgent queries, or none that aren't, the installer leaves that subscription out, because hosts can't create one with no queries.

## Noise filter

Where the shared rules call an event noise, hosts leave it out before they send. The filter is on from the first run. Each of those rules is a `Suppress` in `wef/` with `<!-- noise <id> -->` above it. `Test-HyperiWefSetup.ps1 -Stage Collector` lists the ones running and the version of the rules. [The rules' file](https://github.com/hyperi-io/edge-integration-windows/blob/main/shared/rules/noise/windows.json) says what each one hides and the share of events it saved on six hosts.

- `Install-HyperiWecServer.ps1 -NoiseFilterExcept <id>, <id>` has hosts send those rules' events again. The list replaces the last one. `@()` clears it.
- `-NoiseFilter Off` has them send all the noise. `-NoiseFilter On` turns the filter back on.

Each collector keeps both choices. A later run that doesn't name them changes neither. `-SubscriptionPath` neither reads nor changes them, so name both on that run. A `Suppress` with no such comment is part of its query and always applies.
