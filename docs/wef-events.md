# What hosts send

How to pick which events hosts forward, how soon they arrive and which noise they leave out. For the rollout see [Windows Event Forwarding](wef.md).

## Delivery and format

The event selection comes in three levels, as the Sysmon configs do: `wef/hyperi-wef-low.xml`, `-medium.xml` (the default) and `-high.xml`, each holding the one below. `-Profiles` picks one, and `-ProfileGroups` adds what [each kind of server](wef-servers.md) sends. Each level forwards every event Sysmon logs, so the host's Sysmon config decides how many there are. The queries are hyperi-agent's, copied into `shared/rules/`, bar the TLS check's. `test/wef_build.py` holds that one and writes the files.

`wef/hyperi-wef-attack.csv` lists the [MITRE ATT&CK](https://attack.mitre.org/) techniques of the forwarded events that suggest one, for a SIEM to look up by `channel`, `provider` and `event_id`. Windows forwards an event as it was written. A host can't add them. An empty `provider` matches any. One that ends in `*` matches by its start. Compare `provider` without regard to case. `shared/attack/attack.json` has each technique's name and tactics. Events that fit no single technique, such as process starts, successful logons, service tickets and directory access, have no row. Sysmon events aren't listed, as a technique depends on the rule that matched. It's in the event's `RuleName` where [labels are on](sysmon.md#attck-labels).

`Install-HyperiWecServer.ps1` splits the selection the way Microsoft advises for large estates ([performance article](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/configure-eventlog-forwarding-performance)). Queries marked `<!-- urgent -->` in `wef/` go in `hyperi-wef-urgent`, which a host sends in batches of up to 5 minutes. The rest go in `hyperi-wef`, in batches of up to 2 hours. A server's own events go in a pair named after its profile, such as `hyperi-wef-iis-urgent` and `hyperi-wef-iis`, or in one of the two.

`-DeliveryMode MinLatency` drops the split and sends everything in batches of up to 30 seconds, as HyperCollector 2.x did. It suits a few hundred hosts. `-ContentFormat Events` sends events without their message text. A registry change (4657) we measured went from 2.2 KB to 1.3 KB. When a level has no urgent queries, or none that aren't, the installer leaves that subscription out, because hosts can't create one with no queries.

## Noise filter

Where the shared rules call an event noise, hosts leave it out before they send. The filter is on from the first run. Each of those rules is a `Suppress` in `wef/` with `<!-- noise <id> -->` above it. `Test-HyperiWefSetup.ps1 -Stage Collector` lists the ones running and the version of the rules. [The rules' file](https://github.com/hyperi-io/edge-integration-windows/blob/main/shared/rules/noise/windows.json) says what each one hides and the share of events it saved on six hosts.

- `Install-HyperiWecServer.ps1 -NoiseFilterExcept <id>, <id>` has hosts send those rules' events.
- `-NoiseFilter false` has them send all the noise.

Give them on every run, as a run without them turns the whole filter on. A `Suppress` with no such comment is part of its query and always applies.
