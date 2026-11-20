# edge-integration-windows

Windows endpoint audit for EdgeStream Hub: Sysmon on each host, and Windows Event Forwarding (WEF) set up by group policy.

[![CI](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml/badge.svg)](https://github.com/hyperi-io/edge-integration-windows/actions/workflows/ci.yml) [![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat)](LICENSE)

This is the Windows sibling of [edge-integration-linux](https://github.com/hyperi-io/edge-integration-linux). It is early. The WEF event selection and the audit policy are here. The Sysmon deployment and the group policy tooling are not written yet.

## What is here

| Path | Holds |
|---|---|
| `wef/hyperi-wef-subscription.xml` | The default WEF event selection. |
| `wef/hyperi-wef-subscription-basic.xml` | A smaller selection for where event volume has to come down. |
| `wef/hyperi-windows-audit-policy.csv` | The advanced audit policy, in the CSV format Group Policy imports. It turns on the Security events the selections forward. On domain controllers, DCSync requests (4662) are logged once the domain root also has an audit entry for replication rights. |

Both selections forward the whole `Microsoft-Windows-Sysmon/Operational` channel, so a host with Sysmon installed sends its Sysmon events with no change to the subscription.

EdgeStream Hub is HyperI's log receiver (https://hyperi-io.github.io/edgestream-hub/).

## Getting help

Open an issue at https://github.com/hyperi-io/edge-integration-windows/issues.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
