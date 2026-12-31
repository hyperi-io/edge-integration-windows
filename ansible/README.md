# hyperi.windows

Three Ansible roles for Windows event collection:

| Role | What it sets up |
|---|---|
| `hyperi_windows` | Sysmon and the hourly TLS check on each host |
| `hyperi_wec_server` | The Windows event collector and its subscriptions |
| `hyperi_wef_gpo` | The group policies that have hosts send, unlinked |

`ansible-playbook hyperi.windows.fleet` runs all three. The settings, an example inventory and how to update or remove are in [Deploying to a fleet](https://github.com/hyperi-io/edge-integration-windows/blob/main/docs/deploying.md).
