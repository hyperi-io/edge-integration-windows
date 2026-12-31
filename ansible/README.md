# hyperi.windows

Ansible roles for Windows event collection:

| Role | Sets up |
|---|---|
| `hyperi_windows` | Sysmon on each host, and the TLS check where its profiles name `tls-check` |
| `hyperi_wec_server` | The Windows event collector and its subscriptions |
| `hyperi_wef_gpo` | The group policies that set auditing and forwarding. It links none |

`ansible-playbook -i <inventory> hyperi.windows.fleet` runs all three, each on its own inventory group: `windows`, `windows_collectors` and `windows_gpo`. Sysmon needs `hyperi_windows_accept_eula: true`, which accepts Microsoft's licence terms. [Deploying](https://github.com/hyperi-io/edge-integration-windows/blob/main/docs/deploying.md#ansible) has an example inventory, the settings, and how to update or remove it.
