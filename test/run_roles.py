"""Install and remove with each Ansible role, twice over, on a Windows host."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).parent.parent
ABSENT = [
    "hyperi_sysmon_state=absent",
    "hyperi_tls_check_state=absent",
    "hyperi_wec_server_state=absent",
    "hyperi_wef_gpo_state=absent",
]
# Windows can't start a subscription for a domain's computers outside a domain.
NEEDS_DOMAIN = ("windows_collectors", "windows_gpo")


def inventory(given: argparse.Namespace, work: Path) -> str:
    """Return an inventory with one host in each group of site.yml it can test."""
    groups = re.findall(
        r"^  hosts: (\w+)$", (ROOT / "site.yml").read_text(encoding="utf-8"), re.M
    )
    if not given.domain:
        groups = [group for group in groups if group not in NEEDS_DOMAIN]
    lines = ["all:", "  children:"]
    lines += [f"    {group}: {{hosts: {{target: {{}}}}}}" for group in groups]
    lines += [
        "  vars:",
        f"    ansible_host: {given.host}",
        f"    ansible_port: {given.port}",
        f"    ansible_user: {given.user}",
        f"    ansible_ssh_private_key_file: {given.key}",
        "    ansible_connection: ssh",
        "    ansible_shell_type: cmd",
        "    ansible_ssh_common_args: >-",
        f"      -o UserKnownHostsFile={work}/known_hosts",
        "      -o StrictHostKeyChecking=accept-new",
        "    hyperi_sysmon_accept_eula: true",
        "    hyperi_wec_server_tls_check: true",
        "    hyperi_wef_gpo_collectors: [dc1.corp.example.com]",
        "    hyperi_wef_gpo_tls_check: true",
        "    hyperi_wef_gpo_domain_controller_readers: true",
    ]
    if given.domain:
        # A key gives a session no credentials of its own to reach the directory with.
        lines += [
            "    ansible_become: true",
            "    ansible_become_method: runas",
            f"    ansible_become_user: {given.user}",
            "    ansible_become_password: \"{{ lookup('env', 'VM_PASSWORD') }}\"",
        ]
    return "\n".join(lines) + "\n"


def changed_tasks(output: str) -> set[str]:
    """Return the names of the tasks that reported a change."""
    task = ""
    changed = set()
    for line in output.splitlines():
        if found := re.match(r"TASK \[(?:\w+ : )?(.+)\] \**$", line):
            task = found[1]
        elif re.match(r"changed: \[target\]", line):
            changed.add(task)
    return changed


def play(hosts: Path, *settings: str) -> set[str]:
    """Run site.yml and return the names of the tasks that changed something.

    Raises:
        SystemExit: If the play failed.
    """
    command = ["ansible-playbook", "-i", str(hosts), "site.yml", "-v"]
    for setting in settings:
        command += ["-e", setting]
    environment = os.environ | {"ANSIBLE_ROLES_PATH": "roles", "ANSIBLE_NOCOLOR": "1"}
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    sys.stdout.write(result.stdout)
    sys.stdout.flush()
    if result.returncode:
        raise SystemExit(f"ansible-playbook exited {result.returncode}")
    return changed_tasks(result.stdout)


def main() -> None:
    """Run the four plays and stop at the first that isn't what it should be."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--domain", action="store_true", help="it is in a domain")
    parser.add_argument("--user", required=True)
    parser.add_argument("--key", required=True)
    given = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        hosts = work / "hosts.yml"
        hosts.write_text(inventory(given, work), encoding="utf-8")
        installed = play(hosts)
        if not installed:
            raise SystemExit("The first run changed nothing")
        if again := play(hosts):
            raise SystemExit(f"The second run changed {sorted(again)}")
        play(hosts, *ABSENT)
        if left := play(hosts, *ABSENT):
            raise SystemExit(f"The second removal changed {sorted(left)}")


if __name__ == "__main__":
    main()
