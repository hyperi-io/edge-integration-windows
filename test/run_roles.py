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
]
# With no domain, subscriptions stay inactive and each run starts them again.
RETRIED = "Set up, update or remove the collector's subscriptions"


def inventory(host: str, user: str, key: str, work: Path) -> str:
    """Return an inventory that puts one host in every group of site.yml."""
    groups = re.findall(
        r"^  hosts: (\w+)$", (ROOT / "site.yml").read_text(encoding="utf-8"), re.M
    )
    lines = ["all:", "  children:"]
    lines += [f"    {group}: {{hosts: {{target: {{}}}}}}" for group in groups]
    lines += [
        "  vars:",
        f"    ansible_host: {host}",
        f"    ansible_user: {user}",
        f"    ansible_ssh_private_key_file: {key}",
        "    ansible_connection: ssh",
        "    ansible_shell_type: powershell",
        "    ansible_ssh_common_args: >-",
        f"      -o UserKnownHostsFile={work}/known_hosts",
        "      -o StrictHostKeyChecking=accept-new",
        "    hyperi_sysmon_accept_eula: true",
        "    hyperi_wec_server_tls_check: true",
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
    parser.add_argument("--user", required=True)
    parser.add_argument("--key", required=True)
    given = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        hosts = work / "hosts.yml"
        hosts.write_text(
            inventory(given.host, given.user, given.key, work), encoding="utf-8"
        )
        installed = play(hosts)
        if len(installed) < 3:
            raise SystemExit(f"The first run changed only {sorted(installed)}")
        again = play(hosts) - {RETRIED}
        if again:
            raise SystemExit(f"The second run changed {sorted(again)}")
        play(hosts, *ABSENT)
        if left := play(hosts, *ABSENT):
            raise SystemExit(f"The second removal changed {sorted(left)}")


if __name__ == "__main__":
    main()
