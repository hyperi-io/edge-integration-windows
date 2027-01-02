"""Install and remove with the Ansible collection, twice over, on a Windows host.

The host has to end up as it was before the first install.
"""

import argparse
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

import collection_build

ROOT = Path(__file__).parent.parent
STATES = ("hyperi_windows_state", "hyperi_wec_server_state", "hyperi_wef_gpo_state")
ABSENT = [f"{name}=absent" for name in STATES]
SYSMON_TASK = "Install, update or uninstall Sysmon"
TLS_TASK = "Install, update or uninstall the TLS check"
DOMAIN_TASKS = {
    "Set up, update or remove the subscriptions",
    "Make, update or delete the group policies",
}
# What an install copies to the host first. A removal reports no change for them.
COPIES = {
    "Copy the Sysmon installer and its rules",
    "Copy Sysmon",
    "Copy the TLS check and its lists",
}
DOMAIN_COPIES = {
    "Copy the installer and its event lists",
    "Copy the scripts and what they put in the group policies",
    "Copy the script that reads an AD group",
    # A removal leaves the group's members.
    "Compare or fill each AD group",
}
# What the inventory below asks of Sysmon.
SYSMON = {
    r"value HKEY_LOCAL_MACHINE\SOFTWARE\HyperI\Sysmon Profiles=low,web",
    r"value HKEY_LOCAL_MACHINE\SOFTWARE\HyperI\Sysmon AttackLabels=true",
}
# Windows holds the TLS check's empty log file and its account's folder until a restart.
HELD = {
    r"file C:\Windows\ServiceProfiles\HyperITlsCheck",
    r"file C:\Windows\System32\winevt\Logs\HyperI-Compliance.evtx",
}


def inventory(given: argparse.Namespace, work: Path) -> str:
    """Return an inventory with one host in each group it can test."""
    groups = ["windows", "webservers"]
    if given.domain:
        # Windows can't start a subscription for a domain's computers outside a domain.
        groups += ["windows_collectors", "windows_gpo"]
    # An AD group takes the host by its computer name.
    name = "dc1" if given.domain else "target"
    lines = ["all:", "  children:"]
    lines += [f"    {group}: {{hosts: {{{name}: {{}}}}}}" for group in groups]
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
        "    hyperi_profiles_all: [low, tls-check]",
        "    hyperi_profiles_webservers: [web]",
        "    hyperi_windows_accept_eula: true",
        "    hyperi_attack_labels: true",
        "    hyperi_ad_groups: {webservers: CORP\\HyperI web}",
        "    hyperi_wef_gpo_fill_ad_groups: true",
        "    hyperi_wef_gpo_collectors: [dc1.corp.example.com]",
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
        if found := re.match(r"TASK \[(?:[\w.]+ : )?(.+)\] \**$", line):
            task = found[1]
        elif re.match(r"changed: \[\w+\]", line):
            changed.add(task)
    return changed


def play(hosts: Path, *arguments: str) -> set[str]:
    """Run the fleet play and return the names of the tasks that changed something.

    Raises:
        SystemExit: If the play failed.
    """
    command = ["ansible-playbook", "-i", str(hosts), "hyperi.windows.fleet", "-v"]
    paths = [str(hosts.parent), str(Path.home() / ".ansible" / "collections")]
    environment = os.environ | {
        "ANSIBLE_COLLECTIONS_PATH": os.pathsep.join(paths),
        "ANSIBLE_NOCOLOR": "1",
        # The one whose lines changed_tasks reads.
        "ANSIBLE_STDOUT_CALLBACK": "default",
    }
    lines = []
    with subprocess.Popen(
        [*command, *arguments],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
    ) as running:
        # Shown as it comes, so a job that times out says where.
        for line in running.stdout or ():
            print(line, end="", flush=True)
            lines.append(line)
    if running.returncode:
        raise SystemExit(f"ansible-playbook exited {running.returncode}")
    return changed_tasks("".join(lines))


def state(given: argparse.Namespace, work: Path) -> set[str]:
    """Return what the installers can change on the host, one line each."""
    script = ROOT / "test" / "Get-HostState.ps1"
    host = f"{given.user}@{given.host}"
    options = [
        *("-i", given.key, "-o", f"Port={given.port}", "-o", "BatchMode=yes"),
        *("-o", "StrictHostKeyChecking=accept-new"),
        *("-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=8"),
        *("-o", f"UserKnownHostsFile={work}/known_hosts"),
    ]
    # PowerShell 5.1 can wait for ever on a script over 4096 bytes from ssh's stdin.
    run_on_host(["scp", "-q", *options, str(script), f"{host}:{script.name}"])
    shell = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass"]
    said = run_on_host(["ssh", *options, host, *shell, "-File", script.name])
    if not said:
        raise SystemExit("The host's state is empty")
    return set(said.splitlines())


def run_on_host(command: list[str]) -> str:
    """Return what an ssh or scp command prints.

    Raises:
        SystemExit: If it failed or took over 5 minutes.
    """
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        # Bytes here, whatever the encoding asked for.
        said = (error.stdout or b"").decode("utf-8", "replace").splitlines()
        last = said[-1] if said else "nothing"
        raise SystemExit(f"{command[0]} took 5 minutes. Last: {last}") from error
    if result.returncode:
        raise SystemExit(f"{command[0]} exited {result.returncode}: {result.stderr}")
    return result.stdout


def records_kept(after: set[str]) -> bool:
    """Return whether the TLS check's log has records."""
    return any(re.match(r"records HyperI-Compliance [1-9]", line) for line in after)


def wait_for_records(given: argparse.Namespace, work: Path) -> bool:
    """Return whether the TLS check's first run wrote its records within 5 minutes."""
    end = time.monotonic() + 300
    while not (kept := records_kept(state(given, work))) and time.monotonic() < end:
        time.sleep(10)
    return kept


def left_behind(before: set[str], after: set[str]) -> set[str]:
    """Return the lines a removal left, without the logs Windows adds by itself."""
    log = re.compile(r"log (.+?) (?:True|False) ")
    there = {found[1] for line in before if (found := log.match(line))}
    return {
        line
        for line in after - before
        if not (found := log.match(line))
        or found[1] in there
        or re.search("HyperI|Sysmon", line)
    }


def main() -> None:
    """Run the plays until one fails, then name those that changed the wrong tasks."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--domain", action="store_true", help="it is in a domain")
    parser.add_argument("--user", required=True)
    parser.add_argument("--key", required=True)
    given = parser.parse_args()
    absent = [part for name in ABSENT for part in ("-e", name)]
    purge = ["-e", "hyperi_windows_purge=true"]
    profile = {"schema": 1, "name": "ours", "version": "1", "extends": "cnsa2"}
    ours = ["-e", json.dumps({"hyperi_tls_check_profile": profile})]
    removal = {SYSMON_TASK, TLS_TASK} | (DOMAIN_TASKS if given.domain else set())
    install = removal | COPIES | (DOMAIN_COPIES if given.domain else set())
    own = {"Copy your own TLS profile", TLS_TASK}
    # Each run, and every task that has to report a change in it.
    runs = [
        ("preview of an install", install, ["--check"]),
        ("install", install, []),
        ("second install", set(), []),
        ("preview of a second install", set(), ["--check"]),
        ("preview of your own TLS profile", own, [*ours, "--check"]),
        ("your own TLS profile", own, ours),
        ("preview of a removal", removal, [*absent, "--check"]),
        ("removal", removal, absent),
        ("second removal", set(), absent),
        ("preview of a second removal", set(), [*absent, "--check"]),
        ("preview of a purge", {TLS_TASK}, [*absent, *purge, "--check"]),
        ("purge", {TLS_TASK}, [*absent, *purge]),
    ]
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        collection = work / "ansible_collections" / "hyperi" / "windows"
        collection_build.lay_out(ROOT, collection)
        hosts = work / "hosts.yml"
        hosts.write_text(inventory(given, work), encoding="utf-8")
        before = state(given, work)
        wrong = []
        for name, changes, arguments in runs:
            print(f"=== {name}", flush=True)
            changed = play(hosts, *arguments)
            if extra := changed - changes:
                wrong.append(f"The {name} also changed: {sorted(extra)}")
            if lacks := changes - changed:
                wrong.append(f"The {name} didn't change: {sorted(lacks)}")
            if name == "install":
                if not wait_for_records(given, work):
                    wrong.append("The TLS check wrote no record")
                if lacks := SYSMON - state(given, work):
                    wrong.append(f"The host has no line {sorted(lacks)}")
            if name == "removal" and not records_kept(state(given, work)):
                wrong.append("The removal took the TLS check's records")
        after = state(given, work) - HELD
        left, gone = left_behind(before, after), before - after - HELD
        if left or gone:
            lines = [f"+ {line}" for line in sorted(left)]
            lines += [f"- {line}" for line in sorted(gone)]
            wrong.append("\n".join(["The removal left the host changed:", *lines]))
        if wrong:
            raise SystemExit("\n".join(wrong))
        print(f"The host is as it was, by {len(before)} lines of its state")


if __name__ == "__main__":
    main()
