"""Tests for the Ansible roles' settings and the profiles each host gets."""

import base64
import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
import yaml

import collection_build
import run_roles

ROOT = Path(__file__).parent.parent
ROLES = ROOT / "ansible" / "roles"
NAMES = sorted(path.name for path in ROLES.iterdir())
SHARED = ROOT / "shared" / "ansible" / "shared"
CASES = json.loads((SHARED / "cases.json").read_text(encoding="utf-8"))["cases"]
LIST = ROOT / "shared" / "rules" / "settings.json"
SETTINGS = json.loads(LIST.read_text(encoding="utf-8"))["settings"]
# Each ansible-core release, and a Python its control node runs on.
CORES = {"2.16.20": "3.12", "2.22.1": "3.14"}
LISTS = ("profiles", "leave_out", "taken_off", "skipped", "replaced")
ALL = {"hyperi_windows_accept_eula": True, "hyperi_wef_gpo_collectors": ["wec1"]}


def case(name: str, role: str, **parts: Any) -> dict[str, Any]:
    """Return a case of this repo's own, in the shared ones' form."""
    return {"name": name, "role": role, "os": "windows", **parts}


WEC = "hyperi_wec_server"
GPO = "hyperi_wef_gpo"
WEC_PATH = ":5985/wsman/SubscriptionManager/WEC,Refresh=60"
# What a role works out beyond its profiles, and the variable that holds it.
ALSO = {
    "hyperi_windows": ("tls_check", "hyperi_windows_tls_check_on"),
    WEC: ("ad_groups", "hyperi_wec_server_pairs"),
    GPO: (
        "policies",
        "{'managers': hyperi_wef_gpo_managers, 'short': hyperi_wef_gpo_short}",
    ),
}
OWN = [
    case(
        "no licence",
        "hyperi_windows",
        host={"hyperi_windows_accept_eula": False},
        error="set hyperi_windows_accept_eula to true",
    ),
    case(
        "no licence and no Sysmon",
        "hyperi_windows",
        host={"hyperi_windows_accept_eula": False, "hyperi_windows_sysmon": False},
        profiles=["medium"],
    ),
    case(
        "nothing to check on a host to remove",
        "hyperi_windows",
        host={"hyperi_windows_state": "absent", "hyperi_windows_accept_eula": False},
    ),
    case(
        "a TLS check every 61 minutes",
        "hyperi_windows",
        host={"hyperi_windows_tls_check_minutes": 61},
        error="hyperi_windows_tls_check_minutes is 5 to 60",
    ),
    case(
        "a TLS check every four minutes",
        "hyperi_windows",
        host={"hyperi_windows_tls_check_minutes": 4},
        error="hyperi_windows_tls_check_minutes is 5 to 60",
    ),
    case(
        "a TLS check every five minutes",
        "hyperi_windows",
        host={"hyperi_windows_tls_check_minutes": 5},
        profiles=["medium"],
    ),
    case(
        "a TLS check every hour",
        "hyperi_windows",
        host={"hyperi_windows_tls_check_minutes": 60},
        own=["low", "tls-check"],
        profiles=["low", "tls-check"],
        tls_check=True,
    ),
    case(
        "a profile nobody made on a host to remove",
        "hyperi_windows",
        host={"hyperi_windows_state": "absent"},
        own=["isi"],
    ),
    case(
        "a TLS check that hyperi-agent reports",
        "hyperi_windows",
        host={"hyperi_forward": False},
        own=["low", "tls-check"],
        tls_check=False,
    ),
    case(
        "a TLS profile nobody made",
        "hyperi_windows",
        host={"hyperi_tls_check_profile": "cnsa3"},
        error="hyperi_tls_check_profile is cnsa2, cnsa2-strict",
    ),
    case(
        "an empty TLS profile",
        "hyperi_windows",
        host={"hyperi_tls_check_profile": {}},
        error="hyperi_tls_check_profile is cnsa2, cnsa2-strict",
    ),
    case(
        "a TLS profile of the site's own with no version",
        "hyperi_windows",
        host={"hyperi_tls_check_profile": {"schema": 1, "name": "ours"}},
        error="a mapping of your own with schema, name and version",
    ),
    case(
        "the same for a group policy",
        GPO,
        host={"hyperi_tls_check_profile": {"schema": 1, "name": "ours"}},
        error="a mapping of your own with schema, name and version",
    ),
    case(
        "a collector takes what every host has, not its own groups' lists",
        WEC,
        groups={
            "all": {"hyperi_profiles_all": ["low", "tls-check"]},
            "tier0": {"hyperi_profiles_tier0": ["high"]},
        },
        profiles=["low", "tls-check"],
        replaced=["high"],
    ),
    case("a collector with nothing set", WEC, profiles=["medium"]),
    case(
        "a collector with a list of its own",
        WEC,
        groups={"all": {"hyperi_profiles_all": ["low"]}},
        host={"hyperi_wec_server_profiles": ["high", "tls-check"]},
        profiles=["high", "tls-check"],
    ),
    *(
        case(
            f"a log of {size} GB",
            WEC,
            host={"hyperi_wec_server_log_size_gb": size},
            **outcome,
        )
        for size, outcome in (
            (0, {"error": "hyperi_wec_server_log_size_gb is 1 to 1024"}),
            (1, {"profiles": ["medium"]}),
            (1024, {"profiles": ["medium"]}),
            (1025, {"error": "hyperi_wec_server_log_size_gb is 1 to 1024"}),
        )
    ),
    case(
        "an AD group for an inventory group",
        WEC,
        groups={"web-servers": {"hyperi_profiles_web_servers": ["web", "high"]}},
        host={
            "hyperi_ad_groups": {"web-servers": r"CORP\Web servers"},
            "hyperi_wec_server_profile_groups": {
                "no-sysmon": [r"CORP\Kiosks", r"CORP\Tills"]
            },
        },
        profiles=["medium"],
        ad_groups=[
            r"no-sysmon=CORP\Kiosks",
            r"no-sysmon=CORP\Tills",
            r"web=CORP\Web servers",
            r"high=CORP\Web servers",
        ],
    ),
    case(
        "an AD group for no inventory group",
        WEC,
        host={"hyperi_ad_groups": {"webservers": r"CORP\Web servers"}},
        error=(
            "names webservers, which needs a Windows host"
            " and one hyperi_profiles_webservers"
        ),
    ),
    case(
        "an inventory group with one host that has no list",
        WEC,
        groups={"web": {}},
        host={"hyperi_ad_groups": {"web": r"CORP\Web"}},
        error="names web, which needs a Windows host and one hyperi_profiles_web",
    ),
    *(
        case(
            f"an inventory group with {name}",
            WEC,
            groups={"web": {}},
            host={
                "hyperi_ad_groups": {"web": r"CORP\Web"},
                "hyperi_profiles_web": ["low", "iis"],
            },
            beside=beside,
            beside_in=within,
            **outcome,
        )
        for name, beside, within, outcome in (
            (
                "a host of another OS and no list",
                {},
                ["web"],
                {"ad_groups": [r"low=CORP\Web", r"iis=CORP\Web"]},
            ),
            (
                "one list in two orders",
                {"hyperi_profiles_web": ["iis", "low"]},
                ["web", "windows"],
                {"profiles": ["medium"]},
            ),
            (
                "a list on one host of two",
                {},
                ["web", "windows"],
                {"error": "for all of them"},
            ),
            (
                "an empty list on one host of two",
                {"hyperi_profiles_web": []},
                ["web", "windows"],
                {"error": "for all of them"},
            ),
        )
    ),
    *(
        case(
            f"one AD group as {one} and {other} for {role}",
            role,
            groups={
                "web": {"hyperi_profiles_web": ["iis"]},
                "shop": {"hyperi_profiles_shop": ["iis"]},
            },
            host={"hyperi_ad_groups": {"web": one, "shop": other}},
            **outcome,
        )
        for role in (WEC, GPO)
        for one, other, outcome in (
            ("Web", r"CORP\Web", {"error": "one AD group under two names"}),
            (r"CORP\Web", r"corp\web", {"error": "one AD group under two names"}),
            (r"EU\Web", r"CORP\Web", {"profiles": ["medium"]}),
            ("S-1-5-21-1-2-3-1104", r"CORP\Web", {"error": "by name and by SID"}),
            (r"CORP\S-1-5-21-1-2-3-4", r"CORP\Web", {"error": "by name and by SID"}),
            ("S-1-Web", r"CORP\Web", {"profiles": ["medium"]}),
            ("S-1-5-21-1-2-3-1104", "S-1-5-21-1-2-3-1105", {"profiles": ["medium"]}),
        )
    ),
    case(
        "two inventory groups with one AD group and other profiles",
        WEC,
        groups={
            "web": {"hyperi_profiles_web": ["iis"]},
            "tier0": {"hyperi_profiles_tier0": ["high"]},
        },
        host={"hyperi_ad_groups": {"web": r"CORP\All", "tier0": r"CORP\All"}},
        error="web and tier0 have different profiles and one AD group",
    ),
    case(
        "two inventory groups with one AD group and the same profiles",
        WEC,
        groups={
            "web": {"hyperi_profiles_web": ["iis", "low"]},
            "shop": {"hyperi_profiles_shop": ["low", "iis"]},
        },
        host={"hyperi_ad_groups": {"web": r"CORP\Web", "shop": r"CORP\Web"}},
        profiles=["medium"],
    ),
    case(
        "a profile for some servers on every host",
        WEC,
        groups={"all": {"hyperi_profiles_all": ["medium", "web"]}},
        error="web reads logs only its own servers have",
    ),
    case(
        "a profile for some servers on every host, with their AD group",
        WEC,
        groups={
            "all": {"hyperi_profiles_all": ["medium", "web"]},
            "shop": {"hyperi_profiles_shop": ["iis"]},
        },
        host={"hyperi_ad_groups": {"shop": r"CORP\Web"}},
        profiles=["medium", "web"],
    ),
    case(
        "an inventory group with events of its own and no AD group",
        WEC,
        groups={"db": {"hyperi_profiles_db": ["mssql"]}},
        profiles=["medium"],
        says="db has profiles with events of their own",
    ),
    case(
        "an AD group for a profile nobody made",
        WEC,
        host={"hyperi_wec_server_profile_groups": {"isi": r"CORP\Web servers"}},
        error="hyperi_wec_server_profile_groups names isi, which is no profile",
    ),
    case(
        "script blocks that are neither true nor false",
        WEC,
        host={"hyperi_script_blocks": "some"},
        error="hyperi_script_blocks is true, false or empty",
    ),
    case(
        "no collector",
        GPO,
        host={"hyperi_wef_gpo_collectors": []},
        error="Name the collectors hosts send to",
    ),
    case(
        "a Security log below the least Windows takes",
        GPO,
        host={"hyperi_wef_gpo_security_log_size_mb": 19},
        error="hyperi_wef_gpo_security_log_size_mb is 0 or 20 to 2097151",
    ),
    case(
        "a PowerShell log above the most Windows takes",
        GPO,
        host={"hyperi_wef_gpo_powershell_log_size_mb": 4096},
        error="hyperi_wef_gpo_powershell_log_size_mb 1 to 4095",
    ),
    case(
        "one collector that isn't in a list",
        GPO,
        host={"hyperi_wef_gpo_collectors": "wec1"},
        policies={"managers": [f"Server=http://wec1{WEC_PATH}"], "short": []},
    ),
    case(
        "group policies for every host",
        GPO,
        groups={"all": {"hyperi_profiles_all": ["low", "compliance", "tls-check"]}},
        profiles=["low", "compliance"],
        policies={"managers": [f"Server=http://wec1{WEC_PATH}"], "short": []},
    ),
    case(
        "group policies asked for the TLS check",
        GPO,
        host={"hyperi_wef_gpo_profiles": ["low", "tls-check"]},
        profiles=["low", "tls-check"],
    ),
    case(
        "group policies for no more than the TLS check",
        GPO,
        groups={
            "all": {"hyperi_profiles_all": ["tls-check"]},
            "web": {"hyperi_profiles_web": ["web"]},
        },
        profiles=["medium"],
    ),
    case(
        "groups that need policies of their own",
        GPO,
        groups={
            "all": {"hyperi_profiles_all": ["low", "web"]},
            "tier0": {"hyperi_profiles_tier0": ["high"]},
            "bank-hosts": {"hyperi_profiles_bank_hosts": ["compliance"]},
            "web": {"hyperi_profiles_web": ["web", "iis"]},
        },
        host={
            "hyperi_ad_groups": {
                "tier0": r"CORP\Tier 0",
                "bank-hosts": r"CORP\Bank",
                "web": r"CORP\Web",
            }
        },
        policies={
            "managers": [f"Server=http://wec1{WEC_PATH}"],
            "short": ["bank-hosts", "tier0"],
        },
    ),
    case(
        "a group with a profile that needs a policy and no AD group",
        GPO,
        groups={"bank": {"hyperi_profiles_bank": ["compliance"]}},
        policies={"managers": [f"Server=http://wec1{WEC_PATH}"], "short": ["bank"]},
    ),
    case(
        "a second set of group policies for a group",
        GPO,
        groups={"bank": {"hyperi_profiles_bank": ["compliance"]}},
        beside={"hyperi_wef_gpo_profiles": ["compliance"]},
        policies={"managers": [f"Server=http://wec1{WEC_PATH}"], "short": []},
    ),
    *(
        case(
            f"a second set of group policies that {name}",
            GPO,
            groups={"bank": {"hyperi_profiles_bank": [asked]}},
            beside=beside,
            policies={"managers": [f"Server=http://wec1{WEC_PATH}"], "short": short},
        )
        for name, asked, beside, short in (
            (
                "leaves the profile out",
                "compliance",
                {
                    "hyperi_wef_gpo_profiles": ["compliance"],
                    "hyperi_leave_out": ["compliance"],
                },
                ["bank"],
            ),
            (
                "logs no script text",
                "high",
                {"hyperi_wef_gpo_profiles": ["high"], "hyperi_script_blocks": False},
                ["bank"],
            ),
            (
                "logs script text for another profile",
                "jump",
                {"hyperi_wef_gpo_profiles": ["high"]},
                [],
            ),
            (
                "is told to log script text",
                "high",
                {"hyperi_script_blocks": True},
                [],
            ),
        )
    ),
    case(
        "a second set of group policies that is being deleted",
        GPO,
        groups={"bank": {"hyperi_profiles_bank": ["compliance"]}},
        beside={
            "hyperi_wef_gpo_profiles": ["compliance"],
            "hyperi_wef_gpo_state": "absent",
        },
        policies={"managers": [f"Server=http://wec1{WEC_PATH}"], "short": ["bank"]},
    ),
    case(
        "a second set of group policies that takes what every host has",
        GPO,
        groups={
            "all": {"hyperi_profiles_all": ["high"]},
            "tier0": {"hyperi_profiles_tier0": ["high"]},
        },
        host={"hyperi_wef_gpo_profiles": ["compliance"]},
        beside={},
        policies={"managers": [f"Server=http://wec1{WEC_PATH}"], "short": []},
    ),
    case(
        "script text settled for every host",
        GPO,
        groups={"tier0": {"hyperi_profiles_tier0": ["high"]}},
        host={
            "hyperi_ad_groups": {"tier0": r"CORP\Tier 0"},
            "hyperi_script_blocks": False,
        },
        policies={"managers": [f"Server=http://wec1{WEC_PATH}"], "short": []},
    ),
    case(
        "a collector by name and one by its whole address",
        GPO,
        host={
            "hyperi_wef_gpo_collectors": [
                "wec1.example.com",
                "Server=https://wec2.example.com:5986/wsman/SubscriptionManager/WEC",
            ]
        },
        profiles=["medium"],
        policies={
            "managers": [
                f"Server=http://wec1.example.com{WEC_PATH}",
                "Server=https://wec2.example.com:5986/wsman/SubscriptionManager/WEC",
            ],
            "short": [],
        },
    ),
]
EVERY = [{"role": "hyperi_windows", **shared} for shared in CASES] + OWN


def play(role: str) -> list[dict[str, Any]]:
    """Return a play that runs a role's check and prints what it worked out."""
    check = {"name": f"hyperi.windows.{role}", "tasks_from": "check"}
    name, held = ALSO.get(role, ("also", "[]"))
    shown = f"{{'joined': hyperi_joined | default({{}}), '{name}': {held}}}"
    tasks = [
        {"ansible.builtin.include_role": {**check, "public": True}},
        {
            "ansible.builtin.debug": {
                "msg": f"JOINED {{{{ {shown} | to_json | b64encode }}}} END"
            },
            "run_once": True,
        },
    ]
    return [{"hosts": "all", "gather_facts": False, "tasks": tasks}]


def run(given: Mapping[str, Any], core: str, work: Path) -> tuple[int, str]:
    """Run one case, and return the exit code and the output."""
    folder = work / re.sub(r"\W+", "-", given["name"])
    folder.mkdir()
    groups = dict(given.get("groups", {}))
    top = {
        "hosts": {"host1": given.get("host", {})},
        "vars": {**ALL, **groups.pop("all", {})},
        "children": {
            name: {"hosts": {"host1": None}, "vars": held}
            for name, held in {**groups, given["os"]: {}}.items()
        },
    }
    if "beside" in given:
        top["hosts"]["host2"] = given["beside"]
    for name in given.get("beside_in", []):
        top["children"][name]["hosts"]["host2"] = None
    if "own" in given:
        top["vars"]["hyperi_windows_profiles"] = given["own"]
    (folder / "play.yml").write_text(json.dumps(play(given["role"])), encoding="utf-8")
    (folder / "hosts.yml").write_text(json.dumps({"all": top}), encoding="utf-8")
    # The shared cases are about every OS, and this role about one.
    other = given["os"] != "windows"
    system = ("-e", f"hyperi_join_os={given['os']}") if other else ()
    return ansible(core, folder, work, "play.yml", *system)


def ansible(
    core: str, folder: Path, collections: Path, *arguments: str
) -> tuple[int, str]:
    """Run ansible-playbook in a folder, and return the exit code and the output."""
    command = [
        *("uv", "tool", "run", "--exclude-newer", "7 days", "--python", CORES[core]),
        *("--from", f"ansible-core=={core}", "ansible-playbook", "-i", "hosts.yml"),
        *arguments,
    ]
    done = subprocess.run(
        command,
        cwd=folder,
        env={
            **os.environ,
            "ANSIBLE_COLLECTIONS_PATH": str(collections),
            "ANSIBLE_NOCOLOR": "1",
            "ANSIBLE_HOME": str(folder / "home"),
        },
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
        check=False,
    )
    return done.returncode, done.stdout + done.stderr


@pytest.fixture(scope="module", params=CORES)
def results(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> dict[str, tuple[int, str]]:
    """Return every case's run on one ansible-core release, by the case's name."""
    work = tmp_path_factory.mktemp("ansible")
    collection_build.lay_out(ROOT, work / "ansible_collections" / "hyperi" / "windows")
    # The first alone, so that the others find ansible-core in uv's cache.
    first = run(EVERY[0], request.param, work)
    with ThreadPoolExecutor(3) as pool:
        rest = pool.map(lambda given: run(given, request.param, work), EVERY[1:])
        names = [given["name"] for given in EVERY]
        return dict(zip(names, [first, *rest], strict=True))


@pytest.mark.parametrize("given", EVERY, ids=lambda given: given["name"])
def test_a_host_gets_its_profiles_or_stops(
    given: dict[str, Any], results: dict[str, tuple[int, str]]
) -> None:
    code, output = results[given["name"]]
    if "error" in given:
        assert code == 2, output
        # Ansible wraps a long message.
        assert given["error"] in " ".join(output.split())
        return
    assert code == 0, output
    assert given.get("says", "") in " ".join(output.split())
    shown = re.search(r"JOINED (\S+) END", output)
    assert shown, output
    found = json.loads(base64.b64decode(shown[1]))
    wanted = {name: given[name] for name in LISTS if name in given}
    # A role of this repo adds the level it takes where a host names none.
    if "profiles" in wanted and not {"low", "medium", "high"} & {*wanted["profiles"]}:
        wanted["profiles"] = ["medium", *wanted["profiles"]]
    assert {name: found["joined"][name] for name in wanted} == wanted
    for name, _ in ALSO.values():
        if name in given:
            assert found[name] == given[name]


# The stand-in roles leave a file named after the host.
STAND_IN = """
- ansible.builtin.file:
    path: "{{ playbook_dir }}/did-{{ inventory_hostname }}"
    state: touch
    mode: "0644"
  check_mode: false
- ansible.builtin.fail: {msg: It broke}
  when: breaks | default(false)
- ansible.builtin.fail: {msg: It broke later}
  when: breaks_later | default(false)
- ansible.builtin.raw: exit
  vars: {ansible_connection: ssh, ansible_host: 127.0.0.1, ansible_port: 1}
  when: drops_off | default(false)
"""
PING = """from ansible.module_utils.basic import AnsibleModule

AnsibleModule({}, supports_check_mode=True).exit_json(ping="pong")
"""
BREAKS = {"breaks": True}
BREAKS_LATER = {"breaks_later": True}
DROPS_OFF = {"drops_off": True}
SILENT = {"ansible_connection": "ssh", "ansible_host": "127.0.0.1", "ansible_port": 1}
# It answers, and every module it is sent fails.
USELESS = {"ansible_python_interpreter": "/bin/false"}
LENIENT = ("-e", "hyperi_max_fail_percentage=50")
# A group has this host's name too.
TWIN = {"twin": True}
# The batches are a, then b, then c and d, then e. w is a collector, p a policy host
# and u a host in no group.
# Each row: who goes wrong, the arguments, whether the run succeeds, who it reaches.
ROLLOUTS: dict[str, tuple[dict[str, dict[str, Any]], tuple[str, ...], bool, str]] = {
    "every host answers": ({}, (), True, "wpabcde"),
    "a silent host": ({"b": SILENT}, (), False, "wpacde"),
    "a host that runs no module": ({"b": USELESS}, (), False, "wpacde"),
    "a silent first host": ({"a": SILENT}, (), False, "wpbcde"),
    "a silent policy host": ({"p": SILENT}, (), False, "wabcde"),
    "a host that fails": ({"c": BREAKS}, (), False, "wpabcd"),
    "a host that drops off": ({"c": DROPS_OFF}, (), False, "wpabcd"),
    "the first host drops off": ({"a": DROPS_OFF}, (), False, "wpa"),
    "a preview with two faults": (
        {"a": BREAKS, "c": BREAKS_LATER},
        ("--check",),
        False,
        "wpabcde",
    ),
    "half of a batch may fail": ({"c": BREAKS}, LENIENT, False, "wpabcde"),
    "half of a batch may drop off": ({"c": DROPS_OFF}, LENIENT, False, "wpabcde"),
    "the first host may not drop off": ({"a": DROPS_OFF}, LENIENT, False, "wpa"),
    "a collector that fails": ({"w": BREAKS}, (), False, "w"),
    "a collector that drops off": ({"w": DROPS_OFF}, (), False, "w"),
    "a policy host that drops off": ({"p": DROPS_OFF}, (), False, "wp"),
    "two hosts by name": ({}, ("-e", "hyperi_hosts=a,b"), True, "wpab"),
    "every host but one": ({}, ("-e", "hyperi_hosts=windows:!a"), True, "wpbcde"),
    "a host in no group": ({}, ("-e", "hyperi_hosts=ungrouped"), True, "wpu"),
    "hyperi_hosts in the inventory": ({"a": {"hyperi_hosts": "b"}}, (), False, ""),
    "a host and a group of one name": ({"e": TWIN}, (), False, ""),
    "a comma in a name": ({"a,b": {}}, (), False, ""),
    "a group nobody made": ({}, ("-e", "hyperi_hosts=canray"), False, ""),
    "one host and no server": ({}, ("--limit", "b"), True, "b"),
}


# Ansible reads p:x as two hosts, unless a comma follows it.
NAMED = {"p": "p:x"}
SAYS = {
    "a preview with two faults": "It broke later",
    "hyperi_hosts in the inventory": "The run has a, which isn't in hyperi_hosts.",
    "a host and a group of one name": "e is a group's name too or has a comma",
}


def roll_out(name: str, core: str, work: Path) -> tuple[int, set[str], str]:
    """Run the fleet play over stand-in roles, and return the hosts it reached."""
    wrong, arguments, _, _ = ROLLOUTS[name]
    folder = work / re.sub(r"\W+", "-", name)
    collections = folder / "ansible_collections"
    for role in NAMES:
        tasks = collections / "hyperi" / "windows" / "roles" / role / "tasks"
        tasks.mkdir(parents=True)
        (tasks / "main.yml").write_text(STAND_IN, encoding="utf-8")
        for unused in ("check", "ad_groups"):
            (tasks / f"{unused}.yml").write_text("[]\n", encoding="utf-8")
    modules = collections / "ansible" / "windows" / "plugins" / "modules"
    modules.mkdir(parents=True)
    (modules / "win_ping.py").write_text(PING, encoding="utf-8")
    shutil.copy(ROOT / "ansible" / "playbooks" / "fleet.yml", folder)
    local = {"ansible_connection": "local"}
    members = {"windows": "abcde", "windows_collectors": "w", "windows_gpo": "p"}
    inventory: dict[str, dict[str, Any]] = {
        group: {
            "hosts": {
                NAMED.get(host, host): {**local, **wrong.get(host, {})}
                for host in hosts
            }
        }
        for group, hosts in members.items()
    }
    # It breaks without the settings its group gives it.
    alone = {**local, "breaks": "{{ not kept | default(false) }}"}
    inventory["ungrouped"] = {"hosts": {"u": alone}, "vars": {"kept": True}}
    inventory["control"] = {"hosts": {"127.0.0.1": local}}
    inventory |= {host: {} for host, given in wrong.items() if given is TWIN}
    inventory["windows"]["hosts"] |= {host: local for host in wrong if "," in host}
    (folder / "hosts.yml").write_text(json.dumps(inventory), encoding="utf-8")
    code, output = ansible(core, folder, folder, "fleet.yml", *arguments)
    return code, {path.name[len("did-")] for path in folder.glob("did-*")}, output


@pytest.fixture(scope="module", params=CORES)
def rollouts(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> dict[str, tuple[int, set[str], str]]:
    """Return every rollout's outcome by its name."""
    work = tmp_path_factory.mktemp("rollouts")
    with ThreadPoolExecutor(3) as pool:
        done = pool.map(lambda name: roll_out(name, request.param, work), ROLLOUTS)
        return dict(zip(ROLLOUTS, done, strict=True))


@pytest.mark.parametrize("name", ROLLOUTS)
def test_a_rollout_stops_where_a_host_is_lost(
    name: str, rollouts: dict[str, tuple[int, set[str], str]]
) -> None:
    wrong, _, passes, reached = ROLLOUTS[name]
    code, done, output = rollouts[name]
    assert (code == 0, done) == (passes, set(reached)), output[-4000:]
    output = " ".join(output.split())
    left = [
        NAMED.get(host, host)
        for host, given in wrong.items()
        if given in (SILENT, USELESS)
    ]
    said = f"didn't answer and are as they were: {', '.join(left)}"
    assert (said in output) == bool(left)
    assert SAYS.get(name, "") in output


# The stand-ins for a Windows host copy a file, and run nothing.
COPY = """import shutil
from ansible.module_utils.basic import AnsibleModule

module = AnsibleModule({"src": {}, "dest": {}})
if not module.params["src"].endswith("/"):
    shutil.copy(module.params["src"], module.params["dest"])
module.exit_json(changed=False)
"""
NO_POWERSHELL = """from ansible.module_utils.basic import AnsibleModule

held = {"script": {}, "error_action": {}, "parameters": {"type": "dict"}}
AnsibleModule(held).exit_json(changed=False, result=[], host_out="")
"""


@pytest.mark.parametrize("core", CORES)
def test_every_batch_gets_the_sysmon_the_first_one_got(
    core: str, tmp_path: Path
) -> None:
    collections = tmp_path / "ansible_collections"
    collection_build.lay_out(ROOT, collections / "hyperi" / "windows")
    modules = collections / "ansible" / "windows" / "plugins" / "modules"
    modules.mkdir(parents=True)
    (modules / "win_copy.py").write_text(COPY, encoding="utf-8")
    (modules / "win_powershell.py").write_text(NO_POWERSHELL, encoding="utf-8")
    source = tmp_path / "Sysmon.zip"
    source.write_text("first", encoding="utf-8")
    role = {"name": "hyperi.windows.hyperi_windows"}
    sysmon = {"ansible.builtin.include_role": {**role, "tasks_from": "sysmon"}}
    # As the role's main tasks have them, and the host that goes last has no Sysmon.
    sysmon["when"] = "hyperi_windows_sysmon | default(true)"
    downloads = {"ansible.builtin.include_role": {**role, "tasks_from": "downloads"}}
    folder = "{{ hostvars.localhost.hyperi_windows_sysmon_made }}"
    later = "{{ ansible_play_name }} {{ inventory_hostname }}"
    got = "{{ lookup('file', hyperi_windows_dest ~ '\\sysmon\\Sysmon.zip') }}"
    tasks = [
        sysmon,
        downloads,
        {"ansible.builtin.copy": {"content": later, "dest": str(source)}},
        {"ansible.builtin.debug": {"msg": f"FOLDER {folder} END"}},
        {"ansible.builtin.debug": {"msg": f"GOT {got} END"}, "when": sysmon["when"]},
    ]
    play = {"hosts": "windows", "gather_facts": False, "serial": 1, "tasks": tasks}
    # Not the order Ansible lists the play's hosts in.
    play["order"] = "reverse_inventory"
    plays = [{"name": name, **play} for name in ("one", "two")]
    (tmp_path / "play.yml").write_text(json.dumps(plays), encoding="utf-8")
    hosts = {
        name: {
            "ansible_connection": "local",
            "hyperi_windows_dest": str(tmp_path / name),
            "hyperi_windows_sysmon": name != "a",
        }
        for name in ("a", "b", "c")
    }
    given = {
        "hyperi_joined": {"profiles": ["medium"], "leave_out": []},
        "hyperi_attack_labels": True,
    }
    # The control node by another name than localhost.
    control = {"hosts": {"127.0.0.1": {"ansible_connection": "local"}}}
    inventory = {"windows": {"hosts": hosts, "vars": given}, "control": control}
    (tmp_path / "hosts.yml").write_text(json.dumps(inventory), encoding="utf-8")
    url = f"hyperi_windows_sysmon_url={source.as_uri()}"
    code, output = ansible(core, tmp_path, tmp_path, "play.yml", "-e", url)
    assert code == 0, output
    # The last host of the first play changed the source before the second one.
    assert re.findall(r"GOT (.+?) END", output) == ["first"] * 2 + ["one a"] * 2
    used = set(re.findall(r"FOLDER (\S+) END", output))
    assert len(used) == 2
    assert not [path for path in used if Path(path).exists()]


def options(role: str) -> dict[str, dict[str, Any]]:
    """Return a role's declared settings.

    Both ways into the role have to take the same ones.
    """
    path = ROLES / role / "meta" / "argument_specs.yml"
    specs = yaml.safe_load(path.read_text(encoding="utf-8"))["argument_specs"]
    assert specs["main"] == specs["check"]
    return specs["main"]["options"]


def powershell(held: Any) -> Iterator[dict[str, Any]]:
    """Yield every PowerShell task in a parsed task file or playbook."""
    if isinstance(held, dict):
        yield from (
            task for name, task in held.items() if name.endswith(".win_powershell")
        )
    for part in held.values() if isinstance(held, dict) else held:
        if isinstance(part, dict | list):
            yield from powershell(part)


def test_a_powershell_error_fails_its_task() -> None:
    files = [*ROLES.rglob("tasks/*.yml"), *(ROOT / "test" / "domain").glob("*.yml")]
    loaded = [yaml.safe_load(path.read_text(encoding="utf-8")) for path in files]
    tasks = [task for held in loaded for task in powershell(held)]
    assert tasks
    # The module's own default carries on after some errors and reports success.
    assert [task for task in tasks if task.get("error_action") != "stop"] == []


@pytest.mark.parametrize("role", NAMES)
def test_the_specs_declare_every_default(role: str) -> None:
    text = (ROLES / role / "defaults" / "main.yml").read_text(encoding="utf-8")
    held = {name: option["default"] for name, option in options(role).items()}
    assert yaml.safe_load(text) == held


def test_the_roles_take_every_shared_setting_between_them() -> None:
    taken = {
        name.removeprefix(f"{role}_").removeprefix("hyperi_")
        for role in NAMES
        for name in options(role)
    }
    shared = {
        row["name"] for row in SETTINGS if "windows" in row.get("os", ["windows"])
    }
    # Hosts send to the collector a group policy names, so there is no receiver.
    # A role takes `state: absent` where a script takes `-Uninstall`.
    # Nothing here reads inside a container.
    assert shared - taken == {"receiver_address", "uninstall", "containers"}


def test_a_log_windows_adds_is_no_leftover() -> None:
    before = {"log Windows PowerShell True 1 O:BA", "service WinRM Manual"}
    after = {
        "log Windows PowerShell True 2 O:BA",
        "log Microsoft-Windows-AppXDeployment-Server/Operational True 1 O:BA",
        "log HyperI-TLS/Operational True 1 O:BA",
        "log Microsoft-Windows-Sysmon/Operational True 1 O:BA",
        "service Sysmon64 Auto",
    }
    assert run_roles.left_behind(before, after) == {
        "log Windows PowerShell True 2 O:BA",
        "log HyperI-TLS/Operational True 1 O:BA",
        "log Microsoft-Windows-Sysmon/Operational True 1 O:BA",
        "service Sysmon64 Auto",
    }


def test_a_site_accepts_the_licence_itself() -> None:
    defaults = ROLES / "hyperi_windows" / "defaults" / "main.yml"
    held = yaml.safe_load(defaults.read_text(encoding="utf-8"))
    assert held["hyperi_windows_accept_eula"] is False
