"""Check that triggers.json has a command or a reason for everything low logs."""

import json
import re
import subprocess
import sys
from functools import cache
from pathlib import Path
from typing import Any

import pytest

import sysmon_build
import sysmon_levels

HERE = Path(__file__).parent
REPO = HERE.parent
CHECKER = REPO / "shared/scripts/triggers.py"
LEVELS = ("low", "medium", "high")
TRIGGERS = json.loads((HERE / "triggers.json").read_text(encoding="utf-8"))
GOALS = json.loads(
    (REPO / "shared/rules/profiles/goals.json").read_text(encoding="utf-8")
)["goals"]
# The events a level above low can log in full, with no rule's name.
IN_FULL = {
    1: "ProcessCreate",
    3: "NetworkConnect",
    17: "PipeEvent",
    20: "WmiEvent",
    22: "DnsQuery",
}
# Goals at low with no command here, as nobody can set one off or no rule has it.
UNMET = {
    "certificate-template-changed": "Needs a certificate authority.",
    "domain-trust-changed": "Needs two domains.",
    "system-program-backdated": "No rule at low looks for one.",
    "system-program-changed": "No rule at low looks for one.",
    "remote-desktop-session": "Needs a remote desktop client that signs in.",
    "usb-device-connected": "Needs a device plugged in.",
}


@cache
def queries(level: str) -> set[str]:
    """Return the name of each query a level forwards events by."""
    text = (REPO / f"wef/hyperi-wef-{level}.xml").read_text(encoding="utf-8")
    return set(re.findall(r"<!-- (win-[\w-]+):", text))


@cache
def sysmon_families(level: str) -> set[str]:
    """Return the module, or else the name, of each rule in a level's config."""
    root = sysmon_build.parse(sysmon_build.reference(level))
    names = {
        sysmon_levels.name_of(rule)
        for block in root.iter()
        if block.get("onmatch") == "include"
        for rule in sysmon_levels.items(block)
    }
    return {name.rpartition("rule=")[2] for name in names if name}


def logs_all(level: str, row: dict[str, Any]) -> bool:
    """Return whether a level logs every event of the kind a row shows."""
    root = sysmon_build.parse(sysmon_build.reference(level))
    ids = re.findall(r">(\d+)</EventID>", " ".join(row.get("shows", ())))
    events = [IN_FULL[int(i)] for i in ids if int(i) in IN_FULL]
    return any(not sysmon_levels.blocks(root, event, "include") for event in events)


def row_id(row: dict[str, Any]) -> str:
    """Return what to call a row in a test's name."""
    return f"{row['family']}:{row.get('goal')}"


def test_every_query_has_a_row_or_a_reason(tmp_path: Path) -> None:
    """A query low forwards by, with neither a command nor a reason, is unproven."""
    # Every row about a Sysmon rule reads through this one.
    assert "win-sysmon" in queries("low")
    files = {
        "families": queries("low") - {"win-sysmon"} | sysmon_families("low"),
        # sysmon_fire.py sets off each of them.
        "proven": sysmon_families("low"),
    }
    for name, families in files.items():
        (tmp_path / name).write_text("\n".join(sorted(families)), encoding="utf-8")
    lists = [f"--{name}={tmp_path / name}" for name in files]
    checked = subprocess.run(
        [sys.executable, CHECKER, HERE / "triggers.json", *lists],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr


def test_every_goal_has_a_row_or_a_reason() -> None:
    """So is a goal that low meets on Windows, unless a command meets it at low."""
    low = {g["id"] for g in GOALS if "low" in g["on"].get("windows", {}).get("by", ())}
    run = {row.get("goal") for row in TRIGGERS["rows"] if "low" in row["levels"]}
    assert low - run == set(UNMET)


@pytest.mark.parametrize("row", TRIGGERS["rows"], ids=row_id)
def test_a_row_logs_at_just_its_levels(row: dict[str, Any]) -> None:
    """A level it leaves out has to lack the rule, and its goal has to be Windows'."""
    windows = {goal["id"] for goal in GOALS if "windows" in goal["on"]}
    assert row.get("goal") is None or row["goal"] in windows
    family = row["family"]
    assert row["expect"] == [family]
    known = queries if family.startswith("win-") else sysmon_families
    have = [level for level in LEVELS if family in known(level)]
    assert have, f"no level has {family}"
    assert [x for x in LEVELS if x in have or logs_all(x, row)] == row["levels"]
