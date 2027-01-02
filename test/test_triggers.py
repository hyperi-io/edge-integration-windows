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
# hyperi-agent's rows, one or more for each event query.
SHARED = json.loads(
    (REPO / "shared/tests/triggers/windows.json").read_text(encoding="utf-8")
)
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
# Goals that low meets by an event nobody can set off on a test host.
UNMET = {
    "certificate-template-changed": "Needs a certificate authority.",
    "domain-trust-changed": "Needs two domains.",
    "remote-desktop-session": "Needs a remote desktop client that signs in.",
    "usb-device-connected": "Needs a device plugged in.",
}


def queries(name: str = "*") -> set[str]:
    """Return each query in the event lists, bar two with suites of their own."""
    lists = (REPO / "wef").glob(f"hyperi-wef-{name}.xml")
    text = "".join(path.read_text(encoding="utf-8") for path in lists)
    return set(re.findall(r"<!-- (win-[\w-]+):", text)) - {
        "win-sysmon",
        "win-tls-check",
    }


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


def test_every_query_has_a_row_or_a_reason() -> None:
    """A query with neither a command nor a reason is unproven."""
    named = {row["family"] for row in (*SHARED["rows"], *SHARED["untested"])}
    assert queries() <= named
    assert {name for row in SHARED["rows"] for name in row["expect"]} <= queries()


@pytest.mark.parametrize("row", SHARED["rows"], ids=row_id)
def test_a_query_is_at_its_rows_levels(row: dict[str, Any]) -> None:
    """The Windows suite reads a query from one list alone."""
    have = {
        x
        for x in LEVELS
        # A host with no Sysmon has a second list.
        if set(row["expect"]) & (queries(x) | queries(f"no-sysmon-{x}"))
    }
    assert have == set(row["levels"]) & set(LEVELS)


def test_every_sysmon_row_fits_the_shared_form(tmp_path: Path) -> None:
    """The checker holds our rows to the schema and to the rules low has."""
    # sysmon_fire.py sets off each of them.
    lists = []
    for name in ("families", "proven"):
        listed = tmp_path / name
        listed.write_text("\n".join(sorted(sysmon_families("low"))), encoding="utf-8")
        lists.append(f"--{name}={listed}")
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
    rows = [*TRIGGERS["rows"], *SHARED["rows"]]
    run = {row.get("goal") for row in rows if "low" in row["levels"]}
    assert low - run == set(UNMET)


@pytest.mark.parametrize("row", TRIGGERS["rows"], ids=row_id)
def test_a_row_logs_at_just_its_levels(row: dict[str, Any]) -> None:
    """A level it leaves out has to lack the rule, and its goal has to be Windows'."""
    windows = {goal["id"] for goal in GOALS if "windows" in goal["on"]}
    assert row.get("goal") is None or row["goal"] in windows
    family = row["family"]
    assert row["expect"] == [family]
    have = [level for level in LEVELS if family in sysmon_families(level)]
    assert have, f"no level has {family}"
    assert [x for x in LEVELS if x in have or logs_all(x, row)] == row["levels"]
