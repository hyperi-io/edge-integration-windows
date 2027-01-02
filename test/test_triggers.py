"""Check that triggers.json has a command or a reason for everything low logs."""

import json
import re
from functools import cache
from pathlib import Path
from typing import Any

import pytest

import sysmon_build
import sysmon_levels

HERE = Path(__file__).parent
REPO = HERE.parent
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
ENTRIES = [*TRIGGERS["rows"], *TRIGGERS["untested"]]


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


def logs_all(level: str, entry: dict[str, Any]) -> bool:
    """Return whether a level logs every event of the kind an entry expects."""
    root = sysmon_build.parse(sysmon_build.reference(level))
    wanted = entry.get("expect", {}).get("id")
    ids = wanted if isinstance(wanted, list) else [wanted]
    events = [IN_FULL[i] for i in ids if i in IN_FULL]
    return any(not sysmon_levels.blocks(root, event, "include") for event in events)


def entry_id(entry: dict[str, Any]) -> str:
    """Return what to call an entry in a test's name."""
    return f"{entry.get('family')}:{entry.get('goal')}"


def test_every_query_has_an_entry() -> None:
    """A query low forwards by, with neither a command nor a reason, is unproven."""
    families = {entry.get("family") for entry in ENTRIES}
    # Every row about a Sysmon rule reads through this one.
    assert "win-sysmon" in queries("low")
    assert queries("low") - families <= {"win-sysmon"}


def test_every_goal_has_an_entry() -> None:
    """So is a goal that low meets on Windows, unless a command meets it at low."""
    low = {g["id"] for g in GOALS if "low" in g["on"].get("windows", {}).get("by", ())}
    run = {row.get("goal") for row in TRIGGERS["rows"] if "low" in row["levels"]}
    assert low - run - {entry.get("goal") for entry in TRIGGERS["untested"]} == set()


@pytest.mark.parametrize("entry", ENTRIES, ids=entry_id)
def test_an_entry_names_what_exists(entry: dict[str, Any]) -> None:
    """A family is a query's name or a Sysmon rule's, at just the levels given."""
    windows = {goal["id"] for goal in GOALS if "windows" in goal["on"]}
    assert entry.get("goal") is None or entry["goal"] in windows
    if family := entry.get("family"):
        known = queries if family.startswith("win-") else sysmon_families
        have = [level for level in LEVELS if family in known(level)]
        assert have, f"no level has {family}"
        logged = [x for x in LEVELS if x in have or logs_all(x, entry)]
        assert logged == entry.get("levels", logged)


def test_nothing_is_both_run_and_explained() -> None:
    """A reason for what a command already proves is out of date."""
    run = {row["family"] for row in TRIGGERS["rows"]}
    assert not run & {entry.get("family") for entry in TRIGGERS["untested"]}
