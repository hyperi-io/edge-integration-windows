"""Check that every Sysmon rule has an event Sysmon can write, and it logs it."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import sysmon_build
import sysmon_fire
import sysmon_levels

CONFIGS = [
    *(sysmon_build.reference(level) for level in ("low", "medium", "high")),
    *sorted(sysmon_build.SYSMON.glob("overlays/*/*.xml")),
]


@pytest.mark.parametrize("config", CONFIGS, ids=lambda path: path.stem)
def test_every_rule_logs_an_event(config: Path) -> None:
    """A rule that no event can match, or that an exclusion empties, is dead."""
    dead = [
        f"{event} {sysmon_levels.name_of(rule)} {sysmon_levels.tests_of(rule)}"
        for _, event, rule, fields, _ in sysmon_fire.events_for(
            ET.parse(config).getroot()
        )
        if not fields
    ]
    assert not dead, "\n".join(dead)


@pytest.mark.parametrize(
    ("field", "asked", "written"),
    [
        ("TargetObject", r"HKLM\SOFTWARE\Classes\.exe\a", r"HKCR\.exe\a"),
        ("TargetObject", r"hklm\software\classes\.exe", r"HKCR\.exe"),
        (
            "TargetObject",
            r"HKLM\SOFTWARE\ClassesRoot\a",
            r"HKLM\SOFTWARE\ClassesRoot\a",
        ),
        ("TargetObject", r"HKU\S-1-5-21-0_Classes\a", r"HKU\S-1-5-21-0_Classes\a"),
        ("TargetObject", "HKLM\\SOFTWARE\\a\\", r"HKLM\SOFTWARE\a"),
        ("GrantedAccess", "0x0820", "0x820"),
        ("GrantedAccess", "0x1F0FFF", "0x1f1fff"),
        ("GrantedAccess", "0x1010", "0x1010"),
        ("EventType", "connectpipe", "ConnectPipe"),
        ("PipeName", r"\svcctl", r"\ntsvcs"),
        ("PipeName", r"\samr_", r"\samr_"),
        ("TargetFilename", r"C:\Users\All Users\a", r"C:\ProgramData\a"),
        ("CallTrace", "dbghelp.dll", "dbghelp.dll"),
        ("Image", "C:\\a\\", "C:\\a\\"),
    ],
)
def test_as_written(field: str, asked: str, written: str) -> None:
    """A field is spelled as Sysmon spells it, which is what a rule has to match."""
    assert sysmon_fire.as_written({field: asked}) == {field: written}


DEAD = r'<TargetObject condition="contains">\Classes\.exe</TargetObject>'
LIVE = r'<TargetObject condition="begin with" name="a">HKLM\a</TargetObject>'


@pytest.mark.parametrize(
    ("rules", "excluded", "named"),
    [
        (LIVE, "", [1]),
        (DEAD, "", [0]),
        (LIVE + LIVE, "", [1, 1]),
        (LIVE, r'<TargetObject condition="contains">HKLM\a</TargetObject>', [0]),
        (
            '<Rule groupRelation="or"><Image condition="image">a.exe</Image>'
            r'<TargetObject condition="end with">\b</TargetObject></Rule>',
            "",
            [1],
        ),
    ],
    ids=["live", "dead", "twice", "excluded", "either"],
)
def test_events_for(rules: str, excluded: str, named: list[int]) -> None:
    """A rule's event is named by the first rule that takes it, or by none."""
    root = ET.fromstring(
        f'<Sysmon><RegistryEvent onmatch="include">{rules}</RegistryEvent>'
        f'<RegistryEvent onmatch="exclude">{excluded}</RegistryEvent></Sysmon>'
    )
    assert [first for *_, first in sysmon_fire.events_for(root)] == named


def test_a_plan_numbers_every_rule(tmp_path: Path) -> None:
    """A host loads the numbered config, so each event says which rule took it."""
    config = sysmon_build.reference("low")
    sysmon_fire.write_plan(config, tmp_path)
    plan = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))
    root = ET.parse(tmp_path / "config.xml").getroot()
    rules = [
        rule
        for block in root.iter()
        if block.get("onmatch") == "include"
        for rule in sysmon_levels.items(block)
    ]
    numbers = {sysmon_levels.name_of(rule) for rule in rules}
    assert numbers == {"mark", *(str(row["number"]) for row in plan)}
    wanted = {row["names"] for row in plan if not row["unfired"]}
    assert sysmon_fire.missed(plan, wanted) == []


@pytest.mark.parametrize(
    ("unfired", "logged", "said"),
    [
        ("", {1}, []),
        ("", {2}, ["not logged"]),
        ("Windows guards it", {2}, []),
        ("Windows guards it", {1}, ["logged, so sysmon_unfired.yaml is wrong"]),
    ],
)
def test_missed(unfired: str, logged: set[int], said: list[str]) -> None:
    """A rule that should log and doesn't fails, as does one that shouldn't and does."""
    row = {"number": 1, "event": "ImageLoad", "name": "a", "fields": {}, "names": 1}
    lines = sysmon_fire.missed([row | {"unfired": unfired}], logged)
    assert [line.partition(":")[0] for line in lines] == said


def test_the_unfired_list_names_rules_we_have() -> None:
    """A row whose rule has gone hides nothing, so it has to go too."""
    have = {
        (block.tag, sysmon_build.condition_text(rule))
        for config in CONFIGS
        for block in ET.parse(config).getroot().iter()
        if block.get("onmatch") == "include"
        for rule in sysmon_levels.items(block)
    }
    for machine in ("amd64", "arm64"):
        assert sysmon_fire.unfired(machine).keys() <= have
