"""Check that every Sysmon rule has an event Sysmon can write, and it logs it."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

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


def has_what_is_granted(rule: ET.Element, field: str, text: str) -> bool:
    """Return whether a list that has an access mask has what Windows makes of it."""
    if field != "GrantedAccess":
        return False
    granted = sysmon_fire.as_written({field: text})[field]
    return any(
        name == field and granted in texts.lower().split(";")
        for name, _, texts in sysmon_levels.tests_of(rule)
    )


@pytest.mark.parametrize("config", CONFIGS, ids=lambda path: path.stem)
def test_every_text_of_a_list_can_match(config: Path) -> None:
    """One text of a list that works hides another that Sysmon never writes.

    An access mask can be there beside the one Windows makes of it, as an older
    Windows adds less.
    """
    root = ET.parse(config).getroot()
    dead = [
        f"{event} {text} in {sysmon_levels.tests_of(part)}"
        for event in {block.tag for block in root.iter() if block.get("onmatch")}
        for listed in sysmon_levels.rules(root, event, "include")
        for part in sysmon_fire.either(listed)
        for field, text, rule in sysmon_fire.each_text(part)
        if not sysmon_fire.solve(event, rule, 1, [(1, rule)], [])[1]
        and not has_what_is_granted(part, field, text)
    ]
    assert not dead, "\n".join(dead)


@pytest.mark.parametrize("level", ["low", "medium", "high"])
def test_an_overlay_rule_logs_on_a_level(level: str) -> None:
    """A level's exclusion can take every event an overlay's rule is for."""
    config = ET.parse(sysmon_build.reference(level)).getroot()
    for path in sorted(sysmon_build.SYSMON.glob(f"overlays/{level}/*.xml")):
        sysmon_levels.add_overlay(config, ET.parse(path).getroot())
    dead = [
        f"{event} {sysmon_levels.name_of(rule)} {sysmon_levels.tests_of(rule)}"
        for _, event, rule, fields, _ in sysmon_fire.events_for(config)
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
        (
            "TargetObject",
            r"HKU\S-1-5-21-0\Software\Classes\a",
            r"HKU\S-1-5-21-0_Classes\a",
        ),
        ("TargetObject", r"HKCU\a", r"HKU\S-1-5-21-0\a"),
        ("TargetObject", r"HKEY_LOCAL_MACHINE\a", r"HKLM\a"),
        ("TargetObject", r"HKLM\SECURITY\SAM\a", r"HKLM\SAM\SAM\a"),
        (
            "TargetObject",
            r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion"
            r"\Image File Execution Options\a",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            r"\Image File Execution Options\a",
        ),
        ("TargetObject", "HKLM\\SOFTWARE\\a\\", r"HKLM\SOFTWARE\a"),
        ("GrantedAccess", "0x0820", "0x820"),
        ("GrantedAccess", "0x1F0FFF", "0x1f3fff"),
        ("GrantedAccess", "0x1410", "0x1410"),
        ("GrantedAccess", "0x200", "0x2200"),
        ("GrantedAccess", "0x1010", "0x1010"),
        ("EventType", "connectpipe", "ConnectPipe"),
        ("PipeName", r"\svcctl", r"\ntsvcs"),
        ("PipeName", r"\samr", r"\lsass"),
        ("PipeName", r"\samr_", r"\samr_"),
        ("TargetFilename", r"C:\Users\All Users\a", r"C:\ProgramData\a"),
        ("CallTrace", "dbghelp.dll", "dbghelp.dll"),
        ("CallTrace", "dbgcore.dll", f"{sysmon_fire.DUMP}|UNKNOWN(1)"),
        ("Image", "C:\\a\\", "C:\\a\\"),
        ("Image", r"\Device\HarddiskVolumeShadowCopy1\a", r"C:\link1\a"),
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
            [1, 2],
        ),
        (f'<Rule groupRelation="or">{LIVE}{DEAD}</Rule>', "", [1, 0]),
    ],
    ids=["live", "dead", "twice", "excluded", "either", "either, one dead"],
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
        for listed in sysmon_levels.items(block)
        for rule in sysmon_fire.either(listed)
    ]
    numbers = {sysmon_levels.name_of(rule) for rule in rules}
    assert numbers == {"mark", *(str(row["number"]) for row in plan)}
    logged: dict[int, list[dict[str, str]]] = {}
    for row in plan:
        if not row["unfired"]:
            event = sysmon_fire.as_written(row["fields"])
            logged.setdefault(row["names"], []).append(event)
    assert sysmon_fire.missed(plan, logged) == []


def test_each_text() -> None:
    """Each entry of each list stands alone once, beside the rule's other conditions."""
    listed = [("Image", "contains any", "a;b"), ("User", "is any", "c;d")]
    found = sysmon_fire.each_text(sysmon_levels.and_rule(listed))
    assert [(text, sysmon_levels.tests_of(rule)) for _, text, rule in found] == [
        ("a", [("Image", "contains any", "a"), listed[1]]),
        ("b", [("Image", "contains any", "b"), listed[1]]),
        ("c", [listed[0], ("User", "is any", "c")]),
        ("d", [listed[0], ("User", "is any", "d")]),
    ]


OURS = {"Image": r"C:\hyperi-fire\stub.exe", "ImageLoaded": r"C:\a\a.dll"}
THEIRS = OURS | {"Image": r"C:\Windows\a.exe"}
SOURCE = {"SourceImage": r"C:\Windows\a.exe", "ImageLoaded": r"C:\a\a.dll"}
WRONG = "logged, so sysmon_unfired.yaml is wrong"


@pytest.mark.parametrize(
    ("names", "unfired", "logged", "said"),
    [
        (1, "", {1: [OURS]}, []),
        (1, "", {2: [OURS]}, ["not logged"]),
        (1, "", {1: [THEIRS]}, ["not logged"]),
        (2, "", {2: [OURS]}, []),
        (2, "", {2: [OURS | {"ImageLoaded": r"C:\b.dll"}]}, ["not logged"]),
        (1, "Windows guards it", {2: [OURS]}, []),
        (1, "Windows guards it", {1: [OURS]}, [WRONG]),
        (2, "Windows guards it", {2: [OURS]}, [WRONG]),
        (1, "Windows guards it", {1: [THEIRS]}, []),
        (1, "Windows guards it", {1: [SOURCE]}, []),
    ],
    ids=[
        "logged",
        "silent",
        "logged by another program alone",
        "behind another",
        "behind another and silent",
        "guarded",
        "guarded and logged",
        "guarded, behind another and logged",
        "guarded, logged by another program",
        "guarded, opened by another program",
    ],
)
def test_missed(
    names: int, unfired: str, logged: dict[int, list[dict[str, str]]], said: list[str]
) -> None:
    """A rule that should log and doesn't fails, as does one that shouldn't and does."""
    row: dict[str, Any] = {"number": 1, "event": "ImageLoad", "name": "a"}
    row |= {"fields": OURS, "names": names, "unfired": unfired}
    row["tests"] = [["ImageLoaded", "end with", r"\a.dll"]]
    lines = sysmon_fire.missed([row], logged)
    assert [line.partition(":")[0] for line in lines] == said


@pytest.mark.parametrize(
    ("event", "ours"),
    [
        ({"Image": r"\\localhost\C$\Hyperi-Fire\stub.exe"}, True),
        ({"Image": r"C:\Windows\A.exe"}, True),
        ({"Image": r"C:\Windows\b.exe"}, False),
        ({"Image": r"C:\b\stub.exe"}, False),
        ({"SourceImage": r"C:\b.exe", "Image": r"C:\windows\a.exe"}, False),
        ({"Name": "hyperi"}, True),
        ({"Name": "b"}, False),
        ({}, False),
    ],
)
def test_made_by(event: dict[str, str], *, ours: bool) -> None:
    """An event is ours by its program, or by the name of the WMI object it made."""
    assert sysmon_fire.made_by(event, {r"c:\windows\a.exe"}) is ours


def test_taken() -> None:
    """An event is under its rule's number, and one with no number is left out."""
    event = (
        "<Event xmlns='a'><EventData><Data Name='RuleName'>{}</Data>"
        "<Data Name='CommandLine'>a &amp;\nb</Data><Data Name='Hashes'/>"
        "</EventData></Event>\n"
    )
    found = sysmon_fire.taken(event.format(7) + event.format("mark"))
    assert found == {7: [{"RuleName": "7", "CommandLine": "a &\nb"}]}


def test_the_unfired_list_names_rules_we_have() -> None:
    """A row whose rule has gone hides nothing, so it has to go too."""
    have = {
        (block.tag, sysmon_build.condition_text(rule))
        for config in CONFIGS
        for block in ET.parse(config).getroot().iter()
        if block.get("onmatch") == "include"
        for listed in sysmon_levels.items(block)
        for rule in sysmon_fire.either(listed)
    }
    for machine in ("amd64", "arm64"):
        assert sysmon_fire.unfired(machine).keys() <= have
