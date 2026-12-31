"""Check the steps that fit merged Sysmon configs to their level."""

import xml.etree.ElementTree as ET
from collections.abc import Sequence

import pytest

import sysmon_levels

T = "technique_id=T1003,technique_name=OS Credential Dumping"


def config(*filters: str) -> ET.Element:
    """Return a config with one rule group to each filter."""
    groups = "".join(f"<RuleGroup>{f}</RuleGroup>" for f in filters)
    return ET.fromstring(f"<Sysmon><EventFiltering>{groups}</EventFiltering></Sysmon>")


def include(event: str, *rules: str) -> str:
    return f'<{event} onmatch="include">{"".join(rules)}</{event}>'


def exclude(event: str, *rules: str) -> str:
    return f'<{event} onmatch="exclude">{"".join(rules)}</{event}>'


def image(name: str, label: str = "") -> str:
    named = f' name="{label}"' if label else ""
    return f'<Image condition="image"{named}>{name}</Image>'


def ending(text: str, label: str = "") -> str:
    named = f' name="{label}"' if label else ""
    return f'<TargetFilename condition="end with"{named}>{text}</TargetFilename>'


def found(root: ET.Element, event: str, onmatch: str = "include") -> list[str]:
    """Return an event's rules as text, or `none` for no such filter."""
    if not sysmon_levels.blocks(root, event, onmatch):
        return ["none"]
    return [
        " && ".join(f"{c} {x}" for _, c, x in sysmon_levels.tests_of(rule))
        + (f" [{name}]" if (name := sysmon_levels.name_of(rule)) else "")
        for rule in sysmon_levels.rules(root, event, onmatch)
    ]


def test_a_new_program_logs_once_under_its_event_29_name() -> None:
    root = config(
        include(
            "FileCreate",
            ending(".scr", T),
            ending(".ps1"),
            ending(".exe"),
            ending(".dll"),
        ),
        include(
            "FileExecutableDetected",
            image("winword.exe", T),
            image("other.exe"),
            ending(".pdf.exe", T),
            ending(".sys", T),
        ),
    )
    sysmon_levels.log_programs_once(root)
    assert found(root, "FileCreate") == [
        f"end with .scr [{T}]",
        f"end with .pdf.exe [{T}]",
        f"image winword.exe && end with .exe [{T}]",
        "end with .ps1",
        "end with .exe",
        "end with .dll",
    ]
    assert found(root, "FileExecutableDetected") == [
        f"image winword.exe && not end with .exe [{T}]",
        "image other.exe && not end with .exe",
        f"end with .sys && not end with .exe [{T}]",
    ]


@pytest.mark.parametrize(
    ("filters", "said"),
    [
        ([include("FileCreate", ending(".dll"))], "logs no .exe"),
        (
            [
                include("FileCreate", ending(".exe")),
                include(
                    "FileExecutableDetected",
                    f'<Rule groupRelation="or">{image("a.exe")}{image("b.exe")}</Rule>',
                ),
            ],
            "either-or",
        ),
    ],
)
def test_what_event_11_cannot_hold_stops_the_build(
    filters: Sequence[str], said: str
) -> None:
    with pytest.raises(ValueError, match=said):
        sysmon_levels.log_programs_once(config(*filters))


def test_a_level_that_logs_all_of_an_event_stops_the_build() -> None:
    lower = config(exclude("ImageLoad", image("a")))
    upper = config(include("ImageLoad", image("b")))
    with pytest.raises(ValueError, match="only the lower level logs every ImageLoad"):
        sysmon_levels.nest(lower, upper)


@pytest.mark.parametrize(
    ("known", "expected"),
    [
        pytest.param([image("a", T), image("b", T)], True, id="each half"),
        pytest.param([image("a", T)], False, id="one half"),
        pytest.param([image("a", T), image("b")], False, id="another name"),
    ],
)
def test_an_either_or_rule_is_covered_only_by_both_halves(
    known: Sequence[str], expected: bool
) -> None:
    rule = f'<Rule groupRelation="or">{image("a", T)}{image("b", T)}</Rule>'
    (item,) = sysmon_levels.rules(
        config(include("ImageLoad", rule)), "ImageLoad", "include"
    )
    rules = sysmon_levels.rules(
        config(include("ImageLoad", *known)), "ImageLoad", "include"
    )
    assert sysmon_levels.covered(item, list(rules)) is expected


def test_turn_off_leaves_a_filter_that_logs_nothing() -> None:
    root = config(
        include("ImageLoad", image("a.exe")), exclude("ImageLoad", image("b"))
    )
    sysmon_levels.turn_off(root, "ImageLoad")
    assert found(root, "ImageLoad") == []
    assert found(root, "ImageLoad", "exclude") == ["none"]


@pytest.mark.parametrize(
    ("lower", "upper", "included", "left_out"),
    [
        pytest.param(
            [include("ImageLoad", image("a", T))],
            [include("ImageLoad", image("b"))],
            [f"image a [{T}]", "image b"],
            ["none"],
            id="a rule it lacks goes first",
        ),
        pytest.param(
            [
                include(
                    "ImageLoad",
                    f'<Rule groupRelation="and">{ending(".x")}{image("a", T)}</Rule>',
                )
            ],
            [include("ImageLoad", image("a", T))],
            [f"image a [{T}]"],
            ["none"],
            id="a wider one with the same name covers it",
        ),
        pytest.param(
            [
                include(
                    "ImageLoad",
                    f'<Rule groupRelation="and">{ending(".x")}{image("a", T)}</Rule>',
                )
            ],
            [include("ImageLoad", image("a"))],
            [f"end with .x && image a [{T}]", "image a"],
            ["none"],
            id="a wider one with no name would lose the name",
        ),
        pytest.param(
            [include("ImageLoad", image("a")), exclude("ImageLoad", image("b"))],
            [exclude("ImageLoad", image("b"), image("c"))],
            ["none"],
            ["image b", "image c"],
            id="an exclusion goes down",
        ),
        pytest.param(
            [include("ImageLoad")],
            [include("ImageLoad", image("a")), exclude("ImageLoad", image("c"))],
            ["image a"],
            ["none"],
            id="an event that is off stays off",
        ),
    ],
)
def test_nest(
    lower: Sequence[str],
    upper: Sequence[str],
    included: Sequence[str],
    left_out: Sequence[str],
) -> None:
    light, heavy = config(*lower), config(*upper)
    sysmon_levels.nest(light, heavy)
    assert found(heavy, "ImageLoad") == included
    assert found(light, "ImageLoad", "exclude") == left_out


@pytest.mark.parametrize(
    ("level", "made", "detected"),
    [
        ("low", [f"image w3wp.exe && end with .exe [{T}]"], ["none"]),
        (
            "medium",
            [f"image w3wp.exe && end with .exe [{T}]"],
            [f"image w3wp.exe && not end with .exe [{T}]"],
        ),
        ("high", ["none"], [f"image w3wp.exe [{T}]"]),
    ],
)
def test_fit_overlay(level: str, made: list[str], detected: list[str]) -> None:
    root = config(include("FileExecutableDetected", image("w3wp.exe", T)))
    off = ["FileExecutableDetected"] if level == "low" else []
    sysmon_levels.fit_overlay(root, level, off)
    assert found(root, "FileCreate") == made
    assert found(root, "FileExecutableDetected") == detected


@pytest.mark.parametrize(
    ("level", "overlay", "included", "left_out"),
    [
        pytest.param(
            [include("ImageLoad", image("b", T))],
            [include("ImageLoad", image("a", T), image("c", "rule=x"))],
            [f"image a [{T}]", f"image b [{T}]", "image c [rule=x]"],
            ["none"],
            id="a technique goes first and no technique last",
        ),
        pytest.param(
            [include("ImageLoad", image("b", T), image("d"))],
            [include("ImageLoad", image("c", "rule=x"), image("e"))],
            [f"image b [{T}]", "image c [rule=x]", "image d", "image e"],
            ["none"],
            id="a name goes ahead of a last rule with none",
        ),
        pytest.param(
            [exclude("ImageLoad", image("b"))],
            [include("ImageLoad", image("a", T))],
            ["none"],
            ["image b"],
            id="an event logged in full is not narrowed",
        ),
        pytest.param(
            [include("ImageLoad", image("a")), exclude("ImageLoad", image("b"))],
            [exclude("ImageLoad")],
            ["none"],
            ["image b"],
            id="an empty exclude logs all but the level's own exclusions",
        ),
        pytest.param(
            [include("ImageLoad")],
            [exclude("ImageLoad")],
            ["none"],
            [],
            id="an empty exclude turns an event on",
        ),
        pytest.param(
            [include("ImageLoad", image("a")), exclude("ImageLoad", image("b"))],
            [exclude("ImageLoad", image("c"))],
            ["none"],
            ["image c"],
            id="exclusions replace the level's filters",
        ),
    ],
)
def test_add_overlay(
    level: Sequence[str],
    overlay: Sequence[str],
    included: Sequence[str],
    left_out: Sequence[str],
) -> None:
    root = config(*level)
    sysmon_levels.add_overlay(root, config(*overlay))
    assert found(root, "ImageLoad") == included
    assert found(root, "ImageLoad", "exclude") == left_out
