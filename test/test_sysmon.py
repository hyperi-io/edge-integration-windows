"""The committed Sysmon configs match their sources, and the levels stack.

sysmon/selection.csv decides which modules each level merges. These checks fail
when a committed config has drifted from it, when the pinned upstream has a
module the selection does not account for, and when a heavier level would log
less than a lighter one.
"""

import filecmp
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import sysmon_build

# Lighter level first: each heavier level logs everything the lighter one does.
STACK = list(zip(sysmon_build.LEVELS, sysmon_build.LEVELS[1:], strict=False))


def filters(path: Path) -> dict[tuple[str, str], set[str]]:
    """Return each event filter of a config as a set of rule strings.

    The key is the event and its onmatch value. A rule is its XML with the
    whitespace between elements dropped, so a compound rule stays one rule.
    """
    found: dict[tuple[str, str], set[str]] = {}
    for node in ET.parse(path).getroot().iter():
        onmatch = node.get("onmatch")
        if onmatch is None:
            continue
        rules = {
            "".join(ET.tostring(rule, encoding="unicode").split()) for rule in node
        }
        found.setdefault((node.tag, onmatch), set()).update(rules)
    return found


@pytest.fixture(scope="session")
def rendered(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Render every level from the selection into a scratch directory."""
    out = tmp_path_factory.mktemp("sysmon")
    paths = {level: out / f"{level}.xml" for level in sysmon_build.LEVELS}
    for level, path in paths.items():
        sysmon_build.render(level, path)
    return paths


@pytest.mark.parametrize("level", sysmon_build.LEVELS)
def test_reference_is_current(rendered: dict[str, Path], level: str) -> None:
    assert filecmp.cmp(rendered[level], sysmon_build.reference(level), shallow=False), (
        f"sysmon/hyperi-sysmon-{level}.xml is stale: "
        "run `uv run --locked python sysmon_build.py render` in test/"
    )


def test_selection_accounts_for_every_upstream_module() -> None:
    root = sysmon_build.upstream()
    upstream = {str(p.relative_to(root)) for p in root.glob("[0-9]*_*/*.xml")}
    selected = {
        module.path
        for module in sysmon_build.selection()
        if module.source == sysmon_build.UPSTREAM
    }
    assert upstream - selected == set(), "upstream modules with no selection row"
    assert selected - upstream == set(), "selection rows for modules upstream dropped"


def test_selection_rows_are_complete() -> None:
    roots = {
        sysmon_build.UPSTREAM: sysmon_build.upstream(),
        sysmon_build.OURS: sysmon_build.SYSMON / "modules",
    }
    seen = set()
    for module in sysmon_build.selection():
        assert module.source in roots, f"{module.path}: unknown source"
        assert (roots[module.source] / module.path).is_file(), f"{module.path}: no file"
        assert module.reason, f"{module.path}: no reason"
        assert module.path not in seen, f"{module.path}: listed twice"
        seen.add(module.path)


@pytest.mark.parametrize(("lighter", "heavier"), STACK)
def test_heavier_level_logs_what_the_lighter_does(
    rendered: dict[str, Path], lighter: str, heavier: str
) -> None:
    light, heavy = filters(rendered[lighter]), filters(rendered[heavier])
    for event in sorted({event for event, _ in light}):
        included, excluded = (event, "include"), (event, "exclude")
        assert included in heavy or excluded in heavy, (
            f"{heavier} has no {event} filter, and {lighter} has one"
        )
        if included in heavy:
            # An include filter narrows the event, so the heavier one must be wider.
            assert included in light, f"{heavier} narrows {event} with includes"
            assert light[included] <= heavy[included], (
                f"{heavier} drops {event} includes that {lighter} has"
            )
        assert heavy.get(excluded, set()) <= light.get(excluded, set()), (
            f"{heavier} excludes {event} events that {lighter} logs"
        )
