"""Fit merged Sysmon configs to their level, so each holds the one below it.

sysmon_build.py merges the modules. These steps span modules or levels, so no
module can hold them.
"""

import copy
import itertools
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping, Sequence

type Test = tuple[str, str, str]

EXE = ("TargetFilename", "end with", ".exe")
NOT_EXE = ("TargetFilename", "not end with", ".exe")


def items(block: ET.Element) -> list[ET.Element]:
    """Return a filter's rules, without its comments."""
    return [item for item in block if isinstance(item.tag, str)]


def tests_of(item: ET.Element) -> list[Test]:
    """Return the conditions of a rule."""
    parts = items(item) if item.tag == "Rule" else [item]
    return [(p.tag, p.get("condition", "is"), p.text or "") for p in parts]


def condition_matches(condition: str, value: str, path: str) -> bool:
    """Return whether a Sysmon filter condition matches a path, case-insensitively."""
    value, path = value.lower(), path.lower()
    parts = [part for part in value.split(";") if part]
    if "<" in path and "\\" in path:
        # LOLBAS writes a variable folder as <version>, <username> and the like.
        pattern = r"[^\\]*".join(
            re.escape(piece) for piece in re.split(r"<[^>]*>", path)
        )
        if condition == "is" or (condition == "image" and "\\" in value):
            return re.fullmatch(pattern, value) is not None
        if condition == "begin with":
            fixed = path.split("<", 1)[0]
            return fixed.startswith(value) or value.startswith(fixed)
        if condition == "is any":
            return any(re.fullmatch(pattern, part) for part in parts)
    checks = {
        "is": lambda: path == value,
        "is not": lambda: path != value,
        "is any": lambda: path in parts,
        "image": lambda: path == value or path.rsplit("\\", 1)[-1] == value,
        "begin with": lambda: path.startswith(value),
        "not begin with": lambda: not path.startswith(value),
        "end with": lambda: path.endswith(value),
        "not end with": lambda: not path.endswith(value),
        "contains": lambda: value in path,
        "contains any": lambda: any(part in path for part in parts),
        "contains all": lambda: all(part in path for part in parts),
        "excludes": lambda: value not in path,
        # Sysmon does the reverse of what Microsoft's page says for these two.
        "excludes any": lambda: not any(part in path for part in parts),
        "excludes all": lambda: not all(part in path for part in parts),
    }
    return checks[condition]()


def name_of(item: ET.Element) -> str:
    """Return a rule's name, on it or on one of its conditions."""
    return next((n for part in item.iter() if (n := part.get("name"))), "")


def and_rule(tests: Sequence[Test], name: str = "") -> ET.Element:
    """Return a rule that needs every condition, named on the last one."""
    rule = ET.Element("Rule", groupRelation="and")
    for tag, condition, text in tests:
        ET.SubElement(rule, tag, condition=condition).text = text
    if name:
        rule[-1].set("name", name)
    return rule


def filtering(root: ET.Element) -> ET.Element:
    """Return a config's EventFiltering.

    Raises:
        ValueError: If it has none.
    """
    found = root.find("EventFiltering")
    if found is None:
        raise ValueError("the config has no EventFiltering")
    return found


def blocks(root: ET.Element, event: str, onmatch: str) -> list[ET.Element]:
    """Return an event's include or exclude filters."""
    return [b for b in root.iter(event) if b.get("onmatch") == onmatch]


def rules(root: ET.Element, event: str, onmatch: str) -> Iterator[ET.Element]:
    """Yield the rules of an event's include or exclude filters."""
    for block in blocks(root, event, onmatch):
        yield from items(block)


def new_filter(root: ET.Element, event: str, onmatch: str) -> ET.Element:
    """Add an empty filter to a config and return it."""
    group = ET.SubElement(filtering(root), "RuleGroup", groupRelation="or")
    return ET.SubElement(group, event, onmatch=onmatch)


def names_exe(tests: Sequence[Test]) -> bool:
    """Return whether a rule's file names end in .exe."""
    return any(t[:2] == EXE[:2] and t[2].endswith(".exe") for t in tests)


def programs_made(block: ET.Element) -> list[ET.Element]:
    """Return an event 29 filter's named rules as event 11 rules on a .exe."""
    made = []
    for item in items(block):
        tests, name = tests_of(item), name_of(item)
        ends = any(t[:2] == EXE[:2] for t in tests)
        if not name or (ends and not names_exe(tests)):
            continue
        made.append(and_rule(tests if ends else [*tests, EXE], name))
    # A name such as .pdf.exe says more than which program saved it.
    return sorted(made, key=lambda rule: any(t[0] == "Image" for t in tests_of(rule)))


def leave_programs_to_event_11(block: ET.Element) -> None:
    """Keep files that end in .exe out of an event 29 filter.

    An exclusion would hide the rules an overlay adds.

    Raises:
        ValueError: If a rule is either-or, as one more condition would widen it.
    """
    kept = []
    for item in block:
        if not isinstance(item.tag, str):
            kept.append(item)
            continue
        tests = tests_of(item)
        if item.tag == "Rule" and item.get("groupRelation") != "and":
            raise ValueError(f"event 29 has an either-or rule: {tests}")
        if not names_exe(tests):
            kept.append(and_rule([*tests, NOT_EXE], name_of(item)))
    block[:] = kept


def log_programs_once(root: ET.Element) -> None:
    """Log a new .exe as a file made, under the name its event 29 rule has.

    Raises:
        ValueError: If the config logs no .exe as a file made.
    """
    made = [
        rule
        for block in blocks(root, "FileExecutableDetected", "include")
        for rule in programs_made(block)
    ]
    for block in blocks(root, "FileCreate", "include"):
        if [EXE] in [tests_of(item) for item in items(block)]:
            # A rule with no name on a folder would match some of them first.
            first = next(
                item
                for item in items(block)
                if not name_of(item) or tests_of(item) == [EXE]
            )
            at = list(block).index(first)
            block[at:at] = made
            for new in blocks(root, "FileExecutableDetected", "include"):
                leave_programs_to_event_11(new)
            return
    raise ValueError("the config logs no .exe as a file made")


def turn_off(root: ET.Element, event: str) -> None:
    """Log none of an event, which takes an include filter with no rule."""
    for group in filtering(root).findall(f"RuleGroup[{event}]"):
        filtering(root).remove(group)
    new_filter(root, event, "include")


def ways(item: ET.Element) -> list[set[Test]]:
    """Return the sets of conditions that each make a rule match."""
    tests = tests_of(item)
    if item.tag == "Rule" and item.get("groupRelation") != "and":
        return [{test} for test in tests]
    return [set(tests)]


def covered(item: ET.Element, known: Sequence[ET.Element]) -> bool:
    """Return whether rules as wide or wider give the event the same name."""
    wider = [
        way for rule in known if name_of(rule) == name_of(item) for way in ways(rule)
    ]
    return all(any(other <= way for other in wider) for way in ways(item))


def nest(lower: ET.Element, upper: ET.Element) -> None:
    """Make a level log all that the one below it does.

    The upper one gets the rules it lacks, and the lower one the exclusions.

    Raises:
        ValueError: If the lower one logs an event in full and the upper one doesn't.
    """
    events = {e.tag for e in lower.iter() if e.get("onmatch")}
    for event in sorted(events):
        wanted = list(rules(lower, event, "include"))
        if not wanted and blocks(lower, event, "include"):
            continue
        if not wanted and blocks(upper, event, "include"):
            raise ValueError(f"only the lower level logs every {event}")
        for block in blocks(upper, event, "include")[:1]:
            known = items(block)
            lacks = [item for item in wanted if not covered(item, known)]
            # Ahead of the rules on any program or folder, which would match first.
            block[:0] = copy.deepcopy(lacks)
        below = [tests_of(item) for item in rules(lower, event, "exclude")]
        lacks = [i for i in rules(upper, event, "exclude") if tests_of(i) not in below]
        if lacks:
            found = blocks(lower, event, "exclude")
            block = found[0] if found else new_filter(lower, event, "exclude")
            block.extend(copy.deepcopy(lacks))


def fit(levels: Mapping[str, ET.Element], off: Mapping[str, Sequence[str]]) -> None:
    """Fit each level's merged config, changed in place.

    Args:
        levels: The configs, lightest level first.
        off: The events a level leaves out, by level.
    """
    names = list(levels)
    for name in names[:-1]:
        log_programs_once(levels[name])
    for name, events in off.items():
        for event in events:
            turn_off(levels[name], event)
    pairs = list(itertools.pairwise(names))
    # Down, then up: what the top level leaves out has to reach the bottom one too.
    for lower, upper in [*reversed(pairs), *pairs[1:]]:
        nest(levels[lower], levels[upper])


def fit_overlay(root: ET.Element, level: str, off: Sequence[str]) -> None:
    """Fit an overlay's filters to a level, so a new .exe logs once below `high`.

    Args:
        root: The overlay, changed in place.
        level: The level it goes on.
        off: The events that level leaves out.
    """
    if level != "high":
        for block in blocks(root, "FileExecutableDetected", "include"):
            new_filter(root, "FileCreate", "include").extend(programs_made(block))
            leave_programs_to_event_11(block)
    for group in list(filtering(root)):
        if any(
            block.tag in off and block.get("onmatch") == "include" for block in group
        ):
            filtering(root).remove(group)


def join(have: ET.Element, new: ET.Element) -> None:
    """Put an overlay's include rules in the level's include filter.

    A rule with an ATT&CK technique goes ahead of the level's, so its name wins.
    One without goes after them, so it hides no technique, but ahead of a last
    rule with no name, which at medium matches every program.
    """
    named = [item for item in items(new) if "technique_id=" in name_of(item)]
    others = [item for item in items(new) if item not in named]
    level = items(have)
    last = len(have)
    if level and not name_of(level[-1]):
        last = list(have).index(level[-1])
    have[last:last] = copy.deepcopy([item for item in others if name_of(item)])
    have.extend(copy.deepcopy([item for item in others if not name_of(item)]))
    have[:0] = copy.deepcopy(named)


def add_overlay(config: ET.Element, overlay: ET.Element) -> None:
    """Put an overlay on a config, as the installer does.

    Include rules join only an include filter the level has, because a new one
    would narrow an event the level logs in full. An empty exclude filter logs the
    event in full, and one with rules replaces the level's filters.
    """
    for new in [b for group in filtering(overlay) for b in items(group)]:
        event = new.tag
        have = blocks(config, event, "include")
        if new.get("onmatch") == "include":
            if have:
                join(have[0], new)
            continue
        gone = have + (blocks(config, event, "exclude") if items(new) else [])
        for group in list(filtering(config)):
            if any(block in gone for block in group):
                filtering(config).remove(group)
        if not blocks(config, event, "exclude"):
            new_filter(config, event, "exclude").extend(copy.deepcopy(items(new)))
