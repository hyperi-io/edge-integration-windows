"""Work out an event for each rule of a Sysmon config, to cause on a test host.

Usage: uv run --locked python sysmon_fire.py plan <config> <folder>
       uv run --locked python sysmon_fire.py read <folder>

plan writes a copy of the config whose rules have numbers for names, and the event
each needs. Invoke-SysmonRule.ps1 causes them. read fails where a rule didn't log,
or where one that sysmon_unfired.yaml says can't be set off did.
"""

import html
import itertools
import json
import platform
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Container, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

import sysmon_build
import sysmon_levels

type Fields = dict[str, str]
type Numbered = Sequence[tuple[int, ET.Element]]

FOLDER = "C:\\hyperi-fire"
STUB = f"{FOLDER}\\stub.exe"
MARK = "hyperi-mark-"
# As Invoke-SysmonRule.ps1 names its WMI filter.
WMI_NAME = "hyperi"
# Stands for the account the test runs as, whose own id a config can't have.
SOMEBODY = "S-1-5-21-0"
MAX_TRIES = 3000

PATHS = frozenset(
    {
        "Image",
        "ImageLoaded",
        "ParentImage",
        "SourceImage",
        "TargetFilename",
        "TargetImage",
        "TargetObject",
    }
)
# The conditions that only leave events out.
LEAVE_OUT = frozenset(
    {
        "excludes",
        "excludes all",
        "excludes any",
        "is not",
        "not begin with",
        "not end with",
    }
)
# What a path needs after a rule's text, where that isn't the end of a name.
ENDINGS = {
    "ImageLoaded": ".dll",
    "TargetFilename": ".txt",
    "TargetObject": "",
}
# Where Windows keeps a key that a rule names only in part.
CURRENT = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
PARENTS = (
    (r"system\\currentcontrolset", "HKLM\\"),
    (r"software\\", "HKLM\\"),
    (r"currentcontrolset\\", "HKLM\\System\\"),
    (r"(control|services)\\", "HKLM\\System\\CurrentControlSet\\"),
    (r"classes\\", f"HKU\\{SOMEBODY}_"),
    (r"(microsoft|policies|wow6432node)\\", "HKLM\\SOFTWARE\\"),
    (
        r"(windows nt|windows|office|internet explorer)\\",
        "HKLM\\SOFTWARE\\Microsoft\\",
    ),
    (r"currentversion\\", "HKLM\\SOFTWARE\\Microsoft\\Windows\\"),
    (r"(run|explorer)\\", CURRENT),
    (r"winlogon\\", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"),
)
# The types of event that Sysmon writes in one spelling, whatever a rule's.
KINDS = {
    name.lower(): name
    for name in (
        "ConnectPipe",
        "CreateKey",
        "CreatePipe",
        "DeleteKey",
        "DeleteValue",
        "RenameKey",
        "SetValue",
    )
}


# Names that lead to another, which is the one Sysmon writes.
OPTIONS = "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"
KEY_LINKS = (
    ("HKCU\\", f"HKU\\{SOMEBODY}\\"),
    ("HKEY_LOCAL_MACHINE\\", "HKLM\\"),
    ("HKLM\\SOFTWARE\\Classes\\", "HKCR\\"),
    ("HKLM\\SECURITY\\SAM\\", "HKLM\\SAM\\SAM\\"),
    (f"HKLM\\SOFTWARE\\Wow6432Node\\{OPTIONS}", f"HKLM\\SOFTWARE\\{OPTIONS}"),
    (f"HKU\\{SOMEBODY}\\Software\\Classes\\", f"HKU\\{SOMEBODY}_Classes\\"),
)
# A program there only runs through a link, and keeps the link's path once started.
SHADOW = "\\device\\harddiskvolumeshadowcopy"
FILE_LINKS = (("C:\\Users\\All Users\\", "C:\\ProgramData\\"),)
# Pipes that are another name of one Windows has.
PIPE_LINKS = {"\\samr": "\\lsass", "\\svcctl": "\\ntsvcs"}
# What calls Windows where our .NET program saves another's memory.
DUMP = "|".join(
    f"C:\\Windows\\{name}"
    for name in (
        "SYSTEM32\\ntdll.dll+1",
        "System32\\KERNEL32.dll+1",
        "SYSTEM32\\dbgcore.DLL+1",
    )
)
# What a field has only where a program does something ours can't.
ODD = {"CallTrace": (f"{STUB}+1",)}


def as_written(fields: Mapping[str, str]) -> Fields:
    """Return an event's fields as Sysmon writes them.

    It writes what Windows opened, so a link shows as what it leads to, and a key
    has no backslash at its end. An access mask is the number Windows granted,
    which has 0x1000 where it has 0x400, and 0x2000 where it has 0x200.
    """
    written = dict(fields)
    for field, links in (("TargetObject", KEY_LINKS), ("TargetFilename", FILE_LINKS)):
        for link, target in links if field in written else ():
            if written[field].lower().startswith(link.lower()):
                written[field] = target + written[field][len(link) :]
    if pipe := written.get("PipeName"):
        written["PipeName"] = PIPE_LINKS.get(pipe.lower(), pipe)
    started = "CommandLine" not in written
    if started and written.get("Image", "").lower().startswith(SHADOW):
        written["Image"] = f"C:\\link{written['Image'][len(SHADOW) :]}"
    if key := written.get("TargetObject"):
        written["TargetObject"] = key.rstrip("\\")
    if access := written.get("GrantedAccess"):
        number = int(access, 16)
        for right, added in ((0x400, 0x1000), (0x200, 0x2000)):
            number |= added if number & right else 0
        written["GrantedAccess"] = hex(number)
    if written.get("CallTrace", "").lower() == "dbgcore.dll":
        written["CallTrace"] = f"{DUMP}|UNKNOWN(1)"
    if kind := written.get("EventType"):
        written["EventType"] = KINDS.get(kind.lower(), kind)
    return written


def joined(left: str, right: str, separator: str) -> str:
    """Put two parts together, with one separator between them."""
    if not (left and right and separator):
        return left + right
    return left.removesuffix(separator) + separator + right.removeprefix(separator)


def parts_of(
    conditions: Sequence[tuple[str, str]],
) -> tuple[list[str], str, str, list[list[str]]]:
    """Split a field's conditions into whole texts, a start, an end and choices."""
    whole: list[str] = []
    start = end = ""
    middle: list[list[str]] = []
    for condition, text in conditions:
        parts = [part for part in text.split(";") if part]
        match condition:
            case "is" | "image":
                whole = [text]
            case "is any":
                whole = parts
            case "begin with":
                start = max(start, text, key=len)
            case "end with":
                end = max(end, text, key=len)
            case "contains":
                middle.append([text])
            case "contains any":
                middle.append(parts)
            case "contains all":
                middle.extend([part] for part in parts)
    return whole, start, end, middle


def key_of(rest: str, number: int) -> str:
    """Return a whole registry path for the part of one a rule names."""
    bare = rest.lstrip("\\")
    if rest.startswith("_Classes"):
        return f"HKU\\{SOMEBODY}{rest}"
    if re.match(r"HKU\\(?!S-1-|\.DEFAULT)", bare, re.IGNORECASE):
        return f"HKU\\{SOMEBODY}\\{bare[4:]}"
    if bare.upper().startswith("HK"):
        return bare
    for pattern, parent in PARENTS:
        if re.match(pattern, bare, re.IGNORECASE):
            return parent + bare
    return joined(f"HKLM\\SOFTWARE\\hyperi-{number}", rest, "\\" * ("\\" in rest))


def paths_of(field: str, start: str, rest: str, end: str, number: int) -> Iterator[str]:
    """Yield whole paths that have a rule's parts."""
    own = f"{FOLDER}\\{number}"
    if start.rstrip("\\").upper() == "HKU":
        start = "HKU\\S-1-5-18\\"
    if start:
        path = start + rest
    elif field == "TargetObject":
        path = key_of(rest, number)
    elif rest.startswith(":\\"):
        path = f"C{rest}"
    elif field == "TargetFilename" and (rest.startswith(":") or "\\" not in rest):
        # The name of a stream, or the end of a file's.
        yield f"{own}\\hyperi.exe" + joined("", rest, ":")
        yield f"{own}\\hyperi.exe:{rest}"
        path = f"{own}\\x{rest}"
    elif re.match(r"[a-z]:", rest, re.IGNORECASE):
        path = rest
    else:
        path = own + (rest if rest.startswith("\\") else f"\\x{rest}")
    if end and not path.endswith("\\"):
        yield path
        return
    last = f"hyperi{number}{ENDINGS.get(field, '.exe')}"
    if field == "TargetObject":
        yield joined(path, last, "\\")
    yield from (path + last, joined(path, last, "\\"), path)


def texts(
    field: str, conditions: Sequence[tuple[str, str]], number: int
) -> Iterator[str]:
    """Yield texts for a field that could meet its conditions."""
    whole, start, end, middle = parts_of(conditions)
    for text in whole:
        named = field in PATHS and "\\" not in text
        yield f"{FOLDER}\\{number}\\{text}" if named else text
    if whole:
        return
    between = {"CommandLine": " ", "ParentCommandLine": " ", "TargetObject": "\\"}.get(
        field, ""
    )
    # A key's parts are in the order a rule has them.
    orders = itertools.chain.from_iterable(
        [chosen] if field == "TargetObject" else itertools.permutations(chosen)
        for chosen in itertools.product(*middle)
    )
    for order in itertools.islice(orders, MAX_TRIES):
        body = ""
        for part in order:
            if part.lower() not in f"{start}{body}{end}".lower():
                body = joined(body, part, between)
        if between == " ":
            yield joined(joined(start or "stub.exe", body, " "), end, " ")
        elif field == "PipeName" and not start:
            yield joined("\\", f"{body}{end}", "\\")
        elif field in PATHS:
            colon = ":" if field == "TargetFilename" and end.startswith(":") else ""
            yield from paths_of(field, start, joined(body, end, colon), end, number)
        else:
            yield f"{start}{body}{end}"


def defaults(event: str, number: int) -> Fields:
    """Return what our program gives an event where no rule asks for more."""
    own = f"{FOLDER}\\{number}"
    target = {"TargetFilename": f"{own}\\hyperi.txt"}
    extra: dict[str, Fields] = {
        "CreateRemoteThread": {"SourceImage": STUB, "TargetImage": STUB},
        "DnsQuery": {"QueryName": f"hyperi{number}.example.com"},
        "FileCreate": target,
        "FileCreateStreamHash": {
            "TargetFilename": f"{own}\\hyperi.txt:hyperi",
            "Contents": "hyperi",
        },
        "FileCreateTime": target,
        "FileDeleteDetected": target | {"IsExecutable": "false"},
        "FileExecutableDetected": {"TargetFilename": f"{own}\\hyperi.dll"},
        "ImageLoad": {
            "ImageLoaded": f"{own}\\hyperi.dll",
            "Signed": "false",
            "SignatureStatus": "Unavailable",
        },
        "NetworkConnect": {
            "DestinationPort": "9999",
            "Initiated": "true",
            "ProcessId": "1234",
            "Protocol": "tcp",
            "SourcePort": "0",
        },
        "PipeEvent": {"PipeName": f"\\hyperi{number}", "EventType": "CreatePipe"},
        "ProcessAccess": {
            "SourceImage": STUB,
            "TargetImage": STUB,
            "GrantedAccess": "0x1fffff",
            "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+1|UNKNOWN(1)",
        },
        "ProcessCreate": {
            "CommandLine": "stub.exe",
            "IntegrityLevel": "High",
            "OriginalFileName": "stub.exe",
            "ParentCommandLine": "stub.exe",
            "ParentImage": STUB,
            "Product": "stub",
        },
        "RegistryEvent": {
            "TargetObject": f"HKLM\\SOFTWARE\\hyperi\\{number}",
            "EventType": "SetValue",
            "Details": "hyperi",
        },
        "WmiEvent": {"Operation": "Created", "Name": WMI_NAME},
    }
    return {"User": "hyperi\\tester", "Image": STUB} | extra.get(event, {})


def met(tests: Sequence[Sequence[str]], fields: Mapping[str, str]) -> bool:
    """Return whether an event meets every condition."""
    return all(
        sysmon_levels.condition_matches(condition, text, fields.get(field, ""))
        for field, condition, text in tests
    )


def either(rule: ET.Element) -> list[ET.Element]:
    """Return each condition of an either-or rule, or else the rule.

    Each one matches alone, and names the event itself.
    """
    if rule.tag == "Rule" and rule.get("groupRelation") != "and":
        return sysmon_levels.items(rule)
    return [rule]


def takes(rule: ET.Element, fields: Mapping[str, str]) -> bool:
    """Return whether a rule takes an event."""
    return any(met(sysmon_levels.tests_of(part), fields) for part in either(rule))


def each_text(rule: ET.Element) -> Iterator[tuple[str, str, ET.Element]]:
    """Yield the field and text of each entry of a rule's lists, with a rule for it.

    That rule has the one text in place of the list.
    """
    tests = sysmon_levels.tests_of(rule)
    for at, (field, condition, text) in enumerate(tests):
        parts = [part for part in text.split(";") if part]
        if condition not in {"is any", "contains any"} or len(parts) == 1:
            continue
        for part in parts:
            alone = [*tests[:at], (field, condition, part), *tests[at + 1 :]]
            yield field, part, sysmon_levels.and_rule(alone)


def choices(event: str, rule: ET.Element, number: int) -> dict[str, list[str]]:
    """Return the texts each field of a rule could have, its default first."""
    tests = sysmon_levels.tests_of(rule)
    fields: dict[str, list[tuple[str, str]]] = {}
    for field, condition, text in tests:
        fields.setdefault(field, []).append((condition, text))
    base = defaults(event, number)
    found = {}
    for field, conditions in fields.items():
        options = [*texts(field, conditions, number)]
        if {condition for condition, _ in conditions} <= LEAVE_OUT:
            options = [base.get(field, ""), *ODD.get(field, ())]
        elif field in base:
            options.insert(0, base[field])
        if field == "SourcePort":
            # Windows listens on this one itself, so no program can send from it.
            options.sort(key=lambda port: port == "445")
        found[field] = list(dict.fromkeys(options))
    return found


def solve(
    event: str,
    rule: ET.Element,
    number: int,
    includes: Numbered,
    excludes: Sequence[ET.Element],
) -> tuple[Fields, int]:
    """Return an event a rule takes and the number of the rule that names it.

    The event is empty where none of those tried is logged, and the number is
    another rule's where an earlier one takes every event found.
    """
    found: tuple[Fields, int] = ({}, 0)
    options = choices(event, rule, number)
    for chosen in itertools.islice(itertools.product(*options.values()), MAX_TRIES):
        asked = defaults(event, number) | dict(zip(options, chosen, strict=True))
        if event == "ProcessCreate" and "Image" not in options:
            asked["Image"] = f"{FOLDER}\\{number}\\{asked['OriginalFileName']}"
        written = as_written(asked)
        if not takes(rule, written) or any(takes(x, written) for x in excludes):
            continue
        first = next(n for n, other in includes if takes(other, written))
        if first == number:
            return asked, number
        found = found if found[0] else (asked, first)
    return found


def events_for(root: ET.Element) -> Iterator[tuple[int, str, ET.Element, Fields, int]]:
    """Yield each rule's number, type and element, its event, and what names that.

    Each condition of an either-or rule is a rule here.
    """
    count = itertools.count(1)
    for event in sorted({b.tag for b in root.iter() if b.get("onmatch") == "include"}):
        rules = sysmon_levels.rules(root, event, "include")
        parts = itertools.chain.from_iterable(map(either, rules))
        numbered = [(next(count), rule) for rule in parts]
        excludes = list(sysmon_levels.rules(root, event, "exclude"))
        for number, rule in numbered:
            yield (
                number,
                event,
                rule,
                *solve(event, rule, number, numbered, excludes),
            )


def number_rules(rules: Numbered, root: ET.Element) -> None:
    """Name every rule after its number, and add one that logs our marks."""
    for rule in root.iter("Rule"):
        rule.attrib.pop("name", None)
    for number, rule in rules:
        parts = sysmon_levels.items(rule) if rule.tag == "Rule" else [rule]
        for part in parts:
            part.attrib.pop("name", None)
        parts[-1].set("name", str(number))
    mark = ET.Element("CommandLine", condition="contains", name="mark")
    mark.text = MARK
    sysmon_levels.blocks(root, "ProcessCreate", "include")[0].insert(0, mark)


def unfired(machine: str) -> dict[tuple[str, str], str]:
    """Return why each event type and rule in sysmon_unfired.yaml isn't set off.

    Args:
        machine: amd64 or arm64, as a row can be for one of them.
    """
    text = Path(__file__).with_name("sysmon_unfired.yaml").read_text(encoding="utf-8")
    return {
        (row["event"], rule): row["reason"]
        for row in yaml.safe_load(text)
        if row.get("machine", machine) == machine
        for rule in row["rules"]
    }


def write_plan(config: Path, folder: Path) -> None:
    """Write the numbered config and each rule's event."""
    folder.mkdir(parents=True, exist_ok=True)
    tree = ET.parse(config)
    found = list(events_for(tree.getroot()))
    reasons = unfired(platform.machine().lower())
    plan = [
        {
            "number": number,
            "event": event,
            "name": sysmon_levels.name_of(rule),
            "tests": sysmon_levels.tests_of(rule),
            "fields": fields,
            "names": first,
            "unfired": reasons.get((event, sysmon_build.condition_text(rule)), ""),
        }
        for number, event, rule, fields, first in found
    ]
    number_rules([(number, rule) for number, _, rule, *_ in found], tree.getroot())
    tree.write(folder / "config.xml", encoding="utf-8")
    (folder / "plan.json").write_text(
        json.dumps(plan, indent=1), encoding="utf-8", newline="\n"
    )


def taken(text: str) -> dict[int, list[Fields]]:
    """Return the events each numbered rule took, from the log a host saved."""
    found: dict[int, list[Fields]] = {}
    for event in re.findall(r"<Event .*?</Event>", text, re.DOTALL):
        data = re.findall(r"<Data Name='(\w+)'>([^<]*)</Data>", event)
        fields = {name: html.unescape(value) for name, value in data}
        if fields.get("RuleName", "").isdecimal():
            found.setdefault(int(fields["RuleName"]), []).append(fields)
    return found


def made_by(event: Mapping[str, str], programs: Container[str]) -> bool:
    """Return whether one of our programs caused an event.

    Some of ours start from a link or a share, which shows in their path. A WMI
    event names no program, so the name of what it made tells.
    """
    program = (event.get("SourceImage") or event.get("Image", "")).lower()
    if not program:
        return event.get("Name") == WMI_NAME
    return "\\hyperi-fire\\" in program or program in programs


def missed(
    plan: Sequence[Mapping[str, Any]], logged: Mapping[int, Sequence[Fields]]
) -> list[str]:
    """Return a line for each rule that logged against what the plan says.

    A rule behind an earlier one is proven by an event that meets its conditions
    under the earlier one's name. Only what our programs did counts, as Windows'
    own can set off any rule.
    """
    programs = {
        row["fields"].get(key, "").lower()
        for row in plan
        for key in ("Image", "SourceImage")
    }
    lines = []
    for row in plan:
        about = f"{row['number']} {row['event']} {row['name']}: {row['fields']}"
        proven = any(
            met(row["tests"], event) and made_by(event, programs)
            for event in logged.get(row["names"], ())
        )
        if proven and row["unfired"]:
            lines.append(f"logged, so sysmon_unfired.yaml is wrong: {about}")
        elif not proven and not row["unfired"]:
            lines.append(f"not logged: {about}")
    return lines


def main() -> None:
    """Write a plan, or read what a host logged of one."""
    match sys.argv[1:]:
        case ["plan", config, folder]:
            write_plan(Path(config), Path(folder))
        case ["read", folder]:
            plan = json.loads((Path(folder) / "plan.json").read_text(encoding="utf-8"))
            text = (Path(folder) / "events.txt").read_text(encoding="utf-8")
            lines = missed(plan, taken(text))
            skipped = sum(bool(row["unfired"]) for row in plan)
            print(len(plan), "rules,", skipped, "skipped,", len(lines), "wrong")
            if lines:
                sys.exit("\n".join(lines))
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main()
