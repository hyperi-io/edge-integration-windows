"""Generate the WEF selections and the technique lookup from the rules in shared/.

A level file holds its own queries and every lower level's, a service file the ones
its service or overlay names. A query that needs a host without Sysmon is in a file of
its own. Each file has the noise drops in it, marked with their id so the collector's
installer can take them out. hyperi-profiles.json says which files a profile brings.
"""

import csv
import io
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

import profile_names

ROOT = Path(__file__).parent.parent
SHARED = ROOT / "shared"
WEF = ROOT / "wef"
LEVELS = ("low", "medium", "high")
TLS_CHECK = "tls-check"
SCRIPT_BLOCKS = "win-powershell-script-blocks"

type Rule = Mapping[str, Any]

# This repo's own query, as no other product writes the log it reads.
TLS_QUERY: Rule = {
    "id": "win-tls-check",
    "query_id": 74,
    "collect": [TLS_CHECK],
    "select": [{"channel": "HyperI-Compliance", "xpath": "*"}],
    "why": "HyperI TLS check: each result, the hourly summary and the daily product "
    "record, one JSON text an event. Only its own account and administrators can "
    "write this log.",
}

# A key that isn't here changes what a rule does, so the build stops on it.
KEYS = {
    "collect": {
        *("id", "query_id", "collect", "urgent", "select", "suppress"),
        *("without", "why", "ref"),
    },
    "noise": {
        *("id", "rev", "source", "channel", "provider", "event_ids", "match"),
        *("drop", "why", "hides", "measured"),
    },
    "labels": {
        *("id", "source", "channel", "provider", "provider_prefix", "event_ids"),
        *("label", "goals", "why"),
    },
}
PARTS = {
    "match": {"field", "equals", "not"},
    "select": {"channel", "xpath"},
    "suppress": {"channel", "xpath", "why", "hides"},
}


def rules(kind: str) -> list[Rule]:
    """Return the shared Windows rules of one kind.

    Raises:
        ValueError: If the file has a format or a key this build doesn't write.
    """
    path = SHARED / "rules" / kind / "windows.json"
    file = json.loads(path.read_text(encoding="utf-8"))
    if file["format"] != 1:
        raise ValueError(f"{path} has format {file['format']}, and this build reads 1")
    for rule in file["rules"]:
        unknown = rule.keys() - KEYS[kind]
        for name, known in PARTS.items():
            unknown |= {
                key for part in rule.get(name, ()) for key in part.keys() - known
            }
        if unknown:
            raise ValueError(f"{rule['id']}: this build can't write {sorted(unknown)}")
    return file["rules"]


def queries() -> list[Rule]:
    """Return every query, in the order of the ids Windows sees."""
    return sorted([*rules("collect"), TLS_QUERY], key=lambda rule: rule["query_id"])


def selected(rule: Rule) -> set[tuple[str, str]]:
    """Return the log and the test of each part of a query."""
    return {(part["channel"], part["xpath"]) for part in rule["select"]}


def lists() -> dict[str, list[Rule]]:
    """Return the queries of each list, by the end of its file's name."""
    found = queries()
    files = {}
    for at, level in enumerate(LEVELS):
        held = [rule for rule in found if {*LEVELS[: at + 1]} & {*rule["collect"]}]
        files[level] = [rule for rule in held if "without" not in rule]
        # A host with no Sysmon is sent the level's own list too.
        sent = set().union(*(selected(r) for r in files[level] if "suppress" not in r))
        files[f"no-sysmon-{level}"] = [
            rule for rule in held if "without" in rule and not selected(rule) <= sent
        ]
    for service in profile_names.shared("services"):
        if "windows" in service["on"]:
            mine = {service["id"], *service["overlays"]}
            picked = [rule for rule in found if mine & {*rule["collect"]}]
            files[service["id"]] = picked
    for label in profile_names.shared("labels"):
        # An overlay no service comes under, such as `developer`, has a list of its own.
        if "overlay" in label and label["kind"] != "service":
            overlay = label["overlay"]
            files[overlay] = [rule for rule in found if overlay in rule["collect"]]
    bare = {f"no-sysmon-{level}" for level in LEVELS}
    for name, picked in files.items():
        held = [rule["id"] for rule in picked if "without" in rule]
        if held and name not in bare:
            raise ValueError(f"{held} in {name} would go to hosts with Sysmon too")
    files["script-blocks"] = [rule for rule in found if rule["id"] == SCRIPT_BLOCKS]
    return {name: held for name, held in files.items() if held}


def names() -> str:
    """Return hyperi-profiles.json: each shared name and the lists it brings here."""
    have = lists()
    found: dict[str, list[str]] = {}
    for label in profile_names.shared("labels"):
        if overlay := label.get("overlay"):
            found[overlay] = [overlay] if overlay in have else []
    for service in profile_names.shared("services"):
        mine = [service["id"]] if service["id"] in have else []
        found[service["id"]] = mine
        for overlay in service["overlays"]:
            found[overlay] += mine
    return profile_names.render("test/wef_build.py", LEVELS, found)


def drops() -> list[Rule]:
    """Return the noise drops, without the ones shared/pin.json holds back."""
    pin = json.loads((SHARED / "pin.json").read_text(encoding="utf-8"))
    return [rule for rule in rules("noise") if rule["id"] not in pin["hold"]]


def quoted(text: str) -> str:
    """Return a value as XPath text.

    Raises:
        ValueError: If it has a double quote, which would end the text.
    """
    if '"' in text:
        raise ValueError(f"an XPath value can't hold {text!r}")
    return f'"{text}"'


def suppress_xpath(drop: Rule) -> str:
    """Return the filter that takes a drop's events out of a query."""
    fields = json.loads((SHARED / "rules" / "fields.json").read_text(encoding="utf-8"))
    name = drop.get("provider")
    provider = f"Provider[@Name={quoted(name)}] and " if name else ""
    events = " or ".join(f"EventID={number}" for number in drop["event_ids"])
    parts = [f"*[System[{provider}({events})]]"]
    for line in drop["match"]:
        field = fields["windows-event"][line["field"]]
        equals = line["equals"]
        values = [equals] if isinstance(equals, str) else [*equals]
        sign, joint = "=", " or "
        if line.get("not"):
            # A missing field fails !=, and the empty value keeps an empty one too.
            sign, joint, values = "!=", " and ", [*values, ""]
        tests = [
            field["test"].replace("{}", f"{sign}{quoted(value)}") for value in values
        ]
        parts.append(f"*[{field['element']}[{joint.join(tests)}]]")
    return " and ".join(parts)


def comment(text: str) -> str:
    """Return a comment line.

    Raises:
        ValueError: If XML can't hold the text in a comment.
    """
    if "--" in text or text.endswith("-"):
        raise ValueError(f"an XML comment can't hold {text!r}")
    return f"    <!-- {text} -->"


def element(tag: str, channel: str, xpath: str) -> str:
    """Return a Select or Suppress line."""
    return f"    <{tag} Path={quoteattr(channel)}>{escape(xpath)}</{tag}>"


def render_query(rule: Rule, noise: Sequence[Rule]) -> list[str]:
    """Return a rule's Query element, a line each."""
    path = quoteattr(rule["select"][0]["channel"])
    lines = [f'  <Query Id="{rule["query_id"]}" Path={path}>']
    if rule.get("urgent"):
        lines.append(comment("urgent"))
    lines.append(comment(f"{rule['id']}: {rule['why']}"))
    lines += [element("Select", s["channel"], s["xpath"]) for s in rule["select"]]
    for part in rule.get("suppress", ()):
        lines.append(comment(part["why"]))
        lines.append(element("Suppress", part["channel"], part["xpath"]))
    # A Suppress acts inside its own Query alone, so each query on the log gets it.
    channels = {s["channel"].casefold(): s["channel"] for s in rule["select"]}
    for drop in noise:
        channel = channels.get(drop["channel"].casefold())
        if channel:
            lines.append(comment(f"noise {drop['id']}"))
            lines.append(element("Suppress", channel, suppress_xpath(drop)))
    return [*lines, "  </Query>"]


def render(title: str, found: Sequence[Rule], noise: Sequence[Rule]) -> str:
    """Return a QueryList file holding the given queries."""
    lines = [
        f"<!-- WEF selection, {title}. Generated by test/wef_build.py, "
        "which has or names its queries: never edit it here. -->",
        "",
        "<QueryList>",
    ]
    for rule in found:
        lines += render_query(rule, noise)
    return "\n".join([*lines, "</QueryList>", ""])


def lookup() -> str:
    """Return the technique lookup, a row for each channel, provider and event."""
    rows: dict[tuple[str, str, int], list[str]] = {}
    # hyperi-agent also labels logs that no query here reads.
    read = {part["channel"] for query in queries() for part in query["select"]}
    for rule in rules("labels"):
        if rule["channel"] not in read:
            continue
        prefix = rule.get("provider_prefix")
        provider = f"{prefix}*" if prefix else rule.get("provider", "")
        for event in rule["event_ids"]:
            ids = rows.setdefault((rule["channel"], provider, event), [])
            ids += [one for one in rule["label"] if one not in ids]
    text = io.StringIO()
    writer = csv.writer(text, lineterminator="\n")
    writer.writerow(["channel", "provider", "event_id", "technique_ids"])
    writer.writerows([*key, " ".join(ids)] for key, ids in sorted(rows.items()) if ids)
    return text.getvalue()


def outputs() -> dict[Path, str]:
    """Return each generated file's path and text."""
    noise = drops()
    files = {
        WEF / f"hyperi-wef-{name}.xml": render(name, picked, noise)
        for name, picked in lists().items()
    }
    files[WEF / "hyperi-wef-attack.csv"] = lookup()
    files[WEF / "hyperi-profiles.json"] = names()
    return files


def main() -> None:
    """Write the generated files, and delete a list no profile has now."""
    written = outputs()
    for path in WEF.glob("hyperi-wef-*.xml"):
        # A site can keep a list of its own beside these.
        if path not in written and "Generated by test/wef_build.py" in path.read_text(
            encoding="utf-8"
        ):
            path.unlink()
    for path, text in written.items():
        path.write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
