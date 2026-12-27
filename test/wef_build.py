"""Generate the WEF selections and the technique lookup from the rules in shared/.

A level file holds its own queries and every lower level's, an overlay file its own
alone. Each has the noise drops in it, marked with their id so the collector's
installer can take them out. With --check, exit 1 when a committed file is stale.
"""

import argparse
import csv
import io
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

ROOT = Path(__file__).parent.parent
SHARED = ROOT / "shared"
WEF = ROOT / "wef"
LEVELS = ("low", "medium", "high")
OVERLAYS = ("dc", "webserver", "sql", "tls")

type Rule = Mapping[str, Any]

# This repo's own query, as no other product writes the log it reads.
TLS_QUERY: Rule = {
    "id": "win-tls-check",
    "query_id": 74,
    "collect": "tls",
    "select": [{"channel": "HyperI-Compliance", "xpath": "*"}],
    "why": "HyperI TLS check: each result, the hourly summary and the daily product "
    "record, one JSON text an event. Only its own account and administrators can "
    "write this log.",
}

# A key that isn't here changes what a rule does, so the build stops on it.
KEYS = {
    "collect": {
        *("id", "query_id", "collect", "urgent", "needs", "select", "suppress"),
        *("why", "ref"),
    },
    "noise": {
        *("id", "rev", "source", "channel", "provider", "event_ids", "match"),
        *("drop", "why", "hides", "measured"),
    },
    "labels": {
        *("id", "source", "channel", "provider", "provider_prefix", "event_ids"),
        "label",
    },
}
MATCH_KEYS = {"field", "equals", "not"}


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
        lines = rule.get("match", ())
        unknown = rule.keys() - KEYS[kind]
        unknown |= {key for line in lines for key in line.keys() - MATCH_KEYS}
        if unknown:
            raise ValueError(f"{rule['id']}: this build can't write {sorted(unknown)}")
    return file["rules"]


def queries() -> list[Rule]:
    """Return every query, in the order of the ids Windows sees."""
    return sorted([*rules("collect"), TLS_QUERY], key=lambda rule: rule["query_id"])


def drops() -> list[Rule]:
    """Return the noise drops, without the ones shared/pin.json holds back."""
    pin = json.loads((SHARED / "pin.json").read_text(encoding="utf-8"))
    return [rule for rule in rules("noise") if rule["id"] not in pin["hold"]]


def suppress_xpath(drop: Rule) -> str:
    """Return the filter that takes a drop's events out of a query."""
    fields = json.loads((SHARED / "rules" / "fields.json").read_text(encoding="utf-8"))
    name = drop.get("provider")
    provider = f'Provider[@Name="{name}"] and ' if name else ""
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
        tests = [field["test"].replace("{}", f'{sign}"{value}"') for value in values]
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
        f"<!-- WEF selection, {title}. Generated by test/wef_build.py from "
        "shared/rules: never edit it here. -->",
        "",
        "<QueryList>",
    ]
    for rule in found:
        lines += render_query(rule, noise)
    return "\n".join([*lines, "</QueryList>", ""])


def lookup() -> str:
    """Return the technique lookup, a row for each channel, provider and event."""
    rows: dict[tuple[str, str, int], list[str]] = {}
    for rule in rules("labels"):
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
    found, noise = queries(), drops()
    files = {}
    for at, level in enumerate(LEVELS):
        wanted = LEVELS[: at + 1]
        title = f"{level} level: the {', '.join(wanted)} queries"
        picked = [rule for rule in found if rule["collect"] in wanted]
        files[WEF / f"hyperi-wef-{level}.xml"] = render(title, picked, noise)
    for overlay in OVERLAYS:
        title = f"{overlay} overlay, added to any level"
        picked = [rule for rule in found if rule["collect"] == overlay]
        files[WEF / f"hyperi-wef-overlay-{overlay}.xml"] = render(title, picked, noise)
    files[WEF / "hyperi-wef-attack.csv"] = lookup()
    return files


def main() -> int:
    """Write the generated files, or with --check report the stale ones."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="exit 1 when a generated file is stale"
    )
    args = parser.parse_args()
    stale = []
    for path, text in outputs().items():
        if path.exists() and path.read_text(encoding="utf-8") == text:
            continue
        if args.check:
            stale.append(path.name)
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
    if stale:
        print(f"stale, run test/wef_build.py: {', '.join(stale)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
