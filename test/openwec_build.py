"""Build the OpenWEC subscriptions in wef/openwec/ from the WEF event selections.

The query is the QueryList in wef/ verbatim, so OpenWEC keeps every Select and
Suppress the GPO-era subscription had.

    uv run --locked python openwec_build.py render
"""

import argparse
from pathlib import Path
from typing import NamedTuple

WEF = Path(__file__).parent.parent / "wef"
OPENWEC = WEF / "openwec"


class Subscription(NamedTuple):
    """One OpenWEC subscription and the selection file it carries."""

    name: str
    uuid: str
    selection: Path


# A subscription's uuid never changes, so hosts keep their bookmarks across edits.
SUBSCRIPTIONS = (
    Subscription(
        "hyperi-wef",
        "d7664761-0d87-459d-9dc8-b631b7da24b0",
        WEF / "hyperi-wef-subscription.xml",
    ),
    Subscription(
        "hyperi-wef-basic",
        "16f3f3d2-9640-4da5-b231-776da3bf7b66",
        WEF / "hyperi-wef-subscription-basic.xml",
    ),
)

TEMPLATE = """\
# Built by test/openwec_build.py from wef/{selection}. Edit that file, not this one.
uuid = "{uuid}"
name = "{name}"
query = '''
{query}'''

[options]
enabled = true
# Message, Category and Opcode reach the output only with RenderedText.
content_format = "RenderedText"
read_existing_events = false

# Until the hub is up, events land on the collector's disk. Replace with a Tcp
# output to the hub's socket source once it is.
[[outputs]]
driver = "Files"
format = "Nxlog"
config = {{ path = "/var/log/openwec/{{ip}}/{{client}}/{name}.log" }}
"""


def query(selection: Path) -> str:
    """Return a selection file's QueryList, without its header comments."""
    text = selection.read_text(encoding="utf-8")
    start = text.index("<QueryList>")
    body = text[start:].rstrip() + "\n"
    if "'''" in body:
        raise ValueError(f"{selection} holds ''', which ends a TOML literal string")
    return body


def reference(subscription: Subscription) -> Path:
    """Return where the committed subscription file lives."""
    return OPENWEC / f"{subscription.name}.toml"


def render(subscription: Subscription) -> str:
    """Return the OpenWEC subscription file for one selection."""
    return TEMPLATE.format(
        name=subscription.name,
        uuid=subscription.uuid,
        selection=subscription.selection.name,
        query=query(subscription.selection),
    )


def main() -> None:
    """Rewrite every committed subscription file."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["render"])
    parser.parse_args()
    for subscription in SUBSCRIPTIONS:
        path = reference(subscription)
        path.write_text(render(subscription), encoding="utf-8", newline="\n")
        print(f"wrote {path.relative_to(WEF.parent)}")


if __name__ == "__main__":
    main()
