"""Build the Sysmon configs from sysmon/selection.csv.

Each level is one merge of the modules its column selects: sysmon-modular's at
the commit pinned in sysmon/sources.toml, and ours in sysmon/modules/. The merge
tool comes from the same upstream release and is checked against its pinned
sha256 before every run.

    uv run --locked python sysmon_build.py render
"""

import argparse
import csv
import hashlib
import platform
import re
import shutil
import subprocess
import tempfile
import tomllib
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple

HERE = Path(__file__).parent
SYSMON = HERE.parent / "sysmon"
CACHE = HERE / ".cache"
LEVELS = ("low", "medium", "high")
UPSTREAM = "sysmon-modular"
OURS = "hyperi"
# Include modules that match every event. They merge last, after the tagged rules.
CATCH_ALL = frozenset({"1_process_creation/include_every_process.xml"})
ARCHITECTURES = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
}


@dataclass(frozen=True, slots=True)
class Module:
    """One row of sysmon/selection.csv.

    Attributes:
        path: The module file, relative to its source's root.
        source: `sysmon-modular`, or `hyperi` for sysmon/modules/.
        levels: The levels that merge this module.
        reviewed: Whether a person has decided the row, not a default.
        reason: Why the row is set the way it is.
    """

    path: str
    source: str
    levels: frozenset[str]
    reviewed: bool
    reason: str


class Rule(NamedTuple):
    """One filter condition, normalised so the same rule matches across sources."""

    event: str
    onmatch: str
    field: str
    condition: str
    value: str


@dataclass(frozen=True, slots=True)
class Decision:
    """One row of sysmon/ledger.csv.

    Attributes:
        source: The pinned source the rule comes from.
        rule: The rule.
        decision: `pending`, `keep` or `drop`.
        reason: Why, for `keep` and `drop`.
    """

    source: str
    rule: Rule
    decision: str
    reason: str


def pin() -> dict[str, Any]:
    """Return the sysmon-modular pin from sysmon/sources.toml."""
    with (SYSMON / "sources.toml").open("rb") as handle:
        return tomllib.load(handle)[UPSTREAM]


def run(argv: Sequence[str], cwd: Path | None = None) -> str:
    """Run a command and return its stdout, raising if it fails."""
    result = subprocess.run(
        argv,
        cwd=cwd,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return result.stdout


def upstream() -> Path:
    """Return a checkout of sysmon-modular at the pinned commit."""
    return checkout(UPSTREAM)


def lolbas_paths() -> list[tuple[str, str]]:
    """Return (name, documented path) for every binary the pinned LOLBAS lists."""
    found = []
    for entry in sorted(checkout("lolbas").glob("yml/**/*.yml")):
        text = entry.read_text(encoding="utf-8", errors="replace")
        name = re.search(r"^Name:\s*(.+?)\s*$", text, re.MULTILINE)
        pattern = r"^\s*-\s*Path:\s*['\"]?(.+?)['\"]?\s*$"
        for path in re.findall(pattern, text, re.MULTILINE):
            found.append((name.group(1) if name else entry.stem, path))
    return found


def checkout(name: str) -> Path:
    """Return a checkout of a pinned source repository at its commit.

    Raises:
        RuntimeError: If the checkout is not at the pinned commit.
    """
    with (SYSMON / "sources.toml").open("rb") as handle:
        source = tomllib.load(handle)[name]
    commit = source["commit"]
    path = CACHE / f"{name}-{commit[:12]}"
    if not path.exists():
        CACHE.mkdir(exist_ok=True)
        staging = Path(tempfile.mkdtemp(dir=CACHE))
        run(["git", "init", "--quiet"], cwd=staging)
        run(
            ["git", "fetch", "--quiet", "--depth", "1", source["repo"], commit],
            cwd=staging,
        )
        run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"], cwd=staging)
        staging.rename(path)
    head = run(["git", "rev-parse", "HEAD"], cwd=path).strip()
    if head != commit:
        raise RuntimeError(f"{path} is at {head}, and the pin is {commit}")
    return path


def tool() -> Path:
    """Return the merge tool for this platform, checked against its pinned sha256.

    Raises:
        RuntimeError: If no binary is pinned for this platform, or the sha256
            of the binary differs from the pin.
    """
    machine = ARCHITECTURES.get(platform.machine().lower())
    key = f"{platform.system().lower()}-{machine}"
    wanted = pin()["tool_sha256"].get(key)
    if wanted is None:
        raise RuntimeError(f"sysmon/sources.toml pins no merge tool for {key}")
    path = CACHE / f"{pin()['release']}-{key}"
    if not path.exists():
        CACHE.mkdir(exist_ok=True)
        url = (
            f"{pin()['repo']}/releases/download/{pin()['release']}/sysmon-modular-{key}"
        )
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310
            data = response.read()
        staging = path.with_suffix(".part")
        staging.write_bytes(data)
        staging.chmod(0o755)
        staging.rename(path)
    found = hashlib.sha256(path.read_bytes()).hexdigest()
    if found != wanted:
        raise RuntimeError(f"{path} has sha256 {found}, and the pin is {wanted}")
    return path


def selection() -> list[Module]:
    """Return every row of sysmon/selection.csv."""
    with (SYSMON / "selection.csv").open(encoding="utf-8", newline="") as handle:
        return [
            Module(
                path=row["module"],
                source=row["source"],
                levels=frozenset(level for level in LEVELS if row[level] == "y"),
                reviewed=row["reviewed"] == "y",
                reason=row["reason"],
            )
            for row in csv.DictReader(handle)
        ]


def source_config(name: str) -> Path:
    """Return a pinned rule source's config, checked against its sha256.

    Raises:
        RuntimeError: If the sha256 of the file differs from the pin.
    """
    with (SYSMON / "sources.toml").open("rb") as handle:
        source = tomllib.load(handle)[name]
    path = CACHE / f"{name}-{source['commit'][:12]}.xml"
    if not path.exists():
        CACHE.mkdir(exist_ok=True)
        raw = source["repo"].replace(
            "https://github.com/", "https://raw.githubusercontent.com/"
        )
        url = f"{raw}/{source['commit']}/{source['path']}"
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310
            data = response.read()
        staging = path.with_suffix(".part")
        staging.write_bytes(data)
        staging.rename(path)
    found = hashlib.sha256(path.read_bytes()).hexdigest()
    if found != source["sha256"]:
        raise RuntimeError(
            f"{path} has sha256 {found}, and the pin is {source['sha256']}"
        )
    return path


def _text(element: ET.Element) -> str:
    return " ".join((element.text or "").split()).lower()


def rule_keys(path: Path) -> set[Rule]:
    """Return every filter condition in a config or module as a ledger key.

    A compound rule (`<Rule groupRelation="and">`) is one key, its conditions
    joined, because its conditions only mean something together.
    """
    keys = set()
    for node in ET.parse(path).getroot().iter():
        onmatch = node.get("onmatch")
        if onmatch is None:
            continue
        for child in node:
            if child.tag == "Rule":
                parts = sorted(
                    f"{c.tag}[{c.get('condition', 'is')}]{_text(c)}" for c in child
                )
                relation = child.get("groupRelation", "or")
                keys.add(Rule(node.tag, onmatch, "Rule", relation, " && ".join(parts)))
            else:
                condition = child.get("condition", "is")
                keys.add(Rule(node.tag, onmatch, child.tag, condition, _text(child)))
    return keys


def upstream_rule_keys() -> set[Rule]:
    """Return the rule keys of every sysmon-modular module at the pin."""
    keys: set[Rule] = set()
    for module in upstream().glob("[0-9]*_*/*.xml"):
        keys |= rule_keys(module)
    return keys


def candidates(name: str) -> set[Rule]:
    """Return a source's rules that sysmon-modular does not already have."""
    return rule_keys(source_config(name)) - upstream_rule_keys()


def ledger() -> list[Decision]:
    """Return every row of sysmon/ledger.csv."""
    with (SYSMON / "ledger.csv").open(encoding="utf-8", newline="") as handle:
        return [
            Decision(
                source=row["source"],
                rule=Rule(
                    row["event"],
                    row["onmatch"],
                    row["field"],
                    row["condition"],
                    row["value"],
                ),
                decision=row["decision"],
                reason=row["reason"],
            )
            for row in csv.DictReader(handle)
        ]


def render(level: str, output: Path) -> None:
    """Merge the modules selected for a level into one Sysmon config."""
    roots = {UPSTREAM: upstream(), OURS: SYSMON / "modules"}
    with tempfile.TemporaryDirectory() as scratch:
        tree = Path(scratch)
        order = tree / "order.csv"
        with order.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(["filepath", "priority"])
            for module in selection():
                if level not in module.levels:
                    continue
                target = tree / module.path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(roots[module.source] / module.path, target)
                # Sysmon tags an event with the first rule that matches it.
                writer.writerow([module.path, 0 if module.path in CATCH_ALL else 1])
        run(
            [
                str(tool()),
                "merge",
                "--base-path",
                str(tree),
                "--file-list",
                str(order),
                "--template",
                str(SYSMON / "template.xml"),
                "--sysmon-version",
                pin()["sysmon_version"],
                "--unsupported",
                "exclude",
                "--preserve-comments",
                "--output",
                str(output),
            ]
        )
    # Modules arrive with mixed line endings, and git stores the configs with LF.
    output.write_bytes(output.read_bytes().replace(b"\r\n", b"\n"))


def reference(level: str) -> Path:
    """Return the committed config for a level."""
    return SYSMON / f"hyperi-sysmon-{level}.xml"


def main() -> None:
    """Rewrite the committed config of every level."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["render"])
    parser.parse_args()
    for level in LEVELS:
        render(level, reference(level))
        print(f"wrote {reference(level).relative_to(HERE.parent)}")


if __name__ == "__main__":
    main()
