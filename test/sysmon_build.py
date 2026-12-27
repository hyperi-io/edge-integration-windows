"""Build the Sysmon configs from sysmon/selection.csv.

Each level is one merge of the modules its column selects: sysmon-modular's at
the commit pinned in sysmon/sources.toml, and ours in sysmon/modules/. Image load
rules on a file's stored name become rules on its path. The merge tool comes from
the same upstream release and is checked against its pinned sha256 before every run.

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
# Chosen per DNS tier in sysmon/dns_tiers.toml, never per level.
DNS_DIR = "22_dns_query/"
# Include modules that log for visibility and name no technique. They merge last.
CATCH_ALL = frozenset(
    {
        "1_process_creation/include_every_process.xml",
        "12_13_14_registry_event/include_services.xml",
    }
)
# Rules on one technique that a broader rule would otherwise match first.
FIRST = frozenset(
    {
        "11_file_create/include_hyperi_tls_check.xml",
        "12_13_14_registry_event/include_eventlog_service_registry_changes.xml",
        "12_13_14_registry_event/include_hyperi_tls_check.xml",
        "12_13_14_registry_event/include_mde_autologger_tampering.xml",
        "12_13_14_registry_event/include_sysmon.xml",
        "12_13_14_registry_event/include_windows_disabling_security_services.xml",
        "26_file_delete_detected/include_hyperi_tls_check.xml",
    }
)
IMAGE_LOAD_DIR = "7_image_load/"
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
        decision: `keep` or `drop`.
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
        # Changed line endings would fail the sha256 pins.
        run(["git", "config", "core.autocrlf", "false"], cwd=staging)
        run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"], cwd=staging)
        staging.rename(path)
    head = run(["git", "rev-parse", "HEAD"], cwd=path).strip()
    if head != commit:
        raise RuntimeError(f"{path} is at {head}, and the pin is {commit}")
    return path


def tool() -> Path:
    """Return the merge tool for this platform, checked against its pinned sha256.

    A download is checked before it enters the cache, so a bad one is not kept.

    Raises:
        RuntimeError: If no binary is pinned for this platform, or the sha256
            of the binary differs from the pin.
    """
    machine = ARCHITECTURES.get(platform.machine().lower())
    key = f"{platform.system().lower()}-{machine}"
    wanted = pin()["tool_sha256"].get(key)
    if wanted is None:
        raise RuntimeError(f"sysmon/sources.toml pins no merge tool for {key}")
    url = f"{pin()['repo']}/releases/download/{pin()['release']}/sysmon-modular-{key}"
    path = CACHE / f"{pin()['release']}-{key}"
    if path.exists():
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310
            data = response.read()
    found = hashlib.sha256(data).hexdigest()
    if found != wanted:
        raise RuntimeError(f"{path} has sha256 {found}, and the pin is {wanted}")
    if not path.exists():
        CACHE.mkdir(exist_ok=True)
        staging = path.with_suffix(".part")
        staging.write_bytes(data)
        staging.chmod(0o755)
        staging.rename(path)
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
    path = checkout(name) / source["path"]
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


def dns_tiers() -> dict[str, Any]:
    """Return sysmon/dns_tiers.toml: each tier's modules and each level's default."""
    with (SYSMON / "dns_tiers.toml").open("rb") as handle:
        return tomllib.load(handle)


def dns_modules(tier: str) -> list[tuple[str, Path]]:
    """Return (path, file) for a DNS tier's modules, ours first, then upstream's."""
    found = []
    for path in dns_tiers()["tiers"][tier]:
        ours = SYSMON / "modules" / path
        found.append((path, ours if ours.is_file() else upstream() / path))
    return found


def level_modules(level: str, dns: str | None = None) -> list[tuple[str, Path]]:
    """Return (path, file) for every module a level merges, with its DNS tier."""
    roots = {UPSTREAM: upstream(), OURS: SYSMON / "modules"}
    found = [
        (module.path, roots[module.source] / module.path)
        for module in selection()
        if level in module.levels and not module.path.startswith(DNS_DIR)
    ]
    return found + dns_modules(dns or dns_tiers()["defaults"][level])


def render(level: str, output: Path, dns: str | None = None) -> None:
    """Merge the modules selected for a level into one Sysmon config."""
    merge(level_modules(level, dns), output)


def overlays() -> dict[str, list[str]]:
    """Return each overlay's module paths from sysmon/overlays.toml."""
    with (SYSMON / "overlays.toml").open("rb") as handle:
        return tomllib.load(handle)["overlays"]


def render_overlay(name: str, output: Path) -> None:
    """Merge an overlay's modules, all ours, into a config holding only its filters."""
    merge([(path, SYSMON / "modules" / path) for path in overlays()[name]], output)


def compose(config: Path, overlay: Path, output: Path) -> None:
    """Write a level config with an overlay applied, as the installer applies it.

    An overlay include joins the level's include filter for that event, and
    only where the level has one, because a new include filter would narrow an
    event the level logs in full. An overlay's empty exclude logs the event in
    full, so it removes the level's include filter.

    Raises:
        ValueError: If the overlay carries an exclusion rule.
    """
    tree = ET.parse(config)
    filtering = tree.getroot().find("EventFiltering")
    if filtering is None:
        raise ValueError(f"{config} has no EventFiltering")
    groups = {
        (child.tag, child.get("onmatch")): (group, child)
        for group in filtering
        for child in group
    }
    for group in ET.parse(overlay).getroot().iter("RuleGroup"):
        for child in group:
            onmatch = child.get("onmatch")
            if onmatch == "exclude":
                if len(child):
                    raise ValueError(f"{overlay} excludes {child.tag} events")
                found = groups.get((child.tag, "include"))
                if found:
                    filtering.remove(found[0])
                if (child.tag, "exclude") not in groups:
                    filtering.append(group)
            elif (child.tag, "include") in groups:
                groups[(child.tag, "include")][1].extend(list(child))
    tree.write(output, encoding="unicode")


def overlay_reference(name: str) -> Path:
    """Return the committed filters of an overlay."""
    return SYSMON / "overlays" / f"hyperi-overlay-{name}.xml"


def render_dns(tier: str, output: Path) -> None:
    """Merge a DNS tier's modules into a config holding only DNS filters."""
    merge(dns_modules(tier), output)


def name_by_path(module: str) -> str:
    """Return an image load module with OriginalFileName tests made path tests.

    One OriginalFileName test on image loads makes Sysmon check the signature of
    every file Windows loads. A test on the path doesn't.

    Raises:
        ValueError: If a test is not `is` with one plain file name, or is in an
            exclusion, which a file of that name in any folder would then satisfy.
    """
    exclusion = re.search(r"""onmatch\s*=\s*["']exclude""", module)
    if exclusion and "<OriginalFileName" in module:
        raise ValueError("an exclusion tests OriginalFileName: write a pinned copy")
    changed = re.sub(
        r'<OriginalFileName\b([^>]*)\bcondition="is"([^>]*)>\s*([^<\\;]+?)\s*'
        r"</OriginalFileName>",
        r'<ImageLoaded\1condition="end with"\2>\\\3</ImageLoaded>',
        module,
    )
    if "<OriginalFileName" in changed:
        raise ValueError("an OriginalFileName test has no path form: write a module")
    return changed


def merge(modules: Sequence[tuple[str, Path]], output: Path) -> None:
    """Merge module files, each at its path under one tree, into a Sysmon config."""
    with tempfile.TemporaryDirectory() as scratch:
        tree = Path(scratch)
        order = tree / "order.csv"
        with order.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(["filepath", "priority"])
            for path, source in modules:
                target = tree / path
                target.parent.mkdir(parents=True, exist_ok=True)
                if path.startswith(IMAGE_LOAD_DIR):
                    try:
                        module = name_by_path(source.read_text(encoding="utf-8"))
                    except ValueError as error:
                        error.add_note(path)
                        raise
                    target.write_text(module, encoding="utf-8", newline="\n")
                else:
                    shutil.copyfile(source, target)
                # Sysmon tags an event with the first rule that matches it.
                priority = 0 if path in CATCH_ALL else 2 if path in FIRST else 1
                writer.writerow([path, priority])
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


def validate(config: Path) -> None:
    """Check a config against the Sysmon schema of the pinned version.

    Raises:
        subprocess.CalledProcessError: If the config does not validate.
    """
    run(
        [
            str(tool()),
            "validate",
            "--path",
            str(config),
            "--sysmon-version",
            pin()["sysmon_version"],
        ]
    )


def reference(level: str) -> Path:
    """Return the committed config for a level."""
    return SYSMON / f"hyperi-sysmon-{level}.xml"


def dns_reference(tier: str) -> Path:
    """Return the committed DNS filters of a tier."""
    return SYSMON / "dns" / f"hyperi-dns-{tier}.xml"


def main() -> None:
    """Rewrite the committed configs: every level, DNS tier and overlay."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["render"])
    parser.parse_args()
    for level in LEVELS:
        render(level, reference(level))
        print(f"wrote {reference(level).relative_to(HERE.parent)}")
    for tier in dns_tiers()["tiers"]:
        dns_reference(tier).parent.mkdir(exist_ok=True)
        render_dns(tier, dns_reference(tier))
        print(f"wrote {dns_reference(tier).relative_to(HERE.parent)}")
    for name in overlays():
        overlay_reference(name).parent.mkdir(exist_ok=True)
        render_overlay(name, overlay_reference(name))
        print(f"wrote {overlay_reference(name).relative_to(HERE.parent)}")


if __name__ == "__main__":
    main()
