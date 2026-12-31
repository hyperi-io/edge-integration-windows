"""Build the Sysmon configs from sysmon/selection.csv.

Each level is one merge of the modules its column selects: sysmon-modular's at
the commit pinned in sysmon/sources.yaml, and ours in sysmon/modules/. Image load
rules on a file's stored name become rules on its path. The merge tool comes from
the same upstream release and is checked against its pinned sha256 before every run.

    uv run --locked python sysmon_build.py render
"""

import argparse
import csv
import functools
import hashlib
import json
import platform
import re
import shutil
import subprocess
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple

import yaml

HERE = Path(__file__).parent
SYSMON = HERE.parent / "sysmon"
ATTACK = HERE.parent / "shared" / "attack"
CACHE = HERE / ".cache"
LEVELS = ("low", "medium", "high")
UPSTREAM = "sysmon-modular"
OURS = "hyperi"
# Chosen per DNS tier in sysmon/dns_tiers.yaml, never per level.
DNS_DIR = "22_dns_query/"
# Include modules so broad that their rules match before narrower ones with a
# technique. They merge last, in this order.
CATCH_ALL = (
    "11_file_create/include_writable_folders.xml",
    "11_file_create/include_system_drive.xml",
    "11_file_create/include_desktop.xml",
    "11_file_create/include_downloaded_files.xml",
    "11_file_create/include_executables.xml",
    "15_file_create_stream_hash/include_suspicious_locations.xml",
    "17_18_pipe_event/include_all.xml",
    "1_process_creation/include_hyperi_encoded_commands.xml",
    "1_process_creation/include_shells.xml",
    "1_process_creation/include_powershell_7.xml",
    "1_process_creation/include_explorer.xml",
    "1_process_creation/include_suspicious_powershell.xml",
    "1_process_creation/include_every_process.xml",
    "12_13_14_registry_event/include_services.xml",
)
TECHNIQUE = re.compile(r"technique_id=(T\d[\d.]*)")
# Rules on one technique that a broader rule would otherwise match first.
FIRST = frozenset(
    {
        "10_process_access/include_acsc_lsass_winlogon.xml",
        "10_process_access/include_nextron_access_patterns.xml",
        "11_file_create/include_hyperi_tls_check.xml",
        "11_file_create/include_startup_items.xml",
        "12_13_14_registry_event/include_bypass_uac.xml",
        "12_13_14_registry_event/include_eventlog_service_registry_changes.xml",
        "12_13_14_registry_event/include_hyperi_exact_techniques.xml",
        "12_13_14_registry_event/include_hyperi_service_tampering.xml",
        "12_13_14_registry_event/include_hyperi_tls_check.xml",
        "12_13_14_registry_event/include_mde_autologger_tampering.xml",
        "12_13_14_registry_event/include_sysmon.xml",
        "12_13_14_registry_event/include_windows_disabling_security_services.xml",
        "12_13_14_registry_event/include_windows_store_tampering.xml",
        "1_process_creation/include_hyperi_exact_techniques.xml",
        "1_process_creation/include_registry_hive_dump.xml",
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


def load(name: str) -> dict[str, Any]:
    """Return a YAML file in sysmon/."""
    return yaml.safe_load((SYSMON / name).read_text(encoding="utf-8"))


def pin() -> dict[str, Any]:
    """Return the sysmon-modular pin from sysmon/sources.yaml."""
    return load("sources.yaml")[UPSTREAM]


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
    source = load("sources.yaml")[name]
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
        raise RuntimeError(f"sysmon/sources.yaml pins no merge tool for {key}")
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
    source = load("sources.yaml")[name]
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
    """Return sysmon/dns_tiers.yaml: each tier's modules and each level's default."""
    return load("dns_tiers.yaml")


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
    """Return each overlay's module paths from sysmon/overlays.yaml."""
    return load("overlays.yaml")["overlays"]


def render_overlay(name: str, output: Path) -> None:
    """Merge an overlay's modules, all ours, into a config holding only its filters."""
    modules = [(path, SYSMON / "modules" / path) for path in overlays()[name]]
    merge(modules, output)


def compose(config: Path, overlay: Path, output: Path) -> None:
    """Write a level config with an overlay applied, as the installer applies it.

    An overlay include joins the level's include filter for that event, ahead of
    its rules so the overlay's name wins. It joins only where the level has one,
    because a new include filter would narrow an event the level logs in full.
    An overlay's empty exclude logs the event in full, so it removes the level's
    include filter.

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
                groups[(child.tag, "include")][1][:0] = list(child)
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


@functools.cache
def techniques() -> dict[str, str]:
    """Return the name of each ATT&CK technique, retired ones too, by its id."""
    lists = json.loads((ATTACK / "attack.json").read_text(encoding="utf-8"))
    known = lists["retired"] | lists["techniques"]
    return {i: technique["name"] for i, technique in known.items()}


@functools.cache
def attack_rows() -> dict[str, list[tuple[str, str]]]:
    """Return each module's (match, rule name) rows from sysmon/attack.csv.

    The rule name is empty where no technique fits.

    Raises:
        KeyError: If ATT&CK has no such technique.
    """
    rows: dict[str, list[tuple[str, str]]] = defaultdict(list)
    with (SYSMON / "attack.csv").open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            name = ""
            if found := row["technique_id"]:
                name = f"technique_id={found},technique_name={techniques()[found]}"
            rows[row["module"]].append((row["match"], name))
    return rows


def condition_text(rule: ET.Element) -> str:
    """Return a rule's conditions as the text sysmon/attack.csv matches on."""
    if rule.tag == "Rule":
        return " && ".join(condition_text(c) for c in rule if isinstance(c.tag, str))
    return f"{rule.tag}[{rule.get('condition', 'is')}]{_text(rule)}".lower()


def unlabelled(root: ET.Element) -> Iterator[ET.Element]:
    """Yield each include rule that has no technique id, nor its group.

    Sysmon names an event after the condition that matched, so each condition
    of an either-or rule needs its own id.

    Args:
        root: A module, as read_module returns it.

    Yields:
        The rule, or the condition of an either-or rule.
    """
    for group in root.iter("RuleGroup"):
        for rule in group.iterfind("*[@onmatch='include']/*"):
            if not isinstance(rule.tag, str):
                continue
            if any(TECHNIQUE.search(n.get("name", "")) for n in (group, rule)):
                continue
            either = rule.tag == "Rule" and rule.get("groupRelation") != "and"
            for part in rule.iterfind("*") if either else [rule]:
                if not isinstance(part.tag, str):
                    continue
                if not any(TECHNIQUE.search(n.get("name", "")) for n in part.iter()):
                    yield part


def name_last(root: ET.Element) -> None:
    """Put an "and" rule's name on its last condition.

    Sysmon names an event after a condition that matched though the rest of its
    rule didn't, unless a rule that did match has a name. The merge tool gives a
    group's name to each rule with none, so that name moves first.

    Args:
        root: A module, changed in place.
    """
    for group in root.iter("RuleGroup"):
        shared = group.get("name", "")
        for rule in group.iterfind("*/*") if shared else ():
            if isinstance(rule.tag, str) and not rule.get("name"):
                rule.set("name", shared)
        group.attrib.pop("name", None)
    for rule in root.iter("Rule"):
        parts = [part for part in rule if isinstance(part.tag, str)]
        if rule.get("groupRelation") != "and" or not parts:
            continue
        names = [n for e in (rule, *parts) if (n := e.attrib.pop("name", ""))]
        if names:
            name = next((n for n in names if TECHNIQUE.search(n)), names[0])
            parts[-1].set("name", name)


def current_name(name: str) -> str:
    """Return a rule name with its technique named as ATT&CK does now."""
    found = TECHNIQUE.search(name)
    if not found or found[1] not in techniques():
        return name
    wanted = f"technique_name={techniques()[found[1]]}"
    return re.sub(r"technique_name=.*?(?=,\w+=|$)", lambda _: wanted, name)


def label(module: str, root: ET.Element) -> list[int | None]:
    """Name a module's rules after their technique.

    Args:
        module: The module's path, as sysmon/attack.csv has it.
        root: The module, changed in place.

    Returns:
        The sysmon/attack.csv row each rule took, by its place among the
        module's rows, or None for a rule no row matches.
    """
    rows = attack_rows().get(module, [])
    taken: list[int | None] = []
    for rule in unlabelled(root):
        text = condition_text(rule)
        found = next((i for i, (match, _) in enumerate(rows) if match in text), None)
        taken.append(found)
        if found is not None and rows[found][1]:
            rule.set("name", rows[found][1])
    for node in root.iter():
        if node.get("name"):
            node.set("name", current_name(node.get("name", "")))
    return taken


def full_name(name: str, module: str) -> str:
    """Return a rule name with its module's file name, unless it has a `rule=`.

    sysmon-modular's AI agent hook rules do.
    """
    if re.search(r"(^|,)rule=", name):
        return name
    return f"{name},rule={Path(module).stem}"


@functools.cache
def corrections() -> dict[str, list[tuple[str, str]]]:
    """Return each module's (from, to) texts from sysmon/corrections.yaml."""
    found: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for row in load("corrections.yaml")["corrections"]:
        found[row["module"]].append((row["from"], row["to"]))
    return found


def read_module(path: str, source: Path) -> tuple[ET.Element, bool]:
    """Return a module as the build uses it, and whether that differs from its file.

    Args:
        path: The module's path, as sysmon/corrections.yaml has it.
        source: The file to read.

    Returns:
        The module, and True where a correction or a path test changed it.

    Raises:
        ValueError: If a correction's text is gone, or an image load test on
            OriginalFileName has no path form.
    """
    original = source.read_text(encoding="utf-8")
    text = original
    for wrong, right in corrections().get(path, []):
        if wrong not in text:
            raise ValueError(f"{path} no longer has {wrong}: see corrections.yaml")
        text = text.replace(wrong, right)
    if path.startswith(IMAGE_LOAD_DIR):
        try:
            text = name_by_path(text)
        except ValueError as error:
            error.add_note(path)
            raise
    parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
    return ET.fromstring(text, parser), text != original


def priority(path: str) -> int:
    """Return a module's merge priority, where the highest merges first."""
    if path in CATCH_ALL:
        return -CATCH_ALL.index(path) - 1
    return int(path in FIRST)


def merge(modules: Sequence[tuple[str, Path]], output: Path) -> None:
    """Merge module files, each at its path under one tree, into a Sysmon config.

    A rule named after its ATT&CK technique has its module file in its name too.
    The installer takes the technique off a host that wants no labels.

    Args:
        modules: Each module's path in the tree, and its file.
        output: The config to write.
    """
    with tempfile.TemporaryDirectory() as scratch:
        tree = Path(scratch)
        order = tree / "order.csv"
        with order.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(["filepath", "priority"])
            for path, source in modules:
                target = tree / path
                target.parent.mkdir(parents=True, exist_ok=True)
                module, changed = read_module(path, source)
                before = ET.tostring(module)
                label(path, module)
                name_last(module)
                for rule in module.iter():
                    if "technique_id=" in rule.get("name", ""):
                        rule.set("name", full_name(rule.get("name", ""), path))
                changed |= before != ET.tostring(module)
                if changed:
                    ET.ElementTree(module).write(target, encoding="utf-8")
                else:
                    shutil.copyfile(source, target)
                # Sysmon tags an event with the first rule that matches it.
                writer.writerow([path, priority(path)])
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


def write_all(folder: Path) -> list[Path]:
    """Write every level, DNS tier and overlay to a folder.

    Args:
        folder: Where they go, sysmon/ for the ones in the repo.

    Returns:
        The files written.
    """
    written = []

    def place(reference: Path) -> Path:
        written.append(folder / reference.relative_to(SYSMON))
        written[-1].parent.mkdir(parents=True, exist_ok=True)
        return written[-1]

    for level in LEVELS:
        render(level, place(reference(level)))
    for tier in dns_tiers()["tiers"]:
        render_dns(tier, place(dns_reference(tier)))
    for name in overlays():
        render_overlay(name, place(overlay_reference(name)))
    return written


def main() -> None:
    """Rewrite the committed configs: every level, DNS tier and overlay."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["render"])
    parser.parse_args()
    for path in write_all(SYSMON):
        print(f"wrote {path.relative_to(HERE.parent)}")


if __name__ == "__main__":
    main()
