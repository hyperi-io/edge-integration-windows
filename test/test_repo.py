"""What the repo may track, and what its release zip has.

The Sysinternals licence does not allow publishing Sysmon for others to copy,
so an installer or driver must never reach the repo or the release zip.
"""

import csv
import hashlib
import json
import re
import subprocess
import warnings
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
BINARY_SUFFIXES = {".exe", ".msi", ".msu", ".cab", ".dll", ".sys"}


def tracked() -> list[Path]:
    """Return every file git tracks."""
    listing = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    ).stdout
    return [ROOT / name for name in listing.split("\0") if name]


def unreadable(line: str) -> bool:
    """Return whether Windows PowerShell 5.1 can't read a line.

    It counts the brackets of a pattern in "$([regex]...)" as its own.
    """
    inside = re.search(r'"[^"\']*\$\(\[regex\](.*)', line)
    texts = re.findall(r"'([^']*)'", inside[1]) if inside else []
    return any(text.count("(") != text.count(")") for text in texts)


def test_windows_powershell_can_read_each_script() -> None:
    assert unreadable("\"$url $([regex]::Match($shown, 'D:\\([^ ]*').Value)\"")
    found = [
        f"{path.relative_to(ROOT)}:{number}"
        for path in tracked()
        if path.suffix == ".ps1"
        for number, line in enumerate(path.read_text("utf-8-sig").splitlines(), 1)
        if unreadable(line)
    ]
    assert found == [], "assign the match to a variable first"


def test_no_windows_binary_is_tracked() -> None:
    files = tracked()
    assert files, "git lists no tracked files"
    named = [p for p in files if p.suffix.lower() in BINARY_SUFFIXES]
    # Executables, DLLs and drivers start with the MZ header, whatever their name.
    headed = [p for p in files if p.is_file() and p.read_bytes()[:2] == b"MZ"]
    assert named + headed == []


@pytest.mark.parametrize(
    ("path", "attribute", "value"),
    [
        ("tls/Invoke-HyperiTlsCheck.ps1", "export-subst", "set"),
        ("tls/Invoke-HyperiTlsCheck.ps1", "export-ignore", "unspecified"),
        ("shared/pin.json", "export-ignore", "unspecified"),
        ("shared", "export-ignore", "unspecified"),
        ("shared/compliance", "export-ignore", "unspecified"),
        ("shared/compliance/compliance.json", "export-ignore", "unspecified"),
        ("shared/attack/attack.json", "linguist-generated", "set"),
        ("sysmon/overlays/low/hyperi-overlay-web.xml", "linguist-generated", "set"),
        ("sysmon/attack.csv", "linguist-generated", "unspecified"),
        ("wef/hyperi-wef-attack.csv", "linguist-generated", "set"),
        ("wef/hyperi-wef-medium.xml", "linguist-generated", "set"),
        ("shared/attack/LICENSE-MITRE.txt", "export-ignore", "unspecified"),
        ("shared/compliance/cases", "export-ignore", "set"),
        ("shared/compliance/examples", "export-ignore", "set"),
        ("ansible/roles", "export-ignore", "unspecified"),
        ("shared/ansible/shared/names.json", "export-ignore", "unspecified"),
        ("shared/ansible/shared/cases.json", "export-ignore", "set"),
        ("LICENSES", "export-ignore", "unspecified"),
        ("shared/rules", "export-ignore", "set"),
        ("shared/scripts", "export-ignore", "set"),
        ("scripts", "export-ignore", "set"),
        ("settings-own.json", "export-ignore", "set"),
        ("test", "export-ignore", "set"),
    ],
)
def test_the_release_zip_attributes(path: str, attribute: str, value: str) -> None:
    said = subprocess.run(
        ["git", "check-attr", attribute, "--", path],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    ).stdout
    assert said == f"{path}: {attribute}: {value}\n"


def test_the_release_zip_has_its_version_in_the_script(tmp_path: Path) -> None:
    name = "tls/Invoke-HyperiTlsCheck.ps1"
    (tmp_path / "tls").mkdir()
    for path in (name, ".gitattributes"):
        (tmp_path / path).write_bytes((ROOT / path).read_bytes())
    who = ("-c", "user.name=test", "-c", "user.email=test@example.com")
    for command in (
        ["init", "-q"],
        ["add", "-A"],
        [*who, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "test"],
        ["-c", "tag.gpgsign=false", "tag", "v9.8.7"],
        ["archive", "--format=zip", "--output=release.zip", "HEAD"],
    ):
        subprocess.run(["git", *command], cwd=tmp_path, check=True)
    with zipfile.ZipFile(tmp_path / "release.zip") as release:
        assert b"$ProductVersion = 'v9.8.7' -replace" in release.read(name)


def test_every_shared_file_is_the_one_its_pin_names() -> None:
    folder = ROOT / "shared"
    pin = json.loads((folder / "pin.json").read_text(encoding="utf-8"))
    found = {
        path.relative_to(folder).as_posix(): hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
        for path in tracked()
        if folder in path.parents and path != folder / "pin.json"
    }
    assert found == pin["files"], "change it in hyperi-agent, never here"


def test_the_shared_workflow_is_unchanged() -> None:
    ours = ROOT / ".github" / "workflows" / "shared-files.yml"
    copy = ROOT / "shared" / "rules" / "workflow" / "shared-files.yml"
    assert ours.read_bytes() == copy.read_bytes(), f"copy {copy} over {ours}"


def test_ci_runs_every_test_file() -> None:
    steps = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    names = {path.name for path in (ROOT / "test").glob("test_*.py")}
    assert not {name for name in names if name not in steps}


def test_release_notes_hide_each_commit_type_with_no_heading() -> None:
    config = json.loads((ROOT / ".releaserc.json").read_text(encoding="utf-8"))
    options = dict(plugin for plugin in config["plugins"])
    notes = options["@semantic-release/release-notes-generator"]
    bare = [row for row in notes["presetConfig"]["types"] if "section" not in row]
    assert bare, "no commit type is hidden"
    # The preset lists a type under any other key, such as `hidden`, with no warning.
    assert all(row == {"type": row["type"], "effect": "hidden"} for row in bare)


def test_the_tls_check_names_its_lists() -> None:
    script = (ROOT / "tls" / "Invoke-HyperiTlsCheck.ps1").read_text(encoding="utf-8")
    lists = ROOT / "shared" / "compliance" / "compliance.json"
    digest = hashlib.sha256(lists.read_bytes()).hexdigest()
    assert f"$ListsHash = '{digest}'" in script, "run scripts/regenerate-shared.sh"


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("sysmon/attack.csv", ("module", "match")),
        ("wef/hyperi-wef-attack.csv", ("channel", "provider", "event_id")),
    ],
)
def test_a_technique_list_has_whole_rows_and_no_two_alike(
    name: str, key: tuple[str, ...]
) -> None:
    with (ROOT / name).open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle, restkey="extra", restval="missing"))
    assert rows
    assert [r for r in rows if "extra" in r or "missing" in r.values()] == []
    keys = [tuple(row[column] for column in key) for row in rows]
    assert len(keys) == len(set(keys))


def sysmon_techniques() -> set[str]:
    """Return the technique ids in the names of the Sysmon configs' rules."""
    found: set[str] = set()
    for path in (ROOT / "sysmon").rglob("hyperi-*.xml"):
        for node in ET.parse(path).iter():
            found.update(re.findall(r"technique_id=([^,]*)", node.get("name", "")))
    return found


def wef_techniques() -> set[str]:
    """Return the technique ids of the WEF lookup file."""
    found: set[str] = set()
    path = ROOT / "wef" / "hyperi-wef-attack.csv"
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            assert row["technique_ids"], f"{row} names no technique"
            found.update(row["technique_ids"].split())
    return found


@pytest.mark.parametrize("techniques", [sysmon_techniques, wef_techniques])
def test_every_technique_is_known(techniques: Callable[[], set[str]]) -> None:
    table = ROOT / "shared" / "attack" / "attack.json"
    lists = json.loads(table.read_text(encoding="utf-8"))
    found = techniques()
    assert found
    old = found & lists["retired"].keys()
    assert not found - lists["techniques"].keys() - old, "ATT&CK has no such id"
    now = {i: lists["retired"][i]["now"] for i in sorted(old)}
    assert all(now.values()), f"retired with no replacement: {now}"
    if now:
        warnings.warn(f"retired, with a replacement: {now}", stacklevel=1)


# The "agents are a last resort" banner is the same text in edge-integration-windows,
# edge-integration-linux, edge-integration-macos and hyperi-agent. Change all four
# together and update this.
BANNER_SHA256 = "486b261e72bdfd72d859bdc5f08e7fae5d18666732f9f1bd7708e5c34ac3be41"


def test_readme_banner_matches_the_other_repos() -> None:
    lines = (
        (Path(__file__).parent.parent / "README.md")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    start = next(
        i
        for i, line in enumerate(lines)
        if line.startswith("> **Agents are a last resort.**")
    )
    block = []
    for line in lines[start:]:
        if not line.startswith(">"):
            break
        block.append(line)
    digest = hashlib.sha256(("\n".join(block) + "\n").encode("utf-8")).hexdigest()
    assert digest == BANNER_SHA256
