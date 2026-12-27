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
import yaml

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
        ("compliance/compliance.json", "export-ignore", "unspecified"),
        ("compliance/README.md", "linguist-generated", "set"),
        ("attack/attack.json", "linguist-generated", "set"),
        ("sysmon/dns/hyperi-dns-full.xml", "linguist-generated", "set"),
        ("sysmon/attack.csv", "linguist-generated", "unspecified"),
        ("attack/LICENSE-MITRE.txt", "export-ignore", "unspecified"),
        ("compliance/cases", "export-ignore", "set"),
        ("compliance/config-cases", "export-ignore", "set"),
        ("compliance/services", "export-ignore", "set"),
        ("compliance/defaults", "export-ignore", "set"),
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


def test_the_shared_lists_are_one_release() -> None:
    folder = ROOT / "compliance"
    lists = json.loads((folder / "compliance.json").read_text(encoding="utf-8"))

    def read(path: Path) -> object:
        # BaseLoader keeps a date and a number as text, so both sides go through it.
        return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)  # noqa: S506

    def as_text(value: object) -> object:
        return yaml.load(json.dumps(value), Loader=yaml.BaseLoader)  # noqa: S506

    for name in ("names", "checks"):
        assert as_text(lists[name]) == read(folder / f"{name}.yaml"), name
    for name in ("profiles", "defaults", "services"):
        found = {path.stem: read(path) for path in (folder / name).glob("*.yaml")}
        assert as_text(lists[name]) == found, name

    script = (ROOT / "tls" / "Invoke-HyperiTlsCheck.ps1").read_text(encoding="utf-8")
    digest = hashlib.sha256((folder / "compliance.json").read_bytes()).hexdigest()
    assert f"$ListsHash = '{digest}'" in script, "update $ListsHash with the copy"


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


# hyperi-agent makes attack/attack.json. Update this with each new copy.
ATTACK_SHA256 = "c7aaae914187e6ad4c6047cb302121e50d93b2eefd159824545f12018ace1701"


def test_the_technique_list_is_an_unedited_copy() -> None:
    copy = (ROOT / "attack" / "attack.json").read_bytes()
    assert hashlib.sha256(copy).hexdigest() == ATTACK_SHA256


@pytest.mark.parametrize("techniques", [sysmon_techniques, wef_techniques])
def test_every_technique_is_known(techniques: Callable[[], set[str]]) -> None:
    lists = json.loads((ROOT / "attack" / "attack.json").read_text(encoding="utf-8"))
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
