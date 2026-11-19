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
import shutil
import subprocess
import tempfile
import tomllib
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent
SYSMON = HERE.parent / "sysmon"
CACHE = HERE / ".cache"
LEVELS = ("low", "medium", "high")
UPSTREAM = "sysmon-modular"
OURS = "hyperi"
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
    """Return a checkout of sysmon-modular at the pinned commit.

    Raises:
        RuntimeError: If the checkout is not at the pinned commit.
    """
    commit = pin()["commit"]
    path = CACHE / f"sysmon-modular-{commit[:12]}"
    if not path.exists():
        CACHE.mkdir(exist_ok=True)
        staging = Path(tempfile.mkdtemp(dir=CACHE))
        run(["git", "init", "--quiet"], cwd=staging)
        run(
            ["git", "fetch", "--quiet", "--depth", "1", pin()["repo"], commit],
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


def render(level: str, output: Path) -> None:
    """Merge the modules selected for a level into one Sysmon config."""
    roots = {UPSTREAM: upstream(), OURS: SYSMON / "modules"}
    with tempfile.TemporaryDirectory() as scratch:
        tree = Path(scratch)
        for module in selection():
            if level not in module.levels:
                continue
            target = tree / module.path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(roots[module.source] / module.path, target)
        run(
            [
                str(tool()),
                "merge",
                "--base-path",
                str(tree),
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
