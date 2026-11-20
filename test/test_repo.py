"""No Windows binary is tracked.

The Sysinternals licence does not allow publishing Sysmon for others to copy,
so an installer or driver must never reach the repo or the release zip.
"""

import hashlib
import subprocess
from pathlib import Path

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


# The "agents are a last resort" banner is the same text in edge-integration-windows,
# edge-integration-linux and hyperi-agent. Change all three together and update this.
BANNER_SHA256 = "359a0dde9503b4e9bc8da370e8984d073867d0ea05e2c613ffa5bbcac0a31469"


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
