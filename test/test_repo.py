"""No Windows binary is tracked.

The Sysinternals licence does not allow publishing Sysmon for others to copy,
so an installer or driver must never reach the repo or the release zip.
"""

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
