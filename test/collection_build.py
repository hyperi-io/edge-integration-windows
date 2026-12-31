"""Build the Ansible collection, hyperi-windows-<version>.tar.gz, from HEAD.

The roles run this repo's scripts, and a collection has to hold every file it uses.
"""

import argparse
import io
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).parent.parent
# Where each file the roles copy to a host goes, under files/ in the collection.
FILES = {
    "sysmon": (
        "Install-HyperiSysmon.ps1",
        "hyperi-profiles.json",
        "hyperi-sysmon-*.xml",
        "overlays/*/*.xml",
    ),
    "wef": ("*.ps1", "*.xml", "*.csv", "*.json"),
    "tls": ("*.ps1",),
    "shared": ("pin.json", "compliance/compliance.json"),
}


def lay_out(source: Path, target: Path) -> None:
    """Write the collection's files from a tree of this repo.

    Raises:
        FileExistsError: If the target has files, which would stay among the new.
    """
    if target.exists() and any(target.iterdir()):
        raise FileExistsError(f"{target} has files. Delete it first")
    shutil.copytree(source / "ansible", target, dirs_exist_ok=True)
    (target / "shared").mkdir()
    for name in ("profiles.yml", "names.json"):
        shutil.copy(source / "shared" / "ansible" / name, target / "shared")
    shutil.copytree(source / "LICENSES", target / "LICENSES")
    shutil.copy(source / "LICENSE", target)
    shutil.copy(source / "NOTICE", target)
    # MITRE's terms go with each copy of its technique ids.
    terms = Path("shared", "attack", "LICENSE-MITRE.txt")
    (target / terms).parent.mkdir()
    shutil.copy(source / terms, target / terms)
    for folder, patterns in FILES.items():
        for pattern in patterns:
            found = sorted((source / folder).glob(pattern))
            if not found:
                raise FileNotFoundError(f"nothing matches {folder}/{pattern}")
            for path in found:
                copy = target / "files" / path.relative_to(source)
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, copy)


def version() -> str:
    """Return the version of HEAD, a release's own number or a build after it."""
    tag = git("describe", "--tags", "--match", "v*").decode().strip()
    return tag.removeprefix("v")


def git(*arguments: str) -> bytes:
    """Return what a git command in this repo prints."""
    return subprocess.run(
        ["git", *arguments], cwd=ROOT, stdout=subprocess.PIPE, check=True
    ).stdout


def main() -> None:
    """Build the tarball in the repo's root, or lay the working tree out."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--folder", type=Path, help="write the working tree's files there instead"
    )
    given = parser.parse_args()
    if given.folder:
        lay_out(ROOT, given.folder)
        return
    with tempfile.TemporaryDirectory() as folder:
        tree, target = Path(folder, "tree"), Path(folder, "collection")
        # git archive writes the version into the TLS check and skips untracked files.
        with tarfile.open(fileobj=io.BytesIO(git("archive", "HEAD"))) as archive:
            archive.extractall(tree, filter="data")
        lay_out(tree, target)
        galaxy = target / "galaxy.yml"
        text = galaxy.read_text(encoding="utf-8")
        line = f"version: {version()}"
        text, changed = re.subn(r"^version: .*$", line, text, flags=re.MULTILINE)
        if changed != 1:
            raise ValueError(f"{changed} version lines in galaxy.yml")
        galaxy.write_text(text, encoding="utf-8", newline="\n")
        subprocess.run(
            ["ansible-galaxy", "collection", "build", "--force", str(target)],
            cwd=ROOT,
            check=True,
        )


if __name__ == "__main__":
    main()
