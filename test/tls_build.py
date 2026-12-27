"""Write the hash of the shared TLS lists into the check, which rejects any others."""

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
LISTS = ROOT / "shared" / "compliance" / "compliance.json"
CHECK = ROOT / "tls" / "Invoke-HyperiTlsCheck.ps1"


def render() -> str:
    """Return the check's text with the hash of the lists in the repo.

    Raises:
        ValueError: If the script doesn't have one line for it.
    """
    digest = hashlib.sha256(LISTS.read_bytes()).hexdigest()
    text, found = re.subn(
        r"(?m)^\$ListsHash = '[0-9a-f]{64}'$",
        f"$ListsHash = '{digest}'",
        CHECK.read_text(encoding="utf-8"),
    )
    if found != 1:
        raise ValueError(f"{CHECK} has {found} $ListsHash lines")
    return text


if __name__ == "__main__":
    CHECK.write_text(render(), encoding="utf-8", newline="\n")
