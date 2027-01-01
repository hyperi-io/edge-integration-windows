"""Write hyperi-profiles.json, which tells an installer what each profile brings."""

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

PROFILES = Path(__file__).parent.parent / "shared" / "rules" / "profiles"


def shared(kind: str) -> list[Mapping[str, Any]]:
    """Return the shared profile names of one kind, `labels` or `services`.

    Raises:
        ValueError: If the file has another format.
    """
    path = PROFILES / f"{kind}.json"
    file = json.loads(path.read_text(encoding="utf-8"))
    if file["format"] != 1:
        raise ValueError(f"{path} has format {file['format']}, and this build reads 1")
    return file[kind]


def render(
    writer: str, levels: Sequence[str], brings: Mapping[str, Sequence[str]]
) -> str:
    """Return the file's text, a name to a line.

    Args:
        writer: The script that writes the file.
        levels: The levels, lightest first.
        brings: What each other profile brings, empty where that is nothing here.
    """
    lines = [
        f"    {json.dumps(name)}: {json.dumps(brought)}"
        for name, brought in sorted(brings.items())
    ]
    return "\n".join(
        [
            "{",
            f'  "about": "Written by {writer} from shared/rules/profiles.",',
            f'  "levels": {json.dumps(levels)},',
            '  "profiles": {',
            ",\n".join(lines),
            "  }",
            "}",
            "",
        ]
    )
