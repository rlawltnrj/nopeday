"""Is there a newer nopeday, and which command brings it? It is only run after a yes, like every update."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

from . import __version__, fix
from .net import Client, SourceError
from .updates import Update

LATEST = "https://api.github.com/repos/rlawltnrj/nopeday/releases/latest"


def _numbers(version: str) -> tuple[int, ...] | None:
    found = re.fullmatch(r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})", version)
    return tuple(map(int, found.groups())) if found else None


def newer(client: Client) -> str | None:
    """The number of a newer version, "" if there is none, None if nobody knows. Asked once a day."""
    try:
        data: Any = client.get(LATEST, ttl=86400)
    except SourceError:
        return None
    latest, mine = _numbers(str(data.get("tag_name"))) if isinstance(data, dict) else None, _numbers(__version__)
    if not latest or not mine:
        return None
    return ".".join(map(str, latest)) if latest > mine else ""


def command() -> tuple[str, ...]:
    """What updates this installation, or () if it was installed in another way."""
    home = Path(sys.prefix)
    for mark, how in (("uv-receipt.toml", ("uv", "tool", "upgrade", "nopeday")), ("pipx_metadata.json", ("pipx", "upgrade", "nopeday"))):
        if (home / mark).is_file() and fix.can_run(Update((how,)), str(home)):
            return how
    return ()
