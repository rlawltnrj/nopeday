"""What the user does not want to see again. It is left out of a scan, but always counted."""

from __future__ import annotations

import dataclasses
import json
import os
import pwd
from dataclasses import dataclass
from pathlib import Path

from .record import ID
from .scan import Hit, Scan


@dataclass(frozen=True)
class Choice:
    what: str  # a CVE or GHSA ID, or a folder
    since: str
    reason: str = ""

    def covers(self, h: Hit) -> bool:
        if ID.fullmatch(self.what):
            # Somebody who judged it harmless did not know yet that it would be used in attacks.
            return self.what in h.ids and not (h.exploited and h.exploited >= self.since)
        return not h.finding.image and any(self.holds(p) for p in (h.finding.where, h.finding.root))

    def holds(self, path: str) -> bool:
        return any(path == f or path.startswith(f + "/") for f in {self.what, os.path.realpath(self.what)})


def file() -> Path:
    """Under sudo, the choices of the person who typed it count."""
    uid = os.environ.get("SUDO_UID", "")
    if os.geteuid() == 0 and uid.isdigit() and int(uid):
        return Path(pwd.getpwuid(int(uid)).pw_dir) / ".config/nopeday/ignore.json"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "nopeday" / "ignore.json"


def load() -> list[Choice]:
    """ValueError: the file is there, but cannot be understood."""
    try:
        data = json.loads(file().read_text(encoding="utf-8"))
        return [Choice(str(d["what"]), str(d["since"]), str(d.get("reason") or "")) for d in data]
    except FileNotFoundError:
        return []
    except (OSError, KeyError, TypeError, AttributeError) as exc:
        raise ValueError(str(exc)) from exc


def save(choices: list[Choice]) -> None:
    path = file()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    part = path.with_suffix(".part")
    part.write_text(
        json.dumps([dataclasses.asdict(c) for c in choices], indent=1, ensure_ascii=False), encoding="utf-8"
    )
    part.chmod(0o600)
    part.replace(path)


def apply(result: Scan, choices: list[Choice]) -> list[Hit]:
    """Takes these out of the result and returns them."""
    if not choices:
        return []
    hidden = [h for h in result.hits if any(c.covers(h) for c in choices)]
    gone = {id(h) for h in hidden}
    result.hits = [h for h in result.hits if id(h) not in gone]
    left = {i for h in result.hits for i in h.ids}  # an ID that is shown again must also count again
    unwanted = {c.what for c in choices} - left
    for key, (finding, cves) in list(result.updates.items()):
        kept = [c for c in cves if c not in unwanted]
        if kept:
            result.updates[key] = (finding, kept)
        else:
            del result.updates[key]
    result.notes = [n for n in result.notes if not any(c.holds(result.places.get(n, "")) for c in choices)]
    return hidden
