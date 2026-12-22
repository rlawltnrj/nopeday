"""What the user does not want to see again. It is left out of a scan, but always counted."""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import os
import pwd
import re
from dataclasses import dataclass
from pathlib import Path

from .record import ID
from .scan import Hit, Scan


@dataclass(frozen=True)
class Choice:
    what: str  # a CVE or GHSA ID, or a folder
    since: str
    reason: str = ""

    @property
    def is_id(self) -> bool:
        return bool(ID.fullmatch(self.what))

    def covers(self, ident: str, exploited: str | None) -> bool:
        # Somebody who judged it harmless did not know yet that it would be used in attacks. CISA's list can be days late.
        return self.what == ident and not (
            exploited and exploited >= str(dt.date.fromisoformat(self.since) - dt.timedelta(days=2))
        )

    def holds(self, path: str) -> bool:
        return not self.is_id and any(
            path == f or path.startswith(f + "/") for f in {self.what, os.path.realpath(self.what)}
        )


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
        choices = [
            Choice(str(d["what"]), str(dt.date.fromisoformat(d["since"])), str(d.get("reason") or "")) for d in data
        ]
        if any(c.since < "2000" for c in choices):
            raise ValueError("since")
        if odd := [c.what for c in choices if not c.is_id and not re.fullmatch(r"/.*[^/]", c.what)]:
            raise ValueError(repr(odd[0]))
        return choices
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


def hides(choices: list[Choice], h: Hit) -> bool:
    f = h.finding
    if not f.image and any(c.holds(p) for c in choices for p in (f.where, f.root)):
        return True
    out = {i for i in h.ids if any(c.covers(i, h.exploited) for c in choices)}
    cves = {i for i in h.ids if i.startswith("CVE-")}
    return bool(out - cves or (cves and cves <= out))  # the whole advisory, or each of its CVEs


def apply(result: Scan, choices: list[Choice]) -> None:
    """Moves these out of the result, to where they are still counted."""
    if not choices:
        return
    result.hidden = [h for h in result.hits if hides(choices, h)]
    gone = {id(h) for h in result.hidden}
    result.hits = [h for h in result.hits if id(h) not in gone]
    result.left_out = {h.ids[0] for h in result.hidden}  # counted like those that are shown
    shown = {i for h in result.hits for i in h.ids}  # an ID that is shown in spite of the choice also counts
    unwanted = {c.what for c in choices} - shown
    for key, (finding, cves) in list(result.updates.items()):
        result.left_out |= unwanted & set(cves)
        kept = [c for c in cves if c not in unwanted]
        if kept:
            result.updates[key] = (finding, kept)
        else:
            del result.updates[key]
    quiet = [n for n in result.notes if any(c.holds(result.places.get(n, "")) for c in choices)]
    result.notes = [n for n in result.notes if n not in quiet]
    result.remarks += quiet
