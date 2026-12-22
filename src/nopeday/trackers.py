"""The security data of the distribution a machine or an image runs."""

from __future__ import annotations

import re

from .alpine import AlpineTracker
from .debian import DebianTracker
from .net import Client, SourceError
from .ubuntu import Tracker

SUPPORTED = ("ubuntu", "debian", "alpine")


def load(client: Client, system: tuple[str, str]) -> Tracker:
    ident, release = system
    if not re.fullmatch(r"[a-z0-9.]{2,30}", release):
        raise SourceError(f"unknown release {release!r}")
    if ident == "ubuntu":
        return Tracker.load(client, release)
    if ident == "debian":
        return DebianTracker.load(client, release)
    if ident == "alpine":
        return AlpineTracker.load(client, release)
    raise SourceError(f"there is no security data for {ident} here yet")
