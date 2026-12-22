"""Debian's security tracker, brought into the same shape as Ubuntu's file."""

from __future__ import annotations

import re
from typing import Any

from .lang import N
from .net import Client, SourceError
from .ubuntu import Status, Tracker
from .versions import BadVersion, satisfies

URL = "https://security-tracker.debian.org/tracker/data/json"
_ELSEWHERE = re.compile(r"nodesource|pgdg|\+0~20\d{6}")  # NodeSource, PostgreSQL, Sury (PHP)
_WHY = {"ignored": N("no fix is planned"), "postponed": N("the fix was postponed")}


class DebianTracker(Tracker):
    distribution = "Debian"

    @classmethod
    def load(cls, client: Client, codename: str) -> DebianTracker:
        raw = client.get(URL, ttl=6 * 3600, timeout=90)
        if not isinstance(raw, dict):
            raise SourceError("Debian's security tracker sent something unexpected")
        packages: dict[str, Any] = {}
        cves: dict[str, Any] = {}
        releases = set()
        for source, entries in raw.items():
            own: dict[str, Any] = {}
            versions: dict[str, Any] = {}
            for cve, info in entries.items() if isinstance(entries, dict) else []:
                here = (info.get("releases") or {}).get(codename) if isinstance(info, dict) else None
                releases |= set((info or {}).get("releases") or {})
                if not isinstance(here, dict) or not cve.startswith("CVE-"):
                    continue
                fixed = str(here.get("fixed_version") or "")
                state = {"resolved": "fixed", "open": "vulnerable"}.get(str(here.get("status")), "undecided")
                if state == "fixed" and fixed in ("0", ""):
                    state, fixed = "not-vulnerable", ""
                note = _WHY.get(str(here.get("nodsa_reason")), "") or str(here.get("nodsa") or "")
                own[cve] = {"status": state, "source_fixed_version": fixed, "note": note}
                versions |= {str(v): {} for v in (here.get("repositories") or {}).values()}
                urgency = str(here.get("urgency") or "").strip("*")
                cves.setdefault(cve, {"description": str(info.get("description") or ""),
                                      "ubuntu_priority": urgency if urgency in ("low", "medium", "high") else
                                      "low" if urgency == "unimportant" else ""})  # fmt: skip
            if own:
                packages[source] = {"cves": own, "source_versions": versions}
        if codename not in releases:
            raise SourceError(f"Debian's security tracker does not cover {codename}")
        return cls("", packages, cves)

    def is_own_version(self, source: str, version: str) -> bool:
        """
        The tracker lists only the current versions. An older one is an update that is missing; a newer one
        was built by somebody else, or is a backport the tracker does not follow.
        """
        if _ELSEWHERE.search(version):
            return False
        known = list((self.packages.get(source) or {}).get("source_versions") or {})
        try:
            return any(satisfies("dpkg", version, [("<=", v)]) for v in known)
        except BadVersion:
            return False

    def status(self, source: str, cve: str) -> Status | None:
        found = super().status(source, cve)
        if found and found.state == "vulnerable":
            found.note = str(self.packages[source]["cves"][cve].get("note") or "")
        return found
