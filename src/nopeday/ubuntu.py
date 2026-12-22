"""Ubuntu's own answer for every CVE and package of one release, read from the daily file Canonical publishes."""

from __future__ import annotations

import json
import lzma
from dataclasses import dataclass, field
from typing import Any

from .lang import N
from .net import Client, SourceError

URL = "https://security-metadata.canonical.com/oval/com.ubuntu.{}.pkg.json.xz"
MAX_JSON = 1_500_000_000


@dataclass
class Status:
    state: str  # fixed, vulnerable, not-vulnerable, undecided
    version: str = ""  # the first fixed version
    pro: bool = False  # the fix needs Ubuntu Pro
    note: str = ""


@dataclass
class Tracker:
    distribution = "Ubuntu"
    scheme = "dpkg"  # how versions compare
    published: str
    packages: dict[str, Any] = field(default_factory=dict)
    cves: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load(cls, client: Client, codename: str) -> Tracker:
        raw = client.fetch(URL.format(codename), ttl=6 * 3600, timeout=60)
        if raw is None:
            raise SourceError(f"Canonical has no security data for {codename}")
        try:
            text = lzma.LZMADecompressor(memlimit=1 << 30).decompress(raw, max_length=MAX_JSON)
            data = json.loads(text)
            issues = data["security_issues"]
            return cls(str(data.get("published_at") or "")[:16].replace("T", " "), data["packages"], issues["cves"])
        except (lzma.LZMAError, ValueError, KeyError, TypeError, MemoryError) as exc:
            raise SourceError(f"Ubuntu's security data could not be read ({type(exc).__name__})") from exc

    def knows(self, cve: str) -> bool:
        return cve in self.cves

    def tracked(self, cve: str) -> list[str]:
        return sorted(name for name, p in self.packages.items() if cve in (p.get("cves") or {}))

    def is_own_version(self, source: str, version: str) -> bool:
        return version in (self.packages.get(source, {}).get("source_versions") or {})

    def status(self, source: str, cve: str) -> Status | None:
        package = self.packages.get(source) or {}
        entry = (package.get("cves") or {}).get(cve)
        if not isinstance(entry, dict):
            return None
        fixed = str(entry.get("source_fixed_version") or "")
        pocket = str((package.get("source_versions") or {}).get(fixed, {}).get("pocket") or "")
        return Status(str(entry.get("status") or "undecided"), fixed, pro="esm" in pocket or "+esm" in fixed)


_WORDS = {"released": "fixed", "not-affected": "not-vulnerable", "needed": "vulnerable", "pending": "vulnerable",
          "deferred": "vulnerable", "ignored": "vulnerable", "active": "vulnerable"}  # fmt: skip
_NOTES = {"pending": N("the fix is prepared but not released"), "deferred": N("the fix was postponed"),
          "ignored": N("no fix is planned")}  # fmt: skip


def from_page(page: dict[str, Any], codename: str) -> dict[str, Status]:
    """The same answer from the web page of a single CVE, which is newer and has more words for "not yet"."""
    out = {}
    for package in page.get("packages") or []:
        for s in package.get("statuses") or []:
            word = str(s.get("status") or "")
            if s.get("release_codename") == codename and word != "DNE":
                state, text = _WORDS.get(word, "undecided"), str(s.get("description") or "")
                esm = "esm" in str(s.get("pocket") or "")
                note = _NOTES.get(word, "") or (text if state == "not-vulnerable" else "")
                out[str(package.get("name"))] = Status(state, text if state == "fixed" else "", esm, note)
    return out
