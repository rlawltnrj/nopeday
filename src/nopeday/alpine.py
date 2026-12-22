"""Alpine's security database: which version of each package fixed which CVE. It does not list what is unfixed."""

from __future__ import annotations

from typing import Any

from .net import Client, SourceError
from .ubuntu import Tracker

URL = "https://secdb.alpinelinux.org/{}/{}.json"


class AlpineTracker(Tracker):
    distribution = "Alpine"
    scheme = "apk"

    @classmethod
    def load(cls, client: Client, codename: str) -> AlpineTracker:
        packages: dict[str, Any] = {}
        cves: dict[str, Any] = {}
        for repository in ("main", "community"):
            data = client.get(URL.format(codename, repository), ttl=6 * 3600, timeout=60)
            if not isinstance(data, dict):
                raise SourceError(f"Alpine has no security data for {codename}")
            for item in data.get("packages") or []:
                package = item.get("pkg") if isinstance(item, dict) else None
                fixes = package.get("secfixes") if isinstance(package, dict) else None
                own = packages.setdefault(str(package["name"]), {"cves": {}})["cves"] if isinstance(fixes, dict) else {}
                for version, ids in (fixes or {}).items():
                    for text in ids if isinstance(ids, list) else []:
                        for cve in (w for w in str(text).split() if w.startswith("CVE-")):
                            state = "not-vulnerable" if version == "0" else "fixed"
                            own[cve] = {"status": state, "source_fixed_version": "" if version == "0" else version}
                            cves.setdefault(cve, {})
        return cls("", packages, cves)

    def is_own_version(self, source: str, version: str) -> bool:
        return True
