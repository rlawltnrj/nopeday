"""
The unattended check: which recent, exploited or already fixed vulnerabilities concern this machine?

It downloads the same public lists for everyone and compares them here. What is installed never leaves.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import judge, machine
from .net import Client, SourceError
from .record import Collector, Record
from .ubuntu import Status

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TIERS = ["urgent", "fixable", "watch", "minor"]
RANK = {"critical": 0, "high": 1, "medium": 2, "moderate": 2, "low": 3, "negligible": 4}


@dataclass
class Hit:
    ids: list[str]
    title: str
    severity: str
    published: str
    exploited: str | None
    finding: judge.Finding
    stopgaps: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.ids[0]}|{self.finding.what}|{self.finding.where}|{self.finding.verdict}"

    @property
    def tier(self) -> str:
        """urgent: in use, and exploited or serious and reachable. Otherwise by what can be done about it."""
        serious = RANK.get(self.severity, 2) <= 1
        if self.finding.verdict == judge.ACT and (self.exploited or serious and self.finding.network):
            return "urgent"
        if self.finding.fix:
            return "fixable"
        return "watch" if self.exploited or serious and self.finding.verdict == judge.ACT else "minor"

    def order(self) -> tuple:
        return (TIERS.index(self.tier), not self.exploited, RANK.get(self.severity, 2),
                judge.ORDER.index(self.finding.verdict))  # fmt: skip


@dataclass
class Scan:
    since: str
    hits: list[Hit] = field(default_factory=list)
    updates: dict[str, tuple[judge.Finding, list[str]]] = field(default_factory=dict)  # waiting security updates
    older_unfixed: int = 0
    examined: dict[str, int] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _windows(since: dt.date, today: dt.date, days: int = 7) -> list[tuple[dt.date, dt.date]]:
    out = []
    while since <= today:
        out.append((since, min(since + dt.timedelta(days=days - 1), today)))
        since += dt.timedelta(days=days)
    return out


def _advisories(client: Client, since: dt.date, today: dt.date, scan: Scan) -> list[dict]:
    """New npm and Python advisories. One week per request, so that a week never exceeds one page."""
    jobs = [(eco, a, b) for eco in ("npm", "pip") for a, b in _windows(since, today)]

    def load(job: tuple[str, dt.date, dt.date]) -> list[dict]:
        eco, a, b = job
        url = (f"https://api.github.com/advisories?type=reviewed&ecosystem={eco}&per_page=100"
               f"&published={a}..{b}")  # fmt: skip
        try:
            found = client.get(url)
        except SourceError as exc:
            scan.gaps.append(f"new {eco} advisories {a} to {b} could not be read: {exc}")
            return []
        found = [x for x in found if isinstance(x, dict)] if isinstance(found, list) else []
        if len(found) >= 100:
            if a == b:
                scan.gaps.append(f"more than 100 {eco} advisories on {a}; only the first 100 were compared")
            else:
                middle = a + (b - a) // 2
                return load((eco, a, middle)) + load((eco, middle + dt.timedelta(days=1), b))
        return found

    with ThreadPoolExecutor(6) as pool:
        lists = list(pool.map(load, jobs))
    return list({x["ghsa_id"]: x for page in lists for x in page if x.get("ghsa_id")}.values())


def _languages(
    client: Client, m: judge.Machine, since: dt.date, today: dt.date, kev: dict[str, str], scan: Scan
) -> None:
    advisories = _advisories(client, since, today, scan)
    scan.examined["new npm and Python advisories"] = len(advisories)
    reader = Collector(client)
    for advisory in advisories:
        record = Record(str(advisory["ghsa_id"]), cve=advisory.get("cve_id") or None)
        reader._github(record, advisory, "GitHub advisory")
        _judge_language(record, m, str(advisory.get("published_at") or "")[:10], kev, scan)


def _judge_language(record: Record, m: judge.Machine, published: str, kev: dict[str, str], scan: Scan) -> None:
    for component in record.components.values():
        for copy in m.inventory.copies.get((component.ecosystem, component.name), []):
            f = judge.judge_copy(copy, component, m.procs)
            if f and f.state in ("vulnerable", "unknown"):
                scan.hits.append(Hit([record.cve or record.id], record.title, record.severity, published,
                                     kev.get(record.cve or ""), f, [s.text for s in record.stopgaps]))  # fmt: skip


def _exploited(client: Client, m: judge.Machine, since: dt.date, kev: dict[str, str], scan: Scan) -> None:
    """
    Recently exploited CVEs, read from their own records. The project's advisory is often public weeks
    before the global database lists it, so the list above can miss exactly these.
    """
    recent = [c for c, added in kev.items() if added >= str(since)]
    known = {i for h in scan.hits for i in h.ids}
    names = {n.lower() for _, n in m.inventory.copies}  # Ubuntu's file covers the system packages

    def load(cve: str) -> None:
        try:
            data = client.get(f"https://cveawg.mitre.org/api/cve/{cve}")
        except SourceError as exc:
            scan.gaps.append(f"{cve} is being exploited, but its record could not be read: {exc}")
            return
        cna = ((data or {}).get("containers") or {}).get("cna") or {}
        words = {str(a.get(k) or "").lower() for a in cna.get("affected") or [] for k in ("product", "packageName")}
        words |= {w.split("/")[-1] for w in words}
        if cve in known or not words & names:
            return
        record = Collector(client, m.tracker).collect(cve)  # the same requests as "stopgap check"
        _judge_language(record, m, record.published, kev, scan)

    with ThreadPoolExecutor(6) as pool:
        list(pool.map(load, recent))
    scan.examined["recently exploited CVEs"] = len(recent)


def _ubuntu(m: judge.Machine, since: dt.date, kev: dict[str, str], scan: Scan) -> None:
    tracker = m.tracker
    if tracker is None or not m.packages:
        return
    count = 0

    def _recent(cve: str) -> bool:
        return cve in kev or str((tracker.cves.get(cve) or {}).get("published_at") or "")[:10] >= str(since)

    for source, entries in sorted(m.packages.items()):
        cves = (tracker.packages.get(source) or {}).get("cves") or {}
        for entry in entries:
            if machine.is_kernel_side_package(entry) or not tracker.is_ubuntu_version(source, entry.version):
                continue
            fresh: list[tuple[str, Status]] = []
            waiting: list[tuple[str, Status]] = []
            for cve in cves:
                status = tracker.status(source, cve)
                if status is None or status.state == "not-vulnerable":
                    continue
                count += 1
                if status.state == "fixed":
                    if judge.satisfies("ubuntu", entry.version, [("<", status.version)]):
                        waiting.append((cve, status))
                    continue
                if _recent(cve):
                    fresh.append((cve, status))
                else:
                    scan.older_unfixed += 1
            for group in (fresh, waiting):
                if not group:
                    continue
                newest = _newest_fix([s for _, s in group])
                finding = judge.judge_package(entry, newest, m, usage=any(_recent(c) for c, _ in group))
                if group is waiting:
                    scan.updates[f"{source} {entry.version}"] = (finding, [c for c, _ in group])
                for cve, status in group:
                    info = tracker.cves.get(cve, {})
                    published = str(info.get("published_at") or "")[:10]
                    if group is waiting and published < str(since) and cve not in kev:
                        continue  # counted under the waiting updates
                    f = finding if status is newest else dataclasses.replace(finding)
                    text = " ".join(str(info.get("description") or "").split()).replace("[Unknown description]", "")
                    scan.hits.append(Hit([cve], text[:140], str(info.get("ubuntu_priority") or ""), published,
                                         kev.get(cve), f, [str(info.get("mitigation") or "")]))  # fmt: skip
    scan.examined["Ubuntu CVE entries for installed packages"] = count


def _newest_fix(statuses: list[Status]) -> Status:
    best = statuses[0]
    for s in statuses[1:]:
        if s.version and judge.satisfies("ubuntu", s.version, [(">", best.version)]):
            best = s
    return best


def _kernel(client: Client, m: judge.Machine, scan: Scan) -> None:
    """The WSL kernel comes from Microsoft; the only useful question is whether a newer one exists."""
    if "microsoft" not in m.kernel.lower():
        return
    try:
        data: Any = client.get("https://api.github.com/repos/microsoft/WSL2-Linux-Kernel/releases/latest")
        latest = re.search(r"(\d+\.\d+\.\d+(?:\.\d+)?)", str((data or {}).get("tag_name")))
    except SourceError as exc:
        scan.gaps.append(f"the newest WSL kernel version could not be read: {exc}")
        return
    mine = re.match(r"\d+(?:\.\d+)+", m.kernel)
    if latest and mine and tuple(map(int, latest[1].split("."))) > tuple(map(int, mine[0].split("."))):
        scan.notes.append(f"The WSL kernel {mine[0]} is older than the newest release {latest[1]}: in Windows, run "
                          "wsl --update, then wsl --shutdown")  # fmt: skip


def _foreign_updates(scan: Scan) -> None:
    """Packages from other archives, such as a browser: no CVE list, but a waiting update is worth a line."""
    for name, old, new in machine.foreign_updates():
        scan.notes.append(
            f"{name} {old} can be updated to {new} (from its own archive; its CVEs are not in Ubuntu's data)"
        )


def scan(client: Client, m: judge.Machine, days: int, today: dt.date | None = None) -> Scan:
    today = today or dt.datetime.now(dt.UTC).date()
    since = today - dt.timedelta(days=days)
    out = Scan(str(since))
    out.gaps += m.errors
    kev: dict[str, str] = {}
    try:
        data = client.get(KEV) or {}
        kev = {str(v["cveID"]): str(v["dateAdded"])[:10] for v in data.get("vulnerabilities") or []}
    except (SourceError, KeyError, TypeError, AttributeError) as exc:
        out.gaps.append(f"the list of exploited vulnerabilities could not be read: {exc}")
    _languages(client, m, since, today, kev, out)
    _exploited(client, m, since, kev, out)
    _ubuntu(m, since, kev, out)
    _kernel(client, m, out)
    _foreign_updates(out)
    if not m.inventory.complete:
        out.gaps.append("the disk search ran out of time; raise --budget")
    out.hits.sort(key=Hit.order)
    return out


# --- what was already reported -----------------------------------------------------------------------


def state_file() -> Path:
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "stopgap" / "seen.json"


def only_new(hits: list[Hit], path: Path | None = None) -> list[Hit]:
    """Hits that were not there last time. The file stays on this machine."""
    path = path or state_file()
    try:
        seen = set(json.loads(path.read_text()))
    except (OSError, ValueError, TypeError):
        seen = set()
    new = [h for h in hits if h.key not in seen]
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    part = path.with_suffix(".part")
    part.write_text(json.dumps(sorted({h.key for h in hits})))
    part.chmod(0o600)
    part.replace(path)
    return new
