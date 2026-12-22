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

from . import fresh, judge, machine
from .net import Client, SourceError
from .record import Collector, Record
from .ubuntu import Status

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FRESH_DAYS = 14
TIERS = ["urgent", "fixable", "watch", "possible", "minor"]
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
        return f"{self.ids[0]}|{self.finding.what}|{self.finding.where}"

    @property
    def tier(self) -> str:
        """urgent: in use, and exploited or serious and on the network. Otherwise by what can be done about it."""
        if self.finding.state == "unknown":
            return "possible"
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
    listed: set[str] = field(default_factory=set)  # CVEs the package databases already have
    same_name: list[str] = field(default_factory=list)  # new records that only share a name with a package here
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
    client: Client, m: judge.Machine, since: dt.date, today: dt.date, kev: dict[str, dict], scan: Scan
) -> None:
    advisories = _advisories(client, since, today, scan)
    scan.examined["new npm and Python advisories"] = len(advisories)
    reader = Collector(client)
    for advisory in advisories:
        record = Record(str(advisory["ghsa_id"]), cve=advisory.get("cve_id") or None)
        reader._github(record, advisory, "GitHub advisory")
        scan.listed.add(record.cve or record.id)
        _judge_language(record, m, str(advisory.get("published_at") or "")[:10], kev, scan)


def _judge_language(record: Record, m: judge.Machine, published: str, kev: dict[str, dict], scan: Scan) -> None:
    for component in record.components.values():
        for copy in m.inventory.copies.get((component.ecosystem, component.name), []):
            f = judge.judge_copy(copy, component, m.procs)
            if f and f.state in ("vulnerable", "unknown"):
                scan.hits.append(Hit([record.cve or record.id], record.title, record.severity, published,
                                     _added(kev, record.cve), f, [s.text for s in record.stopgaps]))  # fmt: skip


def _labels(product: str) -> set[str]:
    low = product.lower()
    return {low, low.replace(" ", "-"), low.replace(" ", ""), low.removesuffix(".js")}


def _exploited(client: Client, m: judge.Machine, since: dt.date, kev: dict[str, dict], scan: Scan) -> None:
    """
    Exploited CVEs of any age, for the packages found on the disk. The recent ones are read from their own
    records too, because those name packages more exactly than CISA's list does.
    """
    known = {i for h in scan.hits for i in h.ids}
    names = {n.lower() for _, n in m.inventory.copies}  # Ubuntu's file covers the system packages
    recent = 0

    def load(cve: str) -> None:
        nonlocal recent
        words = _labels(str(kev[cve].get("product") or ""))
        if str(kev[cve]["dateAdded"]) >= str(since):
            recent += 1
            try:
                data = client.get(f"https://cveawg.mitre.org/api/cve/{cve}")
                affected = ((data or {}).get("containers") or {}).get("cna", {}).get("affected") or []
                words |= {str(a.get(k) or "").lower() for a in affected for k in ("product", "packageName")}
            except (SourceError, AttributeError) as exc:
                scan.gaps.append(f"{cve} is being exploited, but its record could not be read: {exc}")
        if cve in known or not words & names:
            return
        record = Collector(client, m.tracker).collect(cve)  # the same requests as "nopeday check"
        _judge_language(record, m, record.published, kev, scan)

    with ThreadPoolExecutor(6) as pool:
        list(pool.map(load, kev))
    scan.examined["exploited CVEs of any age"] = len(kev)


def _new_records(
    client: Client, m: judge.Machine, since: dt.date, today: dt.date, kev: dict[str, dict], scan: Scan
) -> None:
    """New CVE records that the package databases do not have yet."""
    known = {i for h in scan.hits for i in h.ids} | scan.listed
    names = fresh.by_name(m.inventory)
    first = max(since, today - dt.timedelta(days=FRESH_DAYS))
    days = [first + dt.timedelta(days=n) for n in range((today - first).days)]

    def load(date: dt.date | None) -> list[dict]:
        try:
            found = fresh.day(client, date) if date else fresh.today_so_far(client)
        except (SourceError, AttributeError, TypeError) as exc:
            scan.gaps.append(f"the new CVE records of {date or 'today'} could not be read: {exc}")
            return []
        if found is None and date and date < today - dt.timedelta(days=1):
            scan.gaps.append(f"there is no file with the new CVE records of {date}")
        return found or []

    with ThreadPoolExecutor(4) as pool:
        lists = list(pool.map(load, [*days, None]))
    records = {r["id"]: r for page in lists for r in page if r["published"] >= str(since)}
    for cve, record in records.items():
        if cve in known:
            continue
        for component, copies, relation in fresh.match(record, names, m.inventory):
            if relation == fresh.OTHER:
                scan.same_name.append(f"{cve} {component.name}")
                continue
            for copy in copies:
                f = judge.judge_fresh(copy, component, relation, m.procs)
                if f and f.state in ("vulnerable", "unknown"):
                    title = record["title"] or record["text"][:140]
                    scan.hits.append(Hit([cve], title, record["severity"], record["published"], _added(kev, cve), f,
                                         record["workarounds"]))  # fmt: skip
    scan.examined["new CVE records"] = len(records)


def _added(kev: dict[str, dict], cve: str | None) -> str | None:
    return str(kev[cve]["dateAdded"])[:10] if cve in kev else None


def _ubuntu(m: judge.Machine, since: dt.date, kev: dict[str, dict], scan: Scan) -> None:
    tracker = m.tracker
    if tracker is None or not m.packages:
        return
    count = idle_kernels = 0
    foreign: list[str] = []
    running_kernel = machine.kernel_package(m.kernel, m.packages)

    def _recent(cve: str) -> bool:
        return cve in kev or str((tracker.cves.get(cve) or {}).get("published_at") or "")[:10] >= str(since)

    for source, entries in sorted(m.packages.items()):
        cves = (tracker.packages.get(source) or {}).get("cves") or {}
        for entry in entries:
            if machine.is_kernel_side_package(entry):
                continue
            kernel = machine.is_kernel(entry)
            if kernel and entry is not running_kernel:
                idle_kernels += 1
                continue
            if cves and not tracker.is_ubuntu_version(source, entry.version):
                foreign.append(f"{source} {entry.version}")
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
                if kernel:
                    finding.running, finding.kind, finding.pids = True, "kernel", []
                    finding.where = f"the running kernel, {m.kernel}"
                    finding.fix = finding.fix and "sudo apt update && sudo apt full-upgrade, then reboot"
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
                                         _added(kev, cve), f, [str(info.get("mitigation") or "")]))  # fmt: skip
    scan.examined["Ubuntu CVE entries for installed packages"] = count
    if foreign:
        scan.gaps.append(f"not built by Ubuntu, so its data does not apply: {', '.join(foreign[:6])}"
                         + (f" and {len(foreign) - 6} more" if len(foreign) > 6 else ""))  # fmt: skip
    if idle_kernels:
        scan.notes.append(f"{idle_kernels} installed kernels are not running and were left out")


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
    kev: dict[str, dict] = {}
    try:
        data = client.get(KEV) or {}
        kev = {str(v["cveID"]): v for v in data.get("vulnerabilities") or [] if v["dateAdded"]}
    except (SourceError, KeyError, TypeError, AttributeError) as exc:
        out.gaps.append(f"the list of exploited vulnerabilities could not be read: {exc}")
    _languages(client, m, since, today, kev, out)
    _new_records(client, m, since, today, kev, out)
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
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "nopeday" / "seen.json"


def only_new(hits: list[Hit], complete: bool, path: Path | None = None) -> list[Hit]:
    """
    Hits that were not there last time, and hits that became urgent. The file stays on this machine.
    After an incomplete scan nothing is forgotten; otherwise a source that was down for a day would make
    everything look new the next day.
    """
    path = path or state_file()
    try:
        seen = set(json.loads(path.read_text()))
    except (OSError, ValueError, TypeError):
        seen = set()
    keys = {id(h): {h.key} | ({f"{h.key}|urgent"} if h.tier == "urgent" else set()) for h in hits}
    new = [h for h in hits if keys[id(h)] - seen]
    current = {h.key for h in hits}
    kept = seen if not complete else {k for k in seen if k.removesuffix("|urgent") in current}
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    part = path.with_suffix(".part")
    part.write_text(json.dumps(sorted(kept.union(*keys.values()))))
    part.chmod(0o600)
    part.replace(path)
    return new
