"""
The unattended check: which known vulnerabilities, new or old, concern this machine?

It downloads the same public lists as everybody else and compares them here. What is installed never leaves.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as dt
import json
import os
import re
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from . import archive, fresh, judge, machine, trackers, updates
from .lang import N, t
from .net import Client, SourceError
from .record import Collector, Record, runtime
from .ubuntu import Status, Tracker

T = TypeVar("T")
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
WORDPRESS = "https://api.wordpress.org/core/stable-check/1.0/"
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
    malicious: bool = False
    owner: tuple[str, str] | None = None  # see Copy.owner

    @property
    def key(self) -> str:
        f = self.finding
        return f"{self.ids[0]}|{f.image and f.image + ' '}{f.what}|{f.where}"

    @property
    def tier(self) -> str:
        """urgent: in use, and exploited or serious and on the network. Otherwise by what can be done about it."""
        if self.finding.state == "unknown":
            return "possible"
        if self.malicious:
            return "urgent"
        serious = RANK.get(self.severity, 2) <= 1
        if self.finding.verdict == judge.ACT and (self.exploited or serious and self.finding.network):
            return "urgent"
        if self.finding.fix or self.finding.target:
            return "fixable"
        return "watch" if self.exploited or serious and self.finding.verdict == judge.ACT else "minor"

    def order(self) -> tuple:
        return (TIERS.index(self.tier), not self.malicious, not self.exploited, RANK.get(self.severity, 2),
                judge.ORDER.index(self.finding.verdict))  # fmt: skip


@dataclass
class Scan:
    since: str
    hits: list[Hit] = field(default_factory=list)
    updates: dict[str, tuple[judge.Finding, list[str]]] = field(default_factory=dict)  # waiting system updates
    older_unfixed: int = 0
    listed: set[str] = field(default_factory=set)  # IDs the package databases already have
    records: dict[str, dict] = field(default_factory=dict)  # new CVE records
    same_name: list[str] = field(default_factory=list)  # new records that only share a name with a package here
    examined: dict[str, int] = field(default_factory=dict)
    images: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)  # what a source or an error kept from being checked this time
    odd: dict[str, list[str]] = field(default_factory=dict)  # kind of error -> the entries that caused it
    lasting: list[str] = field(default_factory=list)  # what cannot be checked here, today or tomorrow
    oldest: float = float("inf")  # time of the oldest list that had to be used although it could not be brought up to date
    searched: bool = True  # False: the search of the disk ran out of time
    blind: set[str] = field(default_factory=set)  # each thing behind the gaps, whose texts only name the first few
    notes: list[str] = field(default_factory=list)  # what else to do, or to know
    remarks: list[str] = field(default_factory=list)  # details for those who want everything
    places: dict[str, str] = field(default_factory=dict)  # note -> the folder it is about
    hidden: list[Hit] = field(default_factory=list)  # what the user chose to leave out, see ignore.py
    left_out: set[str] = field(default_factory=set)  # its IDs, and those taken out of `updates`


def _added(kev: dict[str, dict], ids: list[str]) -> str | None:
    return next((str(kev[i]["dateAdded"])[:10] for i in ids if i in kev), None)


# --- packages of languages ---------------------------------------------------------------------------


def _record(entries: list[dict[str, Any]], reader: Collector) -> tuple[Record, list[str]]:
    """One vulnerability from the archive, and all its IDs with the CVE first."""
    ids = sorted({i for e in entries for i in (e["id"], *e["aliases"])}, key=lambda i: (not i.startswith("CVE-"), i))
    record = Record(entries[0]["id"], cve=ids[0] if ids[0].startswith("CVE-") else None)
    for e in entries:
        reader._osv(record, e)
    reader._runtimes(record)
    for e in entries:
        record.title = record.title or " ".join(str(e["summary"]).split())
        record.severity = record.severity or str(e["severity"])
        record.published = min(filter(None, (record.published, str(e["published"]))), default="")
    if sum(i.startswith("CVE-") for i in ids) > 1:
        record.cve = None  # it cannot be told which of them this range belongs to, so the entry goes by its own ID
    return record, ids if record.cve else [entries[0]["id"], *(i for i in ids if i != entries[0]["id"])]


@contextlib.contextmanager
def _one(scan: Scan, ident: str) -> Iterator[None]:
    """One odd entry costs only itself, and is named."""
    try:
        yield
    except Exception as exc:
        names = scan.odd.setdefault(type(exc).__name__, [])
        if ident not in names:
            names.append(ident)


def _judge_record(
    record: Record, ids: list[str], machines: list[judge.Machine], kev: dict[str, dict], scan: Scan
) -> None:
    for component in record.components.values():
        for m in machines:
            for copy in judge.copies_of(component, m.inventory):
                f = judge.judge_copy(copy, component, m)
                if f is None or f.state not in ("vulnerable", "unknown"):
                    continue
                if record.malicious and f.state == "vulnerable":
                    f.fix = t("remove it, then change every password and key that this computer could read")
                shown = [i for i in ids if i.startswith("CVE-") or i == ids[0]]
                scan.hits.append(Hit(shown, record.title, record.severity, record.published, _added(kev, ids), f,
                                     [s.text for s in record.stopgaps],
                                     record.malicious and f.state == "vulnerable", copy.owner))  # fmt: skip
            for f in judge.namesakes(component, record, m):
                shown = [i for i in ids if i.startswith("CVE-") or i == ids[0]]
                scan.hits.append(Hit(shown, record.title, record.severity, record.published, _added(kev, ids), f))


def _known(client: Client, machines: list[judge.Machine], kev: dict[str, dict], scan: Scan) -> dict[str, bool]:
    """Everything the archives know about the packages here. Returns which archives could be read."""
    names: dict[str, set[str]] = {}
    for m in machines:
        for ecosystem, name in m.inventory.copies:
            names.setdefault(ecosystem, set()).add(name)
            if (ecosystem, name) == ("runtime", "node"):
                names.setdefault("npm", set()).add(name)  # GitHub lists Node.js itself under this name
    reader = Collector(client)
    read: dict[str, bool] = {}

    def load(ecosystem: str) -> dict[str, list[dict]]:
        def question(path: Path) -> dict[str, list[dict]]:
            wanted = names[ecosystem]
            if ecosystem == "maven":  # a jar without notes is known by its file name alone
                loose = {n.removeprefix("?:") for n in wanted if n.startswith("?:")}
                wanted = {n for n in wanted if not n.startswith("?:")} | archive.artifacts(path, loose)
            return archive.look_up(path, sorted(wanted))

        try:
            found, warning = archive.ask(client, ecosystem, question)
            if warning:
                scan.gaps.append(warning)
        except SourceError as exc:
            scan.gaps.append(t("the list of known vulnerabilities for {name} could not be read: {error}",
                               name=ecosystem, error=exc))  # fmt: skip
            return {}
        read[ecosystem] = True
        return found

    ecosystems = sorted(names.keys() & archive.FILES.keys())
    with ThreadPoolExecutor(3) as pool:
        lists = list(pool.map(load, ecosystems))
    count = 0
    for found in lists:
        for entries in found.values():
            for group in archive.merged(entries):
                count += 1
                with _one(scan, str(group[0].get("id"))):
                    record, ids = _record(group, reader)
                    scan.listed.update(ids)
                    _judge_record(record, ids, machines, kev, scan)
    scan.examined[t("known vulnerabilities of packages found here")] = count
    return read


def _windows(since: dt.date, today: dt.date, days: int = 7) -> list[tuple[dt.date, dt.date]]:
    out = []
    while since <= today:
        out.append((since, min(since + dt.timedelta(days=days - 1), today)))
        since += dt.timedelta(days=days)
    return out


def _advisories(client: Client, since: dt.date, today: dt.date, scan: Scan) -> list[dict]:
    """New advisories. One week per request, so that a week never exceeds one page. Everybody asks for the same."""
    ecosystems = ("npm", "pip", "composer", "maven", "rubygems")
    jobs = [(eco, a, b) for eco in ecosystems for a, b in _windows(since, today)]

    failed: dict[str, set[str]] = {}

    def load(job: tuple[str, dt.date, dt.date]) -> list[dict]:
        eco, a, b = job
        url = (f"https://api.github.com/advisories?type=reviewed&ecosystem={eco}&per_page=100"
               f"&published={a}..{b}")  # fmt: skip
        try:
            found = client.get(url)
        except SourceError as exc:
            failed.setdefault(str(exc), set()).add(eco)
            return []
        found = [x for x in found if isinstance(x, dict)] if isinstance(found, list) else []
        if len(found) >= 100:
            if a == b:
                scan.gaps.append(t("more than 100 {name} advisories on {date}; only the first 100 were compared",
                                   name=eco, date=a))  # fmt: skip
            else:
                middle = a + (b - a) // 2
                return load((eco, a, middle)) + load((eco, middle + dt.timedelta(days=1), b))
        return found

    with ThreadPoolExecutor(6) as pool:
        lists = list(pool.map(load, jobs))
    for error, names in failed.items():
        scan.gaps.append(t("new {name} advisories from {first} to {last} could not be read: {error}",
                           name=", ".join(sorted(names)), first=since, last=today, error=error))  # fmt: skip
    return list({x["ghsa_id"]: x for page in lists for x in page if x.get("ghsa_id")}.values())


def _new_advisories(
    client: Client, machines: list[judge.Machine], since: dt.date, today: dt.date, kev: dict[str, dict], scan: Scan
) -> None:
    advisories = _advisories(client, since, today, scan)
    scan.examined[t("new package advisories")] = len(advisories)
    reader = Collector(client)
    for advisory in advisories:
        record = Record(str(advisory["ghsa_id"]), cve=advisory.get("cve_id") or None)
        ids = [i for i in (record.cve, record.id) if i]
        if scan.listed & set(ids):
            continue
        with _one(scan, record.id):
            reader._github(record, advisory, "GitHub advisory")
            reader._runtimes(record)
            record.published = str(advisory.get("published_at") or "")[:10]
            _judge_record(record, ids, machines, kev, scan)
            scan.listed.update(ids)


def _new_records(
    client: Client, machines: list[judge.Machine], today: dt.date, kev: dict[str, dict], scan: Scan
) -> None:
    """New CVE records that the package databases do not have yet."""
    first = today - dt.timedelta(days=FRESH_DAYS)
    days = [first + dt.timedelta(days=n) for n in range((today - first).days)]
    # What an earlier scan found must not disappear while its record is still the only source.
    # And days since the last scan must not be left out, however long ago that was.
    older = [first - dt.timedelta(days=n) for n in range(1, fresh.KEEP // 86400 - (today - first).days)]
    while older and not fresh.kept(client, older[-1]).exists():
        older.pop()
    days += older

    def load(date: dt.date | None) -> list[dict]:
        try:
            found = fresh.day(client, date) if date else fresh.today_so_far(client)
        except (SourceError, AttributeError, TypeError) as exc:
            scan.gaps.append(
                t("the new CVE records of {date} could not be read: {error}", date=date or today, error=exc)
            )
            return []
        if found is None and date and date < today - dt.timedelta(days=1):
            scan.gaps.append(t("there is no file with the new CVE records of {date}", date=date))
            if date < first:
                client.keep(fresh.kept(client, date), b"[]")  # there will be none; once is enough to say so
        return found or []

    with ThreadPoolExecutor(4) as pool:
        lists = list(pool.map(load, [*days, None]))
    scan.records = {r["id"]: r for page in lists for r in page}
    for m in machines:
        names = fresh.by_name(m.inventory)
        for cve, record in scan.records.items():
            if cve in scan.listed:
                continue
            with _one(scan, cve):
                for component, copies, relation in fresh.match(record, names, m.inventory):
                    if relation == fresh.OTHER:
                        scan.same_name.append(f"{cve} {component.name}")
                        continue
                    for copy in copies:
                        f = judge.judge_fresh(copy, component, relation, m)
                        if f and f.state in ("vulnerable", "unknown"):
                            title = record["title"] or record["text"][:140]
                            scan.hits.append(Hit([cve], title, record["severity"], record["published"],
                                                 _added(kev, [cve]), f, record["workarounds"], owner=copy.owner))  # fmt: skip
    scan.examined[t("new CVE records since {date}", date=min([*days, first]))] = len(scan.records)


def _wordpress_core(client: Client, machines: list[judge.Machine], scan: Scan) -> None:
    """WordPress itself says which of its versions are insecure. CVE lists rarely name them exactly."""
    sites = [(m, c) for m in machines for c in m.inventory.copies.get(("wordpress", "core"), [])]
    if not sites:
        return
    for m, core in sites:
        old = [f"{c.name.partition('/')[2]} {c.version or '?'}" for (eco, _), copies in m.inventory.copies.items() for c in copies
               if eco == "wordpress" and c.root == core.root and (n := re.match(r"\d+", c.tested)) and int(n[0]) < 6]  # fmt: skip
        if old:
            place = f"{m.image}: {core.root}" if m.image else core.root
            scan.gaps.append(t("{site}: these versions are from before 2022, and the public list of WordPress plugin "
                               "vulnerabilities only begins then; update or delete them: {names}",
                               site=place, names=", ".join(old[:12]) + (", ..." if old[12:] else "")))  # fmt: skip
    try:
        known = client.get(WORDPRESS)
        if not isinstance(known, dict) or not known:
            raise SourceError("api.wordpress.org sent something unexpected")
    except SourceError as exc:
        scan.gaps.append(t("which WordPress versions are safe could not be read: {error}", error=exc))
        return
    for m, copy in sites:
        if copy.version is None:
            site = f"{m.image}: {copy.root}" if m.image else copy.root
            scan.gaps.append(t("the version of the WordPress in {site} could not be read", site=site))
    latest = next((v for v, state in known.items() if state == "latest"), "")
    for m, copy in sites:
        if known.get(copy.version or "") != "insecure":
            continue
        f = judge.vulnerable(copy, latest, m, t("wordpress.org lists this version as insecure"))
        scan.hits.append(Hit(["WordPress"], t("known security holes in this WordPress version"), "high", "", None, f,
                             owner=copy.owner))  # fmt: skip


# --- packages of the system --------------------------------------------------------------------------


def _system(m: judge.Machine, since: dt.date, kev: dict[str, dict], scan: Scan) -> int:
    """Returns how many entries were compared."""
    tracker = m.tracker
    if tracker is None or not m.packages:
        return 0
    count = idle_kernels = 0
    foreign: list[str] = []
    running_kernel = None if m.image else machine.kernel_package(m.kernel, m.packages)
    if not running_kernel and not m.image and "microsoft" not in m.kernel.lower():
        scan.gaps.append(t("the running kernel {version} is not a package of {distribution}, so it was not checked",
                           version=m.kernel, distribution=tracker.distribution))  # fmt: skip

    def published(cve: str) -> str:
        own = str((tracker.cves.get(cve) or {}).get("published_at") or "")[:10]
        return own or str((scan.records.get(cve) or {}).get("published") or "")

    def recent(cve: str) -> bool:
        return cve in kev or published(cve) >= str(since)

    for source, entries in sorted(m.packages.items()):
        cves = (tracker.packages.get(source) or {}).get("cves") or {}
        for entry in entries:
            if machine.is_kernel_side_package(entry) or m.nodesource(entry):
                continue
            kernel = machine.is_kernel(entry)
            if kernel and entry is not running_kernel:
                idle_kernels += not m.image
                continue
            if cves and not tracker.is_own_version(source, entry.version):
                foreign.append(f"{source} {entry.version}")
                continue
            new: list[tuple[str, Status]] = []
            waiting: list[tuple[str, Status]] = []
            for cve in cves:
                status = tracker.status(source, cve)
                if status is None or status.state == "not-vulnerable":
                    continue
                count += 1
                if status.state == "fixed":
                    if _older(m, entry.version, status.version, scan, source):
                        waiting.append((cve, status))
                elif recent(cve):
                    new.append((cve, status))
                else:
                    scan.older_unfixed += not m.image
            for group in (new, waiting):
                if group:
                    _system_hits(m, entry, group, group is waiting, kernel, since, kev, published, recent, scan)
    if foreign:
        scan.blind |= {f"{m.image} {entry.split()[0]}" for entry in foreign}
        names = ", ".join(foreign[:6]) + (f", ... ({len(foreign)})" if len(foreign) > 6 else "")
        scan.gaps.append((f"{m.image}: " if m.image else "")
                         + t("{distribution}'s security data does not know these versions (from another archive, or only hours old), "
                             "so they could not be judged: {names}",
                             distribution=tracker.distribution, names=names))  # fmt: skip
    if idle_kernels:
        scan.remarks.append(t("{count} installed kernels are not running and were left out", count=idle_kernels))
    return count


def _older(m: judge.Machine, version: str, fixed: str, scan: Scan | None = None, source: str = "") -> bool:
    try:
        return judge.satisfies(m.scheme, version, [("<", fixed)])
    except judge.BadVersion:
        if scan:
            gap = f"{m.image and m.image + ': '}{source} {version}: " + t(
                "the fixed version could not be compared ({version})", version=fixed
            )
            if gap not in scan.gaps:
                scan.gaps.append(gap)
        return False


def _system_hits(m, entry, group, waiting, kernel, since, kev, published, recent, scan: Scan) -> None:  # type: ignore[no-untyped-def]
    newest = group[0][1]
    for _, status in group[1:]:
        if status.version and newest.version and _older(m, newest.version, status.version):
            newest = status
    finding = judge.judge_package(entry, newest, m, usage=any(recent(c) for c, _ in group))
    if kernel:
        finding.running, finding.kind, finding.pids = True, "kernel", []
        finding.where = t("the running kernel, {version}", version=m.kernel)
        finding.fix = finding.fix and updates.KERNEL_FIX + "\n" + t("(then reboot)")
    if waiting:
        label = f"{m.image}: " if m.image else ""
        scan.updates[f"{label}{entry.source} {entry.version}"] = (finding, [c for c, _ in group])
    for cve, status in group:
        info, day = m.tracker.cves.get(cve, {}), published(cve)
        if waiting and day < str(since) and cve not in kev:
            continue  # counted under the waiting updates
        f = finding if status is newest else dataclasses.replace(finding)
        text = " ".join(str(info.get("description") or "").split()).replace("[Unknown description]", "")
        fresh_one = scan.records.get(cve) or {}
        severity = str(info.get("ubuntu_priority") or "") or str(fresh_one.get("severity") or "")
        scan.hits.append(Hit([cve], text[:140] or str(fresh_one.get("title") or ""), severity, day,
                             _added(kev, [cve]), f, [str(info.get("mitigation") or "")]))  # fmt: skip


# --- the machine itself ------------------------------------------------------------------------------


def _wsl_kernel(client: Client, m: judge.Machine, scan: Scan) -> None:
    """The WSL kernel comes from Microsoft; the only useful question is whether a newer one exists."""
    if "microsoft" not in m.kernel.lower():
        return
    try:
        data: Any = client.get("https://api.github.com/repos/microsoft/WSL2-Linux-Kernel/releases/latest")
        latest = re.search(r"(\d+\.\d+\.\d+(?:\.\d+)?)", str((data or {}).get("tag_name")))
    except SourceError as exc:
        scan.gaps.append(t("the newest WSL kernel version could not be read: {error}", error=exc))
        return
    mine = re.match(r"\d+(?:\.\d+)+", m.kernel)
    if latest and mine and tuple(map(int, latest[1].split("."))) > tuple(map(int, mine[0].split("."))):
        scan.notes.append(t("the WSL kernel {old} is older than the newest release {new}: in Windows, run "
                            "wsl --update, then wsl --shutdown. If Windows says that nothing newer is there, Microsoft has not handed it "
                            "out yet: try again in a few weeks", old=mine[0], new=latest[1]))  # fmt: skip


# When each series stops getting security fixes. From python.org, nodejs.org and php.net; a series not listed is newer.
ENDS = {
    "python": {"3.8": "2024-10-07", "3.9": "2025-10-31", "3.10": "2026-10-31", "3.11": "2027-10-31", "3.12": "2028-10-31",
               "3.13": "2029-10-31", "3.14": "2030-10-31"},
    "node": {"18": "2025-04-30", "19": "2023-06-01", "20": "2026-04-30", "21": "2024-06-01", "22": "2027-04-30",
             "23": "2025-06-01", "24": "2028-04-30", "25": "2026-06-01"},
    "php": {"8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-31", "8.3": "2027-12-31", "8.4": "2028-12-31",
            "8.5": "2029-12-31"},
}  # fmt: skip


def _old_runtimes(machines: list[judge.Machine], today: dt.date, scan: Scan) -> None:
    """Nobody looks whether a new vulnerability concerns a series that has ended, so the lists stay silent about it."""
    for m in machines:
        for (ecosystem, name), copies in m.inventory.copies.items():
            if ecosystem != "runtime":
                continue
            for copy in copies:
                series = updates.series(name, copy.version or "")
                known = ENDS[name]
                number = [int(x) for x in series.split(".") if x.isdigit()]
                oldest = min([int(x) for x in s.split(".")] for s in known)
                end = known.get(series) or ("" if not number or number > oldest else "?")
                if end and (end == "?" or end < str(today)):
                    note = t("{name} {version} in {place} no longer gets security fixes, and new vulnerabilities "
                             "are often not listed for it: plan the move to a newer series",
                             name=name, version=copy.version, place=m.image or copy.root)  # fmt: skip
                    scan.notes.append(note)
                    scan.places[note] = "" if m.image else copy.root


_TITLE = {"python": "Python", "node": "Node.js", "php": "PHP"}


def _unlisted(machines: list[judge.Machine], tracker: Tracker, today: dt.date, scan: Scan) -> None:
    """Bitnami's lists for Python, Node.js and PHP have holes. The distribution's list shows some of them."""
    for name, pattern in judge.RUNTIME_SOURCES.items():
        copies = [c for m in machines for c in m.inventory.copies.get(("runtime", name), [])]
        if not any(c.owner is None or not judge.of_distribution(c.owner, tracker) for c in copies):
            continue
        seen = {
            i for i, r in scan.records.items() if any(isinstance(p, dict) and runtime(p) == name for p in r["affected"])
        }
        known = {cve for source, entry in tracker.packages.items() if re.fullmatch(pattern, source)
                 for cve in entry["cves"] if (s := tracker.status(source, cve)) and s.state != "not-vulnerable"}  # fmt: skip
        recent = {cve for cve in known - scan.listed - seen if int(cve.split("-")[1]) >= today.year - 1}
        if recent:
            newest = sorted(recent, key=lambda i: [int(n) for n in i.split("-")[1:]], reverse=True)
            scan.lasting.append(t("{distribution} lists {count} vulnerabilities for {name} that the list used for other "
                                  "builds does not have; ask about each with nopeday check: {names}",
                                  distribution=tracker.distribution, count=len(recent), name=_TITLE[name],
                                  names=", ".join(newest[:6]) + (", ..." if newest[6:] else "")))  # fmt: skip


def _upkeep(m: judge.Machine, today: dt.date, scan: Scan) -> None:
    """The three settings that matter more than any single CVE, and programs from other archives."""
    end = machine.end_of_support(m.system)
    if end and end <= today:
        scan.notes.append(t("this version of the system has had no regular security updates since {date}: "
                            "plan an upgrade to a newer one", date=end))  # fmt: skip
    elif end and (end - today).days < 120:
        scan.notes.append(t("this version of the system gets no regular security updates after {date}", date=end))
    if machine.automatic_updates() is False:
        scan.notes.append(t("automatic security updates are off; turn them on with: {command}",
                            command="sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow "
                                    "unattended-upgrades"))  # fmt: skip
    if machine.reboot_needed():
        scan.notes.append(t("an installed update only takes effect after a reboot"))
    others = [f"{name} {old} -> {new}" for name, old, new in machine.foreign_updates(m.tracker.distribution if m.tracker else "Ubuntu")
              if name != "nodejs" or not m.nodesource()]  # fmt: skip
    if others:
        scan.notes.append(t("updates from other archives are waiting; whether they fix vulnerabilities is not in the lists: {names}",
                            names=", ".join(others)))  # fmt: skip


def _stage(out: Scan, part: Callable[..., T], *args: Any) -> T | None:
    """Unexpected data must cost one part of the scan, not all of it, and must be said."""
    try:
        if part in DOING:
            args[0].progress(t(DOING[part]))
        return part(*args)
    except Exception as exc:
        out.gaps.append(t("an unexpected error stopped one part of the check ({error}); please report it",
                          error=f"{part.__name__.strip('_')}: {type(exc).__name__}"))  # fmt: skip
        return None


DOING = {
    _known: N("Comparing with the lists of known vulnerabilities"),
    _new_records: N("Comparing with new CVE records"),
}


def scan(
    client: Client, m: judge.Machine, days: int, images: list[judge.Machine] | None = None, today: dt.date | None = None
) -> Scan:
    today = today or dt.datetime.now(dt.UTC).date()
    since = today - dt.timedelta(days=days)
    out = Scan(str(since))
    machines = [m, *(images or [])]
    out.images = [i.image for i in images or []]
    out.gaps += m.errors
    out.lasting += [f"{i.image}: {e}" for i in images or [] for e in i.errors]
    kev: dict[str, dict] = {}
    try:
        data = client.get(KEV) or {}
        kev = {str(v["cveID"]): v for v in data.get("vulnerabilities") or [] if v["dateAdded"]}
    except (SourceError, KeyError, TypeError, AttributeError) as exc:
        out.gaps.append(t("the list of exploited vulnerabilities could not be read: {error}", error=exc))
    read = _stage(out, _known, client, machines, kev, out) or {}
    needed = {e for x in machines for e, _ in x.inventory.copies} & archive.FILES.keys()
    out.oldest = min(client.outdated.values(), default=out.oldest)
    # GitHub's advisories take some hours to reach the archives. For what those lack, they count from further back.
    behind = 0 if out.oldest == float("inf") else int(max(0, time.time() - out.oldest) // 86400) + 1
    first = since if needed - read.keys() else max(since, today - dt.timedelta(days=4 + behind))
    _stage(out, _new_advisories, client, machines, first, today, kev, out)
    _stage(out, _new_records, client, machines, today, kev, out)
    _stage(out, _wordpress_core, client, machines, out)
    if gap := judge.system_gap(m):
        out.lasting.append(gap)
    count = _stage(out, _system, m, since, kev, out) or 0
    groups: dict[tuple[str, str], list[judge.Machine]] = {}
    for image in images or []:
        if image.system and image.packages:
            groups.setdefault(image.system, []).append(image)
    for system, same in groups.items():  # one tracker at a time: each is large
        try:
            tracker = m.tracker if system == m.system and m.tracker else trackers.load(client, system)
        except SourceError as exc:
            out.gaps.append(f"{', '.join(i.image for i in same[:4])}: "
                            + t("system packages were not checked: {error}", error=exc))  # fmt: skip
            continue
        for image in same:
            image.tracker = tracker
            out.hits = [h for h in out.hits
                        if h.finding.image != image.image or not judge.of_distribution(h.owner, tracker)]  # fmt: skip
            count += _stage(out, _system, image, since, kev, out) or 0
            image.tracker = None
    out.examined[t("security entries for system packages")] = count
    _stage(out, _wsl_kernel, client, m, out)
    _stage(out, _upkeep, m, today, out)
    _stage(out, _old_runtimes, machines, today, out)
    if m.tracker:
        _stage(out, _unlisted, machines, m.tracker, today, out)
    out.lasting += judge.inventory_gaps(m.inventory)
    out.searched = m.inventory.complete
    out.blind |= {*m.inventory.denied, *m.inventory.unread, *m.inventory.skipped_mounts}
    for error, names in out.odd.items():
        out.gaps.append(t("{count} entries could not be compared ({error}): {names}", count=len(names), error=error,
                          names=", ".join(names[:6]) + (", ..." if names[6:] else "")))  # fmt: skip
    out.hits.sort(key=Hit.order)
    return out


# --- what was already reported -----------------------------------------------------------------------


def lately(present: set[str], now: float, keep: bool = True) -> set[str]:
    """Which of these were first seen here within the last day, for the screen. On the very first look nothing is new."""
    path, day = state_file().with_name("first-seen.json"), 86400
    try:
        first = {str(k): float(v) for k, v in json.loads(path.read_text()).items()}
        begin = now
    except (OSError, ValueError, TypeError, AttributeError):
        first, begin = {}, now - day
    # What is missing may only be out of sight: a source was down, or only one folder was looked at.
    first = {k: v for k, v in first.items() if k in present or now - v < 365 * day} | dict.fromkeys(present - first.keys(), begin)
    if keep:
        with contextlib.suppress(OSError):
            _write(path, json.dumps(first))
    return {k for k in present if 0 <= now - first[k] < day}


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    part = path.with_suffix(".part")
    part.write_text(text)
    part.chmod(0o600)
    part.replace(path)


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
    _write(path, json.dumps(sorted(kept.union(*keys.values()))))
    return new
