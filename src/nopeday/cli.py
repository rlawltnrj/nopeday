"""Command line."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as dt
import io
import json
import os
import sys
import textwrap
from functools import cmp_to_key
from pathlib import Path

from . import __version__, advise, judge, machine, schedule
from . import scan as scanner
from .net import Client, SourceError
from .record import ID, Collector, Record
from .ubuntu import Tracker
from .versions import COMPARE, BadVersion

HEAD = {
    judge.ACT: "ACT NOW: an affected version is running",
    judge.RESTART: "RESTART NEEDED: the fix is installed, but old processes are still running",
    judge.PRESENT: "PRESENT: an affected version is installed, but was not seen running",
    judge.UNKNOWN: "UNKNOWN: something that may matter could not be checked",
    judge.FIXED: "FIXED: every copy found has the fix or is not affected",
    judge.ABSENT: "NOT FOUND: no affected software in the places checked",
}
EXIT = {
    judge.ACT: 10,
    judge.RESTART: 11,
    judge.PRESENT: 12,
    judge.UNKNOWN: 13,
    judge.FIXED: 0,
    judge.ABSENT: 0,
}


def clean(text: str) -> str:
    """Public text and file names must not control the terminal."""
    return "".join(c if c == "\n" or (c.isprintable() and c not in "\u202a\u202b\u202d\u202e\u2066\u2067\u2068") else " "
                   for c in text)  # fmt: skip


def say(text: str = "", indent: str = "") -> None:
    print(textwrap.indent(clean(text), indent))


def _usage(f: judge.Finding) -> str:
    running = {True: "running", False: "not running", None: "running: cannot tell"}[f.running]
    if f.running and not f.sure:
        running = "its project is running"
    return (
        running
        + {True: ", listening on the network", False: ", listens only locally or not at all", None: ""}[f.network]
    )


def show(record: Record, report: judge.Report, limit: int) -> None:
    say(f"{record.id}  {record.title}")
    facts = [record.severity, f"published {record.published}" if record.published else "",
             f"EXPLOITED IN THE WILD since {record.exploited_since}" if record.exploited_since else ""]  # fmt: skip
    say("  ".join(f for f in facts if f))
    say()
    say(HEAD[report.verdict])
    groups: dict[str, list[judge.Finding]] = {}
    for f in report.findings:
        groups.setdefault(f.verdict, []).append(f)
    for verdict, items in groups.items():
        for f in items[:limit]:
            state = f"  [{_usage(f)}]" if f.state in ("vulnerable", "stale") else ""
            say(f"- {f.what} {f.version}: {f.state}{state}")
            say(
                f"{f.where}\n{f.why}" + (f"\npids: {', '.join(map(str, f.pids[:8]))}" if f.pids else ""),
                "    ",
            )
            if f.fix:
                say(f"fix: {f.fix}", "    ")
        if len(items) > limit:
            say(f"  ... and {len(items) - limit} more ({verdict}); use --all")
    if report.gaps:
        say("\nNot checked:")
        for g in report.gaps:
            say(f"- {g}")
    if report.verdict not in (judge.FIXED, judge.ABSENT):
        say("\nUntil it is patched (published advice, not tested here):")
        for s in record.stopgaps:
            say(f"[{s.source}] {s.url}")
            say(s.text[:1500], "    ")
        if not record.stopgaps:
            say("- no source publishes a workaround")
    say("\nLooked at:")
    for s in report.scope:
        say(f"- {s}")
    say("- not looked at: container images, virtual machines, the Windows side of WSL, code bundled into other files")
    for e in record.errors:
        say(f"! {e}")


def read_machine(client: Client, roots: list[str] | None, budget: float) -> judge.Machine:
    code = machine.codename()
    m = judge.Machine(machine.inventory(roots or list(machine.DEFAULT_ROOTS), budget), machine.processes(),
                      machine.installed(), code, os.uname().release, upgrades=machine.upgrades())  # fmt: skip
    if code and m.packages is not None:
        try:
            m.tracker = Tracker.load(client, code)
        except SourceError as exc:
            m.errors.append(f"system packages were not checked: {exc}")
    return m


TITLES = {
    "urgent": "URGENT: in use here, and exploited or serious and listening on the network",
    "fixable": "A fix is waiting",
    "watch": "No fix yet, and serious: look for a stopgap with 'nopeday check <id>'",
    "possible": "Could not be decided: look at these yourself",
}


def _group(hits: list[scanner.Hit]) -> list[list[scanner.Hit]]:
    """One block per package and version, because that is what gets updated."""
    groups: dict[tuple[str, str], list[scanner.Hit]] = {}
    for h in hits:
        groups.setdefault((h.finding.what, h.finding.version), []).append(h)
    return list(groups.values())


def _running(items: list[scanner.Hit]) -> str:
    used = [h.finding for h in items if h.finding.running]
    return "running" if any(f.sure for f in used) else "its project is running" if used else "not seen running"


def _fix_for_all(items: list[scanner.Hit]) -> judge.Finding:
    """Several CVEs of one package share one line, so it must name the version that fixes all of them."""
    first = items[0].finding
    same = [h.finding for h in items if h.finding.where == first.where]
    if first.kind not in ("npm", "pypi") or not first.target:
        return first
    try:
        order = cmp_to_key(COMPARE[first.kind])
        return max((f for f in same if f.target), key=lambda f: order(f.target))
    except BadVersion:
        return first


def _block(items: list[scanner.Hit]) -> None:
    f = _fix_for_all(items)
    open_ids = {h.ids[0] for h in items if h.finding.state == "vulnerable" and not h.finding.fix}
    ids = list(dict.fromkeys(h.ids[0] for h in items))
    places = list(dict.fromkeys(h.finding.where for h in items))
    worst = min((h.severity for h in items), key=lambda s: scanner.RANK.get(s, 9))
    flags = [worst, "exploited in the wild" if any(h.exploited for h in items) else "",
             _running(items),
             "listening on the network" if any(h.finding.network for h in items) else ""]  # fmt: skip
    say(f"- {f.what} {f.version}  [{', '.join(x for x in flags if x)}]")
    more = f" and {len(ids) - 4} more" if len(ids) > 4 else ""
    say(f"{', '.join(ids[:4])}{more}{': ' + items[0].title if items[0].title else ''}", "    ")
    say(f"{places[0]}{f' and {len(places) - 1} more places' if len(places) > 1 else ''}", "    ")
    if f.fix or f.state == "unknown":
        say(f"fix: {f.fix}" if f.fix else f.why, "    ")
    if f.fix and open_ids:
        say(f"this does not fix {', '.join(sorted(open_ids)[:4])}, which have no fixed version yet", "    ")


def show_scan(result: scanner.Scan, hits: list[scanner.Hit], new_only: bool, limit: int) -> None:
    count = len({h.ids[0] for h in hits})
    say(f"{count} {'new ' if new_only else ''}vulnerabilities concern this machine "
        f"(published since {result.since}, or known to be exploited)")  # fmt: skip
    for tier, title in TITLES.items():
        groups = _group([h for h in hits if h.tier == tier])
        system = [g for g in groups if g[0].finding.kind == "ubuntu"] if tier == "fixable" else []
        if groups:
            say(f"\n{title} ({len(groups)})")
        if system:
            free = [g for g in system if "Ubuntu Pro only" not in g[0].finding.why]
            names = ", ".join(g[0].finding.what for g in system[:limit])
            say(f"- system packages: {names}{', ...' if len(system) > limit else ''}")
            say(f"fix: sudo apt update && sudo apt upgrade   ({len(free)} of {len(system)}; "
                "the others need Ubuntu Pro)", "    ")  # fmt: skip
        rest = [g for g in groups if g not in system]
        for g in rest[:limit]:
            _block(g)
        if len(rest) > limit:
            say(f"  ... and {len(rest) - limit} more; use --all")
    if minor := len({h.ids[0] for h in hits if h.tier == "minor"}):
        say(f"\n{minor} more have no fix yet and are minor or not in use (--json lists them).")
    if result.updates:
        total = len({c for _, cves in result.updates.values() for c in cves})
        pro = sum("Ubuntu Pro only" in f.why for f, _ in result.updates.values())
        say(f"\nSecurity updates of any age waiting: {len(result.updates)} packages ({total} CVEs), "
            f"{pro} of them only with Ubuntu Pro")  # fmt: skip
    if result.same_name:
        say(f"{len(result.same_name)} new CVE records only share a name with a package here and were left out (--json)")
    if result.older_unfixed:
        say(f"{result.older_unfixed} older entries have no fix from Ubuntu and are not listed.")
    for n in result.notes:
        say(f"Also: {n}")
    if result.gaps:
        say("\nNot checked:")
        for g in result.gaps:
            say(f"- {g}")
    say("\nCompared here: " + ", ".join(f"{n} {k}" for k, n in result.examined.items()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nopeday", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="is this machine affected?")
    check.add_argument("--all", action="store_true", help="list every copy")
    texts = sub.add_parser("sources", help="print what the public sources say (this is untrusted text)")
    scan = sub.add_parser("scan", help="which recent vulnerabilities concern this machine?")
    scan.add_argument("--days", type=int, default=14, help="how far back (default 14)")
    scan.add_argument("--new", action="store_true", help="only what the last --new run did not report")
    scan.add_argument("--all", action="store_true", help="list everything")
    scan.add_argument("--save", action="store_true", help="also keep the report for 'nopeday last'")
    advice = sub.add_parser("advise", help="check and print advice an AI wrote (JSON file)")
    advice.add_argument("--file", required=True, type=Path)
    sub.add_parser("last", help="print the report of the last scheduled scan")
    timer = sub.add_parser("schedule", help="scan every day with a systemd user timer")
    timer.add_argument("--at", default="09:00", help="HH:MM (default 09:00)")
    timer.add_argument("--install", action="store_true", help="really set it up; without this it is only shown")
    timer.add_argument("--remove", action="store_true")
    for p in (check, texts, advice):
        p.add_argument("id", help="CVE-... or GHSA-...")
    for p in (check, scan, advice):
        p.add_argument("--path", action="append", help="search here for npm and Python packages (repeatable)")
        p.add_argument("--budget", type=float, default=90, help="seconds for the disk search")
    for p in (check, texts, scan, advice):
        p.add_argument("--json", action="store_true")
        p.add_argument("--show-queries", action="store_true", help="list every request that was sent")
    args = parser.parse_args(argv)
    client = Client(token=os.environ.get("GITHUB_TOKEN"))
    if args.command == "last":
        try:
            say(schedule.report_file().read_text())
        except OSError:
            say("No scheduled scan has run yet; see: nopeday schedule")
        return 0
    if args.command == "schedule":
        return run_schedule(args, parser)
    if args.command == "scan":
        return run_scan(client, args)
    if not ID.fullmatch(args.id):
        parser.error("give a CVE or GHSA ID, such as CVE-2024-6387")
    m = read_machine(client, args.path, args.budget) if args.command in ("check", "advise") else None
    record = Collector(client, m.tracker if m else None).collect(args.id)
    if args.show_queries:
        for url in client.log:
            print("GET", url, file=sys.stderr)
    if record.rejected or not record.found:
        reason = "was rejected by its publisher" if record.rejected else "has no public record in the sources asked"
        say(f"{record.id} {reason}. That says nothing about this machine.")
        for e in record.errors:
            say(f"! {e}")
        return 13
    if args.command == "sources":
        data = {"id": record.id, "texts": [dataclasses.asdict(t) for t in record.texts],
                "stopgaps": [dataclasses.asdict(t) for t in record.stopgaps]}  # fmt: skip
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            for t in record.texts:
                say(f"=== {t.source} {t.url}\n{t.text}\n")
        return 0
    assert m is not None  # noqa: S101
    record.errors += m.errors
    report = judge.judge(record, m)
    if args.command == "advise":
        return run_advice(record, report, args)
    if args.json:
        print(json.dumps({
            "id": record.id, "title": record.title, "exploited_since": record.exploited_since,
            "verdict": report.verdict, "meaning": HEAD[report.verdict],
            "findings": [dataclasses.asdict(f) | {"verdict": f.verdict} for f in report.findings],
            "not_checked": report.gaps, "looked_at": report.scope,
            "stopgaps": [dataclasses.asdict(s) for s in record.stopgaps], "errors": record.errors,
        }, indent=2))  # fmt: skip
    else:
        show(record, report, 1000 if args.all else 5)
    return EXIT[report.verdict]


def run_advice(record: Record, report: judge.Report, args: argparse.Namespace) -> int:
    try:
        conditions, measures = advise.review(json.loads(args.file.read_text(encoding="utf-8")), record)
    except (OSError, ValueError) as exc:
        say(f"The advice was refused:\n{exc}")
        return 2
    if args.json:
        lists = {"conditions": conditions, "measures": measures}
        out = {k: [dataclasses.asdict(i) for i in v] for k, v in lists.items()}
        print(json.dumps(out | {"verdict": report.verdict}, indent=2))
        return 0
    say(f"{record.id}  {record.title}")
    say(f"\nMeasured here, not by the AI: {HEAD[report.verdict]}")
    for f in [f for f in report.findings if f.state in ("vulnerable", "stale")][:5]:
        say(f"- {f.what} {f.version}: {_usage(f)}")
    for title, items in (("When it can be attacked", conditions), ("Until it is patched", measures)):
        if items:
            say(f"\n{title}")
        for item in items:
            say(f"- {item.text}  [{item.label}]")
            for key, value in item.details:
                say(f"{key}: {value}", "    ")
    return 0


def run_schedule(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    try:
        units = schedule.units(args.at)
    except ValueError as exc:
        parser.error(str(exc))
    if args.remove:
        schedule.remove()
        say("The daily scan was removed.")
    elif not args.install:
        for name, text in units.items():
            say(f"# {schedule.folder() / name}\n{text}")
        say("Nothing was changed. Add --install to set this up, --remove to undo it.")
    elif schedule.install(args.at):
        say(f"Scanning every day at {args.at}. Read the result with: nopeday last")
    else:
        say("systemd did not accept the timer; is a user session running? (systemctl --user status)")
        return 1
    return 0


def run_scan(client: Client, args: argparse.Namespace) -> int:
    if not 1 <= args.days <= 365:
        say("--days must be between 1 and 365")
        return 2
    if args.new and args.path:
        say("--new compares whole scans, so it does not work with --path")
        return 2
    result = scanner.scan(client, read_machine(client, args.path, args.budget), args.days)
    hits = scanner.only_new(result.hits, not result.gaps) if args.new else result.hits
    client.tidy()
    if args.show_queries:
        for url in client.log:
            print("GET", url, file=sys.stderr)
    if args.json:
        rows = [dataclasses.asdict(h) | {"verdict": h.finding.verdict, "tier": h.tier} for h in hits]
        out = {"since": result.since, "hits": rows, "updates": {k: c for k, (_, c) in result.updates.items()},
               "notes": result.notes, "older_unfixed": result.older_unfixed, "same_name_only": result.same_name, "not_checked": result.gaps,
               "examined": result.examined}  # fmt: skip
        print(json.dumps(out, indent=2))
    else:
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            show_scan(result, hits, args.new, 1000 if args.all else 8)
        print(text.getvalue(), end="")
        if args.save:
            path = schedule.report_file()
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_text(f"Scan of {dt.datetime.now():%Y-%m-%d %H:%M}\n\n{text.getvalue()}")
            path.chmod(0o600)
    if any(h.tier == "urgent" for h in hits):
        return 10
    return 12 if hits else 13 if result.gaps else 0


if __name__ == "__main__":
    raise SystemExit(main())
