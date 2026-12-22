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
from pathlib import Path

from . import __version__, advise, images, judge, lang, machine, schedule, trackers
from . import scan as scanner
from .lang import t
from .net import Client, SourceError
from .record import ID, Collector, Record
from .report import HEAD, say, say_text, show, show_scan, usage

EXIT = {
    judge.ACT: 10,
    judge.RESTART: 11,
    judge.PRESENT: 12,
    judge.UNKNOWN: 13,
    judge.FIXED: 0,
    judge.ABSENT: 0,
}


def read_machine(client: Client, roots: list[str] | None, budget: float) -> judge.Machine:
    system = machine.system()
    m = judge.Machine(machine.inventory(roots or list(machine.DEFAULT_ROOTS), budget), machine.processes(),
                      machine.installed(debian=bool(system) and system[0] == "debian"), system, os.uname().release,
                      upgrades=machine.upgrades())  # fmt: skip
    if m.packages is None and system and system[0] == "alpine":
        with contextlib.suppress(OSError):
            m.packages = machine.apk_installed(Path("/lib/apk/db/installed").read_text())
    m.add_nodesource()
    if system and system[0] in trackers.SUPPORTED and m.packages is not None:
        try:
            m.tracker = trackers.load(client, system)
        except SourceError as exc:
            m.errors.append(t("system packages were not checked: {error}", error=exc))
    return m


def read_images(client: Client, args: argparse.Namespace) -> tuple[list[judge.Machine], list[str]]:
    if args.no_images or args.path and not args.images:
        return [], []
    return images.read(client, args.images)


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
    last = sub.add_parser("last", help="print the report of the last scheduled scan")
    timer = sub.add_parser("schedule", help="scan every day with a systemd user timer")
    timer.add_argument("--at", default="09:00", help="HH:MM (default 09:00)")
    timer.add_argument("--install", action="store_true", help="really set it up; without this it is only shown")
    timer.add_argument("--remove", action="store_true")
    for p in (check, texts, advice):
        p.add_argument("id", help="CVE-... or GHSA-...")
    for p in (check, scan, advice):
        p.add_argument("--path", action="append", help="search only here for packages (repeatable)")
        p.add_argument("--images", action="store_true", help="read every container image, not only those in use")
        p.add_argument("--no-images", action="store_true", help="do not read container images")
        p.add_argument("--budget", type=float, default=90, help="seconds for the disk search")
    for p in (check, texts, scan, advice):
        p.add_argument("--json", action="store_true")
        p.add_argument("--show-queries", action="store_true", help="list every request that was sent")
    languages = ", ".join(f"{k} {v}" for k, v in lang.LANGUAGES.items())
    for p in (check, texts, scan, advice, last, timer):
        p.add_argument("--lang", choices=lang.LANGUAGES, metavar="LANG", help=languages)
    args = parser.parse_args(argv)
    # Programs read --json, so it stays English unless a language is asked for.
    lang.use(args.lang or ("en" if getattr(args, "json", False) else lang.detect(os.uname().release)))
    for path in getattr(args, "path", None) or []:
        if not os.path.isdir(path):
            parser.error(f"--path {path}: there is no such folder")
    client = Client(token=os.environ.get("GITHUB_TOKEN"))
    try:
        return run(client, args, parser)
    finally:
        if getattr(args, "show_queries", False):
            for url in client.log:
                print("GET", url, file=sys.stderr)


def run(client: Client, args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.command == "last":
        try:
            say_text(schedule.report_file().read_text())
        except OSError:
            say(t("No scheduled scan has run yet; see: nopeday schedule"))
        return 0
    if args.command == "schedule":
        return run_schedule(args, parser)
    if args.command == "scan":
        return run_scan(client, args)
    if not ID.fullmatch(args.id):
        parser.error("give a CVE or GHSA ID, such as CVE-2024-6387")
    m = read_machine(client, args.path, args.budget) if args.command in ("check", "advise") else None
    record = Collector(client, m.tracker if m else None).collect(args.id)
    if record.rejected or not record.found:
        text = (t("{id} was rejected by its publisher. That says nothing about this machine.", id=record.id) if record.rejected
                else t("{id} has no public record in the sources asked. That says nothing about this machine.",
                       id=record.id))  # fmt: skip
        if args.json:
            print(
                json.dumps(
                    {"id": record.id, "verdict": judge.UNKNOWN, "meaning": text, "errors": record.errors}, indent=2
                )
            )
            return 13
        say(text)
        for e in record.errors:
            say(f"! {e}")
        return 13
    if args.command == "sources":
        data = {"id": record.id, "texts": [dataclasses.asdict(x) for x in record.texts],
                "stopgaps": [dataclasses.asdict(x) for x in record.stopgaps]}  # fmt: skip
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            for x in record.texts:
                say(f"=== {x.source} {x.url}")
                say_text(x.text + "\n", mark="| ")
        return 0
    assert m is not None  # noqa: S101
    record.errors += m.errors
    report = judge.judge(record, m)
    others, unread = read_images(client, args)
    report.gaps += unread
    loaded = {m.system: m.tracker}
    for image in others:
        if image.system and image.packages and image.system not in loaded:
            try:
                loaded[image.system] = trackers.load(client, image.system)
            except SourceError as exc:
                report.gaps.append(f"{image.image}: {exc}")
                loaded[image.system] = None
        image.tracker = loaded.get(image.system)
        judge.judge_image(record, image, report)
    if args.command == "advise":
        return run_advice(record, report, args)
    if args.json:
        print(json.dumps({
            "id": record.id, "title": record.title, "exploited_since": record.exploited_since,
            "verdict": report.verdict, "meaning": t(HEAD[report.verdict]),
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
        say(t("The advice was refused:"))
        say_text(str(exc))
        return 2
    if args.json:
        lists = {"conditions": conditions, "measures": measures}
        out = {k: [dataclasses.asdict(i) for i in v] for k, v in lists.items()}
        print(json.dumps(out | {"verdict": report.verdict}, indent=2))
        return 0
    say(f"{record.id}  {record.title}")
    say("\n" + t("Measured here, not by the AI: {verdict}", verdict=t(HEAD[report.verdict])))
    for f in [f for f in report.findings if f.state in ("vulnerable", "stale")][:5]:
        say(f"- {f.what} {f.version}: {usage(f)}")
    for title, items in ((t("When it can be attacked"), conditions), (t("Until it is patched"), measures)):
        if items:
            say(f"\n{title}")
        for item in items:
            say(f"- {item.text}  [{item.label}]")
            for key, value in item.details:
                say(f"{key}:" if "\n" in value else f"{key}: {value}", "    ")
                if "\n" in value:
                    say_text(value, "      ", "| ")
    return 0


def run_schedule(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    try:
        units = schedule.units(args.at)
    except ValueError as exc:
        parser.error(str(exc))
    if args.remove:
        schedule.remove()
        say(t("The daily scan was removed."))
    elif not args.install:
        for name, text in units.items():
            say(f"# {schedule.folder() / name}")
            say_text(text)
        say(t("Nothing was changed. Add --install to set this up, --remove to undo it."))
    elif schedule.install(args.at):
        say(t("Scanning every day at {time}. Read the result with: nopeday last", time=args.at))
        say(
            t(
                "It runs only while you are logged in. For a server, once: {command}",
                command="sudo loginctl enable-linger $USER",
            )
        )
    else:
        say(t("systemd did not accept the timer; is a user session running? (systemctl --user status)"))
        return 1
    return 0


def run_scan(client: Client, args: argparse.Namespace) -> int:
    if not 1 <= args.days <= 365:
        say(t("--days must be between 1 and 365"))
        return 2
    if args.new and args.path:
        say(t("--new compares whole scans, so it does not work with --path"))
        return 2
    if sys.stderr.isatty():
        print(t("Reading this computer and the public lists. The first run downloads up to 350 MB."), file=sys.stderr)
    others, unread = read_images(client, args)
    result = scanner.scan(client, read_machine(client, args.path, args.budget), args.days, others)
    result.gaps += unread
    hits = scanner.only_new(result.hits, not result.gaps) if args.new else result.hits
    client.tidy()
    if args.json:
        rows = [dataclasses.asdict(h) | {"verdict": h.finding.verdict, "tier": h.tier} for h in hits]
        out = {"since": result.since, "hits": rows, "updates": {k: c for k, (_, c) in result.updates.items()}, "images": result.images,
               "notes": result.notes, "older_unfixed": result.older_unfixed, "same_name_only": result.same_name, "not_checked": result.gaps + result.lasting,
               "examined": result.examined}  # fmt: skip
        print(json.dumps(out, indent=2))
    else:

        def report(which: list[scanner.Hit], new: bool) -> str:
            text = io.StringIO()
            with contextlib.redirect_stdout(text):
                show_scan(result, which, new, 1000 if args.all else 8)
            return text.getvalue()

        shown = report(hits, args.new)
        print(shown, end="")
        if args.save:
            # What was urgent yesterday and is still there belongs in today's report too.
            full = shown.split("\n", 1)[0] + "\n\n" + report(result.hits, False) if args.new else shown
            path = schedule.report_file()
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_text(f"{dt.datetime.now():%Y-%m-%d %H:%M}\n\n{full}")
            path.chmod(0o600)
    if any(h.tier == "urgent" for h in hits):
        return 10
    return 12 if hits or result.updates and not args.new else 13 if result.gaps or result.lasting else 0


if __name__ == "__main__":
    raise SystemExit(main())
