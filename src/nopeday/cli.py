"""Command line."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as dt
import difflib
import io
import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any, NoReturn

from . import __version__, advise, fix, ignore, images, judge, lang, machine, page, plan, schedule, trackers
from . import scan as scanner
from .lang import t
from .net import Client, SourceError
from .record import ID, Collector, Record, spelled
from .report import HEAD, label, say, say_text, show, show_first, show_gaps, show_scan, show_steps, usage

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


COMMANDS = ("scan", "check", "fix", "ignore", "last", "schedule", "advise", "sources")


class _Usage(argparse.HelpFormatter):
    def add_usage(self, usage: Any, actions: Any, groups: Any, prefix: str | None = None) -> None:
        super().add_usage(usage, actions, groups, prefix if prefix is not None else t("usage") + ": ")


class Parser(argparse.ArgumentParser):
    """argparse, with the headings and errors in the reader's language."""

    asked = "scan"  # the command that was typed

    def __init__(self, **options: Any) -> None:
        super().__init__(add_help=False, allow_abbrev=False, formatter_class=_Usage, **options)
        self._positionals.title, self._optionals.title = t("what to give"), t("options")
        self.add_argument("-h", "--help", action="help", help=t("show this help"))

    def error(self, message: str) -> NoReturn:
        say(t("This was not understood: {detail}", detail=message))
        wrong(t("See: {command}", command=f"nopeday {self.asked} --help"))


def wrong(text: str) -> NoReturn:
    say(text)
    raise SystemExit(2)


def overview() -> None:
    """The help for everybody. The options are in the help of each command."""
    say(t("nopeday finds the known vulnerabilities that concern this computer, and says what to do about them."))
    rows = [("nopeday", t("look at this computer and show what to do first")),
            ("nopeday scan --all", t("the same, with every detail")),
            ("nopeday scan --new", t("only what was not there last time")),
            ("nopeday scan --html report.html", t("a report for the browser, to print or to pass on")),
            ("nopeday check CVE-2024-6387", t("one vulnerability: is this computer affected, and what helps until it is patched?")),
            ("nopeday fix", t("update one thing after the other, with a question before each")),
            ("nopeday ignore CVE-2024-6387", t("leave a vulnerability or a folder out of the scans")),
            ("nopeday schedule", t("scan every day; nopeday last shows the result"))]  # fmt: skip
    say()
    for command, text in rows:
        say(f"  {command:<33}{text}")
    say()
    say(t("Only nopeday fix changes anything, and only after a yes. What is installed here is never sent anywhere."))
    say(t("Options of a command: {command}", command="nopeday scan --help"))
    say(t("Another language: {command}", command="nopeday --lang en (" + ", ".join(lang.LANGUAGES) + ")"))


def spell_out(argv: list[str]) -> list[str]:
    """What people type, as the full command: nothing, only options, or only an ID."""
    if not argv:
        return ["scan"]
    first, *rest = argv
    if first == "help":
        return [*rest[:1], "--help"]
    if ID.fullmatch(first):
        return ["check", *argv]
    if not first.startswith("-"):
        return argv
    for wish, option in (("-h", "--help"), ("--help", "--help"), ("--version", "--version")):
        if wish in argv:  # also after --lang
            return [option]
    return ["scan", *argv]


def arguments() -> Parser:
    parser = Parser(prog="nopeday")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name: str, text: str) -> Parser:
        return sub.add_parser(name, prog=f"nopeday {name}", description=text)

    scan = command("scan", t("look at this computer and show what to do first"))
    scan.add_argument("--all", action="store_true", help=t("the same, with every detail"))
    scan.add_argument("--new", action="store_true", help=t("only what was not there last time"))
    scan.add_argument("--html", type=Path, metavar="FILE", help=t("a report for the browser, to print or to pass on"))
    scan.add_argument("--save", action="store_true", help=t("also keep the report for nopeday last"))
    scan.add_argument(
        "--days", type=int, default=14, help=t("how many days back new entries count as recent (default 14)")
    )
    check = command("check", t("one vulnerability: is this computer affected, and what helps until it is patched?"))
    check.add_argument("--all", action="store_true", help=t("list every copy"))
    repair = command("fix", t("update one thing after the other, with a question before each"))
    repair.add_argument("--all", action="store_true", help=t("list everything that is for you to do"))
    leave = command("ignore", t("leave a vulnerability or a folder out of the scans"))
    leave.add_argument("what", nargs="?", help=t("a CVE or GHSA ID, or a folder; without it, the list is shown"))
    leave.add_argument("--reason", default="", help=t("a note for yourself"))
    leave.add_argument("--remove", action="store_true", help=t("show it again"))
    last = command("last", t("the report of the last daily scan"))
    timer = command("schedule", t("scan every day; nopeday last shows the result"))
    timer.add_argument("--at", default="09:00", help=t("the time as HH:MM (default 09:00)"))
    timer.add_argument("--install", action="store_true", help=t("really set it up; without this it is only shown"))
    timer.add_argument("--remove", action="store_true", help=t("undo it"))
    advice = command("advise", t("check and print advice that an AI wrote (a JSON file)"))
    advice.add_argument("--file", required=True, type=Path, help=t("the JSON file"))
    texts = command("sources", t("print what the public sources say (a text by strangers)"))
    for p in (check, texts, advice):
        p.add_argument("id", nargs="?", default="", help=t("a CVE or GHSA ID"))
    for p in (check, scan, advice, repair):
        p.add_argument("--path", action="append", help=t("search only here for packages (can be given several times)"))
        p.add_argument("--images", action="store_true", help=t("read every container image, not only those in use"))
        p.add_argument("--no-images", action="store_true", help=t("do not read container images"))
        p.add_argument("--budget", type=float, default=90, help=t("the most seconds to search the disk (default 90)"))
    for p in (check, texts, scan, advice):
        p.add_argument("--json", action="store_true", help=t("for programs"))
    for p in (check, texts, scan, advice, repair):
        p.add_argument("--show-queries", action="store_true", help=t("list every request that was sent"))
    languages = ", ".join(f"{k} {v}" for k, v in lang.LANGUAGES.items())
    for p in (check, texts, scan, advice, repair, leave, last, timer):
        p.add_argument("--lang", choices=lang.LANGUAGES, metavar="LANG", help=languages)
    return parser


def chosen_language(argv: list[str]) -> str:
    """Known before the arguments are read, because their help and errors are translated too."""
    asked = next((b for a, b in zip(argv, argv[1:], strict=False) if a == "--lang"), "")
    asked = asked or next((a.partition("=")[2] for a in argv if a.startswith("--lang=")), "")
    if asked in lang.LANGUAGES:
        return asked
    # Programs read --json, so it stays English unless a language is asked for.
    return "en" if "--json" in argv else lang.detect(os.uname().release)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    lang.use(chosen_language(argv))
    argv = spell_out(argv)
    if argv[0] in ("-h", "--help"):
        overview()
        return 0
    if argv[0] not in COMMANDS and argv[0] != "--version":
        say(t("There is no command {name}.", name=argv[0]))
        close = difflib.get_close_matches(argv[0], COMMANDS, 1, 0.5)
        say(
            t("Did you mean: {command}", command=f"nopeday {close[0]}")
            if close
            else t("See: {command}", command="nopeday --help")
        )
        return 2
    Parser.asked = argv[0]
    parser = arguments()
    args = parser.parse_args(argv)
    if not getattr(args, "id", "-"):
        wrong(t("give a CVE or GHSA ID, for example: {command}", command=f"nopeday {args.command} CVE-2024-6387"))
    for path in getattr(args, "path", None) or []:
        if not os.path.isdir(path):
            wrong(f"--path {path}: " + t("there is no such folder"))
    client = Client(token=os.environ.get("GITHUB_TOKEN"))
    waiting = sys.stderr.isatty() and not getattr(args, "json", False)
    if waiting:
        client.progress = lambda text: print(f"\r\033[K{text} ...", end="", file=sys.stderr, flush=True)
    try:
        return run(client, args)
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    finally:
        if getattr(args, "show_queries", False):
            for url in client.log:
                print("GET", url, file=sys.stderr)


def run(client: Client, args: argparse.Namespace) -> int:
    if args.command == "last":
        try:
            say_text(schedule.report_file().read_text())
        except OSError:
            say(t("No scheduled scan has run yet; see: nopeday schedule"))
        return 0
    if args.command == "schedule":
        return run_schedule(args)
    if args.command == "scan":
        return run_scan(client, args)
    if args.command == "fix":
        return run_fix(client, args)
    if args.command == "ignore":
        return run_ignore(args)
    if not ID.fullmatch(args.id):
        wrong(t("give a CVE or GHSA ID, for example: {command}", command=f"nopeday {args.command} CVE-2024-6387"))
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


def run_schedule(args: argparse.Namespace) -> int:
    try:
        units = schedule.units(args.at)
    except ValueError as exc:
        wrong(str(exc))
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


def look(client: Client, args: argparse.Namespace, days: int = 14) -> scanner.Scan:
    """The whole scan, without what the user chose to leave out."""
    client.progress(t("Reading this computer (the first run also downloads up to 350 MB of public lists)"))
    others, unread = read_images(client, args)
    result = scanner.scan(client, read_machine(client, args.path, args.budget), days, others)
    result.gaps += unread
    try:
        ignore.apply(result, ignore.load())
    except ValueError as exc:
        result.gaps.append(
            t("your list of what to leave out could not be read, so everything is shown: {error}", error=exc)
        )
    client.tidy()
    if client.progress and sys.stderr.isatty():
        print("\r\033[K", end="", file=sys.stderr, flush=True)
    return result


def code(result: scanner.Scan, hits: list[scanner.Hit], new: bool = False) -> int:
    if any(h.tier == "urgent" for h in hits):
        return 10
    return 12 if hits or result.updates and not new else 13 if result.gaps or result.lasting else 0


def run_scan(client: Client, args: argparse.Namespace) -> int:
    if not 1 <= args.days <= 365:
        say(t("--days must be between 1 and 365"))
        return 2
    if args.new and args.path:
        say(t("--new compares whole scans, so it does not work with --path"))
        return 2
    if args.html and (problem := page.refuses(args.html)):
        wrong(problem)
    result = look(client, args, args.days)
    hits = scanner.only_new(result.hits, not result.gaps) if args.new else result.hits
    if args.html:
        try:
            page.write(args.html, result, hits)
        except OSError as exc:
            wrong(t("{file} cannot be written: {error}", file=args.html, error=exc.strerror or exc))
    if args.json:
        rows = [dataclasses.asdict(h) | {"verdict": h.finding.verdict, "tier": h.tier} for h in hits]
        todo = [{"place": label(s), "urgent": s.urgent, "vulnerabilities": len(s.counted), "command": s.update.command(),
                 "notes": [*s.update.notes, *([s.update.needs] if s.update.needs else [])], "nopeday_fix": fix.can_run(s.update, s.root)}
                for s in plan.steps(result, hits)]  # fmt: skip
        out = {"since": result.since, "todo": todo, "hits": rows, "updates": {k: c for k, (_, c) in result.updates.items()}, "images": result.images,
               "notes": result.notes + result.remarks, "older_unfixed": result.older_unfixed, "same_name_only": result.same_name,
               "left_out_by_user": sorted(result.left_out), "not_checked": result.gaps + result.lasting,
               "examined": result.examined}  # fmt: skip
        print(json.dumps(out, indent=2))
    else:

        def report(which: list[scanner.Hit], new: bool) -> str:
            text = io.StringIO()
            with contextlib.redirect_stdout(text):
                show_scan(result, which, new, 1000) if args.all else show_first(result, which, new)
            return text.getvalue()

        shown = report(hits, args.new)
        print(shown, end="")
        if args.html:
            say("\n" + t("The report is in {file}. It lists what is installed here: pass it on only to people you trust with that.",
                         file=args.html))  # fmt: skip
        if args.save:
            # What was urgent yesterday and is still there belongs in today's report too.
            full = shown.split("\n", 1)[0] + "\n\n" + report(result.hits, False) if args.new else shown
            path = schedule.report_file()
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_text(f"{dt.datetime.now():%Y-%m-%d %H:%M}\n\n{full}")
            path.chmod(0o600)
    return code(result, hits, args.new)


def run_fix(client: Client, args: argparse.Namespace) -> int:
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "0") != "0":
        say(t("Start this without sudo: commands that need it ask for it themselves, and the others would leave files in your "
              "folders that belong to root."))  # fmt: skip
        return 2
    result = look(client, args)
    ready, by_hand = fix.offered(plan.steps(result, result.hits))
    done: list[plan.Step] = []
    if ready and not fix.at_terminal():
        say(t("These could be run from here, but only at a terminal, where somebody can say yes:"))
        for n, steps in enumerate(ready, 1):
            _show(steps, n)
    elif ready:
        say(t("Nothing runs without your yes. Some of these programs then ask once more."))
        for n, steps in enumerate(ready, 1):
            say(f"\n[{n}/{len(ready)}]")
            _show(steps)
            answer = fix.ask("   " + t("Run this now? [y = yes, n = no, q = stop]") + " ")
            if answer is None:
                break
            if answer:
                _run(steps[0])
                done += steps
    if by_hand:
        say("\n" + t("For you to do, because somebody has to see whether everything still works afterwards:"))
        show_steps(by_hand if args.all else by_hand[:5])
        if len(by_hand) > 5 and not args.all:
            say("  " + t("... and {count} more; use --all", count=len(by_hand) - 5))
    if not ready and not by_hand:
        show_first(result, result.hits, False)
    if done:
        say()
        before, result = result, look(client, args)
        now, unseen = plan.steps(result, result.hits), fix.unseen(before, result)
        say(t("Looked again:"))
        for step in done:
            say(f"- {label(step)}: {fix.result(step, now, not unseen)}")
        show_gaps(unseen)
        say(t("Programs that were running keep the old version until they are started again."))
    return code(result, result.hits)


def _show(steps: list[plan.Step], number: int = 0) -> None:
    """Places that share one command."""
    show_steps(steps[:1], number)
    if steps[1:]:
        say(t("the same command is also for: {names}", names=", ".join(map(label, steps[1:]))), "   ")


def _run(step: plan.Step) -> None:
    for command in step.update.run:
        fix.forget_typed()  # what was pasted after the yes is not meant for this program
        ended = fix.run(command, step.root)
        if ended is None:
            say(t("The program {name} was not found, so this step ends here.", name=command[0]))
        elif ended:
            say(t("It ended with an error ({code}); what it printed above says why.", code=ended))
        if ended != 0:
            break


def run_ignore(args: argparse.Namespace) -> int:
    try:
        choices = ignore.load()
    except ValueError as exc:
        say(t("{file} could not be read: {error}", file=ignore.file(), error=exc))
        return 1
    if not args.what:
        for c in choices:
            say(f"- {c.what}  {c.since}  {c.reason}".rstrip())
        if not choices:
            say(t("Nothing is left out. For example: {command}", command="nopeday ignore CVE-2024-6387"))
        else:
            say(t("Show one again: {command}", command="nopeday ignore --remove " + shlex.quote(choices[0].what)))
        return 0
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "0") != "0":
        say(t("Start this without sudo. A scan with administrator rights uses the same list."))
        return 2
    what = spelled(args.what) if ID.fullmatch(args.what) else os.path.abspath(os.path.expanduser(args.what))
    kept = [c for c in choices if c.what != what]
    if args.remove:
        if len(kept) == len(choices):
            say(t("{what} was not left out.", what=what))
            return 1
        ignore.save(kept)
        say(t("{what} is shown again.", what=what))
        return 0
    if not ID.fullmatch(what) and (what == "/" or not os.path.isdir(what)):
        wrong(t("give a CVE or GHSA ID, or a folder that exists: {what}", what=args.what))
    ignore.save([*kept, ignore.Choice(what, f"{dt.datetime.now(dt.UTC):%Y-%m-%d}", args.reason)])
    say(t("{what} is left out from now on. Every scan still says how many vulnerabilities that hides.", what=what))
    if ID.fullmatch(what):
        say(t("If it is used in attacks later, it is shown again."))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
