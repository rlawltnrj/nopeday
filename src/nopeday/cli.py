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
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, NoReturn

from . import (
    __version__,
    advise,
    fix,
    ignore,
    images,
    judge,
    lang,
    machine,
    page,
    plan,
    remote,
    schedule,
    selfupdate,
    trackers,
    window,
    words,
)
from . import scan as scanner
from .hold import Hold
from .lang import t
from .net import OWN, Client, SourceError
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
    m = judge.read(roots or list(machine.DEFAULT_ROOTS), budget)
    if server := remote.now():
        places = {p for copies in m.inventory.copies.values() for c in copies for p in (c.root, c.path)}
        server.real = judge.real_places(places | {a for p in m.procs for a in p.paths() if a.startswith("/")})
    m.add_nodesource()
    system = m.system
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


COMMANDS = ("gui", "tui", "scan", "check", "fix", "server", "ignore", "last", "schedule", "history", "self-update", "advise", "sources")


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
    rows = [("nopeday gui", t("a window: look at this computer and update things")),
            ("nopeday tui", t("the same inside the terminal, with mouse or keyboard; also for a computer without a desktop")),
            ("nopeday cli", t("the same as text: nopeday cli shows it, nopeday cli fix updates")),
            ("nopeday scan", t("print what to do first, without the screen")),
            ("nopeday scan --all", t("the same, with every detail")),
            ("nopeday scan --new", t("only what was not there last time")),
            ("nopeday scan --html report.html", t("a report for the browser, to print or to pass on")),
            ("nopeday check CVE-2024-6387", t("one vulnerability: is this computer affected, and what helps until it is patched?")),
            ("nopeday fix", t("update one thing after the other, with a question before each")),
            ("nopeday scan --server root@203.0.113.7", t("the same for a server of yours, over ssh; nothing is changed there")),
            ("nopeday server", t("the servers that the screen offers: add, remove")),
            ("nopeday ignore CVE-2024-6387", t("leave a vulnerability or a folder out of the scans")),
            ("nopeday schedule", t("scan every day; nopeday last shows the result")),
            ("nopeday history", t("what was updated here, and when")),
            ("nopeday self-update", t("update nopeday itself"))]  # fmt: skip
    say()
    for command, text in rows:
        say(f"  {command:<41}{text}")
    say()
    say(t("nopeday alone opens the window, or what comes next in this list where there is none."))
    say(t("Only nopeday fix changes anything, and only after a yes. What is installed here is never sent anywhere."))
    say(t("Options of a command: {command}", command="nopeday scan --help"))
    say(t("Another language: {command}", command="nopeday --lang en (" + ", ".join(lang.LANGUAGES) + ")"))


def for_the_screen(argv: list[str]) -> bool:
    """`nopeday` and `nopeday fix` at a terminal open the screen. Every other option, and "cli" in front, is for the printed form."""
    left = [a for n, a in enumerate(argv) if not a.startswith("--lang") and (not n or argv[n - 1] != "--lang")]
    return left in ([], ["fix"]) and _app() is not None


def without_cli(argv: list[str]) -> list[str]:
    """"cli" in front of anything, or alone, asks for text."""
    if argv[:1] != ["cli"]:
        return argv
    rest = argv[1:]
    return ["fix", "--plain", *rest[1:]] if rest[:1] == ["fix"] else rest or ["scan"]


def _app() -> Any:
    try:
        from . import app
    except ImportError:  # installed without its dependencies, as some distributions do
        return None
    return app if app.possible() else None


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

    screen = command("gui", t("a window: look at this computer and update things"))
    inside = command("tui", t("the same inside the terminal, with mouse or keyboard; also for a computer without a desktop"))
    scan = command("scan", t("print what to do first, without the screen"))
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
    repair.add_argument("--plain", action="store_true", help=t("ask line by line, without the screen"))
    repair.add_argument("--all", action="store_true", help=t("list everything that is for you to do"))
    servers = command("server", t("the servers that the screen offers: add, remove"))
    servers.add_argument("what", nargs="*", metavar="add | remove ADDRESS", help=t("ADDRESS is what you type after ssh, for example: root@203.0.113.7"))
    leave = command("ignore", t("leave a vulnerability or a folder out of the scans"))
    leave.add_argument("what", nargs="?", help=t("a CVE or GHSA ID, or a folder; without it, the list is shown"))
    leave.add_argument("--reason", default="", help=t("a note for yourself"))
    leave.add_argument("--remove", action="store_true", help=t("show it again"))
    last = command("last", t("the report of the last daily scan"))
    timer = command("schedule", t("scan every day; nopeday last shows the result"))
    timer.add_argument("--at", default="09:00", help=t("the time as HH:MM (default 09:00)"))
    timer.add_argument("--install", action="store_true", help=t("really set it up; without this it is only shown"))
    timer.add_argument("--remove", action="store_true", help=t("undo it"))
    past = command("history", t("what was updated here, and when"))
    itself = command("self-update", t("update nopeday itself"))
    advice = command("advise", t("check and print advice that an AI wrote (a JSON file)"))
    advice.add_argument("--file", required=True, type=Path, help=t("the JSON file"))
    texts = command("sources", t("print what the public sources say (a text by strangers)"))
    for p in (check, texts, advice):
        p.add_argument("id", nargs="?", default="", help=t("a CVE or GHSA ID"))
    for p in (screen, inside, check, scan, advice, repair):
        p.add_argument("--path", action="append", help=t("search only here for packages (can be given several times)"))
        p.add_argument("--images", action="store_true", help=t("read every container image, not only those in use"))
        p.add_argument("--no-images", action="store_true", help=t("do not read container images"))
        p.add_argument("--budget", type=float, default=90, help=t("the most seconds to search the disk (default 90)"))
    for p in (screen, inside, check, scan, repair):
        p.add_argument("--server", metavar="ADDRESS", help=t("look at this server over ssh instead; what you type after ssh"))
    for p in (check, texts, scan, advice):
        p.add_argument("--json", action="store_true", help=t("for programs"))
    for p in (check, texts, scan, advice, repair):
        p.add_argument("--show-queries", action="store_true", help=t("list every request that was sent"))
    languages = ", ".join(f"{k} {v}" for k, v in lang.LANGUAGES.items())
    for p in (screen, inside, check, texts, scan, advice, repair, servers, leave, last, timer, past, itself):
        p.add_argument("--lang", choices=lang.LANGUAGES, metavar="LANG", help=languages)
    return parser


def chosen_language(argv: list[str]) -> str:
    """Known before the arguments are read, because their help and errors are translated too."""
    asked = next((b for a, b in zip(argv, argv[1:], strict=False) if a == "--lang"), "")
    asked = asked or next((a.partition("=")[2] for a in argv if a.startswith("--lang=")), "")
    if asked in lang.LANGUAGES:
        return asked
    # Programs read --json, so it stays English unless a language is asked for.
    if "--json" in argv:
        return "en"
    try:  # what was chosen on the screen
        chosen = ignore.file().with_name("language").read_text(encoding="utf-8").strip()
    except (OSError, ValueError, KeyError):
        chosen = ""
    return chosen if chosen in lang.LANGUAGES else lang.detect(os.uname().release)


def main(argv: list[str] | None = None) -> int:
    argv = without_cli(list(sys.argv[1:] if argv is None else argv))
    lang.use(chosen_language(argv))
    screen = for_the_screen(argv)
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
    if argv[0] == "server":  # the address may have options of ssh in it
        rest = [a for n, a in enumerate(argv[1:]) if not a.startswith("--lang") and argv[n] != "--lang"]
        if not {"-h", "--help"} & set(rest):
            return run_server(rest)
    parser = arguments()
    args = parser.parse_args(argv)
    if not getattr(args, "id", "-"):
        wrong(t("give a CVE or GHSA ID, for example: {command}", command=f"nopeday {args.command} CVE-2024-6387"))
    server = getattr(args, "server", None)
    if server is not None:
        try:
            remote.use(remote.Server(remote.understand(server)))
        except ValueError as exc:
            wrong(str(exc))
        if getattr(args, "new", False):
            wrong(t("--new compares whole scans of this computer, so it does not work with --path or --server"))
        if args.command == "fix":
            wrong(t("On a server nothing is changed from here. What to do there: {command}", command="nopeday scan" + remote.option()))
    for path in getattr(args, "path", None) or []:
        if server is None and not os.path.isdir(path):
            wrong(f"--path {path}: " + t("there is no such folder"))
    client = Client(token=os.environ.get("GITHUB_TOKEN"))
    if screen or args.command in ("gui", "tui"):
        return run_app(client, args)
    waiting = sys.stderr.isatty() and not getattr(args, "json", False)
    if waiting:
        client.progress = lambda text: print(f"\r\033[K{text} ..." if text else "\r\033[K", end="", file=sys.stderr, flush=True)
    try:
        if chosen := remote.now():
            client.progress(t("Connecting to {name}", name=chosen))
            if sys.stdin.isatty():
                client.progress("")
            chosen.connect(at_terminal=sys.stdin.isatty())
            chosen.start()
        return run(client, args)
    except (remote.ServerError, remote.Refused) as exc:
        client.progress("")
        say("! " + str(exc))
        return 13
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    except Exception as exc:
        if not (chosen := remote.now()):
            raise
        client.progress("")  # it may send anything, but no fault of this program should come of that
        say("! " + t("The server {name} gave an answer that makes no sense.", name=chosen) + f" ({type(exc).__name__})")
        return 13
    finally:
        remote.use(None)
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
    if args.command == "history":
        return run_history()
    if args.command == "self-update":
        return run_self_update(client)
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
    if (server := remote.now()) and server.lost:
        raise remote.ServerError(server.lost)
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


def run_history() -> int:
    past = fix.remembered()
    for d in past:
        say(f"{d['when']}  {'✓' if d['good'] else '!'} {d['what']}" + ("" if d["good"] else "  " + t("not finished")))
        for command in d["commands"]:
            say(command, "    ")
    if not past:
        say(t("Nothing has been updated with nopeday yet."))
    return 0


def run_self_update(client: Client) -> int:
    latest, command = selfupdate.newer(client), selfupdate.command()
    if latest is None:
        say(t("This is version {number}. Whether there is a newer one could not be found out.", number=__version__))
        return 1
    if not latest:
        say(t("This is version {number}, and there is no newer one.", number=__version__))
        return 0
    if problem := fix.refused():
        say(problem)
        return 2
    if not command or not fix.at_terminal():
        say(t("Version {number} is out. It was not installed with uv or pipx, so install it the way you installed this one.", number=latest) if not command
            else t("Version {number} is out. This command brings it: {command}", number=latest, command=shlex.join(command)))  # fmt: skip
        return 0
    say(t("Version {number} is out. This command brings it: {command}", number=latest, command=shlex.join(command)))
    return bring(command) if fix.ask(t("Run this now? [y = yes, n = no, q = stop]") + " ") else 0


def bring(command: tuple[str, ...]) -> int:
    """After a yes. This program runs on from memory, and nothing else of it is loaded any more."""
    fix.forget_typed()
    ended = fix.run(command, sys.prefix)
    if ended is None:
        say(t("The program {name} was not found, so this step ends here.", name=command[0]))
    elif ended:
        say(t("It ended with an error ({code}); what it printed above says why.", code=ended))
    return 1 if ended is None else ended


def look(client: Client, args: argparse.Namespace, days: int = 14) -> scanner.Scan:
    """The whole scan, without what the user chose to leave out."""
    server = remote.now()
    client.progress(t("Reading the server {name} (the first run also downloads up to 350 MB of public lists to this computer)", name=server) if server
                    else t("Reading this computer (the first run also downloads up to 350 MB of public lists)"))  # fmt: skip
    others, unread = read_images(client, args)
    result = scanner.scan(client, read_machine(client, args.path, args.budget), days, others)
    result.gaps += unread
    if server and server.lost:  # half an answer must not look like a whole one
        raise remote.ServerError(server.lost)
    try:
        ignore.apply(result, ignore.load() if not server else [])  # that list is about this computer
    except ValueError as exc:
        result.gaps.append(
            t("your list of what to leave out could not be read, so everything is shown: {error}", error=exc)
        )
    client.tidy()
    client.progress("")
    return result


def run_app(client: Client, args: argparse.Namespace) -> int:
    args.path, args.images, args.no_images, args.budget = (getattr(args, k, d) for k, d in
                                                           (("path", None), ("images", False), ("no_images", False), ("budget", 90)))  # fmt: skip

    first, folders = str(remote.now() or ""), args.path

    def search(progress: Any) -> scanner.Scan:
        client.progress = progress
        args.path = folders if str(remote.now() or "") == first else None  # they were meant for the computer it began with
        return look(client, args)

    update = selfupdate.command()
    if args.command != "tui" and (ended := run_window(client, search, update)) is not None:
        return ended
    app = _app()
    if app is None:
        wrong(t("The screen needs a terminal. In print: {command}", command="nopeday scan"))
    while True:
        screen = app.Nopeday(search, lambda: client.received, lambda s: code(s, s.hits), lambda: selfupdate.newer(client), update)
        with Hold(screen.end_now, screen.end_now) as hold:
            try:
                ended = screen.run()
            finally:
                screen.close(hold)
        if screen.after != "again":
            break
        if not getattr(args, "lang", None):  # somebody has chosen another one on the screen
            lang.use(chosen_language([]))
    if screen.after == "upgrade":
        return renew(update)
    ended = 130 if ended is None else ended
    if screen.searching and screen.searching.is_alive():
        leave(client, ended)
    return ended


def run_window(client: Client, search: Any, update: tuple[str, ...]) -> int | None:
    """None: there is no window here, so it goes on in the terminal."""
    browser = window.browser()
    if not browser:
        return None
    shown = window.Window(search, lambda: client.received, lambda: selfupdate.newer(client), update)
    say(t("nopeday opens its window. It ends when that is closed, or with Ctrl+C here. Leave this terminal open until then."))
    with Hold(shown.end_now) as hold:
        after = shown.run() if window.show(browser, shown.address) else "never"
        if shown.working():
            say(t("The window has closed, but the update is still running. Please wait."))
        shown.close(hold)
    if after == "never":
        say(t("No window came up, so it goes on here."))
        return None
    if after == "upgrade":
        return renew(update)
    if after == "taken":
        say("! " + t("Something else on this computer has used the address of the window, so nopeday has ended. Nothing was changed."))
        return 1
    ended = code(shown.scan, shown.scan.hits) if shown.scan else 130
    if shown.busy:
        leave(client, ended)
    return ended


def renew(update: tuple[str, ...]) -> int:
    """This program itself, after a yes, and then once more as it was started."""
    ended = bring(update)
    if not ended and os.access(sys.argv[0], os.X_OK):
        os.execv(sys.argv[0], sys.argv)  # noqa: S606 (this program itself, as it was started)
    return ended


def leave(client: Client, ended: int) -> None:
    """End now. Python would first wait until the search has done all that is left, and that can take minutes."""
    mine = [*client.cache.glob(f"*.{OWN}.*part"), *Path(tempfile.gettempdir()).glob(f"nopeday-{OWN}-*")]
    for path in mine:  # what is not finished. Everything else is there as a whole or not at all
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink(missing_ok=True)
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(ended)


def code(result: scanner.Scan, hits: list[scanner.Hit], new: bool = False) -> int:
    if any(h.tier == "urgent" for h in hits):
        return 10
    return 12 if hits or result.updates and not new else 13 if result.gaps or result.lasting else 0


def run_scan(client: Client, args: argparse.Namespace) -> int:
    if not 1 <= args.days <= 365:
        say(t("--days must be between 1 and 365"))
        return 2
    if args.new and args.path:
        say(t("--new compares whole scans of this computer, so it does not work with --path or --server"))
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
        out = {"server": str(remote.now() or ""), "since": result.since, "todo": todo, "hits": rows, "updates": {k: c for k, (_, c) in result.updates.items()}, "images": result.images,
               "notes": result.notes + result.remarks, "older_unfixed": result.older_unfixed, "same_name_only": result.same_name,
               "left_out_by_user": sorted(result.left_out), "not_checked": result.gaps + result.lasting,
               "examined": result.examined}  # fmt: skip
        print(json.dumps(out, indent=2))
    else:

        def report(which: list[scanner.Hit], new: bool) -> str:
            text = io.StringIO()
            with contextlib.redirect_stdout(text):
                if server := remote.now():
                    say(t("The server {name}. It was only read. To run a command there, log in first: {command}", name=server, command=server.target.command()))
                    say()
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
    if problem := fix.refused():
        say(problem)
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
            if command := fix.check(steps[0]):
                say(t("Before and after it, this command looks whether everything still fits together: {command}", command=shlex.join(command)), "   ")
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
            say(f"- {label(step)}: {fix.result(step, now, not unseen, result.hits)}")
        show_gaps(unseen)
        say(t("Programs that were running keep the old version until they are started again."))
    return code(result, result.hits)


def _show(steps: list[plan.Step], number: int = 0) -> None:
    """Places that share one command."""
    show_steps(steps[:1], number)
    if steps[1:]:
        say(t("the same command is also for: {names}", names=", ".join(map(label, steps[1:]))), "   ")


def _run(step: plan.Step) -> None:
    before, ended = fix.health(step), None
    for n, command in enumerate(step.update.run):
        if n and before is not None and fix.Health(twice=fix.twice(step.root)).since(before):
            say(t("The second half was left out, because it would have made things worse."))
            break
        fix.forget_typed()  # what was pasted after the yes is not meant for this program
        ended = fix.run(command, step.root)
        if ended is None:
            say(t("The program {name} was not found, so this step ends here.", name=command[0]))
        elif ended:
            say(t("It ended with an error ({code}); what it printed above says why.", code=ended))
        if ended != 0:
            break
    fix.remember(step.update.run, words.name(step), ended == 0)
    if before is None:
        return
    after = fix.health(step)
    for text in words.health(before, after):
        say("! " + text)
    if after and (back := fix.repair(step.root, after.since(before))):
        say(t("This command puts back what is missing:"))
        say(back, "  ")


def run_server(words: list[str]) -> int:
    known = remote.kept()
    if not words:
        for x in known:
            say(f"- {x.typed()}")
        if not known:
            say(t("No server has been added. For example: {command}", command="nopeday server add root@203.0.113.7"))
        return 0
    action, *rest = words
    if action not in ("add", "remove") or not rest:
        wrong(t("See: {command}", command="nopeday server --help"))
    try:
        target = remote.understand(shlex.join(rest) if len(rest) > 1 else rest[0])
    except ValueError as exc:
        wrong(str(exc))
    if action == "remove" and target not in known:
        say(t("{name} was not in the list.", name=target.typed()))
        return 1
    remote.keep([*(x for x in known if x != target), *([target] if action == "add" else [])])
    if action == "add":
        say(t("Added. Look at it: {command}", command=f"nopeday scan --server {shlex.quote(target.typed())}"))
    else:
        say(t("{name} was taken off the list.", name=target.typed()))
    return 0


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
