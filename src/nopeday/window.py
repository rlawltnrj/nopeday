"""
The window: what `app.py` shows in the terminal, as a page that this program serves to the one window it has opened.

Updates can be started there and a password goes through it, so nobody else may get in: no other web page, no other user of this
computer, no program that tries ports.
- It listens on 127.0.0.1 only, at a port that the system chooses, for as long as the window is open.
- The window brings a ticket that is good once, and gets a key for it that goes with every request. A ticket that comes a second time
  was read by somebody else: then everything ends. The other users of a computer can read the ticket in the list of what runs, so it is
  only good for a program of the same user: every connection of somebody else is closed before a word of it is read.
- Without the key there is only the empty page. Every request has to name this address as its host and its origin, and is JSON sent
  with a header of its own, which no other page can do.
- The page never says what runs. It gives the number of a question; the commands of that question are kept here, and `fix.py`
  decides about them as always. A yes that comes before somebody can have read the question is none.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hmac
import html
import importlib.resources
import json
import os
import re
import secrets
import select
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__, fix, judge, lang, plan, remote, schedule, words
from . import page as report_page
from .desk import Desk, choice, keep_choice, line
from .hold import Hold
from .job import Job, Talk, restart_needed
from .lang import LANGUAGES, language, t
from .plan import Step
from .report import about, flags, label
from .scan import Scan
from .terminal import Terminal

PATIENCE = 0.6  # seconds in which a click is not yet an answer: it was meant for what was there before
OPENING = 30  # seconds until the window has to have come up
CLOSED = 4  # seconds after which a window that has gone does not come back, as it does when it is loaded again
ASLEEP = 1800  # the same for one that says nothing at all: a browser may put it to sleep
LONGEST = 64 << 10  # bytes of a request
MOST = 64  # connections at the same time; a browser needs six
COLOURS = ("light", "dark", "auto")
FILES = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"), "/window.js": ("window.js", "text/javascript"), "/icon.svg": ("icon.svg", "image/svg+xml")}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; "
                               "form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
}  # fmt: skip


def texts() -> dict[str, str]:
    """What stands on the page itself."""
    return {
        "todo": t("To do"), "hand": t("For a person"), "know": t("Good to know"), "servers": t("Servers"), "history": t("Past updates"), "settings": t("Settings"),
        "handnote": t("nopeday does not change these by itself. It shows what to do, for you or for whoever looks after them."),
        "knownote": t("Only to read: results, hints, and what could not be checked."),
        "find": t("Find a program or a CVE number"), "again": t("Look again"), "one": t("Only this one"), "copy": t("Copy the command"), "copied": t("Copied"),
        "close": t("Close"), "why": t("Why it matters"), "happens": t("What happens when you update"), "what": t("What to do"), "where": t("Where"),
        "command": t("Command"), "advice": t("For whoever looks after it"), "packages": t("Packages"), "empty": t("Nothing is in this list."), "toggle": t("Update this too"),
        "here": t("This computer"), "add": t("Add a server of yours: what you type after ssh, for example root@203.0.113.7"), "look": t("Look at it"),
        "remove": t("Take off the list"), "ssh": t("from your ssh settings"),
        "serversnote": t("Servers are only read, over ssh. Nothing is installed or changed there, and what is found there comes only to this computer."),
        "none": t("Nothing has been updated with nopeday yet."), "colours": t("Colours"), "light": t("Bright"), "dark": t("Dark"), "auto": t("Like the computer"),
        "language": t("Language"), "view": t("More details"), "viewnote": t("numbers, versions, paths and commands"), "daily": t("Look every day by itself"),
        "on": t("on"), "off": t("off"), "twice": t("Press once more if you really want to."),
        "report": t("Save a report"), "reportnote": t("It lists what is installed here: pass it on only to people you trust with that."), "save": t("Save"),
        "upgrade": t("Update nopeday itself"), "log": t("Show what it says"), "nolog": t("Hide what it says"), "send": t("Go on"),
        "ended": t("nopeday has ended"), "endednote": t("This window can be closed. To start again, type this in a terminal:"),
        "help": t("What is this?"), "stop": t("Stop"), "stopnote": t("Stopping in the middle can leave programs half installed."),
        "helptext": "\n".join([
            t("Programs have mistakes. Some of them let strangers into a computer. Those that are publicly known are called known "
              "vulnerabilities, or security holes, and mostly an update closes them."),
            t("nopeday compares the programs on this computer with the public lists of these holes. Looking changes nothing, and what "
              "is installed here is never sent anywhere."),
            t("New security holes become known every day. Each look first fetches what is new since the last one.")]),
    }  # fmt: skip


@dataclasses.dataclass
class Pending:
    """A question that the page shows. What a yes does is known only here."""

    number: int
    shown: dict[str, Any]
    do: Callable[[], None]
    at: float = dataclasses.field(default_factory=time.monotonic)


def same(data: dict[str, Any], number: int) -> bool:
    """Does the page mean this one? (In Python, True == 1.)"""
    return type(data.get("number")) is int and data["number"] == number


@dataclasses.dataclass
class Task:
    """What one yes was given for."""

    number: int
    groups: list[list[Step]]
    names: list[str]
    states: list[str]  # of each: "", "now", "good", "bad", "nothing" or "left"
    outcomes: list[list[tuple[str, str]]]
    place: int = 0
    job: Job | None = None
    stuck: bool = False  # one has not ended well: go on with the rest?
    rest: int = 0  # the number of this question, and since when it is there
    since: float = 0.0
    over: bool = False
    go_on: threading.Event = dataclasses.field(default_factory=threading.Event)
    wanted: bool = False


class Window(Desk):
    def __init__(self, look: Callable[[Callable[[str], None]], Scan], received: Callable[[], int] = lambda: 0, newer: Callable[[], str | None] = lambda: None,
                 upgrade: tuple[str, ...] = ()) -> None:  # fmt: skip
        self.look, self.received, self.newer, self.upgrade = look, received, newer, upgrade
        self.empty()
        self.change = threading.Condition()  # whoever holds it may change what is here
        self.colours = chosen if (chosen := choice("colours")) in COLOURS else COLOURS[0]
        self.version = 1  # of what is shown
        self.numbers = 0
        self.busy = False
        self.stages: list[str] = []
        self.started = 0.0
        self.steps: dict[str, list[Step]] = {}  # what the page calls them
        self.pending: Pending | None = None
        self.task: Task | None = None
        self.talk: Talk | None = None  # with ssh, for a login
        self.terminal: Terminal | None = None
        self.notice = ("", 0)  # something short to say, and its number
        self.after = ""  # "closed", "upgrade", "taken", or "never" if no window came
        self.ticket, self.key = secrets.token_urlsafe(24), ""
        self.watching = 0  # requests that wait for news
        self.connections = 0  # that the page holds open
        self.seen, self.gone = time.monotonic(), 0.0
        self.server = _Server(("127.0.0.1", 0), _Handler)
        self.server.window = self
        self.serving: threading.Thread | None = None
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"

    @property
    def address(self) -> str:
        # What follows the "#" stays in the browser and is not sent along with the request for the page.
        return f"{self.origin}/#{self.ticket}"

    def next(self) -> int:
        self.numbers += 1
        return self.numbers

    def changed(self) -> None:
        with self.change:
            self.version += 1
            self.change.notify_all()

    def say(self, text: str) -> None:
        self.notice = (text, self.next())
        self.changed()

    # --- as long as it is open

    def run(self) -> str:
        """Until the window has closed. Gives back why."""
        self.serving = threading.Thread(target=self.server.serve_forever, args=(0.2,), daemon=True)
        self.serving.start()
        try:
            while not self.after:
                time.sleep(0.1)
                now = time.monotonic()
                with self.change:
                    if not self.key:
                        self.after = "never" if now - self.seen > OPENING else self.after
                    elif not self.watching and (self.gone and now - self.gone > CLOSED or now - self.seen > ASLEEP):
                        self.after = "closed"
        except KeyboardInterrupt:
            self.after = "closed"
        self.changed()
        return self.after

    def end_now(self) -> None:
        """Ctrl-C or SIGTERM, at any moment."""
        self.after = self.after or "closed"

    def working(self) -> bool:
        """Does an update still run?"""
        return bool(self.task and self.task.job and not self.task.job.over)

    def close(self, hold: Hold | None = None) -> None:
        """An update that runs is not cut off: it ends without the window, and gets only the answers that change nothing."""
        self.after = self.after or "closed"
        for talk in (self.talk, self.task and self.task.job):
            if talk:
                talk.leave()
        if task := self.task:
            task.go_on.set()
            (hold or Hold()).wait(lambda: task.over, lambda: task.job.terminal.interrupt() if task.job else None)
        time.sleep(0.3 if self.watching else 0)  # so that the page hears of it
        if self.serving:  # else it would wait for the end of what has never begun
            self.server.shutdown()
        self.server.server_close()
        if (server := remote.now()) and not self.busy:
            server.close()
        remote.use(None)
        if self.terminal and not self.terminal.running:
            self.terminal.close()
            self.terminal = None

    # --- looking

    def again(self) -> None:
        with self.change:
            if self.busy or self.task or self.after:
                return
            self.busy, self.problem, self.stages, self.pending = True, "", [], None
            self.started, self.began = time.monotonic(), time.time()
        threading.Thread(target=self._search, daemon=True).start()
        self.changed()

    def _search(self) -> None:
        def stage(text: str) -> None:
            self.stages.append(text)
            self.changed()

        problem = ""
        try:
            found = self.examine(stage, self._login)
        except remote.ServerError as exc:
            problem = str(exc)
        except Exception as exc:
            problem = f"{type(exc).__name__}: {exc}"
        with self.change:
            self.busy = False
            if self.turn():
                self.steps = {}
                self.again()
                return
            self.problem = problem
            if not problem:
                self.take(*found)
                self.steps = {self.name_of(g): g for g in [*self.ready, *([s] for s in self.by_hand)]}
        self.changed()
        if (latest := self.newer()) is not None:
            self.latest = latest
            self.changed()

    def _login(self, server: remote.Server) -> None:
        """ssh asks for the password, or whether a new server is the right one. It runs in a terminal of its own, and its questions are shown."""

        def through(argv: list[str]) -> tuple[int | None, str]:
            talk = self.talk = Talk(self.terminal, "ssh", str(server))
            if self.after:
                talk.leave()
            code = talk.talk(argv, dict(os.environ))
            return code, "\n".join(talk.log[-30:])

        self.terminal = self.terminal or Terminal()
        try:
            server.connect(at_terminal=True, through=through)
        finally:
            self.talk = None
            self.changed()

    # --- updating

    def _run(self, task: Task) -> None:
        """After the yes, in a thread of its own."""
        try:
            self._run_all(task)
        finally:
            task.over = True
            self.changed()

    def _run_all(self, task: Task) -> None:
        terminal = self.terminal = self.terminal or Terminal()
        for n, group in enumerate(task.groups):
            if self.after or n and task.states[n - 1] not in ("good",) and not task.wanted:
                task.states[n] = "left"
                continue
            task.place, task.states[n] = n, "now"
            job = task.job = Job(group[0], terminal)
            if self.after:
                job.leave()
            job.run()
            with self.change:
                task.states[n], task.outcomes[n] = job.state, [*job.outcome, *(("dim", x) for x in job.details if self.detailed)]
                self.ended(group, task.names[n], job.state)
                task.wanted = False
                task.stuck = stuck = job.state != "good" and n + 1 < len(task.groups)
                task.rest, task.since = self.next(), time.monotonic()
            self.changed()
            if stuck and not self.after:
                task.go_on.wait()
                task.go_on.clear()
            task.stuck = False

    def ask(self, shown: dict[str, Any], do: Callable[[], None]) -> dict[str, Any]:
        self.pending = Pending(self.next(), shown, do)
        self.changed()
        return {}

    # --- what the page can ask for. All of it holds `change`.

    def do_again(self, data: dict[str, Any]) -> None:
        self.again()

    def do_find(self, data: dict[str, Any]) -> None:
        self.sought = line(str(data.get("text", "")))[:200]

    def do_choose(self, data: dict[str, Any]) -> None:
        """The switch beside an update. all: every one that is shown."""
        groups = [g for g in self.ready if self.fits(g)] if data.get("all") else [self.steps.get(str(data.get("id")), [])]
        for group in groups:
            if group:
                (self.skipped.discard if data.get("on") is True else self.skipped.add)(group[0].key)

    def do_card(self, data: dict[str, Any]) -> dict[str, Any]:
        group = self.steps.get(str(data.get("id")))
        return {"card": self.card(group) if group else None}

    def do_update(self, data: dict[str, Any]) -> None:
        """The question before one or several updates, with every command that would run."""
        if self.busy or self.task or remote.now() or fix.refused():
            return
        if "id" in data:
            group = self.steps.get(str(data["id"]), [])
            groups = [g for g in self.ready if g is group and (g[0].key not in self.updated or g[0].key in self.trouble)]
        else:
            groups = self.waiting()
        if not groups:
            return
        names, several = [self.called(g[0]) for g in groups], len(groups) > 1
        parts = []
        for name, (step, *others) in zip(names, groups, strict=True):
            notes = [t("Before and after it, this command looks whether everything still fits together: {command}", command=shlex.join(c))] if (c := fix.check(step)) else []
            notes += step.update.notes if self.detailed else []
            if others:
                notes.append(t("The same update is also for:") + " " + ", ".join(label(s) if self.detailed else words.name(s) for s in others))
            parts.append({"name": name if several else "", "effect": line(words.effect(step)), "commands": [shlex.join(c) for c in step.update.run], "notes": [line(x) for x in notes]})
        shown = {"title": t("Update these {count} now?", count=len(groups)) if several else t("Update {name} now?", name=names[0]),
                 "lead": t("These commands run, one after the other. If one does not end well, nopeday stops and asks.") if several else "",
                 "parts": parts, "yes": t("Yes, update"), "no": t("No, go back"),
                 "note": t("An update can go wrong. Have a copy of what matters to you, and leave this window open until it is done.")}  # fmt: skip

        def do() -> None:
            self.task = Task(self.next(), groups, names, [""] * len(groups), [[] for _ in groups])
            threading.Thread(target=self._run, args=(self.task,), daemon=True).start()

        self.ask(shown, do)

    def do_no(self, data: dict[str, Any]) -> None:
        self.pending = None

    def do_yes(self, data: dict[str, Any]) -> None:
        pending = self.pending
        if pending and same(data, pending.number) and time.monotonic() - pending.at >= PATIENCE and not self.busy and not self.task and not self.after:
            self.pending = None
            pending.do()

    def do_answer(self, data: dict[str, Any]) -> None:
        """To a question of a program that runs."""
        talk, number = self.talk or (self.task.job if self.task else None), data.get("number")
        if not talk or type(number) is not int:
            return
        if isinstance(text := data.get("text"), str):
            if all(c.isprintable() for c in text):
                talk.type(number, text)
        else:
            talk.reply(number, data.get("yes") is True, PATIENCE)

    def do_stop(self, data: dict[str, Any]) -> None:
        """Ctrl-C, after the page has said what that can do."""
        if self.task and self.task.job and same(data, self.task.number):
            self.task.job.terminal.interrupt()

    def do_rest(self, data: dict[str, Any]) -> None:
        """After one that has not ended well. The answer is good for this one, not for the next that fails."""
        task, yes = self.task, data.get("yes") is True
        if task and task.stuck and same(data, task.rest) and (not yes or time.monotonic() - task.since >= PATIENCE):
            task.wanted, task.stuck = yes, False
            task.go_on.set()

    def do_finish(self, data: dict[str, Any]) -> None:
        if self.task and self.task.over:
            changed = any(s in ("good", "bad") for s in self.task.states)
            self.task = None
            if changed:
                self.again()

    def do_view(self, data: dict[str, Any]) -> None:
        self.detailed, self.texts = data.get("on") is True, {}
        keep_choice("view", "details" if self.detailed else "short")

    def do_colours(self, data: dict[str, Any]) -> None:
        if data.get("name") in COLOURS:
            keep_choice("colours", data["name"])
            self.colours = data["name"]

    def do_language(self, data: dict[str, Any]) -> None:
        code = data.get("code")
        if code in LANGUAGES and code != language() and not self.busy and not self.task:
            keep_choice("language", code)
            lang.use(code)
            self.scan, self.updated, self.trouble, self.results = None, {}, set(), []  # what was found is said in the old one
            self.again()

    def do_servers(self, data: dict[str, Any]) -> dict[str, Any]:
        kept, present = remote.kept(), remote.now()
        targets = dict.fromkeys([*kept, *([present.target] if present else []), *remote.known_to_ssh()])
        return {"servers": [{"name": line(x.typed()), "kept": x in kept, "present": bool(present and x == present.target)} for x in targets]}

    def do_server(self, data: dict[str, Any]) -> dict[str, Any]:
        """To another computer. new: typed in just now."""
        wanted, present = str(data.get("name", "")), remote.now()
        target: remote.Target | str
        if self.task:
            return {}
        if data.get("here"):
            target = "here"
        else:
            try:
                target = remote.understand(wanted)
            except ValueError as exc:
                return {"error": line(str(exc))}
            kept = remote.kept()
            if data.get("new") and target not in kept:
                with contextlib.suppress(OSError):
                    remote.keep([*kept, target])
        if target == (present.target if present else "here") and (self.busy or self.scan):
            return {}
        self.then, self.pending = target, None
        if not self.busy:
            self.turn()
            self.steps = {}
            self.again()
        else:
            if self.talk:
                self.talk.leave()
            if present:  # so that the look at it ends now
                threading.Thread(target=present.close, daemon=True).start()
        return {}

    def do_remove(self, data: dict[str, Any]) -> dict[str, Any]:
        with contextlib.suppress(OSError):
            remote.keep([x for x in remote.kept() if x.typed() != data.get("name")])
        return self.do_servers(data)

    def do_history(self, data: dict[str, Any]) -> dict[str, Any]:
        return {"history": [{**d, "what": line(d["what"]), "commands": [line(c) for c in d["commands"]], "text": t("updated") if d["good"] else t("not finished")} for d in fix.remembered()]}

    def do_report(self, data: dict[str, Any]) -> dict[str, Any]:
        if not self.scan or self.busy:
            return {}
        return {"name": f"nopeday-{time.strftime('%Y-%m-%d')}.html", "html": report_page.render(self.scan, self.scan.hits)}

    def do_daily(self, data: dict[str, Any]) -> None:
        daily = schedule.installed()

        def do() -> None:
            if daily:
                schedule.remove()
                self.say(t("The daily scan was removed."))
            elif schedule.install("09:00"):
                self.say(t("Scanning every day at {time}. Read the result with: nopeday last", time="09:00"))
            else:
                self.say(t("systemd did not accept the timer; is a user session running? (systemctl --user status)"))

        text = (t("nopeday no longer looks by itself. You can turn it on again here.") if daily else
                t("Every day at {time}, nopeday looks by itself while you are logged in. It only looks and changes nothing. What it found, this shows: {command}",
                  time="09:00", command="nopeday last"))  # fmt: skip
        self.ask({"title": t("Look every day by itself"), "lead": text, "parts": [], "yes": t("Turn it off") if daily else t("Turn it on"), "no": t("No, go back"), "note": ""}, do)

    def do_upgrade(self, data: dict[str, Any]) -> None:
        def do() -> None:
            self.after = "upgrade"

        if self.latest and self.upgrade and not fix.refused() and not self.busy:
            self.ask({"title": t("Update nopeday itself"), "lead": t("Version {number} is out. The screen closes, this command runs, and nopeday opens again:", number=self.latest),
                      "parts": [{"name": "", "effect": "", "commands": [shlex.join(self.upgrade)], "notes": []}], "yes": t("Yes, update"), "no": t("No, go back"), "note": ""}, do)  # fmt: skip

    def do_bye(self, data: dict[str, Any]) -> None:
        """The page goes away, or is loaded again."""
        self.gone = time.monotonic()

    # --- what is shown

    @staticmethod
    def name_of(group: list[Step]) -> str:
        return sha256("\0".join(group[0].key).encode(errors="surrogateescape")).hexdigest()[:16]

    def view(self, log: bool = False) -> dict[str, Any]:
        """Everything on the page."""
        server, ready = remote.now(), [g for g in self.ready if self.fits(g)]
        by_hand = [[s] for s in self.by_hand if self.fits([s])]
        text, what = self.main()
        busy = self.busy or not self.scan
        compared, old = self.compared() if self.looked and not self.busy else ("", False)
        return {
            "language": language(), "languages": LANGUAGES, "colours": self.colours, "detailed": self.detailed,
            "computer": t("Server {name}", name=server) if server else t("This computer"), "server": bool(server),
            "looking": self.looking() if self.busy else None, "head": self.title() if not self.busy else None, "compared": compared, "old": old,
            "main": {"text": text, "what": what} if not self.busy else None, "sought": self.sought,
            "ready": [self.row(g, True) for g in ready] if not busy else [], "hand": [self.row(g, False) for g in by_hand] if not busy else [],
            "know": [{"title": a, "lines": [line(x) for x in b]} for a, b in self.knowledge()] if not busy else [],
            "counts": {"ready": len(self.ready), "hand": len(self.by_hand)} if not busy else {},
            "daily": schedule.installed(), "version": __version__, "latest": self.latest or "", "upgradable": bool(self.latest and self.upgrade),
            "versiontext": t("version {number} is out", number=self.latest) if self.latest else __version__,
            "question": {"number": self.pending.number, **self.pending.shown} if self.pending else None,
            "task": self.running(self.task, log) if self.task else None, "login": self.asked(self.talk) if self.talk else None, "notice": self.notice, "over": self.after,
        }  # fmt: skip

    def looking(self) -> dict[str, Any]:
        server, size, seconds = remote.now(), self.received() >> 20, int(time.monotonic() - self.started)
        after = t("After that: {name}", name=self.then.typed() if isinstance(self.then, remote.Target) else t("This computer")) if self.then else ""
        return {"title": t("Looking at the server {name}. Nothing is changed.", name=server) if server else t("Looking at this computer. Nothing is changed."),
                "stages": [line(x) for x in self.stages], "note": " · ".join(filter(None, [
                    after, t("{seconds} seconds so far. Mostly it takes about a minute, the first time a few.", seconds=seconds),
                    t("downloaded: {size} MB", size=size) if size else ""]))}  # fmt: skip

    def title(self) -> dict[str, Any]:
        _, lines, level = self.headline(False)
        titles, more = [a for a, b in lines if b], [a for a, b in lines if not b]
        out = {"title": titles[-1] if titles else "", "urgent": "", "problem": titles[0] if self.problem and titles else "", "more": more, "level": level}
        if self.problem and len(titles) == 1:
            out["title"] = ""
        if self.scan and self.ready and not self.updated:
            count, urgent = len(self.ready), sum(s.urgent for g in self.ready for s in g)
            out["title"] = t("One update is ready.") if count == 1 else t("{count} updates are ready.", count=count)
            out["urgent"] = "" if not urgent else t("One is urgent.") if urgent == 1 else t("{count} are urgent.", count=urgent)
        return out

    def state_of(self, step: Step) -> str:
        return "trouble" if step.key in self.trouble else "done" if step.key in self.updated else ""

    @staticmethod
    def colour(step: Step) -> str:
        return "red" if step.urgent else "amber" if words.level(step) == t("important") else "blue"

    @staticmethod
    def kind(step: Step) -> str:
        kind = step.key[0]
        return "computer" if step.key in (plan.SYSTEM, plan.OPEN) else kind if kind in ("runtime", "image", "wordpress") else "blocks"

    def row(self, group: list[Step], here: bool) -> dict[str, Any]:
        step, state = group[0], self.state_of(group[0])
        return {"id": self.name_of(group), "name": self.called(step), "kind": self.kind(step), "colour": self.colour(step), "state": state,
                "level": t("not finished") if state == "trouble" else t("updated") if state else words.level(step), "chosen": here and step.key not in self.skipped,
                "new": t("new") if not state and self.new & self.marks(step) else "",
                "short": line(flags(step.hits) if self.detailed and step.hits else words.short(step))}  # fmt: skip

    def card(self, group: list[Step]) -> dict[str, Any]:
        step, here, server = group[0], any(g is group for g in self.ready), remote.now()
        *reasons, number = words.danger(step)
        lines = step.update.lines()
        out: dict[str, Any] = {**self.row(group, here), "here": here, "about": line(words.about(step)), "reasons": reasons, "number": number,
               "holes": [{"colour": c, "text": x, "count": n} for c, x, n in words.holes(step)], "effect": line(words.effect(step) if here else words.by_hand(step)),
               "where": line(step.root), "command": step.update.command() if step.update.run else "", "lines": [line(x) for x in lines] if self.detailed or not here else [],
               "login": server.target.command() if server and step.update.run else "", "able": here and not fix.refused() and self.state_of(step) != "done",
               "problem": fix.refused() if here else "", "facts": [], "packages": []}  # fmt: skip
        if self.detailed:
            out["facts"] = [line(x) for x in [*about(step), step.update.needs, *("+ " + label(s) for s in group[1:])] if x]
            for part in plan.packages(step.hits)[:200] if step.hits else ():
                f, wanted = part[0].finding, plan.target(part)
                exploited = list(dict.fromkeys(h.ids[0] for h in part if h.exploited))
                out["packages"].append({"name": line(f"{f.what} {f.version}{' → ' + judge.shown(wanted) if wanted else ''}"), "ids": line(", ".join(plan.ids(part))),
                                        "exploited": t("exploited in the wild") + ": " + ", ".join(exploited) if exploited else "", "where": line(f.where)})  # fmt: skip
        return out

    def asked(self, talk: Talk) -> dict[str, Any] | None:
        number, asked = talk.number, talk.asked(self.detailed)
        return {"number": number, "title": line(asked.title), "lines": [[a, line(b)] for a, b in asked.lines], "kind": asked.kind, "yes": asked.yes, "no": asked.no, "calm": asked.calm} if asked else None

    def running(self, task: Task, log: bool) -> dict[str, Any]:
        job, seconds = task.job, 0
        out: dict[str, Any] = {"number": task.number, "stuck": task.stuck, "rest": task.rest, "over": task.over, "asked": None, "log": [], "share": None, "doing": "", "now": ""}
        if job:
            seconds = int(time.monotonic() - job.started)
            out |= {"asked": self.asked(job), "log": [line(x) for x in job.log[-500:]] if log else [], "share": job.progress.share, "doing": f"{job.doing}   {seconds // 60}:{seconds % 60:02}",
                    "now": line(job.now(self.detailed))[:200]}  # fmt: skip
        out["items"] = [{"name": n, "state": s, "outcome": [[a, line(b)] for a, b in o]} for n, s, o in zip(task.names, task.states, task.outcomes, strict=True)]
        fine = all(s == "good" for s in task.states)
        out["title"] = (t("All done") if fine else t("Not everything ended well")) if task.over else t("Updating")
        out["after"] = []
        if task.over:
            changed = any(s in ("good", "bad") for s in task.states)
            out["after"] = [t("nopeday looks again now, to check what is left."), t("Programs that were running keep the old version until they are started again.")] if changed else []
            if changed and restart_needed():
                out["after"].append(t("Restart the computer when it suits you. Some updates only work after that."))
            out["button"] = t("Check the result") if changed else t("Back to the list")
        elif task.stuck:
            out["title"], out["yes"], out["no"] = t("Not everything ended well"), t("Go on with the rest"), t("Stop here")
        return out


# --- between the window and this program --------------------------------------------------------------


CONNECTIONS = (Path("/proc/net/tcp"), Path("/proc/net/tcp6"))


def _listed(raw: bytes, port: int) -> str:
    """An address as these lists write it: every four bytes as one number of this processor."""
    return "".join(f"{int.from_bytes(raw[i : i + 4], sys.byteorder):08X}" for i in range(0, len(raw), 4)) + f":{port:04X}"


def _ours(client: tuple[str, int], server: tuple[str, int]) -> bool:
    """
    Is the other end of this connection a program of the same user? The system lists both ends with their users. A program can call from
    any address that begins with 127, and also in the way of IPv6. Whoever has closed its end already is listed as root.

    A browser of Windows is brought here by a program of root (0), or, if both share one network, by none that is listed here.
    """
    windows = bool(os.environ.get("WSL_DISTRO_NAME"))
    ends = [[_listed(before + socket.inet_aton(host), port) for host, port in (client, server)] for before in (b"", b"\0" * 10 + b"\xff\xff")]
    for wait in (0, 0.01, 0.03):  # the list is read in pieces, so a line can be missing once
        time.sleep(wait)
        try:
            rows = [x.split() for path in CONNECTIONS if path.exists() for x in path.read_text().splitlines()[1:]]
        except OSError:
            return False
        if found := [x for x in rows if len(x) > 7 and x[1:3] in ends]:
            return all(x[3] == "01" and (int(x[7]) == os.geteuid() or windows and x[7] == "0") for x in found)
    return windows


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    window: Window

    def __init__(self, *args: Any) -> None:
        self.room = threading.Semaphore(MOST)
        super().__init__(*args)

    def verify_request(self, request: Any, client_address: Any) -> bool:
        """Before anything is read, and before it gets a thread: else strangers could take all there are."""
        return _ours(client_address, self.server_address[:2]) and self.room.acquire(blocking=False)  # type: ignore[arg-type]

    def process_request(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request(request, client_address)
        except BaseException:  # there was no thread for it
            self.room.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.room.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A window that closes in the middle of an answer is nothing to report."""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 120
    server: _Server
    counted = False

    def finish(self) -> None:
        """The connection ends. When that was the last one of the page, and it was not ended from here, the browser has gone."""
        window = self.server.window
        with window.change:
            if self.counted:
                window.connections -= 1
                if not window.connections and self.left():
                    window.gone = time.monotonic()
        with contextlib.suppress(OSError):
            super().finish()

    def version_string(self) -> str:
        return "nopeday"

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def answer(self, code: int, kind: str = "text/plain", body: bytes = b"") -> None:
        self.send_response(code)
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if code >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def ours(self) -> bool:
        """Another page can make its own name lead to this address, but then it stands in the Host."""
        return self.headers.get_all("Host") == [self.server.window.origin.removeprefix("http://")]

    def do_GET(self) -> None:
        name, kind = FILES.get(self.path, ("", ""))
        if not self.ours() or not name:
            self.answer(404)
            return
        body = importlib.resources.files(__package__).joinpath("web", name).read_bytes()
        if name == "index.html":
            body = body.replace(b'lang="en" data-colours="light"', f'lang="{language()}" data-colours="{self.server.window.colours}"'.encode())
            body = body.replace(b"TAKEN", html.escape(t("This window is not the one that nopeday opened, so it shows nothing.")).encode())
        self.answer(200, kind, body)

    def do_POST(self) -> None:
        window, length = self.server.window, self.headers.get("Content-Length", "")
        if (not self.ours() or self.headers.get_all("Origin") != [window.origin] or self.headers.get("Content-Type") != "application/json"
                or not re.fullmatch(r"\d{1,6}", length) or int(length) > LONGEST or self.headers.get("Transfer-Encoding")):  # fmt: skip
            self.answer(403)
            return
        given = self.headers.get("X-Nopeday", "")
        try:
            data = json.loads(self.rfile.read(int(length)))
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict) or not isinstance(data.get("what"), str):
            self.answer(400)
            return
        if data["what"] == "enter":
            out = self.enter(window, given)
        elif window.key and hmac.compare_digest(given.encode(), window.key.encode()):
            with window.change:
                window.connections, self.counted = window.connections + (not self.counted), True
            out = self.news(window, data) if data["what"] == "news" else self.act(window, data)
        else:
            out = None
        if out is None:
            self.answer(403)
        else:
            self.answer(200, "application/json", json.dumps(out).encode())

    @staticmethod
    def enter(window: Window, given: str) -> dict[str, Any] | None:
        with window.change:
            if not hmac.compare_digest(given.encode(), window.ticket.encode()):
                return None
            if window.key:  # one of the two is a stranger, and nobody knows which
                window.after = window.after or "taken"
                return None
            window.key, window.seen = secrets.token_urlsafe(24), time.monotonic()
            window.again()
            return {"key": window.key}

    @staticmethod
    def act(window: Window, data: dict[str, Any]) -> dict[str, Any]:
        do = getattr(window, "do_" + data["what"], None) if data["what"].isidentifier() else None
        with window.change:
            out = do(data) if do else None
        if data["what"] not in ("card", "servers", "history", "report", "bye"):
            window.changed()
        return out or {}

    def news(self, window: Window, data: dict[str, Any]) -> dict[str, Any]:
        """Waits until something else has to be shown."""
        known, began = data.get("version"), time.monotonic()
        with window.change:
            window.watching, window.gone = window.watching + 1, 0.0
            try:
                while window.version == known and not window.after and time.monotonic() - began < 20:
                    if (window.busy or window.task) and time.monotonic() - began > 0.3:
                        break
                    window.change.wait(0.3)
                    if self.left():
                        window.gone = time.monotonic()
                        break
            finally:
                window.watching, window.seen = window.watching - 1, time.monotonic()
            out = {"version": window.version, "view": window.view(data.get("log") is True)}
            if data.get("language") != language():
                out["texts"] = texts()
            return out

    def left(self) -> bool:
        """Has the window closed the connection?"""
        try:
            return bool(select.select([self.connection], [], [], 0)[0]) and not self.connection.recv(1, socket.MSG_PEEK)
        except OSError:
            return True


# --- the browser that shows it --------------------------------------------------------------------------

_LINUX = ("google-chrome", "google-chrome-stable", "microsoft-edge", "microsoft-edge-stable", "chromium", "chromium-browser", "brave-browser", "vivaldi")
_WINDOWS = [f"{folder}/{program}" for program in ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe")
            for folder in ("Program Files", "Program Files (x86)")]  # fmt: skip
DRIVE = Path("/mnt/c")


def _from_windows() -> list[str] | None:
    """Linux inside Windows: a browser of Windows, which draws better and needs nothing installed here."""
    if not os.environ.get("WSL_DISTRO_NAME"):
        return None
    program = next((str(DRIVE / p) for p in _WINDOWS if (DRIVE / p).is_file()), None)
    if not program:
        return None
    try:  # /u: UTF-16, because the name of a user can have any letters
        said = subprocess.run([str(DRIVE / "Windows/System32/cmd.exe"), "/d", "/u", "/c", "echo %LOCALAPPDATA%"], capture_output=True, timeout=10,
                              cwd=DRIVE / "Windows", stdin=subprocess.DEVNULL, check=False).stdout.decode("utf-16-le", "replace").strip()  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    return [program, f"--user-data-dir={said}\\nopeday\\window"] if re.fullmatch(r"[A-Za-z]:\\[^\"%<>|?*\r\n]+", said) else None


def browser() -> list[str] | None:
    """The command that opens a window without tabs and address line, in a profile of its own: no extension can read along there, and
    nothing is kept with the passwords of the user."""
    if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY") or os.geteuid() == 0:
        return None
    found = _from_windows()
    if not found and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        program = next((p for n in _LINUX if (p := shutil.which(n))), None)
        if not program:
            return None
        home = Path.home()
        snap = os.path.realpath(program).startswith("/snap/") or os.path.realpath(program) == "/usr/bin/snap"  # it sees no hidden folders
        folder = home / "snap/chromium/common/nopeday" if snap else Path(os.environ.get("XDG_CACHE_HOME") or home / ".cache") / "nopeday/window"
        found = [program, f"--user-data-dir={folder}"]
    return [*found, "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-background-mode", "--window-size=1280,860"] if found else None


def show(command: list[str], address: str) -> bool:
    try:
        subprocess.Popen([*command, f"--app={address}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, cwd="/")
    except OSError:
        return False
    return True
