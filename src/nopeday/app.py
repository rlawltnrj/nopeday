"""
The screen: everything of `nopeday` and `nopeday fix` with the mouse or the arrow keys.

Two views of the same steps. The short one is for somebody who knows nothing about computers (`words.py`), "More details"
shows IDs, versions, paths, commands and the whole output. What may be run and when is decided in `fix.py`, as without the screen:
one command, one question, and only what was pressed after the question was there counts.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import os
import re
import shlex
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from pathlib import Path
from typing import Any

from rich.cells import cell_len
from rich.segment import Segment
from rich.style import Style
from rich.text import Text
from textual import events, on, work
from textual.app import App, ComposeResult, SuspendNotSupported
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.strip import Strip
from textual.widgets import Button, Footer, Input, Label, OptionList, ProgressBar, RichLog, Static, Tab, Tabs
from textual.widgets.option_list import Option

from . import __version__, fix, judge, plan, remote, schedule, theme, words
from . import page as report_page
from .desk import Desk, choice, keep_choice, line
from .hold import Hold
from .job import Job, restart_needed
from .lang import LANGUAGES, language, t
from .plan import Step
from .report import about, clean, flags, label, say
from .scan import Scan
from .terminal import Question, Terminal

SPINNER = "-\\|/"  # signs that every font has, as for the frames below
# The same keys while a Korean keyboard is switched to Hangul.
HANGUL = {"ㄱ": "r", "ㄷ": "e", "ㅂ": "q", "ㅎ": "g", "ㅊ": "c", "ㅛ": "y", "ㅜ": "n", "ㅣ": "l", "ㄴ": "s", "ㅅ": "t", "ㅡ": "m", "ㅕ": "u", "ㅗ": "h", "ㅈ": "w"}
KEYS = "reqgcynlstmuhw"
PLAIN = r"[^\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]*"  # what is typed or pasted: nothing that controls the terminal
WIDE = 110  # columns from which there is room for everything
PATIENCE = 0.6  # seconds in which a key or click is not yet an answer: it was meant for what was there before


def usual_colours() -> theme.Colours:
    return {"dark": theme.DARK, "light": theme.LIGHT}.get(choice("colours")) or theme.usual()


def pressed_as(event: events.Key) -> str:
    """The key somebody means who has the Korean keyboard or Caps Lock on; otherwise ""."""
    typed = event.character or ""
    return HANGUL.get(typed) or (typed.lower() if typed.isupper() and typed.lower() in KEYS else "")


class Page(Text):
    """Text that is put together piece by piece. Nothing in it is ever read as markup."""

    colours = theme.DARK  # for all pages

    def append(self, text: Any, style: Any = None) -> Page:
        return super().append(text, self.colours.ink(style) if isinstance(style, str) else style)  # type: ignore[return-value]

    def badge(self, text: str, colour: str) -> None:
        self.append(f" {line(text)} ", self.colours.filled(colour))

    def point(self, text: str) -> None:
        # Without spaces, a sentence counts as one word: it would leave the sign alone on its line.
        self.put(("•" if language() in ("ja", "zh") else "• ") + line(text))

    def head(self, text: str) -> None:
        self.append(("\n\n" if self.plain else "") + line(text) + "\n", "bold cyan")

    def put(self, text: str, style: str = "", indent: str = "") -> None:
        self.append(("" if not self.plain or self.plain.endswith("\n") else "\n") + indent + line(text), style)


def put_as(page: Page, style: str, text: str) -> None:
    """What a `Job` says, in the colours of the screen."""
    if style == "head":
        page.head(text)
    else:
        sign = {"good": "✓ ", "warn": "! "}.get(style, "")
        page.put(sign + text, {"good": "green", "warn": "yellow", "command": "cyan"}.get(style, style), "  " if style == "command" else "")


def with_key(text: str, key: str, room: bool = True) -> Content:
    """A button that says which key does the same."""
    return Content.assemble(line(text), "  ", (key, "dim")) if room else Content(line(text))


class Keys(Footer):
    """The last line: what can be pressed. Everything else stands in the menu."""

    def compose(self) -> ComposeResult:
        wide = self.app.size.width >= WIDE
        for keys, text in ((("↑ ↓", t("choose")), ("← →", t("another list"))) if wide else ()):
            yield Label(Content.assemble(" ", (keys, "bold $primary"), " " + text + " "))
        for item in super().compose():
            if str(getattr(item, "action", "")).rpartition(".")[2] in ("toggle", "find", "menu", "leave"):
                yield item


class Hero(Horizontal):
    """The box at the top: how it stands, in a large sign and a few lines, and the one button for what to do now."""

    big, level = "", "dim"
    steps: tuple[str, ...] = ()
    present = 0

    def say(self, big: str, lines: list[tuple[str, bool]], level: str, steps: tuple[str, ...], present: int) -> None:
        """lines: (text, is it a title?). steps: the way from the look to the check, and where somebody is on it."""
        self.big, self.level, self.steps, self.present = big, level, steps, present
        self.lines = lines
        self.lay_out()

    lines: list[tuple[str, bool]] = []

    def lay_out(self) -> None:
        roomy = self.app.size.height >= 32
        self.left = 3 if self.app.size.width >= 72 else 1
        self.sign = theme.large(self.big) if self.big and self.app.size.width >= 72 else []
        start = self.left + (len(self.sign[0]) + 3 if self.sign else 0)
        room = max(20, (self.size.width or self.app.size.width - 4) - start - 2)
        self.rows = [(row.plain.rstrip(), bold) for text, bold in self.lines for row in Text(text).wrap(self.app.console, room)]
        self.start, self.above = start, 1 if roomy else 0
        self.under = self.above + max(len(self.rows), len(self.sign)) + (1 if roomy else 0)
        self.query_one(Button).styles.margin = (self.under, 0, 1 if roomy else 0, self.left)
        self.refresh(layout=True)

    def render_line(self, y: int) -> Strip:
        width, (left, right) = self.size.width, theme.HERO[self.level]
        cells: list[tuple[str, bool]] = [(" ", False)] * width

        def write(x: int, text: str, bold: bool) -> None:
            for char in text:
                size = cell_len(char)
                if size and x + size <= width:
                    cells[x : x + size] = [(char, bold), *[("", bold)] * (size - 1)]
                    x += size

        n = y - self.above if hasattr(self, "above") else -1
        if 0 <= n < 3 and self.sign:
            write(self.left, self.sign[n], True)
        if n >= 0 and n < len(self.rows):
            write(self.start, *self.rows[n])
        if n >= 0 and y == self.under + (1 if self.above else 0):
            x = self.query_one(Button).region.right - self.region.x + 3
            if x + sum(cell_len(a) for a in self.steps) + 3 * len(self.steps) <= width:
                for k, text in enumerate(self.steps):
                    done = ("✓ " if k < self.present else "") + text + ("  ›  " if k < len(self.steps) - 1 else "")
                    write(x, done, k == self.present)
                    x += cell_len(done)
        fine = self.app.console.color_system == "truecolor"
        out = []
        for x, (char, bold) in enumerate(cells):
            if char:
                out.append(Segment(char, Style(color=theme.WHITE, bgcolor=theme.between(left, right, x / width) if fine else left, bold=bold)))
        return Strip(out, width).simplify()


class Steps(OptionList):
    """The list. A click on the sign in front of a line puts it in or out, a click on the rest shows it."""

    async def _on_click(self, event: events.Click) -> None:
        clicked = event.style.meta.get("option")
        event.prevent_default()
        if clicked is not None:
            self.highlighted = clicked
            self.app.clicked(clicked, event.x < 7)  # type: ignore[attr-defined]


class Window(ModalScreen[Any]):
    """A window over the list."""

    BINDINGS = [Binding("left", "side(-1)", show=False), Binding("right", "side(1)", show=False)]
    since = float("inf")  # when the present question could be seen

    def seen(self) -> None:
        self.since = float("inf")
        self.call_after_refresh(lambda: setattr(self, "since", time.monotonic()))

    def too_early(self, event: events.InputEvent) -> bool:
        """Was this pressed before somebody can have read the question?"""
        return event.time < self.since + PATIENCE

    def shown(self) -> bool:
        """The same once more where a yes arrives, whatever way it came."""
        return time.monotonic() >= self.since + PATIENCE

    def action_side(self, by: int) -> None:
        (self.focus_next if by > 0 else self.focus_previous)(Button)


class Ask(Window):
    """The question before one or several updates, with every command that would run. The cursor stands on "no"."""

    BINDINGS = [Binding("escape,n,q,ctrl+c", "no", show=False), Binding("y", "yes", show=False)]

    def __init__(self, groups: list[list[Step]], names: list[str], detailed: bool) -> None:
        super().__init__()
        self.groups, self.names, self.detailed = groups, names, detailed

    def compose(self) -> ComposeResult:
        page = Page()
        if len(self.groups) == 1:
            title = t("Update {name} now?", name=self.names[0])
            if not self.detailed:
                page.put(words.effect(self.groups[0][0]))
            page.head(t("This command runs:"))
            self.commands(page, self.groups[0])
        else:
            title = t("Update these {count} now?", count=len(self.groups))
            page.put(t("These commands run, one after the other. If one does not end well, nopeday stops and asks."))
            for name, group in zip(self.names, self.groups, strict=True):
                page.head(name)
                if not self.detailed:
                    page.put(words.effect(group[0]))
                self.commands(page, group)
        page.head(t("Before you start"))
        page.put(t("An update can go wrong. Have a copy of what matters to you, and leave this window open until it is done."))
        with Vertical(classes="window large" if len(self.groups) > 1 else "window"):
            yield Label(title, classes="title", markup=False)
            with VerticalScroll(can_focus=False):
                yield Static(page)
            with Horizontal(classes="buttons"):
                yield Button(t("No, go back"), id="no")
                yield Button(with_key(t("Yes, update"), "y"), id="yes", variant="success")

    def commands(self, page: Page, group: list[Step]) -> None:
        step = group[0]
        for command in step.update.run:
            page.put(shlex.join(command), "cyan" if self.detailed else "dim", "  ")
        if command := fix.check(step):
            page.put(t("Before and after it, this command looks whether everything still fits together: {command}", command=shlex.join(command)), "dim")
        for note in step.update.notes if self.detailed else ():
            page.put(note, "dim")
        if group[1:]:
            page.put(t("The same update is also for:") + " " + ", ".join(label(s) if self.detailed else words.name(s) for s in group[1:]), "dim")

    def on_mount(self) -> None:
        self.query_one("#no").focus()
        self.seen()

    def action_yes(self) -> None:
        if self.shown():
            self.dismiss(True)

    def action_no(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "yes":
            self.action_yes()
        else:
            self.action_no()


class Confirm(Ask):
    """The same for something that is not an update of a program here."""

    def __init__(self, title: str, page: Page, yes: str) -> None:
        super().__init__([], [], False)
        self.called, self.page, self.yes = title, page, yes

    def compose(self) -> ComposeResult:
        with Vertical(classes="window"):
            yield Label(self.called, classes="title", markup=False)
            with VerticalScroll(can_focus=False):
                yield Static(self.page)
            with Horizontal(classes="buttons"):
                yield Button(t("No, go back"), id="no")
                yield Button(with_key(self.yes, "y"), id="yes", variant="success")


class Note(Window):
    """Something to read, and a button that closes it. Gives back whether it was that button, and not Escape."""

    BINDINGS = [Binding("escape,q,ctrl+c", "close", show=False), Binding("enter", "done", show=False)]

    def __init__(self, title: str, page: Page, button: str = "") -> None:
        super().__init__()
        self.called, self.page, self.button = title, page, button or t("Back")

    def compose(self) -> ComposeResult:
        with Vertical(classes="window large"):
            yield Label(self.called, classes="title", markup=False)
            with VerticalScroll():
                yield Static(self.page)
            with Horizontal(classes="buttons"):
                yield Button(self.button, id="back")

    def on_mount(self) -> None:
        self.since = float("-inf")  # no question, so nothing can be too early
        self.query_one("#back").focus()

    def action_close(self) -> None:
        self.dismiss(False)

    def action_done(self) -> None:
        self.dismiss(True)

    def on_button_pressed(self) -> None:
        self.dismiss(True)


class Choose(Window):
    """A list to choose one thing from. Gives back its name, or None."""

    BINDINGS = [Binding("escape,q,m,ctrl+c", "close", show=False)]

    def __init__(self, title: str, rows: list[tuple[str, str, str, str]], present: str = "") -> None:
        """rows: (name, text, what it does, key)"""
        super().__init__()
        self.called, self.entries, self.present = title, rows, present

    def compose(self) -> ComposeResult:
        with Vertical(classes="window"):
            yield Label(self.called, classes="title", markup=False)
            yield OptionList(id="choices", markup=False)
            with Horizontal(classes="buttons"):
                yield Button(t("Back"), id="back")

    def on_mount(self) -> None:
        self.since = float("-inf")
        choices = self.query_one("#choices", OptionList)
        wide = max(cell_len(text) for _, text, _, _ in self.entries)
        for _, text, hint, key in self.entries:
            row = Page()
            row.append(f"{key:<3}" if any(e[3] for e in self.entries) else "", "bold cyan")
            row.append(text + " " * (wide - cell_len(text)), "bold")
            row.append(f"   {hint}" if hint else "", "dim")
            choices.add_option(Option(row))
        choices.highlighted = next((n for n, e in enumerate(self.entries) if e[0] == self.present), 0)
        choices.focus()

    def on_key(self, event: events.Key) -> None:
        if name := next((e[0] for e in self.entries if e[3] and e[3] == (event.character or "").lower()), ""):
            event.stop()
            self.dismiss(name)

    @on(OptionList.OptionSelected)
    def picked(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(self.entries[event.option_index][0])

    def action_close(self) -> None:
        self.dismiss(None)

    def on_button_pressed(self) -> None:
        self.dismiss(None)


class Update(Window):
    """One update while it runs. It closes only when the program has ended, with "good", "bad" (perhaps a part was done) or
    "nothing" (nothing was changed)."""

    BINDINGS = [Binding("escape", "no", show=False), Binding("n", "no", show=False), Binding("y", "yes", show=False), Binding("enter", "leave", show=False),
                Binding("l", "log", show=False), Binding("ctrl+c", "stop", show=False, priority=True)]  # fmt: skip

    def __init__(self, step: Step, name: str, terminal: Terminal, detailed: bool, following: str = "", every: list[str] | None = None, place: int = 0) -> None:
        super().__init__()
        self.every, self.place = every or [name], place  # what one yes was given for, and which of these this is
        self.job = Job(step, terminal)
        self.step, self.called, self.terminal, self.detailed = step, name, terminal, detailed
        self.following, self.go_on = following, False  # what comes next in the list, and whether somebody wants it now
        self.question: Question | None = None  # the one that is shown, and its number
        self.number = 0
        self.logged = 0  # lines of the log that are shown
        self.over = self.stopping = False

    @property
    def batch(self) -> bool:
        return len(self.every) > 1

    def compose(self) -> ComposeResult:
        with Vertical(classes="window large"):
            yield Label(t("Updating") if self.batch else self.called, classes="title", markup=False)
            yield Static(id="stages")
            yield ProgressBar(id="progress", show_eta=False)
            yield Static(id="now")
            with Vertical(id="question"):
                with VerticalScroll(can_focus=False):
                    yield Static(id="asked")
                yield Input(id="answer", restrict=PLAIN)
                with Horizontal(classes="buttons"):
                    yield Button("", id="q-no")
                    yield Button("", id="q-yes", variant="success")
            with VerticalScroll(id="outcome"):
                yield Static(id="result")
            yield RichLog(id="log", max_lines=5000, wrap=True, markup=False, highlight=False)
            with Horizontal(classes="buttons", id="below"):
                yield Button(t("Show what it says (l)"), id="show")
                yield Button(t("Back to the list"), id="leave")
                yield Button(t("Go on with the rest") if self.batch else Content(t("Next: {name}", name=self.following)), id="next")

    def on_mount(self) -> None:
        for name in ("#question", "#outcome", "#leave", "#next"):
            self.query_one(name).display = False
        self.query_one("#log").display = False
        if self.detailed:
            self.action_log()
        self.set_interval(0.1, self.tick)
        self.job.start()

    def too_early(self, event: events.InputEvent) -> bool:
        if not self.question and not self.over or isinstance(event, events.Key) and event.key == "ctrl+c":
            return False
        if not self.question:  # the end can offer to go on although this one has failed
            return super().too_early(event)
        if self.question.kind == "secret":  # what is typed goes into the field, but an old Enter is no answer
            return super().too_early(event) and isinstance(event, events.Key) and event.key == "enter"
        return super().too_early(event)

    def end(self) -> None:
        self.over = True
        self.show(None)
        good, page = self.job.state == "good", Page()
        self.query_one("#result", Static).update(self.what_came())
        self.query_one("#outcome").display = self.query_one("#leave").display = True
        self.query_one("#progress").display = self.query_one("#question").display = self.query_one("#now").display = False
        page.badge(t("Finished") if good else t("Ended, please read"), "green" if good else "yellow")
        self.query_one("#stages", Static).update(page)
        if self.batch and good:  # the summary at the end says it all
            self.query_one("#next").display = self.query_one("#leave").display = self.query_one("#show").display = False
            self.set_timer(0.8, self.action_leave)
            return
        self.query_one("#next").display = more = bool(self.following) and (good or self.batch)
        self.query_one("#show").display = not more or self.app.size.width >= WIDE or self.query_one("#log").display  # there is no room for three
        self.query_one("#leave", Button).label = t("Stop here") if self.batch and more else t("Back to the list")
        self.query_one("#next" if more and good else "#leave").focus()
        self.seen()

    def what_came(self) -> Page:
        page = Page()
        for n, (style, text) in enumerate(self.job.outcome):
            if style == "head" and self.detailed and "head" not in [x for x, _ in self.job.outcome[:n]]:
                for said in self.job.details:
                    page.put(said, "dim", "    ")
            put_as(page, style, text)
        if self.job.state == "good":
            page.head(t("What now?"))
            page.put(t("Go on with the next one. At the end, 'Look again' shows what is left.") if self.following else t("Go back to the list. 'Look again' shows what is left."))
            for style, text in self.job.afterwards():
                page.put(text, style)
        return page

    # --- what is shown

    def tick(self) -> None:
        if self.over:
            return
        job = self.job
        self.show(job.question, job.number)
        log = self.query_one(RichLog)
        while self.logged < len(job.log):
            said = clean(job.log[self.logged])
            log.write(Text(said, "bold" if said.startswith("$ ") else ""))
            self.logged += 1
        if job.over:
            self.end()
            return
        turn = SPINNER[int(time.monotonic() * 5) % len(SPINNER)]
        seconds = int(time.monotonic() - job.started)
        page, roomy, now = Page(), self.app.size.height >= 32, f"{job.doing}   {seconds // 60}:{seconds % 60:02}"
        behind, ahead = (self.every[: self.place], self.every[self.place + 1 :]) if self.batch else (job.behind, job.ahead)
        if not roomy or len(behind) + len(ahead) > 12:
            behind, ahead = [], []
        for text in behind:
            page.put(f"✓ {text}", "green")
        if self.batch:
            page.put(f"{turn} {self.place + 1} / {len(self.every)}  {self.called}", "bold")
            page.put(now, "dim", "  ")
        else:
            page.put(f"{turn} {now}", "bold")
        for text in ahead:
            page.put(f"· {text}", "dim")
        self.query_one("#stages", Static).update(page)
        self.query_one("#progress").display = self.query_one("#now").display = not self.question
        share = job.progress.share
        bar = self.query_one("#progress", ProgressBar)
        bar.query_one("#percentage").display = share is not None
        bar.update(total=100 if share is not None else None, progress=100 * (share or 0))
        self.query_one("#now", Static).update(Text(line(job.now(self.detailed))[:200], Page.colours.soft, no_wrap=True, overflow="ellipsis"))

    def show(self, question: Question | None, number: int = 0) -> None:
        if question == self.question and (not question or number == self.number):
            return
        self.question, self.number = question, number
        box, field = self.query_one("#question"), self.query_one("#answer", Input)
        box.display = question is not None
        field.value = ""
        if not question:
            return
        asked = self.job.asked(self.detailed)
        if not asked:  # it has gone on meanwhile
            self.question = None
            return
        page = Page()
        page.put(asked.title, "bold")
        for style, text in asked.lines:
            put_as(page, style, text)
        self.query_one("#asked", Static).update(page)
        field.display, field.password = not asked.yes, asked.kind == "secret"
        no, yes = self.query_one("#q-no", Button), self.query_one("#q-yes", Button)
        yes.display, no.display, no.label, yes.label = bool(asked.yes), bool(asked.no), asked.no, asked.yes
        (field if not asked.yes else yes if asked.calm == "yes" else no).focus()
        self.seen()

    # --- answers

    def reply(self, yes: bool) -> None:
        """To a question with two buttons, or "stop here" instead of an answer."""
        if self.question and self.question.kind in ("yes", "file") and not self.shown():
            return
        self.job.reply(self.number, yes)
        self.show(None)

    @on(Input.Submitted, "#answer")
    def answered(self, event: Input.Submitted) -> None:
        text, event.input.value = event.value, ""
        self.job.type(self.number, text)
        self.show(self.job.question, self.job.number)

    # --- keys and buttons

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        chosen = event.button.id
        if chosen in ("q-yes", "q-no"):
            self.reply(chosen == "q-yes")
        elif chosen == "show":
            self.action_log()
        elif chosen in ("leave", "next"):
            self.go_on = chosen == "next"
            self.action_leave()

    def action_yes(self) -> None:
        if self.question and self.question.kind == "yes":
            self.reply(True)

    def action_no(self) -> None:
        if self.over:
            self.dismiss(self.job.state)
        elif self.question and self.question.kind not in ("file", "quiet"):
            self.reply(False)

    def action_log(self) -> None:
        log = self.query_one("#log")
        log.display = not log.display
        self.query_one(".window").set_class(log.display, "open")

    def action_leave(self) -> None:
        if self.over:
            self.dismiss(self.job.state)

    def action_stop(self) -> None:
        if self.over:
            self.dismiss(self.job.state)
        elif self.stopping:
            self.terminal.interrupt()
        else:
            self.stopping = True
            self.notify(t("Stopping in the middle can leave programs half installed. Press Ctrl+C once more if you really want to."),
                        severity="warning", timeout=8, markup=False)  # fmt: skip
            self.set_timer(8, self.calm)

    def calm(self) -> None:
        self.stopping = False


class Help(Note):
    BINDINGS = [Binding("g,f1,question_mark", "close", show=False)]

    def __init__(self) -> None:
        page = Page()
        page.put(t("Programs have mistakes. Some of them let strangers into a computer. Those that are publicly known are called known "
                   "vulnerabilities, or security holes, and mostly an update closes them."))  # fmt: skip
        page.append("\n\n")
        page.put(t("nopeday compares the programs on this computer with the public lists of these holes. Looking changes nothing, and what "
                   "is installed here is never sent anywhere."))  # fmt: skip
        page.head(t("How to use it"))
        for text in (t("1. What has a check mark is updated. Take out what you do not want now with the space bar, or click on the mark."),
                     t("2. Press the big button. nopeday shows every command and asks before anything happens."),
                     t("3. At the end it looks again, and shows what is left.")):  # fmt: skip
            page.put(text)
        page.head(t("Keys"))
        for key, text in (("↑ ↓", t("choose")), (t("Space"), t("put in or leave out")), ("Enter", t("the big button")), ("u", t("Update only this one")),
                          ("← →", t("another list")), ("/", t("Find a program or a CVE number")), ("c", t("Copy the command")), ("m", t("Menu")),
                          ("Ctrl+C", t("stop a running update")), ("q", t("Quit"))):  # fmt: skip
            page.append(key + " " * max(1, 10 - cell_len(key)), "bold cyan")
            page.append(text + "\n")
        page.head(t("New ones every day"))
        page.put(t("New security holes become known every day. Each look first fetches what is new since the last one. In the menu you can have it "
                   "look every day by itself."))  # fmt: skip
        super().__init__(t("What is this?"), page, t("Back to the list"))


class Computers(Window):
    """Which computer to look at. Gives back a Target, "here", or nothing."""

    BINDINGS = [Binding("escape,ctrl+c", "close", show=False), Binding("delete", "remove", show=False)]

    def __init__(self, present: remote.Target | None) -> None:
        super().__init__()
        self.present = present
        self.kept = remote.kept()
        self.targets: list[remote.Target] = []

    def compose(self) -> ComposeResult:
        with Vertical(classes="window"):
            yield Label(t("Which computer?"), classes="title", markup=False)
            yield OptionList(id="computers", markup=False)
            yield Static(Text(t("Add a server of yours: what you type after ssh, for example root@203.0.113.7")), classes="above")
            yield Input(id="address", restrict=PLAIN, placeholder="root@203.0.113.7")
            yield Static(Text(t("Servers are only read, over ssh. Nothing is installed or changed there, and what is found there comes only to this computer."), Page.colours.soft))
            yield Static(id="wrong")
            with Horizontal(classes="buttons"):
                yield Button(t("Take off the list"), id="remove")
                yield Button(t("Back"), id="back")
                yield Button(t("Look at it"), id="go")

    def on_mount(self) -> None:
        self.since = float("-inf")
        self.fill()
        self.query_one("#computers").focus()

    def fill(self) -> None:
        self.targets = list(dict.fromkeys([*self.kept, *([self.present] if self.present else []), *remote.known_to_ssh()]))
        options = self.query_one("#computers", OptionList)
        options.clear_options()
        options.add_option(Option(Text(t("This computer"), "bold")))
        for x in self.targets:
            row = Page()
            row.append(line(x.typed()), "bold")
            if x not in self.kept:
                row.append("  " + t("from your ssh settings") if x != self.present else "", "dim")
            options.add_option(Option(row))
        options.highlighted = self.targets.index(self.present) + 1 if self.present else 0
        self.moved()

    @on(OptionList.OptionHighlighted)
    def moved(self) -> None:
        n = self.query_one("#computers", OptionList).highlighted or 0
        self.query_one("#remove").display = bool(n) and self.targets[n - 1] in self.kept

    @on(OptionList.OptionSelected)
    def picked(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(self.targets[event.option_index - 1] if event.option_index else "here")

    @on(Input.Submitted)
    def typed(self, event: Input.Submitted) -> None:
        try:
            target = remote.understand(event.value)
        except ValueError as exc:
            self.query_one("#wrong", Static).update(Text(line(str(exc)), Page.colours.warn))
            return
        if target not in self.kept and not fix.refused():
            with contextlib.suppress(OSError):
                remote.keep([*self.kept, target])
        self.dismiss(target)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "remove":
            self.action_remove()
        elif event.button.id == "back":
            self.dismiss(None)
        elif self.query_one("#address", Input).value.strip():
            self.query_one("#address", Input).post_message(Input.Submitted(self.query_one("#address", Input), self.query_one("#address", Input).value))
        else:
            self.query_one("#computers", OptionList).action_select()

    def action_remove(self) -> None:
        n = self.query_one("#computers", OptionList).highlighted or 0
        if n and self.targets[n - 1] in self.kept:
            self.kept.remove(self.targets[n - 1])
            with contextlib.suppress(OSError):
                remote.keep(self.kept)
            self.fill()

    def action_close(self) -> None:
        self.dismiss(None)


class Nopeday(Desk, App[int]):
    ENABLE_COMMAND_PALETTE = False
    TITLE = "nopeday"
    AUTO_FOCUS = None
    SHORT = 12  # as many as somebody can take in who sees this for the first time
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (72, "-middle"), (WIDE, "-wide")]
    VERTICAL_BREAKPOINTS = [(0, "-short"), (32, "-tall")]
    # Areas of colour instead of frames: fonts for Chinese, Japanese and Korean often have no round corners.
    CSS = """
    Screen { background: $background; color: $foreground; }
    Button { height: 1; min-width: 0; width: auto; border: none; padding: 0 2; background: $panel; color: $foreground; text-style: none; }
    Button:hover { background: $cursor; }
    Button:focus { background: $primary; color: $on; text-style: bold; background-tint: transparent; }
    Button.-success { background: $success; color: $on; text-style: bold; } Button.-success:hover { background: $success 85%; }
    Button.-success:focus { background: $success; color: $on; text-style: bold reverse; }
    .buttons Button, #actions Button { height: 3; min-width: 14; padding: 1 3; content-align: center middle; }

    #head { height: 3; padding: 1 2; }
    #name { width: auto; margin-right: 2; color: $primary; text-style: bold; }
    #when { width: 1fr; padding: 0 2; text-wrap: nowrap; text-overflow: ellipsis; }
    #again, #menu { margin-left: 1; }

    #top { height: auto; margin: 0 2; }
    #top #main { height: 3; min-width: 24; padding: 1 4; content-align: center middle; background: $call; color: $call-on; text-style: bold; }
    #top #main:hover, #top #main:focus { background: $call-hover; color: $call-on; }
    #top #main:disabled { background: $panel; color: $soft; opacity: 100%; text-opacity: 100%; }

    Tabs { margin: 1 1 0 1; }
    Tab { color: $soft; } Tab.-active { color: $foreground; text-style: bold; } Tabs:focus Tab.-active { background: transparent; color: $primary; }
    Underline > .underline--bar { color: $primary; background: $frame; }

    #body { width: 100%; height: 1fr; padding: 0 2; layout: horizontal; }
    #left { width: 40%; background: $surface; } #card { width: 1fr; margin-left: 1; background: $surface; padding: 1 3 0 3; height: 1fr; }
    VerticalScroll, OptionList, RichLog { scrollbar-size-vertical: 1; }
    OptionList { border: none; background: $surface; height: 1fr; padding: 0; text-wrap: nowrap; text-overflow: ellipsis; background-tint: transparent; }
    OptionList:focus { border: none; background-tint: transparent; }
    #list { padding: 1 1 0 1; }
    #where { height: 1; padding: 0 2; text-align: right; color: $soft; }
    #title { text-style: bold; color: $foreground; height: auto; margin-bottom: 1; text-wrap: nowrap; text-overflow: ellipsis; }
    #about { height: 1fr; }
    #actions { height: auto; padding: 1 0; }
    #actions Button { margin-right: 1; }
    Button:disabled { background: $panel; color: $soft; text-style: none; opacity: 100%; text-opacity: 100%; }
    .-narrow #body { layout: vertical; } .-narrow #left { width: 100%; height: 1fr; } .-narrow #card { width: 100%; margin-left: 0; margin-top: 1; }
    .-narrow #again, .-narrow #when { display: none; } .-narrow #computer { width: 1fr; }

    #wait { align: center middle; height: 1fr; }
    #wait > Vertical { width: 76; max-width: 94%; height: auto; background: $surface; padding: 2 4; }
    #logo { width: auto; height: auto; margin-bottom: 1; }
    #stages { height: auto; } #turning { margin-top: 1; width: 100%; } #turning Bar { width: 1fr; }
    Bar > .bar--indeterminate, Bar > .bar--bar { color: $primary; background: $frame; } Bar > .bar--complete { color: $success; }

    Window { align: center middle; background: $background 60%; }
    .window { width: 84; max-width: 96%; height: auto; max-height: 96%; background: $surface; padding: 1 3; border-top: outer $primary; }
    .window.large { width: 110; }
    .window.open { height: 96%; }
    .window VerticalScroll { height: auto; max-height: 60vh; }
    .window .title { text-style: bold; width: 100%; margin-bottom: 1; color: $foreground; }
    .buttons { height: auto; margin-top: 1; align-horizontal: right; }
    .buttons Button { margin-left: 2; }
    #progress { margin-top: 1; width: 100%; } #progress Bar { width: 1fr; }
    #computers, #choices { height: auto; max-height: 60vh; } .above { margin-top: 1; } #wrong { height: auto; }
    Input { border: none; height: 3; padding: 1 2; background: $panel; background-tint: transparent; } Input:focus { border: none; background: $cursor; background-tint: transparent; }
    Input > .input--placeholder { color: $soft; }
    #find { margin: 1 2 0 2; width: 1fr; }
    #now { text-wrap: nowrap; text-overflow: ellipsis; margin-top: 1; }
    #question { height: auto; border-left: outer $warning; background: $panel; padding: 1 2; margin-top: 1; }
    #question VerticalScroll { max-height: 30vh; }
    #log { height: 1fr; min-height: 3; margin-top: 1; background: $background; padding: 0 1; }
    #outcome { margin-top: 1; } .open #outcome { max-height: 40vh; }

    .-short .buttons Button, .-short #actions Button, .-short #top #main { height: 1; padding: 0 2; }
    .-short #head { height: 1; padding: 0 1; } .-short #top { margin: 0; } .-short #body { padding: 0 1; }
    .-short Tabs { margin: 0; } .-short #list { padding: 0; } .-short #title { margin-bottom: 0; }
    .-short #card { padding: 0 1; } .-short #actions { padding: 0; } .-short #actions Button { padding: 0 1; }
    .-short Input { height: 1; padding: 0 1; } .-short #find { margin: 0; }
    .-short #wait > Vertical { padding: 1 2; }
    .-short .window { padding: 0 1; } .-short .window VerticalScroll { max-height: 50vh; } .-short #question VerticalScroll { max-height: 25vh; }
    .-short .title, .-short .buttons, .-short #progress, .-short #question, .-short #log, .-short #outcome, .-short #now { margin-top: 0; margin-bottom: 0; }
    .-short #question { padding: 0 1; }
    """
    BINDINGS = [Binding("left", "other(-1)", show=False), Binding("right", "other(1)", show=False), Binding("ctrl+c", "leave", show=False),
                Binding("ctrl+q", "leave", show=False)]  # fmt: skip

    def __init__(self, look: Callable[[Callable[[str], None]], Scan], received: Callable[[], int] = lambda: 0, code: Callable[[Scan], int] = lambda s: 0,
                 newer: Callable[[], str | None] = lambda: None, upgrade: tuple[str, ...] = ()) -> None:  # fmt: skip
        super().__init__()
        self.look, self.received, self.code = look, received, code
        self.newer, self.upgrade = newer, upgrade  # is there a new nopeday, and the command that brings it
        self.after = ""  # what to do when the screen has closed: "again" or "upgrade"
        self.empty()
        for colours in (theme.DARK, theme.LIGHT):
            self.register_theme(colours.theme())
        self.paint(usual_colours())
        self.opened: set[str] = set()  # the lists that are shown to their end
        self.stages: list[str] = []
        self.job: Job | None = None  # the update that runs
        self.busy = self.updating = False
        self.loop: asyncio.AbstractEventLoop | None = None
        self.ending = False
        self.searching: threading.Thread | None = None
        self.started = 0.0
        self.terminal: Terminal | None = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="head"):
            yield Static("nopeday", id="name")
            yield Button("", id="computer")
            yield Static(id="when")
            yield Button("", id="again")
            yield Button("", id="menu")
        with Hero(id="top"):
            yield Button("", id="main")
        yield Tabs(Tab("", id="ready"), Tab("", id="hand"), Tab("", id="know"))
        with Vertical(id="wait"), Vertical():
            yield Static(id="logo")
            yield Static(id="stages")
            yield ProgressBar(id="turning", show_percentage=False, show_eta=False)
        with Vertical(id="body"):
            with Vertical(id="left"):
                yield Input(id="find", restrict=PLAIN, placeholder=t("Find a program or a CVE number"))
                yield Steps(id="list", markup=False)
                yield Static(id="where")
            with Vertical(id="card"):
                yield Static(id="title")
                with VerticalScroll(id="about"):
                    yield Static(id="text")
                with Horizontal(id="actions"):
                    yield Button("", id="update")
                    yield Button("", id="copy")
        yield Keys()

    def on_mount(self) -> None:
        # Not in BINDINGS, which are made before the language is known.
        for keys, action, text, key in (("space", "toggle", t("in or out"), t("Space")), ("enter", "start", t("the big button"), "Enter"),
                                        ("slash", "find", t("Find"), "/"), ("m", "menu", t("Menu"), None), ("q", "leave", t("Quit"), None)):  # fmt: skip
            self.bind(keys, action, description=text, key_display=key)
        for keys, action in (("r", "again"), ("e", "view"), ("s", "computer"), ("t", "colours"), ("question_mark,g,f1", "explain"), ("c", "copy"), ("u", "update"),
                             ("w", "report"), ("h", "history")):  # fmt: skip
            self.bind(keys, action, show=False)
        self.query_one("#find").display = False
        self.set_interval(0.1, self.tick)
        self.set_interval(60, self.age)
        self.loop, self.context = asyncio.get_running_loop(), contextvars.copy_context()
        if self.ending:
            self.exit(None)
        self.action_again()

    def on_resize(self) -> None:
        def again() -> None:
            self.query_one(Keys).refresh(recompose=True)
            self.arrange()

        self.call_after_refresh(again)

    def paint(self, colours: theme.Colours) -> None:
        Page.colours, self.theme = colours, colours.name

    async def on_event(self, event: events.Event) -> None:
        """What was typed or clicked before a question was there is no answer to it, even if it only arrives now."""
        if isinstance(event, (events.Key, events.Paste, events.MouseDown, events.MouseUp)) and isinstance(self.screen, Window) and self.screen.too_early(event):
            event.stop()
            return
        if isinstance(event, events.Key) and event.key in ("escape", "down") and len(self.screen_stack) == 1 and getattr(self.screen.focused, "id", "") == "find":
            self.end_finding() if event.key == "escape" else self.to_the_list()
            return
        if isinstance(event, events.Key) and not event.is_forwarded and not isinstance(self.screen.focused, Input) and (key := pressed_as(event)):
            event = events.Key(key, key)
        await super().on_event(event)

    # --- looking

    def action_again(self) -> None:
        if self.busy or self.updating or len(self.screen_stack) > 1:
            return
        self.busy, self.problem, self.stages, self.started, self.began = True, "", [], time.monotonic(), time.time()
        self.arrange()
        # A thread that does not hold up the end of the program, as a worker would.
        self.searching = threading.Thread(target=self.search, daemon=True)
        self.searching.start()

    def search(self) -> None:
        def do(what: Callable[..., None], *values: Any) -> None:
            try:
                what(*values)
            except Exception as exc:  # it must not wait forever, or disappear, without a word
                self.failed(f"{type(exc).__name__}: {exc}")

        def tell(what: Callable[..., None], *values: Any) -> None:
            with contextlib.suppress(RuntimeError):  # somebody has left meanwhile
                self.loop.call_soon_threadsafe(do, what, *values, context=self.context)

        try:
            found = self.examine(lambda text: tell(self.stages.append, text), lambda server: self.wait_for(self.login, server))
            tell(self.found, *found)
            if (latest := self.newer()) is not None:
                tell(self.heard, latest)
        except remote.ServerError as exc:
            tell(self.failed, str(exc))
        except Exception as exc:
            tell(self.failed, f"{type(exc).__name__}: {exc}")

    def heard(self, latest: str) -> None:
        """There is a new nopeday, or there is none."""
        self.latest = latest
        if latest and not self.busy:
            self.arrange()

    def wait_for(self, what: Callable[..., None], *values: Any) -> None:
        """Does this in the thread of the screen, for the one that searches."""
        ended: Future[None] = Future()

        def do() -> None:
            try:
                ended.set_result(what(*values))
            except Exception as exc:
                ended.set_exception(exc)

        self.loop.call_soon_threadsafe(do, context=self.context)
        ended.result()

    def login(self, server: remote.Server) -> None:
        """ssh asks for the password, or whether a new server is the right one, in the terminal itself."""
        try:
            with self.suspend():
                say("\n" + t("Login on {name}. ssh now asks what it needs to know: your password there, or, the first time, whether this is the right server "
                            "(yes). Ctrl+C goes back.", name=server) + "\n")  # fmt: skip
                try:
                    server.connect(at_terminal=True)
                except KeyboardInterrupt:
                    raise remote.ServerError(t("The login on {name} did not work.", name=server)) from None
                finally:
                    fix.forget_typed()
        except SuspendNotSupported as exc:
            raise remote.ServerError(t("The login on {name} did not work.", name=server)) from exc
        self.refresh(layout=True)

    def failed(self, text: str) -> None:
        self.busy, self.problem = False, text
        if not self.move_on():
            self.arrange()

    def move_on(self) -> bool:
        """To the computer that was chosen meanwhile."""
        if not self.turn():
            return False
        self.opened = set()
        self.action_again()
        return True

    @work
    async def action_computer(self) -> None:
        if len(self.screen_stack) > 1 or self.updating:
            return
        server = remote.now()
        chosen = await self.push_screen_wait(Computers(server.target if server else None))
        self.query_one("#list").focus()
        if chosen is None or chosen == (server.target if server else "here") and (self.busy or self.scan):
            return
        self.then = chosen
        if not self.busy:
            self.move_on()
        elif server:
            await asyncio.to_thread(server.close)  # so that the look at it ends now

    def found(self, *found: Any) -> None:
        self.busy = False
        if self.move_on():
            return
        self.take(*found)
        self.query_one("#list", OptionList).highlighted = None
        self.query_one(Tabs).active = "know" if self.results or not self.ready and not self.by_hand else "hand" if remote.now() or self.by_hand and not self.ready else "ready"
        self.arrange()

    def tick(self) -> None:
        if not self.busy:
            return
        turn = SPINNER[int(time.monotonic() * 5) % len(SPINNER)]
        page = Page()
        server = remote.now()
        page.head(t("Looking at the server {name}. Nothing is changed.", name=server) if server else t("Looking at this computer. Nothing is changed."))
        for n, text in enumerate(self.stages, 1):
            last = n == len(self.stages)
            page.put(f"{turn if last else '✓'} {text}", "" if last else "green")
        seconds = int(time.monotonic() - self.started)
        page.append("\n\n")
        if self.then:
            page.put(t("After that: {name}", name=self.then.typed() if isinstance(self.then, remote.Target) else t("This computer")), "bold")
        page.put(t("{seconds} seconds so far. Mostly it takes about a minute, the first time a few.", seconds=seconds), "dim")
        if size := self.received() >> 20:
            page.put(t("downloaded: {size} MB", size=size), "dim")
        self.query_one("#stages", Static).update(page)

    # --- what is shown

    def arrange(self) -> None:
        """Everything on the screen, after anything has changed."""
        waiting, server = self.busy or self.scan is None, remote.now()
        self.query_one("#wait").display = self.busy
        self.query_one("#top").display = not self.busy
        self.query_one("#body").display = self.query_one(Tabs).display = not waiting
        self.query_one("#again", Button).disabled = self.busy
        wide, update, copy = self.size.width, t("Only this one"), t("Copy the command")
        room = (wide - 6 if wide < 72 else wide - wide * 2 // 5 - 12) - cell_len(update + copy) - (5 if self.size.height < 32 else 13)
        for name, text in (("#again", with_key(t("Look again"), "r")), ("#menu", with_key(t("Menu") + (" ●" if self.latest else ""), "m")),
                           ("#update", with_key(update, "u", room >= 6)), ("#copy", with_key(copy, "c", room >= 3)),
                           ("#computer", Content(line(t("Server {name}", name=server) if server else t("This computer")) + " ▼"))):  # fmt: skip
            self.query_one(name, Button).label = text
            self.query_one(name).refresh(layout=True)
        self.query_one("#logo", Static).update(self.logo())
        self.age()
        self.tell()
        if waiting or not self.scan:
            return
        ready, by_hand = ([g for g in groups if self.fits(g)] for groups in (self.ready, [[s] for s in self.by_hand]))
        self.query_one("#ready", Tab).label = t("Update here ({count})", count=len(ready))
        self.query_one("#ready", Tab).display = not server
        self.query_one("#hand", Tab).label = (t("To do ({count})", count=len(by_hand)) if server
                                              else t("For a person ({count})", count=len(by_hand))) + (" ●" if any(g[0].urgent for g in by_hand) else "")
        self.query_one("#know", Tab).label = t("Good to know")
        self.fill()

    def tell(self) -> None:
        """The box at the top: how it stands, and the button for what to do now."""
        text, what = self.main()
        button = self.query_one("#main", Button)
        button.label, button.disabled = with_key(text, "Enter") if what else line(text), not what
        button.refresh(layout=True)
        big, lines, level = self.headline()
        self.query_one(Hero).say(big, lines, level, (t("1 Look"), t("2 Update"), t("3 Check")) if self.ready and not remote.now() else (),
                                 0 if not self.scan else 2 if self.updated and what == "again" else 1)  # fmt: skip

    @staticmethod
    def logo() -> Text:
        out, rows = Text(), theme.large("nopeday")
        for n, row in enumerate(rows):
            for x, char in enumerate(row):
                out.append(char, theme.between(Page.colours.main, Page.colours.bad, x / len(row)))
            out.append("\n" if n < 2 else "")
        return out

    def age(self) -> None:
        page = Page()
        if self.looked and not self.busy:
            text, old = self.compared()
            page.put(("! " if old else "") + text, "bold yellow" if old else "dim")
        self.query_one("#when", Static).update(page)

    @property
    def tab(self) -> str:
        return self.query_one(Tabs).active or "ready"

    def rows(self) -> list[Any]:
        return self.rows_of(self.tab)

    def rows_of(self, tab: str) -> list[Any]:
        if tab == "know":
            wanted = self.sought.casefold().split()
            found = [(a, [x for x in b if all(w in x.casefold() for w in wanted)]) for a, b in self.knowledge()]
            return [(a, b) for a, b in found if b]
        rows: list[Any] = [g for g in (self.ready if tab == "ready" else [[s] for s in self.by_hand]) if self.fits(g)]
        if self.detailed or self.sought or tab in self.opened or len(rows) <= self.SHORT + 1:
            return rows
        more = len(rows) - self.SHORT
        return [*rows[: self.SHORT], (t("{count} more", count=more), [t("The most important ones are above. Press Enter to see the others too.")])]

    def fill(self) -> None:
        options = self.query_one("#list", OptionList)
        kept = options.highlighted or 0
        options.clear_options()
        rows = self.rows()
        for row in rows:
            options.add_option(Option(self.row(row[0]) if isinstance(row, list) else Text(f"{row[0]} ({len(row[1])})\n" if self.tab == "know" else row[0], "bold")))
        if rows:
            options.highlighted = min(kept, len(rows) - 1)
        else:
            self.describe(None)
            self.query_one("#where", Static).update("")
        if len(self.screen_stack) == 1 and not self.query_one("#find").has_focus:
            options.focus()

    def row(self, step: Step) -> Text:
        level, done, trouble = words.level(step), step.key in self.updated, step.key in self.trouble
        colour = "yellow" if trouble else "green" if done else "red" if step.urgent else "yellow" if level == t("important") else "cyan"
        out = Page()
        colour_box = self.tab == "ready" and not done and not trouble
        if not colour_box:
            out.append(" !  " if trouble else " ✓  " if done else " ●  ", colour)
        if colour_box:
            out.append("[✓] " if step.key not in self.skipped else "[ ] ", "bold cyan" if step.key not in self.skipped else "dim")
        name = self.called(step)
        if self.detailed and name.startswith("/") and name.count("/") > 3:
            name = "…/" + "/".join(name.split("/")[-3:])  # what tells them apart is at the end
        out.append(name, "dim" if done and not trouble else "bold")
        out.append("\n    ")
        text = t("not finished") if trouble else t("updated") if done else level
        if colour == "cyan" or done and not trouble:
            out.append(text, colour)
        else:
            out.badge(text, colour)
        if not done and self.new & self.marks(step):
            out.append("  " + t("new"), "bold green")
        out.append("  " + line(flags(step.hits) if self.detailed and step.hits else words.short(step)) + ("" if self.detailed else "\n"), "dim")
        return out

    def describe(self, row: Any) -> None:
        page = Page()
        self.query_one("#actions").display = isinstance(row, list)
        self.query_one("#title", Static).update(Text(self.called(row[0]) if isinstance(row, list) else line(row[0]) if row else ""))
        if row is None and self.sought:
            page.put(t("Nothing in this list has '{text}'.", text=self.sought))
            if cve := re.fullmatch(r"cve-\d{4}-\d{4,}", self.sought.strip(), re.IGNORECASE):
                page.put(t("To look at one vulnerability, even if it does not concern this computer, type this in a terminal: {command}", command=f"nopeday {cve[0].upper()}"), "dim")
        elif row is None:
            page.put(t("Nothing is in this list."), "dim")
        elif isinstance(row, list):
            self.card(page, row)
        else:
            for text in row[1]:
                page.point(text)
        self.query_one("#text", Static).update(page)
        self.query_one("#about", VerticalScroll).scroll_home(animate=False)

    def card(self, page: Page, group: list[Step]) -> None:
        step, here = group[0], self.tab == "ready"
        update, copy = self.query_one("#update", Button), self.query_one("#copy", Button)
        update.display, copy.display = here, bool(step.update.run)
        update.disabled = step.key in self.updated and step.key not in self.trouble
        level = words.level(step)
        if level == t("update"):
            page.append(level, "cyan")
        else:
            page.badge(level, "red" if step.urgent else "yellow")
        page.append("  " + line(flags(step.hits) if self.detailed and step.hits else words.short(step)) + "\n\n", "bold")
        if self.detailed:
            for text in about(step):
                page.put(text)
            if step.update.needs:
                page.put(step.update.needs, "dim")
            for other in group[1:]:
                page.put("+ " + label(other))
        else:
            page.put(words.about(step))
            *reasons, number = words.danger(step)
            if reasons:
                page.head(t("Why it matters"))
            for text in reasons:
                page.point(text)
            page.head(number)
        holes = words.holes(step)
        if any(colour != "dim" for colour, _, _ in holes):
            self.bar(page, holes)
        if not self.detailed:
            page.head(t("What happens when you update") if here else t("What to do"))
            page.put(words.effect(step) if here else words.by_hand(step))
        if self.detailed or not here and step.update.lines():
            page.head(t("Command") if step.update.run else t("For whoever looks after it"))
            if (server := remote.now()) and step.update.run:
                page.put(server.target.command(), "cyan")
            for n, text in enumerate(step.update.lines()):
                page.put(text, "cyan" if step.update.run and not n else "")
        if step.root and not self.detailed:
            page.head(t("Where"))
            page.put(step.root, "dim")
        if here and (problem := fix.refused()):
            page.head(t("Not possible right now"))
            page.put(problem, "yellow")
            update.disabled = True
        if self.detailed and step.hits:
            page.head(t("Packages"))
            for part in plan.packages(step.hits)[:200]:
                f, wanted = part[0].finding, plan.target(part)
                page.put(f"{f.what} {f.version}{' -> ' + judge.shown(wanted) if wanted else ''}", "bold")
                exploited = [h.ids[0] for h in part if h.exploited]
                if exploited:
                    page.put(t("exploited in the wild") + ": " + ", ".join(dict.fromkeys(exploited)), "red", "    ")
                page.put(", ".join(plan.ids(part)), "dim", "    ")
                page.put(f.where, "dim", "    ")

    def bar(self, page: Page, holes: list[tuple[str, str, int]], width: int = 30) -> None:
        """How dangerous they are, as a bar. Each kind has its own shade too, for whoever does not see the colours."""
        total = sum(n for _, _, n in holes)
        page.append("" if page.plain.endswith("\n") else "\n\n")
        for (colour, _, n), sign in zip(holes, "█▓▒░░", strict=False):
            page.append(sign * max(1, round(width * n / total)), colour)
        page.append("\n")
        used, room = 0, self.query_one("#about").size.width or 60
        for (colour, text, n), sign in zip(holes, "█▓▒░░", strict=False):
            said = f" {text} {n}"
            gap = "" if not used else "   " if used + 4 + cell_len(said) < room else "\n"  # each kind stays in one line
            used = (0 if gap == "\n" else used) + len(gap) + 1 + cell_len(said)
            page.append(gap + sign, colour)
            page.append(said)

    # --- keys and buttons

    @property
    def chosen(self) -> list[Step] | None:
        rows, n = self.rows() if self.scan and not self.busy else [], self.query_one("#list", OptionList).highlighted
        row = rows[n] if n is not None and n < len(rows) else None
        return row if isinstance(row, list) else None

    @on(OptionList.OptionHighlighted, "#list")
    def moved(self, event: OptionList.OptionHighlighted) -> None:
        rows = self.rows() if self.scan and not self.busy else []
        if event.option_index < len(rows):
            folded = self.tab != "know" and not isinstance(rows[-1], list)
            every = sum(map(self.fits, self.ready if self.tab == "ready" else [[s] for s in self.by_hand])) if folded else len(rows)
            place = f"{event.option_index + 1} / {every}" if isinstance(rows[event.option_index], list) or not folded else f"… / {every}"
            self.query_one("#where", Static).update(place + ("   Esc " + t("Back") if self.query_one("#find").display else ""))
            self.describe(rows[event.option_index])

    @on(OptionList.OptionSelected, "#list")
    def picked(self, event: OptionList.OptionSelected) -> None:
        if not self.unfold(event.option_index):
            self.action_start()

    def unfold(self, index: int) -> bool:
        """Was that the line that stands for the rest of the list?"""
        rows = self.rows() if self.scan and not self.busy else []
        if self.tab == "know" or index >= len(rows) or isinstance(rows[index], list):
            return False
        self.opened.add(self.tab)
        self.fill()
        return True

    def clicked(self, index: int, sign: bool) -> None:
        if not self.unfold(index) and sign:
            self.action_toggle()

    def action_toggle(self) -> None:
        """Puts what is chosen in the list in, or leaves it out."""
        if len(self.screen_stack) == 1 and self.tab == "ready" and not self.updating and (group := self.chosen) and group[0].key not in self.updated:
            self.skipped ^= {group[0].key}
            self.fill()
            self.tell()

    @on(Input.Changed, "#find")
    def looks_for(self, event: Input.Changed) -> None:
        self.sought = event.value.strip()
        if self.scan and not self.busy:
            self.query_one("#list", OptionList).highlighted = None
            tabs = self.query_one(Tabs)
            if self.sought and not self.rows():  # it may be in another list
                here = tabs.active
                tabs.active = next((x for x in ("ready", "hand", "know") if self.rows_of(x)), here)
            self.arrange()

    @on(Input.Submitted, "#find")
    def to_the_list(self) -> None:
        self.query_one("#list").focus()

    def action_find(self) -> None:
        if len(self.screen_stack) == 1 and self.scan and not self.busy:
            self.query_one("#find").display = True
            self.query_one("#find").focus()

    def end_finding(self) -> None:
        find = self.query_one("#find", Input)
        find.value, find.display, self.sought = "", False, ""  # not only when its message comes
        self.query_one("#list").focus()
        if self.scan and not self.busy:
            self.arrange()

    @on(Tabs.TabActivated)
    def turned(self) -> None:
        if self.scan and not self.busy:
            self.query_one("#list", OptionList).highlighted = None
            self.fill()
            self.tell()

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        actions = {"computer": self.action_computer, "again": self.action_again, "menu": self.action_menu, "main": self.action_start, "update": self.action_update,
                   "copy": self.action_copy}  # fmt: skip
        if action := actions.get(event.button.id or ""):
            action()

    def action_other(self, by: int) -> None:
        if len(self.screen_stack) == 1 and self.scan and not self.busy:
            tabs = self.query_one(Tabs)
            (tabs.action_next_tab if by > 0 else tabs.action_previous_tab)()

    def action_view(self) -> None:
        if len(self.screen_stack) > 1:
            return
        self.detailed = not self.detailed
        keep_choice("view", "details" if self.detailed else "short")
        self.arrange()

    def action_colours(self) -> None:
        if len(self.screen_stack) == 1:
            self.paint(theme.LIGHT if Page.colours.dark else theme.DARK)
            keep_choice("colours", "dark" if Page.colours.dark else "light")
            self.arrange()

    def action_explain(self) -> None:
        if len(self.screen_stack) == 1:
            self.push_screen(Help(), lambda _: self.query_one("#list").focus())

    def action_copy(self) -> None:
        if (group := self.chosen) and group[0].update.run:
            self.copy_to_clipboard(group[0].update.command())
            self.notify(t("Copied. If pasting does not work, 'More details' shows the command, to be marked with the mouse."), markup=False)

    def action_start(self) -> None:
        """The big button."""
        if self.updating or self.busy or len(self.screen_stack) > 1:
            return
        what = self.main()[1]
        if what == "start":
            self.update_these(self.waiting())
        elif what == "hand":
            self.query_one(Tabs).active = "hand"
        elif what == "again":
            self.action_again()

    def action_update(self) -> None:
        """Only what is chosen in the list."""
        group = self.chosen
        if self.updating or len(self.screen_stack) > 1 or self.tab != "ready" or not group or fix.refused():
            return
        if group[0].key not in self.updated or group[0].key in self.trouble:
            self.update_these([group])

    @work
    async def update_these(self, groups: list[list[Step]]) -> None:
        self.updating = True
        try:
            if not await self.push_screen_wait(Ask(groups, [self.called(g[0]) for g in groups], self.detailed)):
                return
            ended, go_on = await self.run_these(groups)
        finally:
            self.updating = False
            with contextlib.suppress(NoMatches):  # the screen is closing
                self.query_one("#list").focus()
        if len(groups) > 1 and self.updated:
            self.action_again()
            return
        if ended == "nothing":
            return
        if not self.following() and not self.trouble:
            self.action_again()
            return
        if ended == "good" and (left := self.following()):
            if left not in self.rows():  # it is folded away, or not what was looked for
                self.opened.add("ready")
                self.end_finding()
            self.fill()
            self.query_one("#list", OptionList).highlighted = self.rows().index(left)
        self.arrange()
        if ended == "good" and go_on:
            self.call_after_refresh(self.action_update)  # it asks first, as always

    async def run_these(self, groups: list[list[Step]]) -> tuple[str, bool]:
        """After the yes. Gives back how the last one ended, and whether to go on with the one after it."""
        names, summary, ended, window = [self.called(g[0]) for g in groups], Page(), "nothing", None
        several, fine = len(groups) > 1, True
        for n, group in enumerate(groups):
            if window and ended != "good" and not window.go_on:
                summary.put("· " + names[n] + ": " + t("left out"), "dim")
                continue
            after = groups[n + 1] if n + 1 < len(groups) else None if several else self.following(group)
            self.terminal = self.terminal or Terminal()
            window = Update(group[0], names[n], self.terminal, self.detailed, words.brief(self.called(after[0]), 28) if after else "", names, n)
            self.job = window.job
            ended = await self.push_screen_wait(window)
            fine = fine and ended == "good"
            summary.put(("✓ " if ended == "good" else "! ") + names[n], "bold green" if ended == "good" else "bold yellow")
            for text in window.job.said:
                summary.put(text, "", "  ")
            self.ended(group, names[n], ended)
        if several:
            summary.head(t("What now?"))
            summary.put(t("nopeday looks again now, to check what is left."))
            summary.put(t("Programs that were running keep the old version until they are started again."))
            if restart_needed():
                summary.put(t("Restart the computer when it suits you. Some updates only work after that."), "bold")
            await self.push_screen_wait(Note(t("All done") if fine else t("Not everything ended well"), summary, t("Check the result")))
        return ended, bool(window and window.go_on)

    # --- the menu

    def action_menu(self) -> None:
        if len(self.screen_stack) > 1 or self.updating:
            return
        daily = schedule.installed()
        rows = [("again", t("Look again"), "", "r"), ("computer", t("Servers"), t("look at a server of yours"), "s"),
                ("view", t("Fewer details") if self.detailed else t("More details"), t("numbers, versions, paths and commands"), "e"),
                ("report", t("Save a report"), t("a page for the browser, to print or to pass on"), "w"),
                ("history", t("Past updates"), t("what was updated here, and when"), "h"),
                ("daily", t("Look every day by itself"), t("on") if daily else t("off"), "d"),
                ("colours", t("Colours"), t("bright or dark"), "t"), ("language", t("Language"), LANGUAGES.get(language(), ""), "l"),
                ("upgrade", t("Update nopeday itself"), t("version {number} is out", number=self.latest) if self.latest else __version__, "n"),
                ("explain", t("Help"), "", "?"), ("leave", t("Quit"), "", "q")]  # fmt: skip
        self.push_screen(Choose(t("Menu"), rows), self.chose)

    def chose(self, name: str | None) -> None:
        self.query_one("#list").focus()
        if name:
            getattr(self, f"action_{name}")()

    def note(self, title: str, page: Page) -> None:
        self.push_screen(Note(title, page), lambda _: self.query_one("#list").focus())

    def action_report(self) -> None:
        if len(self.screen_stack) > 1 or not self.scan or self.busy:
            return
        page, file = Page(), Path.home() / f"nopeday-{time.strftime('%Y-%m-%d')}.html"
        problem = fix.refused() or report_page.refuses(file)
        try:
            if not problem:
                report_page.write(file, self.scan, self.scan.hits)
        except OSError as exc:
            problem = t("{file} cannot be written: {error}", file=file, error=exc.strerror or exc)
        if problem:
            page.put("! " + problem, "yellow")
        else:
            page.put(t("The report is in {file}. It lists what is installed here: pass it on only to people you trust with that.", file=file))
            if distribution := os.environ.get("WSL_DISTRO_NAME"):
                page.head(t("To open it, paste this into the address line of the Windows Explorer:"))
                page.put("\\\\wsl.localhost\\" + distribution + str(file).replace("/", "\\"), "cyan")
        self.note(t("Save a report"), page)

    def action_history(self) -> None:
        if len(self.screen_stack) > 1:
            return
        page = Page()
        for d in fix.remembered():
            page.put(f"{d['when']}  ", "dim")
            page.append(("✓ " if d["good"] else "! ") + line(d["what"]), "bold green" if d["good"] else "bold yellow")
            if not d["good"]:
                page.append("  " + t("not finished"), "yellow")
            for command in d["commands"] if self.detailed else ():
                page.put(command, "dim", "    ")
        if not page.plain:
            page.put(t("Nothing has been updated with nopeday yet."), "dim")
        self.note(t("Past updates"), page)

    def action_daily(self) -> None:
        page, daily = Page(), schedule.installed()
        if problem := fix.refused():
            page.put(problem, "yellow")
            self.note(t("Look every day by itself"), page)
            return
        page.put(t("nopeday no longer looks by itself. You can turn it on again here.") if daily else
                 t("Every day at {time}, nopeday looks by itself while you are logged in. It only looks and changes nothing. What it found, this shows: {command}",
                   time="09:00", command="nopeday last"))  # fmt: skip

        def do(yes: bool | None) -> None:
            self.query_one("#list").focus()
            if not yes:
                return
            if daily:
                schedule.remove()
            elif not schedule.install("09:00"):
                self.note(t("Look every day by itself"), Page(t("systemd did not accept the timer; is a user session running? (systemctl --user status)")))
                return
            self.notify(t("The daily scan was removed.") if daily else t("Scanning every day at {time}. Read the result with: nopeday last", time="09:00"), markup=False)

        self.push_screen(Confirm(t("Look every day by itself"), page, t("Turn it off") if daily else t("Turn it on")), do)

    def action_language(self) -> None:
        def do(code: str | None) -> None:
            self.query_one("#list").focus()
            if code and code != language():
                keep_choice("language", code)
                self.after = "again"  # with every sentence in the new language, also those of the result
                self.exit(0)

        self.push_screen(Choose(t("Language"), [(code, name, "", "") for code, name in LANGUAGES.items()], language()), do)

    def action_upgrade(self) -> None:
        title, page = t("Update nopeday itself"), Page()
        if not self.latest:
            page.put(t("This is version {number}, and there is no newer one.", number=__version__) if self.latest == "" else
                     t("This is version {number}. Whether there is a newer one could not be found out.", number=__version__))  # fmt: skip
        elif not self.upgrade or fix.refused():
            page.put(fix.refused() or t("Version {number} is out. It was not installed with uv or pipx, so install it the way you installed this one.", number=self.latest))
        else:
            page.put(t("Version {number} is out. The screen closes, this command runs, and nopeday opens again:", number=self.latest))
            page.put(shlex.join(self.upgrade), "cyan", "  ")

            def do(yes: bool | None) -> None:
                self.query_one("#list").focus()
                if yes:
                    self.after = "upgrade"
                    self.exit(0)

            self.push_screen(Confirm(title, page, t("Yes, update")), do)
            return
        self.note(title, page)

    def action_leave(self) -> None:
        if len(self.screen_stack) == 1 and not self.updating:
            self.exit(self.code(self.scan) if self.scan else 130)

    def end_now(self) -> None:
        """At any moment: a signal, or the terminal has closed."""
        self.ending = True
        if self.loop:
            with contextlib.suppress(RuntimeError):  # it has ended already
                self.loop.call_soon_threadsafe(self.exit, None)

    def close(self, hold: Hold | None = None) -> None:
        """After the screen: mostly nothing runs any more."""
        remote.use(None)
        if (job := self.job) and not job.over:
            job.leave()
            say(t("The screen has closed, but the update is still running. Please wait."))
            (hold or Hold()).wait(lambda: job.over, job.terminal.interrupt)
        if self.terminal:
            self.terminal.close()


def possible() -> bool:
    """Is there a terminal that can show it?"""
    return fix.at_terminal() and os.environ.get("TERM", "dumb") != "dumb"
