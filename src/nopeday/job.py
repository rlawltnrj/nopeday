"""
One update after the yes: command after command in a terminal of its own, with what the programs ask and what came of it.

It knows nothing about how it is shown. The screen in the terminal (`app.py`) and the window (`window.py`) both show this one, so
that there is one place that decides when a command runs and which answer goes to it.
"""

from __future__ import annotations

import contextvars
import itertools
import os
import shlex
import threading
import time
from dataclasses import dataclass

from . import fix, plan, words
from .lang import t
from .plan import Step
from .terminal import Progress, Question, Terminal

_NUMBERS = itertools.count(1)  # of questions: no two in this program have the same, whichever update or login asks


@dataclass(frozen=True)
class Asked:
    """A question of a program, as somebody gets to see it."""

    title: str
    lines: list[tuple[str, str]]  # (style, text)
    kind: str
    no: str  # "": it cannot be refused
    yes: str = ""  # without it, something has to be typed
    calm: str = "no"  # the answer that changes less


class Talk:
    """What a program in the terminal says and asks, and what is answered. server: whose password ssh asks for."""

    def __init__(self, terminal: Terminal, manager: str = "", server: str = "") -> None:
        self.terminal, self.server = terminal, server
        self.parts: list[Progress] = [Progress(manager=manager)]  # one for each command
        self.question: Question | None = None
        self.number, self.asked_at = 0, 0.0  # which question this is, and since when
        self.declined = self.left = False
        self.heard = time.monotonic()
        self.log: list[str] = []
        self._lock = threading.RLock()

    @property
    def progress(self) -> Progress:
        return self.parts[-1]

    def leave(self) -> None:
        """Nobody sees it any more. A command is not cut off in the middle, but it only gets the answers that change nothing, and no
        other one follows."""
        self.left = True

    def talk(self, argv: list[str], env: dict[str, str]) -> int | None:
        """Runs one program and listens to it until it has ended."""
        self.terminal.start(argv, env)
        while self.terminal.running:
            time.sleep(0.1)
            self._listen()
        self._ask(None)
        return self.terminal.code

    def _listen(self) -> None:
        with self._lock:
            if text := self.terminal.read():
                self.heard = time.monotonic()
                known = len(self.progress.lines)
                self.progress.feed(text)
                self.log += self.progress.lines[known:]
            idle, question = time.monotonic() - self.heard, None
            if self.terminal.running and self.left:
                self.heard = time.monotonic() if self.terminal.decline(self.progress, idle) else self.heard
            elif self.terminal.running:
                question = self.progress.question(idle, *self.terminal.modes())
            self._ask(question)

    def _ask(self, question: Question | None) -> None:
        if question != self.question:
            self.question, self.asked_at, self.number = question, time.monotonic(), next(_NUMBERS)

    # --- questions and answers

    def asked(self, detailed: bool) -> Asked | None:
        question = self.question
        if not question:
            return None
        lines: list[tuple[str, str]] = []
        more = [("command", question.text)] if detailed or question.kind == "text" else []
        if question.kind == "secret":
            if self.progress.rejected():
                lines.append(("warn", t("That password was not right. Please try once more.")))
            lines.append(("dim", t("It goes straight to the system. nopeday does not keep it. Nothing appears here but dots.")))
            title = t("Please type the password that you use on this computer, then press Enter.")
            if self.server:
                title, more = t("Please type your password for {name}, then press Enter.", name=self.server), [("command", question.text)]
            return Asked(title, lines + more, "secret", t("Stop here"))
        if question.kind == "host":
            lines += [("dim", said) for said in self.progress.lines[-4:] if said.strip()]
            lines.append(("", t("If you can, compare this fingerprint with the one that your hosting company shows.")))
            return Asked(t("This computer has never been connected to {name}. Is it your server?", name=self.server), lines, "host", t("No, go back"), t("Yes, it is mine"))
        if question.kind == "yes":
            lines += [("warn" if warning else "", text) for text, warning in words.announced(self.progress)]
            return Asked(t("It is ready. Go on?"), lines + more, "yes", t("No, stop here"), t("Yes, go on"))
        if question.kind == "file":
            lines.append(("dim", t("If you are not sure, keep yours.")))
            return Asked(t("Somebody changed a settings file that also has a new version. Keep yours?"), lines + more, "file",
                         t("Take the new one"), t("Keep mine"), "yes")  # fmt: skip
        lines += [("dim", said) for said in self.progress.lines[-12:]]
        if question.kind == "quiet":
            lines += [("command", question.text)] if self.progress.tail.strip() else []
            lines.append(("", t("It may still be at work: then just wait. If it asks something, type the answer here.")))
            return Asked(t("It has said nothing for a while. Does it wait for an answer?"), lines, "quiet", "")
        return Asked(t("The program asks:"), lines + more, "text", t("Stop here"))

    # number: the question that somebody has seen. Meanwhile there may be another one, perhaps of another program.

    def reply(self, number: int, yes: bool, patience: float = 0.0) -> None:
        """To a question with two answers, or "stop here" instead of an answer. patience: seconds in which nobody can have read it."""
        with self._lock:
            kind = self.question.kind if self.question and number == self.number else ""
            if kind != "secret" and time.monotonic() - self.asked_at < patience:
                return
            if kind == "file":
                self._send("n" if yes else "y")
            elif kind in ("yes", "host"):
                self.declined = not yes
                self._send(("yes" if yes else "no") if kind == "host" else "y" if yes else "n")
            elif kind and kind != "quiet" and not yes:
                self.declined = True
                self.terminal.interrupt()
                self._ask(None)

    def type(self, number: int, text: str) -> None:
        """An answer that somebody has typed."""
        with self._lock:
            if not self.question or number != self.number or self.question.kind not in ("secret", "text", "quiet"):
                return
            if self.question.kind == "secret" and (not text or self.terminal.modes()[0]):
                return  # nothing was typed, or it would now be shown to whatever came after the question
            if self.question.kind == "quiet" and not text.strip():
                return  # if it is only at work, an Enter would wait there and say yes to the next question
            self._send(text)

    def _send(self, text: str) -> None:
        self.terminal.type(text + "\n")
        self.heard = time.monotonic() + 0.5  # the question still stands there until the program goes on
        self.progress.lines.append(self.progress.tail)
        self.progress.tail = ""
        self._ask(None)


class Job(Talk):
    def __init__(self, step: Step, terminal: Terminal) -> None:
        super().__init__(terminal, step.update.run[0][0])
        self.step = step
        self.over = False
        self.started = time.monotonic()
        self.doing = ""
        self.ahead: list[str] = []  # what is still to come
        self.behind: list[str] = []
        self.state = "bad"  # in the end "good", "bad" (perhaps a part was done) or "nothing" (nothing was changed)
        self.said: list[str] = []  # what came of it, in short
        self.outcome: list[tuple[str, str]] = []  # the same with everything around it: (style, text)
        self.details: list[str] = []  # for whoever wants to know exactly

    def start(self) -> None:
        # Not cut off when the rest of the program ends: see `leave`.
        threading.Thread(target=contextvars.copy_context().run, args=(self.run,), daemon=True).start()

    # --- the work

    def run(self) -> None:
        try:
            self._all()
        except Exception as exc:  # nobody may believe it has ended while a program is still at work
            try:
                self.terminal.finish()
            except Exception:  # the same fault once more: then it is only waited for
                while self.terminal.running:
                    time.sleep(0.1)
                    self.terminal.read()
            self.state, self.said = "bad", [f"{type(exc).__name__}: {exc}"]
            self.outcome = [("warn", self.said[0])]
        self.question, self.over = None, True

    def _all(self) -> None:
        commands, root = self.step.update.run, self.step.root
        names = [t("Step {number} of {count}", number=n + 1, count=len(commands)) for n in range(len(commands))] if len(commands) > 1 else [t("Update")]
        whole = t("Checking whether everything still fits together")
        self.ahead = [*names, *([whole] if fix.check(self.step) else [])]
        self.doing = t("Looking at the present state")
        before = fix.health(self.step)
        code: int | None = 0
        held = False
        for n, command in enumerate(commands):
            if n and before is not None:
                held = bool(fix.Health(twice=fix.twice(root)).since(before))
                if held:
                    break
            if self.left:
                self.declined = True
                break
            self._turn_to(names[n])
            if n:
                self.parts.append(Progress(manager=command[0]))
            self.log.append("$ " + shlex.join(command))
            code = self.talk(*fix.prepare(command))
            if code != 0 or self.declined:
                break
        state, said = words.ending(self.parts, code, self.declined)
        if state == "good" and self.step.only_pro:
            said.append(words.effect(self.step))
        if held:
            state = "bad"
            said.append(t("The second half was left out, because it would have made things worse."))
        worse: list[str] = []
        new: fix.Health | None = None
        if before is not None:
            self._turn_to(whole)
            after = fix.health(self.step)
            worse = words.health(before, after)
            state = "bad" if worse else state
            new = after.since(before) if after is not None else None
        out = [("good" if state == "good" else "warn", text) for text in said] + [("warn", text) for text in worse]
        if new:
            self.details = list(new.broken)
            if back := fix.repair(root, new):
                out += [("head", t("This command puts back what is missing:")), ("command", back)]
        if code and not self.declined:
            out += [("head", t("The last thing it said:")), *(("dim", text) for text in self.progress.last_words())]
        self.state, self.said, self.outcome = state, [*said, *worse], out

    def _turn_to(self, text: str) -> None:
        self.behind.append(self.doing)
        self.doing = text
        self.ahead = self.ahead[self.ahead.index(text) + 1 :] if text in self.ahead else []

    # --- for whoever shows it

    def now(self, detailed: bool) -> str:
        """What it is doing, in a few words."""
        said = self.progress.now
        if detailed or not said or time.monotonic() - self.heard > 20:
            said = " - ".join(filter(None, [said, "" if self.question else self.progress.last_line()]))
        return said

    def afterwards(self) -> list[tuple[str, str]]:
        """What somebody should know when it has gone well."""
        out = [("", t("Programs that were running keep the old version until they are started again."))]
        if self.step.key == plan.SYSTEM and restart_needed():
            out.append(("bold", t("Restart the computer when it suits you. Some updates only work after that.")))
        return out


def restart_needed() -> bool:
    return os.path.exists("/run/reboot-required")
