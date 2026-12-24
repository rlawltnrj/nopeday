"""
A terminal of its own for the programs that an update starts, and what they say in it, in short.

apt, conda and the others print hundreds of lines and ask in between. Here they still get a real terminal, so they behave
as always and sudo asks for the password itself. `Progress` reads along and tells the screen how far it is.
"""

from __future__ import annotations

import codecs
import contextlib
import fcntl
import json
import os
import re
import select
import struct
import subprocess
import sys
import termios
import time
from dataclasses import dataclass, field

from .lang import t

# One process holds the terminal and starts one program after the other in it, as a shell does: sudo then remembers the
# password as it would for anybody. A handler instead of "ignore", because the programs inherit the latter.
_HELPER = """
import fcntl, json, os, signal, subprocess, sys, termios
signal.signal(signal.SIGINT, lambda *a: None)
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
jobs, ended = os.fdopen(int(sys.argv[1])), os.fdopen(int(sys.argv[2]), "w", buffering=1)
for line in jobs:
    job = json.loads(line)
    try:
        code = subprocess.run(job["argv"], env=job["env"], cwd="/").returncode
    except OSError:
        code = None
    termios.tcdrain(1)
    ended.write(json.dumps(code) + "\\n")
"""
QUIET = 60  # seconds without a word after which it may wait for an answer to a question that was not recognised here
ALONE = 600  # the same when nobody is there who could answer
_CONTROL = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[ -/]*[0-Z\\^-~])")


class Terminal:
    def __init__(self) -> None:
        self.master, slave = os.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
        jobs, self._jobs = os.pipe()
        self._ended, ended = os.pipe()
        self._helper = subprocess.Popen([sys.executable, "-I", "-c", _HELPER, str(jobs), str(ended)], stdin=slave,
                                        stdout=slave, stderr=slave, start_new_session=True, pass_fds=(jobs, ended))  # fmt: skip
        for fd in (slave, jobs, ended):
            os.close(fd)
        os.set_blocking(self.master, False)
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.running = False
        self.code: int | None = None  # of the last program; None: it was not there; -1: nobody knows

    def start(self, argv: list[str], env: dict[str, str]) -> None:
        termios.tcflush(self.master, termios.TCIOFLUSH)  # what was typed before is not meant for this program
        plain = {**env, "TERM": "dumb", "LC_ALL": "C.UTF-8", "NO_COLOR": "1"}
        self.running, self.code = True, None
        try:
            os.write(self._jobs, json.dumps({"argv": argv, "env": plain}).encode() + b"\n")
        except OSError:  # the helper is gone
            self.running, self.code = False, -1

    def read(self) -> str:
        """What was printed since the last time. Afterwards `running` says whether more can come."""
        ended = self.running and bool(select.select([self._ended], [], [], 0)[0])
        out = []
        for _ in range(64):
            try:
                data = os.read(self.master, 65536)
            except (BlockingIOError, OSError):
                break
            if not data:
                break
            out.append(self._decoder.decode(data))
        if ended:
            answer = os.read(self._ended, 100)
            self.running, self.code = False, json.loads(answer) if answer else -1
        return "".join(out)

    def modes(self) -> tuple[bool, bool]:
        """(is what is typed shown?, are whole lines read?)"""
        try:
            flags = termios.tcgetattr(self.master)[3]
        except termios.error:
            return True, True
        return bool(flags & termios.ECHO), bool(flags & termios.ICANON)

    def type(self, text: str) -> None:
        if self.running:
            with contextlib.suppress(OSError):
                os.write(self.master, text.encode())

    def interrupt(self) -> None:
        """Ctrl-C."""
        self.type("\x03")

    def decline(self, progress: Progress, idle: float) -> bool:
        """Nobody is there who could answer. What it asks gets the answer that changes nothing. If it has only been quiet for long, it may
        wait for something that was not recognised, or be at work. So it is not interrupted, but told that nothing more will be typed
        (Ctrl-D): that ends the waiting, and whoever is at work does not notice."""
        question = progress.question(idle, *self.modes())
        if not question or question.kind == "quiet" and idle < ALONE:
            return False
        self.type({"file": "n\n", "quiet": "\x04"}.get(question.kind, "\x03"))
        progress.tail = ""
        return True

    def finish(self) -> None:
        """Without a screen, which must have failed: an update is not cut off in the middle. It only gets the answers that
        change nothing."""
        progress, heard = Progress(), time.monotonic()
        while self.running:
            if text := self.read():
                progress.feed(text)
                heard = time.monotonic()
            elif self.decline(progress, time.monotonic() - heard):
                heard = time.monotonic()
            time.sleep(0.1)

    def close(self) -> None:
        for fd in (self._jobs, self._ended, self.master):
            os.close(fd)
        try:
            self._helper.wait(2)
        except subprocess.TimeoutExpired:
            self._helper.terminate()


@dataclass
class Question:
    kind: str  # "secret", "yes" (yes or no), "file" (a settings file somebody changed), "host" (ssh: is this the server?), "text", or "quiet" (perhaps none)
    text: str


# apt keeps a line at the bottom of the screen; without a real screen it ends up in between the others.
_BAR = re.compile(r"Progress: \[ *(\d+)%\] \[[#.]*\] ")  # with the space: it may come in two pieces
# sudo asks in English here. The others are for what a system was set up to ask instead.
_SECRET = re.compile(r"(password|passphrase|passcode|\bPIN\b|verification code|passwort|kennwort|mot de passe|contraseña|senha|암호|비밀번호|"
                     r"パスワード|密码)[^:：]*[:：]$", re.I)  # fmt: skip
_CONDA = {"REMOVED", "INSTALLED", "UPDATED", "SUPERSEDED", "DOWNGRADED"}


@dataclass
class Progress:
    """What one program has said so far."""

    lines: list[str] = field(default_factory=list)
    tail: str = ""  # the line that is not finished yet; questions stand there
    now: str = ""
    total: int = 0  # packages that get a new version or are new
    fresh: int = 0  # those of them that are new
    removed: list[str] = field(default_factory=list)
    removals: int = 0
    unfinished: int = 0  # packages that an earlier update had left half installed
    failed: list[str] = field(default_factory=list)
    set_up: set[str] = field(default_factory=set)
    steps: int = 0  # what has to be done for all of them, and how much of it is
    done: int = 0
    asked: bool = False  # it has said what it is going to do
    begun: bool = False  # it has started to change something
    missed: bool = False  # a list of packages could not be downloaded
    manager: str = ""  # the program: apt and conda begin their lists with the same words
    _shown: float | None = None  # what the program itself says how far it is
    _part: str = ""
    _held: str = ""  # the start of a control sequence whose end has not come yet

    def feed(self, text: str) -> None:
        text = self._held + text
        cut = text.rfind("\x1b")
        self._held = text[cut:] if cut >= 0 and len(text) - cut < 64 and not _CONTROL.match(text, cut) else ""
        text = self.tail + _CONTROL.sub("", text[: len(text) - len(self._held)]).replace("\r\n", "\n")
        if shown := _BAR.findall(text):
            self._shown = int(shown[-1]) / 100
            text = _BAR.sub("", text)
        *whole, last = text.split("\n")
        for line in whole:
            line = _last(line)
            self.lines.append(line)
            self._read(line)
        self.tail = last[-2000:]
        if re.match(r"Waiting for cache lock", _last(self.tail)):
            self.now = t("waiting until another program has finished installing")

    @property
    def share(self) -> float | None:
        """0 to 1, or None while nobody can say."""
        return self._shown if self._shown is not None else min(1.0, self.done / self.steps) if self.steps and self.done else None

    def _plan(self, new: int, fresh: int, gone: int) -> None:
        self.total, self.fresh, self.removals, self.asked = new + fresh, fresh, gone, True
        self.steps = 2 * self.total

    def _read(self, line: str) -> None:
        if m := re.match(r"(\d+) upgraded, (\d+) newly installed, (?:\d+ reinstalled, )?(?:(\d+) downgraded, )?(\d+) to remove", line):
            self._plan(int(m[1]) + int(m[3] or 0), int(m[2]), int(m[4]))
        elif m := re.match(r"  Upgrading: (\d+), Installing: (\d+), (?:Reinstalling: \d+, )?(?:Downgrading: (\d+), )?Removing: (\d+)", line):  # apt 3
            self._plan(int(m[1]) + int(m[3] or 0), int(m[2]), int(m[4]))
        elif m := re.match(r"\s*(\d+) not fully installed or removed", line):
            self.unfinished = int(m[1])
        elif re.match(r"(Get|Hit|Ign):\d+ ", line):
            self.now = t("downloading")
        elif re.match(r"(W|Warning): (Failed to fetch|Some index files failed)", line):
            self.missed = True
        elif m := re.match(r"(Unpacking|Setting up) (\S+)", line):
            self.done, self.begun, name = self.done + 1, True, m[2].partition(":")[0]
            if m[1] == "Unpacking":
                self.now = t("unpacking {name}", name=name)
            else:
                self.now = t("setting up {name}", name=name)
                self.set_up.add(name)
        elif m := re.match(r"\((\d+)/(\d+)\) \w+ (\S+)", line):  # apk
            self.total = self.steps = int(m[2])
            self.done, self.begun = int(m[1]), True
            self.now = t("setting up {name}", name=m[3])
        elif re.match(r"(Unlinking|Linking) \S", line):  # mamba
            self.done, self.begun, self.now = self.done + 1, True, t("installing")
        elif m := re.match(r"  (Install|Change|Reinstall|Upgrade|Downgrade|Remove): (\d+) packages", line):
            count, self.asked = int(m[2]), True
            self.steps += count if m[1] in ("Install", "Remove") else 2 * count
            if m[1] == "Remove":
                self.removals = count
            else:
                self.total += count
                self.fresh += count if m[1] == "Install" else 0
        elif line == "  Remove:":
            self._part = "mamba"
        elif line == "REMOVING:":
            self._part = "REMOVED"
        elif line.startswith("Errors were encountered while processing"):
            self._part = "failed"
        elif m := re.match(r"The following (?:NEW )?packages will be (\w+)", line):  # apt and conda
            self._part = m[1] if m[1] in _CONDA else ""
            self.asked = self.asked or bool(self._part)
        elif self._part:
            self._list(line)
        elif m := re.match(r"Collecting ([\w.-]+)", line):  # pip
            self.now = t("looking for {name}", name=m[1])
        elif line.startswith("Installing collected packages:"):
            self.now, self.begun = t("installing"), True
        elif line.startswith("Successfully installed "):
            self.total = len(line.split()) - 2
        elif re.match(r" \+ \S+==\S", line):  # uv
            self.total, self.begun = self.total + 1, True
        elif m := re.match(r"(Downloading|Solving|Resolving|Preparing|Verifying|Executing)\b", line.strip()):
            self.now = {"Downloading": t("downloading"), "Solving": t("working out what fits together"),
                        "Resolving": t("working out what fits together")}.get(m[1], t("installing"))  # fmt: skip
            self.begun = self.begun or m[1] == "Executing"

    def _list(self, line: str) -> None:
        if self._part == "mamba":
            if m := re.match(r"\s+- (\S+)\s+\S", line):
                self.removed.append(m[1])
            elif re.match(r"  \w+:$", line):
                self._part = ""
        elif not line.startswith(" ") and line.strip():
            self._part = ""
            self._read(line)
        elif self._part == "failed":
            self.failed += [word.partition(":")[0] for word in line.split()]
        elif self._part == "REMOVED" and self.manager in ("conda", "mamba", "micromamba"):
            if words := line.split():  # name-version-build, or the name and more about it
                self.removed.append(words[0] if words[1:] else re.sub(r"-[^-]+-[^-]+$", "", words[0]))
        elif self._part == "REMOVED":
            self.removed += [word.rstrip("*") for word in line.split()]
        elif line.strip() and re.match(r"  \S", line) and re.search(r" --> |::", line):  # conda
            self.total += 1
            self.fresh += self._part == "INSTALLED"

    def question(self, idle: float, echo: bool, whole_lines: bool) -> Question | None:
        """Does it wait for an answer? idle: the seconds since it last said something. sudo reads the password without
        showing it, and in some setups key by key, to print stars. Later it switches both off to pass everything on to the
        program, so then only the text can tell."""
        text = _last(self.tail).strip()
        if not echo and idle >= 0 and (whole_lines or text and idle >= 0.3 and (_SECRET.search(text) or not any(self.lines))):
            return Question("secret", text)
        quiet = Question("quiet", self.last_line()) if idle > QUIET else None
        if not text or idle < 0.3:
            return quiet
        if re.search(r"\(Y/I/N/O/D/Z\) \[default=N\] \?$", text):
            return Question("file", text)
        if re.search(r"\(yes/no(/\[fingerprint\])?\)\? ?$", text) and any("authenticity of host" in x for x in self.lines[-8:]):
            return Question("host", text)
        if re.search(r"(\[y/n\]|\(\[?y\]?/\[?n\]?\)|\(yes/no\))\s*[?:]?$", text, re.I):
            return Question("yes", text)
        if idle > 3 and re.search(r"\?$|\[More\]$|press (enter|return|any key)", text, re.I):
            return Question("text", text)
        # Some programs end a line with a colon and then work for a while.
        return Question("text", text) if idle > 15 and text.endswith((":", ">")) and "nvironment" not in text else quiet

    def rejected(self) -> bool:
        """Was the last password wrong?"""
        return bool(re.search(r"try again", " ".join(self.lines[-2:]), re.I))

    def last_line(self) -> str:
        return next((x for x in (_last(self.tail).strip(), *(line.strip() for line in reversed(self.lines[-20:]))) if x), "")

    def last_words(self, count: int = 3) -> list[str]:
        """What it said at the end, which is mostly why it failed."""
        said = [line.strip() for line in [*self.lines, _last(self.tail)] if line.strip()]
        errors = [line for line in said if re.match(r"(E:|ERROR|error|Error|fatal|sudo:)", line)]
        return (errors or said)[-count:]


def _last(line: str) -> str:
    """What is left on the line after a program went back to its start and wrote over it."""
    kept = line.rstrip("\r").rsplit("\r", 1)[-1]
    while "\b" in kept:
        kept = re.sub(r"[^\b]\x08|^\x08+", "", kept)
    return kept
