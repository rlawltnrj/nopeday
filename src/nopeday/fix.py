"""
`nopeday fix`: the only part that changes anything. It runs an update after a yes, typed at a terminal for that command.

Only commands of the managers that installed the thing, and only in the shapes below. Whatever changes a project (npm,
composer, pip in its environment), a website or a container is shown, because somebody has to see whether it still works.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

from . import updates
from .lang import t
from .plan import Step
from .updates import Update

NAME = r"[A-Za-z0-9_][\w.+-]*"  # never starts with "-": it would be read as an option
VERSION = r"\d[\w.!+-]*"
FOLDER = r"/[^\0]*"
KNOWN = [
    ("sudo", "apt", "update"),
    ("sudo", "apt", "upgrade"),
    ("sudo", "apt", "install", "nodejs"),
    ("apk", "update"),
    ("apk", "upgrade"),
    ("nvm", "install", VERSION),
    ("uv", "python", "upgrade", VERSION),
    ("uv", "tool", "upgrade", NAME),
    ("pipx", "upgrade", NAME),
    ("conda|mamba|micromamba", "update", "-p", FOLDER, NAME, "..."),
    (FOLDER + "/bin/python", "-m", "pip", "install", f"{NAME}>={VERSION}", "..."),  # only where conda is
    ("npm", "install", "-g", "--prefix", FOLDER, f"npm@(?:latest|{VERSION})"),
]
YES = {"y", "yes", "ㅛ", "예", "네", "はい", "是", "s", "si", "sí", "sim", "o", "oui", "j", "ja"}


def _fits(command: tuple[str, ...], shape: tuple[str, ...]) -> bool:
    if shape[-1] == "...":
        shape = shape[:-1] + (shape[-2],) * (len(command) - len(shape) + 1)
    return len(command) == len(shape) and all(re.fullmatch(p, a) for p, a in zip(shape, command, strict=True))


def can_run(update: Update, root: str) -> bool:
    if not update.run or update.folder:
        return False
    if root and update.run[0][0] != "sudo" and updates.other_owner(root, really=True):
        return False
    if update.run[-1][1:3] == ("-m", "pip") and not updates.is_conda(root):
        return False
    return all(any(_fits(command, shape) for shape in KNOWN) for command in update.run)


def run(command: tuple[str, ...], root: str) -> int | None:
    """Never through a shell, so that no name can become a command. None: the program is not there."""
    argv, env = list(command), dict(os.environ)
    if argv[0] == "sudo" and os.geteuid() == 0:
        del argv[0]
    elif argv[0] == "nvm":  # a function of the shell; the values are arguments, not text of the script
        env["NVM_DIR"] = root[: root.index("/.nvm/") + 5]
        argv = ["bash", "-c", '. "$NVM_DIR/nvm.sh" && nvm install "$1"', "nvm", argv[2]]
    elif argv[0] == "npm":  # the one that belongs to this Node.js; it starts the first "node" of the PATH
        env["PATH"] = os.pathsep.join([os.path.join(argv[4], "bin"), env.get("PATH", os.defpath)])
        argv[0] = shutil.which("npm", path=env["PATH"]) or "npm"
    elif argv[0] in ("conda", "mamba", "micromamba"):
        argv[0] = updates.find_conda(argv[0], root) or argv[0]
    try:
        return subprocess.run(argv, env=env, check=False).returncode
    except OSError:
        return None


def ask(question: str) -> bool | None:
    """None: stop asking. Nothing but a clear yes is a yes."""
    try:
        answer = input(question).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return None if answer in ("q", "ㅂ") else answer in YES


def at_terminal() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def offered(steps: list[Step]) -> tuple[list[Step], list[Step]]:
    """(those that can be run from here, those a person has to do). A command that fixes several places comes once."""
    ready: dict[tuple, Step] = {}
    by_hand = []
    for s in steps:
        if can_run(s.update, s.root):
            ready.setdefault(s.update.run, s)
        else:
            by_hand.append(s)
    return list(ready.values()), by_hand


def result(before: Step, ended: bool, now: list[Step]) -> str:
    """After another look: is this place done?"""
    after = next((s for s in now if s.key == before.key), None)
    if after is None:
        return t("done: nothing known is left there")
    if ended and before.update.beside:
        return " ".join([t("the new version is installed"), *before.update.notes])
    left = len(after.counted)
    if left < len(before.counted):
        return t("better: {before} known vulnerabilities before, {after} now", before=len(before.counted), after=left)
    return t("unchanged: {count} known vulnerabilities", count=left)
