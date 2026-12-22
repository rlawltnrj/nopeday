"""
`nopeday fix`: the only part that changes anything. It runs an update after a yes, typed at a terminal for that command.

Only commands of the managers that installed the thing, only in the shapes below, and only for places that the user has set
up. A folder that was merely downloaded can look like a Node.js or a conda environment and bring programs of its own.
Whatever changes a project (npm, composer, pip in its environment), a website or a container is shown, because somebody
has to see whether it still works.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import termios
from pathlib import Path

from . import updates
from .lang import t
from .plan import Step
from .scan import Scan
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
    ("conda|mamba|micromamba", "install", "-p", FOLDER, f"(?:nodejs|python|php)>={VERSION},<{VERSION}", "..."),
    (FOLDER + "/bin/python", "-m", "pip", "install", f"{NAME}>={VERSION}", "..."),  # only where conda is
    ("npm", "install", "-g", "--prefix", FOLDER, f"npm@(?:latest|{VERSION})"),
]
# No other single letter: "s" may mean "stop".
YES = {*"y yes ㅛ 예 네 はい 是 si sí sim oui ja".split()}


def _fits(command: tuple[str, ...], shape: tuple[str, ...]) -> bool:
    if shape[-1] == "...":
        shape = shape[:-1] + (shape[-2],) * (len(command) - len(shape) + 1)
    return len(command) == len(shape) and all(re.fullmatch(p, a) for p, a in zip(shape, command, strict=True))


def _inside(folder: str, places: list[str]) -> bool:
    real = os.path.realpath(folder)
    return any(real.startswith(os.path.realpath(p) + "/") for p in places)


def _yours(command: tuple[str, ...], root: str) -> bool:
    """Is this the place that the program itself looks after for this user?"""
    home, env = str(Path.home()), os.environ
    data = env.get("XDG_DATA_HOME") or f"{home}/.local/share"
    program = command[0]
    if program == "sudo":
        return True
    if program == "apk":
        return os.geteuid() == 0
    if program == "npm":  # the folder whose npm would be started; "lib" in it can be a link to somewhere else
        return _inside(command[4], [updates.nvm_folder()]) and os.path.dirname(root) == command[4]
    if program == "nvm":
        places = [updates.nvm_folder()]
    elif command[:2] == ("uv", "tool"):
        places = [env.get("UV_TOOL_DIR") or f"{data}/uv/tools"]
    elif command[:2] == ("uv", "python"):
        places = [env.get("UV_PYTHON_INSTALL_DIR") or f"{data}/uv/python"]
    elif program == "pipx":
        places = [
            f"{p}/venvs"
            for p in ([env["PIPX_HOME"]] if env.get("PIPX_HOME") else [f"{data}/pipx", f"{home}/.local/pipx"])
        ]
    else:  # conda and its relatives, or the pip of one of their environments
        named = command[3] if "-p" in command else os.path.dirname(os.path.dirname(program))
        return named == root and updates.is_conda(root) and updates.known_to_conda(root)
    return _inside(root, places)


def can_run(update: Update, root: str) -> bool:
    if not update.run or update.folder:
        return False
    if root and update.run[0][0] != "sudo" and updates.other_owner(root, really=True):
        return False
    return all(any(_fits(c, shape) for shape in KNOWN) and _yours(c, root) for c in update.run)


def run(command: tuple[str, ...], root: str) -> int | None:
    """Never through a shell, so that no name can become a command. None: the program is not there."""
    argv, env = list(command), dict(os.environ)
    if argv[0] == "sudo" and os.geteuid() == 0:
        del argv[0]
    elif argv[0] == "nvm":  # a function of the shell; the values are arguments, not text of the script
        env["NVM_DIR"] = updates.nvm_folder()
        argv = ["bash", "-c", '. "$NVM_DIR/nvm.sh" && nvm install "$1"', "nvm", argv[2]]
    elif argv[0] == "npm":  # the one that belongs to this Node.js; it starts the first "node" of the PATH
        env["PATH"] = os.pathsep.join([os.path.join(argv[4], "bin"), env.get("PATH", os.defpath)])
        argv[0] = shutil.which("npm", path=env["PATH"]) or "npm"
    elif argv[0] in ("conda", "mamba", "micromamba"):
        argv[0] = updates.find_conda(argv[0]) or argv[0]
    try:
        return subprocess.run(argv, env=env, check=False, cwd="/").returncode  # the current folder may hold a "pip.py"
    except OSError:
        return None


def forget_typed() -> bool:
    """What was typed before the question was there is no answer to it."""
    try:
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
        return True
    except (termios.error, OSError, ValueError):
        return False


def ask(question: str) -> bool | None:
    """None: stop asking. Nothing but a clear yes is a yes."""
    if not forget_typed():
        return None
    try:
        answer = input(question).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return None if answer in ("q", "ㅂ") else answer in YES


def at_terminal() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def offered(steps: list[Step]) -> tuple[list[list[Step]], list[Step]]:
    """(those that can be run from here, together if one command is for several; those a person has to do)"""
    ready: dict[tuple, list[Step]] = {}
    by_hand = []
    for s in steps:
        if can_run(s.update, s.root):
            ready.setdefault(s.update.run, []).append(s)
        else:
            by_hand.append(s)
    return list(ready.values()), by_hand


def unseen(before: Scan, now: Scan) -> list[str]:
    """What only the second look could not see: then a place that is not listed any more proves nothing. A gap that was
    there all along did not keep the first look from finding the place."""
    known = {*before.gaps, *before.lasting} if now.searched and now.blind <= before.blind else set()
    return [g for g in (*now.gaps, *now.lasting) if g not in known]


def result(before: Step, now: list[Step], complete: bool) -> str:
    """After another look: is this place done?"""
    after = next((s for s in now if s.key == before.key), None)
    if after is None:
        return (
            t("done: nothing known is left there")
            if complete
            else t("not listed any more, but the second look was not complete")
        )
    if before.update.beside:
        if after.update.run:  # it would still have to be installed
            hint = (
                t("(an older uv does not know the newest releases of Python: update uv first)")
                if before.update.run[0][0] == "uv"
                else ""
            )
            return " ".join(filter(None, [t("no version that is new enough was installed"), hint]))
        return " ".join(after.update.notes)
    left = len(after.counted)
    if left < len(before.counted):
        return t("better: {before} known vulnerabilities before, {after} now", before=len(before.counted), after=left)
    return t("unchanged: {count} known vulnerabilities", count=left)
