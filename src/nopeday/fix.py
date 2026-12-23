"""
`nopeday fix`: the only part that changes anything. It runs an update after a yes, typed at a terminal for that command.

Only commands of the managers that installed the thing, only in the shapes below, and only for places that the user has set
up. A folder that was merely downloaded can look like a Node.js or a conda environment and bring programs of its own.
Whatever changes a project (npm, composer, pip in its environment), a website or a container is shown, because somebody
has to see whether it still works.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import termios
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import remote, updates
from .lang import t, visible
from .plan import SYSTEM, Step
from .record import norm
from .scan import Hit, Scan, state_file
from .updates import Update

NAME, VERSION = updates.NAME, updates.VERSION
FOLDER = r"/[^\0]*"
KNOWN = [
    ("sudo", "apt", "update"),
    ("sudo", "apt", "upgrade"),
    ("sudo", "apt", "install", "nodejs"),
    ("apk", "update"),
    ("apk", "upgrade"),
    ("nvm", "install", VERSION),
    ("nvm", "install", VERSION, f"--reinstall-packages-from={VERSION}"),
    ("nvm", "alias", "default", r"\d+(?:\.\d+\.\d+)?"),
    ("uv", "python", "upgrade", VERSION),
    ("uv", "tool", "upgrade", NAME),
    ("pipx", "upgrade", NAME),
    ("conda|mamba|micromamba", "update", "-p", FOLDER, NAME, "..."),
    ("conda|mamba|micromamba", "install", "-p", FOLDER, f"(?:nodejs|python|php)>={VERSION},<{VERSION}", "..."),
    (FOLDER + "/bin/python", "-m", "pip", "install", f"{NAME}>={VERSION}", "..."),  # only where conda is
    ("npm", "install", "-g", "--prefix", FOLDER, f"npm@(?:latest|{VERSION})"),
]
PATIENCE = 60  # seconds for the check of an environment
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
    if not update.run or update.folder or remote.now():  # on a server nothing is changed from here
        return False
    if root and update.run[0][0] != "sudo" and updates.other_owner(root, really=True):
        return False
    if not all(visible(c) for command in update.run for part in command for c in part):
        return False  # it could not be shown as it is, so nobody could say yes to it
    return all(any(_fits(c, shape) for shape in KNOWN) and _yours(c, root) for c in update.run)


def refused() -> str:
    """Why nothing can be run from here at all, or ""."""
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "0") != "0":
        return t("Start this without sudo: commands that need it ask for it themselves, and the others would leave files in your "
                 "folders that belong to root.")  # fmt: skip
    return ""


def prepare(command: tuple[str, ...]) -> tuple[list[str], dict[str, str]]:
    """What is really started. Never through a shell, so that no name can become a command."""
    if remote.now():
        raise RuntimeError("this is about a server")
    argv, env = list(command), dict(os.environ)
    if argv[0] == "sudo" and os.geteuid() == 0:
        del argv[0]
    elif argv[0] == "nvm":  # a function of the shell; the values are arguments, not text of the script
        env["NVM_DIR"] = updates.nvm_folder()
        argv = ["bash", "-c", '. "$NVM_DIR/nvm.sh" --no-use && nvm "$@"', *argv]
    elif argv[0] == "npm":  # the one that belongs to this Node.js; it starts the first "node" of the PATH
        env["PATH"] = os.pathsep.join([os.path.join(argv[4], "bin"), env.get("PATH", os.defpath)])
        argv[0] = shutil.which("npm", path=env["PATH"]) or "npm"
    elif argv[0] in ("conda", "mamba", "micromamba"):
        argv[0] = updates.find_conda(argv[0]) or argv[0]
    return argv, env


def run(command: tuple[str, ...], root: str) -> int | None:
    """None: the program is not there."""
    argv, env = prepare(command)
    try:
        return subprocess.run(argv, env=env, check=False, cwd="/").returncode  # the current folder may hold a "pip.py"
    except OSError:
        return None


# --- what was updated from here ----------------------------------------------------------------------


def diary() -> Path:
    return state_file().with_name("updates.jsonl")


def remember(command: tuple[tuple[str, ...], ...] | list[tuple[str, ...]], what: str, good: bool) -> None:
    """One line for each update that was run, so that somebody can see later what was changed and when."""
    entry = {"when": time.strftime("%Y-%m-%d %H:%M"), "what": what, "good": good, "commands": [shlex.join(c) for c in command]}
    with contextlib.suppress(OSError):
        diary().parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(os.open(diary(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def remembered(limit: int = 200) -> list[dict[str, Any]]:
    """The newest first."""
    out = []
    with contextlib.suppress(OSError, UnicodeDecodeError):
        for row in reversed(diary().read_text(encoding="utf-8").splitlines()[-limit:]):
            try:
                d = json.loads(row)
                out.append({"when": str(d["when"]), "what": str(d["what"]), "good": bool(d["good"]), "commands": [str(c) for c in d["commands"]]})
            except (ValueError, KeyError, TypeError):
                continue
    return out


# --- does the environment still fit together? --------------------------------------------------------


@dataclass
class Health:
    """What does not fit together in an environment of conda: packages that miss others, and packages recorded twice."""

    broken: dict[str, str] = field(default_factory=dict)  # what pip says about it -> the package
    missing: dict[str, str] = field(default_factory=dict)  # the same line -> what it needs and is not there
    twice: dict[str, list[str]] = field(default_factory=dict)
    dead: bool = False  # its Python or pip does not start
    late: bool = False  # pip took too long, so only `twice` is known

    def since(self, before: Health) -> Health:
        """Only what is new."""
        broken = {} if before.dead or before.late else {k: v for k, v in self.broken.items() if k not in before.broken}
        return Health(broken, {k: v for k, v in self.missing.items() if k in broken},
                      {k: v for k, v in self.twice.items() if before.twice.get(k) != v}, self.dead and not before.dead)  # fmt: skip

    def __bool__(self) -> bool:
        return bool(self.broken or self.twice or self.dead)


def twice(root: str) -> dict[str, list[str]]:
    """conda and pip do not know of each other: one can put its version of a package over the other's. Then two versions are
    recorded, the files are a mixture, and what uses the package may not start."""
    found: dict[str, set[str]] = {}
    for folder in Path(root).glob("lib/python3*/site-packages/*.dist-info"):
        name, _, version = folder.name.removesuffix(".dist-info").rpartition("-")
        found.setdefault(norm("pypi", name), set()).add(version)
    return {k: sorted(v) for k, v in found.items() if len(v) > 1}


def check(step: Step) -> tuple[str, ...]:
    """The command that looks before and after an update whether an environment of conda fits together. It changes nothing, but it
    starts a program of that environment, so it is shown before the yes. (): there is none."""
    root = step.root
    if step.key[0] not in ("pypi", "runtime") or remote.now() or not updates.is_conda(root) or not can_run(step.update, root):
        return ()
    return os.path.join(root, "bin", "python"), "-m", "pip", "check"


def health(step: Step) -> Health | None:
    """None: there is no `check` for it."""
    root = step.root
    if not (command := check(step)):
        return None
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=PATIENCE, check=False, cwd="/",
                              stdin=subprocess.DEVNULL)  # fmt: skip
    except subprocess.SubprocessError:
        return Health(twice=twice(root), late=True)
    except OSError:
        return Health(twice=twice(root), dead=True)
    # pip ends with 1 if something does not fit, and so does a Python that cannot start.
    out = Health(twice=twice(root), dead=done.returncode not in (0, 1) or bool(done.returncode) and not done.stdout.strip())
    for line in done.stdout.splitlines():
        if m := re.match(r"(\S+) \S+ (?:requires (\S+), which is not installed|has requirement .+, but you have )", line):
            out.broken[line] = m[1]
            if m[2]:
                out.missing[line] = m[2]
    return out


def repair(root: str, worse: Health) -> str:
    """The command that brings back what an update took away. For reading: it is up to the user."""
    names = [n for n in dict.fromkeys(worse.missing.values()) if re.fullmatch(NAME, n)]
    return shlex.join([os.path.join(root, "bin", "python"), "-m", "pip", "install", *names]) if names else ""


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


def result(before: Step, now: list[Step], complete: bool, hits: list[Hit]) -> str:
    """After another look: is this place done? `hits` are all that it found, also what is no step."""
    after = next((s for s in now if s.key == before.key), None)
    if after is None:
        kinds = ("system", "kernel") if before.key == SYSTEM else before.key[:1]
        npm = f"{before.root}/lib/node_modules/npm/"  # it comes with Node.js, so it is counted there
        left = {h.ids[0] for h in hits if not h.finding.image and (h.finding.kind in kinds and h.finding.root == before.root
                                                                   or before.key[0] == "runtime" and h.finding.where.startswith(npm))}  # fmt: skip
        if left:
            return t("nothing more to update there; {count} known vulnerabilities have no fix yet, or it is not clear whether they matter", count=len(left))
        return (
            t("done: nothing known is left there")
            if complete
            else t("not listed any more, but the second look was not complete")
        )
    if before.update.beside:
        waits = after.update.run
        if waits and all(c[:2] == ("nvm", "alias") for c in waits):  # it is there, but new terminals do not use it yet
            return t("the new version is installed. One more step is left, so that new terminals use it: {command}", command=after.update.command())
        if waits:  # it would still have to be installed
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
