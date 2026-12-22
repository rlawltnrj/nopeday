"""How to update what was found: the commands of whatever manages it, for reading and for `nopeday fix`."""

from __future__ import annotations

import functools
import os
import pwd
import re
import shlex
import shutil
from dataclasses import dataclass, replace
from pathlib import Path

from . import versions
from .lang import t, visible
from .packages import Copy
from .record import norm

KERNEL_FIX = "sudo apt update && sudo apt full-upgrade"


@dataclass(frozen=True)
class Update:
    """`run` holds the arguments as they are, so that nobody has to take a shown command apart again."""

    run: tuple[tuple[str, ...], ...] = ()  # one after the other; none: a person has to do it, as the first note says
    notes: tuple[str, ...] = ()
    folder: str = ""  # where they have to run
    needs: str = ""  # the versions that have the fix
    beside: bool = False  # the new version does not replace the old one

    def command(self) -> str:
        steps = [("cd", self.folder)] if self.folder else []
        return " && ".join(shlex.join(a) for a in (*steps, *self.run))

    def lines(self) -> list[str]:
        """The command, or else what to do. Then what there is to know about it."""
        return [*([self.command()] if self.run else []), *self.notes]

    def __str__(self) -> str:
        first, *notes = self.lines() or [""]
        return "\n".join([first, *([self.needs] if self.needs else []), *notes])


SYSTEM = {"apt": Update((("sudo", "apt", "update"), ("sudo", "apt", "upgrade"))),
          "apk": Update((("apk", "update"), ("apk", "upgrade")))}  # fmt: skip


def series(name: str, version: str) -> str:
    """The part of a version that an update keeps: 3.12 for Python, 24 for Node.js."""
    return ".".join(version.split(".")[: 1 if name == "node" else 2])


def _next(kept: str) -> str:
    first, _, last = kept.rpartition(".")
    return f"{first}{'.' if first else ''}{int(last) + 1}" if last.isdigit() else kept


def _at_least(name: str, version: str) -> str:
    return name + version if version.startswith(">") else f"{name}>={version}"


def image(name: str) -> Update:
    return Update((("docker", "pull", name),),
                  (t("(then recreate its containers; for an image you build yourself: docker build --pull)"),))  # fmt: skip


def how_to_update(items: list[tuple[Copy, str]]) -> Update:
    """
    The command of whatever manages these copies, which share one project or environment. Changing files behind
    a manager's back does not last.
    """
    root = items[0][0].root
    if not all(visible(x) for c, v in items for ch in (c.root, c.path, c.name, v) for x in ch):
        # Nobody should paste a name that was made to be more than a name.
        return Update(notes=(t("update it by hand: the name of its folder has characters that cannot be shown"),))
    update = _update(items)
    if update.run and update.run[0][0] != "sudo" and (name := other_owner(root)):
        return replace(update, notes=(*update.notes, t("(run it as the user {name}, who owns the folder)", name=name)))
    return update


def other_owner(folder: str, really: bool = False) -> str:
    """The user this folder belongs to, if that is somebody else. Under sudo, the person who typed it is not, or `really`."""
    try:
        owner = os.stat(folder).st_uid
        me = {os.geteuid()} | (set() if really else {int(os.environ.get("SUDO_UID") or -1)})
        return "" if owner in me else pwd.getpwuid(owner).pw_name
    except (OSError, ValueError):
        return ""
    except KeyError:
        return "?" if really else ""


def _update(items: list[tuple[Copy, str]]) -> Update:
    copy, target = items[0]
    root = copy.root
    wanted = {c.name.removeprefix("?:"): v for c, v in items}
    listed = ", ".join(f"{n} {v}" for n, v in list(wanted.items())[:4]) + (", ..." if len(wanted) > 4 else "")
    needs = t("(needs {packages} or later)", packages=listed)

    def run(*command: str, notes: tuple[str, ...] = (), folder: str = "") -> Update:
        return Update((command,), notes, folder, needs)

    def by_hand(text: str) -> Update:
        return Update((), (text,), "", needs)

    if found := re.search(r"/uv/tools/([^/]+)$", root):
        return run("uv", "tool", "upgrade", found[1])
    if found := re.search(r"/pipx/venvs/([^/]+)$", root):
        return run("pipx", "upgrade", found[1])
    if "/.cache/uv/" in root:
        return by_hand(t("a cached uvx environment: run the tool again as uvx <tool>@latest"))
    if copy.ecosystem == "runtime":
        kept = series(copy.name, target)
        if root == "/usr":
            return Update((("sudo", "apt", "update"), ("sudo", "apt", "install", "nodejs")), needs=needs)
        if "/.nvm/" in root:
            return _kept_beside(root, copy.name, copy.version or "", target, ("nvm", "install", kept), needs)
        if "/uv/python/" in root:
            return _kept_beside(root, copy.name, copy.version or "", target, ("uv", "python", "upgrade", kept), needs)
        if is_conda(root):  # within its series: "update" would go from Node.js 22 to the newest there is
            wants = [f"{'nodejs' if c.name == 'node' else c.name}>={v},<{_next(series(c.name, v))}" for c, v in items]
            return run(_conda(), "install", "-p", root, *wants)
        return by_hand(t("install a newer {name} from where this one came from", name=copy.name))
    if copy.ecosystem == "pypi" and (found := re.search(r"/uv/python/cpython-((\d+\.\d+)\.(\d+))[^/]*$", root)):
        # What a Python of uv brings along. The old Python stays, and this with it.
        return _kept_beside(
            root, "python", found[1], f"{found[2]}.{int(found[3]) + 1}", ("uv", "python", "upgrade", found[2]), needs
        )
    if copy.ecosystem == "wordpress":
        return _wordpress(root, wanted)
    if copy.ecosystem == "npm" and root.endswith("/lib"):
        tops = {c.path.removeprefix(f"{root}/node_modules/").split("/node_modules/")[0]: (c, v) for c, v in items}
        wants = [f"{top}@{v}" if top == c.name and len(items) == 1 else f"{top}@latest" for top, (c, v) in tops.items()]
        notes = (
            (t("(if npm refuses because Node.js is too old: update Node.js, which brings a newer npm)"),)
            if "npm" in tops
            else ()
        )
        return Update((("npm", "install", "-g", "--prefix", os.path.dirname(root), *wants),), notes)
    if copy.ecosystem == "pypi" and is_conda(root):
        return replace(_in_conda(root, items), needs=needs)
    if owner := re.search(r"^/(?:home/[^/]+|root)/(\.(?!venv\b|local$)[^/]+(?:/[^/]+)?)", root):
        return by_hand(t("update the program that owns {folder}", folder=f"~/{owner[1]}"))
    if copy.ecosystem == "maven":
        return by_hand(t("update the program that ships this file, or the dependency in its build"))
    if copy.ecosystem == "composer":
        return run("composer", "update", *wanted, "--with-dependencies", folder=root)
    if copy.ecosystem == "rubygems":
        return run("gem", "update", *wanted, notes=(t("or bundle update in the project"),))
    if copy.ecosystem == "pypi":
        command = _pip(copy, [_at_least(n, v) for n, v in wanted.items()])
        return run(*command) if command else by_hand(t("update the program that owns {folder}", folder=root))
    update = _node(copy, target, list(wanted))
    return replace(
        update, folder=root, needs="" if update.run[0][:2] == ("npm", "install") else needs
    )  # it is in there


def beside(root: str, name: str, needed: str) -> str:
    """The newest version that nvm or uv keeps beside this one, if it is in the needed series and new enough, or ""."""
    own = _KEPT.fullmatch(os.path.basename(root))
    if not own:
        return ""
    found = []
    try:
        for folder in Path(root).parent.iterdir():
            kept = _KEPT.fullmatch(folder.name)
            if kept and kept[1] == own[1] and kept[3] == own[3] and os.access(folder / "bin" / name, os.X_OK):
                found.append(kept[2])
        found = [v for v in found if series(name, v) == series(name, needed) and versions.cmp_semver(v, needed) >= 0]
        return max(found, key=functools.cmp_to_key(versions.cmp_semver), default="")
    except (OSError, ValueError):
        return ""


def _kept_beside(root: str, name: str, old: str, needed: str, command: tuple[str, ...], needs: str) -> Update:
    """nvm and uv put a new version beside the old one, which stays until somebody takes it away."""
    remove = f"nvm uninstall {old}" if command[0] == "nvm" else f"uv python uninstall {old}"
    if new := beside(root, name, needed):
        return Update((), (t("{new} is installed beside it. When nothing uses {old} any more: {command}", new=new, old=old,
                             command=remove),), "", needs, True)  # fmt: skip
    return Update((command,), (stays(old, remove),), "", needs, True)


def stays(old: str | None, command: str) -> str:
    return t(
        "(version {old} stays beside the new one. When nothing uses it any more: {command})",
        old=old,
        command=command,
    )


def _wordpress(root: str, wanted: dict[str, str]) -> Update:
    kinds: dict[str, list[str]] = {}
    for n in wanted:
        kinds.setdefault(n.partition("/")[0], []).append(n.partition("/")[2])
    commands = [("wp", k, "update", *v, f"--path={root}") if v[0] else ("wp", "core", "update", f"--path={root}")
                for k, v in kinds.items()]  # fmt: skip
    sure = [f"{n} {v}" for n, v in wanted.items() if not v.startswith(">")]
    last = [f"{n} {v[1:]}" for n, v in wanted.items() if v.startswith(">")]
    notes = [t("or in the WordPress dashboard under Updates")]
    needs = (
        t("(needs {packages} or later)", packages=", ".join(sure[:4]) + (", ..." if sure[4:] else "")) if sure else ""
    )
    if last:
        notes.append(t("(if there is nothing newer than {packages}, there is no fix yet: deactivate and delete it)",
                       packages=", ".join(last[:4]) + (", ..." if last[4:] else "")))  # fmt: skip
    return Update(tuple(commands), tuple(notes), needs=needs)


# --- Python --------------------------------------------------------------------------------------------

_ENV = re.compile(r".*/lib(?:64)?/python(\d+\.\d+)t?/(?:site|dist)-packages")


def _pip(copy: Copy, wants: list[str]) -> list[str]:
    """The pip of the environment itself. [] when the folder is not one, such as copies inside another package."""
    root = copy.root
    if not (inside := _ENV.match(copy.path)):
        return []
    python = os.path.join(root, "bin", "python")
    if os.path.exists(os.path.join(root, "pyvenv.cfg")):
        if os.path.isdir(os.path.join(inside[0], "pip")):
            return [python, "-m", "pip", "install", *wants]
        return ["uv", "pip", "install", "--python", python, *wants]  # uv makes environments without pip
    version = inside[1]
    managed = os.path.exists(f"/usr/lib/python{version}/EXTERNALLY-MANAGED")
    if os.path.exists(f"{python}{version}"):  # a Python of its own, for example in /usr/local
        return [*([] if os.access(root, os.W_OK) else ["sudo"]), python + version, "-m", "pip", "install", *wants]
    if not os.path.exists(f"/usr/bin/python{version}"):
        return []
    # Installed with the system's pip beside the system's own packages, so it is updated the same way.
    allow = ["--break-system-packages"] if managed else []
    if root.endswith("/.local"):
        return [f"/usr/bin/python{version}", "-m", "pip", "install", "--user", *allow, *wants]
    return ["sudo", f"/usr/bin/python{version}", "-m", "pip", "install", *allow, *wants] if root == "/usr/local" else []


def is_conda(root: str) -> bool:
    return os.path.isdir(os.path.join(root, "conda-meta"))


def _conda() -> str:
    """conda, unless this computer only has one of its relatives."""
    return next((n for n in ("conda", "mamba", "micromamba") if find_conda(n)), "conda")


_KEPT = re.compile(r"(v|cpython-)(\d+\.\d+\.\d+)(|[+-].*)")


def nvm_folder() -> str:
    return os.environ.get("NVM_DIR") or str(Path.home() / ".nvm")


def _conda_places() -> list[str]:
    """The environments that conda itself has noted for this user, and its own folder."""
    places = [os.path.dirname(os.path.dirname(os.environ[k])) for k in ("CONDA_EXE", "MAMBA_EXE") if os.environ.get(k)]
    places = [p for p in places if is_conda(p)]  # micromamba can be anywhere, such as in ~/bin
    places += [os.environ[k] for k in ("MAMBA_ROOT_PREFIX",) if os.environ.get(k)]
    try:
        places += (Path.home() / ".conda/environments.txt").read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError):
        pass
    return [os.path.realpath(p.strip()) for p in places if p.strip().startswith("/")]


def known_to_conda(root: str) -> bool:
    real = os.path.realpath(root)
    return any(real == p or os.path.dirname(real) == f"{p}/envs" for p in _conda_places())


def find_conda(name: str) -> str | None:
    """In a terminal, conda is mostly a function of the shell; this is the program behind it. Never one out of a folder
    that was only found on the disk."""
    known = os.environ.get({"conda": "CONDA_EXE", "micromamba": "MAMBA_EXE"}.get(name, ""), "")
    places = [known if os.path.basename(known) == name else "", *(f"{p}/bin/{name}" for p in _conda_places())]
    return next((p for p in places if p and os.access(p, os.X_OK)), None) or shutil.which(name)


@functools.cache
def _conda_names(root: str) -> dict[tuple[str, str], str]:
    """
    (Python package, version) -> the conda package that put it there. conda has names of its own, such as brotli-python
    for brotli, refuses names it does not know, and does not touch what pip put beside its packages.
    """
    out = {}
    for file in sorted(Path(root, "conda-meta").glob("*.json")):
        try:
            text = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for name, version in re.findall(r"-packages/([^/\"]+?)-([^-/\"]+)(?:-py[\d.]+)?\.(?:dist|egg)-info", text):
            out[norm("pypi", name), version] = file.name.rsplit("-", 2)[0]
    return out


def _in_conda(root: str, items: list[tuple[Copy, str]]) -> Update:
    theirs = _conda_names(root)
    names, others = [], {}
    for copy, target in items:
        if found := theirs.get((copy.name, copy.version or "")):
            names.append(found)
        else:
            others[copy.name] = _at_least(copy.name, target)
    commands = []
    if names:
        commands.append((_conda(), "update", "-p", root, *dict.fromkeys(names)))
    if others:
        commands.append((os.path.join(root, "bin", "python"), "-m", "pip", "install", *others.values()))
    return Update(tuple(commands))


# --- Node.js -------------------------------------------------------------------------------------------


def _node(copy: Copy, target: str, names: list[str]) -> Update:
    """The command of the manager that made this node_modules folder; another one would build it anew."""

    def there(*files: str) -> bool:
        return any(os.path.exists(os.path.join(copy.root, f)) for f in files)

    if there("pnpm-lock.yaml", "node_modules/.pnpm", "node_modules/.modules.yaml"):
        return Update((("pnpm", "audit", "--fix"), ("pnpm", "install")))
    if there("bun.lock", "bun.lockb"):
        return Update((("bun", "update", *names),))
    if there(".yarnrc.yml", "node_modules/.yarn-state.yml"):
        return Update((("yarn", "up", "-R", *names),))
    if there("yarn.lock", "node_modules/.yarn-integrity"):
        return Update((("yarn", "upgrade", *names),))
    if len(names) > 1:
        return Update((("npm", "audit", "fix"),))
    if copy.path.count("/node_modules/") > 1:
        return Update((("npm", "ls", *names),), (t("then update what brings it in"),))
    folder = copy.path.split("/node_modules/", 1)[1]
    return Update(
        (("npm", "install", f"{folder}@{target}" if folder == copy.name else f"{folder}@npm:{copy.name}@{target}"),)
    )
