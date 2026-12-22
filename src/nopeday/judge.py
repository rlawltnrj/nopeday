"""Turns a record and the machine into findings and one verdict. No network and no AI in here."""

from __future__ import annotations

import dataclasses
import datetime as dt
import functools
import os
import pwd
import re
import shlex
import shutil
from collections.abc import Collection
from dataclasses import dataclass, field

from . import fresh, machine, trackers
from .lang import t, visible
from .machine import Installed, Inventory, Process, is_local
from .packages import Copy
from .record import ON_DISK, Component, Record
from .ubuntu import Status, Tracker, from_page
from .versions import BadVersion, Constraint, highest, kernel_status, lowest, satisfies

ACT, RESTART, PRESENT, UNKNOWN, FIXED, ABSENT = "act", "restart", "present", "unknown", "fixed", "absent"
ORDER = [ACT, RESTART, PRESENT, UNKNOWN, FIXED, ABSENT]


@dataclass
class Finding:
    what: str
    where: str
    version: str
    state: str  # vulnerable, stale, fixed, unknown
    running: bool | None = None  # None: could not tell
    network: bool | None = None  # listens beyond this machine
    why: str = ""
    fix: str = ""
    pids: list[int] = field(default_factory=list)
    kind: str = ""  # an ecosystem, "system", "kernel"
    target: str = ""  # the version the fix leads to
    sure: bool = True  # False: a program of the same project or environment runs, which may not use this package
    pro: bool = False  # the fix needs Ubuntu Pro
    image: str = ""  # the container image it is in
    root: str = ""  # the project or environment a language package belongs to

    @property
    def verdict(self) -> str:
        if self.state in ("unknown", "fixed"):
            return self.state
        if self.state == "stale":
            return RESTART
        return ACT if self.running else PRESENT


@dataclass
class Machine:
    """What is installed and running, read once."""

    inventory: Inventory
    procs: list[Process]
    packages: dict[str, list[Installed]] | None
    system: tuple[str, str] | None  # ("ubuntu", "noble")
    kernel: str
    tracker: Tracker | None = None
    errors: list[str] = field(default_factory=list)
    upgrades: dict[str, list[tuple[float, str, str]]] = field(default_factory=dict)
    image: str = ""  # set when this is a container image and not the machine itself
    in_use: bool = False  # a container of this image is running
    exposed: bool = False  # and it publishes a port to the network
    known_users: dict[tuple[str, str], tuple[bool | None, list[Process]]] = field(default_factory=dict)

    @property
    def scheme(self) -> str:
        return self.tracker.scheme if self.tracker else "dpkg"

    def add_nodesource(self) -> None:
        """
        Node.js from NodeSource is a system package that no distribution answers for. It is judged like one from
        nodejs.org.
        """
        for entry in (self.packages or {}).get("nodejs", []):
            if "nodesource" in entry.version and not self.nodesource():
                self.inventory.add(Copy("runtime", "node", "/usr", "/usr", entry.version.split("-")[0]))

    def nodesource(self, entry: Installed | None = None) -> bool:
        """Is there one, and is it this package?"""
        return (entry is None or "nodesource" in entry.version) and any(
            c.root == "/usr" for c in self.inventory.copies.get(("runtime", "node"), [])
        )

    def users_of(self, copy: Copy) -> tuple[bool | None, list[Process]]:
        key = (copy.name if copy.ecosystem == "runtime" else copy.ecosystem, copy.root)
        if key not in self.known_users:
            self.known_users[key] = users_of(copy, self.procs, self.inventory.web)
        return self.known_users[key]


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)  # what could not be checked and might matter
    scope: list[str] = field(default_factory=list)  # what was looked at

    @property
    def verdict(self) -> str:
        found = {f.verdict for f in self.findings} | ({UNKNOWN} if self.gaps else set())
        return next((v for v in ORDER if v in found), ABSENT)


# --- is it in use? -----------------------------------------------------------------------------------

_PHP = r"(?:php|apache2|httpd|lsphp|litespeed|frankenphp)"
RUNTIMES = {
    "npm": r"(?:node|nodejs|bun|deno|npm|npx|next|vite)(?![a-z_])",  # not node_exporter
    "pypi": r"(?:python|pypy)",
    "composer": _PHP,
    "wordpress": _PHP,
    "maven": r"(?:java|jsvc)",
    "node": r"node(?:js)?(?![a-z_])",
    "python": r"(?:python|pypy)",
    "php": r"(?:ls)?php",
    "rubygems": r"(?:ruby|puma|unicorn|passenger|rails|bundle)",
}
KERNEL_FIX = "sudo apt update && sudo apt full-upgrade"


def _network(procs: list[Process]) -> bool | None:
    if any(not is_local(a) for p in procs for a, _ in p.ports):
        return True
    return None if not procs or any(p.exe is None for p in procs) else False


def _under(path: str | None, root: str) -> bool:
    return bool(path) and (path == root or str(path).startswith(root.rstrip("/") + "/"))


@functools.lru_cache(100_000)
def _real(path: str) -> str:
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return path


def users_of(copy: Copy, procs: list[Process], web: Collection[str] = ()) -> tuple[bool | None, list[Process]]:
    """
    Processes that run from the project or environment a copy belongs to. A folder can have two names, and a command
    line may use the one while the kernel reports the other. web: folders that web roots link to.
    """
    hits, unsure = [], False
    kind, root = RUNTIMES[copy.name if copy.ecosystem == "runtime" else copy.ecosystem], copy.root
    roots = {root, _real(root)}

    def within(path: str | None) -> bool:
        return any(_under(path, r) for r in roots)

    shared = root.endswith("/.local") or root in ("/usr/local", "/usr", "/") or copy.ecosystem == "rubygems"
    shared &= copy.ecosystem != "runtime"
    served = copy.ecosystem in ("composer", "wordpress") and (
        any(_under(r, w) for r in roots for w in machine.WEB_ROOTS)
        or any(_under(r, w) or _under(w, r) for r in roots for w in web)
    )
    for p in procs:
        named = any(re.match(kind, os.path.basename(n)) for n in (p.args[0], p.exe or "", p.name))
        paths = p.paths()
        program = [paths[0], _real(paths[0])] if paths[0].startswith("/") else paths[:1]
        paths += [_real(a) for a in paths if a.startswith("/")]
        inside = any(within(a) for a in paths)
        if shared:
            unsure |= named  # any interpreter may load from a shared folder
        elif copy.ecosystem == "runtime":
            embedded = any(within(x) and f"/lib{copy.name}" in x for x in p.libraries or ())  # as in uwsgi
            if named and within(p.exe) or embedded:
                hits.append(p)
            unsure |= named and p.exe is None
        elif copy.ecosystem == "pypi":
            if (inside and (named or any(within(a) for a in program))) or within(p.exe) or within(p.venv):
                hits.append(p)
            elif (
                named
                and p.cwd is None
                and not p.args[0].startswith("/")
                or p.name == "uwsgi"
                or "mod_wsgi" in str(p.libraries)
            ):
                unsure = True  # which environment it uses cannot be seen from here
        elif named:
            archive = copy.ecosystem == "maven" and any(
                r.rstrip("/") + "/" in a for r in roots for a in (*p.args, *paths)
            )
            if inside or archive or served or within(p.cwd):
                hits.append(p)
            elif p.cwd is None or copy.ecosystem in ("composer", "wordpress"):
                unsure = True
    return (True if hits else None if unsure else False), hits


def _named(copy: Copy, p: Process) -> bool:
    """The command line itself points at the package: node_modules/.bin/vite, python -m name, java -jar x.jar."""
    for path in {copy.path, _real(copy.path)}:
        link = os.path.join(os.path.dirname(path), ".bin", copy.name)
        if any(a.startswith(path + "/") or a in (link, path) for a in p.args[:6]):
            return True
    module = copy.name.replace("-", "_")
    pairs = zip(p.args, p.args[1:], strict=False)
    return copy.ecosystem == "pypi" and any(x == "-m" and y.split(".")[0] == module for x, y in pairs)


# --- how to update it --------------------------------------------------------------------------------


def _target(copy: Copy, component: Component) -> str:
    """The first version outside of all ranges. The end of one range can lie inside another one."""
    version, target = copy.version or "", ""

    def inside(constraints: list[Constraint]) -> bool:
        try:
            return satisfies(copy.ecosystem, version, constraints)
        except BadVersion:
            return False

    try:
        for _ in component.ranges:
            fixes = [v for constraints in component.ranges if inside(constraints) for op, v in constraints if op == "<"]
            if not fixes:
                break
            version = target = lowest(copy.ecosystem, fixes) or ""
        if not target and copy.ecosystem == "wordpress":
            # Its records name the last bad version, sometimes one range for each, and mostly there is a later one.
            bad = [v for constraints in component.ranges for op, v in constraints if op == "<="]
            return f">{highest(copy.ecosystem, bad)}" if bad else ""
    except BadVersion:
        pass
    if target in component.exact or any(constraints and inside(constraints) for constraints in component.ranges):
        return ""  # the end of one range lies in another that has no end; "every version" only means no end was named
    return target


def shown(target: str) -> str:
    return t("newer than {version}", version=target[1:]) if target.startswith(">") else target


def series(name: str, version: str) -> str:
    """The part of a version that an update keeps: 3.12 for Python, 24 for Node.js."""
    return ".".join(version.split(".")[: 1 if name == "node" else 2])


_ENV = re.compile(r".*/lib(?:64)?/python(\d+\.\d+)t?/(?:site|dist)-packages")


_COMMAND = re.compile(r"/|(?:cd|conda|gem|npm|nvm|pipx|uv|wp) ")  # one that acts for the user who runs it


def how_to_update(items: list[tuple[Copy, str]]) -> str:
    """
    The command of whatever manages these copies, which share one project or environment. Changing files behind
    a manager's back does not last.
    """
    root = items[0][0].root
    if not all(visible(x) for c, v in items for ch in (c.root, c.path, c.name, v) for x in ch):
        # Nobody should paste a name that was made to be more than a name.
        return t("update it by hand: the name of its folder has characters that cannot be shown")
    command = _command(items)
    try:
        owner = os.stat(root).st_uid
        name = pwd.getpwuid(owner).pw_name
    except (OSError, KeyError):
        return command
    if owner in (os.geteuid(), int(os.environ.get("SUDO_UID") or -1)) or not _COMMAND.match(command):
        return command
    return command + "\n" + t("(run it as the user {name}, who owns the folder)", name=name)


def _command(items: list[tuple[Copy, str]]) -> str:
    copy, target = items[0]
    root, quote = copy.root, shlex.quote
    wanted = {c.name.removeprefix("?:"): v for c, v in items}
    listed = ", ".join(f"{n} {v}" for n, v in list(wanted.items())[:4]) + (", ..." if len(wanted) > 4 else "")
    needs = "\n" + t("(needs {packages} or later)", packages=listed)  # on its own line: a command gets pasted
    names = " ".join(quote(n) for n in wanted)
    if found := re.search(r"/uv/tools/([^/]+)$", root):
        return f"uv tool upgrade {quote(found[1])}{needs}"
    if found := re.search(r"/pipx/venvs/([^/]+)$", root):
        return f"pipx upgrade {quote(found[1])}{needs}"
    if "/.cache/uv/" in root:
        return t("a cached uvx environment: run the tool again as uvx <tool>@latest") + needs
    if copy.ecosystem == "runtime":
        kept = series(copy.name, target)
        if root == "/usr":
            return f"sudo apt update && sudo apt install nodejs{needs}"
        if "/.nvm/" in root:
            return f"nvm install {kept}{needs}"
        if "/uv/python/" in root:
            return f"uv python upgrade {kept}{needs}"
        if os.path.isdir(os.path.join(root, "conda-meta")):
            return f"conda update -p {quote(root)} {quote({'node': 'nodejs'}.get(copy.name, copy.name))}{needs}"
        return t("install a newer {name} from where this one came from", name=copy.name) + needs
    if copy.ecosystem == "pypi" and (found := re.search(r"/uv/python/cpython-(\d+\.\d+)", root)):
        return f"uv python upgrade {found[1]}{needs}"  # what a Python of uv brings along
    if copy.ecosystem == "wordpress":
        kinds: dict[str, list[str]] = {}
        for n in wanted:
            kinds.setdefault(n.partition("/")[0], []).append(quote(n.partition("/")[2]))
        parts = [f"wp {k} update {' '.join(v)}" if v[0] != "''" else "wp core update" for k, v in kinds.items()]
        command = " && ".join(f"{p} --path={quote(root)}" for p in parts)
        sure = [f"{n} {v}" for n, v in wanted.items() if not v.startswith(">")]
        last = [f"{n} {v[1:]}" for n, v in wanted.items() if v.startswith(">")]
        notes = [t("or in the WordPress dashboard under Updates")]
        if sure:
            notes.append(t("(needs {packages} or later)", packages=", ".join(sure[:4]) + (", ..." if sure[4:] else "")))
        if last:
            notes.append(t("(if there is nothing newer than {packages}, there is no fix yet: deactivate and delete it)",
                           packages=", ".join(last[:4]) + (", ..." if last[4:] else "")))  # fmt: skip
        return "\n".join([command, *notes])
    if copy.ecosystem == "npm" and root.endswith("/lib"):
        tops = {c.path.removeprefix(f"{root}/node_modules/").split("/node_modules/")[0]: (c, v) for c, v in items}
        wants = [f"{top}@{v}" if top == c.name and len(items) == 1 else f"{top}@latest" for top, (c, v) in tops.items()]
        return f"npm install -g --prefix {quote(os.path.dirname(root))} {' '.join(map(quote, wants))}"
    if copy.ecosystem == "pypi" and os.path.isdir(os.path.join(root, "conda-meta")):
        return f"conda update -p {quote(root)} {names}{needs}"
    if owner := re.search(r"^/(?:home/[^/]+|root)/(\.(?!venv\b|local$)[^/]+(?:/[^/]+)?)", root):
        return t("update the program that owns {folder}", folder=f"~/{owner[1]}") + needs
    if copy.ecosystem == "maven":
        return t("update the program that ships this file, or the dependency in its build") + needs
    if copy.ecosystem == "composer":
        return f"cd {quote(root)} && composer update {names} --with-dependencies{needs}"
    if copy.ecosystem == "rubygems":
        return f"gem update {names}\n" + t("or bundle update in the project") + needs
    if copy.ecosystem == "pypi":
        return _pip(copy, " ".join(quote(f"{n}>={v}") for n, v in wanted.items())) or (
            t("update the program that owns {folder}", folder=root) + needs
        )
    command = _node(copy, target, names, len(wanted) > 1)
    return f"cd {quote(root)} && {command}{'' if command.startswith('npm install') else needs}"


def _pip(copy: Copy, wants: str) -> str:
    """The pip of the environment itself. "" when the folder is not one, such as copies inside another package."""
    root, quote = copy.root, shlex.quote
    if not (inside := _ENV.match(copy.path)):
        return ""
    python = os.path.join(root, "bin", "python")
    if os.path.exists(os.path.join(root, "pyvenv.cfg")):
        if os.path.isdir(os.path.join(inside[0], "pip")):
            return f"{quote(python)} -m pip install {wants}"
        return f"uv pip install --python {quote(python)} {wants}"  # uv makes environments without pip
    version = inside[1]
    managed = os.path.exists(f"/usr/lib/python{version}/EXTERNALLY-MANAGED")
    if os.path.exists(f"{python}{version}"):  # a Python of its own, for example in /usr/local
        return f"{'' if os.access(root, os.W_OK) else 'sudo '}{quote(python + version)} -m pip install {wants}"
    if not os.path.exists(f"/usr/bin/python{version}"):
        return ""
    # Installed with the system's pip beside the system's own packages, so it is updated the same way.
    allow = " --break-system-packages" if managed else ""
    if root.endswith("/.local"):
        return f"/usr/bin/python{version} -m pip install --user{allow} {wants}"
    return f"sudo /usr/bin/python{version} -m pip install{allow} {wants}" if root == "/usr/local" else ""


def _node(copy: Copy, target: str, names: str, several: bool) -> str:
    """The command of the manager that made this node_modules folder; another one would build it anew."""

    def there(*files: str) -> bool:
        return any(os.path.exists(os.path.join(copy.root, f)) for f in files)

    if there("pnpm-lock.yaml", "node_modules/.pnpm", "node_modules/.modules.yaml"):
        return "pnpm audit --fix && pnpm install"
    if there("bun.lock", "bun.lockb"):
        return f"bun update {names}"
    if there(".yarnrc.yml", "node_modules/.yarn-state.yml"):
        return f"yarn up -R {names}"
    if there("yarn.lock", "node_modules/.yarn-integrity"):
        return f"yarn upgrade {names}"
    if several:
        return "npm audit fix"
    if copy.path.count("/node_modules/") > 1:
        return f"npm ls {names}\n" + t("then update what brings it in")
    folder = copy.path.split("/node_modules/", 1)[1]
    return "npm install " + shlex.quote(
        f"{folder}@{target}" if folder == copy.name else f"{folder}@npm:{copy.name}@{target}"
    )


# --- packages of a language --------------------------------------------------------------------------


def _same_project(copy: Copy, component: Component) -> bool | None:
    """A jar known only by its file name: do its classes live where this group keeps them? None: cannot tell."""
    group = component.name.split(":")[0].split(".")
    if not copy.repos or len(group) < 2:
        return None
    return "/".join(group[:2]) in copy.repos


def judge_copy(copy: Copy, component: Component, m: Machine) -> Finding | None:
    f = Finding(copy.name.removeprefix("?:"), copy.path, copy.version or "?", "unknown", kind=copy.ecosystem,
                image=m.image, root=copy.root)  # fmt: skip
    if copy.version is None:
        f.why = t("its version could not be read")
        return f
    hit, failed = copy.version in component.exact, component.unreadable
    for constraints in component.ranges:
        try:
            hit = hit or satisfies(copy.ecosystem, copy.version, constraints)
        except BadVersion:
            failed = True
    guess = _same_project(copy, component) if copy.name.startswith("?:") else True
    if guess is False:
        return None
    if hit and guess is None:
        f.why = t("the file name fits {name}, but nothing in the file confirms it", name=component.name)
    elif hit and copy.calls_itself:
        f.why = t("the folder has this name, but the package in it calls itself {name}", name=copy.calls_itself)
    elif hit:
        running, users = m.users_of(copy)
        f.state, f.running, f.pids = "vulnerable", running, [p.pid for p in users]
        f.network = _network(users)
        f.target = _target(copy, component)
        f.fix = how_to_update([(copy, f.target)]) if f.target else ""
        f.why = t("version is in the affected range")
        if copy.ecosystem == "runtime" and series(copy.name, f.target) != series(copy.name, copy.version):
            if f.target:
                f.why = t("not fixed in the {series} series, only in {version}",
                          series=series(copy.name, copy.version), version=f.target)  # fmt: skip
            f.fix = f.target = ""
        if m.image:
            _in_image(f, m)
            return f
        named = users if copy.ecosystem == "runtime" else [p for p in users if _named(copy, p)]
        if named:
            f.pids, f.network = [p.pid for p in named], _network(named)
        elif users and machine.only_for_development(copy):
            f.running, f.pids, f.network = False, [], None
            f.why += "; " + t("a program of this project is running, but this package is only for its development")
        elif users:
            f.sure = False
            f.why += "; " + t("a program of the same project is running and may load it")
    elif failed or not (component.ranges or component.exact):
        f.why = t("the affected versions could not be compared")
    else:
        f.state, f.why = "fixed", t("version is outside the affected range")
    return f


def vulnerable(copy: Copy, target: str, m: Machine, why: str) -> Finding:
    """A copy that a source calls insecure by its version alone."""
    running, users = m.users_of(copy)
    f = Finding(copy.name, copy.path, copy.version or "?", "vulnerable", running, _network(users), why,
                how_to_update([(copy, target)]) if target else "", [p.pid for p in users], copy.ecosystem, target,
                sure=False, image=m.image, root=copy.root)  # fmt: skip
    if m.image:
        _in_image(f, m)
    return f


def copies_of(component: Component, inventory: Inventory) -> list[Copy]:
    return inventory.of(component.ecosystem, component.name)


RUNTIME_SOURCES = {"node": r"nodejs", "python": r"python\d\.\d+", "php": r"php\d\.\d"}


def unlisted_runtimes(answers: dict[str, Status], record: Record, m: Machine) -> list[Finding]:
    """
    The distribution says that a vulnerability is in Node.js, Python or PHP, and nobody says it of the builds that did
    not come from the distribution. They contain more than it: Node.js brings its own OpenSSL, for example.
    """
    out = []
    for name, pattern in RUNTIME_SOURCES.items():
        # "Not affected" is about the distribution's version. Node.js from elsewhere holds libraries which that one shares
        # with the system, so for it even this leaves the question open.
        source = next((s for s in sorted(answers) if re.fullmatch(pattern, s)
                       and (name == "node" or answers[s].state != "not-vulnerable")), None)  # fmt: skip
        if source is None or ("runtime", name) in record.components:
            continue
        for copy in m.inventory.copies.get(("runtime", name), []):
            if not of_distribution(copy.owner, m.tracker):
                why = t("the distribution has an entry for its own package {source}; nobody says which other builds "
                        "are affected", source=source)  # fmt: skip
                out.append(Finding(copy.name, copy.path, copy.version or "?", "unknown", why=why, kind="runtime",
                                   image=m.image, root=copy.root))  # fmt: skip
    return out


def namesakes(component: Component, record: Record, m: Machine) -> list[Finding]:
    """
    Some WordPress plugins are also Composer packages, and an advisory may name only that: woocommerce/woocommerce.
    The plugin of that name is then worth a look.
    """
    if component.ecosystem != "composer":
        return []
    out = []
    for kind in ("plugin", "theme"):
        name = f"{kind}/{component.name.split('/')[-1]}"
        if ("wordpress", name) in record.components:
            continue
        as_plugin = dataclasses.replace(component, ecosystem="wordpress", name=name)
        for copy in m.inventory.copies.get(("wordpress", name), []):
            if finding := judge_fresh(copy, as_plugin, fresh.POSSIBLE, m):
                out.append(finding)
    return out


def of_distribution(owner: tuple[str, str] | None, tracker: Tracker | None) -> bool:
    """
    Files of the distribution's packages are judged by its own data: it repairs them without changing the version
    that the project's advisory speaks of. A package from elsewhere, such as NodeSource's Node.js, is not its own.
    """
    return bool(owner and tracker and tracker.is_own_version(*owner))


def judge_fresh(copy: Copy, component: Component, relation: str, m: Machine) -> Finding | None:
    """A copy judged by the CVE record alone. A shared name is worth a look, never a verdict."""
    f = judge_copy(copy, component, m)
    if f is None or relation == fresh.OTHER:
        return None
    if relation == fresh.CONFIRMED:
        f.why += "; " + t("taken from the CVE record, because the package databases do not list it yet")
    elif f.state == "fixed":
        return None
    else:
        f.state, f.fix, f.target = "unknown", "", ""
        f.why = t("the name and the version fit, but nothing confirms that it is the same project")
    return f


# --- packages of the system --------------------------------------------------------------------------


def package_users(entry: Installed, procs: list[Process]) -> tuple[bool | None, list[Process]]:
    files = machine.programs(entry.binaries)
    names = {os.path.basename(f) for f in files if ".so" not in f}
    libraries = {f for f in files if ".so" in os.path.basename(f)}
    hits, unsure = [], False
    for p in procs:
        exe = (p.exe or "").removesuffix(" (deleted)")
        if exe in files or (p.exe is None and os.path.basename(re.split(r"[: ]", p.args[0], maxsplit=1)[0]) in names):
            hits.append(p)
        elif libraries and p.libraries is None:
            unsure = True
        elif libraries and p.libraries & libraries:
            hits.append(p)
    return (True if hits else None if unsure else False), hits


def _state(entry: Installed, status: Status | None, tracker: Tracker | None, f: Finding) -> bool:
    """Fill in state, reason and fix. False: there is nothing more to find out about this package."""
    distribution, scheme = (tracker.distribution, tracker.scheme) if tracker else ("Ubuntu", "dpkg")
    if status is None:
        f.why = t("{distribution} has not said anything about this one yet", distribution=distribution)
        return False
    if tracker and not tracker.is_own_version(entry.source, entry.version):
        f.why = t(
            "this build is not from {distribution}, so its security data does not apply", distribution=distribution
        )
        return False
    if status.state == "not-vulnerable":
        f.state, f.why = "fixed", t("{distribution} says this release is not affected", distribution=distribution)
        f.why += f" ({status.note})" if status.note else ""
        return False
    if status.state == "vulnerable":
        f.state, f.why = "vulnerable", t("no fix from {distribution} yet", distribution=distribution)
        f.why += f" ({t(status.note)})" if status.note else ""
        return True
    if status.state != "fixed":
        f.why = t("{distribution} has not decided yet whether this is affected", distribution=distribution)
        return False
    try:
        old = satisfies(scheme, entry.version, [("<", status.version)])
    except BadVersion:
        f.why = t("the fixed version could not be compared ({version})", version=status.version)
        return False
    if not old:
        f.state, f.why = "fixed", t("has the fix from {version}", version=status.version)
        return True
    f.state, f.why, f.target = "vulnerable", t("fixed in {version}", version=status.version), status.version
    command = "apk upgrade " if scheme == "apk" else "sudo apt update && sudo apt install --only-upgrade "
    f.fix = command + " ".join(map(shlex.quote, entry.binaries))
    if status.pro:
        f.pro = True
        f.why += " " + t("(only with Ubuntu Pro)")
        f.fix = f"sudo pro attach && {f.fix}\n" + t("(Ubuntu Pro is free for personal use)")
    return True


def _in_image(f: Finding, m: Machine) -> None:
    """An image is replaced, not repaired. Only the container is seen running, not each program in it."""
    f.running, f.sure, f.network = m.in_use, False, m.exposed if m.in_use else None
    if f.fix:
        f.fix = image_fix(m.image)
    if m.in_use:
        f.why += "; " + t("a container of this image is running")


def image_fix(image: str) -> str:
    note = t("(then recreate its containers; for an image you build yourself: docker build --pull)")
    return f"docker pull {shlex.quote(image)}\n{note}"


def judge_package(entry: Installed, status: Status | None, m: Machine, usage: bool = True) -> Finding:
    names = " ".join(b.split(":")[0] for b in dict.fromkeys(entry.binaries))
    names = names if len(names) < 90 else names[:87] + "..."
    f = Finding(entry.source, t("system package ({names})", names=names), entry.version, "unknown", kind="system")
    f.image = m.image
    if not _state(entry, status, m.tracker, f) or not usage and not m.image:
        return f
    if m.image:
        if f.state == "vulnerable":
            _in_image(f, m)
        return f
    f.running, users = package_users(entry, m.procs)
    f.pids, f.network = [p.pid for p in users], _network(users)
    if f.state == "fixed" and status:
        since = fixed_since(entry, status.version, m)
        stale = [p for p in users if since and p.started < since]
        if stale:
            f.state, f.pids = "stale", [p.pid for p in stale]
            f.why += "; " + t("these processes started before that upgrade and may still use the old code")
            f.fix = t("restart: {names}", names=", ".join(sorted({p.name for p in stale})))
        elif (
            since
            and machine.libraries(entry.binaries)
            and any(p.libraries is None and p.started < since for p in m.procs)
        ):
            f.state = "unknown"
            f.why += "; " + t("programs of other users that started before the upgrade could not be looked into: "
                              "restart the computer, or run nopeday with sudo")  # fmt: skip
    return f


def fixed_since(entry: Installed, fixed: str, m: Machine) -> float | None:
    """When the upgrade that brought the fix was installed, or None if it was there from the start."""
    for binary in entry.binaries:
        for when, old, new in m.upgrades.get(binary.split(":")[0], []):
            try:
                if satisfies("dpkg", old, [("<", fixed)]) and satisfies("dpkg", new, [(">=", fixed)]):
                    return when
            except BadVersion:
                continue
    return None


def judge_kernel(record: Record, m: Machine, answers: dict[str, Status]) -> Finding:
    f = Finding(t("Linux kernel"), t("running now"), m.kernel, "unknown", running=True, kind="kernel")
    entry = machine.kernel_package(m.kernel, m.packages or {})
    if entry:
        found = judge_package(entry, answers.get(entry.source), m, usage=False)
        f.state, f.why, f.target = found.state, f"{entry.source}: {found.why}", found.target
        f.fix = KERNEL_FIX + "\n" + t("(then reboot)") if found.fix else ""
        return f
    try:
        answer = kernel_status(m.kernel, record.kernel)
    except BadVersion:
        answer = None
    wsl = "microsoft" in m.kernel.lower()
    if answer == "unaffected":
        f.state, f.why = "fixed", t("outside the affected kernel versions of the CVE record")
    elif answer == "affected" and record.kernel_official:
        f.state, f.why = "vulnerable", t("in the affected kernel versions of the CVE record")
        f.fix = t("in Windows: wsl --update, then wsl --shutdown") if wsl else t("install a newer kernel and reboot")
    elif answer == "affected":
        f.why = t("in the affected range, but that range ignores fixes in stable kernels")
    else:
        f.why = t("the record has no kernel version range that can be compared")
    if wsl:
        f.why += "; " + t("this is the WSL kernel, which comes from Microsoft")
    return f


def _unmanaged(names: set[str]) -> list[str]:
    """Programs with the affected name that no package manager owns."""
    out = []
    places = os.pathsep.join([os.environ.get("PATH", ""), "/usr/local/sbin", "/usr/local/bin", "/usr/sbin"])
    for name in sorted(names):
        path = shutil.which(name, path=places)
        if path and not machine.owned(path):
            out.append(path)
    return out


def tracker_answers(record: Record, m: Machine) -> dict[str, Status]:
    """The distribution's status per source package. Ubuntu's page of the single CVE wins, because it is newer."""
    answers = {}
    if m.tracker and record.cve:
        for name in m.tracker.tracked(record.cve):
            if status := m.tracker.status(name, record.cve):
                answers[name] = status
    if record.ubuntu and m.system and m.system[0] == "ubuntu":
        page = from_page(record.ubuntu, m.system[1])
        answers |= {n: s for n, s in page.items() if n not in answers or s.state != "fixed" or s.version}
    return answers


# --- one vulnerability -------------------------------------------------------------------------------


def judge(record: Record, m: Machine) -> Report:
    report = Report()
    # OSV lists the kernel as a package of its own ecosystem; it is judged below as what is running.
    components = [c for c in record.components.values() if c.ecosystem.lower() != "linux"]
    answers = tracker_answers(record, m)
    names = {re.split(r"[/:]", c.name)[-1].lower() for c in components} | {p.lower() for p in record.bare_products}
    is_kernel = bool(record.kernel) or "linux" in answers
    here = [c for c in components if c.ecosystem in ON_DISK]

    for component in here:
        found = [judge_copy(copy, component, m) for copy in copies_of(component, m.inventory)]
        report.findings += [f for f in [*found, *namesakes(component, record, m)] if f]
    report.findings += unlisted_runtimes(answers, record, m)
    if here:
        labels = ", ".join(f"{c.name} ({c.ecosystem})" for c in here[:8]) + (", ..." if len(here) > 8 else "")
        folders = ", ".join(r for r in m.inventory.roots if r not in m.inventory.denied)
        report.scope.append(t("installed copies of {names} under {folders}", names=labels, folders=folders))
    if here or not (components or answers or is_kernel):
        report.gaps += inventory_gaps(m.inventory, {c.ecosystem for c in here})
    # GitHub's list is a part of OSV's, so its silence matters only when no database named a package. That the
    # distribution knows the vulnerability does not say who else is affected.
    needed = {"api.osv.dev", "cveawg.mitre.org"}
    if not is_kernel and all(c.sources == {"CVE record"} for c in components):
        needed.add("api.github.com")
    # Ubuntu's page of a single CVE is newer than its file, which is enough for the older ones.
    recent = not m.tracker or not record.published or record.published >= str(dt.date.today() - dt.timedelta(days=30))
    if m.system and m.system[0] == "ubuntu" and not answers and recent:
        needed.add("ubuntu.com")
    if missing := sorted(needed & record.silent):
        report.gaps.append(
            t("not every source answered, so something may be missing: {names}", names=", ".join(missing))
        )
    for name in RUNTIME_SOURCES.keys() & {n for eco, n in record.components if eco == "runtime"}:
        names |= {s for s in m.packages or {} if re.fullmatch(RUNTIME_SOURCES[name], s)}
    _judge_system(report, m, answers, names, is_kernel)
    if is_kernel:
        report.findings.append(judge_kernel(record, m, answers))
        report.scope.append(t("the running kernel"))

    if other := sorted({f"{c.name} ({c.ecosystem})" for c in components if c.ecosystem not in ON_DISK}):
        report.gaps.append(t("cannot look for {names}", names=", ".join(other[:6])))
    matched = False
    if record.raw and all(c.sources == {"CVE record"} for c in components):
        # Too new for the package databases, but the CVE record may name something that is installed.
        for component, copies, relation in fresh.match(record.raw, fresh.by_name(m.inventory), m.inventory):
            if (component.ecosystem, component.name) in record.components:
                continue
            report.findings += [f for c in copies if (f := judge_fresh(c, component, relation, m))]
            matched |= relation == fresh.CONFIRMED
            if relation == fresh.OTHER:
                report.scope.append(t("{name} here is another project of that name",
                                      name=f"{component.name} ({component.ecosystem})"))  # fmt: skip
    if not (components or answers or is_kernel or matched):
        products = ", ".join(record.products[:4]) or t("the affected product")
        report.gaps.append(t("cannot look for {names}", names=products))
    if m.packages is not None:
        programs = {n for n in names | set(answers) if re.fullmatch(r"[a-z0-9][a-z0-9+._-]{1,30}", n)}
        for path in _unmanaged(programs - {c.name for c in here}):
            report.gaps.append(
                t("{path} was not installed by a package manager; check its version yourself", path=path)
            )
    report.findings.sort(key=lambda f: ORDER.index(f.verdict))
    return report


def judge_image(record: Record, m: Machine, report: Report) -> None:
    """One container image. Only what matters is added to the report."""
    components = [c for c in record.components.values() if c.ecosystem in ON_DISK]
    found = [f for c in components for x in copies_of(c, m.inventory)
             if not of_distribution(x.owner, m.tracker) and (f := judge_copy(x, c, m))]  # fmt: skip
    found += [f for c in components for f in namesakes(c, record, m)]
    if record.raw and all(c.sources == {"CVE record"} for c in record.components.values()):
        for component, copies, relation in fresh.match(record.raw, fresh.by_name(m.inventory), m.inventory):
            if (component.ecosystem, component.name) in record.components:
                continue
            found += [f for c in copies if not of_distribution(c.owner, m.tracker)
                      and (f := judge_fresh(c, component, relation, m))]  # fmt: skip
    answers = tracker_answers(record, m)
    found += unlisted_runtimes(answers, record, m)
    for source in sorted(answers.keys() & (m.packages or {}).keys()):
        found += [judge_package(e, answers[source], m) for e in m.packages[source]
                  if not (machine.is_kernel(e) or machine.is_kernel_side_package(e) or m.nodesource(e))]  # fmt: skip
    report.findings += [f for f in found if f.state != "fixed"]
    report.findings.sort(key=lambda f: ORDER.index(f.verdict))
    report.scope.append(t("the container image {name}", name=m.image))
    report.gaps += [f"{m.image}: {e}" for e in m.errors]


_KIND = {".jar": "maven", ".war": "maven", "installed.json": "composer"}


def inventory_gaps(inventory: Inventory, ecosystems: Collection[str] = ()) -> list[str]:
    """What the search of the disk missed. With ecosystems, a damaged file of another kind does not count."""
    out = []
    if not inventory.complete:
        out.append(t("the disk search ran out of time; use --path for one folder, or raise --budget"))
    if inventory.denied:
        names = ", ".join(sorted(inventory.denied, key=len)[:4]) + (", ..." if len(inventory.denied) > 4 else "")
        out.append(t("{count} folders could not be opened: {names}; "
                     "with administrator rights (sudo) nopeday can look there", count=len(inventory.denied), names=names))  # fmt: skip
    kinds = {p: next((k for end, k in _KIND.items() if p.endswith(end)), "") for p in inventory.unread}
    if unread := sorted(p for p, kind in kinds.items() if not ecosystems or not kind or kind in ecosystems):
        out.append(t("{count} files could not be read: {names}", count=len(unread),
                     names=", ".join(unread[:4]) + (", ..." if len(unread) > 4 else "")))  # fmt: skip
    if inventory.skipped_mounts:
        out.append(t("not searched, because they are network or foreign disks: {names}",
                     names=", ".join(inventory.skipped_mounts[:4])))  # fmt: skip
    return out


def system_gap(m: Machine) -> str:
    """Why the system packages say nothing here, or ""."""
    if m.packages is None and m.system and m.system[0] in trackers.SUPPORTED:
        return t("the list of installed system packages could not be read")
    if m.packages is None or m.system is None or m.system[0] not in trackers.SUPPORTED:
        return t("system packages of this distribution are not checked yet; Ubuntu, Debian and Alpine are")
    return ""


def _judge_system(report: Report, m: Machine, answers: dict[str, Status], names: set[str], is_kernel: bool) -> None:
    if gap := system_gap(m):
        report.gaps.append(gap)
    elif m.tracker is None and not answers:
        report.gaps.append(
            t("the distribution's security data could not be loaded, so system packages were not checked")
        )
    elif answers:
        for source in sorted(answers.keys() & m.packages.keys()):
            for entry in m.packages[source]:
                if is_kernel and machine.is_kernel_side_package(entry):
                    label = f"{source} {entry.version}"
                    report.scope.append(t("{name}: only headers or tools, not a kernel", name=label))
                elif m.nodesource(entry):
                    continue  # judged with the runtimes
                elif not (is_kernel and machine.is_kernel(entry)):  # the running kernel is judged on its own
                    report.findings.append(judge_package(entry, answers[source], m))
        listed = sorted(answers)
        shown = ", ".join(listed[:8]) + (", ..." if len(listed) > 8 else "")
        report.scope.append(t("system packages: {names}", names=shown))
    else:
        # Too new for the distribution's data: a package of the same name may well be affected.
        for name in sorted(names):
            for source in sorted({name, f"node-{name}", f"python-{name}", f"ruby-{name}"} & m.packages.keys()):
                report.findings += [judge_package(e, None, m) for e in m.packages[source] if not m.nodesource(e)]
