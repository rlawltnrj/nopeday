"""Reads this machine. Nothing here writes, starts, connects to, or sends anything."""

from __future__ import annotations

import contextlib
import csv
import datetime as dt
import fnmatch
import functools
import gzip
import ipaddress
import json
import os
import re
import subprocess
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from . import packages
from .packages import Copy
from .record import norm
from .remote import asks

DEFAULT_ROOTS = ("/home", "/root", "/opt", "/srv", "/var/www", "/usr/local", "/usr/lib/node_modules")
MANY_PACKAGES = re.compile(r"-(?:headers|libc-dev|tools|doc|source|buildinfo)\b|^linux-(?:headers|libc-dev|tools)")


def run(*args: str) -> str | None:
    try:
        done = subprocess.run(args, capture_output=True, stdin=subprocess.DEVNULL, text=True, errors="replace", timeout=30, check=False,
                              env={**os.environ, "LC_ALL": "C"})  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def pro(status: Path = Path("/var/lib/ubuntu-advantage/status.json")) -> bool:
    """Does this Ubuntu get the updates of Ubuntu Pro? Not known counts as no: then they are announced as such."""
    try:
        known = json.loads(status.read_text(encoding="utf-8"))
        services = known.get("services") if known.get("attached") else None
        return any(str(s.get("name")).startswith("esm-") and s.get("status") == "enabled" for s in services or [])
    except (OSError, ValueError, AttributeError, TypeError):
        return False


# --- processes -------------------------------------------------------------------------------------


@dataclass
class Process:
    pid: int
    name: str
    args: list[str]
    started: float
    exe: str | None  # None: belongs to someone else
    cwd: str | None
    ports: list[tuple[str, int]] = field(default_factory=list)
    libraries: set[str] | None = None  # None: could not be read
    venv: str = ""  # the active Python environment, when the program was started by name only

    def paths(self) -> list[str]:
        """The first words of the command line, with relative paths made whole."""
        folder = self.cwd or ""
        return [a if a.startswith("/") or not folder or a.startswith("-") else os.path.normpath(os.path.join(folder, a))
                for a in self.args[:12]]  # fmt: skip


def _address(hexed: str) -> tuple[str, int]:
    host, port = hexed.split(":")
    raw = bytes.fromhex(host)
    raw = b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))
    return str(ipaddress.ip_address(raw)), int(port, 16)


def is_local(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    mapped = getattr(ip, "ipv4_mapped", None)
    return (mapped or ip).is_loopback


def _libraries(maps: str) -> set[str]:
    paths = {line.split(maxsplit=5)[5].removesuffix(" (deleted)") for line in maps.splitlines() if "/" in line}
    return {p for p in paths if ".so" in p}


# The processes of a container, not the service that starts containers (docker.service).
_CONTAINER = re.compile(r"(?:docker|libpod|containerd|crio)[-/][0-9a-f]{12}|/kubepods|/lxc[./]")


def _in_container(cgroup: Path) -> bool:
    try:
        return bool(_CONTAINER.search(cgroup.read_text(errors="replace")))
    except OSError:
        return False


def processes(proc: str = "/proc") -> list[Process]:
    sockets: dict[str, tuple[str, int]] = {}
    try:
        temporary = int(Path(proc, "sys/net/ipv4/ip_local_port_range").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        temporary = 32768
    for table in ("tcp", "tcp6", "udp", "udp6"):
        try:
            lines = Path(proc, "net", table).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
            if len(f) > 9 and f[3] == ("07" if table.startswith("udp") else "0A"):
                address = _address(f[1])
                # UDP has no "listening": a program that only asks others gets a high port that is given back.
                if not table.startswith("udp") or 0 < address[1] < temporary:
                    sockets[f[9]] = address
    try:
        boot = next(int(line.split()[1]) for line in Path(proc, "stat").read_text().splitlines()
                    if line.startswith("btime"))  # fmt: skip
    except (OSError, StopIteration, ValueError):
        boot = 0
    tick = os.sysconf("SC_CLK_TCK")
    out = []
    apart = not _in_container(Path(proc, "self", "cgroup"))  # otherwise they are the processes of this very place
    for entry in Path(proc).iterdir():
        if not entry.name.isdigit():
            continue
        try:
            args = [a.decode("utf-8", "replace") for a in (entry / "cmdline").read_bytes().split(b"\0") if a]
            if not args:
                continue  # kernel thread
            stat = (entry / "stat").read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        if apart and _in_container(entry / "cgroup"):
            continue  # its files are those of an image, which is judged on its own
        after = stat.rsplit(")", 1)[1].split()
        p = Process(int(entry.name), stat.split("(", 1)[1].rsplit(")", 1)[0], args, boot + int(after[19]) / tick,
                    None, None)  # fmt: skip
        try:
            p.exe, p.cwd = os.readlink(entry / "exe"), os.readlink(entry / "cwd")
            if "/" not in args[0] and args[0].startswith(("python", "pypy")):
                found = re.search(rb"(?:^|\0)VIRTUAL_ENV=(/[^\0]+)", (entry / "environ").read_bytes())
                p.venv = os.fsdecode(found[1]) if found else ""  # nothing else of the environment is kept
            for fd in os.listdir(entry / "fd"):
                try:
                    link = os.readlink(entry / "fd" / fd)
                except OSError:
                    continue
                if link.startswith("socket:[") and link[8:-1] in sockets:
                    p.ports.append(sockets[link[8:-1]])
            p.libraries = _libraries((entry / "maps").read_text(errors="replace"))
        except OSError:
            pass
        out.append(p)
    return out


# --- language packages -----------------------------------------------------------------------------


@dataclass
class Inventory:
    copies: dict[tuple[str, str], list[Copy]] = field(default_factory=lambda: defaultdict(list))
    roots: list[str] = field(default_factory=list)
    cached: int = 0
    denied: list[str] = field(default_factory=list)  # folders of someone else
    unread: list[str] = field(default_factory=list)  # files that should have told what is installed
    complete: bool = True
    skipped_mounts: list[str] = field(default_factory=list)
    web: set[str] = field(default_factory=set)  # real folders that something under a web root links to

    def add(self, copy: Copy) -> None:
        try:
            f"{copy.name}{copy.version}".encode()
        except UnicodeEncodeError:  # no package has such a name, and no list could be asked for it
            self.unread.append(copy.path)
            return
        self.copies[copy.ecosystem, copy.name].append(copy)

    def of(self, ecosystem: str, name: str) -> list[Copy]:
        """Copies of a package, with the jars of that name that do not say which group they belong to."""
        found = list(self.copies.get((ecosystem, name), []))
        if ecosystem == "maven":
            found += self.copies.get(("maven", "?:" + name.split(":")[-1]), [])
        return found


# A folder name may have a line break in it.
_DIST = re.compile(r"(.+?)-(\d[^-]*)(?:-py\d.*)?\.(?:dist|egg)-info", re.DOTALL)
_NPM = re.compile(r"(.*?)/node_modules/(?:.*/node_modules/)?((?:@[^/]+/)?[^/@][^/]*)/package\.json", re.DOTALL)
_ENV = re.compile(r"(.*)/lib(?:64)?/python[\d.]+t?/(?:site|dist)-packages", re.DOTALL)
WEB_ROOTS = ("/var/www", "/srv", "/usr/share/nginx", "/opt")
LOCAL_DISKS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "overlay", "tmpfs", "bcachefs"})


def _mounts() -> list[tuple[str, str]]:
    try:
        rows = [line.split() for line in Path("/proc/self/mounts").read_text().splitlines()]
    except OSError:
        return []
    return [(re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), r[1]), r[2]) for r in rows]


_NOT_DATA = ("/usr", "/etc", "/proc", "/sys", "/dev", "/bin", "/sbin", "/lib", "/run", "/boot")


def _within(path: str, folders: Iterable[str]) -> bool:
    return any(path == f or path.startswith(f.rstrip("/") + "/") for f in folders)


def _units(roots: list[str], found: Inventory) -> list[str]:
    """Folders that are searched side by side: the children of each root, and local disks mounted below."""
    units = []
    for root in roots:
        level = [root]
        for _ in range(2 if root == "/home" else 1):
            deeper = []
            for d in level:
                try:
                    with os.scandir(d) as entries:
                        deeper += [e.path for e in entries if e.is_dir(follow_symlinks=False)]
                except OSError:
                    found.denied.append(d)
            level = deeper
        units += level
    kinds = dict(_mounts())
    below = {m for m in kinds if any(m.startswith(r.rstrip("/") + "/") for r in roots)}
    found.skipped_mounts = sorted(m for m in below if kinds[m] not in LOCAL_DISKS)
    found.web |= {os.path.realpath(w) for w in WEB_ROOTS if os.path.islink(w)}
    return sorted((set(units) | below) - set(found.skipped_mounts))


def _linked(links: list[str], found: Inventory, searched: set[str], deadline: float) -> list[str]:
    """
    Links that lead out of the searched folders, as in /var/www/shop -> /data/shop. They are searched under the name
    of the link, because web servers and commands use that one.
    """
    kinds, out = dict(_mounts()), []
    for n, link in enumerate(sorted(links, key=lambda p: (not _within(p, WEB_ROOTS), p))):
        if n % 1000 == 999 and time.monotonic() > deadline:
            found.complete = False
            break
        real = os.path.realpath(link)
        if real == "/" or not os.path.isdir(real):
            continue
        if _within(link, WEB_ROOTS):
            found.web.add(real)
        # A folder "node_modules" may link to one of another name, which is not recognised on its own.
        renamed = os.path.basename(link) == "node_modules" != os.path.basename(real)
        if real in searched or _within(real, _NOT_DATA) or _within(real, (*found.roots, *searched)) and not renamed:
            continue
        disk = kinds.get(max((m for m in kinds if _within(real, [m])), key=len, default="/"), "ext4")
        if disk in LOCAL_DISKS:
            searched.add(real)
            out.append(link)
            for below in sorted(m for m in kinds if m != real and _within(m, [real]) and m not in searched):
                if kinds[below] in LOCAL_DISKS:  # find stays on one disk
                    searched.add(below)
                    out.append(link + below.removeprefix(real))
                elif below not in found.skipped_mounts:
                    found.skipped_mounts.append(below)
        elif disk not in ("9p", "drvfs") and real not in found.skipped_mounts:  # the Windows side is never searched
            found.skipped_mounts.append(real)
    return out


WANTED = ("*/node_modules/*/package.json", "*.dist-info", "*.egg-info", "*/composer/installed.json",
          "*/specifications/*.gemspec", "*.jar", "*.war", "*/wp-includes/version.php", *packages.HEADERS)  # fmt: skip


_WANTED = re.compile("|".join(fnmatch.translate(p) for p in WANTED))


def _find(unit: str, deadline: float, depth: int | None = None) -> tuple[list[str], list[str], bool]:
    """(what was found, folders that could not be opened, whether there was enough time)"""
    limit = ["-maxdepth", str(depth)] if depth else []
    command = [
        "find",
        unit,
        *limit,
        "-xdev",
        "(",
        "-name",
        ".git",
        "-o",
        "-name",
        "__pycache__",
        ")",
        "-prune",
        "-o",
        "(",
    ]
    for n, wanted in enumerate(WANTED):
        command += (["-o"] if n else []) + ["-path", wanted]
    command += ["-o", "-type", "l", ")", "-print0"]
    try:
        done = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL, timeout=max(0.1, deadline - time.monotonic()),
                              check=False, env={**os.environ, "LC_ALL": "C"})  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return [], [], [], False
    paths = [os.fsdecode(p) for p in done.stdout.split(b"\0") if p]
    # GNU: find: '/root': Permission denied. BusyBox: find: /root: Permission denied.
    said = re.findall(r"^find: '?(.+?)'?: ([^:\n]+)$", os.fsdecode(done.stderr), re.MULTILINE)
    denied = [path for path, why in said if why == "Permission denied"]
    # Files come and go while it searches. Anything else, such as a damaged disk, hides something.
    broken = [
        path
        for path, why in said
        if why not in ("Permission denied", "No such file or directory") and path.startswith("/")
    ]  # not "find: warning: ..."
    return paths, denied, broken + ([unit] if done.returncode < 0 else []), True  # < 0: it was killed


def inventory(roots: list[str], budget: float = 90) -> Inventory:
    """Every npm and Python package installed below the given folders."""
    found = Inventory()
    for r in sorted({os.path.realpath(r) for r in roots if os.path.isdir(r)}):
        if not any(r == k or r.startswith(k.rstrip("/") + "/") for k in found.roots):
            found.roots.append(r)
    deadline = time.monotonic() + budget
    with ThreadPoolExecutor(8) as pool:
        units = _units(found.roots, found)
        shallow = {os.path.dirname(u) for u in units} | set(found.roots)  # files beside the searched folders
        jobs = [(u, None) for u in units] + [(d, 1) for d in shallow if d not in units]
        results = list(pool.map(lambda job: _find(job[0], deadline, job[1]), jobs))
        fresh, searched, seen = results, set(), set()
        while True:  # what is linked can hold links again; no folder is searched twice
            links = _linked([p for paths, *_ in fresh for p in paths if os.path.islink(p)], found, searched, deadline)
            if not links:
                break
            fresh = list(pool.map(lambda link: _find(link + "/", deadline), links))
            for paths, *_ in fresh:  # one folder can be linked twice
                paths[:] = [
                    os.path.normpath(p) for p in paths if (r := os.path.realpath(p)) not in seen and not seen.add(r)
                ]
            results += fresh
    archives, node = [], []
    for paths, denied, broken, complete in results:
        found.denied += [d for d in denied if d not in found.denied]
        found.unread += [b for b in broken if b not in found.unread]
        found.complete &= complete
        for path in paths:
            if not _WANTED.fullmatch(path):
                continue  # a link, looked at above
            if packages.downloaded(path):
                found.cached += 1
                continue
            if path.endswith((".jar", ".war")):
                archives.append(path)
            elif path.endswith("/package.json"):
                node.append(path)
            else:
                _safely(found, path, lambda p: _add(found, p))
    with ThreadPoolExecutor(8) as pool:
        jobs2 = [(p, lambda p: packages.java_archive(p, found.unread, packages.Effort(deadline))) for p in archives]
        for copies in pool.map(lambda job: _safely(found, *job), [*jobs2, *((p, _npm) for p in node)]):
            for copy in copies or []:
                found.add(copy)
    return found


def _safely(found: Inventory, path: str, reader: Callable[[str], list[Copy] | None]) -> list[Copy] | None:
    """One odd file, perhaps made to do so, must not end the whole search. It is named instead."""
    try:
        return reader(path)
    except Exception:  # whatever it was, the file was not read
        found.unread.append(path)
        return None


@functools.lru_cache(4)
def _fetched(lock: str, changed: int) -> dict[str, str]:
    """What npm downloaded for each folder of node_modules, by its lock file."""
    out = {}
    try:
        entries = packages.load_json(lock)["packages"].items()
    except (packages.Unreadable, KeyError, TypeError, AttributeError):
        return out
    for folder, entry in entries:
        if isinstance(entry, dict) and (m := _RESOLVED.fullmatch(unquote(str(entry.get("resolved"))))):
            out[folder] = m[1]
    return out


_RESOLVED = re.compile(r"https?://[^/]+/(?:[^@]*/)?((?:@[^/]+/)?[^/]+)/-/[^/]+\.tgz")


def _npm(path: str) -> list[Copy]:
    """
    The package in a folder of node_modules. The name inside can differ from the folder's: "npm install old@npm:demo@1"
    makes a folder "old", but a package can also lie about its name. The lock file knows what was fetched.
    """
    m = _NPM.fullmatch(path)
    if not m:
        return []
    folder, name, version = os.path.dirname(path), m[2], None
    try:
        data = packages.load_json(path)
        name = data["name"] if isinstance(data.get("name"), str) and data["name"] else name
        version = str(data["version"]) if data.get("version") else None
    except (packages.Unreadable, AttributeError):
        pass  # reported as "version could not be read" if anything is known about a package of this name
    root = m[1] or "/"
    lock, fetched = os.path.join(root, "node_modules", ".package-lock.json"), None
    with contextlib.suppress(OSError):
        fetched = _fetched(lock, os.stat(lock).st_mtime_ns).get(os.path.relpath(folder, root))
    if fetched or name == m[2]:
        return [Copy("npm", fetched or name, folder, root, version)]
    return [Copy("npm", name, folder, root, version), Copy("npm", m[2], folder, root, version, calls_itself=name)]


def _add(found: Inventory, path: str) -> None:
    folder, base = os.path.split(path)
    if base == "installed.json":
        for copy in packages.composer(path):
            found.add(copy)
    elif base.endswith(".h"):
        if copy := packages.runtime(path):
            found.add(copy)
    elif base == "version.php":
        for copy in packages.wordpress(os.path.dirname(folder), found.unread):
            found.add(copy)
    elif base.endswith(".gemspec"):
        if copy := packages.gem(path):
            found.add(copy)
    elif m := _DIST.fullmatch(base):
        env = _ENV.fullmatch(folder)
        if not env and "/.cache/" in folder:
            found.cached += 1  # a download cache; nothing imports from there
            return
        name = norm("pypi", m[1])
        found.add(Copy("pypi", name, path, env[1] if env else folder, m[2]))


@asks
def only_for_development(copy: Copy) -> bool:
    """npm records which packages only build or test the project; the finished program never loads them."""
    if copy.ecosystem != "npm":
        return False
    try:
        lock = packages.load_json(os.path.join(copy.root, "node_modules", ".package-lock.json"))
        # "devOptional" is also an optional dependency of the finished program, so it does not count.
        return lock["packages"][os.path.relpath(copy.path, copy.root)].get("dev") is True
    except (packages.Unreadable, KeyError, TypeError, AttributeError, ValueError):
        return False


# --- Ubuntu packages -------------------------------------------------------------------------------


@dataclass
class Installed:
    source: str
    version: str  # of the source package, which is what Ubuntu's tracker names
    binaries: list[str] = field(default_factory=list)


def system(file: str = "/etc/os-release") -> tuple[str, str] | None:
    """("ubuntu", "noble"), ("alpine", "v3.20"), or None when it has no name that a tracker could use."""
    try:
        pairs = dict(line.split("=", 1) for line in Path(file).read_text().splitlines() if "=" in line)
    except (OSError, UnicodeDecodeError):
        return None
    ident, name, number = (pairs.get(k, "").strip("\"'") for k in ("ID", "VERSION_CODENAME", "VERSION_ID"))
    if base := pairs.get("UBUNTU_CODENAME", "").strip("\"'"):
        return "ubuntu", base  # Mint, Pop!_OS and others: their own packages are told apart by version
    if ident == "debian" and not name:
        name = {"11": "bullseye", "12": "bookworm", "13": "trixie"}.get(number, "")
    if ident == "alpine":
        found = re.match(r"\d+\.\d+", number)
        return (ident, f"v{found[0]}") if found else None
    return (ident, name) if ident and name else None


def installed(folder: str | None = None, debian: bool = False) -> dict[str, list[Installed]] | None:
    """The system packages by source package; `folder` is the dpkg folder of an image."""
    fields = "${db:Status-Abbrev}\\t${source:Package}\\t${source:Version}\\t${binary:Package}\\n"
    text = run("dpkg-query", *([f"--admindir={folder}"] if folder else []), "-W", "-f", fields)
    if text is None:
        return None
    out: dict[str, list[Installed]] = defaultdict(list)
    for line in text.splitlines():
        status, source, version, binary = line.split("\t")
        if status[1:2] not in ("i", "U", "F", "H", "W", "t"):  # removed, only configuration left
            continue
        if debian and source.startswith("linux-signed-"):  # signed images carry the same code as "linux"
            source, version = "linux", version.replace("+", "-", 1)
        _put(out, source, version, binary)
    return dict(out)


def _put(out: dict[str, list[Installed]], source: str, version: str, binary: str) -> None:
    entry = next((i for i in out[source] if i.version == version), None)
    if entry is None:
        entry = Installed(source, version)
        out[source].append(entry)
    entry.binaries.append(binary)


def apk_installed(database: str) -> dict[str, list[Installed]]:
    """Alpine's /lib/apk/db/installed: P: name, V: version, o: source package."""
    out: dict[str, list[Installed]] = defaultdict(list)
    for block in database.split("\n\n"):
        pairs = dict(line.split(":", 1) for line in block.splitlines() if line[1:2] == ":")
        if pairs.get("P") and pairs.get("V"):
            _put(out, pairs.get("o") or pairs["P"], pairs["V"], pairs["P"])
    return dict(out)


@asks
def foreign_updates(distribution: str) -> list[tuple[str, str, str]]:
    """(package, installed, available) for waiting updates that come from archives other than the distribution's."""
    text = run("apt", "list", "--upgradable") or ""
    rows = re.findall(r"^([^/\s]+)/\S+ (\S+) \S+ \[upgradable from: ([^\]]+)\]", text, re.MULTILINE)
    own, last = set(), None
    for line in (run("apt-cache", "policy") or "").splitlines():
        if m := re.match(r"\s*-?\d+ (\S+://\S+) (\S+)", line):
            last = m[1]
        elif last and re.match(rf"\s*release .*\bo={distribution}\b", line):
            own.add(last)
    out = []
    policy = run("apt-cache", "policy", *sorted({r[0] for r in rows})) or "" if rows else ""
    texts = {m[1]: m[2] for m in re.finditer(r"^(\S+):\n((?:[ \t].*\n?)*)", policy, re.MULTILINE)}
    for name, new, old in sorted(set(rows)):
        after = texts.get(name, "").split(f" {new} ", 1)
        first = re.search(r"\n\s+-?\d+ (\S+://\S+) ", after[1]) if len(after) == 2 else None
        if first and first[1] not in own:
            out.append((name, old, new))
    return out


@asks
def end_of_support(system: tuple[str, str] | None, folder: str = "/usr/share/distro-info") -> dt.date | None:
    """The last day of regular security updates, from the list the distribution installs itself."""
    if not system:
        return None
    try:
        rows = list(csv.DictReader(Path(folder, f"{system[0]}.csv").read_text().splitlines()))
        row = next(r for r in rows if r["series"] == system[1])
        return dt.date.fromisoformat(max(row.get(k) or "" for k in ("eol", "eol-server", "eol-lts")))
    except (OSError, ValueError, KeyError, StopIteration, csv.Error):
        return None


@asks
def automatic_updates() -> bool | None:
    text = run("apt-config", "dump", "APT::Periodic::Unattended-Upgrade")
    if text is None:
        return None
    setting = re.search(r'"(\d+)"', text)
    return bool(setting and int(setting[1]))


@asks
def reboot_needed() -> bool:
    return os.path.exists("/var/run/reboot-required")


def upgrades() -> dict[str, list[tuple[float, str, str]]]:
    """Package upgrades from dpkg's log: when, from which version, to which version."""
    out: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
    for path in sorted(Path("/var/log").glob("dpkg.log*")):
        try:
            with gzip.open(path, "rt") if path.suffix == ".gz" else open(path) as f:
                for line in f:
                    part = line.split()
                    if len(part) == 6 and part[2] == "upgrade":
                        when = time.mktime(time.strptime(f"{part[0]} {part[1]}", "%Y-%m-%d %H:%M:%S"))
                        out[part[3].split(":")[0]].append((when, part[4], part[5]))
        except (OSError, ValueError, EOFError):
            continue
    return out


@asks
def changed_at(binary: str) -> float | None:
    """When the package was last installed or upgraded."""
    for name in (binary, binary.split(":")[0]):
        try:
            return Path(f"/var/lib/dpkg/info/{name}.list").stat().st_mtime
        except OSError:
            continue
    return None


@asks
def libraries(binaries: list[str]) -> set[str]:
    return {f for f in programs(binaries) if ".so" in os.path.basename(f)}


@asks
def owned(path: str) -> bool:
    """Does the package manager know this program? Older Debian packages register /usr/bin/tar as /bin/tar."""
    for p in {path, os.path.realpath(path)}:
        for name in (p, p.removeprefix("/usr")):
            if run("dpkg", "-S", name) or "is owned by" in (run("apk", "info", "--who-owns", name) or ""):
                return True
    return False


@asks
def programs(binaries: list[str]) -> set[str]:
    """Executables and shared libraries of packages."""
    out = set()
    for path in (run("dpkg", "-L", *binaries) or "").splitlines():
        if re.search(r"/s?bin/[^/]+$|\.so(?:\.[\d.]+)?$|/lib(?:exec)?/.+/[^/.]+$", path) and os.path.isfile(path):
            out |= {path, os.path.realpath(path)}
    return out


def kernel_package(release: str, packages: dict[str, list[Installed]]) -> Installed | None:
    """The Ubuntu source package of the running kernel (modules, because images come from linux-signed)."""
    for entries in packages.values():
        for e in entries:
            names = {b.split(":")[0] for b in e.binaries}
            # On Ubuntu the image comes from linux-signed, whose versions differ; the modules come from "linux".
            if e.source.startswith("linux") and not e.source.startswith("linux-signed") and names & {
                f"linux-modules-{release}", f"linux-image-{release}"}:  # fmt: skip
                return e
    return None


def is_kernel(entry: Installed) -> bool:
    return any(re.match(r"linux-(?:image|modules)-(?:unsigned-)?\d", b) for b in entry.binaries)


def is_kernel_side_package(entry: Installed) -> bool:
    """Only headers, tools or documentation: files of the kernel source that are not a kernel."""
    return entry.source.startswith("linux") and all(MANY_PACKAGES.search(b) for b in entry.binaries)
