"""Reads this machine. Nothing here writes, starts, connects to, or sends anything."""

from __future__ import annotations

import csv
import datetime as dt
import gzip
import ipaddress
import json
import os
import re
import subprocess
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import packages
from .packages import Copy
from .record import norm

DEFAULT_ROOTS = ("/home", "/root", "/opt", "/srv", "/var/www", "/usr/local", "/usr/lib/node_modules")
MANY_PACKAGES = re.compile(r"-(?:headers|libc-dev|tools|doc|source|buildinfo)\b|^linux-(?:headers|libc-dev|tools)")


def run(*args: str) -> str | None:
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False,
                              env={**os.environ, "LC_ALL": "C"})  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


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


def processes(proc: str = "/proc") -> list[Process]:
    sockets: dict[str, tuple[str, int]] = {}
    for table in ("tcp", "tcp6"):
        try:
            lines = Path(proc, "net", table).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
            if len(f) > 9 and f[3] == "0A":
                sockets[f[9]] = _address(f[1])
    try:
        boot = next(int(line.split()[1]) for line in Path(proc, "stat").read_text().splitlines()
                    if line.startswith("btime"))  # fmt: skip
    except (OSError, StopIteration, ValueError):
        boot = 0
    tick = os.sysconf("SC_CLK_TCK")
    out = []
    for entry in Path(proc).iterdir():
        if not entry.name.isdigit():
            continue
        try:
            args = [a.decode("utf-8", "replace") for a in (entry / "cmdline").read_bytes().split(b"\0") if a]
            if not args:
                continue  # kernel thread
            stat = (entry / "stat").read_text()
        except OSError:
            continue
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
    unreadable: int = 0
    complete: bool = True
    skipped_mounts: list[str] = field(default_factory=list)

    def add(self, copy: Copy) -> None:
        self.copies[copy.ecosystem, copy.name].append(copy)


_DIST = re.compile(r"(.+?)-(\d[^-]*)(?:-py\d.*)?\.(?:dist|egg)-info")
_NPM = re.compile(r"(.*?)/node_modules/(?:.*/node_modules/)?((?:@[^/]+/)?[^/@][^/]*)/package\.json")
_ENV = re.compile(r"(.*)/lib(?:64)?/python[\d.]+t?/(?:site|dist)-packages")
LOCAL_DISKS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "overlay", "tmpfs", "bcachefs"})


def _mounts() -> list[tuple[str, str]]:
    try:
        rows = [line.split() for line in Path("/proc/self/mounts").read_text().splitlines()]
    except OSError:
        return []
    return [(re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), r[1]), r[2]) for r in rows]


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
                    found.unreadable += 1
            level = deeper
        units += level
    kinds = dict(_mounts())
    below = {m for m in kinds if any(m.startswith(r.rstrip("/") + "/") for r in roots)}
    found.skipped_mounts = sorted(m for m in below if kinds[m] not in LOCAL_DISKS)
    return sorted((set(units) | below) - set(found.skipped_mounts))


WANTED = ("*/node_modules/*/package.json", "*.dist-info", "*.egg-info", "*/composer/installed.json",
          "*/specifications/*.gemspec", "*.jar", "*.war", "*/wp-includes/version.php", *packages.HEADERS)  # fmt: skip


def _find(unit: str, deadline: float, depth: int | None = None) -> tuple[list[str], int, bool]:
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
    command += [")", "-print0"]
    try:
        done = subprocess.run(command, capture_output=True, timeout=max(0.1, deadline - time.monotonic()),
                              check=False, env={**os.environ, "LC_ALL": "C"})  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return [], 0, False
    paths = [os.fsdecode(p) for p in done.stdout.split(b"\0") if p]
    return paths, done.stderr.count(b"Permission denied"), True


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
    archives = []
    for paths, denied, complete in results:
        found.unreadable += denied
        found.complete &= complete
        for path in paths:
            if path.endswith((".jar", ".war")):
                archives.append(path)
            else:
                _add(found, path)
    with ThreadPoolExecutor(8) as pool:
        for copies in pool.map(lambda p: packages.java_archive(p), archives):
            for copy in copies:
                found.add(copy)
    return found


def _add(found: Inventory, path: str) -> None:
    folder, base = os.path.split(path)
    if base == "installed.json":
        for copy in packages.composer(path):
            found.add(copy)
    elif base.endswith(".h"):
        if copy := packages.runtime(path):
            found.add(copy)
    elif base == "version.php":
        for copy in packages.wordpress(os.path.dirname(folder)):
            found.add(copy)
    elif base.endswith(".gemspec"):
        if copy := packages.gem(path):
            found.add(copy)
    elif base == "package.json":
        if m := _NPM.fullmatch(path):
            found.copies["npm", m[2]].append(Copy("npm", m[2], folder, m[1] or "/"))
    elif m := _DIST.fullmatch(base):
        env = _ENV.fullmatch(folder)
        if not env and "/.cache/" in folder or re.search(r"/pkgs/[^/]+/(?:lib/python|site-packages)", path):
            found.cached += 1  # a download cache; nothing imports from there
            return
        name = norm("pypi", m[1])
        found.copies["pypi", name].append(Copy("pypi", name, path, env[1] if env else folder, m[2]))


def only_for_development(copy: Copy) -> bool:
    """npm records which packages only build or test the project; the finished program never loads them."""
    if copy.ecosystem != "npm":
        return False
    try:
        lock = json.loads(Path(copy.root, "node_modules", ".package-lock.json").read_text(encoding="utf-8"))
        entry = lock["packages"][os.path.relpath(copy.path, copy.root)]
        return entry.get("dev") is True or entry.get("devOptional") is True
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def read_version(copy: Copy) -> bool:
    """Fill in the version of an npm copy. False: this folder holds another package under that name."""
    if copy.ecosystem == "npm" and copy.version is None:
        try:
            data = json.loads(Path(copy.path, "package.json").read_text(encoding="utf-8"))
            if data.get("name") not in (copy.name, None):
                return False
            copy.version = str(data["version"])
        except (OSError, ValueError, KeyError, AttributeError):
            pass
    return True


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


def automatic_updates() -> bool | None:
    text = run("apt-config", "dump", "APT::Periodic::Unattended-Upgrade")
    if text is None:
        return None
    setting = re.search(r'"(\d+)"', text)
    return bool(setting and int(setting[1]))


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


def changed_at(binary: str) -> float | None:
    """When the package was last installed or upgraded."""
    for name in (binary, binary.split(":")[0]):
        try:
            return Path(f"/var/lib/dpkg/info/{name}.list").stat().st_mtime
        except OSError:
            continue
    return None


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
