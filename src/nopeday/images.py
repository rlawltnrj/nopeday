"""
Container images, read through `docker image save` (or podman). Nothing is started, pulled or changed.

Only the package lists are kept from the stream. They go through the same readers as the machine itself.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import glob
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import tarfile
import tempfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from . import fresh, judge, machine, packages, remote, updates
from .lang import t
from .machine import Installed, Inventory
from .net import OWN, Client
from .packages import Copy
from .remote import asks
from .trackers import SUPPORTED

FORMAT = 6
MAX_FILE = 200_000_000
MAX_TOTAL = 3_000_000_000
LONGEST = 600
SYSTEM = {"etc/os-release", "usr/lib/os-release", "var/lib/dpkg/status", "lib/apk/db/installed",
          "usr/lib/apk/db/installed"}  # fmt: skip
WANTED = re.compile("|".join(fnmatch.translate(p) for p in (
    "var/lib/dpkg/status.d/*", "var/lib/dpkg/info/*.list", "*node_modules/*/package.json", "*.dist-info/METADATA", "*.egg-info/PKG-INFO",
    "*.egg-info", "*/composer/installed.json", "*/specifications/*.gemspec", "*.jar", "*.war",
    *packages.HEADERS, "*wp-includes/version.php", "*wp-content/plugins/*.php", "*wp-content/plugins/*/readme.txt",
    "*wp-content/themes/*/readme.txt", "*wp-content/themes/*/style.css",
)))  # fmt: skip


_IDENT = re.compile(r"[0-9a-f]{12,64}")


class ImageError(Exception):
    pass


@dataclass
class Image:
    ident: str
    name: str
    in_use: bool = False
    exposed: bool = False


@asks
def programs() -> list[str]:
    return [p for p in ("docker", "podman") if shutil.which(p)]


def _run(*args: str) -> str:
    try:
        done = subprocess.run(args, capture_output=True, stdin=subprocess.DEVNULL, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ImageError(type(exc).__name__) from exc
    if done.returncode:
        raise ImageError((done.stderr.strip().splitlines() or ["no answer"])[-1][:200])
    return done.stdout


def _exposed(ports: Any, mode: str) -> bool:
    """Does the container publish a port beyond this machine?"""
    if mode == "host":
        return True
    bindings = [b for v in (ports or {}).values() for b in v or []] if isinstance(ports, dict) else []
    return any(not str(b.get("HostIp") or "0.0.0.0").startswith(("127.", "::1")) for b in bindings)  # noqa: S104


@asks
def listed(tool: str, every: bool) -> list[Image]:
    """Images of running containers first, then, if asked, every other image that has a name."""
    found: dict[str, Image] = {}
    ids = _run(tool, "ps", "-q", "--no-trunc").split()
    for data in json.loads(_run(tool, "inspect", *ids)) if ids else []:
        ident = str(data.get("Image") or "").removeprefix("sha256:")
        name = str((data.get("Config") or {}).get("Image") or data.get("ImageName") or ident[:12])
        image = found.setdefault(ident, Image(ident, name, True))
        network = data.get("NetworkSettings") or {}
        image.exposed |= _exposed(network.get("Ports"), str((data.get("HostConfig") or {}).get("NetworkMode")))
    if every:
        for line in _run(
            tool, "image", "ls", "--no-trunc", "--format", "{{.ID}}\t{{.Repository}}:{{.Tag}}"
        ).splitlines():
            ident, _, name = line.partition("\t")
            ident = ident.removeprefix("sha256:")
            if "<none>" not in name:
                found.setdefault(ident, Image(ident, name))
    return [i for i in found.values() if _IDENT.fullmatch(i.ident)]


# --- the stream --------------------------------------------------------------------------------------


@dataclass
class _Layer:
    files: dict[str, Path] = field(default_factory=dict)
    wanting: dict[str, str] = field(default_factory=dict)  # hard links whose content was not kept: path -> target
    large: list[str] = field(default_factory=list)  # files too big to keep
    gone: set[str] = field(default_factory=set)
    emptied: set[str] = field(default_factory=set)


def _read_layer(stream: IO[bytes], store: Path, budget: list[int], extra: set[str]) -> _Layer:
    layer = _Layer()
    with tarfile.open(fileobj=stream, mode="r|*") as tar:
        for member in tar:
            path = posixpath.normpath("/" + member.name).lstrip("/")
            folder, base = posixpath.split(path)
            if base == ".wh..wh..opq":
                layer.emptied.add(folder)
            elif base.startswith(".wh."):
                layer.gone.add(posixpath.join(folder, base[4:]))
            elif member.issym():
                layer.gone.add(path)  # it takes the place of a file or folder of an earlier layer
            elif path in SYSTEM or path in extra or WANTED.fullmatch(path):
                if member.islnk():
                    target_path = posixpath.normpath("/" + member.linkname).lstrip("/")
                    if target_path in layer.files:
                        layer.files[path] = layer.files[target_path]
                    else:
                        layer.wanting[path] = target_path
                    continue
                if not member.isfile():
                    continue
                if member.size > MAX_FILE:
                    layer.large.append(path)
                    continue
                budget[0] -= member.size
                if budget[0] < 0:
                    raise ImageError("it holds too much data")
                source = tar.extractfile(member)
                if source is None:
                    continue
                target = store / f"{len(os.listdir(store))}"
                with target.open("wb") as out:
                    shutil.copyfileobj(source, out, 1 << 20)
                layer.files[path] = target
    return layer


@dataclass
class _Files:
    files: dict[str, Path]
    wanting: dict[str, str]
    large: list[str]


def _unpack(stream: IO[bytes], store: Path, extra: set[str]) -> _Files:
    """The package lists of the finished image: later layers replace and delete what earlier ones hold."""
    layers: dict[str, _Layer] = {}
    order: list[str] = []
    budget = [MAX_TOTAL]
    with tarfile.open(fileobj=stream, mode="r|") as outer:
        for member in outer:
            content = outer.extractfile(member) if member.isfile() else None
            if content is None:
                if member.issym() or member.islnk():  # old Docker versions store a repeated layer as a link
                    target = posixpath.normpath(posixpath.join(posixpath.dirname(member.name), member.linkname))
                    if target in layers:
                        layers[member.name] = layers[target]
                continue
            if member.name == "manifest.json":
                order = [str(x) for x in json.loads(content.read(10_000_000))[0]["Layers"]]
            elif member.name.endswith(".tar") or member.name.startswith("blobs/"):
                try:
                    layers[member.name] = _read_layer(content, store, budget, extra)
                except tarfile.ReadError:
                    continue  # a description, not a layer
    if not order or any(name not in layers for name in order):
        raise ImageError("its layers could not be read")
    # Every path has one state: a stored file, the target of a link that was not stored, or None for "too large".
    final: dict[str, Path | str | None] = {}
    for layer in (layers[name] for name in order):
        for path in list(final):
            parents = {path, *_parents(path)}
            if parents & layer.gone or set(_parents(path)) & layer.emptied:
                del final[path]
        final |= {**layer.files, **layer.wanting, **dict.fromkeys(layer.large)}
    return _Files(
        {k: v for k, v in final.items()
         if isinstance(v, Path) and (k not in extra or k in SYSTEM or WANTED.fullmatch(k))},
        {k: v for k, v in final.items() if isinstance(v, str)},
        [k for k, v in final.items() if v is None],
    )  # fmt: skip


def _parents(path: str) -> list[str]:
    out = []
    while path := posixpath.dirname(path):
        out.append(path)
    return out


# --- from files to packages --------------------------------------------------------------------------


def dpkg_status(text: str) -> dict[str, list[Installed]]:
    """/var/lib/dpkg/status, read without dpkg, because the host may not have it."""
    out: dict[str, list[Installed]] = machine.defaultdict(list)
    debian = "linux-signed-" in text
    for block in re.split(r"\n\s*\n", text):
        pairs = dict(line.split(": ", 1) for line in block.splitlines() if re.match(r"[A-Z][\w-]*: ", line))
        name, version = pairs.get("Package"), pairs.get("Version")
        if not name or not version or not pairs.get("Status", " installed").endswith(" installed"):
            continue
        source, _, own = pairs.get("Source", name).partition(" ")
        version = own.strip("() ") or re.sub(r"\+b\d+$", "", version)  # +b1: only rebuilt, same source
        if debian and source.startswith("linux-signed-"):
            source, version = "linux", version.replace("+", "-", 1)
        machine._put(out, source, version, name)
    return dict(out)


def _text(files: dict[str, Path], *names: str) -> str:
    return next((files[n].read_text("utf-8", "replace") for n in names if n in files), "")


def _owners(files: dict[str, Path], installed: dict[str, list[Installed]]) -> dict[str, tuple[str, str]]:
    """Which package of the system each file came with, as dpkg recorded it. "/usr" is left out: older lists do."""
    packages = {b: (e.source, e.version) for entries in installed.values() for e in entries for b in e.binaries}
    out: dict[str, tuple[str, str]] = {}
    for name, stored in files.items():
        m = re.fullmatch(r"var/lib/dpkg/(?:info/([^/:]+)(?::[\w-]+)?\.list|status\.d/([^/]+)\.md5sums)", name)
        if m and (owner := packages.get(m[1] or m[2])):
            for line in stored.read_text("utf-8", "surrogateescape").splitlines():
                path = line if m[1] else "/" + line.partition("  ")[2]
                out[path.removeprefix("/usr")] = owner
    return out


_PROOF = {"npm": ("package.json",), "pypi": ("METADATA", "PKG-INFO"), "composer": ("../../composer/installed.json",),
          "wordpress": ("wp-includes/version.php",)}  # fmt: skip
_HEADER = {"python": "python{series}*/patchlevel.h", "node": "node/node_version.h", "php": "php/*/main/php_version.h"}


def _owner(copy: Copy, tree: str, owners: dict[str, tuple[str, str]]) -> tuple[str, str] | None:
    """By a file and not by the folder: another program can put its files into a folder of the system."""
    if copy.ecosystem == "runtime":
        header = _HEADER[copy.name].format(series=updates.series(copy.name, copy.version or ""))
        proof = glob.glob(os.path.join(glob.escape(copy.root), "include", header))
    else:
        proof = [copy.path.split("!/")[0], *(os.path.join(copy.path, p) for p in _PROOF.get(copy.ecosystem, ()))]
    names = [os.path.normpath(p).removeprefix(tree).removeprefix("/usr") for p in proof]
    return next((owners[n] for n in names if n in owners and os.path.isfile(f"{tree}/usr{n}")
                 or n in owners and os.path.isfile(tree + n)), None)  # fmt: skip


def _left_out(copy: list[Any], system: tuple[str, str] | None, apk: str) -> bool:
    """What belongs to the distribution where nothing can be said about it, or where its own list is complete."""
    ecosystem, _, path, root = copy[:4]
    if system is None or system[0] not in SUPPORTED or system[0] == "alpine":
        if ecosystem == "runtime":
            return root == "/usr"
        return bool(apk) and ecosystem == "pypi" and f"\nF:{path.lstrip('/')}\n" in apk
    return False


def _contents(files: dict[str, Path], work: Path) -> dict[str, Any]:
    tree = work / "tree"
    lost = []
    for path, stored in files.items():
        if path in SYSTEM or path.startswith("var/lib/dpkg/"):
            continue
        target = tree / path
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            os.link(stored, target)  # not moved: hard links in the image share one stored file
        except OSError:
            lost.append("/" + path)
    tree.mkdir(exist_ok=True)
    found = machine.inventory([str(tree)], LONGEST)
    prefix = str(tree.resolve())
    release = next((files[n] for n in ("etc/os-release", "usr/lib/os-release") if n in files), None)
    apk = _text(files, "lib/apk/db/installed", "usr/lib/apk/db/installed")
    status = "\n\n".join([_text(files, "var/lib/dpkg/status"),
                          *(p.read_text("utf-8", "replace") for n, p in sorted(files.items())
                            if n.startswith("var/lib/dpkg/status.d/") and not n.endswith(".md5sums"))])  # fmt: skip
    installed = machine.apk_installed(apk) if apk else dpkg_status(status)
    system = machine.system(str(release)) if release else None
    owners = {} if apk else _owners(files, installed)
    copies = []
    for group in found.copies.values():
        for copy in group:
            repos = sorted(fresh.repositories(copy))
            path, root = copy.path.removeprefix(prefix) or "/", copy.root.removeprefix(prefix) or "/"
            copies.append([copy.ecosystem, copy.name, path, root, copy.version, repos, copy.tested,
                           copy.calls_itself, _owner(copy, prefix, owners)])  # fmt: skip
    return {
        "format": FORMAT,
        "system": system,
        "packages": {k: [dataclasses.asdict(e) for e in v] for k, v in installed.items()},
        "copies": [c for c in copies if not (installed and _left_out(c, system, apk))],
        "complete": found.complete,
        "unread": [p.removeprefix(prefix) for p in found.unread] + lost,
    }


def _save(tool: str, image: Image, store: Path, extra: set[str]) -> _Files:
    with subprocess.Popen([tool, "image", "save", image.ident], stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as process:  # fmt: skip
        try:
            return _unpack(process.stdout, store, extra)  # type: ignore[arg-type]
        except (
            tarfile.TarError,
            OSError,
            ValueError,
            LookupError,
            TypeError,
            EOFError,
            zlib.error,
            RecursionError,
        ) as exc:
            raise ImageError(type(exc).__name__) from exc
        finally:
            process.kill()


def _load(client: Client, tool: str, image: Image) -> dict[str, Any]:
    """An image never changes under its ID, so it is read once."""
    if not _IDENT.fullmatch(image.ident):
        raise ImageError("?")
    # What a server says about an image is only good for that server.
    server = remote.now()
    whose = "-" + hashlib.sha256(server.target.typed().encode()).hexdigest()[:16] if server else ""
    kept = client.cache / f"image-{image.ident}{whose}.json"
    try:
        data = json.loads(kept.read_text())
        if data.get("format") == FORMAT:
            os.utime(kept)
            return data
    except (OSError, ValueError, AttributeError):
        pass
    data = unpacked(tool, image, bool(server))
    client.keep(kept, json.dumps(data).encode())
    return data


def _room(tool: str, image: Image, sure: bool) -> None:
    """Docker and podman write the whole image to the disk before they hand it out. A small server may have no room for that.
    sure: its disk has to be here. That of Docker Desktop is where it cannot be seen."""
    where = "{{.DockerRootDir}}" if tool == "docker" else "{{.Store.GraphRoot}}"
    try:
        size = int(_run(tool, "image", "inspect", "--format", "{{.Size}}", image.ident))
        own, room = _run(tool, "info", "--format", where).strip(), []
        for place in (own, tempfile.gettempdir(), "/var/tmp"):  # noqa: S108
            try:
                room.append(shutil.disk_usage(place).free)
            except FileNotFoundError:
                if sure and place == own:
                    raise
        free = min(room)
    except (ValueError, OSError) as exc:
        raise ImageError(t("it is not known whether there is room for the copy that {tool} makes of it for a moment", tool=tool)) from exc
    if free < 2 * size + 1_000_000_000:
        raise ImageError(t("there is too little free space for the copy that {tool} makes of it for a moment", tool=tool))


@asks
def unpacked(tool: str, image: Image, sure: bool) -> dict[str, Any]:
    _room(tool, image, sure)
    with tempfile.TemporaryDirectory(prefix=f"nopeday-{OWN}-") as name:
        work = Path(name)
        (work / "store").mkdir()
        found = _save(tool, image, work / "store", set())
        if found.wanting:
            # Installers such as uv, bun and pnpm link files from their cache, which came earlier in the stream.
            shutil.rmtree(work / "store")
            (work / "store").mkdir()
            found = _save(tool, image, work / "store", set(found.wanting.values()))
        data = _contents(found.files, work)
        data["unread"] += ["/" + p for p in [*found.wanting, *found.large]]
    return json.loads(json.dumps(data))


def as_machine(image: Image, data: dict[str, Any]) -> judge.Machine:
    inventory = Inventory(roots=[image.name], complete=bool(data["complete"]), unread=list(data["unread"]))
    for ecosystem, name, path, root, version, repos, tested, calls_itself, owner in data["copies"]:
        inventory.add(Copy(ecosystem, name, path, root, version, set(repos), calls_itself,
                           tuple(owner) if owner else None, tested))  # fmt: skip
    own = {k: [Installed(**e) for e in v] for k, v in data["packages"].items()}
    system = tuple(data["system"]) if data["system"] else None
    m = judge.Machine(
        inventory, [], own or None, system, "", image=image.name, in_use=image.in_use, exposed=image.exposed
    )
    if not own and not inventory.copies:
        m.errors.append(t("no package list was found in it"))
    elif gap := judge.system_gap(m):
        m.errors.append(gap)
    m.errors += judge.inventory_gaps(inventory)
    return m


def read(client: Client, every: bool) -> tuple[list[judge.Machine], list[str]]:
    """(images as machines, what could not be read)."""
    gaps: list[str] = []
    jobs: dict[str, tuple[str, Image]] = {}
    for tool in programs():
        try:
            for image in listed(tool, every):
                known = jobs.setdefault(image.ident, (tool, image))[1]
                known.in_use |= image.in_use  # Docker may only store what Podman runs
                known.exposed |= image.exposed
        except (ImageError, ValueError, TypeError, AttributeError) as exc:
            gaps.append(t("containers could not be listed: {error}", error=f"{tool}: {exc}"))

    def load(job: tuple[str, Image]) -> judge.Machine | None:
        tool, image = job
        try:
            return as_machine(image, _load(client, tool, image))
        except Exception as exc:  # an image is somebody else's work; it must not end the check
            gaps.append(t("the image {name} could not be read: {error}", name=image.name, error=exc))
            return None

    with ThreadPoolExecutor(3) as pool:
        machines = [m for m in pool.map(load, jobs.values()) if m]
    return machines, gaps
