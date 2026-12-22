"""
Container images, read through `docker image save` (or podman). Nothing is started, pulled or changed.

Only the package lists are kept from the stream. They go through the same readers as the machine itself.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import json
import os
import posixpath
import re
import shutil
import subprocess
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from . import fresh, judge, machine, packages
from .lang import t
from .machine import Installed, Inventory
from .net import Client
from .packages import Copy

FORMAT = 3
MAX_FILE = 200_000_000
MAX_TOTAL = 3_000_000_000
LONGEST = 600
SYSTEM = {"etc/os-release", "usr/lib/os-release", "var/lib/dpkg/status", "lib/apk/db/installed",
          "usr/lib/apk/db/installed"}  # fmt: skip
WANTED = re.compile("|".join(fnmatch.translate(p) for p in (
    "var/lib/dpkg/status.d/*", "*node_modules/*/package.json", "*.dist-info/METADATA", "*.egg-info/PKG-INFO",
    "*.egg-info", "*/composer/installed.json", "*/specifications/*.gemspec", "*.jar", "*.war",
    *packages.HEADERS, "*wp-includes/version.php", "*wp-content/plugins/*.php", "*wp-content/plugins/*/readme.txt",
    "*wp-content/themes/*/readme.txt", "*wp-content/themes/*/style.css",
)))  # fmt: skip


class ImageError(Exception):
    pass


@dataclass
class Image:
    ident: str
    name: str
    in_use: bool = False
    exposed: bool = False


def program() -> str | None:
    return next((p for p in ("docker", "podman") if shutil.which(p)), None)


def _run(*args: str) -> str:
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=60, check=False)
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
    return [i for i in found.values() if re.fullmatch(r"[0-9a-f]{12,64}", i.ident)]


# --- the stream --------------------------------------------------------------------------------------


@dataclass
class _Layer:
    files: dict[str, Path] = field(default_factory=dict)
    links: dict[str, str] = field(default_factory=dict)
    gone: set[str] = field(default_factory=set)
    emptied: set[str] = field(default_factory=set)


def _read_layer(stream: IO[bytes], store: Path, budget: list[int]) -> _Layer:
    layer = _Layer()
    with tarfile.open(fileobj=stream, mode="r|*") as tar:
        for member in tar:
            path = posixpath.normpath("/" + member.name).lstrip("/")
            folder, base = posixpath.split(path)
            if base == ".wh..wh..opq":
                layer.emptied.add(folder)
            elif base.startswith(".wh."):
                layer.gone.add(posixpath.join(folder, base[4:]))
            elif path in SYSTEM or WANTED.fullmatch(path):
                if member.issym():
                    layer.links[path] = member.linkname
                if not member.isfile() or member.size > MAX_FILE:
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


def _unpack(stream: IO[bytes], store: Path) -> dict[str, Path]:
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
                    layers[member.name] = _read_layer(content, store, budget)
                except tarfile.ReadError:
                    continue  # a description, not a layer
    if not order or any(name not in layers for name in order):
        raise ImageError("its layers could not be read")
    files: dict[str, Path] = {}
    for layer in (layers[name] for name in order):
        for path in list(files):
            parents = {path, *_parents(path)}
            if parents & layer.gone or parents & layer.emptied:
                del files[path]
        files |= layer.files
    return files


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


def _contents(files: dict[str, Path], work: Path) -> dict[str, Any]:
    tree = work / "tree"
    for path, stored in files.items():
        if path in SYSTEM or path.startswith("var/lib/dpkg/"):
            continue
        target = tree / path
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            stored.replace(target)
        except OSError:
            continue  # a file where another layer has a folder
    tree.mkdir(exist_ok=True)
    found = machine.inventory([str(tree)], LONGEST)
    prefix = str(tree.resolve())
    copies = []
    for group in found.copies.values():
        for copy in group:
            if machine.read_version(copy):
                repos = sorted(fresh.repositories(copy))
                paths = (copy.path.removeprefix(prefix) or "/", copy.root.removeprefix(prefix) or "/")
                copies.append([copy.ecosystem, copy.name, *paths, copy.version, repos, copy.tested])
    release = next((files[n] for n in ("etc/os-release", "usr/lib/os-release") if n in files), None)
    apk = _text(files, "lib/apk/db/installed", "usr/lib/apk/db/installed")
    status = "\n\n".join([_text(files, "var/lib/dpkg/status"),
                          *(p.read_text("utf-8", "replace") for n, p in sorted(files.items())
                            if n.startswith("var/lib/dpkg/status.d/") and not n.endswith(".md5sums"))])  # fmt: skip
    system = machine.apk_installed(apk) if apk else dpkg_status(status)
    return {
        "format": FORMAT,
        "system": machine.system(str(release)) if release else None,
        "packages": {k: [dataclasses.asdict(e) for e in v] for k, v in system.items()},
        "copies": copies,
        "complete": found.complete,
    }


def _load(client: Client, tool: str, image: Image) -> dict[str, Any]:
    """An image never changes under its ID, so it is read once."""
    kept = client.cache / f"image-{image.ident}.json"
    try:
        data = json.loads(kept.read_text())
        if data.get("format") == FORMAT:
            os.utime(kept)
            return data
    except (OSError, ValueError, AttributeError):
        pass
    with tempfile.TemporaryDirectory(prefix="nopeday-") as name:
        work = Path(name)
        (work / "store").mkdir()
        with subprocess.Popen([tool, "image", "save", image.ident], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process:  # fmt: skip
            try:
                files = _unpack(process.stdout, work / "store")  # type: ignore[arg-type]
            except (tarfile.TarError, OSError, ValueError, KeyError, IndexError, TypeError, EOFError) as exc:
                raise ImageError(type(exc).__name__) from exc
            finally:
                process.kill()
        data = _contents(files, work)
    client.keep(kept, json.dumps(data).encode())
    return data


def as_machine(image: Image, data: dict[str, Any]) -> judge.Machine:
    inventory = Inventory(roots=[image.name], complete=bool(data["complete"]))
    for ecosystem, name, path, root, version, repos in data["copies"]:
        inventory.add(Copy(ecosystem, name, path, root, version, set(repos)))
    own = {k: [Installed(**e) for e in v] for k, v in data["packages"].items()}
    system = tuple(data["system"]) if data["system"] else None
    m = judge.Machine(inventory, [], own, system, "", image=image.name, in_use=image.in_use, exposed=image.exposed)
    if not own and not inventory.copies:
        m.errors.append(t("no package list was found in it"))
    return m


def read(client: Client, every: bool) -> tuple[list[judge.Machine], list[str]]:
    """(images as machines, what could not be read)."""
    tool = program()
    if tool is None:
        return [], []
    try:
        images = listed(tool, every)
    except (ImageError, ValueError, TypeError, AttributeError) as exc:
        return [], [t("containers could not be listed: {error}", error=exc)]
    gaps: list[str] = []

    def load(image: Image) -> judge.Machine | None:
        try:
            return as_machine(image, _load(client, tool, image))
        except (ImageError, OSError, KeyError, TypeError, ValueError) as exc:
            gaps.append(t("the image {name} could not be read: {error}", name=image.name, error=exc))
            return None

    with ThreadPoolExecutor(3) as pool:
        machines = [m for m in pool.map(load, images) if m]
    return machines, gaps
