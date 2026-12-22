"""How each kind of package looks on a disk. Every reader returns what it is sure of and never raises."""

from __future__ import annotations

import io
import json
import os
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

MAX_TEXT = 200_000
MAX_NESTED = 150_000_000


@dataclass
class Copy:
    ecosystem: str
    name: str
    path: str
    root: str  # the project or environment it belongs to
    version: str | None = None
    # Its source repositories when they were read earlier; for a jar known by its file name, where its classes are.
    repos: set[str] | None = None
    tested: str = ""  # the newest WordPress a plugin or theme says it was tested with, which tells its age


def _read(path: str, limit: int = MAX_TEXT) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def composer(path: str) -> list[Copy]:
    """vendor/composer/installed.json of a PHP project."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        entries = data.get("packages") if isinstance(data, dict) else data
        vendor = os.path.dirname(os.path.dirname(path))
        return [Copy("composer", str(p["name"]).lower(), os.path.join(vendor, str(p["name"])), os.path.dirname(vendor),
                     str(p.get("version") or "") or None)
                for p in entries if isinstance(p, dict) and p.get("name")]  # fmt: skip
    except (OSError, ValueError, TypeError, AttributeError):
        return []


HEADERS = ("*/include/python3*/patchlevel.h", "*/include/node/node_version.h", "*/php/main/php_version.h")


def runtime(path: str) -> Copy | None:
    """Python, Node.js or PHP itself, installed without the system's package manager; its headers name the version."""
    text = _read(path)
    if path.startswith("/usr/include/") or "/pkgs/" in path:
        return None  # the system's own package, or a download
    if m := re.search(r'^#define PY_VERSION\s+"([\w.]+?)\+?"', text, re.MULTILINE):
        name, version = "python", m[1]
    elif m := re.search(r'^#define PHP_VERSION\s+"([\w.]+)', text, re.MULTILINE):
        name, version = "php", m[1]
    else:
        parts = [
            re.search(rf"^#define NODE_{k}_VERSION\s+(\d+)", text, re.MULTILINE) for k in ("MAJOR", "MINOR", "PATCH")
        ]
        if not all(parts):
            return None
        name, version = "node", ".".join(p[1] for p in parts if p)
    root = path.split("/include/")[0] or "/"
    return Copy("runtime", name, root, root, version)


def gem(path: str) -> Copy | None:
    """specifications/NAME-VERSION[-PLATFORM].gemspec"""
    m = re.fullmatch(r"(.+?)-(\d+(?:\.\w+)*)(?:-[\w-]+)?\.gemspec", os.path.basename(path))
    return Copy("rubygems", m[1], path, os.path.dirname(os.path.dirname(path)), m[2]) if m else None


def _header(text: str, name: str) -> str | None:
    m = re.search(rf"^[ \t/*#@]*{name}:[ \t]*(\S[^\r\n*]*)", text[:8192], re.IGNORECASE | re.MULTILINE)
    return m[1].strip() if m else None


def wordpress(site: str) -> list[Copy]:
    """WordPress itself, its plugins and its themes. The folder name is the name on wordpress.org."""
    version = re.search(r"\$wp_version\s*=\s*'([^']+)'", _read(os.path.join(site, "wp-includes/version.php")))
    out = [Copy("wordpress", "core", site, site, version[1] if version else None)]
    for kind in ("plugins", "themes"):
        base = os.path.join(site, "wp-content", kind)
        try:
            entries = sorted(os.scandir(base), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            if kind == "plugins" and e.is_file() and e.name.endswith(".php") and e.name != "index.php":
                files, slug = [e.path], e.name[:-4]
            elif e.is_dir():
                slug = e.name
                try:
                    names = sorted(os.listdir(e.path), key=lambda n: (n != f"{e.name}.php", n))
                except OSError:
                    names = []
                files = [os.path.join(e.path, n) for n in names if n.endswith(".php") or n == "style.css"]
            else:
                continue
            if kind == "themes":
                files = [f for f in files if f.endswith("/style.css")]
            found, tested = None, _header(_read(os.path.join(e.path, "readme.txt"), 8192), "Tested up to")
            for f in files[:60]:
                text = _read(f, 8192)
                if _header(text, "Plugin Name" if kind == "plugins" else "Theme Name"):
                    found, tested = _header(text, "Version"), tested or _header(text, "Tested up to")
                    break
            out.append(Copy("wordpress", f"{kind[:-1]}/{slug}", e.path, site, found, tested=tested or ""))
    return out


def _properties(text: str) -> dict[str, str]:
    pairs = (line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))
    return {k.strip(): v.strip() for k, v in pairs}


def java_archive(path: str, data: bytes | None = None, shown: str | None = None, depth: int = 0) -> list[Copy]:
    """
    The Maven packages in a .jar or .war, including jars packed inside it. A jar without Maven's own notes is
    known only by its file name; its group is then "?".
    """
    shown = shown or path
    out = []
    folders: set[str] = set()
    try:
        with zipfile.ZipFile(io.BytesIO(data) if data is not None else path) as archive:
            for info in archive.infolist():
                name = info.filename
                if name.endswith(".class") and name.count("/") > 1:
                    folders.add("/".join(name.removeprefix("BOOT-INF/classes/").split("/")[:2]))
                if (
                    name.startswith("META-INF/maven/")
                    and name.endswith("/pom.properties")
                    and info.file_size < MAX_TEXT
                ):
                    p = _properties(archive.read(info).decode("utf-8", "replace"))
                    if p.get("groupId") and p.get("artifactId"):
                        ident = f"{p['groupId']}:{p['artifactId']}"
                        out.append(Copy("maven", ident, shown, os.path.dirname(path), p.get("version")))
                elif name.endswith(".jar") and depth < 2 and info.file_size < MAX_NESTED:
                    out += java_archive(path, archive.read(info), f"{shown}!/{name}", depth + 1)
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError):
        pass
    own = os.path.basename(shown)
    if (m := re.fullmatch(r"(.+?)-(\d[\w.+-]*)\.(?:jar|war)", own)) and not any(
        c.path == shown and c.name.endswith(f":{m[1]}") for c in out
    ):
        out.append(Copy("maven", f"?:{m[1]}", shown, os.path.dirname(path), m[2], folders))
    return out
