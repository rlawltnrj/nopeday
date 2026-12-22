"""
Every known vulnerability of any age, and every known malicious package, from OSV's public archives.

There is one file per ecosystem, the same for everybody. It is turned into a small local database and looked
up here, so no request ever names a package.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, TypeVar

from .net import Client, SourceError
from .record import RUNTIMES, norm

URL = "https://storage.googleapis.com/osv-vulnerabilities/{}/all.zip"
FILES = {"npm": "npm", "pypi": "PyPI", "composer": "Packagist", "maven": "Maven", "rubygems": "RubyGems",
         "wordpress": "WordPress", "runtime": "Bitnami"}  # fmt: skip
T = TypeVar("T")
MAX_AGE = 3 * 86400  # newer vulnerabilities are read from the daily lists
MAX_ZIP = 1_500_000_000
MAX_ENTRY = 20_000_000
FORMAT = 3


def _slim(data: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """(package, entry) for each package of one OSV record."""
    if data.get("withdrawn"):
        return
    packages: dict[str, list[dict[str, Any]]] = {}
    for a in data.get("affected") or []:
        package = a.get("package") or {}
        ecosystem, name = str(package.get("ecosystem") or ""), str(package.get("name") or "")
        if not name or ecosystem == "Bitnami" and name not in RUNTIMES:
            continue
        ranges = [{"type": r["type"], "events": r["events"]} for r in a.get("ranges") or []
                  if r.get("type") in ("SEMVER", "ECOSYSTEM") and r.get("events")]  # fmt: skip
        part: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": name}, "ranges": ranges}
        if a.get("versions"):  # some entries list versions that their ranges leave out
            part["versions"] = a["versions"]
        packages.setdefault(_key(ecosystem, name), []).append(part)
    own = data.get("database_specific") or {}
    short = {
        "id": str(data["id"]),
        "aliases": [str(x) for x in data.get("aliases") or []],
        "summary": str(data.get("summary") or data.get("details") or "")[:200],
        "published": str(data.get("published") or "")[:10],
        "severity": str(own.get("severity") or "").lower() or _severity(data.get("severity")),
    }
    for key, affected in packages.items():
        yield key, short | {"affected": affected}


def _severity(scores: Any) -> str:
    """The word for a CVSS 3 vector. Its impact and reach are enough to sort by; nothing is decided with it."""
    for s in scores if isinstance(scores, list) else []:
        parts = dict(p.split(":", 1) for p in str(s.get("score") or "").split("/") if ":" in p)
        if not str(s.get("type") or "").startswith("CVSS_V3"):
            continue
        score = cvss3(parts)
        if score is not None:
            return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    return ""


def cvss3(p: dict[str, str]) -> float | None:
    """The CVSS 3.1 base score."""
    try:
        changed = p["S"] == "C"
        impact = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - impact[p["C"]]) * (1 - impact[p["I"]]) * (1 - impact[p["A"]])
        hurt = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        rights = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[p["PR"]]
        reach = 8.22 * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[p["AV"]] * {"L": 0.77, "H": 0.44}[p["AC"]]
        reach *= rights * {"N": 0.85, "R": 0.62}[p["UI"]]
    except KeyError:
        return None
    if hurt <= 0:
        return 0.0
    total = min((1.08 if changed else 1) * (hurt + reach), 10)
    return -int(-total * 10 // 1) / 10 if total * 10 % 1 else total


def _key(ecosystem: str, name: str) -> str:
    kind, _, part = ecosystem.partition(":")
    if kind == "WordPress":
        return f"{part.lower()}/{name}" if part in ("Plugin", "Theme") else "core"
    return norm({"PyPI": "pypi", "Packagist": "composer"}.get(kind, ""), name)


def _build(source: Path, target: Path) -> None:
    db = sqlite3.connect(target)
    try:
        db.execute("CREATE TABLE entries (package TEXT NOT NULL, data TEXT NOT NULL)")
        with zipfile.ZipFile(source) as archive:

            def rows() -> Iterator[tuple[str, str]]:
                for info in archive.infolist():
                    if info.file_size > MAX_ENTRY or not info.filename.endswith(".json"):
                        continue
                    try:
                        found = list(_slim(json.loads(archive.read(info))))
                    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                        continue
                    yield from ((key, json.dumps(entry, separators=(",", ":"))) for key, entry in found)

            db.executemany("INSERT INTO entries VALUES (?, ?)", rows())
        db.execute("CREATE INDEX by_package ON entries (package)")
        db.execute(f"PRAGMA user_version = {FORMAT}")
        db.commit()
    finally:
        db.close()


def _usable(path: Path) -> bool:
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            return db.execute("PRAGMA user_version").fetchone()[0] == FORMAT
        finally:
            db.close()
    except sqlite3.Error:
        return False


def prepare(client: Client, ecosystem: str) -> tuple[Path, str]:
    """(database, a warning or ""). An old database is better than none, but it is said."""
    path = client.cache / f"osv-{ecosystem}.sqlite"
    there = path.exists() and _usable(path)
    age = time.time() - path.stat().st_mtime if there else 0
    if there and 0 <= age < MAX_AGE:
        return path, ""
    client.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw, new = (path.with_name(f"{path.name}.{os.getpid()}.{end}") for end in ("zip.part", "part"))
    try:
        client.download(URL.format(FILES[ecosystem]), raw, MAX_ZIP)
        _build(raw, new)
        new.replace(path)
    except (SourceError, OSError, zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, sqlite3.Error) as exc:
        if there:
            return path, f"{exc}; its list from {int(age // 86400)} days ago was used"
        raise SourceError(str(exc)) from exc
    finally:
        raw.unlink(missing_ok=True)
        new.unlink(missing_ok=True)
    return path, ""


def look_up(path: Path, names: Iterable[str]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        for name in names:
            rows = db.execute("SELECT data FROM entries WHERE package = ?", (name,)).fetchall()
            if rows:
                out[name] = [json.loads(r[0]) for r in rows]
    finally:
        db.close()
    return out


def ask(client: Client, ecosystem: str, question: Callable[[Path], T]) -> tuple[T, str]:
    """(answer, a warning or ""). A damaged database is thrown away and built once more."""
    path, warning = prepare(client, ecosystem)
    try:
        return question(path), warning
    except (sqlite3.Error, ValueError):
        path.unlink(missing_ok=True)
    path, warning = prepare(client, ecosystem)
    try:
        return question(path), warning
    except (sqlite3.Error, ValueError) as exc:
        raise SourceError(f"{path.name}: {type(exc).__name__}") from exc


def artifacts(path: Path, names: set[str]) -> set[str]:
    """Full Maven names (group:artifact) in the archive for bare artifact names."""
    if not names:
        return set()
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        every = [r[0] for r in db.execute("SELECT DISTINCT package FROM entries")]
    finally:
        db.close()
    return {p for p in every if p.split(":")[-1] in names}


def merged(entries: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """
    Entries about the same vulnerability together: GHSA-... and PYSEC-... often describe one CVE. An entry that names
    several CVEs ties them together although each has its own range; then every CVE with an entry of its own stands alone.
    """
    out = []
    for group in _joined(entries):
        cves = {e["id"]: {i for i in (e["id"], *e["aliases"]) if i.startswith("CVE-")} for e in group}
        if len(set().union(*cves.values())) < 2:
            out.append(group)
            continue
        single: dict[str, list[dict[str, Any]]] = {}
        for e in group:
            if len(cves[e["id"]]) == 1:
                single.setdefault(*cves[e["id"]], []).append(e)
        out += single.values()
        for e in group:
            left = cves[e["id"]] - single.keys()
            if len(cves[e["id"]]) != 1 and (left or not cves[e["id"]]):
                aliases = [i for i in e["aliases"] if not i.startswith("CVE-") or i in left]
                out.append([e | {"aliases": aliases}])
    return out


def _joined(entries: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    groups: list[tuple[set[str], list[dict[str, Any]]]] = []
    for entry in entries:
        ids = {entry["id"], *entry["aliases"]}
        same = [g for g in groups if g[0] & ids]
        joined = [e for g in same for e in g[1]] + [entry]
        groups = [g for g in groups if g not in same]
        groups.append((ids.union(*(g[0] for g in same)), joined))
    return [g[1] for g in groups]
