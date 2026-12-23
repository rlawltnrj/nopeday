"""
CVE records from the day they are published.

The package databases (GitHub, OSV) often list a vulnerability days or weeks after its CVE record appears. The
record names a product, not a package, and unrelated products share names. So a record counts for an installed
package only if it names the package in its registry, or the same source repository that the package itself names.
If the package names no repository, or a sister repository of the same owner, it is possible; if it names another
one, it is a different project.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import re
import zipfile
import zlib
from pathlib import Path
from typing import Any

from .machine import Copy, Inventory
from .net import Client, SourceError
from .packages import Unreadable, load_json
from .record import Component, address, norm, ranges, runtime
from .remote import asks

BASE = "https://github.com/CVEProject/cvelistV5/releases/download"
LATEST = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=1"
KEEP = 90 * 86400
MAX_RECORD = 4_000_000
_REPO = re.compile(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?(?:[/#?\s\"'>]|$)", re.IGNORECASE)
_REGISTRY = {
    "npm": re.compile(r"npmjs\.(?:com|org)"),
    "pypi": re.compile(r"pypi\.(?:org|python\.org)"),
    "composer": re.compile(r"packagist\.org"),
    "maven": re.compile(r"maven"),
    "rubygems": re.compile(r"rubygems\.org"),
    "wordpress": re.compile(r"wordpress\.org/(?:plugins|themes)"),
}
_FULL_NAMES = ("composer", "maven")  # these names contain their owner, so sharing one is no accident


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _slim(data: dict[str, Any]) -> dict[str, Any] | None:
    """The parts needed here. One malformed entry must not lose the whole record."""
    meta, cna = data["cveMetadata"], data["containers"].get("cna") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    texts = [str(d.get("value") or "") for d in _dicts(cna.get("descriptions")) if str(d.get("lang")).startswith("en")]
    scores = [
        v for m in _dicts(cna.get("metrics")) for k, v in m.items() if k.startswith("cvssV") and isinstance(v, dict)
    ]
    return {
        "id": str(meta["cveId"]),
        "published": str(meta.get("datePublished") or "")[:10],
        "title": str(cna.get("title") or ""),
        "text": texts[0][:400] if texts else "",
        "severity": str(scores[0].get("baseSeverity") or "").lower() if scores else "",
        "affected": _dicts(cna.get("affected")),
        "references": [str(r.get("url") or "") for r in _dicts(cna.get("references"))],
        "workarounds": [str(w.get("value") or "") for w in _dicts(cna.get("workarounds"))],
    }


def _read(raw: bytes) -> list[dict[str, Any]]:
    out = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for info in archive.infolist():
                if info.file_size > MAX_RECORD or not re.search(r"CVE-[\d-]+\.json$", info.filename):
                    continue
                try:
                    slim = _slim(json.loads(archive.read(info)))
                except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                    continue
                if slim:
                    out.append(slim)
    except (zipfile.BadZipFile, zlib.error, OSError, RuntimeError, EOFError) as exc:
        raise SourceError(f"the daily CVE file could not be read ({type(exc).__name__})") from exc
    return out


def kept(client: Client, date: dt.date) -> Path:
    return client.cache / f"cves-{date}.json"


def day(client: Client, date: dt.date) -> list[dict[str, Any]] | None:
    """The records published or changed on a finished day. None: the file is not there (yet)."""
    file = kept(client, date)
    try:
        return json.loads(file.read_text())
    except (OSError, ValueError):
        pass
    raw = client.fetch(f"{BASE}/cve_{date}_at_end_of_day/{date}_delta_CVEs_at_end_of_day.zip", ttl=0, timeout=60)
    if raw is None:
        return None
    records = _read(raw)
    # Only what was new around that day; the rest are old records with a changed word.
    records = [r for r in records if r["published"] >= str(date - dt.timedelta(days=2))]
    client.keep(file, json.dumps(records).encode())
    return records


def today_so_far(client: Client) -> list[dict[str, Any]]:
    release = client.get(LATEST)
    for asset in (release[0].get("assets") or []) if isinstance(release, list) and release else []:
        url = str(asset.get("browser_download_url") or "")
        if url.startswith(BASE + "/") and "_delta_CVEs_at_" in url:
            return _read(client.fetch(url, ttl=0, timeout=60) or b"")
    return []


def repositories(copy: Copy) -> set[str]:
    """The GitHub repositories an installed package names as its own."""
    if copy.repos is not None:
        return copy.repos
    return _named(copy) if copy.ecosystem in ("npm", "pypi") else set()


@asks
def _named(copy: Copy) -> set[str]:
    try:
        if copy.ecosystem == "npm":
            data = load_json(os.path.join(copy.path, "package.json"))
            text = " ".join(json.dumps(data.get(k)) for k in ("repository", "homepage", "bugs"))
            short = data.get("repository")
            short = short.get("url") if isinstance(short, dict) else short
            if m := re.fullmatch(r"(?:github:)?([\w.-]+/[\w.-]+)", str(short)):
                text += f" github.com/{m[1]} "  # npm's short form
        else:
            file = Path(copy.path, "METADATA" if copy.path.endswith(".dist-info") else "PKG-INFO")
            head = file.read_text(encoding="utf-8", errors="replace").split("\n\n", 1)[0]
            text = "\n".join(x for x in head.splitlines() if x.startswith(("Home-page:", "Project-URL:")))
    except (OSError, Unreadable, AttributeError):
        return set()
    return {m.lower() for m in _REPO.findall(text)}


CONFIRMED, POSSIBLE, OTHER = "confirmed", "possible", "other"


def _relation(mine: set[str], named: set[str]) -> str:
    if mine & named:
        return CONFIRMED
    if not mine or not named or {r.split("/")[0] for r in mine} & {r.split("/")[0] for r in named}:
        return POSSIBLE
    return OTHER


def _elsewhere(copy: Copy, repos: set[str]) -> str:
    """
    The record gives the address of a package in another registry. What is installed here may still hold the same code,
    as the Python package wasmtime holds the Rust one, but its versions can count differently.
    """
    mine = repositories(copy)
    return POSSIBLE if mine and repos and _relation(mine, repos) != OTHER else OTHER


def match(
    record: dict[str, Any], names: dict[str, list[tuple[str, str]]], inventory: Inventory
) -> list[tuple[Component, list[Copy], str]]:
    """(component, copies, relation) for every installed package this record may be about."""
    urls = " ".join(
        [*record["references"], *(str(a.get("repo") or "") for a in record["affected"] if isinstance(a, dict))]
    )
    repos = {m.lower() for m in _REPO.findall(urls + " ")}
    # One package can be listed several times, once for each series; and by its address, by its name or by the name
    # it has in another registry, which are not equally sure.
    components: dict[tuple[str, str], dict[str, Component]] = {}

    def add(key: tuple[str, str], how: str, product: dict[str, Any]) -> None:
        spans, clear = ranges(product)
        component = components.setdefault(key, {}).setdefault(how, Component(*key, sources={"CVE record"}))
        component.ranges += spans
        component.unreadable |= not clear

    for product in record["affected"]:
        if not isinstance(product, dict):
            continue
        if ("runtime", runtime(product)) in inventory.copies:
            # "node" and "python" are too common as product names; only the projects' own records count for them.
            add(("runtime", runtime(product)), "address", product)
        registry = str(product.get("collectionURL") or "")
        labels = {str(product.get(k) or "") for k in ("packageName", "product")} - {""}
        if place := re.search(r"wordpress\.org/(plugin|theme)s", registry):
            labels = {f"{place[1]}/{product.get('packageName') or ''}"}
        keys = {k for label in labels for form in (label.lower(), norm("pypi", label)) for k in names.get(form, [])}
        # A jar may not say its group: "org.acme:demo" is then known as "?:demo".
        keys |= {("maven", label) for label in labels if ":" in label and inventory.of("maven", label)}
        named = address(product)
        if named:
            exact = [key for key in (named, (named[0], named[1].lower())) if inventory.of(*key)]
            if exact:
                add(exact[0], "address", product)
            else:  # addresses are written in lower case, but "JSONStream" and "jsonstream" can be two packages
                for key in names.get(named[1].lower(), []):
                    if key[0] == named[0]:
                        add(key, "name", product)
            keys = {key for key in keys if key[0] != named[0]}
        for key in keys:
            if key[0] == "runtime":
                continue
            itself = bool(_REGISTRY[key[0]].search(registry))
            if named or registry and not itself and "github.com" not in registry:
                add(key, "elsewhere", product)
            else:
                add(key, "address" if itself or key[0] in _FULL_NAMES else "name", product)
    found = []
    for key, parts in components.items():
        for how, component in parts.items():
            if how == "elsewhere" and "address" in parts:
                continue  # the record names both, each with its own versions
            groups: dict[str, list[Copy]] = {}
            for copy in inventory.of(*key):
                relation = (CONFIRMED if how == "address" else _elsewhere(copy, repos) if how == "elsewhere"
                            else _relation(repositories(copy), repos))  # fmt: skip
                groups.setdefault(relation, []).append(copy)
            found += [(component, group, relation) for relation, group in groups.items()]
    return found


def by_name(inventory: Inventory) -> dict[str, list[tuple[str, str]]]:
    out: dict[str, list[tuple[str, str]]] = {}
    for key in list(inventory.copies):
        out.setdefault(key[1].lower(), []).append(key)
    return out
