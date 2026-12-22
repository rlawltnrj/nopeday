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
import re
import zipfile
from pathlib import Path
from typing import Any

from .machine import Copy, Inventory
from .net import Client, SourceError
from .record import Component, norm
from .versions import BadVersion, Constraint, parse_range

BASE = "https://github.com/CVEProject/cvelistV5/releases/download"
LATEST = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=1"
KEEP = 60 * 86400
MAX_RECORD = 4_000_000
_REPO = re.compile(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?(?:[/#?\s\"'>]|$)", re.IGNORECASE)
_REGISTRY = {"npm": re.compile(r"npmjs\.(?:com|org)"), "pypi": re.compile(r"pypi\.(?:org|python\.org)")}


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
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
                if slim:
                    out.append(slim)
    except (zipfile.BadZipFile, OSError) as exc:
        raise SourceError(f"the daily CVE file could not be read ({type(exc).__name__})") from exc
    return out


def day(client: Client, date: dt.date) -> list[dict[str, Any]] | None:
    """The records published or changed on a finished day. None: the file is not there (yet)."""
    kept = client.cache / f"cves-{date}.json"
    try:
        return json.loads(kept.read_text())
    except (OSError, ValueError):
        pass
    raw = client.fetch(f"{BASE}/cve_{date}_at_end_of_day/{date}_delta_CVEs_at_end_of_day.zip", ttl=0, timeout=60)
    if raw is None:
        return None
    records = _read(raw)
    # Only what was new around that day; the rest are old records with a changed word.
    records = [r for r in records if r["published"] >= str(date - dt.timedelta(days=2))]
    client.keep(kept, json.dumps(records).encode())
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
    try:
        if copy.ecosystem == "npm":
            data = json.loads(Path(copy.path, "package.json").read_text(encoding="utf-8"))
            text = " ".join(json.dumps(data.get(k)) for k in ("repository", "homepage", "bugs"))
            short = data.get("repository")
            short = short.get("url") if isinstance(short, dict) else short
            if m := re.fullmatch(r"(?:github:)?([\w.-]+/[\w.-]+)", str(short)):
                text += f" github.com/{m[1]} "  # npm's short form
        else:
            file = Path(copy.path, "METADATA" if copy.path.endswith(".dist-info") else "PKG-INFO")
            head = file.read_text(encoding="utf-8", errors="replace").split("\n\n", 1)[0]
            text = "\n".join(x for x in head.splitlines() if x.startswith(("Home-page:", "Project-URL:")))
    except (OSError, ValueError, AttributeError):
        return set()
    return {m.lower() for m in _REPO.findall(text)}


CONFIRMED, POSSIBLE, OTHER = "confirmed", "possible", "other"


def _relation(mine: set[str], named: set[str]) -> str:
    if mine & named:
        return CONFIRMED
    if not mine or not named or {r.split("/")[0] for r in mine} & {r.split("/")[0] for r in named}:
        return POSSIBLE
    return OTHER


def ranges(product: dict[str, Any]) -> tuple[list[list[Constraint]], bool]:
    """(affected ranges, whether every entry could be read)."""
    out: list[list[Constraint]] = []
    clear = True
    for v in product.get("versions") or []:
        if not isinstance(v, dict) or v.get("status", "affected") != "affected":
            continue
        start = str(v.get("version") or "").strip()
        end = next(
            ((op, str(v[k]).strip()) for k, op in (("lessThan", "<"), ("lessThanOrEqual", "<=")) if v.get(k)), None
        )
        try:
            if re.search(r"[<>=]", start):
                out.append(parse_range(start))
            elif v.get("versionType") == "git" or start.lower() in ("n/a", "unspecified", "") and not end:
                clear = False
            else:
                low = [] if start in ("0", "*", "", "n/a", "unspecified") else [(">=" if end else "=", start)]
                high = [end] if end and end[1] != "*" else []
                out.append([*low, *high])
        except BadVersion:
            clear = False
    if product.get("defaultStatus") == "affected" and not out:
        clear = False
    return out, clear and bool(out)


def match(
    record: dict[str, Any], names: dict[str, list[tuple[str, str]]], inventory: Inventory
) -> list[tuple[Component, list[Copy], str]]:
    """(component, copies, relation) for every installed package this record may be about."""
    found = []
    seen = set()
    urls = " ".join(
        [*record["references"], *(str(a.get("repo") or "") for a in record["affected"] if isinstance(a, dict))]
    )
    repos = {m.lower() for m in _REPO.findall(urls + " ")}
    for product in record["affected"]:
        if not isinstance(product, dict):
            continue
        labels = {str(product.get(k) or "").lower() for k in ("packageName", "product")} - {""}
        for key in {k for label in labels for k in names.get(label, []) + names.get(norm("pypi", label), [])} - seen:
            seen.add(key)
            copies = inventory.copies[key]
            registry = str(product.get("collectionURL") or "")
            if registry and not _REGISTRY[key[0]].search(registry) and "github.com" not in registry:
                continue  # it says itself that it is a package of another ecosystem
            named = bool(_REGISTRY[key[0]].search(registry))
            spans, clear = ranges(product)
            component = Component(key[0], key[1], spans, unreadable=not clear, sources={"CVE record"})
            groups: dict[str, list[Copy]] = {}
            for copy in copies:
                groups.setdefault(CONFIRMED if named else _relation(repositories(copy), repos), []).append(copy)
            found += [(component, group, relation) for relation, group in groups.items()]
    return found


def by_name(inventory: Inventory) -> dict[str, list[tuple[str, str]]]:
    out: dict[str, list[tuple[str, str]]] = {}
    for key in list(inventory.copies):
        out.setdefault(key[1].lower(), []).append(key)
    return out
