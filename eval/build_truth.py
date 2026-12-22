"""
Builds an answer key for this machine without using nopeday's own code.

npm and PyPI: every installed package (plain `find`) against the full public OSV archives, compared with
npm's own `semver` and Python's `packaging`. Ubuntu: what `pro fix --dry-run` says.
The key holds local paths, so it stays in eval/local (ignored by git).

Usage: python eval/build_truth.py OSV_DIR SEMVER_DIR [SEED]   (OSV_DIR holds PyPI.zip and npm.zip)
"""

import collections
import json
import random
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from packaging.version import InvalidVersion, Version

OUT = Path(__file__).parent / "local"
ROOTS = [
    r for r in ("/home", "/root", "/opt", "/srv", "/var/www", "/usr/local", "/usr/lib/node_modules") if Path(r).is_dir()
]


def installed():
    text = subprocess.run(
        [
            "find",
            *ROOTS,
            "-name",
            ".git",
            "-prune",
            "-o",
            "(",
            "-name",
            "package.json",
            "-o",
            "-name",
            "*.dist-info",
            "-o",
            "-name",
            "*.egg-info",
            ")",
            "-print",
        ],
        capture_output=True,
        text=True,
        errors="replace",
    ).stdout
    npm, pypi = collections.defaultdict(list), collections.defaultdict(list)
    for p in text.splitlines():
        parts = p.split("/")
        if p.endswith("/package.json"):
            if "node_modules" not in parts:
                continue
            tail = parts[len(parts) - 1 - parts[::-1].index("node_modules") + 1 : -1]
            if len(tail) == 1 and tail[0][0] not in "@" or len(tail) == 2 and tail[0].startswith("@"):
                try:
                    d = json.load(open(p))
                    if d.get("name") == "/".join(tail):
                        npm[d["name"]].append((str(d.get("version")), p[: -len("/package.json")]))
                except (OSError, ValueError, AttributeError):
                    pass
        elif ("/lib/python" in p and "/pkgs/" not in p or not re.search(r"/(?:pkgs|\.cache)/", p)) and (
            m := re.match(r"(.+?)-(\d[^-]*)", parts[-1].rsplit(".", 1)[0])
        ):
            pypi[re.sub(r"[-_.]+", "-", m[1]).lower()].append((m[2], p))
    return npm, pypi


def advisories(path, names, key):
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            if n.startswith("MAL-"):
                continue
            raw = z.read(n)
            d = json.loads(raw)
            if d.get("withdrawn"):
                continue
            for a in d.get("affected", []):
                name = a.get("package", {}).get("name", "")
                if key(name) in names:
                    yield d, key(name), a


def cves(d):
    """An advisory about several CVEs does not say which version fixes which of them, so it is no key."""
    found = {i for i in [d["id"], *d.get("aliases", [])] if i.startswith("CVE-")}
    return sorted(found) if len(found) == 1 else []


def spans(a):
    for r in a.get("ranges", []):
        if r["type"] == "GIT":
            continue
        low = None
        for e in r["events"]:
            if "introduced" in e:
                if low is not None:
                    yield low, None, None
                low = e["introduced"]
            elif low is not None:
                yield low, e.get("fixed"), e.get("last_affected")
                low = None
        if low is not None:
            yield low, None, None


def main():
    osv, semver = Path(sys.argv[1]), sys.argv[2]
    OUT.mkdir(exist_ok=True)
    npm, pypi = installed()
    truth, seen = collections.defaultdict(set), collections.defaultdict(set)
    for d, name, a in advisories(osv / "PyPI.zip", pypi, lambda n: re.sub(r"[-_.]+", "-", n).lower()):
        for cve in cves(d):
            seen[cve].add("pypi")
            for version, path in pypi[name]:
                try:
                    v = Version(version)
                    hit = version in a.get("versions", []) or any(
                        (lo == "0" or v >= Version(lo)) and (not fx or v < Version(fx)) and (not la or v <= Version(la))
                        for lo, fx, la in spans(a)
                    )
                except InvalidVersion:
                    continue
                if hit:
                    truth[cve].add(path)
    jobs = []
    for d, name, a in advisories(osv / "npm.zip", npm, lambda n: n):
        ranges = [
            f">={lo if lo != '0' else '0.0.0-0'}" + (f" <{fx}" if fx else "") + (f" <={la}" if la else "")
            for lo, fx, la in spans(a)
        ]
        for cve in cves(d):
            seen[cve].add("npm")
            for version, path in npm[name]:
                jobs.append([cve, path, version, ranges, version in a.get("versions", [])])
    js = """const s=require(process.argv[1]);const j=JSON.parse(require('fs').readFileSync(0));
    console.log(JSON.stringify(j.filter(([c,p,v,r,e])=>e||r.some(x=>s.satisfies(v,x,{includePrerelease:true}))).map(x=>[x[0],x[1]])))"""
    done = subprocess.run(
        ["node", "-e", js, semver], input=json.dumps(jobs), capture_output=True, text=True, check=True
    )
    for cve, path in json.loads(done.stdout):
        truth[cve].add(path)
    print("packages", len(npm), len(pypi), "CVEs about them", len(seen), "with an affected copy", len(truth))
    (OUT / "all.json").write_text(json.dumps({c: sorted(p) for c, p in truth.items()}))
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 20261223)
    yes, no = sorted(truth), sorted(set(seen) - set(truth))
    rng.shuffle(yes), rng.shuffle(no)
    pick = lambda a, b: {c: sorted(truth.get(c, [])) for c in yes[a:b] + no[a:b]}  # noqa: E731
    (OUT / "dev.json").write_text(json.dumps(pick(0, 15), indent=1))
    (OUT / "test.json").write_text(json.dumps(pick(15, 45), indent=1))
    print("dev 15+15, test", len(yes[15:45]), "+", len(no[15:45]))


main()
