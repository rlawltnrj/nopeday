"""
Compares container images with Grype, another scanner with its own code and database. Only what has a fix counts,
because Alpine's data has nothing else.

Usage: python eval/versus_grype.py WORK_DIR IMAGE...
"""

import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path

from nopeday import images, judge, machine, scan
from nopeday.net import Client

work = Path(sys.argv[1]).resolve()
(work / "db").mkdir(parents=True, exist_ok=True)
client = Client(token=os.environ.get("GITHUB_TOKEN"))  # without one, the hourly limit can hide new advisories
known = {i.name: i for i in images.listed("docker", True)}


def grype(image: images.Image) -> dict:
    out = work / f"{image.ident[:12]}.json"
    if not out.exists():
        tar = work / f"{image.ident[:12]}.tar"
        subprocess.run(["docker", "image", "save", "-o", tar, image.ident], check=True)
        done = subprocess.run(["docker", "run", "--rm", "-v", f"{work}:/w:ro", "-v", f"{work}/db:/db", "-e", "GRYPE_DB_CACHE_DIR=/db",
                               "--user", "0", "--tmpfs", "/tmp:exec,size=8g", "anchore/grype", f"docker-archive:/w/{tar.name}",
                               "-o", "json", "--only-fixed", "-q"], capture_output=True, check=True)  # fmt: skip
        out.write_bytes(done.stdout)
        tar.unlink()
    return json.loads(out.read_text())


for name in sys.argv[2:]:
    image = known[name]
    theirs: dict[str, set] = {"system": set(), "other": set()}
    for match in grype(image)["matches"]:
        kind = "system" if match["artifact"]["type"] in ("deb", "apk") else "other"
        ids = [match["vulnerability"]["id"], *(r["id"] for r in match.get("relatedVulnerabilities") or [])]
        cve = next((i for i in ids if i.startswith("CVE-")), ids[0])
        theirs[kind].add(cve)
    box = images.as_machine(image, images._load(client, "docker", image))
    empty = judge.Machine(machine.Inventory(), [], {}, None, "")
    result = scan.scan(client, empty, 14, [box], dt.date.today())
    mine: dict[str, set] = {"system": set(), "other": set()}
    for h in result.hits:
        if h.finding.state == "vulnerable" and (h.finding.fix or h.finding.kind == "runtime"):
            mine["system" if h.finding.kind == "system" else "other"].update(h.ids)
    for _, cves in result.updates.values():
        mine["system"].update(cves)
    print(f"{name}  {box.system}")
    for kind in theirs:
        a, b = mine[kind], theirs[kind]
        print(
            f"  {kind}: both {len(a & b)}, only nopeday {len(a - b)} {sorted(a - b)[:5]}, only Grype {len(b - a)} {sorted(b - a)[:8]}"
        )
