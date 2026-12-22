"""
Compares every npm and Python result of a scan with the independent key of build_truth.py.

Usage: python eval/scan_vs_key.py SCAN.json   (from: nopeday scan --json --no-images)
"""

import json
import sys
from pathlib import Path

scan = json.loads(Path(sys.argv[1]).read_text())
key = {(c, p) for c, paths in json.loads((Path(__file__).parent / "local/all.json").read_text()).items() for p in paths}
hits = [h for h in scan["hits"] if h["finding"]["kind"] in ("npm", "pypi")]
found = {(i, h["finding"]["where"]) for h in hits if h["finding"]["state"] == "vulnerable" for i in h["ids"]}
open_ = {(i, h["finding"]["where"]) for h in hits if h["finding"]["state"] == "unknown" for i in h["ids"]}
several = {i for h in hits if len(h["ids"]) > 1 for i in h["ids"]}
missed, extra = key - found - open_, {f for f in found - key if f[0].startswith("CVE-") and f[0] not in several}
print(
    f"key {len(key)} pairs; found {len(key & found)}; left open {len(key & open_)}; missed {len(missed)}; extra {len(extra)}"
)
for name, pairs in (("missed", missed), ("extra", extra)):
    for cve, path in sorted(pairs)[:12]:
        print(f"  {name}: {cve} {path}")
