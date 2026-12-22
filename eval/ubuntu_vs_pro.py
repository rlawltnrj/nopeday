"""Compares the Ubuntu verdicts with `pro fix --dry-run` on random CVEs: python eval/ubuntu_vs_pro.py [count] [seed]"""

import random
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from nopeday import judge, machine
from nopeday.net import Client
from nopeday.ubuntu import Tracker

count, seed = int(sys.argv[1]) if len(sys.argv) > 1 else 16, int(sys.argv[2]) if len(sys.argv) > 2 else 1
packages, tracker = machine.installed(), Tracker.load(Client(), machine.codename())
m = judge.Machine(machine.Inventory(), [], packages, machine.codename(), "", tracker)
pool = {"fixed": [], "waiting": [], "open": [], "not": []}
for source, entries in packages.items():
    if source.startswith("linux"):
        continue
    for cve in (tracker.packages.get(source) or {}).get("cves") or {}:
        s = tracker.status(source, cve)
        kind = {"vulnerable": "open", "not-vulnerable": "not"}.get(s.state)
        if s.state == "fixed":
            kind = "waiting" if judge.satisfies("ubuntu", entries[0].version, [("<", s.version)]) else "fixed"
        pool.setdefault(kind, []).append(cve)
rng = random.Random(seed)
chosen = [c for k in pool for c in rng.sample(sorted(set(pool[k])), min(count // 4, len(set(pool[k]))))]


def ours(cve):
    states = set()
    for source in tracker.tracked(cve):
        for e in packages.get(source, []):
            if not source.startswith("linux"):
                states.add(judge.judge_package(e, tracker.status(source, cve), m, usage=False).state)
    return "affected" if "vulnerable" in states else "unknown" if "unknown" in states else "ok"


def pro(cve):
    try:
        text = subprocess.run(["pro", "fix", "--dry-run", cve], capture_output=True, text=True, timeout=110).stdout
    except subprocess.TimeoutExpired:
        return "no answer"
    if re.search(r"apt install|not attached|still affected|not available|needed|deferred|ignored|vulnerable", text):
        return "affected"
    return "ok" if re.search(r"already installed|does not affect|No affected", text) else "no answer"


with ThreadPoolExecutor(8) as ex:
    theirs = list(ex.map(pro, chosen))
same = 0
for cve, t in zip(chosen, theirs, strict=True):
    o = ours(cve)
    same += o == t
    print(cve, "nopeday:", o, "| pro fix:", t, "" if o == t else "  <-- differs")
answered = sum(t != "no answer" for t in theirs)
print(f"\nagree {same}/{answered} (no answer from pro: {len(chosen) - answered})")
