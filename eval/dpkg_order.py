"""Compares cmp_dpkg with dpkg itself: every version installed here, the fixed versions, and mutations of them."""

import json
import lzma
import random
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from nopeday import machine
from nopeday.versions import cmp_dpkg

rng = random.Random(7)
pool = {e.version for v in machine.installed().values() for e in v}
raw = lzma.decompress(
    urllib.request.urlopen("https://security-metadata.canonical.com/oval/com.ubuntu.noble.pkg.json.xz").read()
)
for p in json.loads(raw)["packages"].values():
    pool |= set(p.get("source_versions") or {})
pool = sorted(pool)
jobs = []
for _ in range(9000):
    a = rng.choice(pool)
    b = rng.choice(pool) if rng.random() < 0.2 else a
    for _ in range(rng.randint(0, 3)):  # the hard cases are versions that differ in one place
        i = rng.randint(1, max(len(b), 1))
        b = (
            b[:i]
            + rng.choice(["~", "+", ".", "a", "Z", "0", "9", "00", "", "-1", "~rc1", "b2"])
            + b[i + rng.randint(0, 1) :]
        )
    jobs.append((a, b))


def real(pair):
    for sign, value in (("lt", -1), ("eq", 0), ("gt", 1)):
        done = subprocess.run(["dpkg", "--compare-versions", pair[0], sign, pair[1]], capture_output=True)
        if done.stderr:
            return None
        if done.returncode == 0:
            return value


with ThreadPoolExecutor(8) as threads:
    truth = list(threads.map(real, jobs))
wrong = [(j, t, cmp_dpkg(*j)) for j, t in zip(jobs, truth, strict=True) if t is not None and cmp_dpkg(*j) != t]
print(f"{sum(t is not None for t in truth)} pairs, {len(wrong)} different", wrong[:5])
