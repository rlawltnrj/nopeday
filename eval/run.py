"""Scores stopgap against an answer key: python eval/run.py dev|test. Prints every disagreement."""

import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from stopgap import judge
from stopgap.cli import read_machine
from stopgap.net import Client
from stopgap.record import Collector

key = json.loads((Path(__file__).parent / "local" / f"{sys.argv[1]}.json").read_text())
client = Client(token=os.environ.get("GITHUB_TOKEN"))
m = read_machine(client, None, 90)


def one(cve):
    record = Collector(client, m.tracker).collect(cve)
    report = judge.judge(record, m)
    return (
        cve,
        {f.where for f in report.findings if f.kind != "ubuntu" and f.state == "vulnerable"},
        report,
        record.errors,
    )


with ThreadPoolExecutor(6) as pool:
    results = list(pool.map(one, key))
right = false_safe = false_alarm = 0
for cve, got, report, errors in results:
    want = set(key[cve])
    want = {p for p in want if "/node_modules/" in p or "/lib/python" in p}
    missed, extra = want - got, got - want
    right += not missed and not extra
    calm = report.verdict in (judge.FIXED, judge.ABSENT)
    false_safe += bool(want) and calm
    false_alarm += bool(got) and not want
    if missed or extra or errors:
        print(f"{cve}: verdict {report.verdict}, want {len(want)}, missed {len(missed)}, extra {len(extra)} {errors}")
        for tag, paths in (("missed", missed), ("extra", extra)):
            for p in sorted(paths)[:3]:
                print(
                    "   ", tag, p, next((f"{f.version} {f.state} {f.why}" for f in report.findings if f.where == p), "")
                )
print(
    f"\n{sys.argv[1]}: exact {right}/{len(key)}, called safe but affected {false_safe}, alarm without cause {false_alarm}"
)
