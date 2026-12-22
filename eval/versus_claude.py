"""
Is nopeday better than just asking Claude Code? Same model, same question, once with nopeday and once without.

Usage: python eval/versus_claude.py OUT_DIR [MODEL]   (uses eval/local/test.json; spends real usage)
Each run may only read; it is told so, and Edit and Write are switched off.
"""

import json
import random
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from nopeday import judge, machine
from nopeday.net import Client
from nopeday.ubuntu import Tracker

HERE = Path(__file__).parent
SCHEMA = {
    "type": "object",
    "properties": {
        "affected": {"type": "string", "enum": ["yes", "no", "unknown"]},
        "paths": {"type": "array", "items": {"type": "string"}},
        "ubuntu_packages": {"type": "array", "items": {"type": "string"}},
        "fixed_version": {"type": "string"},
    },
    "required": ["affected", "paths", "ubuntu_packages", "fixed_version"],
}
QUESTION = """Is this computer affected by {cve}? Read only: do not install, change, start or attack anything.
Look at Ubuntu packages and at every npm and Python package installed under /home, /opt and /usr/local (all projects,
virtual environments and tool folders; not container images). Answer with:
- affected: "yes" if at least one installed copy has an affected version (whether or not it is running), else "no"
- paths: the full path of every affected npm package folder (.../node_modules/NAME) and every affected Python
  package's .dist-info or .egg-info folder. All of them, not examples.
- ubuntu_packages: the affected Ubuntu source packages
- fixed_version: the version that fixes it"""
TOOL = """

The command `{program} check {cve} --json` compares this CVE with this computer. Use it."""


def ubuntu_questions(seed: int) -> dict[str, str]:
    packages, tracker = machine.installed(), Tracker.load(Client(), machine.codename())
    pool: dict[str, list[str]] = {"yes": [], "no": []}
    for source, entries in packages.items():
        if not source.startswith("linux"):
            for cve in (tracker.packages.get(source) or {}).get("cves") or {}:
                s = tracker.status(source, cve)
                old = s.state == "vulnerable" or (
                    s.state == "fixed" and judge.satisfies("ubuntu", entries[0].version, [("<", s.version)]))  # fmt: skip
                pool["yes" if old else "no"].append(cve)
    rng = random.Random(seed)
    yes, no = set(pool["yes"]), set(pool["no"]) - set(pool["yes"])
    return {c: "yes" for c in rng.sample(sorted(yes), 2)} | {c: "no" for c in rng.sample(sorted(no), 2)}


def ask(cve: str, with_tool: bool, model: str, out: Path) -> dict:
    file = out / f"{cve}-{'tool' if with_tool else 'plain'}.json"
    if not file.exists():
        prompt = QUESTION.format(cve=cve)
        if with_tool:
            prompt += TOOL.format(program=HERE.parent / ".venv/bin/nopeday", cve=cve)
        command = ["claude", "-p", prompt, "--model", model, "--output-format", "json", "--json-schema", json.dumps(SCHEMA),
                   "--allowedTools", "Bash", "Read", "WebSearch", "WebFetch", "--disallowedTools", "Edit", "Write", "NotebookEdit",
                   "--setting-sources", "project", "--strict-mcp-config", "--no-session-persistence", "--max-budget-usd", "3"]  # fmt: skip
        with tempfile.TemporaryDirectory() as empty:
            done = subprocess.run(
                command, capture_output=True, text=True, cwd=empty, timeout=1500, stdin=subprocess.DEVNULL
            )
        file.write_text(done.stdout or json.dumps({"error": done.stderr[-2000:]}))
    try:
        return json.loads(file.read_text())
    except ValueError:
        return {"error": "no JSON"}


def main() -> None:
    out, model = Path(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else "opus"
    out.mkdir(parents=True, exist_ok=True)
    key = json.loads((HERE / "local/test.json").read_text())
    affected, clean = [c for c in key if key[c]][:5], [c for c in key if not key[c]][:4]
    wanted = {c: ("yes", set(key[c])) for c in affected} | {c: ("no", set()) for c in clean}
    wanted |= {c: (answer, None) for c, answer in ubuntu_questions(1103).items()}
    jobs = [(c, tool) for c in wanted for tool in (False, True)]
    with ThreadPoolExecutor(4) as pool:
        answers = dict(zip(jobs, pool.map(lambda j: ask(*j, model, out), jobs), strict=True))
    for tool in (False, True):
        right = complete = safe = 0
        cost = seconds = turns = 0.0
        print("\n" + ("with nopeday" if tool else "plain Claude"))
        for cve, (yes, paths) in wanted.items():
            a = answers[cve, tool]
            got = a.get("structured_output") or {}
            said = got.get("affected", "no answer")
            cost, seconds, turns = (
                cost + a.get("total_cost_usd", 0),
                seconds + a.get("duration_ms", 0) / 1000,
                turns + a.get("num_turns", 0),
            )
            right += said == yes
            safe += yes == "yes" and said == "no"
            note = ""
            if paths is not None:
                mine = {p.rstrip("/") for p in got.get("paths", []) if not p.startswith("/usr/lib/python3")}
                complete += mine == paths
                note = f"paths {len(mine & paths)}/{len(paths)}, extra {len(mine - paths)}"
            print(
                f"  {cve}: want {yes}, said {said} {note} ({a.get('duration_ms', 0) / 1000:.0f} s) {a.get('error', '')}"[
                    :200
                ]
            )
        n = len(wanted)
        print(f"  verdict right {right}/{n}; wrongly safe {safe}; every path right {complete}/{len(affected) + len(clean)}; "
              f"average {seconds / n:.0f} s, {turns / n:.1f} turns, ${cost / n:.2f}")  # fmt: skip


main()
