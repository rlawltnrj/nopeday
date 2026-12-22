"""Turns a record and the machine into findings and one verdict. No network and no AI in here."""

from __future__ import annotations

import os
import re
import shlex
import shutil
from dataclasses import dataclass, field

from . import fresh, machine
from .machine import Copy, Installed, Inventory, Process, is_local
from .record import Component, Record
from .ubuntu import Status, Tracker, from_page
from .versions import BadVersion, kernel_status, lowest, satisfies

ACT, RESTART, PRESENT, UNKNOWN, FIXED, ABSENT = "act", "restart", "present", "unknown", "fixed", "absent"
ORDER = [ACT, RESTART, PRESENT, UNKNOWN, FIXED, ABSENT]


@dataclass
class Finding:
    what: str
    where: str
    version: str
    state: str  # vulnerable, fixed, unknown
    running: bool | None = None  # None: could not tell
    network: bool | None = None  # listens beyond this machine
    why: str = ""
    fix: str = ""
    pids: list[int] = field(default_factory=list)
    kind: str = ""
    target: str = ""  # the version the fix leads to
    sure: bool = True  # False: a program of the same project or environment runs, which may not use this package

    @property
    def verdict(self) -> str:
        if self.state == "unknown":
            return UNKNOWN
        if self.state == "stale":
            return RESTART
        if self.state == "fixed":
            return FIXED
        return ACT if self.running else PRESENT


def judge_fresh(copy: Copy, component: Component, relation: str, procs: list[Process]) -> Finding | None:
    """A copy judged by the CVE record alone. A shared name is worth a look, never a verdict."""
    f = judge_copy(copy, component, procs)
    if f is None or relation == fresh.OTHER:
        return None
    if relation == fresh.CONFIRMED:
        f.why += " of the CVE record; the package databases do not list it yet"
    elif f.state == "fixed":
        return None
    else:
        f.state, f.fix = "unknown", ""
        f.why = "it has the name and a version the CVE record gives, but nothing confirms that it is the same project"
    return f


@dataclass
class Machine:
    """What is installed and running, read once."""

    inventory: Inventory
    procs: list[Process]
    packages: dict[str, list[Installed]] | None
    codename: str | None
    kernel: str
    tracker: Tracker | None = None
    errors: list[str] = field(default_factory=list)
    upgrades: dict[str, list[tuple[float, str, str]]] = field(default_factory=dict)


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)  # what could not be checked and might matter
    scope: list[str] = field(default_factory=list)  # what was looked at

    @property
    def verdict(self) -> str:
        found = {f.verdict for f in self.findings} | ({UNKNOWN} if self.gaps else set())
        return next((v for v in ORDER if v in found), ABSENT)


def _network(procs: list[Process]) -> bool | None:
    if not procs:
        return None
    if any(not is_local(a) for p in procs for a, _ in p.ports):
        return True
    return None if any(p.exe is None for p in procs) else False


def _under(path: str | None, root: str) -> bool:
    return bool(path) and (path == root or str(path).startswith(root.rstrip("/") + "/"))


def users_of(copy: Copy, procs: list[Process]) -> tuple[bool | None, list[Process]]:
    """Processes that run from the project or environment a copy belongs to."""
    hits, unsure = [], False
    shared = copy.root.endswith("/.local") or copy.root in ("/usr/local", "/usr", "/")
    for p in procs:
        program = os.path.basename(p.args[0])
        kind = r"(?:node|nodejs|bun|deno|npm|npx|next|vite)" if copy.ecosystem == "npm" else r"(?:python|pypy)"
        named = re.match(kind, program) or re.match(kind, os.path.basename(p.exe or "")) or re.match(kind, p.name)
        inside = any(_under(a, copy.root) for a in p.args[:4])
        if copy.ecosystem == "npm":
            if named and (inside or _under(p.cwd, copy.root)):
                hits.append(p)
            elif named and p.cwd is None:
                unsure = True
        elif not shared and (inside and (named or _under(p.args[0], copy.root)) or _under(p.exe, copy.root)):
            hits.append(p)
        elif shared and named:
            unsure = True  # any interpreter may import from a shared folder
    return (True if hits else None if unsure else False), hits


def _named(copy: Copy, p: Process) -> bool:
    """The command line itself points at the package: node_modules/.bin/vite, or python -m name."""
    paths = (copy.path + "/", os.path.join(os.path.dirname(copy.path), ".bin", copy.name))
    module = copy.name.replace("-", "_")
    return any(a.startswith(paths[0]) or a == paths[1] for a in p.args[:4]) or (
        copy.ecosystem == "pypi"
        and any(x == "-m" and y.split(".")[0] == module for x, y in zip(p.args, p.args[1:], strict=False))
    )


def _target(copy: Copy, component: Component) -> str:
    """The first version outside the ranges this copy is in."""
    fixes = []
    for constraints in component.ranges:
        try:
            if satisfies(copy.ecosystem, copy.version or "", constraints):
                fixes += [v for op, v in constraints if op == "<"]
        except BadVersion:
            continue
    try:
        return lowest(copy.ecosystem, fixes) or ""
    except BadVersion:
        return ""


def _how_to_update(copy: Copy, target: str) -> str:
    """The command of whatever manages this copy. Changing files behind a manager's back does not last."""
    root, quote = copy.root, shlex.quote
    if m := re.search(r"/uv/tools/([^/]+)$", root):
        return f"uv tool upgrade {quote(m[1])}   (needs {copy.name} {target} or later)"
    if m := re.search(r"/pipx/venvs/([^/]+)$", root):
        return f"pipx upgrade {quote(m[1])}   (needs {copy.name} {target} or later)"
    if "/.cache/uv/" in root:
        return (
            f"a cached uvx environment: run the tool again as uvx <tool>@latest (needs {copy.name} {target} or later)"
        )
    if copy.ecosystem == "npm" and root.endswith("/lib"):
        package = copy.path.removeprefix(f"{root}/node_modules/").split("/node_modules/")[0]
        wanted = f"{package}@{target}" if package == copy.name else f"{package}@latest"
        return f"npm install -g --prefix {quote(os.path.dirname(root))} {quote(wanted)}"
    if owner := re.search(r"^/(?:home/[^/]+|root)/(\.(?!venv\b|local$)[^/]+(?:/[^/]+)?)", root):
        return f"update the program that owns ~/{owner[1]} until it ships {copy.name} {target} or later"
    if copy.ecosystem == "pypi":
        if os.path.isdir(os.path.join(root, "conda-meta")):
            return f"conda update -p {quote(root)} {quote(copy.name)}   (needs {target} or later)"
        python = os.path.join(root, "bin", "python")
        python = quote(python) if os.path.exists(python) else "python3"
        return f"{python} -m pip install {quote(f'{copy.name}>={target}')}"
    if copy.path.count("/node_modules/") > 1:
        return f"cd {quote(root)} && npm ls {quote(copy.name)}   (update what brings it in, until {target} or later)"
    return f"cd {quote(root)} && npm install {quote(f'{copy.name}@{target}')}"


def judge_copy(copy: Copy, component: Component, procs: list[Process]) -> Finding | None:
    if not machine.read_version(copy):
        return None
    f = Finding(copy.name, copy.path, copy.version or "?", "unknown", kind=copy.ecosystem)
    if copy.version is None:
        f.why = "its version could not be read"
        return f
    hit, failed = copy.version in component.exact, component.unreadable
    for constraints in component.ranges:
        try:
            hit = hit or satisfies(copy.ecosystem, copy.version, constraints)
        except BadVersion:
            failed = True
    if hit:
        running, users = users_of(copy, procs)
        f.state, f.running, f.pids = "vulnerable", running, [p.pid for p in users]
        f.network = _network(users)
        f.target = _target(copy, component)
        f.fix = _how_to_update(copy, f.target) if f.target else ""
        f.why = "version is in the affected range"
        named = [p for p in users if _named(copy, p)]
        if named:
            f.pids, f.network = [p.pid for p in named], _network(named)
        elif users and machine.only_for_development(copy):
            f.running, f.pids, f.network = False, [], None
            f.why += "; a program of this project is running, but this package is only for its development"
        elif users:
            f.sure = False
            f.why += "; a program of the same project is running and may load it"
    elif failed or not (component.ranges or component.exact):
        f.why = "the affected versions could not be compared"
    else:
        f.state, f.why = "fixed", "version is outside the affected range"
    return f


def package_users(entry: Installed, procs: list[Process]) -> tuple[bool | None, list[Process]]:
    files = machine.programs(entry.binaries)
    names = {os.path.basename(f) for f in files if ".so" not in f}
    libraries = {f for f in files if ".so" in os.path.basename(f)}
    hits, unsure = [], False
    for p in procs:
        exe = (p.exe or "").removesuffix(" (deleted)")
        if exe in files or (p.exe is None and os.path.basename(re.split(r"[: ]", p.args[0], maxsplit=1)[0]) in names):
            hits.append(p)
        elif libraries and p.libraries is None:
            unsure = True
        elif libraries and p.libraries & libraries:
            hits.append(p)
    return (True if hits else None if unsure else False), hits


def judge_package(entry: Installed, status: Status | None, m: Machine, usage: bool = True) -> Finding:
    names = " ".join(b.split(":")[0] for b in dict.fromkeys(entry.binaries))
    f = Finding(entry.source, f"Ubuntu package ({names if len(names) < 90 else names[:87] + '...'})",
                entry.version, "unknown", kind="ubuntu")  # fmt: skip
    if status is None:
        f.why = "Ubuntu has not said anything about this one yet"
        return f
    if m.tracker and not m.tracker.is_ubuntu_version(entry.source, entry.version):
        f.why = "this build does not come from Ubuntu's archive, so Ubuntu's answer does not apply to it"
        return f
    if status.state == "not-vulnerable":
        f.state, f.why = (
            "fixed",
            "Ubuntu says this release is not affected" + (f" ({status.note})" * bool(status.note)),
        )
        return f
    if status.state == "fixed":
        try:
            old = satisfies("ubuntu", entry.version, [("<", status.version)])
        except BadVersion:
            f.why = f"Ubuntu's fixed version could not be compared ({status.version})"
            return f
        f.state, f.why = (
            ("vulnerable", f"fixed in {status.version}") if old else ("fixed", f"has the fix from {status.version}")
        )
        if old:
            f.fix = "sudo apt update && sudo apt install --only-upgrade " + " ".join(map(shlex.quote, entry.binaries))
            if status.pro:
                f.why += " (Ubuntu Pro only)"
                f.fix = f"sudo pro attach (free for personal use), then: {f.fix}"
    elif status.state == "vulnerable":
        f.state, f.why = "vulnerable", "no fix from Ubuntu yet" + (f": {status.note}" if status.note else "")
    else:
        f.why = "Ubuntu has not decided yet whether this is affected"
        return f
    if not usage:
        return f
    f.running, users = package_users(entry, m.procs)
    f.pids, f.network = [p.pid for p in users], _network(users)
    if f.state == "fixed":
        since = fixed_since(entry, status.version, m)
        stale = [p for p in users if since and p.started < since]
        if stale:
            f.state, f.pids = "stale", [p.pid for p in stale]
            f.why += ", but these processes started before that upgrade and may still use the old code"
            f.fix = "restart: " + ", ".join(sorted({p.name for p in stale}))
    return f


def fixed_since(entry: Installed, fixed: str, m: Machine) -> float | None:
    """When the upgrade that brought the fix was installed, or None if it was there from the start."""
    for binary in entry.binaries:
        for when, old, new in m.upgrades.get(binary.split(":")[0], []):
            try:
                if satisfies("ubuntu", old, [("<", fixed)]) and satisfies("ubuntu", new, [(">=", fixed)]):
                    return when
            except BadVersion:
                continue
    return None


def judge_kernel(record: Record, m: Machine, answers: dict[str, Status]) -> Finding:
    f = Finding("Linux kernel", "running now", m.kernel, "unknown", running=True, kind="kernel")
    entry = machine.kernel_package(m.kernel, m.packages or {})
    if entry:
        found = judge_package(entry, answers.get(entry.source), m)
        f.state, f.why = "fixed" if found.state == "stale" else found.state, f"{entry.source}: {found.why}"
        f.fix = "sudo apt update && sudo apt full-upgrade, then reboot" if f.state == "vulnerable" and found.fix else ""
        return f
    try:
        answer = kernel_status(m.kernel, record.kernel)
    except BadVersion:
        answer = None
    wsl = "microsoft" in m.kernel.lower()
    if answer == "unaffected":
        f.state, f.why = "fixed", "outside the affected kernel versions of the CVE record"
    elif answer == "affected" and record.kernel_official:
        f.state, f.why = "vulnerable", "in the affected kernel versions of the CVE record"
        f.fix = "in Windows: wsl --update, then wsl --shutdown" if wsl else "install a newer kernel and reboot"
    elif answer == "affected":
        f.why = "in the affected range, but that range ignores fixes in stable kernels"
    else:
        f.why = "the record has no kernel version range that can be compared"
    if wsl:
        f.why += "; this is the WSL kernel, which Ubuntu does not maintain"
    return f


def _unmanaged(names: set[str], m: Machine) -> list[str]:
    """Programs with the affected name that no package manager owns."""
    out = []
    places = os.pathsep.join([os.environ.get("PATH", ""), "/usr/local/sbin", "/usr/local/bin", "/usr/sbin"])
    for name in sorted(names):
        path = shutil.which(name, path=places)
        if path and not any(machine.run("dpkg", "-S", p) for p in (path, os.path.realpath(path))):
            out.append(path)
    return out


def ubuntu_answers(record: Record, m: Machine) -> dict[str, Status]:
    """Ubuntu's status per source package; the page of the single CVE wins, because it is newer."""
    answers = {}
    if m.tracker and record.cve:
        for name in m.tracker.tracked(record.cve):
            if status := m.tracker.status(name, record.cve):
                answers[name] = status
    if record.ubuntu and m.codename:
        page = from_page(record.ubuntu, m.codename)
        answers |= {n: s for n, s in page.items() if n not in answers or s.state != "fixed" or s.version}
    return answers


def judge(record: Record, m: Machine) -> Report:
    report = Report()
    # OSV lists the kernel as a package of its own ecosystem; it is judged below as what is running.
    components = [c for c in record.components.values() if c.ecosystem.lower() != "linux"]
    answers = ubuntu_answers(record, m)
    names = {c.name.rsplit("/", 1)[-1].lower() for c in components}
    names |= {p.lower() for p in record.bare_products}
    is_kernel = bool(record.kernel) or "linux" in answers

    # 1. language packages
    here = [c for c in components if c.ecosystem in ("npm", "pypi")]
    if here:
        for component in here:
            for copy in m.inventory.copies.get((component.ecosystem, component.name), []):
                if finding := judge_copy(copy, component, m.procs):
                    report.findings.append(finding)
        labels = ", ".join(f"{c.name} ({c.ecosystem})" for c in here)
        report.scope.append(f"installed copies of {labels} under {', '.join(m.inventory.roots)}")
        if not m.inventory.complete:
            report.gaps.append("the disk search ran out of time; use --path for one folder, or raise --budget")
        if m.inventory.skipped_mounts:
            report.gaps.append(f"not searched, because they are network or foreign disks: "
                               f"{', '.join(m.inventory.skipped_mounts[:4])}")  # fmt: skip
        if m.inventory.unreadable:
            report.scope.append(f"{m.inventory.unreadable} folders could not be opened (they belong to someone else)")

    # 2. Ubuntu packages
    if m.packages is None or m.codename is None:
        report.gaps.append("this is not Ubuntu; packages of other distributions are not checked yet")
    elif m.tracker is None and not record.ubuntu:
        report.gaps.append("Ubuntu's security data could not be loaded, so system packages were not checked")
    elif answers:
        for source in sorted(answers.keys() & m.packages.keys()):
            for entry in m.packages[source]:
                if is_kernel and machine.is_kernel_side_package(entry):
                    report.scope.append(f"{source} {entry.version}: only headers or tools, not a kernel")
                    continue
                if is_kernel and machine.is_kernel(entry):
                    continue  # the running kernel is judged below
                report.findings.append(judge_package(entry, answers[source], m))
        listed = sorted(answers)
        report.scope.append(f"Ubuntu packages: {', '.join(listed[:8])}{', ...' if len(listed) > 8 else ''}")
    else:
        # Too new for Ubuntu's data: a package of the same name may well be affected.
        for name in sorted(names):
            for source in sorted({name, f"node-{name}", f"python-{name}"} & m.packages.keys()):
                report.findings += [judge_package(entry, None, m) for entry in m.packages[source]]

    # 3. the kernel
    if is_kernel:
        report.findings.append(judge_kernel(record, m, answers))
        report.scope.append("the running kernel")

    # 4. what this tool cannot look for
    if other := sorted({f"{c.name} ({c.ecosystem})" for c in components} - {f"{c.name} ({c.ecosystem})" for c in here}):
        report.gaps.append(f"cannot look for {', '.join(other[:6])}")
    if not components and record.raw:
        # Too new for the package databases, but the CVE record may name something that is installed.
        for component, copies, relation in fresh.match(record.raw, fresh.by_name(m.inventory), m.inventory):
            report.findings += [f for c in copies if (f := judge_fresh(c, component, relation, m.procs))]
            if relation == fresh.OTHER:
                report.scope.append(f"{component.name} ({component.ecosystem}) here is another project of that name")
    if not (components or answers or is_kernel):
        report.gaps.append(f"cannot look for {', '.join(record.products[:4]) or 'the affected product'}")
    if m.packages is not None:
        programs = {n for n in names | set(answers) if re.fullmatch(r"[a-z0-9][a-z0-9+._-]{1,30}", n)}
        for path in _unmanaged(programs - {c.name for c in here}, m):
            report.gaps.append(f"{path} was not installed by a package manager; check its version yourself")
    report.findings.sort(key=lambda f: ORDER.index(f.verdict))
    return report
