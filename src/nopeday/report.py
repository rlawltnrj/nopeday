"""What a person sees. Everything that comes from outside passes through `say`."""

from __future__ import annotations

import textwrap
from collections.abc import Callable
from functools import cmp_to_key

from . import judge
from .lang import N, t, visible
from .packages import Copy
from .record import ON_DISK, Record
from .scan import RANK, Hit, Scan
from .versions import COMPARE, BadVersion

HEAD = {
    judge.ACT: N("ACT NOW: an affected version is running"),
    judge.RESTART: N("RESTART NEEDED: the fix is installed, but old processes are still running"),
    judge.PRESENT: N("PRESENT: an affected version is installed, but was not seen running"),
    judge.UNKNOWN: N("UNKNOWN: something that may matter could not be checked"),
    judge.FIXED: N("FIXED: every copy found has the fix or is not affected"),
    judge.ABSENT: N("NOT FOUND: no affected software in the places checked"),
}
STATES = {
    "vulnerable": N("vulnerable"),
    "stale": N("old process"),
    "fixed": N("fixed"),
    "unknown": N("unknown"),
}
SEVERITY = {
    "critical": N("critical"),
    "high": N("high"),
    "medium": N("medium"),
    "moderate": N("medium"),
    "low": N("low"),
    "negligible": N("low"),
}
TITLES = {
    "urgent": N("URGENT: in use here, and exploited or serious and listening on the network"),
    "fixable": N("A fix is waiting"),
    "watch": N("No fix yet, and serious: look for a stopgap with 'nopeday check <id>'"),
    "possible": N("Could not be decided: look at these yourself"),
}


def clean(text: str) -> str:
    """Public text and file names must not control the terminal."""
    return "".join(c if c == "\n" or visible(c) else " " for c in text)


def say(text: str = "", indent: str = "") -> None:
    """One line. A title or a file name with a line break in it must not look like a line of this program."""
    start = len(text) - len(text.lstrip("\n"))
    print("\n" * start + indent + " ".join(clean(text[start:]).split("\n")))


def say_text(text: str, indent: str = "", mark: str = "") -> None:
    """Many lines. With a mark, somebody else's words stay recognisable on every line."""
    print(textwrap.indent(clean(text), indent + mark, lambda line: True))


def say_fix(command: str, indent: str = "") -> None:
    """The command stands alone on its line, so that it can be pasted; what there is to know about it follows."""
    first, *notes = command.split("\n")
    say(t("fix: {command}", command=first), indent)
    for note in notes:
        say(note, indent + "  ")


def _few(names: list[str], limit: int = 4) -> str:
    more = len(names) - limit
    return ", ".join(names[:limit]) + (" " + t("and {count} more", count=more) if more > 0 else "")


# --- one vulnerability -------------------------------------------------------------------------------


def usage(f: judge.Finding) -> str:
    if f.running and not f.sure:
        text = t("its container is running") if f.image else t("its project is running")
    else:
        text = {True: t("running"), False: t("not running"), None: t("cannot tell whether it runs")}[f.running]
    network = {True: t("open to the network"), False: t("not open to the network")}
    return f"{text}, {network[f.network]}" if f.network is not None else text


def show(record: Record, report: judge.Report, limit: int) -> None:
    say(f"{record.id}  {record.title}")
    facts = [t(SEVERITY.get(record.severity, record.severity)),
             t("published {date}", date=record.published) if record.published else "",
             t("EXPLOITED IN THE WILD since {date}", date=record.exploited_since) if record.exploited_since else ""]  # fmt: skip
    say("  ".join(f for f in facts if f))
    say()
    say(t(HEAD[report.verdict]))
    groups: dict[str, list[judge.Finding]] = {}
    for f in report.findings:
        groups.setdefault(f.verdict, []).append(f)
    for items in groups.values():
        for f in items[:limit]:
            state = f"  [{usage(f)}]" if f.state in ("vulnerable", "stale") else ""
            say(f"- {f.what} {f.version}: {t(STATES[f.state])}{state}")
            say((f"{f.image}: " if f.image else "") + f.where, "    ")
            say(f.why, "    ")
            if f.pids:
                say(t("processes: {pids}", pids=", ".join(map(str, f.pids[:8]))), "    ")
            if f.fix:
                say_fix(f.fix, "    ")
        if len(items) > limit:
            say("  " + t("... and {count} more; use --all", count=len(items) - limit))
    _gaps(report.gaps)
    if report.verdict not in (judge.FIXED, judge.ABSENT):
        say("\n" + t("Until it is patched (published advice, not tested here):"))
        for s in record.stopgaps:
            say(f"[{s.source}] {s.url}")
            say_text(s.text[:1500], "    ", "| ")
        if not record.stopgaps:
            say("- " + t("no source publishes a workaround"))
    say("\n" + t("Looked at:"))
    for s in report.scope:
        say(f"- {s}")
    say("- " + t("not looked at: virtual machines, the Windows side of WSL, code bundled into other files, and "
                 "container images that are not in use (--images)"))  # fmt: skip
    for e in record.errors:
        say(f"! {e}")


def _gaps(gaps: list[str]) -> None:
    if gaps:
        say("\n" + t("Not checked:"))
        for g in dict.fromkeys(gaps):
            say(f"- {g}")


# --- a scan ------------------------------------------------------------------------------------------


def groups(hits: list[Hit], key: Callable[[Hit], object]) -> list[list[Hit]]:
    out: dict[object, list[Hit]] = {}
    for h in hits:
        out.setdefault(key(h), []).append(h)
    return list(out.values())


def _place(h: Hit) -> object:
    """What gets updated in one go: a project or environment, or one system package."""
    f = h.finding
    return (f.kind, f.root) if f.kind in ON_DISK else (f.kind, f.what, f.version)


def _ids(items: list[Hit]) -> list[str]:
    return list(dict.fromkeys(h.ids[0] for h in items))


def _flags(items: list[Hit]) -> str:
    worst = min((h.severity for h in items), key=lambda s: RANK.get(s, 9))
    used = [h.finding for h in items if h.finding.running]
    unclear = any(h.finding.running is None for h in items)
    running = t("running") if any(f.sure for f in used) else usage(used[0]).split(", ")[0] if used else ""
    flags = [t("MALICIOUS PACKAGE") if any(h.malicious for h in items) else "", t(SEVERITY.get(worst, worst)),
             t("exploited in the wild") if any(h.exploited for h in items) else "",
             running or (t("cannot tell whether it runs") if unclear else t("not seen running")),
             t("open to the network") if any(h.finding.network for h in items) else ""]  # fmt: skip
    return ", ".join(f for f in flags if f)


def target(items: list[Hit]) -> str:
    """The version that fixes all of these, which share one package."""
    wanted = [h.finding.target for h in items if h.finding.target]
    try:
        compare = COMPARE[items[0].finding.kind]
        return max(
            wanted, key=cmp_to_key(lambda a, b: compare(a.lstrip(">"), b.lstrip(">")) or (a > b) - (a < b)), default=""
        )
    except (BadVersion, KeyError):
        return wanted[0]


def _project(items: list[Hit]) -> None:
    first = items[0].finding
    parts = groups(items, lambda h: (h.finding.what, h.finding.version, h.finding.where))
    ids = _ids(items)
    if len(parts) > 1:
        say(f"- {first.root} ({first.kind})  [{_flags(items)}]")
        say(t("{packages} packages with {count} known vulnerabilities", packages=len(parts), count=len(ids)), "    ")
    fixes = []
    for part in parts:
        f, wanted = part[0].finding, target(part)
        if wanted and not any(h.malicious for h in part):
            fixes.append((Copy(f.kind, f.what, f.where, f.root, f.version), wanted))
    for n, part in enumerate(parts[:4]):
        f, wanted = part[0].finding, target(part)
        arrow = f" -> {judge.shown(wanted)}" if wanted else ""
        exploited = t("exploited in the wild") + ": " if any(h.exploited for h in part) else ""
        if len(parts) == 1:
            say(f"- {f.what} {f.version}{arrow}  [{_flags(items)}]")
            say(f"{exploited}{_few(_ids(part))}{': ' + part[0].title if part[0].title else ''}", "    ")
            say(f.where, "    ")
        else:
            say(f"{f.what} {f.version}{arrow}  {exploited}{_few(_ids(part), 2)}", "      ")
        if n == 3 and len(parts) > 4:
            say(t("... and {count} more", count=len(parts) - 4), "      ")
    odd = next((h for h in items if h.malicious), None)
    if odd:
        say_fix(odd.finding.fix, "    ")
    if fixes and (command := judge.how_to_update(fixes)):
        say_fix(command, "    ")
    elif first.state == "unknown":
        say(first.why, "    ")
    if fixes and (
        unfixed := [i for h in items if h.finding.state == "vulnerable" and not h.finding.fix for i in h.ids[:1]]
    ):
        say(t("no fixed version yet for {names}", names=_few(list(dict.fromkeys(unfixed)))), "    ")


def _package(items: list[Hit]) -> None:
    f = next((h.finding for h in items if h.finding.fix), items[0].finding)
    say(f"- {f.what} {f.version}{' -> ' + f.target if f.target else ''}  [{_flags(items)}]")
    say(f"{_few(_ids(items))}{': ' + items[0].title if items[0].title else ''}", "    ")
    say(f.where, "    ")
    if f.fix:
        say_fix(f.fix, "    ")
    elif f.state == "unknown":
        say(f.why, "    ")
    elif items[0].tier == "urgent":
        say(t("no fix yet; look for a stopgap with: {command}", command=f"nopeday check {items[0].ids[0]}"), "    ")
    unfixed = [h.ids[0] for h in items if h.finding.state == "vulnerable" and not h.finding.fix]
    if f.fix and unfixed:
        say(t("no fixed version yet for {names}", names=_few(list(dict.fromkeys(unfixed)))), "    ")


def _block(items: list[Hit]) -> None:
    (_project if items[0].finding.kind in ON_DISK else _package)(items)


def _upgrade(finding: judge.Finding) -> str:
    return "apk update && apk upgrade" if finding.fix.startswith("apk ") else "sudo apt update && sudo apt upgrade"


def _tier(title: str, tier: str, found: list[Hit], limit: int) -> None:
    blocks = groups(found, _place)
    if not blocks:
        return
    say(f"\n{t(title)} ({len(blocks)})")
    system = [b for b in blocks if b[0].finding.kind == "system"] if tier == "fixable" else []
    if system:
        free = sum(not all(h.finding.pro for h in b) for b in system)
        say("- " + t("system packages: {names}", names=_few([b[0].finding.what for b in system], limit)))
        say_fix(_upgrade(system[0][0].finding), "    ")
        if free < len(system):
            say(t("({count} of them need Ubuntu Pro)", count=len(system) - free), "      ")
    rest = [b for b in blocks if b not in system]
    for b in rest[:limit]:
        _block(b)
    if len(rest) > limit:
        say("  " + t("... and {count} more; use --all", count=len(rest) - limit))


def _images(result: Scan, hits: list[Hit], limit: int) -> None:
    waiting: dict[str, int] = {}
    for key in result.updates:
        image = next((i for i in result.images if key.startswith(f"{i}: ")), None)
        if image:
            waiting[image] = waiting.get(image, 0) + 1
    found: dict[str, list[Hit]] = {}
    for h in hits:
        if h.tier != "minor":
            found.setdefault(h.finding.image, []).append(h)
    names = sorted(found.keys() | waiting.keys(), key=lambda i: min([h.order() for h in found.get(i, [])] or [(9,)]))
    if not names:
        return
    say("\n" + t("Container images with known vulnerabilities") + f" ({len(names)})")
    for name in names[:limit]:
        items = found.get(name, [])
        say(f"- {name}  [{_flags(items)}]" if items else f"- {name}")
        packages = {h.finding.what for h in items if h.finding.kind in ON_DISK}
        say(t("{system} system packages with a waiting fix, {other} other packages with known vulnerabilities",
              system=waiting.get(name, 0), other=len(packages)), "    ")  # fmt: skip
        if known := _ids([h for h in items if h.exploited]):
            say(t("exploited in the wild") + ": " + _few(known), "    ")
        say_fix(judge.image_fix(name), "    ")
    if len(names) > limit:
        say("  " + t("... and {count} more; use --all", count=len(names) - limit))


def show_scan(result: Scan, hits: list[Hit], new_only: bool, limit: int) -> None:
    count = len({h.ids[0] for h in hits}.union(*([] if new_only else (cves for _, cves in result.updates.values()))))
    urgent = len(groups([h for h in hits if h.tier == "urgent"], lambda h: (h.finding.image, _place(h))))
    if new_only:
        say(t("{count} new vulnerabilities concern this machine since the last run; urgent places: {urgent}",
              count=count, urgent=urgent))  # fmt: skip
    else:
        say(
            t("{count} known vulnerabilities concern this machine; urgent places: {urgent}", count=count, urgent=urgent)
        )
    if not hits:
        _gaps(result.gaps + result.lasting)  # "0" must not be read as "all is well"
    here = [h for h in hits if not h.finding.image]
    # What is waiting in an urgent place is fixed by the same command, so it is said there and only once.
    places = {_place(h) for h in here if h.tier == "urgent"}
    for tier, title in TITLES.items():
        found = [h for h in here if h.tier == tier and (tier != "fixable" or _place(h) not in places)]
        if tier == "urgent":
            found += [h for h in here if h.tier == "fixable" and _place(h) in places]
        _tier(title, tier, found, limit)
    if result.images:
        _images(result, [h for h in hits if h.finding.image], limit)
    say()
    own = {k: v for k, v in result.updates.items() if not v[0].image}
    if own:
        say(t("Security updates waiting for {packages} system packages ({count} vulnerabilities).", packages=len(own),
              count=len({c for _, cves in own.values() for c in cves})))  # fmt: skip
        if pro := sum(f.pro for f, _ in own.values()):
            say(t("{count} of them need Ubuntu Pro (free for personal use).", count=pro))
        say_fix(_upgrade(next(iter(own.values()))[0]))
    if minor := len({h.ids[0] for h in here if h.tier == "minor"}):
        say(t("{count} more have no fix yet and are minor or not in use (--json lists them).", count=minor))
    if result.older_unfixed:
        say(t("{count} older entries of system packages have no fix and are not listed.", count=result.older_unfixed))
    if result.same_name:
        say(t("{count} new records only share a name with a package here and were left out.",
              count=len(result.same_name)))  # fmt: skip
    for n in result.notes:
        say(f"* {n}")
    if hits:
        _gaps(result.gaps + result.lasting)
    say("\n" + t("Compared on this computer: {list}", list=", ".join(f"{k}: {n}" for k, n in result.examined.items())))
