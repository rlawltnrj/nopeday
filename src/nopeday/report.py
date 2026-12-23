"""What a person sees. Everything that comes from outside passes through `say`."""

from __future__ import annotations

import textwrap

from . import judge, remote, updates
from .fix import can_run
from .lang import N, t, visible
from .packages import Copy
from .plan import OPEN, SYSTEM, Step, groups, ids, packages, place, steps, target
from .record import ON_DISK, Record
from .scan import RANK, Hit, Scan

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
    show_gaps(report.gaps)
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


def show_gaps(gaps: list[str]) -> None:
    if gaps:
        say("\n" + t("Not checked:"))
        for g in dict.fromkeys(gaps):
            say(f"- {g}")


# --- a scan ------------------------------------------------------------------------------------------


def flags(items: list[Hit]) -> str:
    worst = min((h.severity for h in items), key=lambda s: RANK.get(s, 9))
    used = [h.finding for h in items if h.finding.running]
    unclear = any(h.finding.running is None for h in items)
    running = t("running") if any(f.sure for f in used) else usage(used[0]).split(", ")[0] if used else ""
    parts = [t("MALICIOUS PACKAGE") if any(h.malicious for h in items) else "", t(SEVERITY.get(worst, worst)),
             t("exploited in the wild") if any(h.exploited for h in items) else "",
             running or (t("cannot tell whether it runs") if unclear else t("not seen running")),
             t("open to the network") if any(h.finding.network for h in items) else ""]  # fmt: skip
    return ", ".join(p for p in parts if p)


def _project(items: list[Hit]) -> None:
    first = items[0].finding
    parts = packages(items)
    if len(parts) > 1:
        say(f"- {first.root} ({first.kind})  [{flags(items)}]")
        say(
            t("{packages} packages with {count} known vulnerabilities", packages=len(parts), count=len(ids(items))),
            "    ",
        )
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
            say(f"- {f.what} {f.version}{arrow}  [{flags(items)}]")
            say(f"{exploited}{_few(ids(part))}{': ' + part[0].title if part[0].title else ''}", "    ")
            say(f.where, "    ")
        else:
            say(f"{f.what} {f.version}{arrow}  {exploited}{_few(ids(part), 2)}", "      ")
        if n == 3 and len(parts) > 4:
            say(t("... and {count} more", count=len(parts) - 4), "      ")
    odd = next((h for h in items if h.malicious), None)
    if odd:
        say_fix(odd.finding.fix, "    ")
    if fixes and (command := str(updates.how_to_update(fixes))):
        say_fix(command, "    ")
    elif first.state == "unknown":
        say(first.why, "    ")
    if fixes and (
        unfixed := [i for h in items if h.finding.state == "vulnerable" and not h.finding.fix for i in h.ids[:1]]
    ):
        say(t("no fixed version yet for {names}", names=_few(list(dict.fromkeys(unfixed)))), "    ")


def _package(items: list[Hit]) -> None:
    f = next((h.finding for h in items if h.finding.fix), items[0].finding)
    say(f"- {f.what} {f.version}{' -> ' + f.target if f.target else ''}  [{flags(items)}]")
    say(f"{_few(ids(items))}{': ' + items[0].title if items[0].title else ''}", "    ")
    say(f.where, "    ")
    if f.fix:
        say_fix(f.fix, "    ")
    elif f.state == "unknown":
        say(f.why, "    ")
    elif items[0].tier == "urgent":
        say(t("no fix yet; look for a stopgap with: {command}", command=f"nopeday check {items[0].ids[0]}{remote.option()}"), "    ")
    unfixed = [h.ids[0] for h in items if h.finding.state == "vulnerable" and not h.finding.fix]
    if f.fix and unfixed:
        say(t("no fixed version yet for {names}", names=_few(list(dict.fromkeys(unfixed)))), "    ")


def _block(items: list[Hit]) -> None:
    (_project if items[0].finding.kind in ON_DISK else _package)(items)


def _upgrade(finding: judge.Finding) -> str:
    return "apk update && apk upgrade" if finding.fix.startswith("apk ") else "sudo apt update && sudo apt upgrade"


def _tier(title: str, tier: str, found: list[Hit], limit: int) -> None:
    blocks = groups(found, place)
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
        say(f"- {name}  [{flags(items)}]" if items else f"- {name}")
        others = {h.finding.what for h in items if h.finding.kind in ON_DISK}
        say(t("{system} system packages with a waiting fix, {other} other packages with known vulnerabilities",
              system=waiting.get(name, 0), other=len(others)), "    ")  # fmt: skip
        if known := ids([h for h in items if h.exploited]):
            say(t("exploited in the wild") + ": " + _few(known), "    ")
        say_fix(str(updates.image(name)), "    ")
    if len(names) > limit:
        say("  " + t("... and {count} more; use --all", count=len(names) - limit))


def _count(result: Scan, hits: list[Hit], new_only: bool) -> None:
    count = len({h.ids[0] for h in hits}.union(*([] if new_only else (cves for _, cves in result.updates.values()))))
    urgent = sum(s.urgent for s in steps(result, hits))
    if new_only:
        say(t("{count} new vulnerabilities concern this machine since the last run; urgent places: {urgent}",
              count=count, urgent=urgent))  # fmt: skip
    else:
        say(
            t("{count} known vulnerabilities concern this machine; urgent places: {urgent}", count=count, urgent=urgent)
        )


def label(step: Step) -> str:
    kind, where = step.key
    if step.key == SYSTEM:
        return t("system packages")
    if step.key == OPEN:
        return t("system packages without a fix")
    if kind == "image":
        return t("container image {name}", name=where)
    parts = packages(step.hits)
    f = step.hits[0].finding
    if len(parts) > 1:
        return f"{where} ({kind})"
    arrow = target(parts[0])
    return f"{f.what} {f.version}{' -> ' + judge.shown(arrow) if arrow else ''}"


def about(step: Step) -> list[str]:
    """Which vulnerabilities, the exploited ones by name."""
    count = len(step.counted)
    known = [i for i in ids([h for h in step.hits if h.exploited]) if i in step.counted]
    if step.key in (SYSTEM, OPEN):
        names = list(dict.fromkeys(h.finding.what for h in step.hits if h.tier == "urgent"))
        number = max(step.waiting, len({h.finding.what for h in step.hits}))
        text = t("{packages} packages with {count} known vulnerabilities", packages=number, count=count)
        out = [text, *([t("urgent among them: {names}", names=_few(names))] if names else [])]
    elif len(parts := packages(step.hits)) > 1:
        names = list(dict.fromkeys(p[0].finding.what for p in parts))
        text = t("{packages} packages with {count} known vulnerabilities", packages=len(parts), count=count)
        out = [f"{text}: {_few(names)}"]
    elif step.hits:
        title = step.hits[0].title
        shown = _few([*known, *(i for i in ids(step.hits) if i not in known)], 3)
        where = [step.hits[0].finding.where] if step.key[0] in ON_DISK else []
        return [f"{shown}: {title}" if title else shown, *_npm(step), *where]
    else:
        out = [t("{count} known vulnerabilities", count=count)]
    if known:
        out.append(t("exploited in the wild") + ": " + _few(known))
    return out + _npm(step)


def _npm(step: Step) -> list[str]:
    return [t("and {count} known vulnerabilities in the npm that came with it", count=step.npm)] if step.npm else []


def show_update(step: Step) -> None:
    first, *notes = step.update.lines()
    say(t("fix: {command}", command=first) if step.update.run else first, "   ")
    for note in notes:
        say(note, "     ")


def show_steps(todo: list[Step], first: int = 1) -> None:
    """first: its number; 0: without numbers."""
    for n, step in enumerate(todo, first):
        mark = f"  [{flags(step.hits)}]" if step.hits else ""
        say(f"{f'{n}. ' if first else '   '}{label(step)}{mark}")
        for line in about(step):
            say(line if len(line) < 160 else line[:157] + "...", "   ")
        show_update(step)


def show_first(result: Scan, hits: list[Hit], new_only: bool, limit: int = 5) -> None:
    """The first screen: what to do first, and how much more there is."""
    _count(result, hits, new_only)
    todo = steps(result, hits)
    if new_only:  # the waiting updates of the system are not new
        todo = [s for s in todo if s.hits]
    if todo:
        say("\n" + t("What to do first"))
        show_steps(todo[:limit])
    rest = todo[limit:]
    tiers = {**{k: TITLES[k] for k in ("watch", "possible")}, "minor": "No fix yet, and minor or not in use"}
    more = [t("more urgent places: {count}", count=n) if (n := sum(s.urgent for s in rest)) else "",
            t("more places with a waiting fix: {count}", count=n) if (n := sum(not s.urgent for s in rest)) else "",
            *(f"{t(title)} ({n})" if (n := len(groups([h for h in hits if h.tier == tier], lambda h: (h.finding.image, place(h))))) else ""
              for tier, title in tiers.items())]  # fmt: skip
    if any(more):
        say("\n" + t("Also here"))
        for text in filter(None, more):
            say(f"- {text}")
    notes = result.notes
    if notes:
        say()
    for n in notes[:4]:
        say(f"* {n}")
    if len(notes) > 4:
        say("  " + t("... and {count} more; use --all", count=len(notes) - 4))
    gaps = list(dict.fromkeys(result.gaps + result.lasting))
    few = gaps if not hits else gaps[:3]  # "0" must not be read as "all is well"
    show_gaps(few)
    if len(gaps) > len(few):
        say("  " + t("... and {count} more; use --all", count=len(gaps) - len(few)))
    say()
    if todo or any(more):
        say(t("Everything in detail: {command}", command="nopeday scan --all" + remote.option()))
    if any(can_run(s.update, s.root) for s in todo):
        say(t("Update one after the other, with a question before each: {command}", command="nopeday fix"))
    show_hidden(result)


def show_hidden(result: Scan) -> None:
    if result.left_out:
        urgent = sum(s.urgent for s in steps(Scan(result.since), result.hidden))
        say(t("Left out because you asked for it: {count} vulnerabilities, urgent places: {urgent} (list: {command})",
              count=len(result.left_out), urgent=urgent, command="nopeday ignore"))  # fmt: skip


def show_scan(result: Scan, hits: list[Hit], new_only: bool, limit: int) -> None:
    _count(result, hits, new_only)
    if not hits:
        show_gaps(result.gaps + result.lasting)  # "0" must not be read as "all is well"
    here = [h for h in hits if not h.finding.image]
    # What is waiting in an urgent place is fixed by the same command, so it is said there and only once.
    places = {place(h) for h in here if h.tier == "urgent"}
    for tier, title in TITLES.items():
        found = [h for h in here if h.tier == tier and (tier != "fixable" or place(h) not in places)]
        if tier == "urgent":
            found += [h for h in here if h.tier == "fixable" and place(h) in places]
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
    for n in result.notes + result.remarks:
        say(f"* {n}")
    show_hidden(result)
    if hits:
        show_gaps(result.gaps + result.lasting)
    say("\n" + t("Compared on this computer: {list}", list=", ".join(f"{k}: {n}" for k, n in result.examined.items())))
