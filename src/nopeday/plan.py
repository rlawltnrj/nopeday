"""What to do, in order: one step for everything that is updated in one go."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from functools import cmp_to_key

from . import remote, updates
from .lang import t
from .packages import Copy
from .record import ON_DISK
from .scan import Hit, Scan
from .updates import Update
from .versions import COMPARE, BadVersion

SYSTEM = ("system", "")
OPEN = ("system", "no fix yet")


@dataclass
class Step:
    key: tuple[str, str]  # what the same place is called in the next scan
    hits: list[Hit]
    update: Update
    waiting: int = 0  # system packages with a security update
    counted: set[str] = field(default_factory=set)  # the vulnerabilities that this step is about
    npm: int = 0  # how many of them are in the npm that came with this Node.js
    pro: int = 0  # system packages whose update needs Ubuntu Pro

    @property
    def urgent(self) -> bool:
        return any(h.tier == "urgent" for h in self.hits)

    @property
    def only_pro(self) -> bool:
        """Do all of these updates of the system come only with Ubuntu Pro? Then the command brings nothing without it."""
        return bool(self.pro) and self.pro >= max(self.waiting, len({h.finding.what for h in self.hits}))

    @property
    def root(self) -> str:
        return next((h.finding.root for h in self.hits), "")

    def order(self) -> tuple:
        """What is urgent by its danger, but first where something can be done. Then the system: one command for a lot."""
        worst = min((h.order() for h in self.hits), default=())
        helpless = not self.update.run and not any(h.exploited or h.malicious or h.finding.target for h in self.hits)
        first = self.key == SYSTEM and not self.only_pro
        return (0, helpless, worst) if self.urgent else (1, not first, worst or (9,))


def groups(hits: list[Hit], key: Callable[[Hit], object]) -> list[list[Hit]]:
    out: dict[object, list[Hit]] = {}
    for h in hits:
        out.setdefault(key(h), []).append(h)
    return list(out.values())


def place(h: Hit) -> tuple[str, ...]:
    """What gets updated in one go: a project or environment, or one system package."""
    f = h.finding
    return (f.kind, f.root) if f.kind in ON_DISK else (f.kind, f.what, f.version)


def packages(items: list[Hit]) -> list[list[Hit]]:
    return groups(items, lambda h: (h.finding.what, h.finding.version, h.finding.where))


def ids(items: list[Hit]) -> list[str]:
    return list(dict.fromkeys(h.ids[0] for h in items))


def target(items: list[Hit]) -> str:
    """The version that fixes all of these, which share one package."""
    wanted = [h.finding.target for h in items if h.finding.target]
    try:
        compare = COMPARE[items[0].finding.kind]
        return max(
            wanted, key=cmp_to_key(lambda a, b: compare(a.lstrip(">"), b.lstrip(">")) or (a > b) - (a < b)), default=""
        )
    except (BadVersion, KeyError):
        return wanted[0] if wanted else ""


def update(items: list[Hit]) -> Update:
    """For one project or environment."""
    if odd := next((h for h in items if h.malicious), None):
        return Update(notes=tuple(odd.finding.fix.split("\n")))
    fixes = []
    for part in packages(items):
        f = part[0].finding
        if wanted := target(part):
            fixes.append((Copy(f.kind, f.what, f.where, f.root, f.version), wanted))
    if fixes:
        return updates.how_to_update(fixes)
    return Update(notes=(_stopgap(items[0].ids[0]),))


def _stopgap(ident: str) -> str:
    return t("no fix yet; look for a stopgap with: {command}", command=f"nopeday check {ident}{remote.option()}")


def _pro(items: list[Hit], waiting: dict[str, tuple]) -> int:
    return sum(f.pro for f, _ in waiting.values()) or len({h.finding.what for h in items if h.finding.pro})


def system(items: list[Hit], waiting: dict[str, tuple]) -> Update:
    findings = [f for f, _ in waiting.values()] + [h.finding for h in items]
    out = updates.SYSTEM["apk" if findings[0].fix.startswith("apk ") else "apt"]
    notes = []
    if any(f.kind == "kernel" for f in findings):
        notes.append(t("(then reboot)"))
    if pro := _pro(items, waiting):
        notes.append(t("{count} of them need Ubuntu Pro (free for personal use).", count=pro))
    return replace(out, notes=tuple(notes))


def steps(result: Scan, hits: list[Hit]) -> list[Step]:
    """Everything that can be done about these hits, the urgent first."""
    out = []
    todo = [h for h in hits if h.tier in ("urgent", "fixable")]
    here = [h for h in todo if not h.finding.image]
    ours = [
        h for h in here if h.finding.kind in ("system", "kernel") and h.finding.state == "vulnerable" and h.finding.fix
    ]
    own = {k: v for k, v in result.updates.items() if not v[0].image}
    if ours or own:
        counted = set(ids(ours)).union(*(cves for _, cves in own.values()))
        out.append(Step(SYSTEM, ours, system(ours, own), len(own), counted, pro=_pro(ours, own)))
    unfixed = [
        h
        for h in here
        if h.finding.kind in ("system", "kernel") and h.finding.state == "vulnerable" and not h.finding.fix
    ]
    if unfixed:
        names = list(dict.fromkeys(h.finding.what for h in unfixed))
        first = [next(h.ids[0] for h in unfixed if h.finding.what == n) for n in names[:3]]
        out.append(
            Step(
                OPEN,
                unfixed,
                Update(notes=(_stopgap(first[0]), *(f"nopeday check {i}{remote.option()}" for i in first[1:]))),
                0,
                set(ids(unfixed)),
            )
        )
    taken = {id(h) for h in [*ours, *unfixed]}
    nodes = {h.finding.root for h in here if (h.finding.kind, h.finding.what) == ("runtime", "node") and h.finding.fix}
    bundled: dict[str, list[Hit]] = {}
    for h in here:
        folder, _, inside = h.finding.where.partition("/lib/node_modules/npm/")
        if h.finding.kind == "npm" and inside and folder in nodes:
            bundled.setdefault(folder, []).append(
                h
            )  # a newer Node.js brings a newer npm; the newest may refuse an old one
            taken.add(id(h))
    for items in groups([h for h in here if id(h) not in taken], place):
        f = items[0].finding
        found = (
            update(items) if f.kind in ON_DISK else Update(notes=tuple(f.fix.split("\n"))) if f.fix else update(items)
        )
        more = bundled.get(f.root, []) if f.kind == "runtime" else []
        out.append(
            Step(
                (f.kind, f.root or f"{f.what} {f.version}"),
                items,
                found,
                0,
                set(ids(items + more)),
                len(set(ids(more))),
            )
        )
    pictures: dict[str, list[Hit]] = {f.image: [] for f, _ in result.updates.values() if f.image}
    for h in todo:
        if h.finding.image:
            pictures.setdefault(h.finding.image, []).append(h)
    for name, items in pictures.items():
        waiting = [cves for f, cves in result.updates.values() if f.image == name]
        out.append(Step(("image", name), items, updates.image(name), len(waiting), set(ids(items)).union(*waiting)))
    return sorted(out, key=Step.order)
