"""
What the screen in the terminal (`app.py`) and the window (`window.py`) have in common: what was found, what somebody has chosen, and
the sentences about it. Nothing here draws anything.
"""

from __future__ import annotations

import contextlib
import io
import time
from collections import defaultdict
from collections.abc import Callable
from typing import Any

from . import fix, ignore, plan, remote, words
from .lang import t
from .plan import Step
from .report import TITLES, clean, label, show_hidden
from .scan import Scan, lately

OLD = 6 * 3600  # seconds after which the lists are no longer those of now


def choice(name: str) -> str:
    """What somebody chose last time: "view", "colours" or "language"."""
    try:
        return ignore.file().with_name(name).read_text(encoding="utf-8").strip()
    except (OSError, ValueError, KeyError):
        return ""


def keep_choice(name: str, text: str) -> None:
    if fix.refused():  # it would belong to root
        return
    with contextlib.suppress(OSError):
        ignore.file().parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        ignore.file().with_name(name).write_text(text, encoding="utf-8")


def detailed_view() -> bool:
    return choice("view") == "details"


def line(text: str) -> str:
    """Names and titles come from outside: one line, and nothing that controls the terminal."""
    return clean(text).replace("\n", " ").strip()


class Desk:
    tab = "ready"  # the list that is shown
    look: Callable[[Callable[[str], None]], Scan]

    def empty(self) -> None:
        self.detailed = detailed_view()
        self.latest: str | None = None  # the number of a newer nopeday; "": there is none; None: nobody knows
        self.scan: Scan | None = None
        self.ready: list[list[Step]] = []
        self.by_hand: list[Step] = []
        self.names: dict[str, set[str]] = {}  # what the steps are called -> their folders
        self.updated: dict[tuple[str, str], Step] = {}  # since the last look
        self.trouble: set[tuple[str, str]] = set()  # those of them that did not end well
        self.skipped: set[tuple[str, str]] = set()  # what somebody took the check mark from
        self.known: set[tuple[str, str]] = set()  # what they could take it from
        self.results: list[str] = []  # what the second look says about them
        self.incomplete: list[str] = []
        self.new: set[str] = set()  # what became known since the day before
        self.sought = ""
        self.texts: dict[tuple[str, str], str] = {}  # step -> the words to find it by
        self.problem = ""
        self.began = self.looked = 0.0  # when the present look and the last one started
        self.then: remote.Target | str | None = None  # the computer to go to when this look is over

    # --- looking

    def examine(self, stage: Callable[[str], None], login: Callable[[remote.Server], None]) -> tuple[Any, ...]:
        """Looks at the computer, which takes a while. What it gives back is for `take`."""
        if server := remote.now():
            stage(t("Connecting to {name}", name=server))
            try:
                server.connect(at_terminal=False)
            except remote.LoginNeeded:
                login(server)
            server.start()
        result = self.look(lambda text: stage(text) if text else None)
        todo = plan.steps(result, result.hits)
        if server:  # what will have to be shown, and then nothing of this runs there any more
            for step in todo:
                words.name(step), words.about(step), words.effect(step)
            server.stop()
            if server.lost:
                raise remote.ServerError(server.lost)
        unseen = fix.unseen(self.scan, result) if self.updated and self.scan else []
        results = [f"{words.name(s)}: {fix.result(s, todo, not unseen, result.hits)}" for s in self.updated.values()]
        return result, *fix.offered(todo), results, unseen

    def take(self, result: Scan, ready: list[list[Step]], by_hand: list[Step], results: list[str], unseen: list[str]) -> None:
        self.scan, self.ready, self.by_hand, self.results, self.incomplete = result, ready, by_hand, results, unseen
        self.updated, self.trouble, self.looked = {}, set(), self.began
        steps = [*(s for group in ready for s in group), *by_hand]
        for group in ready:  # what brings nothing without a subscription is not chosen from the start
            if group[0].key not in self.known and all(s.only_pro for s in group):
                self.skipped.add(group[0].key)
            self.known.add(group[0].key)
        self.new = set() if remote.now() else lately(set().union(*map(self.marks, steps)), self.looked, keep=not fix.refused())
        names = defaultdict(set)
        for step in steps:
            names[words.name(step)].add(step.root)
        self.names, self.texts = names, {}

    def turn(self) -> bool:
        """To the computer that was chosen meanwhile."""
        if self.then is None:
            return False
        target, self.then = self.then, None
        remote.use(remote.Server(target) if isinstance(target, remote.Target) else None)
        self.scan, self.updated, self.trouble, self.results = None, {}, set(), []
        return True

    def ended(self, group: list[Step], name: str, state: str) -> None:
        """An update is over."""
        if state != "nothing":
            self.updated |= {s.key: s for s in group}
            (self.trouble.update if state == "bad" else self.trouble.difference_update)(s.key for s in group)
            fix.remember(group[0].update.run, name, state == "good")

    # --- what there is to do

    def waiting(self) -> list[list[Step]]:
        """What has a check mark and is still to do; while something is looked for, only of what is shown."""
        return [g for g in self.ready if g[0].key not in self.skipped and g[0].key not in self.updated and self.fits(g)]

    def main(self) -> tuple[str, str]:
        """What the big button says and does: "start", "hand", "again", or nothing."""
        chosen, left = self.waiting(), [g for g in self.ready if g[0].key not in self.updated and self.fits(g)]
        if self.scan and not fix.refused():
            if chosen:
                n = len(chosen)
                return (t("Update") if len(left) == 1 else t("Update all ({count})", count=n) if n == len(left) else t("Update the chosen ones ({count})", count=n)), "start"
            if left and not self.updated:
                return t("Nothing is chosen"), ""
        if self.scan and self.by_hand and not self.updated and not remote.now() and self.tab != "hand":
            return t("See what to do"), "hand"
        return t("Look again"), "again"

    def following(self, group: list[Step] | None = None) -> list[Step] | None:
        """The first one that is still to do, apart from this."""
        return next((g for g in self.ready if g is not group and g[0].key not in self.updated and g[0].key not in self.skipped), None)

    # --- in words

    def compared(self) -> tuple[str, bool]:
        """How old the lists are that this was compared with. True: too old."""
        now = time.time()
        known = min(self.looked, self.scan.oldest if self.scan else self.looked)  # without a network, older lists are used
        day = "%H:%M" if time.localtime(now)[:3] == time.localtime(known)[:3] else "%Y-%m-%d %H:%M"
        when = time.strftime(day, time.localtime(known))
        if now - known > OLD:
            return t("The lists are from {time}. New holes become known every day: look again.", time=when), True
        return t("compared with the lists of {time}", time=when), False

    def headline(self, menu: bool = True) -> tuple[str, list[tuple[str, bool]], str]:
        """What somebody should know first: a large sign, the lines beside it (True: a title), and the colour."""
        server, lines = remote.now(), []
        if self.problem:
            lines.append(("! " + (self.problem if server else t("The look at this computer failed: {error}", error=self.problem)), True))
        if not self.scan:
            return "?", [(line(a), b) for a, b in lines], "yellow" if self.problem else "dim"
        ready = [s for group in self.ready for s in group]
        steps = ready + self.by_hand
        urgent, more = sum(s.urgent for s in steps), ""
        if self.updated:
            good = len(self.updated.keys() - self.trouble)
            big, level = str(good), "yellow" if self.trouble or self.waiting() else "green"
            text = t("Updated: {count}. Press 'Look again' to see the result.", count=good)
            if self.trouble:
                more = "! " + t("Not finished: {names}", names=", ".join(self.called(self.updated[k]) for k in self.trouble))
        elif ready:
            big, level = str(len(self.ready)), "red" if urgent else "yellow"
            text = t("Updates are ready for you.") + (" " + t("Urgent: {count}", count=urgent) if urgent else "")
            more = t("The big button installs them one after the other. First it shows what it will do, and asks.")
        elif steps:
            big, level = str(len(steps)), "red" if urgent else "yellow"
            text = t("Urgent: {count}", count=urgent) if urgent else t("Nothing urgent, but something for a person to look at.")
            more = t("Start with what is at the top.") if server else t("You find it in the list 'For a person'.")
        elif self.scan.hits:
            big, text, level = "!", t("There is nothing to update now, but not everything is settled: see 'Good to know'."), "yellow"
        elif self.scan.gaps or self.scan.lasting:
            big, text, level = "?", t("Nothing found, but not everything could be checked."), "yellow"
        else:
            big, text, level = "OK", t("Nothing to do. No known vulnerability was found."), "green"
        lines += [(text, True), *([(more, False)] if more else [])]
        facts = []
        if not self.updated and (new := {m.rpartition("|")[2] for m in self.new}):
            facts.append(t("New since yesterday: {count}", count=len(new)))
        if self.detailed and not self.updated:
            count = len({h.ids[0] for h in self.scan.hits}.union(*(c for _, c in self.scan.updates.values())))
            facts.append(t("{count} known vulnerabilities concern this machine; urgent places: {urgent}", count=count, urgent=urgent))
        if menu and self.latest and not self.updated:
            facts.append(t("nopeday {number} is out: see the menu", number=self.latest))
        if facts:
            lines.append((" · ".join(facts), False))
        return big, [(line(a), b) for a, b in lines], "yellow" if self.problem else level

    @staticmethod
    def marks(step: Step) -> set[str]:
        return {f"{step.key[0]} {step.key[1]}|{i}" for i in step.counted}

    def fits(self, group: list[Step]) -> bool:
        """Has it all the words that somebody looks for?"""
        if not self.sought:
            return True
        key = group[0].key
        if key not in self.texts:
            self.texts[key] = " ".join(x for s in group for x in (self.called(s), words.name(s), label(s), s.root, *s.counted,
                                                                  *(f"{h.finding.what} {h.finding.version} {' '.join(h.ids)}" for h in s.hits))).casefold()  # fmt: skip
        return all(word in self.texts[key] for word in self.sought.casefold().split())

    def called(self, step: Step) -> str:
        """Two folders of the same name are told apart by what they are in."""
        if self.detailed:
            return line(label(step))
        several = step.root and len(self.names.get(words.name(step), ())) > 1
        return line(words.name(step, words.folder(step.root, 2) if several else ""))

    def knowledge(self) -> list[tuple[str, list[str]]]:
        """What is not a step: results, notes, and what could not be seen."""
        assert self.scan  # noqa: S101
        hidden = io.StringIO()
        with contextlib.redirect_stdout(hidden):
            show_hidden(self.scan)
        titles = {"watch": t(TITLES["watch"]), "possible": t(TITLES["possible"]), "minor": t("No fix yet, and minor or not in use")}
        wanted = self.sought.casefold().split()

        def name(ids: tuple[str, ...] | list[str]) -> str:
            """One hole can have several numbers. Whoever looks for another one has to find it too."""
            return ", ".join([ids[0], *(i for i in ids[1:] if any(w in i.casefold() for w in wanted))])

        kinds = [(title, sorted({f"{name(h.ids)}  {h.finding.what} {h.finding.version}" for h in self.scan.hits if h.tier == k})) for k, title in titles.items()]
        gaps = list(dict.fromkeys([*self.incomplete, *self.scan.gaps, *self.scan.lasting]))
        out = [(t("Result of the last updates"), self.results), (t("Worth knowing"), self.scan.notes + hidden.getvalue().splitlines()),
               (t("What could not be checked"), gaps), *(kinds if self.detailed or self.sought else [])]  # fmt: skip
        if not self.detailed and not self.sought and (n := sum(len(x) for _, x in kinds)):
            out.append((t("Without an update so far"), [t("For {count} more there is no update yet, or it is not clear whether they matter here. 'More details' lists them.", count=n)]))
        return [(a, b) for a, b in out if b]
