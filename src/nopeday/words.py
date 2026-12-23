"""The same steps in words for somebody who knows nothing about computers. `report.py` has those for experts."""

from __future__ import annotations

import re

from . import remote, updates
from .fix import Health
from .lang import N, t
from .plan import OPEN, SYSTEM, Step
from .scan import RANK
from .terminal import Progress

_COMMON = {"files", "src", "app", "lib", "libs", "dist", "build", "env", "envs", "venv", ".venv", "vendor", "node_modules", "resources", "target",
           "current", "latest", "www", "html", "public", "work", "data", "core"}  # fmt: skip
_LANGUAGE = {"pypi": "Python", "npm": "JavaScript", "composer": "PHP", "maven": "Java", "rubygems": "Ruby", "wordpress": "WordPress"}
_RUNTIME = {"python": "Python", "node": "Node.js", "php": "PHP"}


def _conda(root: str) -> bool:
    try:
        return updates.is_conda(root)
    except remote.ServerError:  # it is only about the choice of words, and the connection may just have been closed
        return False


def folder(path: str, number: int = 1) -> str:
    """The part of a path that somebody would call it by, or the one that this is in."""
    parts = [p for p in path.split("/") if p]
    own = [p for p in parts if p.lower() not in _COMMON and not re.fullmatch(r"v?\d+(\.\d+)+\S*|python3?(\.\d+)?", p)]
    return ([""] * number + (own or parts or ["/"]))[-number]


def _with(text: str, *more: str) -> str:
    known = ", ".join(brief(m, 30) for m in more if m)
    return f"{text} ({known})" if known else text


def brief(text: str, limit: int = 48) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def name(step: Step, more: str = "") -> str:
    """What somebody would call it. more: tells it from others of the same name."""
    kind, where = step.key
    if step.key == SYSTEM:
        return t("The basic programs of this computer")
    if step.key == OPEN:
        return t("Basic programs that have no fix yet")
    if kind == "runtime" and step.hits:
        f = step.hits[0].finding
        inside = folder(f.root) if _conda(f.root) else ""
        return _with(f"{_RUNTIME.get(f.what, f.what)} {f.version}", inside, more)
    if kind == "image":
        return t("Container: {name}", name=brief(where))
    if kind in _LANGUAGE:
        return _with(brief(folder(where)), _LANGUAGE[kind], more)
    return _with(brief(step.hits[0].finding.what if step.hits else where), more)


def about(step: Step) -> str:
    """What is this? One sentence."""
    kind = step.key[0]
    if step.key in (SYSTEM, OPEN):
        return t("These came with your Linux system and keep it running: network, encryption, files.")
    if kind == "runtime":
        return t("Other programs need this to run. You may use it without knowing it.")
    if kind == "wordpress":
        return t("The software behind a website on this computer, with its plugins and themes.")
    if kind == "image":
        return t("A closed box with a program in it, started with Docker or Podman.")
    return t("Building blocks that programs in this folder are made of.")


def danger(step: Step) -> list[str]:
    """Why it matters, the worst first."""
    out = []
    used, exploited = any(h.finding.running for h in step.hits), any(h.exploited for h in step.hits)
    if any(h.malicious for h in step.hits):
        out.append(t("This is known malware, not just an old program."))
    if exploited:
        out.append(t("Attackers already use one of its security holes."))
    elif any(RANK.get(h.severity, 9) == 0 for h in step.hits):
        out.append(t("It has at least one very dangerous security hole."))
    if used:
        out.append(t("It is running right now."))
    if any(h.finding.network for h in step.hits):
        out.append(t("Other computers can reach it over the network."))
    out.append(t("Known security holes: {count}", count=len(step.counted)))
    return out


def holes(step: Step) -> list[tuple[str, str, int]]:
    """(colour, how dangerous, how many) of its vulnerabilities, the worst first."""
    worst: dict[str, int] = {}
    for h in step.hits:
        for i in h.ids[:1] if h.ids[0] in step.counted else ():
            worst[i] = min(worst.get(i, 9), RANK.get(h.severity, 9))
    kinds = (("red", t("very dangerous"), (0,)), ("orange", t("dangerous"), (1,)), ("yellow", t("medium"), (2,)), ("cyan", t("minor"), (3, 4)), ("dim", t("not rated"), (9,)))
    out = [(colour, text, sum(r in ranks for r in worst.values())) for colour, text, ranks in kinds]
    if (more := len(step.counted) - len(worst)) > 0:  # updates of the system that nobody has looked at one by one
        out[-1] = (*out[-1][:2], out[-1][2] + more)
    return [x for x in out if x[2]]


def short(step: Step) -> str:
    """The worst of `danger` in a few words, for the list."""
    if any(h.malicious for h in step.hits):
        return t("known malware")
    if any(h.exploited for h in step.hits):
        return t("attackers already use it")
    if any(RANK.get(h.severity, 9) == 0 for h in step.hits):
        return t("very dangerous")
    return t("needs Ubuntu Pro") if step.only_pro else t("Known security holes: {count}", count=len(step.counted))


def level(step: Step) -> str:
    if step.urgent:
        return t("urgent")
    return t("important") if any(h.exploited or RANK.get(h.severity, 9) == 0 for h in step.hits) else t("update")


def effect(step: Step) -> str:
    """What happens after a yes."""
    if step.only_pro:
        return t("These updates need Ubuntu Pro, which is free for personal use: sign up at ubuntu.com/pro, run 'sudo pro attach', and "
                 "look again. Before that, updating brings nothing new here.")  # fmt: skip
    if step.key == SYSTEM:
        return t("Your system downloads its security updates and installs them. It asks for your password. Your own files stay as they are.")
    if step.update.run[:1] and step.update.run[0][:2] == ("nvm", "alias") and len(step.update.run) == 1:
        return t("The new version is here already. New terminals use it from now on. Nothing is deleted.")
    if step.update.beside:
        return t("The new version is installed next to the old one. Nothing is deleted.")
    if step.key[0] in ("pypi", "runtime") and _conda(step.root):
        return t("Old building blocks are replaced with new ones. Programs in this folder that need the old ones can stop working, so try "
                 "them afterwards.")  # fmt: skip
    return t("This program is replaced with its new version.")


def by_hand(step: Step) -> str:
    if step.key == OPEN:
        return t("There is no update yet. Look again in a few days.")
    if remote.now() and step.update.run:
        return t("From here nothing is changed on a server. Make a backup, log in there and run the command below, or show this to whoever looks "
                 "after the server.")  # fmt: skip
    if step.key[0] == "runtime" and step.update.beside:
        return t("The new version is already here. The old one can go when nothing uses it any more.")
    if step.key[0] == "wordpress":
        return t("Log in to your website as administrator, open Updates, and update everything there. Make a backup first.")
    return t("nopeday does not touch this, because something of yours could stop working and only a person would notice. Show it to "
             "whoever set it up.")  # fmt: skip


# --- what an update said --------------------------------------------------------------------------------


def _names(names: list[str], limit: int = 5) -> str:
    more = len(names) - limit
    return ", ".join(names[:limit]) + (" " + t("and {count} more", count=more) if more > 0 else "")


def announced(p: Progress) -> list[tuple[str, bool]]:
    """What the program is going to do, before the last question. True: a warning."""
    out = []
    if p.asked:
        out.append((t("Updated: {old}. New: {new}. Removed: {gone}.", old=p.total - p.fresh, new=p.fresh,
                      gone=len(p.removed) or p.removals), False))  # fmt: skip
    if p.removed:
        out.append((t("These will be removed: {names}. What needs them can stop working.", names=_names(p.removed, 8)), True))
    return out


# What programs say when they fail -> what that means, and whether it is certain that nothing was changed.
_REASONS = [
    (r"incorrect (password|authentication) attempt", N("The password was not right, so nothing was changed."), True),
    (r"is not in the sudoers file|is not allowed to (run sudo|execute)|may not run sudo|afraid I can't do that",
     N("You may not install programs on this computer, so nothing was changed. Ask whoever looks after it."), True),
    (r"Could not get lock|is locked by another process|Unable to acquire the dpkg frontend lock",
     N("Another program is installing something right now. Wait a few minutes, then try again."), True),
    (r"No space left on device|You don't have enough free space", N("The disk is full. Make room, then try again."), False),
    (r"Could not resolve|Temporary failure|Network is unreachable|CondaHTTPError|ConnectionError|Failed to fetch",
     N("The internet was not reachable. Check the connection, then try again."), False),
]  # fmt: skip


def ending(parts: list[Progress], code: int | None, declined: bool) -> tuple[str, list[str]]:
    """("good", "bad" or "nothing" for nothing changed; what happened) after one or more commands"""
    p = parts[-1]
    begun, total = any(x.begun for x in parts), sum(x.total for x in parts)
    if declined:
        if begun:
            return "bad", [t("Stopped, because you said no. What was already done stays.")]
        return "nothing", [t("Stopped, because you said no. Nothing was changed.")]
    if code is None:
        return "bad" if begun else "nothing", [t("The program for this update was not found on this computer.")]
    if p.failed:
        failed = list(dict.fromkeys(p.failed))
        done = len(p.set_up.difference(failed)) if p.set_up else max(0, p.total - len(failed))
        names = _names(failed)
        out = [t("{done} of {total} programs were updated. Not finished: {names}", done=done, total=max(done, p.total), names=names)
               if p.total else t("Not finished: {names}", names=names)]  # fmt: skip
        if p.unfinished:
            out.append(t("Before this update, {count} of them had already been left unfinished.", count=p.unfinished))
        return "bad", out
    if code:
        said = "\n".join([*p.lines[-60:], p.tail])
        for pattern, meaning, untouched in _REASONS:
            if re.search(pattern, said):
                return "nothing" if untouched and not begun else "bad", [t(meaning)]
        return "bad", [t("It ended with an error, so perhaps only a part was updated.")]
    out = [t("Updated: {count}", count=total) if total else t("There was nothing new to install.") if p.asked else t("It ran without an error.")]
    if missed := any(x.missed for x in parts):
        out.append(t("Some lists could not be downloaded, so something may be missing."))
    return "bad" if missed else "good", out


def health(before: Health, after: Health | None) -> list[str]:
    """What fits together worse than before."""
    unknown = t("It could not be checked whether everything still fits together.")
    if after is None:
        return [unknown]
    worse, out = after.since(before), [unknown] if before.late or after.late else []
    if worse.dead:
        out.append(t("Since this update, the Python in this folder does not start any more."))
    if worse.broken:
        out.append(t("Since this update, these no longer have everything they need: {names}", names=_names(list(dict.fromkeys(worse.broken.values())))))
    if worse.twice:
        listed = [f"{k} ({', '.join(v)})" for k, v in worse.twice.items()]
        out.append(t("Two versions got mixed up, so programs that use them may not start: {names}", names=_names(listed)))
    return out
