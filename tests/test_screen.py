"""The screen, the terminal in which updates run, what their output means, and whether an environment still fits together."""

import asyncio
import json
import os
import signal
import sys
import threading
import time

import pytest
import rich.color
from rich.color import ColorSystem
from test_easier import OTHER, UV, hit, own_folders, system_hit  # noqa: F401 (a fixture)
from textual import events
from textual.color import Color

from nopeday import app, cli, desk, fix, ignore, judge, lang, machine, plan, schedule, theme, words
from nopeday.fix import Health
from nopeday.scan import Scan, lately
from nopeday.terminal import Progress, Terminal
from nopeday.ubuntu import Status
from nopeday.updates import Update

# --- what programs print (from real runs in containers, shortened)

APT2 = """Reading package lists... 0%\r\rReading package lists... Done\r\r
The following packages will be upgraded:
  conf good
2 upgraded, 1 newly installed, 0 to remove and 11 not upgraded.
1 not fully installed or removed.
Do you want to continue? [Y/n] """
APT3 = """Upgrading:
  mybad  mygood

Installing dependencies:
  mynewdep

Summary:
  Upgrading: 2, Installing: 1, Removing: 0, Not Upgrading: 24
  1 not fully installed or removed.
  Download size: 0 B / 1548 B

Continue? [Y/n] """
BAR = "\x1b7\x1b[40;0f\x1b[42m\x1b[30mProgress: [ {}%]\x1b[49m\x1b[39m [####......] \x1b8"
CONDA = """
The following packages will be REMOVED:

  brotli-python-1.2.1-py312he9c40d5_1
  pysocks-1.7.1-pyha55dd90_7

The following NEW packages will be INSTALLED:

  sniffio            conda-forge/noarch::sniffio-1.3.1-pyhd8ed1ab_2

The following packages will be UPDATED:

  httpx                                 0.27.2-pyhd8ed1ab_0 --> 0.29.0-pyhd8ed1ab_0
  urllib3                              1.26.18-pyhd8ed1ab_0 --> 2.8.1-pyh5ded981_0


Proceed ([y]/n)? """
MAMBA = """  Package          Version  Build            Channel           Size
─────────────────────────────────────────────────────────────────────
  Remove:
─────────────────────────────────────────────────────────────────────

  \x1b[31m- brotli-python\x1b[0m    1.2.1  py312he9c40d5_1  conda-forge\x1b[32m     Cached\x1b[0m
  \x1b[31m- pysocks      \x1b[0m    1.7.1  pyha55dd90_7     conda-forge\x1b[32m     Cached\x1b[0m

  Upgrade:
─────────────────────────────────────────────────────────────────────

  \x1b[31m- urllib3      \x1b[0m  1.26.18  pyhd8ed1ab_0     conda-forge\x1b[32m     Cached\x1b[0m
  \x1b[32m+ urllib3      \x1b[0m    2.8.1  pyh5ded981_0     conda-forge\x1b[32m     Cached\x1b[0m

  Summary:

  Remove: 2 packages
  Upgrade: 1 packages

Confirm changes: [Y/n] """
SETTINGS = """Configuration file '/etc/conf.cfg'
 The default action is to keep your current version.
*** conf.cfg (Y/I/N/O/D/Z) [default=N] ? """


def said(*texts, manager=""):
    p = Progress(manager=manager)
    for text in texts:
        p.feed(text.replace("\n", "\r\n"))
    return p


@pytest.mark.parametrize("text, total, fresh, removed", [
    (APT2, 3, 1, []), (APT3, 3, 1, []), (CONDA, 3, 1, ["brotli-python", "pysocks"]), (MAMBA, 1, 0, ["brotli-python", "pysocks"]),
    ("The following packages will be REMOVED:\n  linux-image-6.8.0-60-generic libfoo-bar-baz*\n0 upgraded, 0 newly installed, 2 to remove and 1 not upgraded.\n"
     "Continue? [Y/n] ", 0, 0, ["linux-image-6.8.0-60-generic", "libfoo-bar-baz"]),
    ("REMOVING:\n  myold\n\nSummary:\n  Upgrading: 0, Installing: 1, Removing: 1, Not Upgrading: 24\nContinue? [Y/n] ", 1, 1, ["myold"]),
])  # fmt: skip
def test_what_an_update_is_going_to_do(text, total, fresh, removed):
    p = said(text, manager="conda" if text in (CONDA, MAMBA) else "sudo")
    assert (p.total, p.fresh, p.removed, p.asked, p.begun) == (total, fresh, removed, True, False)
    assert p.question(0.5, True, True).kind == "yes" and p.question(0.1, True, True) is None
    warnings = [text for text, warning in words.announced(p) if warning]
    assert bool(warnings) == bool(removed) and all(name in warnings[0] for name in removed)


def test_the_same_text_in_any_pieces_gives_the_same():
    whole = said(APT2 + "y\n" + BAR.format(20) + "Unpacking good (2) over (1) ...\n" + BAR.format(40) + "Setting up good (2) ...\n")
    pieces = Progress()
    for c in (APT2 + "y\n" + BAR.format(20) + "Unpacking good (2) over (1) ...\n" + BAR.format(40) + "Setting up good (2) ...\n").replace("\n", "\r\n"):
        pieces.feed(c)
    assert pieces.lines == whole.lines and pieces.share == whole.share == 0.4
    assert whole.lines[-2:] == ["Unpacking good (2) over (1) ...", "Setting up good (2) ..."] and whole.set_up == {"good"} and whole.begun


def test_how_far_it_is():
    assert said("2 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\nUnpacking a (2) over (1) ...\n").share == 0.25
    assert said(MAMBA + "y\nUnlinking urllib3-1\nUnlinking pysocks-1\n").share == 0.5
    assert said("(1/4) Upgrading musl (1 -> 2)\n").share == 0.25
    assert said("Hit:1 http://x noble InRelease\n").share is None
    assert "another program" in said("Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 7... 1s\r").now


STARS = "[sudo] password for u: *****\b \b\b \b\b \b\b \b\b \b\nSorry, try again.\n[sudo] password for u: "


@pytest.mark.parametrize("text, idle, echo, lines, kind", [
    ("[sudo] password for u: ", 0.0, False, True, "secret"),
    ("[sudo] password for u: ", 0.5, False, False, "secret"),  # it prints stars, so it reads key by key
    ("[sudo: authenticate] Password: ", 0.5, False, False, "secret"), (STARS, 0.5, False, False, "secret"),
    ("Kode: ", 0.5, False, False, "secret"),  # set up by somebody, but nothing else was printed before
    ("[sudo] password for u: ", -0.4, False, True, None),  # just answered
    ("Get:1 http://x\nOpening password file: done\n", 9, False, False, None),
    (SETTINGS, 0.5, False, False, "file"), ("x\nWhich services should be restarted? ", 4, False, False, "text"),
    ("x\nWhich services should be restarted? ", 1, False, False, None), ("x\n[More] ", 4, False, False, "text"),
    ("Solving environment: ", 50, True, True, None), ("Solving environment: ", 99, True, True, "quiet"), ("x\nChoose: ", 16, True, True, "text"), ("x\nUnpacking: ", 9, True, True, None),
    ("Delete everything [y/N]", 0.5, True, True, "yes"), ("", 50, True, True, None), ("1 one\nWhich one?\n", 99, False, False, "quiet"),
])  # fmt: skip
def test_which_question_it_is(text, idle, echo, lines, kind):
    asked = said(text).question(idle, echo, lines)
    assert (asked.kind if asked else None) == kind
    assert said(STARS).rejected() and not said("[sudo] password for u: ").rejected()


# --- the terminal of its own

SUDO = """
import sys, termios, time
def ask(prompt, stars):
    old, new = termios.tcgetattr(0), termios.tcgetattr(0)
    new[3] &= ~(termios.ECHO | (termios.ICANON if stars else 0))
    termios.tcsetattr(0, termios.TCSADRAIN, new)
    print(prompt, end="", flush=True)
    got = sys.stdin.readline().strip()
    termios.tcsetattr(0, termios.TCSADRAIN, old)
    print(flush=True)
    return got
for n in range(3):
    if ask("[sudo] password for u: ", sys.argv[1] == "stars") == "right": break
    print("Sorry, try again." if n < 2 else "sudo: 3 incorrect password attempts", flush=True)
else: sys.exit(1)
"""
UPGRADE = SUDO + """
print("2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.")
if input("Do you want to continue? [Y/n] ") != "y": print("Abort."); sys.exit(1)
for x in ("Unpacking", "Setting up"):
    for y in ("one", "two"): print(x, y, "(2) ...", flush=True); time.sleep(.05)
sys.exit(int(sys.argv[2]))
"""


def until(term, what, seconds=8.0):
    """Read until it was said, or until the end."""
    text, limit = "", time.monotonic() + seconds
    while time.monotonic() < limit and term.running and what not in text:
        text += term.read()
        time.sleep(0.01)
    return text


@pytest.fixture
def term():
    made = Terminal()
    yield made
    made.close()


def python(code, *args):
    return [sys.executable, "-c", code, *args]


def test_programs_run_one_after_the_other_in_one_terminal(term):
    seen = []
    for code in (0, 7):
        term.start(python(f"import os, sys; print(os.ttyname(0), os.getcwd(), os.environ['TERM'], os.environ['LC_ALL']); sys.exit({code})"), dict(os.environ))
        seen.append(until(term, "never"))
        assert term.code == code and not term.running
    assert seen[0] == seen[1] and seen[0].split()[1:] == ["/", "dumb", "C.UTF-8"]  # so sudo asks only once
    term.start(["/no/such/program"], {})
    until(term, "never")
    assert term.code is None


@pytest.mark.parametrize("how", ["plain", "stars"])
def test_a_password_is_recognised_and_not_shown(term, how):
    term.start(python(SUDO, how), dict(os.environ))
    p, text = Progress(), until(term, "for u: ")
    p.feed(text)
    time.sleep(0.05)
    assert p.question(0.5, *term.modes()).kind == "secret"
    term.type("right\n")
    text += until(term, "never")
    assert term.code == 0 and "right" not in text


def test_ctrl_c_ends_the_program_and_not_the_terminal(term):
    term.start(python("import time; print('on', flush=True); time.sleep(60)"), dict(os.environ))
    until(term, "on")
    term.interrupt()
    until(term, "never")
    assert not term.running and term.code != 0
    term.start(["true"], dict(os.environ))
    until(term, "never")
    assert term.code == 0


def test_a_lost_helper_is_not_a_success(term):
    os.kill(term._helper.pid, signal.SIGKILL)
    term._helper.wait()
    term.start(["true"], {})
    until(term, "never", 2)
    assert not term.running and term.code == -1


@pytest.mark.parametrize("question, answer", [("*** x (Y/I/N/O/D/Z) [default=N] ? ", "'n'"), ("Do you want to continue? [Y/n] ", "stopped")])
def test_without_a_screen_only_answers_that_change_nothing(term, question, answer, tmp_path):
    out = tmp_path / "answer"
    term.start(python(f"try: x = repr(input({question!r}))\nexcept KeyboardInterrupt: x = 'stopped'\nopen({str(out)!r}, 'w').write(x)"), dict(os.environ))
    term.finish()
    assert out.read_text() == answer


# --- does an environment still fit together?


def environment(folder, python_script="#!/bin/sh\nexit 0\n", **versions):
    site = folder / "lib/python3.12/site-packages"
    for name, found in versions.items():
        for version in found.split():
            (site / f"{name}-{version}.dist-info").mkdir(parents=True)
    (folder / "bin").mkdir(exist_ok=True, parents=True)
    (folder / "bin/python").write_text(python_script)
    (folder / "bin/python").chmod(0o755)
    return str(folder)


def test_two_versions_of_one_package(tmp_path):
    root = environment(tmp_path, pydantic="2.13.4 2.14.4", Pydantic_Core="2.46.4", pydantic_core="2.50.5", numpy="2.1")
    assert fix.twice(root) == {"pydantic": ["2.13.4", "2.14.4"], "pydantic-core": ["2.46.4", "2.50.5"]}
    before = Health(twice={"pydantic": ["2.13.4", "2.14.4"]})
    worse = Health(twice=fix.twice(root)).since(before)
    assert list(worse.twice) == ["pydantic-core"] and worse
    assert "pydantic-core (2.46.4, 2.50.5)" in words.health(before, Health(twice=fix.twice(root)))[0]


@pytest.mark.parametrize("script, broken, dead", [
    ("#!/bin/sh\necho 'No broken requirements found.'\n", [], False),
    ("#!/bin/sh\necho 'pwntools 4.15.0 requires pysocks, which is not installed.'\n"
     "echo 'web3 7.1 has requirement websockets<16, but you have websockets 16.1.'\nexit 1\n", ["pwntools", "web3"], False),
    ("#!/bin/sh\necho 'ImportError: no module' >&2\nexit 1\n", [], True), ("#!/bin/sh\nkill -SEGV $$\n", [], True), ("#!/no/such/shell\n", [], True),
])  # fmt: skip
def test_what_pip_says_about_an_environment(monkeypatch, tmp_path, script, broken, dead):
    root = environment(tmp_path, script)
    monkeypatch.setattr(fix.updates, "is_conda", lambda root: True)
    monkeypatch.setattr(fix, "can_run", lambda update, root: True)
    found = fix.health(plan.Step(("pypi", root), [hit(root=root, kind="pypi")], Update((("conda",),))))
    assert (list(found.broken.values()), found.dead) == (broken, dead)
    told = words.health(Health(), found)
    assert bool(told) == bool(broken or dead)
    assert fix.repair(root, found) == (f"{root}/bin/python -m pip install pysocks" if broken else "")
    assert not words.health(found, found)  # what was there before is not blamed on the update


def test_a_check_that_did_not_end_is_not_a_good_one(monkeypatch, tmp_path):
    assert "could not be checked" in words.health(Health(), None)[0]
    root = environment(tmp_path, "#!/bin/sh\nexec sleep 20\n", numpy="2.1")
    monkeypatch.setattr(fix.updates, "is_conda", lambda root: True)
    monkeypatch.setattr(fix, "can_run", lambda update, root: True)
    monkeypatch.setattr(fix, "PATIENCE", 0.2)
    step = plan.Step(("pypi", root), [hit(root=root, kind="pypi")], Update((("conda",),)))
    before = fix.health(step)
    assert before.late and "could not be checked" in words.health(before, Health())[0]
    broken = Health(broken={"x": "a"}, twice={"numpy": ["2.1", "2.2"]})
    assert ["numpy" in x for x in words.health(before, broken)] == [False, True]  # what was there before is not known, so it is not blamed


def test_no_check_where_nothing_may_run(monkeypatch, tmp_path):
    ran = tmp_path / "ran"
    root = environment(tmp_path / "env", f"#!/bin/sh\ntouch {ran}\n")
    os.makedirs(f"{root}/conda-meta")
    assert fix.health(plan.Step(("pypi", root), [hit(root=root, kind="pypi")], Update((("conda", "update", "-p", root, "x"),)))) is None
    assert not ran.exists()


# --- what the end means


@pytest.mark.parametrize("texts, code, declined, state, words_in_it", [
    ([APT2 + "y\nUnpacking good (2) ...\nSetting up good (2) ...\n"], 0, False, "good", "Updated: 3"),
    ([APT2 + "y\nUnpacking a (2) ...\nSetting up a (2) ...\nErrors were encountered while processing:\n dco-dkms:amd64\nE: Sub-process\n"], 100, False,
     "bad", "1 of 3 programs were updated. Not finished: dco-dkms"),
    (["0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.\n"], 0, False, "good", "nothing new"),
    ([APT2 + "n\nAbort.\n"], 1, True, "nothing", "Nothing was changed"),
    ([CONDA + "y\nExecuting transaction: ...working... done\n", "Proceed? "], 1, True, "bad", "already done stays"),
    (["sudo: 3 incorrect password attempts\n"], 1, False, "nothing", "password was not right"),
    (["sudo: maximum 3 incorrect authentication attempts\n"], 1, False, "nothing", "password was not right"),
    (["v is not in the sudoers file.\n"], 1, False, "nothing", "may not install"),
    (["sudo: I'm sorry v. I'm afraid I can't do that\n"], 1, False, "nothing", "may not install"),
    (["E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 7\n"], 100, False, "nothing", "Another program"),
    ([APT2 + "y\nUnpacking a (2) ...\ndpkg: error: No space left on device\n"], 100, False, "bad", "disk is full"),
    (["W: Failed to fetch http://x\n", "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"], 0, False, "bad", "could not be downloaded"),
    (["W: Failed to fetch http://x\n", APT2 + "y\nUnpacking good (2) ...\nSetting up good (2) ...\n"], 0, False, "bad", "Updated: 3"),
    (["Collecting x\nSuccessfully installed x-1 y-2\n"], 0, False, "good", "Updated: 2"), (["?"], 0, False, "good", "without an error"),
    (["?"], 3, False, "bad", "perhaps only a part"), ([""], None, False, "nothing", "not found"), ([""], -1, False, "bad", "perhaps"),
])  # fmt: skip
def test_what_the_end_of_an_update_means(texts, code, declined, state, words_in_it):
    found, told = words.ending([said(x) for x in texts], code, declined)
    assert found == state and words_in_it in " ".join(told)


# --- the screen


def steps(*roots):
    """Something for the system, and one tool of uv for each name."""
    return Scan("2030-01-01", [system_hit(), *(hit(root=UV + f"tools/{r}", kind="pypi") for r in roots)])


@pytest.fixture
def screen(monkeypatch):
    """An app with these results, whose updates run this Python program instead."""
    monkeypatch.setattr(app, "PATIENCE", 0.0)
    ran = []

    def make(*results, code=UPGRADE, args=("plain", "0"), **more):
        left = list(results or [steps("ruff", "black")])

        def prepare(command):
            ran.append(command)
            return python(code, *args), dict(os.environ)

        monkeypatch.setattr(fix, "prepare", prepare)
        made = app.Nopeday(lambda tell: left.pop(0) if len(left) > 1 else left[0], **more)
        made.ran = ran
        return made

    return make


def drive(made, play, size=(120, 40)):
    async def all_of_it():
        async with made.run_test(size=size) as pilot:

            async def wait(what, seconds=30.0):
                limit = time.monotonic() + seconds
                while not what():
                    assert time.monotonic() < limit, "it did not come: " + text(made)
                    await pilot.pause(0.02)
                await pilot.pause()

            pilot.wait = wait
            pilot.asked = lambda kind: wait(lambda: isinstance(made.screen, app.Update) and made.screen.question and made.screen.question.kind == kind)
            pilot.over = lambda: wait(lambda: isinstance(made.screen, app.Update) and made.screen.over)
            await play(pilot)
        made.close()

    asyncio.run(all_of_it())


def text(made):
    """Everything that can be seen."""
    return "\n".join("".join(s.text for s in strip) for strip in made.screen._compositor.render_strips())


@pytest.mark.parametrize("found, words_in_it", [
    ([], "Nothing to do. No known"), ([hit(state="unknown")], "not everything is settled"), ([hit(target="", severity="low")], "not everything is settled"),
])  # fmt: skip
def test_all_clear_is_only_said_when_it_is(screen, found, words_in_it):
    made = screen(Scan("2030-01-01", found))

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        seen = " ".join(text(made).split())
        assert ("No known vulnerability" in seen) == (not found) and ("Without an update so far" in seen) == bool(found)
        assert all(word in seen for word in words_in_it.split())  # it can be on two lines, with the buttons between them

    drive(made, play)


def test_done_is_only_said_when_nothing_is_left():
    root = UV + "tools/ruff"
    before = plan.steps(steps("ruff"), steps("ruff").hits)[1]
    assert before.root == root and "nothing known is left" in fix.result(before, [], True, [hit(root="/srv/other", kind="pypi", state="unknown")])
    told = fix.result(before, [], True, [hit(root=root, kind="pypi", state="unknown"), hit("CVE-2030-9999", root=root, kind="pypi", target="")])
    assert "nothing known is left" not in told and "2 known vulnerabilities" in told
    node = [hit("CVE-2030-5555", "node", "/usr", kind="runtime", where="/usr", version="20.0.0", target="20.9.0", fix="x")]
    inside = hit("CVE-2030-6666", "tar", "/usr/lib", where="/usr/lib/node_modules/npm/node_modules/tar", state="unknown")
    assert "1 known vulnerabilities" in fix.result(plan.steps(Scan("2030-01-01", node), node)[0], [], True, [inside])
    whole = plan.steps(steps(), steps().hits)[0]
    assert whole.key == plan.SYSTEM and "nothing known is left" not in fix.result(whole, [], True, [hit(root="", kind="kernel", state="unknown")])


def test_the_check_of_an_environment_is_shown_before_the_yes(screen, monkeypatch):
    monkeypatch.setattr(fix, "check", lambda step: ("/env/bin/python", "-m", "pip", "check"))
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("u")
        await pilot.wait(lambda: isinstance(made.screen, app.Ask))
        assert "/env/bin/python -m pip check" in " ".join(text(made).replace("│", " ").split())

    drive(made, play)


def test_a_whole_update_with_the_keyboard(screen):
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        assert "The basic programs of this computer" in text(made) and "sudo apt" not in text(made)
        await pilot.press("u")
        await pilot.wait(lambda: isinstance(made.screen, app.Ask))
        assert made.screen.focused.id == "no" and "sudo apt update" in text(made) and "sudo apt upgrade" in text(made) and not made.ran
        await pilot.press("y")
        await pilot.asked("secret")
        field = made.screen.query_one("#answer")
        assert field.password and field.has_focus
        await pilot.press("enter")  # nothing typed: that is no attempt
        await pilot.press(*"wrong", "enter")
        await pilot.wait(lambda: "not right" in text(made))
        await pilot.press(*"right")
        assert "right" not in text(made).replace("not right", "")
        await pilot.press("enter")
        await pilot.asked("yes")
        assert made.screen.focused.id == "q-no" and "Updated: 2. New: 0. Removed: 0." in text(made)
        await pilot.press("y")
        await pilot.asked("secret")  # this pretended sudo forgets it at once
        await pilot.press(*"right", "enter")
        await pilot.asked("yes")
        await pilot.press("right", "enter")
        await pilot.over()
        assert "Finished" in text(made) and "✓ Updated: 4" in text(made)
        everything = "\n".join(x for part in made.screen.job.parts for x in part.lines)
        assert "right" not in everything
        assert made.screen.focused.id == "next" and "Next: ruff (Python)" in text(made)
        await pilot.press("escape")
        await pilot.wait(lambda: len(made.screen_stack) == 1)
        assert list(made.updated) == [plan.SYSTEM] and not made.trouble and made.query_one("#list").highlighted == 1

    drive(made, play)
    assert made.ran == [("sudo", "apt", "update"), ("sudo", "apt", "upgrade")]


@pytest.mark.parametrize("keys", [["enter"], ["n"], ["escape"], ["q"], ["ctrl+c"], ["N"], ["ㅜ"], ["x", "space", "tab", "tab", "enter"]])
def test_without_a_yes_nothing_runs(screen, keys):
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("u")
        await pilot.wait(lambda: isinstance(made.screen, app.Ask))
        await pilot.press(*keys)
        await pilot.wait(lambda: len(made.screen_stack) == 1)
        assert not made.updated and "not finished" not in text(made)

    drive(made, play)
    assert not made.ran and made.terminal is None


@pytest.mark.parametrize("key", ["y", "Y", "ㅛ"])
def test_a_yes_from_before_the_question_does_not_count(screen, monkeypatch, key):
    made = screen()
    monkeypatch.setattr(app, "PATIENCE", 60)  # so that a slow computer changes nothing

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("u", key, "right", "enter")
        assert isinstance(made.screen, app.Ask) and not made.ran
        await pilot.click("#yes")
        assert isinstance(made.screen, app.Ask) and not made.ran
        monkeypatch.setattr(app, "PATIENCE", 0.1)
        await pilot.pause(0.2)
        await pilot.press(key)
        await pilot.asked("secret")
        await pilot.press("escape")
        await pilot.over()
        assert "Nothing was changed" in text(made) and made.screen.job.state == "nothing"

    drive(made, play)
    assert made.ran == [("sudo", "apt", "update")]


def test_an_old_key_does_not_answer_the_program_either(screen, monkeypatch):
    made = screen(code="print('1 upgraded, 0 newly installed, 0 to remove'); x = input('Continue? [Y/n] '); print('got', x)")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("u", "y")
        await pilot.asked("yes")
        monkeypatch.setattr(app, "PATIENCE", 30)
        await pilot.press("y", "enter", "right", "enter")
        await pilot.click("#q-yes")
        assert made.screen.question
        await pilot.pause(0.3)  # a button takes a second click only after that
        monkeypatch.setattr(app, "PATIENCE", 0)
        await pilot.click("#q-yes")
        await pilot.wait(lambda: any("got y" in x for x in made.screen.job.parts[0].lines))
        await pilot.asked("yes")
        await pilot.press("n")
        await pilot.over()

    drive(made, play)


@pytest.mark.parametrize("key", ["q", "ctrl+q", "escape", "r", "enter", "e", "ctrl+c"])
def test_a_running_update_is_not_left_or_cut_off_by_one_key(screen, key, tmp_path):
    go = tmp_path / "go"
    code = f"import os, time; print('on', flush=True)\nwhile not os.path.exists({str(go)!r}): time.sleep(.02)\nprint('through')"
    made = screen(Scan("2030-01-01", [hit(root=UV + "tools/ruff", kind="pypi")]), code=code)

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("u", "y")
        await pilot.wait(lambda: isinstance(made.screen, app.Update) and made.screen.job.parts[0].lines)
        await pilot.press(key)
        await pilot.pause(0.1)
        assert isinstance(made.screen, app.Update) and not made.screen.over and made.is_running
        go.touch()
        await pilot.over()
        assert "through" in made.screen.job.parts[0].lines and made.screen.job.state == "good"

    drive(made, play)


def test_two_times_ctrl_c_stops_it(screen):
    made = screen(code="import time; print('Unpacking a (1) ...', flush=True); time.sleep(60)")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("u", "y")
        await pilot.wait(lambda: isinstance(made.screen, app.Update) and made.screen.job.parts[0].lines)
        await pilot.press("ctrl+c", "ctrl+c")
        await pilot.over()
        assert made.screen.job.state == "bad"

    drive(made, play)
    assert len(made.ran) == 1  # the second command of the step did not start


def test_what_failed_is_not_called_updated_and_can_be_tried_again(screen):
    made = screen(code="import sys; print('Unpacking a (1) ...'); sys.exit(1)")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        for _ in range(2):
            await pilot.press("u", "y")
            await pilot.over()
            assert "Ended, please read" in text(made) and "✓ It" not in text(made)
            await pilot.press("enter")
            await pilot.wait(lambda: len(made.screen_stack) == 1)
            assert made.trouble == {plan.SYSTEM} and "not finished" in text(made) and "✓ The basic" not in text(made)
            assert not made.query_one("#update").disabled

    drive(made, play)
    assert len(made.ran) == 2


def test_a_fault_of_this_program_does_not_hide_a_running_update(screen, monkeypatch):
    made = screen(code="import time; print('on', flush=True); time.sleep(.5)")
    monkeypatch.setattr(Progress, "_read", lambda self, line: 1 / 0)

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("u", "y")
        await pilot.over()
        assert not made.terminal.running and made.screen.job.state == "bad" and "ZeroDivisionError" in text(made)

    drive(made, play)


def test_the_second_look_says_what_came_of_it(screen):
    made = screen(steps("ruff"), steps(), steps(), code="")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        for _ in range(2):  # the system, then ruff; after the last one it looks again by itself
            await pilot.press("u", "y")
            await pilot.over()
            await pilot.press("escape")
            await pilot.pause(0.1)
        await pilot.wait(lambda: made.results)
        shown = " ".join(text(made).split())
        assert "ruff (Python): done: nothing known is left there" in shown and "unchanged: 1 known" in " ".join(made.results)
        await pilot.press("r")
        await pilot.wait(lambda: not made.busy)
        assert made.tab == "ready" and not made.results

    drive(made, play)


def test_where_root_was_borrowed_nothing_can_be_started(screen, monkeypatch):
    made = screen()
    monkeypatch.setattr(app.fix, "refused", lambda: "Start this without sudo")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        assert "Start this without sudo" in text(made) and made.query_one("#update").disabled
        await pilot.press("u", "y")
        assert len(made.screen_stack) == 1

    drive(made, play)
    assert not made.ran


def test_names_from_outside_are_only_text(screen):
    nasty = "[bold red]x[/] [@click=app.quit]y[/]\x1b[2J\nDone"
    made = screen(Scan("2030-01-01", [hit(what=nasty, root=f"/srv/{nasty}")], gaps=[nasty], notes=[nasty]))

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        for _ in range(2):
            for _ in range(3):
                assert "\x1b" not in text(made)
                await pilot.press("right")
            assert made.is_running and "[bold red]x[/]" in text(made)
            await pilot.press("e")

    drive(made, play)


def test_a_failed_look_is_told_and_can_be_repeated(screen):
    tries = []

    def look(tell):
        tries.append(1)
        if len(tries) == 1:
            raise OSError("[Errno 5] [/no] markup")
        return steps("ruff")

    made = screen()
    made.look = look

    async def play(pilot):
        await pilot.press("question_mark")  # the help stands over it when it comes
        await pilot.wait(lambda: not made.busy)
        await pilot.press("escape")
        await pilot.wait(lambda: "[Errno 5] [/no]" in text(made))
        await pilot.press("r")
        await pilot.wait(lambda: made.scan)

    drive(made, play)


def test_leaving_while_it_still_looks(screen):
    made = screen()
    gone = threading.Event()
    made.look = lambda tell: gone.wait(8) and tell("late")

    async def play(pilot):
        await pilot.press("q")

    began = time.monotonic()
    drive(made, play)
    assert time.monotonic() - began < 6 and made.return_value == 130
    gone.set()


def test_more_details_are_remembered(screen):
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        assert CVE_SHOWN not in text(made)
        await pilot.press("ㄷ")  # "e" on a Korean keyboard
        assert CVE_SHOWN in text(made) and "sudo apt update && sudo apt upgrade" in text(made)

    drive(made, play)
    assert desk.detailed_view() and screen().detailed


CVE_SHOWN = "CVE-2030-1111"


def test_a_long_list_opens_with_enter(screen):
    made = screen(steps(*(f"tool{n}" for n in range(20))))

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        assert made.query_one("#list").option_count == made.SHORT + 1 and "1 / 21" in text(made)
        await pilot.press("end")
        assert "9 more" in text(made)
        await pilot.press("enter")
        assert made.query_one("#list").option_count == 21 and len(made.screen_stack) == 1

    drive(made, play)


def test_the_same_name_in_two_folders(screen):
    made = screen(Scan("2030-01-01", [hit(root="/srv/one/shop"), hit(root="/srv/two/shop"), hit(root="/srv/blog")]))

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        shown = text(made)
        assert "shop (JavaScript, one)" in shown and "shop (JavaScript, two)" in shown and "blog (JavaScript)" in shown

    drive(made, play)


@pytest.mark.parametrize("size", [(130, 40), (80, 24), (60, 20)])
def test_the_command_and_both_answers_can_be_seen_in_a_small_window(screen, size):
    made = screen(code="print('x'); input('Continue? [Y/n] ')")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("u")
        await pilot.wait(lambda: isinstance(made.screen, app.Ask))
        await pilot.pause(0.1)
        assert all(x in text(made) for x in ("sudo apt upgrade", "No, go back", "Yes, update"))
        await pilot.press("y")
        await pilot.asked("yes")
        await pilot.press("l")
        await pilot.pause(0.1)
        assert all(x in text(made) for x in ("No, stop here", "Yes, go on"))
        await pilot.press("n")
        await pilot.over()

    drive(made, play, size)


# --- one after the other, finding, colours, and how old it all is


def test_the_next_one_is_one_key_away_and_asks_again(screen):
    made = screen(steps("ruff", "black"), code="")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("u", "y")
        await pilot.over()
        await pilot.press("enter")
        await pilot.wait(lambda: isinstance(made.screen, app.Ask))
        assert "Update ruff (Python) now?" in text(made) and made.screen.focused.id == "no" and len(made.ran) == 2
        await pilot.press("enter")  # which is a no
        await pilot.wait(lambda: len(made.screen_stack) == 1)
        assert len(made.ran) == 2 and list(made.updated) == [plan.SYSTEM]
        await pilot.press("u", "y")
        await pilot.over()
        await pilot.press("enter", "y")
        await pilot.over()
        assert len(made.ran) == 4 and not made.screen.following and made.screen.focused.id == "leave" and not made.screen.query_one("#next").display

    drive(made, play)


def test_finding(screen):
    folded = [hit(f"CVE-2030-{n}", root=UV + f"tools/tool{n}", kind="pypi") for n in range(5000, 5020)]
    made = screen(Scan("2030-01-01", [*folded, hit("CVE-2030-7777", what="blog", root="/srv/blog"), hit("CVE-2030-8888", what="vague", state="unknown")]))

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        rows = made.query_one("#list")
        await pilot.press("slash", *"tool5019")
        assert rows.option_count == 1 and made.chosen[0].hits[0].ids == ["CVE-2030-5019"] and "Update here (1)" in text(made)  # one that is folded away
        await pilot.press("enter")
        assert rows.has_focus and len(made.screen_stack) == 1  # this Enter only ended the typing
        await pilot.press("escape", "slash", "escape")
        assert not made.sought and rows.option_count == made.SHORT + 1 and not made.query_one("#find").display
        await pilot.press("slash", *"cve-2030-7777")
        assert made.tab == "hand" and "blog" in text(made)  # it is in another list
        made.query_one("#find").value = "CVE-2030-8888"
        await pilot.pause()
        assert made.tab == "know" and "vague" in text(made)  # which only "More details" would list
        made.query_one("#find").value = "CVE-2031-1234"
        await pilot.pause()
        assert "Nothing in this list has" in text(made) and "nopeday CVE-2031-1234" in " ".join(text(made).split())
        made.query_one("#find").value = "[/x] ("
        await pilot.press("q", "r", "down")
        assert made.is_running and not made.busy and made.sought == "[/x] (qr" and rows.has_focus

    drive(made, play)


def test_an_update_out_of_what_was_found_goes_on_with_the_whole_list(screen):
    made = screen(steps(*(f"tool{n}" for n in range(20))), code="")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("slash", *"tool17", "enter", "u", "y")
        await pilot.over()
        await pilot.press("enter")
        await pilot.wait(lambda: isinstance(made.screen, app.Ask))
        assert not made.sought and made.chosen[0].key == plan.SYSTEM and made.query_one("#list").option_count == 21
        assert [k[1].rpartition("/")[2] for k in made.updated] == ["tool17"]

    drive(made, play)


def test_choosing_a_computer_does_not_press_update(screen):
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("s")
        await pilot.wait(lambda: isinstance(made.screen, app.Computers))
        await pilot.press("enter")
        await pilot.pause(0.2)
        assert len(made.screen_stack) == 1 and "1 / 3" in text(made)

    drive(made, play)


def test_what_is_new_since_yesterday(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    day = 86400
    assert lately({"a", "b"}, 100 * day) == set()  # the first look: everything would be new
    assert lately({"a", "b", "c"}, 101 * day) == {"c"} and lately({"a", "c"}, 101.5 * day) == {"c"}
    assert lately({"a", "b", "c"}, 102.1 * day) == set()  # b was only out of sight, and c is no longer new
    assert lately({"a", "d"}, 103 * day, keep=False) == {"d"} and lately({"a", "d"}, 104 * day) == {"d"}  # nothing was written the time before
    assert lately({"a"}, 500 * day) == set() and lately({"a", "b"}, 501 * day) == {"b"}  # after a year it is forgotten
    (tmp_path / "nopeday/first-seen.json").write_text("[1]")
    assert lately({"x"}, 600 * day) == set() and (tmp_path / "nopeday/first-seen.json").stat().st_mode & 0o777 == 0o600


def test_new_ones_and_old_lists_are_marked(screen, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    made = screen(steps("ruff"), steps("ruff", "black"))

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        assert "New since yesterday" not in text(made) and "compared with the lists of" in text(made)
        await pilot.press("r")
        await pilot.wait(lambda: not made.busy)
        assert "New since yesterday: 1" in text(made) and "update  new" in text(made)
        made.looked -= 7 * 3600
        made.age()
        await pilot.pause()
        assert "! The lists are from" in text(made)
        made.looked = time.time()
        made.scan.oldest = 1.9e9 - 86400 * 2000  # there was no network
        made.age()
        await pilot.pause()
        assert "! The lists are from 2024-" in text(made)

    drive(made, play, (150, 40))


def test_light_or_dark_is_remembered(screen, monkeypatch):
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        assert made.theme == "nopeday-light"
        await pilot.press("ㅅ")  # "t" on a Korean keyboard
        assert made.theme == "nopeday-dark"

    drive(made, play)
    assert screen().theme == "nopeday-dark"
    ignore.file().with_name("colours").write_text("nonsense")
    assert screen().theme == "nopeday-light"
    monkeypatch.setenv("COLORFGBG", "15;0")
    assert screen().theme == "nopeday-dark"


def test_names_from_outside_in_titles_and_in_what_is_looked_for(screen):
    evil = "[@click=app.quit][red]$primary x[b]\x1b]0;t\x07\u202e"
    shown = "[@click=app.quit][red]$primary"
    made = screen(Scan("2030-01-01", [hit(root=UV + f"tools/{evil}{n}", kind="pypi") for n in (1, 2)]), code="")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        assert text(made).count(shown) >= 3  # in the list and in the title of the card
        await pilot.press("slash")
        made.query_one("#find").post_message(events.Paste(evil))
        await pilot.pause(0.1)
        assert not made.query_one("#find").value  # not with signs that control the terminal
        made.query_one("#find").post_message(events.Paste(shown + "nothing"))
        await pilot.wait(lambda: "Nothing in this list has" in text(made))
        assert "\x1b" not in text(made) and "\u202e" not in text(made)
        await pilot.press("escape", "enter")
        assert made.tab == "hand" and len(made.screen_stack) == 1 and not made.ran  # a command with such a name is only shown

    drive(made, play, (150, 45))


def light(colour):
    parts = [c / 255 for c in Color.parse(colour).rgb]
    return sum(w * (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4) for w, c in zip((0.2126, 0.7152, 0.0722), parts, strict=True))


def contrast(a, b):
    a, b = sorted((light(a), light(b)))
    return (b + 0.05) / (a + 0.05)


@pytest.mark.parametrize("c", [theme.DARK, theme.LIGHT], ids=lambda c: c.name)
def test_everything_can_be_read(c):
    for ground in (c.background, c.surface, c.cursor):
        for ink in (c.text, c.soft, c.main, c.good, c.warn, c.high, c.bad):
            assert contrast(ink, ground) >= (4.5 if ground != c.cursor or ink in (c.text, c.soft) else 3), (ink, ground)
    assert contrast(c.text, c.panel) >= 4.5 and contrast(c.soft, c.panel) >= 4.5 and all(contrast(c.on, x) >= 4.5 for x in (c.main, c.good))
    assert all(contrast(*pair) >= 4.5 for pair in c.fills.values()) and all(contrast(theme.CALL_ON, x) >= 4.5 for x in (theme.CALL, theme.CALL_HOVER))
    for left, right in theme.HERO.values():
        assert all(contrast(theme.WHITE, theme.between(left, right, n / 10)) >= 4.5 for n in range(11))
    for system in (ColorSystem.EIGHT_BIT, ColorSystem.STANDARD):  # the chosen line is seen in terminals with few colours too
        cursor, ground = (rich.color.Color.parse(x).downgrade(system) for x in (c.cursor, c.surface))
        assert cursor.number != ground.number


@pytest.mark.parametrize("code", ["en", "ko", "ja", "zh", "es", "fr", "de", "pt"])
def test_every_language_fits_into_a_small_window(screen, code):
    lang.use(code)
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.pause()
        rows = text(made).splitlines()
        assert all(lang.t(x) in rows[-1] for x in ("Quit", "Menu", "Find")) and lang.t("Look again") in rows[0]
        assert lang.t("Update all ({count})", count=3) in text(made) and any(lang.t("Only this one") in r and lang.t("Copy the command") in r for r in rows)
        await pilot.press("m")
        await pilot.wait(lambda: isinstance(made.screen, app.Choose))
        assert all(lang.t(x) in text(made) for x in ("Save a report", "Update nopeday itself", "Quit", "Back"))
        await pilot.press("escape", "enter")
        await pilot.wait(lambda: isinstance(made.screen, app.Ask))
        assert lang.t("No, go back") in text(made) and lang.t("Yes, update") in text(made)
        made.screen.dismiss(False)
        await pilot.wait(lambda: len(made.screen_stack) == 1)

    drive(made, play, (80, 24))


# --- several with one yes, what is left out, and the menu


def test_one_yes_for_all_that_it_has_shown(screen):
    made = screen(steps("ruff", "black"), steps(), code="print('done')")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        assert "Update all (3)" in text(made)
        await pilot.press("end", "space")  # black is left out
        assert "Update the chosen ones (2)" in text(made) and "[ ]" in text(made)
        await pilot.press("enter")
        await pilot.wait(lambda: isinstance(made.screen, app.Ask))
        shown = text(made)
        assert "Update these 2 now?" in shown and all(x in shown for x in ("sudo apt update", "sudo apt upgrade", "uv tool upgrade ruff")) and "black" not in shown
        assert made.screen.focused.id == "no" and not made.ran
        await pilot.press("y")
        await pilot.wait(lambda: isinstance(made.screen, app.Note))
        assert "All done" in text(made) and len(made.updated) == 2
        await pilot.press("enter")
        await pilot.wait(lambda: made.results and not made.busy)  # it has looked again by itself
        assert "Result of the last updates" in text(made)

    drive(made, play)
    assert made.ran == [("sudo", "apt", "update"), ("sudo", "apt", "upgrade"), ("uv", "tool", "upgrade", "ruff")]
    assert [(d["what"], d["good"]) for d in fix.remembered()] == [("ruff (Python)", True), ("The basic programs of this computer", True)]


@pytest.mark.parametrize("go_on", [False, True])
def test_one_that_fails_holds_up_the_rest(screen, go_on):
    made = screen(steps("ruff"), code="import sys; print('Unpacking a (1) ...'); sys.exit(1)")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("enter", "y")
        await pilot.over()
        assert "Go on with the rest" in text(made) and "Stop here" in text(made) and made.screen.focused.id == "leave" and len(made.ran) == 1
        await pilot.press(*(["right"] if go_on else []), "enter")
        if go_on:
            await pilot.wait(lambda: isinstance(made.screen, app.Update) and made.screen.place == 1 and made.screen.over)
            await pilot.press("enter")
        await pilot.wait(lambda: isinstance(made.screen, app.Note))
        assert "Not everything ended well" in text(made) and ("left out" in text(made)) != go_on

    drive(made, play)
    assert len(made.ran) == (2 if go_on else 1) and not any(d["good"] for d in fix.remembered())


def test_the_big_button_takes_only_what_can_be_seen(screen):
    made = screen(code="")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("slash", *"black", "enter", "enter")
        await pilot.wait(lambda: isinstance(made.screen, app.Ask))
        assert "Update black (Python) now?" in text(made) and "ruff" not in text(made)
        await pilot.press("escape")

    drive(made, play)


def test_the_menu(screen, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    timer = []
    monkeypatch.setattr(schedule, "installed", lambda: bool(timer))
    monkeypatch.setattr(schedule, "install", lambda at: timer.append(at) or True)
    monkeypatch.setattr(schedule, "remove", timer.clear)
    made = screen(newer=lambda: "9.9.9", upgrade=("uv", "tool", "upgrade", "nopeday"))

    async def play(pilot):
        await pilot.wait(lambda: made.latest)
        assert "nopeday 9.9.9 is out" in text(made)
        await pilot.press("w")
        await pilot.wait(lambda: isinstance(made.screen, app.Note))
        [file] = tmp_path.glob("nopeday-*.html")
        assert "ruff" in file.read_text() and file.stat().st_mode & 0o777 == 0o600 and str(file.name) in text(made).replace("\n", "")
        await pilot.press("escape", "h")
        await pilot.wait(lambda: "Nothing has been updated" in text(made))
        for there in (["09:00"], []):
            await pilot.press("escape", "m", "d")
            await pilot.wait(lambda: isinstance(made.screen, app.Confirm))
            await pilot.press("enter")  # which is a no
            await pilot.pause()
            assert timer != there
            await pilot.press("m", "d")
            await pilot.wait(lambda: isinstance(made.screen, app.Confirm))
            await pilot.press("y")
            await pilot.wait(lambda there=there: timer == there)
        await pilot.press("m", "n")
        await pilot.wait(lambda: isinstance(made.screen, app.Confirm))
        assert "uv tool upgrade nopeday" in text(made) and not made.after
        await pilot.press("y")

    drive(made, play)
    assert made.after == "upgrade"


def test_another_language_is_remembered(screen):
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("m", "l")
        await pilot.wait(lambda: isinstance(made.screen, app.Choose) and "Deutsch" in text(made))
        await pilot.press("down", "enter")

    drive(made, play)
    assert made.after == "again" and cli.chosen_language([]) == "ko" and cli.chosen_language(["--lang", "de"]) == "de" and cli.chosen_language(["--json"]) == "en"


def test_a_click_on_the_mark_leaves_it_out(screen):
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        rows = made.query_one("#list")
        await pilot.click("#list", offset=(rows.gutter.left + 1, rows.gutter.top))
        assert made.skipped == {plan.SYSTEM} and len(made.screen_stack) == 1
        await pilot.click("#list", offset=(rows.gutter.left + 12, rows.gutter.top))
        assert made.skipped == {plan.SYSTEM} and len(made.screen_stack) == 1  # the name only chooses the line

    drive(made, play)


# --- when it opens


@pytest.mark.parametrize("argv, opens", [
    ([], True), (["fix"], True), (["--lang", "ko"], True), (["fix", "--lang=ko"], True), (["scan"], False), (["fix", "--plain"], False),
    (["fix", "--all"], False), (["gui"], False), (["tui"], False), (["--json"], False), (["--all"], False), (["CVE-2030-1111"], False), (["-h"], False),
])  # fmt: skip
def test_which_commands_open_the_screen(monkeypatch, argv, opens):
    monkeypatch.setattr(app, "possible", lambda: True)
    assert cli.for_the_screen(argv) == opens
    monkeypatch.setattr(app, "possible", lambda: False)
    assert not cli.for_the_screen(argv)


def test_no_screen_without_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr(app, "possible", lambda: False)
    with pytest.raises(SystemExit):
        cli.main(["tui"])
    assert "nopeday scan" in capsys.readouterr().out


# --- what may run, and Ubuntu Pro


@pytest.mark.parametrize("name", ["a\nb", "a\u202eb", "a\x1b[2Jb", "a\u200bb"])
def test_what_cannot_be_shown_as_it_is_is_not_run(monkeypatch, name):
    monkeypatch.setattr(fix.updates, "other_owner", lambda *a, **k: False)
    monkeypatch.setattr(fix, "_yours", lambda command, root: True)
    command = ("conda", "update", "-p", f"/home/u/{name}", "urllib3")
    assert not fix.can_run(Update((command,)), "/home/u/x") and fix.can_run(Update((("conda", "update", "-p", "/home/u/a  b", "urllib3"),)), "/home/u/x")


def test_updates_that_need_ubuntu_pro(tmp_path):
    entry = machine.Installed("demo", "1.0-1", ["demo"])
    status = Status("fixed", "1.0-1ubuntu0.1~esm1", pro=True)
    box = judge.Machine(machine.Inventory(), [], {}, ("ubuntu", "noble"), "6.8.0")
    without = judge.judge_package(entry, status, box)
    box.pro = True
    active = judge.judge_package(entry, status, box)
    assert without.pro and "pro attach" in without.fix and not active.pro and "attach" not in active.fix

    only = plan.steps(Scan("2030-01-01", updates={"demo": (without, [OTHER])}), [hit(root="/srv/shop")])
    assert [s.key[0] for s in only] == ["npm", "system"] and only[1].only_pro and "ubuntu.com/pro" in words.effect(only[1])
    both = plan.steps(Scan("2030-01-01", updates={"demo": (without, [OTHER]), "x": (active, [OTHER])}), [hit(root="/srv/shop")])
    assert [s.key[0] for s in both] == ["system", "npm"] and not both[0].only_pro

    known = tmp_path / "status.json"
    assert not machine.pro(known)
    for content, expected in (({"attached": False}, False), ({"attached": True, "services": [{"name": "esm-infra", "status": "enabled"}]}, True),
                              ({"attached": True, "services": [{"name": "esm-infra", "status": "disabled"}]}, False), ([], False)):  # fmt: skip
        known.write_text(json.dumps(content))
        assert machine.pro(known) == expected
