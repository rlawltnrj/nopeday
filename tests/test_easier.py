"""The first screen, the typed commands, what is left out, `nopeday fix` and the HTML report."""

import json
import os
import pty
import re
import stat
import subprocess
import sys
import time
import types

import pytest

from nopeday import cli, fix, ignore, judge, lang, page, plan, report, updates, words
from nopeday.packages import Copy
from nopeday.scan import Hit, Scan
from nopeday.updates import Update

CVE, OTHER = "CVE-2030-1111", "CVE-2030-2222"


@pytest.fixture(autouse=True)
def own_folders(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path_factory.mktemp("config")))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path_factory.mktemp("state")))
    for name in ("SUDO_UID", "NVM_DIR", "UV_TOOL_DIR", "UV_PYTHON_INSTALL_DIR", "PIPX_HOME", "XDG_DATA_HOME", "CONDA_EXE", "MAMBA_EXE",
                 "MAMBA_ROOT_PREFIX"):  # fmt: skip
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", "/home/u")


def hit(ident=CVE, what="demo", root="/srv/shop", *, kind="npm", target="2.0.0", running=False, exploited=None, image="", where="",
        state="vulnerable", version="1.0.0", severity="high", fix="x", **more):  # fmt: skip
    finding = judge.Finding(what, where or f"{root}/node_modules/{what}", version, state, running, None, "why", fix if target else "",
                            kind=kind, target=target, image=image, root=root)  # fmt: skip
    return Hit([ident], "Bad things", severity, "2030-01-02", exploited, finding, **more)


def system_hit(ident=CVE, what="openssl", **more):
    return hit(ident, what, "", kind="system", where="system package", fix="sudo apt update && sudo apt install --only-upgrade x", **more)


def look(monkeypatch, *results):
    """Scans with known results instead of this computer."""
    left = list(results)
    monkeypatch.setattr(cli, "read_images", lambda client, args: ([], []))
    monkeypatch.setattr(cli, "read_machine", lambda client, roots, budget: None)
    monkeypatch.setattr(cli.scanner, "scan", lambda client, m, days, others: left.pop(0) if len(left) > 1 else left[0])


# --- what people type


def test_nothing_typed_means_scan(monkeypatch, capsys):
    look(monkeypatch, Scan("2030-01-01", [hit()]))
    assert cli.main([]) == 12 and "What to do first" in capsys.readouterr().out
    assert cli.main(["--all"]) == 12 and "A fix is waiting" in capsys.readouterr().out


@pytest.mark.parametrize("typed, meant", [([], ["scan"]), (["--json"], ["scan", "--json"]), ([CVE.lower()], ["check", CVE.lower()]),
                                          (["help"], ["--help"]), (["help", "check"], ["check", "--help"]), (["last"], ["last"])])  # fmt: skip
def test_short_forms(typed, meant):
    assert cli.spell_out(typed) == meant


def test_a_typing_mistake_gets_a_hint_and_runs_nothing(monkeypatch, capsys):
    monkeypatch.setattr(cli, "run", lambda *a: pytest.fail("must not run"))
    assert cli.main(["scna"]) == 2 and "nopeday scan" in capsys.readouterr().out
    assert cli.main(["xyzzy"]) == 2 and "nopeday --help" in capsys.readouterr().out
    for wrong in (["scan", "--al"], ["check"], ["check", "CVE-1"], ["scan", "--path", "/nowhere"], ["scan", "--days", "x"]):
        with pytest.raises(SystemExit) as stopped:
            cli.main(wrong) if wrong != ["check", "CVE-1"] else cli.wrong("x")
        assert stopped.value.code == 2


@pytest.mark.parametrize("code", lang.LANGUAGES)
def test_help_in_every_language(code, capsys):
    assert cli.main(["--help", "--lang", code]) == 0
    text = capsys.readouterr().out
    assert "nopeday fix" in text and "nopeday check CVE-2024-6387" in text
    for command in cli.COMMANDS:
        with pytest.raises(SystemExit):
            cli.main([command, "--help", "--lang", code])
        shown = capsys.readouterr().out
        assert f"nopeday {command}" in shown and ("show this help" in shown) == (code == "en")


# --- the first screen


def test_the_first_screen_is_short_and_says_how_much_more_there_is(capsys):
    hits = [hit(root=f"/srv/{n}") for n in range(30)] + [hit(root="/srv/late", running=True, exploited="2030-01-01")]
    hits += [hit(OTHER, root="/srv/x", target="", exploited="2030-01-01"), hit(OTHER, root="/srv/y", state="unknown")]
    result = Scan("2030-01-01", hits, gaps=[f"gap {n}" for n in range(9)], notes=["reboot"])
    report.show_first(result, hits, False)
    text = capsys.readouterr().out
    assert len(text.splitlines()) < 50
    assert "1. demo 1.0.0 -> 2.0.0  [high, exploited in the wild, running]" in text and "/srv/late" in text
    assert "more places with a waiting fix: 26" in text and "stopgap" in text and "Could not be decided" in text
    assert "gap 2" in text and "gap 3" not in text and "... and 6 more" in text and "* reboot" in text


def test_nothing_found_still_says_everything_that_was_not_checked(capsys):
    report.show_first(Scan("2030-01-01", gaps=[f"gap {n}" for n in range(9)]), [], False)
    text = capsys.readouterr().out
    assert all(f"gap {n}" in text for n in range(9)) and "What to do" not in text


def test_what_cannot_be_helped_is_at_least_counted(capsys):
    hits = [hit(target="", severity="low"), hit(OTHER, image="shop:1", target="", severity="low"), hit(OTHER, image="shop:1", state="unknown")]
    report.show_first(Scan("2030-01-01", hits), hits, False)
    text = capsys.readouterr().out
    assert "minor or not in use (2)" in text and "Could not be decided: look at these yourself (1)" in text and "nopeday scan --all" in text


def test_all_system_packages_are_one_step():
    waiting = {"openssl 1": (system_hit().finding, [CVE, OTHER]), "curl 1": (system_hit(what="curl").finding, ["CVE-2030-3333"])}
    hits = [hit(running=True, exploited="2030-01-01"), hit(root="/srv/b"), system_hit()]
    first, second, third = plan.steps(Scan("2030-01-01", hits, waiting), hits)
    assert first.urgent and first.key == ("npm", "/srv/shop") and third.key == ("npm", "/srv/b")
    assert second.key == plan.SYSTEM and second.update.command() == "sudo apt update && sudo apt upgrade"
    assert second.counted == {CVE, OTHER, "CVE-2030-3333"} and second.waiting == 2


def test_the_worst_comes_first_but_not_what_nobody_can_fix():
    system = system_hit(running=True)
    site = hit(OTHER, "core", "/var/www", kind="wordpress", running=True, severity="critical")
    unfixed = [system_hit("CVE-2030-3333", w, target="", running=True, severity="critical") for w in ("glibc", "krb5")]
    hits = [system, *unfixed, site]
    for h in hits:
        h.finding.network = True
    steps = plan.steps(Scan("2030-01-01"), hits)
    assert [s.key for s in steps] == [("wordpress", "/var/www"), plan.SYSTEM, plan.OPEN] and all(s.urgent for s in steps)
    for h in unfixed:
        h.exploited = "2030-01-01"
    assert plan.steps(Scan("2030-01-01"), hits)[0].key == plan.OPEN


def test_an_old_process_is_not_solved_by_another_upgrade():
    old = system_hit(state="stale", running=True)
    old.finding.fix = "restart: nginx"
    (step,) = plan.steps(Scan("2030-01-01", [old]), [old])
    assert not step.update.run and str(step.update) == "restart: nginx"


def test_the_npm_of_an_old_node_comes_with_the_new_node():
    root = "/home/u/.nvm/versions/node/v24.1.0"
    node = hit(what="node", root=root, kind="runtime", where=root, version="24.1.0", target="24.2.0")
    npm = hit(OTHER, "tar", f"{root}/lib", where=f"{root}/lib/node_modules/npm/node_modules/tar")
    other = hit("CVE-2030-3333", "cowsay", f"{root}/lib", where=f"{root}/lib/node_modules/cowsay")
    steps = plan.steps(Scan("2030-01-01"), [node, npm, other])
    assert [s.key[0] for s in steps] == ["runtime", "npm"] and steps[0].counted == {CVE, OTHER} and steps[0].npm == 1
    assert "npm@" not in steps[1].update.command()
    assert plan.steps(Scan("2030-01-01"), [npm])[0].update.command().endswith("npm@latest")  # a current Node.js


# --- commands


def test_conda_has_names_of_its_own(tmp_path, monkeypatch):
    root = tmp_path / "env"
    (root / "conda-meta").mkdir(parents=True)
    for file, listed in (("brotli-python-1.1.0-py312_1", "brotli-1.1.0"), ("jupyter_server-2.0-pyh_0", "jupyter_server-2.0"),
                         ("setuptools-70.0-py_0", "setuptools-70.0-py3.12"), ("idna-3.6-py_0", "idna-3.6")):  # fmt: skip
        name = f"lib/python3.12/site-packages/{listed}.{'egg' if 'py3.12' in listed else 'dist'}-info/x"
        (root / "conda-meta" / f"{file}.json").write_text(json.dumps({"files": [name]}))
    copies = [(Copy("pypi", n, f"{root}/lib/python3.12/site-packages/{n}", str(root), v), "9") for n, v in
              (("brotli", "1.1.0"), ("jupyter-server", "2.0"), ("setuptools", "70.0"), ("idna", "3.7"), ("pyjwt", "2.8"))]  # fmt: skip
    conda, pip = updates.how_to_update(copies).run
    assert conda[1:] == ("update", "-p", str(root), "brotli-python", "jupyter_server", "setuptools")
    assert pip == (f"{root}/bin/python", "-m", "pip", "install", "idna>=9", "pyjwt>=9")  # pip put this idna over the other one
    both = [(Copy("runtime", "node", str(root), str(root), "22.1.0"), "22.9.1"), (Copy("runtime", "python", str(root), str(root), "3.12.1"), "3.12.9")]
    assert updates.how_to_update(both).run[0][1:] == ("install", "-p", str(root), "nodejs>=22.9.1,<23", "python>=3.12.9,<3.13")
    for update in (updates.how_to_update(copies), updates.how_to_update(both)):
        assert not fix.can_run(update, str(root))  # only looks like an environment
        with monkeypatch.context() as home:
            home.setenv("HOME", str(tmp_path))
            (tmp_path / ".conda").mkdir(exist_ok=True)
            (tmp_path / ".conda/environments.txt").write_text(f"{root}\n")
            assert fix.can_run(update, str(root))


NVM, UV, PIPX = "/home/u/.nvm/versions/node/v24.1.0", "/home/u/.local/share/uv/", "/home/u/.local/share/pipx/venvs/"
SAFE = [(("nvm", "install", "24"), NVM), (("nvm", "install", "24", "--reinstall-packages-from=24.1.0"), NVM), (("nvm", "alias", "default", "24"), NVM), (("nvm", "alias", "default", "24.1.0"), NVM), (("npm", "install", "-g", "--prefix", NVM, "npm@latest"), NVM + "/lib"),
        (("uv", "tool", "upgrade", "ruff"), UV + "tools/ruff"), (("uv", "python", "upgrade", "3.12"), UV + "python/cpython-3.12.1-linux"),
        (("pipx", "upgrade", "a.b-c"), PIPX + "a.b-c"), (("sudo", "apt", "update"), ""), (("apk", "upgrade"), ""),
        (("conda", "update", "-p", "/home/u/conda/envs/x y", "a", "b_c"), "/home/u/conda/envs/x y")]  # fmt: skip
UNSAFE = [("nvm", "install", "24; id"), ("nvm", "alias", "default", "24; id"), ("nvm", "alias", "x", "24"), ("nvm", "install", "24", "--reinstall-packages-from=x"), ("nvm", "install", "--x"), ("uv", "tool", "upgrade", "--all"), ("pipx", "upgrade", "-e"),
          ("conda", "update", "-p", "/x", "a", "--file=/tmp/x"), ("conda", "update", "-p", "x", "a"), ("conda", "update", "-p", "/x"),
          ("conda", "install", "-p", "/x", "evil"), ("conda", "install", "-p", "/x", "evil>=1,<2"),
          ("npm", "install", "-g", "--prefix", "/n", "evil@latest"), ("npm", "install", "-g", "--prefix", "/n", "npm@latest", "evil"),
          ("npm", "install", "demo@1"), ("sudo", "rm", "x"), ("sudo", "apt", "install", "evil"), ("bash", "-c", "id"), ("docker", "pull", "x"),
          ("wp", "core", "update", "--path=/x"), ("pipx", "upgrade", "a\nb"), ("composer", "update", "x")]  # fmt: skip


@pytest.fixture
def own_conda(monkeypatch):
    monkeypatch.setenv("CONDA_EXE", "/home/u/conda/bin/conda")
    monkeypatch.setattr(updates, "is_conda", lambda root: "conda" in root or root == "/x")


@pytest.mark.parametrize("command, root", SAFE)
def test_only_for_places_the_user_has_set_up(command, root, own_conda, monkeypatch):
    if command[0] == "apk":
        monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert fix.can_run(Update((command,)), root)
    if root:  # the same thing in a folder that was downloaded, with programs of its own
        found = root.replace("/home/u/", "/home/u/Downloads/theme/")
        assert not fix.can_run(Update((tuple(a.replace(root, found) for a in command),)), found)
    assert not fix.can_run(Update((command, ("sudo", "rm", "-r", "/"))), root)
    assert not fix.can_run(Update((command,), folder="/srv/shop"), root)  # it changes a project


@pytest.mark.parametrize("command", UNSAFE)
def test_only_known_shapes_can_run(command, own_conda, monkeypatch):
    monkeypatch.setattr(fix, "_yours", lambda command, root: True)
    assert not fix.can_run(Update((command,)), "/x")


def test_pip_only_runs_in_conda_and_nobody_elses_folder_is_touched(tmp_path, monkeypatch):
    monkeypatch.setenv("CONDA_EXE", str(tmp_path / "bin/conda"))
    pip = Update(((f"{tmp_path}/bin/python", "-m", "pip", "install", "demo>=1.2"),))
    assert not fix.can_run(pip, str(tmp_path))
    (tmp_path / "conda-meta").mkdir()
    assert fix.can_run(pip, str(tmp_path))
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(tmp_path).st_uid + 1)
    assert not fix.can_run(pip, str(tmp_path))
    assert fix.can_run(Update((("sudo", "apt", "update"),)), str(tmp_path))


def test_the_programs_are_never_taken_from_the_folder_that_was_found(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr(fix.subprocess, "run", lambda argv, **more: seen.update(argv=argv, **more) or types.SimpleNamespace(returncode=3))
    assert fix.run(("nvm", "install", "24"), "/home/u/Downloads/x/.nvm/versions/node/v24.1.0") == 3
    assert seen["argv"][0] == "bash" and seen["argv"][-1] == "24" and "24" not in seen["argv"][2]
    assert seen["env"]["NVM_DIR"] == "/home/u/.nvm" and seen["cwd"] == "/"
    monkeypatch.setenv("PATH", "/nowhere")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/conda").write_text("#!/bin/sh\n")
    (tmp_path / "bin/conda").chmod(0o755)
    fix.run(("conda", "update", "-p", str(tmp_path), "x"), str(tmp_path))
    assert seen["argv"][0] == "conda"
    monkeypatch.setenv("CONDA_EXE", str(tmp_path / "bin/conda"))
    fix.run(("conda", "update", "-p", str(tmp_path), "x"), str(tmp_path))
    assert seen["argv"][0] == str(tmp_path / "bin/conda")


def test_a_link_does_not_lend_its_place_to_the_npm_beside_it(tmp_path, monkeypatch):
    """Downloads/tool/lib is a link into ~/.nvm, but Downloads/tool/bin/npm is not."""
    monkeypatch.setenv("NVM_DIR", str(tmp_path / ".nvm"))
    real, tool = tmp_path / ".nvm/versions/node/v24.1.0", tmp_path / "Downloads/tool"
    (real / "lib").mkdir(parents=True)
    tool.mkdir(parents=True)
    (tool / "lib").symlink_to(real / "lib")
    command = ("npm", "install", "-g", "--prefix", str(tool), "npm@latest")
    assert not fix.can_run(Update((command,)), str(tool / "lib")) and not fix.can_run(Update((command,)), str(real / "lib"))
    assert fix.can_run(Update(((*command[:4], str(real), "npm@latest"),)), str(real / "lib"))


def test_micromamba_in_a_plain_folder_makes_nothing_beside_it_trusted(tmp_path, monkeypatch):
    (tmp_path / "envs/found/conda-meta").mkdir(parents=True)
    monkeypatch.setenv("MAMBA_EXE", str(tmp_path / "bin/micromamba"))
    assert not updates.known_to_conda(str(tmp_path / "envs/found"))
    (tmp_path / "conda-meta").mkdir()
    assert updates.known_to_conda(str(tmp_path / "envs/found"))


def test_apk_is_only_run_as_root(monkeypatch):
    for user, ok in ((0, True), (1000, False)):
        monkeypatch.setattr(os, "geteuid", lambda user=user: user)
        assert fix.can_run(Update((("apk", "update"), ("apk", "upgrade"))), "") is ok


def python_step(tmp_path, *kept):
    for name in ("cpython-3.12.1-linux-x86_64-gnu", *kept):
        (tmp_path / "uv/python" / name / "bin").mkdir(parents=True, exist_ok=True)
        (tmp_path / "uv/python" / name / "bin/python").write_text("")
        (tmp_path / "uv/python" / name / "bin/python").chmod(0o755)
    root = str(tmp_path / "uv/python/cpython-3.12.1-linux-x86_64-gnu")
    return plan.steps(Scan("2030-01-01"), [hit("CVE-2030-3333", "python", root, kind="runtime", where=root, version="3.12.1", target="3.12.9")])


def test_a_new_version_is_only_said_to_be_there_when_it_is(tmp_path):
    """An older uv says "already on the latest" and ends without an error. Then the old Python is the only one."""
    before = python_step(tmp_path)
    assert before[0].update.run == (("uv", "python", "upgrade", "3.12"),)
    for kept in ("cpython-3.12.8-linux-x86_64-gnu", "cpython-3.13.9-linux-x86_64-gnu", "cpython-3.12.9+freethreaded-linux-x86_64-gnu"):
        text = fix.result(before[0], python_step(tmp_path, kept), True, [])
        assert "no version that is new enough" in text and "update uv first" in text and "uninstall" not in text
    after = python_step(tmp_path, "cpython-3.12.10-linux-x86_64-gnu")
    text = fix.result(before[0], after, True, [])
    assert "3.12.10 is installed beside it" in text and "uv python uninstall 3.12.1" in text
    assert not after[0].update.run  # and it is not offered again


def test_a_missing_program_is_said():
    assert fix.run(("no-such-program-here", "x"), "") is None


def test_what_was_typed_before_the_question_is_no_answer():
    """At a real terminal: "y" is typed long before nopeday asks."""
    code = ("import sys, time; from nopeday import fix; print('ready', flush=True); time.sleep(1); "
            "print('answer', fix.ask('Run this now? '), flush=True)")  # fmt: skip
    pid, terminal = pty.fork()
    if not pid:
        os.execv(sys.executable, [sys.executable, "-c", code])
    seen = b""
    while b"ready" not in seen:
        seen += os.read(terminal, 1000)
    os.write(terminal, b"y\n")
    while b"now?" not in seen:
        seen += os.read(terminal, 1000)
    time.sleep(0.3)
    assert b"answer" not in seen
    os.write(terminal, b"n\n")
    while b"answer" not in seen:
        seen += os.read(terminal, 1000)
    os.waitpid(pid, 0)
    assert b"answer False" in seen


# --- nopeday fix


def ready(monkeypatch, answers, codes=()):
    """A person at a terminal with these answers; commands are only noted."""
    ran, answers, codes = [], iter(answers), iter(codes)
    monkeypatch.setattr(fix, "at_terminal", lambda: True)
    monkeypatch.setattr(fix, "forget_typed", lambda: True)
    monkeypatch.setattr("builtins.input", lambda question: next(answers))
    monkeypatch.setattr(fix, "run", lambda command, root, ran=ran: ran.append(command) or next(codes, 0))
    return ran




def test_fix_runs_what_got_a_yes_and_looks_again(monkeypatch, capsys):
    before = [system_hit(), hit(root=UV + "tools/ruff", kind="pypi"), hit(OTHER, root=UV + "tools/black", kind="pypi"), hit(root="/srv/shop")]
    look(monkeypatch, Scan("2030-01-01", before), Scan("2030-01-01", before[2:]))
    ran = ready(monkeypatch, ["y", "ㅛ", ""])
    assert cli.main(["fix", "--plain"]) == 12
    assert ran == [("sudo", "apt", "update"), ("sudo", "apt", "upgrade"), ("uv", "tool", "upgrade", "ruff")]
    text = capsys.readouterr().out
    assert text.count("done: nothing known is left there") == 2 and "For you to do" in text and "cd /srv/shop && npm install" in text


def test_a_version_beside_the_old_one_is_not_called_unchanged(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("NVM_DIR", str(tmp_path / ".nvm"))
    kept = tmp_path / ".nvm/versions/node"
    (kept / "v24.1.0").mkdir(parents=True)
    root = str(kept / "v24.1.0")
    step = hit("CVE-2030-3333", "node", root, kind="runtime", where=root, version="24.1.0", target="24.2.0")
    for arrives in (False, True):
        look(monkeypatch, Scan("2030-01-01", [step]), Scan("2030-01-01", [step]))
        ran = ready(monkeypatch, ["y"])
        if arrives:
            (kept / "v24.3.1/bin").mkdir(parents=True)
            (kept / "v24.3.1/bin/node").write_text("")
            monkeypatch.setattr(fix, "run", lambda command, root, ran=ran: ran.append(command) or (kept / "v24.3.1/bin/node").chmod(0o755) or 0)
        cli.main(["fix", "--plain"])
        text = capsys.readouterr().out
        assert ran == [("nvm", "install", "24")] and "unchanged" not in text
        assert ("24.3.1 is installed beside it" in text) is arrives
        assert ("no version that is new enough" in text) is not arrives and ("(an older uv" not in text)


@pytest.mark.parametrize("answer", ["", "n", "no", "q", "yess", "sure", "1", " ", "nein", "s", "o", "j", "stop", "skip"])
def test_nothing_but_a_yes_is_a_yes(monkeypatch, capsys, answer):
    look(monkeypatch, Scan("2030-01-01", [system_hit()]))
    ran = ready(monkeypatch, [answer])
    cli.main(["fix", "--plain"])
    assert ran == [] and "Looked again" not in capsys.readouterr().out


def test_without_a_terminal_nothing_runs(monkeypatch, capsys):
    look(monkeypatch, Scan("2030-01-01", [system_hit()]))
    monkeypatch.setattr(fix.subprocess, "run", lambda *a, **k: pytest.fail("must not run"))
    monkeypatch.setattr("builtins.input", lambda question: pytest.fail("must not ask"))
    monkeypatch.setattr(fix.sys, "stdin", types.SimpleNamespace(isatty=lambda: False))
    assert cli.main(["fix", "--plain"]) == 12 and "only at a terminal" in capsys.readouterr().out


def test_after_a_failed_command_the_next_one_of_the_step_does_not_run(monkeypatch, capsys):
    look(monkeypatch, Scan("2030-01-01", [system_hit()]))
    ran = ready(monkeypatch, ["y"], [100])
    cli.main(["fix", "--plain"])
    text = capsys.readouterr().out
    assert ran == [("sudo", "apt", "update")] and "error (100)" in text and "unchanged" in text


@pytest.mark.parametrize("blind", [{"gaps": ["the list of Ubuntu could not be read"]}, {"lasting": ["not everything was searched"]}])
def test_a_second_look_that_saw_nothing_proves_nothing(monkeypatch, capsys, blind):
    look(monkeypatch, Scan("2030-01-01", [system_hit()], lasting=["snaps"]), Scan("2030-01-01", **({"lasting": ["snaps"]} | blind)))
    ready(monkeypatch, ["y"])
    cli.main(["fix", "--plain"])
    text = capsys.readouterr().out
    assert "done" not in text and "second look was not complete" in text and next(iter(blind.values()))[0] in text


def test_a_gap_that_was_there_all_along_does_not_spoil_the_result():
    old, new = Scan("2030-01-01", gaps=["a"], lasting=["b"]), Scan("2030-01-01", gaps=["a"], lasting=["b"])
    assert fix.unseen(old, new) == []
    new.gaps.append("c")
    assert fix.unseen(old, new) == ["c"]
    new.searched = False  # the same words, but perhaps other folders
    assert fix.unseen(old, new) == ["a", "c", "b"]
    new = Scan("2030-01-01", gaps=["a"], lasting=["b"], blind={"/x"})  # one more that the text does not name
    assert fix.unseen(old, new) == ["a", "b"] and fix.unseen(new, new) == []


def test_pip_of_an_old_python_stays_with_it():
    root = UV + "python/cpython-3.12.1-linux-x86_64-gnu"
    update = updates.how_to_update([(Copy("pypi", "pip", root + "/lib/python3.12/site-packages/pip-24.0.dist-info", root, "24.0"), "26.0")])
    assert update.run == (("uv", "python", "upgrade", "3.12"),) and update.beside and "uv python uninstall 3.12.1)" in update.notes[0]


def test_one_command_for_two_places_names_both(monkeypatch, capsys):
    hits = [hit("CVE-2030-3333", w, UV + "python/cpython-3.12.1-linux", kind=k, where=UV + "python/cpython-3.12.1-linux", version="3.12.1", target="3.12.9")
            for w, k in (("python", "runtime"), ("pip", "pypi"))]  # fmt: skip
    look(monkeypatch, Scan("2030-01-01", hits), Scan("2030-01-01"))
    ran = ready(monkeypatch, ["y"])
    cli.main(["fix", "--plain"])
    text = capsys.readouterr().out
    assert len(ran) == 1 and "the same command is also for: pip 3.12.1" in text and text.count("done: nothing known") == 2


def test_fix_refuses_sudo(monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.setattr(cli, "look", lambda *a: pytest.fail("must not start"))
    assert cli.main(["fix", "--plain"]) == 2 and "without sudo" in capsys.readouterr().out


def test_scan_and_check_have_no_way_to_run_a_fix():
    source = "".join((cli.Path(cli.__file__).parent / f"{n}.py").read_text() for n in ("scan", "judge", "report", "page", "plan", "updates"))
    assert "subprocess" not in source and "fix.run" not in source


# --- what is left out


def test_what_is_left_out_is_counted(monkeypatch, capsys, tmp_path):
    folder = tmp_path / "ctf"
    folder.mkdir()
    result = [hit(), hit(OTHER, root=str(folder), running=True, exploited="2029-01-01"), hit(OTHER, root=f"{folder}-other")]
    look(monkeypatch, Scan("2030-01-01", result), Scan("2030-01-01", result))
    assert cli.main(["ignore", str(folder), "--reason", "old exercises"]) == 0
    assert cli.main(["ignore", CVE.lower()]) == 0
    capsys.readouterr()
    assert cli.main(["scan"]) == 12
    text = capsys.readouterr().out
    assert "Left out because you asked for it: 2 vulnerabilities, urgent places: 1" in text
    assert f"{folder}-other" in text and f"{folder}/" not in text and CVE not in text
    cli.main(["ignore"])
    assert "old exercises" in capsys.readouterr().out
    cli.main(["scan", "--json"])
    assert json.loads(capsys.readouterr().out)["left_out_by_user"] == [CVE, OTHER]


def test_an_id_comes_back_when_it_is_used_in_attacks():
    choice = [ignore.Choice(CVE, "2030-01-05")]
    assert ignore.hides(choice, hit()) and ignore.hides(choice, hit(exploited="2030-01-02"))
    assert not ignore.hides(choice, hit(exploited="2030-01-06"))
    assert not ignore.hides(choice, hit(exploited="2030-01-04"))  # the list came a day late
    both = hit()
    both.ids += [OTHER, "GHSA-aaaa-bbbb-cccc"]
    assert not ignore.hides(choice, both) and ignore.hides([*choice, ignore.Choice(OTHER, "2030-01-05")], both)
    assert ignore.hides([ignore.Choice("GHSA-aaaa-bbbb-cccc", "2030-01-05")], both)


def test_waiting_updates_of_the_system_can_be_left_out(monkeypatch, capsys):
    finding = system_hit().finding
    look(monkeypatch, *(Scan("2030-01-01", [], {"a 1": (finding, [CVE]), "b 1": (finding, [CVE, OTHER])}) for _ in range(3)))
    cli.main(["ignore", CVE])
    capsys.readouterr()
    for extra in ([], ["--all"]):
        cli.main(["scan", *extra])
        text = capsys.readouterr().out
        assert text.startswith("1 known") and "you asked for it: 1 vulnerabilities" in text
    cli.main(["scan", "--json"])
    shown = json.loads(capsys.readouterr().out)
    assert shown["updates"] == {"b 1": [OTHER]} and shown["left_out_by_user"] == [CVE]


def test_a_note_about_a_folder_that_is_left_out_moves_to_the_details():
    result = Scan("2030-01-01", notes=["old python", "reboot"], places={"old python": "/srv/old/env"})
    ignore.apply(result, [ignore.Choice("/srv/old", "2030-01-01")])
    assert result.notes == ["reboot"] and result.remarks == ["old python"]


def test_a_damaged_list_hides_nothing(monkeypatch, capsys):
    look(monkeypatch, Scan("2030-01-01", [hit()]))
    for content in ("{", '{"a": 1}', '[{"what": "/"}]', "[1]", "null", '[{"what": "", "since": "2030-01-01"}]',
                    '[{"what": "/", "since": "2030-01-01"}]', '[{"what": "/x", "since": "soon"}]', '[{"what": "/x", "since": "0001-01-01"}]'):  # fmt: skip
        ignore.file().parent.mkdir(exist_ok=True)
        ignore.file().write_text(content)
        cli.main(["scan"])
        text = capsys.readouterr().out
        assert "could not be read" in text and CVE in text
        assert cli.main(["ignore", CVE]) == 1  # nothing is overwritten


def test_ignore_wants_something_that_exists(tmp_path):
    for what in ("/", str(tmp_path / "typo"), "CVE-20"):
        with pytest.raises(SystemExit):
            cli.main(["ignore", what])
    assert not ignore.file().exists() and cli.main(["ignore", "--remove", CVE]) == 1
    cli.main(["ignore", CVE])
    assert stat.S_IMODE(ignore.file().stat().st_mode) == 0o600
    assert cli.main(["ignore", "--remove", CVE]) == 0 and ignore.load() == []


# --- the report for the browser


def test_the_page_is_escaped_and_loads_nothing(tmp_path):
    bad = '<script>alert(1)</script>"\'&\x1b[2J'
    hits = [hit(what=bad, root=f"/srv/{bad}"), hit(OTHER, state="unknown", running=True), hit("GHSA-" + bad, target="", exploited="2030-01-01"),
            system_hit(what=bad), hit(image=bad, kind="pypi")]  # fmt: skip
    hits[0].title = hits[1].finding.why = bad
    result = Scan("2030-01-01", hits, {bad: (system_hit(what=bad).finding, [bad])}, gaps=[bad], notes=[bad], hidden=[hit()])
    text = page.render(result, hits)
    assert "<script" not in text and "\x1b" not in text and "&lt;script&gt;" in text
    assert not re.search(r"\ssrc=|@import|url\(|<link|<iframe|\son\w+=", text) and "default-src 'none'" in text
    assert all(re.match(r"https://(www\.cve\.org|github\.com|osv\.dev)/", u) for u in re.findall(r'href="([^"]*)"', text))


def test_the_page_is_private_and_replaces_only_its_own_kind(monkeypatch, tmp_path, capsys):
    look(monkeypatch, Scan("2030-01-01", [hit()]))
    file = tmp_path / "report.html"
    assert cli.main(["--html", str(file)]) == 12 and CVE in file.read_text() and stat.S_IMODE(file.stat().st_mode) == 0o600
    assert cli.main(["--html", str(file)]) == 12
    assert os.listdir(tmp_path) == ["report.html"]
    monkeypatch.setattr(page.os, "replace", lambda *a: (_ for _ in ()).throw(OSError(28, "No space left")))
    with pytest.raises(SystemExit):
        cli.main(["--html", str(file)])
    assert "No space left" in capsys.readouterr().out and os.listdir(tmp_path) == ["report.html"]
    file.write_text("my homework")
    for wrong in (file, tmp_path, tmp_path / "no/such.html"):
        with pytest.raises(SystemExit):
            cli.main(["--html", str(wrong)])
    assert file.read_text() == "my homework"


def test_the_json_has_the_same_steps(monkeypatch, capsys):
    look(monkeypatch, Scan("2030-01-01", [system_hit(), hit()]))
    cli.main(["scan", "--json"])
    todo = json.loads(capsys.readouterr().out)["todo"]
    assert [(x["place"], x["nopeday_fix"]) for x in todo] == [("system packages", True), ("demo 1.0.0 -> 2.0.0", False)]


@pytest.mark.parametrize("typed, meant", [
    ([], ["scan"]), (["--all"], ["scan", "--all"]), (["--lang", "ko"], ["scan", "--lang", "ko"]), (["--help"], ["--help"]),
    (["--lang", "ko", "--help"], ["--help"]), (["--lang", "ko", "-h"], ["--help"]), (["--lang", "ko", "--version"], ["--version"]),
    (["scan", "--help"], ["scan", "--help"]), (["help", "fix"], ["fix", "--help"]), ([CVE, "--all"], ["check", CVE, "--all"]),
])  # fmt: skip
def test_what_people_type(typed, meant):
    assert cli.spell_out(typed) == meant


LEAVES = """
import os, pathlib, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from nopeday import app, cli
from nopeday.net import OWN, Client

def look(client, args):  # as a search is: programs and requests, several at a time, and many still to come
    (client.cache / f"osv-npm.sqlite.{OWN}.zip.part").write_text("half")
    (client.cache / "osv-npm.sqlite").write_text("whole")
    (client.cache / f"osv-npm.sqlite.{os.getpid()}-other.part").write_text("of another nopeday")  # in a container, all can have the number 1
    tempfile.mkdtemp(prefix=f"nopeday-{OWN}-")
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda n: time.sleep(5), range(20)))

def run(screen):  # somebody chooses "Quit" while it looks
    screen.searching = threading.Thread(target=lambda: screen.look(None), daemon=True)
    screen.searching.start()
    time.sleep(0.5)

cli.look, app.Nopeday.run, cli._app = look, run, lambda: app
client = Client()
client.cache.mkdir(parents=True, exist_ok=True)
print("said")
sys.exit(cli.run_app(client, cli.arguments().parse_args(["tui"])))
"""


def test_leaving_does_not_wait_for_the_search(tmp_path):
    """Python waits at its end until every thread of a pool has done all that was asked of it."""
    (tmp_path / "tmp").mkdir()
    begun = time.monotonic()
    ran = subprocess.run([sys.executable, "-c", LEAVES], env=os.environ | {"XDG_CACHE_HOME": str(tmp_path / "cache"), "TMPDIR": str(tmp_path / "tmp")},
                         capture_output=True, text=True, timeout=60)  # fmt: skip
    assert (ran.returncode, ran.stdout) == (130, "said\n"), ran.stderr
    assert time.monotonic() - begun < 4
    left = sorted(p.name for p in tmp_path.rglob("*") if p.is_file())
    assert len(left) == 2 and left[0] == "osv-npm.sqlite" and left[1].endswith("-other.part") and not list((tmp_path / "tmp").iterdir())


PIN, CARRY = "nvm alias default 24.1.0 && ", "nvm install 24 --reinstall-packages-from=24.1.0"
WAIT = " (the old one stays the default until a second look)"


@pytest.mark.parametrize("default, lts, beside, packages, wanted", [
    ("", "", "", "semver", "nvm install 24"), ("system", "", "", "semver", "nvm install 24"),
    ("24", "", "", "", "nvm install 24"), ("work", "24", "", "", "nvm install 24"),
    ("work", "24", "", "semver", PIN + CARRY + WAIT), ("work", "work", "", "semver", "by hand"), ("iojs", "", "", "semver", "by hand"),
    ("lts/-1", "", "", "", "by hand"), ("lts/-1", "", "24.3.0", "", ""), ("work", "lts/*", "", "", "nvm alias default 22.5.0 && nvm install 24"),
    ("24", "", "", "semver @x!", PIN + "nvm install 24" + WAIT), ("v24.1.0", "", "", "@x!", "nvm install 24" + WAIT),  # what cannot be read
    ("v24.1.0", "", "24.3.0 semver @x!", "semver @x!", "missing: ? (v24.1.0)"), ("v24.1.0", "", "24.3.0 semver @x!", "semver", "nvm alias default 24"),
    ("24", "", "", "semver @work/npm->", PIN + "nvm install 24" + WAIT), ("24.1.0", "", "", "@work/corepack", CARRY + WAIT),
    ("24", "", "", "npm corepack .x @empty/", "nvm install 24"),
    ("24", "", "", "semver", PIN + CARRY + WAIT), ("node", "", "", "@a/b", PIN + CARRY + WAIT),
    ("v24.1.0", "", "", "", "nvm install 24 && nvm alias default 24"),
    ("24.1.0", "", "", "semver", CARRY + WAIT),
    ("v24.1.0", "", "", "semver linked->", "nvm install 24" + WAIT), ("24", "", "", "linked->", PIN + "nvm install 24" + WAIT),
    ("v22.5.0", "", "", "semver", "nvm install 24"),  # another one, which stays as it is
    ("22.5", "", "", "semver", "nvm install 24"), ("work", "22.5", "", "semver", "nvm install 24"),
    ("24.1", "", "", "", "nvm install 24 && nvm alias default 24"), ("24.1", "", "", "semver", PIN + CARRY + WAIT),  # the new one can be a 24.1 too
    ("v24.1", "", "", "linked->", PIN + "nvm install 24" + WAIT), ("work", "24.1", "", "semver", PIN + CARRY + WAIT),
    ("work", "v24.1.0", "", "", "nvm install 24 && nvm alias default 24"), ("work", "v24.1.0", "", "semver", CARRY + WAIT),
    ("v24", "", "", "", "nvm install 24"), ("stable", "", "", "", "nvm install 24"),
    ("v23.9.9", "", "", "", "nvm install 24 && nvm alias default 24"),  # one that has gone
    ("v23.9.9", "", "", "semver", CARRY + " && nvm alias default 24"),
    ("lts/*", "v24.1.0", "", "", PIN + "nvm install 24 && nvm alias default 24"),
    ("lts/*", "v24.1.0", "", "semver", PIN + CARRY + WAIT),
    ("lts/*", "v22.5.0", "", "", "nvm alias default 22.5.0 && nvm install 24"),  # there is a 22.9.0 too, which was not used
    ("lts/*", "v26.1.0", "", "", "nvm install 24 && nvm alias default 24"),  # not here: new terminals find nothing already
    ("lts/*", "v26.1.0", "24.3.0", "semver", "nvm alias default 24"),
    ("v24.1.0", "", "24.3.0", "", "nvm alias default 24"),
    ("v24.1.0", "", "24.3.0 semver @a/b", "semver @a/b", "nvm alias default 24"),
    ("v24.1.0", "", "24.3.0 semver", "semver @a/b", "missing: @a/b"),  # nvm says that all went well then too
    ("lts/*", "v24.3.0", "24.3.0", "semver", ""), ("24", "", "24.3.0", "semver", ""), ("lts/../../x", "", "24.3.0", "", ""),
])  # fmt: skip
def test_new_terminals_still_find_node(monkeypatch, tmp_path, default, lts, beside, packages, wanted):
    """What works in a new terminal goes on working there: Node.js, and the programs of npm install -g."""
    monkeypatch.setenv("NVM_DIR", str(tmp_path / ".nvm"))
    kept, alias = tmp_path / ".nvm/versions/node", tmp_path / ".nvm/alias"
    root = kept / "v24.1.0"
    beside, _, there = beside.partition(" ")

    def installed(version, names):
        (kept / f"v{version}/bin").mkdir(parents=True)
        (kept / f"v{version}/bin/node").write_text("")
        (kept / f"v{version}/bin/node").chmod(0o755)
        for name in names.split():
            place = kept / f"v{version}/lib/node_modules" / name.removesuffix("->")
            if name.endswith("!"):
                place.parent.mkdir(parents=True, exist_ok=True)
                place.write_text("")  # nobody can list this one
                continue
            place.parent.mkdir(parents=True, exist_ok=True)
            real = tmp_path / "project" if name.endswith("->") else place
            real.mkdir(parents=True)
            if not name.endswith("/"):
                (real / "package.json").write_text("{}")
            if real != place:
                place.symlink_to(real)

    for version, names in (("22.5.0", "yarn"), ("22.9.0", ""), ("24.1.0", packages), *([(beside, there)] if beside else [])):
        installed(version, names)
    (alias / "lts").mkdir(parents=True)
    if default:
        (alias / "default").write_text(default + "\n")
    if default == "work":
        (alias / "work").write_text(lts + "\n")
        (alias / "lts/*").write_text("lts/name\n")
        (alias / "lts/name").write_text("v22.5.0\n")
    elif lts:
        (alias / "lts/*").write_text("lts/name\n")
        (alias / "lts/name").write_text(lts + "\n")
    update = updates.how_to_update([(Copy("runtime", "node", str(root), str(root), "24.1.0"), "24.2.0")])
    if wanted == "by hand":
        assert not update.run and "install a newer node" in str(update)
        return
    if missing := wanted.partition("missing: ")[2]:
        assert not update.run and f"only there: {missing}. " in str(update) and "nvm reinstall-packages 24.1.0" in str(update)
        assert "nvm alias default" not in str(update)
        return
    assert update.command() == wanted.removesuffix(WAIT) and update.beside and (not wanted or fix.can_run(update, str(root)))
    assert ("comes along" in str(update)) is ("--reinstall" in wanted)
    assert ("until everything has come along" in str(update)) is wanted.endswith(WAIT)
    if beside:
        assert "24.3.0 is installed beside it" in str(update)


def test_only_the_new_terminals_are_missing(monkeypatch):
    change = Update((("nvm", "alias", "default", "24"),), ("(so that new terminals use it)", "24.3.0 is beside it."), beside=True)
    install = Update((("nvm", "install", "24"), ("nvm", "alias", "default", "24")), beside=True)
    before, after = (plan.Step(("runtime", NVM), [hit("CVE-2030-3333", "node", NVM, kind="runtime")], u) for u in (install, change))
    assert fix.result(before, [after], True, []).endswith("One more step is left, so that new terminals use it: nvm alias default 24")
    assert "no version that is new enough" in fix.result(before, [before], True, [])
    assert "New terminals use it" in words.effect(after) and "next to the old one" in words.effect(before)
