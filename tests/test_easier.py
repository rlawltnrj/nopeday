"""The first screen, the typed commands, what is left out, `nopeday fix` and the HTML report."""

import json
import os
import re
import stat
import types

import pytest

from nopeday import cli, fix, ignore, judge, lang, page, plan, report, updates
from nopeday.packages import Copy
from nopeday.scan import Hit, Scan
from nopeday.updates import Update

CVE, OTHER = "CVE-2030-1111", "CVE-2030-2222"


@pytest.fixture(autouse=True)
def own_folders(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path_factory.mktemp("config")))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path_factory.mktemp("state")))
    monkeypatch.delenv("SUDO_UID", raising=False)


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


def test_conda_has_names_of_its_own(tmp_path):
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
    assert fix.can_run(updates.how_to_update(copies), str(root))
    both = [(Copy("runtime", n, str(root), str(root), "1.0"), "1.1") for n in ("node", "python")]
    assert updates.how_to_update(both).run[0][-2:] == ("nodejs", "python")


SAFE = [("nvm", "install", "24"), ("uv", "tool", "upgrade", "ruff"), ("uv", "python", "upgrade", "3.12"), ("pipx", "upgrade", "a.b-c"),
        ("sudo", "apt", "update"), ("conda", "update", "-p", "/x y", "a", "b_c"), ("npm", "install", "-g", "--prefix", "/n", "npm@latest")]  # fmt: skip
UNSAFE = [("nvm", "install", "24; id"), ("nvm", "install", "--x"), ("uv", "tool", "upgrade", "--all"), ("pipx", "upgrade", "-e"),
          ("conda", "update", "-p", "/x", "a", "--file=/tmp/x"), ("conda", "update", "-p", "x", "a"), ("conda", "update", "-p", "/x"),
          ("npm", "install", "-g", "--prefix", "/n", "evil@latest"), ("npm", "install", "-g", "--prefix", "/n", "npm@latest", "evil"),
          ("npm", "install", "demo@1"), ("sudo", "rm", "x"), ("sudo", "apt", "install", "evil"), ("bash", "-c", "id"), ("docker", "pull", "x"),
          ("wp", "core", "update", "--path=/x"), ("pipx", "upgrade", "a\nb"), ("composer", "update", "x")]  # fmt: skip


@pytest.mark.parametrize("command, fine", [(c, True) for c in SAFE] + [(c, False) for c in UNSAFE])
def test_only_known_shapes_can_run(command, fine):
    assert fix.can_run(Update((command,)), "") is fine
    assert not fix.can_run(Update((command, ("sudo", "rm", "-r", "/"))), "")
    assert not fix.can_run(Update((command,), folder="/srv/shop"), "")  # it changes a project


def test_pip_only_runs_in_conda_and_nobody_elses_folder_is_touched(tmp_path, monkeypatch):
    pip = Update(((f"{tmp_path}/bin/python", "-m", "pip", "install", "demo>=1.2"),))
    assert not fix.can_run(pip, str(tmp_path))
    (tmp_path / "conda-meta").mkdir()
    assert fix.can_run(pip, str(tmp_path))
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(tmp_path).st_uid + 1)
    assert not fix.can_run(pip, str(tmp_path))
    assert fix.can_run(Update((("sudo", "apt", "update"),)), str(tmp_path))


def test_nvm_gets_values_as_arguments(monkeypatch):
    seen = {}
    monkeypatch.setattr(fix.subprocess, "run", lambda argv, env, check: seen.update(argv=argv, env=env) or types.SimpleNamespace(returncode=3))
    assert fix.run(("nvm", "install", "24"), "/home/u/.nvm/versions/node/v24.1.0") == 3
    assert seen["argv"][0] == "bash" and seen["argv"][-1] == "24" and "24" not in seen["argv"][2]
    assert seen["env"]["NVM_DIR"] == "/home/u/.nvm"
    fix.run(("npm", "install", "-g", "--prefix", "/opt/node", "npm@latest"), "/opt/node/lib")
    assert seen["env"]["PATH"].startswith("/opt/node/bin:")


def test_a_missing_program_is_said():
    assert fix.run(("no-such-program-here", "x"), "") is None


# --- nopeday fix


def ready(monkeypatch, answers, codes=()):
    """A person at a terminal with these answers; commands are only noted."""
    ran, answers, codes = [], iter(answers), iter(codes)
    monkeypatch.setattr(fix, "at_terminal", lambda: True)
    monkeypatch.setattr("builtins.input", lambda question: next(answers))
    monkeypatch.setattr(fix, "run", lambda command, root: ran.append(command) or next(codes, 0))
    return ran


UV = "/home/u/.local/share/uv/tools/"


def test_fix_runs_what_got_a_yes_and_looks_again(monkeypatch, capsys):
    before = [system_hit(), hit(root=UV + "ruff", kind="pypi"), hit(OTHER, root=UV + "black", kind="pypi"), hit(root="/srv/shop")]
    look(monkeypatch, Scan("2030-01-01", before), Scan("2030-01-01", before[2:]))
    ran = ready(monkeypatch, ["y", "ㅛ", ""])
    assert cli.main(["fix"]) == 12
    assert ran == [("sudo", "apt", "update"), ("sudo", "apt", "upgrade"), ("uv", "tool", "upgrade", "ruff")]
    text = capsys.readouterr().out
    assert text.count("done: nothing known is left there") == 2 and "For you to do" in text and "cd /srv/shop && npm install" in text


def test_a_version_beside_the_old_one_is_not_called_unchanged(monkeypatch, capsys):
    root = "/home/u/.nvm/versions/node/v24.1.0"
    look(monkeypatch, Scan("2030-01-01", [hit(what="node", root=root, kind="runtime", where=root, version="24.1.0", target="24.2.0")]))
    monkeypatch.setattr(updates, "other_owner", lambda folder, really=False: "")
    ready(monkeypatch, ["y", "y"], [0, 1])
    cli.main(["fix"])
    text = capsys.readouterr().out
    assert "the new version is installed (version 24.1.0 stays" in text and "nvm uninstall 24.1.0" in text and "unchanged" not in text
    cli.main(["fix"])
    assert "unchanged: 1" in capsys.readouterr().out


@pytest.mark.parametrize("answer", ["", "n", "no", "q", "yess", "sure", "1", " ", "nein"])
def test_nothing_but_a_yes_is_a_yes(monkeypatch, capsys, answer):
    look(monkeypatch, Scan("2030-01-01", [system_hit()]))
    ran = ready(monkeypatch, [answer])
    cli.main(["fix"])
    assert ran == [] and "Looked again" not in capsys.readouterr().out


def test_without_a_terminal_nothing_runs(monkeypatch, capsys):
    look(monkeypatch, Scan("2030-01-01", [system_hit()]))
    monkeypatch.setattr(fix.subprocess, "run", lambda *a, **k: pytest.fail("must not run"))
    monkeypatch.setattr("builtins.input", lambda question: pytest.fail("must not ask"))
    monkeypatch.setattr(fix.sys, "stdin", types.SimpleNamespace(isatty=lambda: False))
    assert cli.main(["fix"]) == 12 and "only at a terminal" in capsys.readouterr().out


def test_after_a_failed_command_the_next_one_of_the_step_does_not_run(monkeypatch, capsys):
    look(monkeypatch, Scan("2030-01-01", [system_hit()]))
    ran = ready(monkeypatch, ["y"], [100])
    cli.main(["fix"])
    text = capsys.readouterr().out
    assert ran == [("sudo", "apt", "update")] and "error (100)" in text and "unchanged" in text


def test_fix_refuses_sudo(monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.setattr(cli, "look", lambda *a: pytest.fail("must not start"))
    assert cli.main(["fix"]) == 2 and "without sudo" in capsys.readouterr().out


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
    choice = ignore.Choice(CVE, "2030-01-05")
    assert choice.covers(hit()) and choice.covers(hit(exploited="2030-01-01"))
    assert not choice.covers(hit(exploited="2030-01-06"))


def test_waiting_updates_of_the_system_can_be_left_out():
    finding = system_hit().finding
    result = Scan("2030-01-01", [], {"a 1": (finding, [CVE]), "b 1": (finding, [CVE, OTHER])})
    ignore.apply(result, [ignore.Choice(CVE, "2030-01-01")])
    assert {k: v[1] for k, v in result.updates.items()} == {"b 1": [OTHER]}


def test_a_damaged_list_hides_nothing(monkeypatch, capsys):
    look(monkeypatch, Scan("2030-01-01", [hit()]))
    for content in ("{", '{"a": 1}', '[{"what": "/"}]', "[1]", "null"):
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
    file.write_text("my homework")
    for wrong in (file, tmp_path, tmp_path / "no/such.html"):
        with pytest.raises(SystemExit):
            cli.main(["--html", str(wrong)])
    assert file.read_text() == "my homework"


def test_the_json_has_the_same_steps(monkeypatch, capsys):
    look(monkeypatch, Scan("2030-01-01", [system_hit(), hit()]))
    cli.main(["scan", "--json"])
    todo = json.loads(capsys.readouterr().out)["todo"]
    assert [(t["place"], t["nopeday_fix"]) for t in todo] == [("system packages", True), ("demo 1.0.0 -> 2.0.0", False)]
