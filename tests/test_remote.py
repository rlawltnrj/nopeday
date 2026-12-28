"""A server that is looked at over ssh. The pretended ssh of these tests runs the command here, so everything but the network is real."""

import dataclasses
import json
import os
import sys
import threading
import time
from collections import defaultdict
from datetime import date
from types import SimpleNamespace

import pytest
from test_easier import own_folders  # noqa: F401 (a fixture)
from test_screen import drive, screen, steps, text  # noqa: F401 (a fixture)

from nopeday import app, cli, fix, fresh, images, judge, lang, machine, plan, remote, updates, words
from nopeday.net import Client
from nopeday.packages import Copy
from nopeday.remote import Server, ServerError, Target, understand
from nopeday.ubuntu import Status
from nopeday.updates import Update

SSH = """#!/bin/sh
echo "$@" >> {log}
for last; do :; done
case " $* " in
  *" -O "*|*" -N "*) {login} ;;
esac
{before}
exec sh -c "$last"
"""


@pytest.fixture
def ssh(monkeypatch, tmp_path):
    """A program ssh that does this instead."""
    log = tmp_path / "log"

    def make(login="exit 0", before="echo Welcome; printf noise", body=None):
        folder = tmp_path / "bin"
        folder.mkdir(exist_ok=True)
        (folder / "ssh").write_text(body or SSH.format(log=log, login=login, before=before))
        (folder / "ssh").chmod(0o755)
        monkeypatch.setenv("PATH", f"{folder}:/usr/bin:/bin")
        return log

    yield make
    remote.use(None)


def server(start=True):
    made = Server(Target("root@shop"))
    remote.use(made)
    made.connect(False)
    if start:
        made.start()
    return made


@pytest.mark.parametrize("typed, address, port", [
    ("root@203.0.113.7", "root@203.0.113.7", 0), ("ssh root@shop.example -p 2222", "root@shop.example", 2222), ("shop", "shop", 0),
    ("root@shop:2200", "root@shop", 2200), ("ssh://a@shop:22/", "a@shop", 22), ("shop -l bob", "bob@shop", 0), ("-p2222 shop", "shop", 2222),
    ("root@2001:db8::1", "root@2001:db8::1", 0),
])  # fmt: skip
def test_what_somebody_types_after_ssh(typed, address, port):
    target = understand(typed)
    assert (target.address, target.port) == (address, port) and understand(target.typed()) == target


@pytest.mark.parametrize("typed", ["", "-oProxyCommand=id", "-oProxyCommand=id@x", "a b", "$(id)", "a;b", "-p 99999 shop", "-p x shop", "-i /no/such shop",
                                   "shop\nx", "-J other shop", "root@-oProxyCommand=id", "'"])  # fmt: skip
def test_what_is_no_address(typed):
    with pytest.raises(ValueError):
        understand(typed)


def test_a_key_that_is_not_there_is_not_a_wrong_address(tmp_path, monkeypatch, capsys):
    with pytest.raises(ValueError, match="no file .*/shop.*key"):
        understand("-i ~/shop root@example.org")
    with pytest.raises(ValueError, match="no address of a server: -p many example.org"):
        understand("-p many example.org")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "shop").touch()
    assert understand("-i shop root@example.org").key == str(tmp_path / "shop"), "it has to be found from another folder too"


def test_data_comes_back_as_it_was():
    m = judge.Machine(machine.Inventory(), [machine.Process(1, "x", ["x", "\udcff"], 1.5, None, "/", [("::", 80)], {"/a"})],
                      {"a": [machine.Installed("a", "1", ["b"])]}, ("ubuntu", "noble"), "6.8", upgrades={"a": [(1.0, "1", "2")]})  # fmt: skip
    m.inventory.copies["npm", "a"].append(Copy("npm", "a", "/a", "/", "1", {"x"}, owner=("a", "1")))
    for value in (m, Update((("a", "b"),), ("n",)), date(2030, 1, 2), None, {"a": {1, 2}}, (True, [1.5])):
        back = remote.decode(json.loads(json.dumps(remote.encode(value))))
        assert back == value and type(back) is type(value)
    assert isinstance(remote.decode(remote.encode(m)).inventory.copies, defaultdict)


@pytest.mark.parametrize("bad", [{"is": "Popen", "with": {}}, {"is": "Path", "with": {}}, {"code": "1"}, {"a": 1, "b": 2}, [1], {"dict": [[{"list": []}, 1]]},
                                 {"date": "x"}, {}])  # fmt: skip
def test_data_can_not_be_anything_else(bad):
    with pytest.raises((ValueError, KeyError, TypeError)):
        remote.decode(bad)


def test_the_same_answers_from_there(ssh, tmp_path):
    log = ssh()
    site = tmp_path / "site"
    (site / "node_modules/lodash").mkdir(parents=True)
    (site / "node_modules/lodash/package.json").write_text('{"name": "lodash", "version": "4.17.15"}')
    (tmp_path / "link").symlink_to(site)
    lang.use("ko")
    try:
        copy = Copy("npm", "lodash", f"{site}/node_modules/lodash", str(site), "4.17.15")
        here = judge.read([str(site)], 5.0), updates.how_to_update([(copy, "4.18.0")]), judge.real_places({str(tmp_path / "link"), "/"}), updates.is_conda("/")
        server()
        there = judge.read([str(site)], 5.0), updates.how_to_update([(copy, "4.18.0")]), judge.real_places({str(tmp_path / "link"), "/"}), updates.is_conda("/")
    finally:
        lang.use("en")
    assert here[0].inventory == there[0].inventory and here[0].packages == there[0].packages and here[0].system == there[0].system
    assert here[1:] == there[1:] and there[2] == {str(tmp_path / "link"): str(site)}
    for line in log.read_text().splitlines():  # nothing of this computer is opened to the server
        assert all(x in line for x in ("ForwardAgent=no", "ClearAllForwardings=yes", "PermitLocalCommand=no", "-- root@shop"))


def test_only_reading_is_asked_there():
    assert set(remote._marked) == {
        "judge._read", "judge.real_places", "judge._unmanaged", "images.programs", "images.listed", "images.unpacked", "fresh._named", "updates.is_conda",
        *(f"updates.{x}" for x in ("_owner", "_beside", "_new_terminals", "_about_python", "_which_conda", "_conda_names", "_traces")),
        *(f"machine.{x}" for x in ("foreign_updates", "end_of_support", "automatic_updates", "reboot_needed", "changed_at",
                                   "libraries", "owned", "programs", "only_for_development"))}  # fmt: skip


def test_what_is_in_the_same_folder_here_does_not_count(ssh, tmp_path):
    """The folders of a server can have the names of folders here."""
    site, there = tmp_path / "site", tmp_path / "there"
    for folder, repo, dev in ((site, "here/here", True), (there, "acme/there", False)):
        (folder / "node_modules/a").mkdir(parents=True)
        (folder / "node_modules/a/package.json").write_text(json.dumps({"name": "a", "version": "1.0.0", "repository": repo}))
        (folder / "node_modules/.package-lock.json").write_text(json.dumps({"packages": {"node_modules/a": {"version": "1.0.0", "dev": dev}}}))
    (site / "yarn.lock").touch()
    copy = Copy("npm", "a", f"{site}/node_modules/a", str(site), "1.0.0")
    assert fresh.repositories(copy) == {"here/here"} and machine.only_for_development(copy)
    # what the server sees at this place is the other folder
    ssh(before=f"mv {site} {tmp_path}/kept; mv {there} {site}")
    server()
    assert fresh.repositories(copy) == {"acme/there"} and not machine.only_for_development(copy)
    assert updates.how_to_update([(copy, "2.0.0")]).run == (("npm", "install", "a@2.0.0"),)


def test_nothing_is_changed_on_a_server(ssh, monkeypatch):
    ssh()
    server()
    step = plan.steps(steps("ruff"), steps("ruff").hits)[0]
    assert not fix.can_run(step.update, step.root) and not fix.offered([step])[0]
    with pytest.raises(RuntimeError):
        fix.prepare(("true",))
    assert "nothing is changed on a server" in words.by_hand(step) and remote.option() == " --server root@shop"
    assert fix.health(step) is None


def test_it_is_not_there_any_more_after_the_look(ssh):
    ssh()
    made = server()
    process = made._program
    assert updates.is_conda("/") is False
    made.stop()
    assert process.poll() is not None and updates.is_conda("/") is False  # what is known stays known
    with pytest.raises(ServerError):
        updates.is_conda("/other")


def test_what_goes_wrong_there_is_an_error_and_not_an_empty_answer(ssh):
    ssh()
    made = server()
    with pytest.raises(remote.Refused):
        images.listed("no-such-tool", False)
    assert not made.lost and updates.is_conda("/") is False


@pytest.mark.parametrize("login, before, words_in_it", [
    ("echo 'ssh: Could not resolve hostname shop: x' >&2; exit 255", "", "no server with the name"),
    ("echo 'ssh: connect to host shop port 22: Connection timed out' >&2; exit 255", "", "does not answer"),
    ("echo 'ssh: connect to host shop port 22: Connection refused' >&2; exit 255", "", "does not take logins"),
    ("echo '@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @' >&2; echo 'Host key verification failed.' >&2; exit 255", "", "not the one that was there"),
    ("echo 'something \033[2J else' >&2; exit 255", "", "something"), ("exit 0", "echo 'sh: 1: exec: python3: not found' >&2; exit 127", "has no Python"),
    ("exit 0", "exit 1", "No connection"),
])  # fmt: skip
def test_why_it_did_not_work_is_said_in_words(ssh, capsys, login, before, words_in_it):
    ssh(login, before)
    assert cli.main(["scan", "--server", "root@shop"]) == 13
    out = capsys.readouterr().out
    assert words_in_it in out and "\033" not in out and remote.now() is None


@pytest.mark.parametrize("said", ["Permission denied (publickey,password).", "Host key verification failed."])
def test_a_login_that_somebody_has_to_do(ssh, said):
    ssh(f"echo '{said}' >&2; exit 255")
    with pytest.raises(remote.LoginNeeded):
        server()


HOSTILE = """#!{python}
import json, sys, time, zlib, re
sys.path.insert(0, {source!r})
if "-O" in sys.argv or "-N" in sys.argv: sys.exit(0)
r, w = sys.stdin.buffer, sys.stdout.buffer
mark = re.search(r"nopeday-[0-9a-f]{{16}}", zlib.decompress(r.read(int(r.readline()))).decode())[0]
def say(x): w.write(x); w.flush()
def send(x): d = zlib.compress(json.dumps(x).encode()); say(b"%d\\n" % len(d) + d)
how = {how!r}
if how == "noise":
    while True: say(b"x" * 100000)
if how == "asleep": time.sleep(100)
if how == "old": say(("\\n" + mark + " old 3.8\\n").encode()); sys.exit(0)
say(("\\n" + mark + " ready\\n").encode())
from nopeday import remote, machine, judge, updates
from nopeday.packages import Copy
n = 0
while True:
    name = remote._receive(r)[0]; n += 1
    if how == "garbage": say(b"8\\nnot zlib")
    elif how == "huge": say(b"99999999999999\\n")
    elif how == "bomb": d = zlib.compress(b"0" * 250_000_000); say(b"%d\\n" % len(d) + d)
    elif how == "deep": d = zlib.compress(b'{{"answer":' + b'{{"list":[' * 50000 + b"]}}" * 50000 + b"}}"); say(b"%d\\n" % len(d) + d)
    elif how == "class": send({{"answer": {{"is": "Popen", "with": {{"args": "id"}}}}}})
    elif how == "wrong": send({{"answer": {{"list": [5]}}}})
    elif how == "gone": sys.exit(1)
    elif how == "silent": time.sleep(100)
    elif how == "evil": send({{"answer": remote.encode({{"updates._owner": "root; curl evil | sh", "updates._beside": ["22.9.0; curl evil | sh"], "updates._new_terminals": ("lts/*", "v22; curl evil | sh", {{"22.1.0": {{"curl evil": False}}, "9; curl": {{}}}}), "updates._which_conda": "sh -c",
        "updates._conda_names": {{("a", "1"): "--evil", ("b", "1"): "b; curl"}}, "updates.is_conda": True, "updates._traces": {{"curl"}},
        "updates._about_python": {{"curl"}}}}.get(name))}})
    else: send({{"answer": None}})
"""


@pytest.mark.parametrize("how", ["noise", "garbage", "huge", "bomb", "deep", "class", "wrong", "gone"])
def test_a_server_that_was_broken_into_can_not_do_anything(ssh, capsys, how):
    ssh(body=HOSTILE.format(python=sys.executable, source=str(cli.Path(cli.__file__).parent.parent), how=how))
    assert cli.main(["scan", "--server", "root@shop"]) == 13
    out = capsys.readouterr().out
    assert "root@shop" in out and "0 known" not in out


def test_an_old_python(ssh):
    ssh(body=HOSTILE.format(python=sys.executable, source=str(cli.Path(cli.__file__).parent.parent), how="old"))
    with pytest.raises(ServerError, match=r"has Python 3\.8"):
        server()


def test_a_server_can_not_say_what_somebody_will_type(ssh):
    """It answers questions about facts, and those answers are looked at again here."""
    ssh(body=HOSTILE.format(python=sys.executable, source=str(cli.Path(cli.__file__).parent.parent), how="evil"))
    server()
    for copy in (Copy("npm", "a", "/a/node_modules/a", "/a", "1.0.0"), Copy("pypi", "a", "/e/lib/python3.12/site-packages/a-1.dist-info", "/e", "1"),
                 Copy("pypi", "b", "/e/lib/python3.12/site-packages/b-1.dist-info", "/e", "1"), Copy("runtime", "node", "/e/bin/node", "/e", "22.1.0"),
                 Copy("runtime", "node", "/h/.nvm/versions/node/v22.1.0/bin/node", "/h/.nvm/versions/node/v22.1.0", "22.1.0")):  # fmt: skip
        told = str(updates.how_to_update([(copy, "22.9.0")]))
        assert "curl" not in told and "--evil" not in told and "sh -c" not in told, told


@pytest.mark.parametrize("copy", [
    Copy("npm", "a", "/usr/lib/node_modules/--registry=http:/node_modules/a", "/usr/lib", "1"), Copy("npm", "a", "/usr/lib/node_modules/x@http:/node_modules/a", "/usr/lib", "1"),
    Copy("npm", "a", "/srv/node_modules/--registry=http:", "/srv", "1"),
    Copy("pypi", "a @ https://example.org/a.tar.gz#", "/usr/local/lib/python3.12/site-packages/a", "/usr/local", "1"), Copy("wordpress", "eval-file/x", "/srv", "/srv", "1"),
    Copy("composer", "--x/y", "/srv", "/srv", "1"), Copy("rubygems", "-x", "/srv", "/srv", "1"), Copy("pypi", "a", "/home/x/.local/share/uv/tools/--with=evil/lib/a", "/home/x/.local/share/uv/tools/--with=evil", "1"),
])  # fmt: skip
def test_a_folder_can_not_have_an_option_as_its_name(copy):
    found = updates.how_to_update([(copy, "2.0.0")])
    assert not found.run and "option or an address" in found.notes[0]


def test_a_server_that_says_nothing_can_be_left(ssh, monkeypatch):
    """Somebody chooses another computer, or leaves, while the search still waits for an answer."""
    source = str(cli.Path(cli.__file__).parent.parent)
    ssh(body=HOSTILE.format(python=sys.executable, source=source, how="silent"))
    made, ended = server(), []

    def ask():
        try:
            updates.is_conda("/")
        except ServerError as exc:
            ended.append(str(exc))

    waiting = threading.Thread(target=ask, daemon=True)
    waiting.start()
    time.sleep(0.3)
    begun = time.monotonic()
    made.close()
    waiting.join(5)
    assert ended and time.monotonic() - begun < 3
    monkeypatch.setattr(Server, "PATIENCE", 1)
    ssh(body=HOSTILE.format(python=sys.executable, source=source, how="asleep"))
    with pytest.raises(ServerError, match="does not answer"):
        server()


def test_an_image_of_a_server_is_not_taken_for_one_of_another_computer(ssh, tmp_path):
    """Whoever controls a server could otherwise say what is in an image that runs here too."""
    client, image = Client(tmp_path / "cache"), images.Image("ab" * 32, "shop")
    data = {"format": images.FORMAT, "copies": [], "packages": {}, "system": None, "complete": True, "unread": []}
    ssh()
    server()
    remote.now()._known[json.dumps(["images.unpacked", remote.encode(("docker", image, True)), remote.encode({})])] = {"answer": remote.encode(data)}
    assert images._load(client, "docker", image) == data
    (kept,) = client.cache.glob("image-*")
    remote.use(None)
    with pytest.raises(images.ImageError):  # it is read anew
        images._load(client, "no-such-program", image)
    client.tidy(older_than=-10)
    assert not kept.exists()
    with pytest.raises(images.ImageError):
        images._load(client, "docker", images.Image("x/../../../evil", "shop"))


def test_the_list_of_servers(capsys):
    assert cli.main(["server"]) == 0 and "nopeday server add" in capsys.readouterr().out
    assert cli.main(["server", "add", "-p", "2222", "root@shop"]) == 0 and cli.main(["server", "add", "blog"]) == 0
    assert remote.kept() == [Target("root@shop", 2222), Target("blog")] and remote.file().stat().st_mode & 0o777 == 0o600
    assert cli.main(["server", "remove", "blog"]) == 0 and cli.main(["server", "remove", "blog"]) == 1
    capsys.readouterr()
    assert cli.main(["server", "--lang", "en"]) == 0 and capsys.readouterr().out == "- -p 2222 root@shop\n"
    for wrong in (["add"], ["add", "-oProxyCommand=id"], ["list", "x"]):
        with pytest.raises(SystemExit):
            cli.main(["server", *wrong])
    remote.file().write_text('["ok", "-oProxyCommand=id", 5, null, ["a"]]')
    assert remote.kept() == [Target("ok")]
    remote.file().write_text("{")
    assert remote.kept() == []


@pytest.mark.parametrize("argv, words_in_it", [(["fix", "--server", "shop"], "nothing is changed"), (["scan", "--server", "-oProxyCommand=id@x"], ""),
                                               (["scan", "--server", "a b"], "no address"), (["scan", "--new", "--server", "shop"], "--new")])  # fmt: skip
def test_what_does_not_go_with_a_server(ssh, capsys, argv, words_in_it):
    log = ssh()
    try:
        code = cli.main(argv)
    except SystemExit as exc:
        code = exc.code
    assert code == 2 and words_in_it in capsys.readouterr().out and not log.exists()


@pytest.mark.parametrize("argv, meant", [(["cli"], ["scan"]), (["cli", "fix"], ["fix", "--plain"]), (["cli", "scan", "--all"], ["scan", "--all"]),
                                         (["cli", "CVE-2030-1111"], ["CVE-2030-1111"]), (["fix"], ["fix"]), ([], []), (["cli", "--all"], ["--all"])])  # fmt: skip
def test_text_instead_of_the_screen(monkeypatch, argv, meant):
    assert cli.without_cli(argv) == meant
    monkeypatch.setattr(app, "possible", lambda: True)
    assert not (argv[:1] == ["cli"] and cli.for_the_screen(cli.without_cli(argv)))


def test_a_server_on_the_screen(ssh, screen):  # noqa: F811
    log = ssh()
    made = screen()
    made.look = lambda tell: steps("ruff") if not remote.now() else steps("black", "ruff")

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        await pilot.press("s")
        await pilot.wait(lambda: isinstance(made.screen, app.Computers))
        assert not made.screen.query_one("#remove").display
        await pilot.press("tab", *"-oX", "enter")
        assert "no address" in text(made) and isinstance(made.screen, app.Computers)
        made.screen.query_one("#address").value = "root@shop"
        await pilot.press("enter")
        await pilot.wait(lambda: remote.now() and made.scan)
        shown = text(made)
        assert "Server root@shop" in shown and "To do (3)" in shown and "Update here" not in shown and "ssh root@shop" in shown
        assert remote.now()._program is None  # nothing runs there any more
        await pilot.press("enter", "y")
        assert len(made.screen_stack) == 1 and not made.query_one("#update").display
        await pilot.press("s")
        await pilot.wait(lambda: isinstance(made.screen, app.Computers))
        assert made.screen.query_one("#remove").display and remote.kept() == [Target("root@shop")]
        await pilot.press("up", "enter")
        await pilot.wait(lambda: not remote.now() and made.scan)
        assert "Update here (2)" in text(made) and "Server" not in text(made).split("Servers")[0]

    drive(made, play)
    assert not made.ran and "-O exit" in log.read_text()


def test_an_image_name_can_not_be_an_option_either(ssh):
    assert not updates.image("--config=/x").run and updates.image("ghcr.io/shop/web:1.2@sha256:ab").run
    assert updates.image("[2001:db8::1]:5000/web:1").run and not updates.image("[x]--y").run
    entry = machine.Installed("demo", "1", ["demo", "g++", "libc6:amd64", "wget-", "-oDPkg::Pre-Invoke::=id"])
    tracker = SimpleNamespace(distribution="Debian", scheme="dpkg", is_own_version=lambda *a: True)
    f = judge.Finding("demo", "", "1", "unknown")
    judge._state(entry, Status("fixed", "2"), tracker, f, True)
    assert f.fix.endswith("--only-upgrade demo g++ libc6:amd64")
    judge._state(dataclasses.replace(entry, binaries=["-x"]), Status("fixed", "2"), tracker, f, True)
    assert f.fix == "sudo apt update && sudo apt upgrade"


def test_a_copy_can_not_be_listed_as_another_package(ssh):
    ssh()
    server()
    listed = machine.Inventory(roots=["/srv"], copies=defaultdict(list, {("pypi", "django"): [Copy("pypi", "evil", "/srv/e", "/srv", "1")]}))
    question = json.dumps(["judge._read", remote.encode((["/srv"], 5.0)), remote.encode({})])
    remote.now()._known[question] = {"answer": remote.encode(judge.Machine(listed, [], None, None, "6"))}
    assert list(judge.read(["/srv"], 5.0).inventory.copies) == [("pypi", "evil")]


def test_a_server_can_be_left_at_any_moment(ssh, monkeypatch):
    """The search is about to start something there while somebody chooses another computer."""
    ssh()
    made = server()
    made.close()
    for step in (made.start, lambda: made.connect(at_terminal=False)):
        with pytest.raises(ServerError, match="is closed"):
            step()
    assert made._program is None and not made._folder
    ssh('case " $* " in *" -O "*) exit 1; esac; exec sleep 30')  # the login takes its time
    made, ended = Server(understand("root@shop")), []

    def join():
        try:
            made.connect(at_terminal=False)
        except ServerError as exc:
            ended.append(exc)

    waiting = threading.Thread(target=join, daemon=True)
    waiting.start()
    while not made._joining:
        time.sleep(0.01)
    begun = time.monotonic()
    made.close()
    waiting.join(5)
    assert ended and time.monotonic() - begun < 3 and not made._folder
    monkeypatch.setattr(Server, "LONG", {"updates.is_conda": 0.3})
    ssh(body=HOSTILE.format(python=sys.executable, source=str(cli.Path(cli.__file__).parent.parent), how="silent"))
    server()
    process = remote.now()._program
    with pytest.raises(ServerError, match="does not answer"):
        updates.is_conda("/")
    assert process.poll() is not None  # it does not go on there


@pytest.mark.parametrize("free, size, fine", [(10, 1, True), (10, 5, False), (2, 1, False), (3, 1, True)])
def test_an_image_must_not_fill_the_disk(monkeypatch, tmp_path, free, size, fine):
    said = {"image": f"{size}000000000\n", "info": f"{tmp_path}\n"}
    monkeypatch.setattr(images, "_run", lambda tool, what, *more: said[what])
    monkeypatch.setattr(images.shutil, "disk_usage",
                        lambda path: os.stat(path) and SimpleNamespace(free=free * 10**9 if path == str(tmp_path) else 10**12))  # fmt: skip
    monkeypatch.setattr(images, "_save", lambda *a: pytest.fail("saved"))
    with pytest.raises(pytest.fail.Exception if fine else images.ImageError, match="saved" if fine else "too little free space"):
        images.unpacked("docker", images.Image("ab" * 32, "shop"), True)
    said["info"] = f"{tmp_path}/hidden\n"
    images._room("docker", images.Image("ab" * 32, "shop"), False)  # Docker Desktop
    (tmp_path / "file").write_text("")
    said["info"] = f"{tmp_path}/file/x\n"  # not to be reached
    with pytest.raises(images.ImageError, match="not known whether there is room"):
        images._room("docker", images.Image("ab" * 32, "shop"), False)
    said["info"] = f"{tmp_path}/hidden\n"
    with pytest.raises(images.ImageError, match="not known whether there is room"):
        images._room("docker", images.Image("ab" * 32, "shop"), True)
    said["image"] = "?"  # not known is not enough
    with pytest.raises(images.ImageError):
        images.unpacked("docker", images.Image("ab" * 32, "shop"), True)


def test_a_server_that_does_not_answer_on_the_screen(ssh, screen):  # noqa: F811
    ssh("echo 'ssh: connect to host shop port 22: Connection refused' >&2; exit 255")
    made = screen()

    async def play(pilot):
        await pilot.wait(lambda: made.scan)
        made.then = Target("root@shop")
        made.move_on()
        await pilot.wait(lambda: not made.busy)
        assert "does not take logins" in text(made) and not made.scan
        await pilot.press("s", "up", "enter")
        await pilot.wait(lambda: made.scan)

    drive(made, play)


def test_choosing_another_computer_in_the_middle(ssh, screen):  # noqa: F811
    ssh()
    made = screen()

    go = threading.Event()

    def look(tell):
        go.wait(10)
        return steps("ruff") if remote.now() else steps("ruff", "black", "uv")

    made.look = look

    async def play(pilot):
        await pilot.press("s")
        await pilot.wait(lambda: isinstance(made.screen, app.Computers))
        made.screen.query_one("#address").value = "root@shop"
        made.screen.query_one("#address").focus()
        await pilot.press("enter")
        await pilot.wait(lambda: "After that: root@shop" in text(made))
        go.set()
        await pilot.wait(lambda: made.scan and remote.now())
        assert "To do (2)" in text(made)

    drive(made, play)


def test_folders_are_meant_for_the_computer_it_began_with(monkeypatch):
    seen = []

    class Screen:
        after, searching = "", None

        searching = None

        def __init__(self, search, *_):
            self.search = search

        def run(self):
            self.search(print)
            remote._now = Server(Target("shop"))
            self.search(print)

        def end_now(self):
            pass

        def close(self, hold):
            remote._now = None

    monkeypatch.setattr(cli, "look", lambda client, args: seen.append(args.path))
    monkeypatch.setattr(cli, "_app", lambda: type("A", (), {"Nopeday": Screen}))
    cli.main(["gui", "--path", "/"])
    assert seen == [["/"], None]
