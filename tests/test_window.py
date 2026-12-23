"""The window: who gets in, what a yes is good for, and that it shows and does the same as the screen in the terminal."""

import http.client
import json
import os
import re
import stat
import threading
import time
from pathlib import Path

import pytest
from test_easier import UV, hit, own_folders  # noqa: F401 (a fixture)
from test_screen import UPGRADE, contrast, environment, python, steps

import nopeday
from nopeday import cli, desk, fix, job, lang, plan, remote, schedule, selfupdate, updates, window
from nopeday.scan import Scan
from nopeday.terminal import Progress, Terminal

WEB = Path(nopeday.__file__).parent / "web"


class Browser:
    """What a page can send. Other origins and hosts are what other pages or programs would try."""

    def __init__(self, made):
        self.made, self.port, self.key, self.version = made, made.server.server_address[1], "", -1

    def send(self, data, key=None, method="POST", path="/", **headers):
        there = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        given = {"Host": f"127.0.0.1:{self.port}", "Origin": f"http://127.0.0.1:{self.port}", "Content-Type": "application/json",
                 "X-Nopeday": self.key if key is None else key} | {k.replace("_", "-"): v for k, v in headers.items()}  # fmt: skip
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        there.request(method, path, body if method == "POST" else None, {k: v for k, v in given.items() if v is not None})
        answer = there.getresponse()
        self.headers, raw = dict(answer.getheaders()), answer.read()
        there.close()
        return answer.status, json.loads(raw) if answer.status == 200 and method == "POST" else raw

    def enter(self):
        status, out = self.send({"what": "enter"}, key=self.made.ticket)
        assert status == 200
        self.key = out["key"]
        return self

    def do(self, what, **more):
        status, out = self.send({"what": what, **more})
        assert status == 200
        return out

    def news(self, **more):
        out = self.do("news", version=self.version, language=lang.language(), **more)
        self.version = out["version"]
        return out["view"]

    def until(self, what, seconds=15.0, **more):
        limit = time.monotonic() + seconds
        while not what(view := self.news(**more)):
            assert time.monotonic() < limit, "it did not come: " + json.dumps(view)[:3000]
        return view


@pytest.fixture
def opened(monkeypatch):
    """A window with these results, whose updates run this Python program instead."""
    monkeypatch.setattr(window, "PATIENCE", 0.0)
    monkeypatch.setattr(schedule, "installed", lambda: False)
    ran, all_of_them = [], []

    def make(*results, code=UPGRADE, args=("plain", "0"), **more):
        left = list(results or [steps("ruff", "black")])

        def prepare(command):
            ran.append(command)
            return python(code, *args), dict(os.environ)

        monkeypatch.setattr(fix, "prepare", prepare)
        made = window.Window(lambda tell: left.pop(0) if len(left) > 1 else left[0], **more)
        made.ran, made.why = ran, []
        made.thread = threading.Thread(target=lambda: made.why.append(made.run()))
        made.thread.start()
        all_of_them.append(made)
        return made

    yield make
    for made in all_of_them:
        made.after = made.after or "closed"
        made.thread.join(10)
        made.close()


# --- who gets in


def test_only_the_window_gets_in(opened):
    made = opened()
    page = Browser(made)
    here = f"127.0.0.1:{page.port}"
    assert made.server.server_address[0] == "127.0.0.1"
    for key in ("", "x", "é", made.ticket + "x"):
        assert page.send({"what": "enter"}, key=key)[0] == 403 and page.send({"what": "news"}, key=key)[0] == 403
    assert not made.key and not made.busy  # it does not even look before the window is there
    for wrong in ({"Host": "evil.example"}, {"Host": f"localhost:{page.port}"}, {"Host": f"evil.example:{page.port}"}, {"Origin": "http://evil.example"}, {"Origin": "null"},
                  {"Origin": None}, {"Origin": f"https://{here}"}, {"Content_Type": "text/plain"}, {"Content_Type": "application/x-www-form-urlencoded"}):  # fmt: skip
        assert page.send({"what": "enter"}, key=made.ticket, **wrong)[0] == 403, wrong
    page.enter()
    for wrong in ({"Host": "evil.example"}, {"Origin": "http://evil.example"}, {"Origin": None}, {"key": ""}, {"key": made.ticket}):
        assert page.send({"what": "update"}, **wrong)[0] == 403, wrong
    for body in (b"", b"[]", b"{", b'"x"', b'{"what": 1}', b"[" * 5000):
        assert page.send(body)[0] == 400
    assert page.send(b" " * (window.LONGEST + 1))[0] == 403
    assert page.send({}, method="GET", path="/?x")[0] == page.send({}, method="GET", path="/../cli.py")[0] == page.send({}, method="GET", Host="evil.example")[0] == 404


def test_another_user_of_the_computer_does_not_get_in(opened, monkeypatch):
    asked = []
    real = window._stranger
    monkeypatch.setattr(window, "_stranger", lambda client, server: asked.append((client, server)) or real(client, server))
    made = opened()
    table = window.CONNECTIONS.read_text
    monkeypatch.setattr(window, "CONNECTIONS", type("P", (), {"read_text": lambda self: table().replace(f" {os.geteuid()} ", f" {os.geteuid() + 1} ")})())
    page = Browser(made)
    assert page.send({"what": "enter"}, key=made.ticket)[0] == 403 and asked and not made.key and not made.after  # and cannot end it either
    monkeypatch.setattr(window, "CONNECTIONS", type("P", (), {"read_text": lambda self: table()})())
    page.enter()
    assert len(asked) == 2 and page.until(lambda v: v["ready"])


def test_without_the_key_there_is_only_the_empty_page(opened):
    made = opened()
    page = Browser(made)
    for path, kind in (("/", "text/html"), ("/style.css", "text/css"), ("/window.js", "text/javascript"), ("/icon.svg", "image/svg+xml")):
        status, body = page.send({}, method="GET", path=path)
        assert status == 200 and page.headers["Content-Type"].startswith(kind)
        rules = page.headers["Content-Security-Policy"]
        assert "default-src 'none'" in rules and "frame-ancestors 'none'" in rules and "unsafe" not in rules and page.headers["Cache-Control"] == "no-store"
        assert made.ticket.encode() not in body and b"ruff" not in body and "Access-Control-Allow-Origin" not in page.headers
    assert page.send({}, method="OPTIONS")[0] == 501  # so no other page may send a header of its own


def test_a_ticket_that_comes_twice_ends_everything(opened):
    made = opened()
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    assert Browser(made).send({"what": "enter"}, key=made.ticket)[0] == 403
    made.thread.join(5)
    assert made.why == ["taken"] and not made.ran
    page.do("update")
    assert page.do("yes", number=made.numbers) == {} and not made.task


def test_it_ends_with_the_window(opened, monkeypatch):
    monkeypatch.setattr(window, "CLOSED", 0.5)
    made = opened()
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    page.do("bye")
    page.version = -1
    page.news()  # it was only loaded again
    waits = http.client.HTTPConnection("127.0.0.1", page.port)
    waits.request("POST", "/", json.dumps({"what": "news", "version": made.version}), {"Origin": made.origin, "Content-Type": "application/json", "X-Nopeday": page.key})
    time.sleep(1.2)
    assert not made.why  # as long as it waits for news, it is there
    waits.close()
    made.thread.join(5)
    assert made.why == ["closed"]


def test_a_browser_that_is_killed_while_it_looks(opened, monkeypatch):
    monkeypatch.setattr(window, "CLOSED", 0.5)
    made = opened()
    go = threading.Event()
    made.look = lambda tell: go.wait(20) and steps()
    page = Browser(made).enter()
    there = http.client.HTTPConnection("127.0.0.1", page.port)
    for _ in range(2):  # an answer comes at once as long as it looks, so nothing waits when the end comes
        there.request("POST", "/", json.dumps({"what": "news"}), {"Origin": made.origin, "Content-Type": "application/json", "X-Nopeday": page.key})
        there.getresponse().read()
    time.sleep(0.8)
    assert not made.why
    there.close()
    made.thread.join(5)
    assert made.why == ["closed"]
    go.set()


def test_no_window_comes_up(opened, monkeypatch):
    monkeypatch.setattr(window, "OPENING", 0.2)
    made = opened()
    made.thread.join(5)
    assert made.why == ["never"] and not made.busy


# --- a whole update


def test_a_whole_update(opened):
    made = opened(steps("ruff", "black"), steps())
    page = Browser(made).enter()
    view = page.until(lambda v: v["ready"])
    assert view["head"]["title"] == "3 updates are ready." and view["main"] == {"text": "Update all (3)", "what": "start"}
    ids = {x["name"]: x["id"] for x in view["ready"]}
    page.do("choose", id=ids["black (Python)"], on=False)
    assert page.news()["main"]["text"] == "Update the chosen ones (2)"
    page.do("update")
    question = page.news()["question"]
    assert [c for x in question["parts"] for c in x["commands"]] == ["sudo apt update", "sudo apt upgrade", "uv tool upgrade ruff"] and not made.ran
    page.do("yes", number=question["number"])
    ask = page.until(lambda v: v["task"] and v["task"]["asked"])["task"]["asked"]
    assert ask["kind"] == "secret" and not ask["yes"]
    page.do("answer", number=ask["number"], text="wrong")
    ask = page.until(lambda v: v["task"]["asked"] and "not right" in str(v["task"]["asked"]["lines"]))["task"]["asked"]
    page.do("answer", number=ask["number"], text="right")
    for _ in range(2):
        ask = page.until(lambda v: v["task"]["asked"] and v["task"]["asked"]["kind"] == "yes")["task"]["asked"]
        assert ask["calm"] == "no" and ask["lines"] == [["", "Updated: 2. New: 0. Removed: 0."]]
        page.do("answer", number=ask["number"], yes=True)
        view = page.until(lambda v: v["task"]["over"] or v["task"]["asked"] and v["task"]["asked"]["kind"] == "secret", log=True)
        assert "right" not in json.dumps(view).replace("not right", "")
        if not view["task"]["over"]:
            page.do("answer", number=view["task"]["asked"]["number"], text="right")
    # the third program asks for a password too, as this pretended one does
    while not view["task"]["over"]:
        view = page.until(lambda v: v["task"]["over"] or v["task"]["asked"], log=True)
        if ask := view["task"]["asked"]:
            page.do("answer", number=ask["number"], **({"text": "right"} if ask["kind"] == "secret" else {"yes": True}))
    assert view["task"]["title"] == "All done" and [x["state"] for x in view["task"]["items"]] == ["good", "good"]
    page.do("finish")
    view = page.until(lambda v: not v["looking"] and not v["task"] and v["know"])
    assert view["know"][0]["title"] == "Result of the last updates"
    assert made.ran == [("sudo", "apt", "update"), ("sudo", "apt", "upgrade"), ("uv", "tool", "upgrade", "ruff")]
    assert [x["what"] for x in page.do("history")["history"]] == ["ruff (Python)", "The basic programs of this computer"]


def test_what_is_no_yes(opened, monkeypatch):
    monkeypatch.setattr(window, "PATIENCE", 0.6)
    made = opened(code="print('x')")
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    page.do("yes", number=0)
    page.do("yes", number=None)
    page.do("yes")
    page.do("update")
    first = page.news()["question"]["number"]
    page.do("yes", number=first)  # nobody can have read it yet
    time.sleep(0.7)
    for wrong in (first + 1, first - 1, str(first), None, True):
        page.do("yes", number=wrong)
    page.do("no")
    page.do("yes", number=first)
    page.do("update")
    second = page.news()["question"]["number"]
    time.sleep(0.7)
    page.do("yes", number=first)  # of the question before
    page.do("update", id="nothing", commands=[["sudo", "rm"]], command="sudo rm")  # the page cannot say what runs
    assert not made.ran and not made.task and second != first
    page.do("again")  # a new look takes the question away
    page.until(lambda v: not v["looking"])
    page.do("yes", number=second)
    assert not made.ran and not made.task


def test_an_old_click_does_not_answer_the_program(opened, monkeypatch):
    made = opened(steps(), code="x = input('Continue? [Y/n] '); print('got', x)")
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    page.do("update")
    page.do("yes", number=page.news()["question"]["number"])
    ask = page.until(lambda v: v["task"] and v["task"]["asked"])["task"]["asked"]
    monkeypatch.setattr(window, "PATIENCE", 30)
    page.do("answer", number=ask["number"], yes=True)
    monkeypatch.setattr(window, "PATIENCE", 0)
    page.do("answer", number=ask["number"] - 1, yes=True)
    page.do("answer", number=ask["number"], text="y\nrm")
    page.do("answer", number=ask["number"], text="y")  # it is a question for a button
    time.sleep(0.3)
    assert made.task.job.question and not any("got" in x for x in made.task.job.log)
    page.do("answer", number=ask["number"], yes="yes")  # only a clear yes is one
    view = page.until(lambda v: v["task"]["over"])
    assert "got n" in made.task.job.log and view["task"]["items"][0]["state"] == "nothing"
    page.do("finish")
    assert not page.news()["looking"] and len(made.ran) == 1  # nothing was changed, so there is nothing to look for


@pytest.mark.parametrize("go_on", [False, True])
def test_one_that_fails_holds_up_the_rest(opened, go_on):
    made = opened(steps("ruff"), code="import sys; print('Unpacking a (1) ...'); sys.exit(1)")
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    page.do("update")
    page.do("yes", number=page.news()["question"]["number"])
    task = page.until(lambda v: v["task"] and v["task"]["stuck"])["task"]
    assert len(made.ran) == 1 and [x["state"] for x in task["items"]] == ["bad", ""]
    page.do("finish")  # not before it is over
    page.do("rest", yes=go_on)
    task = page.until(lambda v: v["task"]["over"])["task"]
    assert [x["state"] for x in task["items"]] == ["bad", "bad" if go_on else "left"] and len(made.ran) == 1 + go_on and task["title"] == "Not everything ended well"
    assert not any(d["good"] for d in fix.remembered())


def test_a_window_that_closes_does_not_cut_off_an_update(opened, tmp_path):
    go = tmp_path / "go"
    made = opened(code=f"import os, time; print('on', flush=True)\nwhile not os.path.exists({str(go)!r}): time.sleep(.02)\nx = input('Continue? [Y/n] '); print('got', x)")
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    page.do("update")
    page.do("yes", number=page.news()["question"]["number"])
    page.until(lambda v: v["task"] and "on" in v["task"]["log"], log=True)
    made.after = "closed"
    made.thread.join(5)
    assert made.working()
    threading.Timer(0.5, go.touch).start()
    made.close()
    assert made.task.over and not any("got y" in x for x in made.task.job.log) and len(made.ran) == 1  # stopped, and none of the others was started
    assert made.task.states == ["bad", "left", "left"] or made.task.states == ["nothing", "left", "left"]


def test_stopping_and_a_fault_of_this_program(opened, monkeypatch):
    made = opened(steps(), code="import time; print('Unpacking a (1) ...', flush=True); time.sleep(60)")
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    page.do("update")
    page.do("yes", number=page.news()["question"]["number"])
    number = page.until(lambda v: v["task"] and len(v["task"]["log"]) > 1, log=True)["task"]["number"]
    page.do("stop", number=number - 1)
    time.sleep(0.3)
    assert made.terminal.running
    page.do("stop", number=number)
    assert page.until(lambda v: v["task"]["over"])["task"]["items"][0]["state"] == "bad"
    page.do("finish")
    page.until(lambda v: v["ready"] and not v["looking"])
    monkeypatch.setattr(Progress, "_read", lambda self, line: 1 / 0)
    monkeypatch.setattr(fix, "prepare", lambda command: (python("import time; print('on', flush=True); time.sleep(.5)"), dict(os.environ)))
    page.do("update")
    page.do("yes", number=page.news()["question"]["number"])
    view = page.until(lambda v: v["task"] and v["task"]["over"])
    assert "ZeroDivisionError" in str(view["task"]["items"]) and not made.terminal.running


# --- what it shows


def test_names_from_outside_are_only_text(opened):
    evil = "<img src=x onerror=alert(1)>\x1b]0;t\x07\u202e\n2"
    made = opened(Scan("2030-01-01", [hit(root=UV + f"tools/{evil}", kind="pypi")], notes=[evil], gaps=[evil]))
    page = Browser(made).enter()
    view = page.until(lambda v: v["hand"])
    page.do("view", on=True)
    cards = [page.do("card", id=x["id"]) for x in page.news()["hand"]]
    said = json.dumps([view, cards], ensure_ascii=False)
    assert "<img src=x" in said and "\\u001b" not in said and "\u202e" not in said and "\\u0007" not in said
    script = (WEB / "window.js").read_text()
    assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|eval\(|new Function|setAttribute\(\"(?:on|style|href|src)", script)
    index = (WEB / "index.html").read_text()
    assert not re.search(r"<script>|<style|style=|\son\w+=|https?://", index) and "http" not in re.sub(r"http://www\.w3\.org/2000/svg", "", script + (WEB / "style.css").read_text())


def test_the_page_has_every_sentence_it_uses():
    used = set(re.findall(r"\btexts\.(\w+)", (WEB / "window.js").read_text())) - {"language_code"}
    there = set(window.texts())
    assert used <= there, used - there
    named = {"todo", "hand", "know", "servers", "history", "settings", "handnote", "knownote", "light", "dark", "auto"}  # looked up by the name of the place
    assert there <= used | named, there - used - named


def test_every_colour_can_be_read():
    style = (WEB / "style.css").read_text()
    pairs = dict(re.findall(r"--([\w-]+): (light-dark\([^)]*\)|#\w{6});", style))
    for n in (0, 1):
        c = {k: v if v.startswith("#") else re.findall(r"#\w+", v)[n] for k, v in pairs.items()}
        for ink, grounds in (("text", ("back", "card", "raised", "line")), ("soft", ("back", "card", "raised")), ("main", ("back", "card", "main-back")), ("red", ("back", "card", "red-back", "raised")),
                             ("amber", ("back", "card", "amber-back")), ("green", ("back", "card", "green-back")), ("on", ("call",))):  # fmt: skip
            for ground in grounds:
                assert contrast(c[ink], c[ground]) >= 4.5, (n, ink, ground, contrast(c[ink], c[ground]))
        assert contrast(c["on"], c["call-over"]) >= 3.9


def test_colours_language_and_details_are_remembered(opened):
    made = opened()
    page = Browser(made).enter()
    view = page.until(lambda v: v["ready"])
    assert view["colours"] == "light" and not view["detailed"]
    for name in ("dark", "auto", "nonsense", None):
        page.do("colours", name=name)
    page.do("view", on=True)
    assert page.news()["colours"] == "auto" == window.Window(None).colours and desk.detailed_view()
    page.do("language", code="../x")
    page.do("language", code="ko")
    view = page.until(lambda v: v["language"] == "ko" and v["ready"])
    assert view["head"]["title"] == "업데이트 3개가 있습니다." and cli.chosen_language([]) == "ko"
    assert b'lang="ko" data-colours="auto"' in page.send({}, method="GET")[1]


def test_finding_and_the_card(opened):
    made = opened()
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    page.do("find", text="ruff")
    view = page.news()
    assert [x["name"] for x in view["ready"]] == ["ruff (Python)"] and view["main"]["text"] == "Update"
    page.do("update")
    assert page.news()["question"]["title"] == "Update ruff (Python) now?"  # only what can be seen
    page.do("no")
    card = page.do("card", id=view["ready"][0]["id"])["card"]
    assert card["command"] == "uv tool upgrade ruff" and card["able"] and card["number"] and not card["lines"] and page.do("card", id="x") == {"card": None}


def test_the_report_and_the_daily_look(opened, monkeypatch):
    timer = []
    monkeypatch.setattr(schedule, "install", lambda at: timer.append(at) or True)
    made = opened()
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    report = page.do("report")
    assert re.fullmatch(r"nopeday-[\d-]+\.html", report["name"]) and "ruff" in report["html"]
    page.do("daily")
    question = page.news()["question"]
    assert not timer and question["yes"] == "Turn it on"
    page.do("yes", number=question["number"])
    assert timer == ["09:00"] and "every day" in page.news()["notice"][0]


def test_a_newer_nopeday(opened):
    made = opened(newer=lambda: "9.9.9", upgrade=("uv", "tool", "upgrade", "nopeday"))
    page = Browser(made).enter()
    page.until(lambda v: v["latest"] == "9.9.9" and v["upgradable"])
    page.do("upgrade")
    question = page.news()["question"]
    assert question["parts"][0]["commands"] == ["uv tool upgrade nopeday"]
    page.do("yes", number=question["number"])
    made.thread.join(5)
    assert made.why == ["upgrade"]


def test_where_root_was_borrowed_nothing_can_be_started(opened, monkeypatch):
    monkeypatch.setattr(fix, "refused", lambda: "no sudo")
    made = opened(newer=lambda: "9.9.9", upgrade=("uv", "tool", "upgrade", "nopeday"))
    page = Browser(made).enter()
    view = page.until(lambda v: v["latest"])
    page.do("update")
    page.do("update", id=view["ready"][0]["id"])
    page.do("upgrade")
    assert not page.news()["question"] and view["main"]["what"] == "again" and page.do("card", id=view["ready"][0]["id"])["card"]["problem"] == "no sudo"


# --- servers

SSH = """#!{python}
import sys, termios
if "-O" in sys.argv: sys.exit(1)
if "BatchMode=yes" in sys.argv:
    sys.exit(print("Host key verification failed.", file=sys.stderr) or 255)
print("The authenticity of host 'shop (203.0.113.7)' can't be established.\\nED25519 key fingerprint is SHA256:abc.\\nThis key is not known by any other names.")
if input("Are you sure you want to continue connecting (yes/no/[fingerprint])? ") != "yes":
    sys.exit(print("Host key verification failed.") or 255)
off = termios.tcgetattr(0); off[3] &= ~termios.ECHO; termios.tcsetattr(0, termios.TCSANOW, off)
sys.exit(0 if input("root@203.0.113.7's password: ") == "pw" else print("Permission denied") or 255)
"""


@pytest.fixture
def ssh(monkeypatch, tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/ssh").write_text(SSH.format(python=os.path.realpath(python("")[0])))
    (tmp_path / "bin/ssh").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}/bin:{os.environ['PATH']}")
    monkeypatch.setattr(remote.Server, "start", lambda self: None)
    monkeypatch.setattr(remote.Server, "stop", lambda self: None)
    yield
    remote.use(None)


@pytest.mark.parametrize("mine, password, problem", [(True, "pw", ""), (True, "no", "Permission denied"), (False, "", "No connection")])
def test_the_login_on_a_server(opened, ssh, mine, password, problem):
    made = opened()
    made.look = lambda tell: Scan("2030-01-01", []) if remote.now() else steps("ruff")
    page = Browser(made).enter()
    page.until(lambda v: v["ready"])
    assert "address" in page.do("server", name="-oProxyCommand=x", new=True)["error"] and not page.news()["server"]
    assert page.do("server", name="root@203.0.113.7", new=True) == {}
    ask = page.until(lambda v: v["login"])["login"]
    assert ask["kind"] == "host" and ask["calm"] == "no" and "SHA256:abc" in str(ask["lines"]) and "203.0.113.7" in ask["title"]
    page.do("answer", number=ask["number"], yes=mine)
    if mine:
        ask = page.until(lambda v: v["login"] and v["login"]["kind"] == "secret")["login"]
        page.do("answer", number=ask["number"], text=password)
    view = page.until(lambda v: not v["looking"] and not v["login"])
    assert problem in view["head"]["problem"] and bool(view["head"]["problem"]) == bool(problem) and view["server"]
    page.do("update")
    assert not page.news()["question"] and not made.ran and not view["ready"]  # on a server nothing is changed
    assert [x["name"] for x in page.do("servers")["servers"] if x["kept"]] == ["root@203.0.113.7"]
    page.do("server", here=True)
    page.until(lambda v: not v["server"] and v["ready"])
    assert not [x for x in page.do("remove", name="root@203.0.113.7")["servers"] if x["kept"]]


def test_only_ssh_asks_whether_it_is_the_server():
    p = Progress()
    p.feed("Are you sure (yes/no)? ")
    assert p.question(1, True, True).kind == "yes"


# --- the browser that shows it


def executable(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nprintf 'C:\\\\Users\\\\u\\\\AppData\\\\Local\\r\\n' | iconv -t UTF-16LE\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_which_browser_shows_it(monkeypatch, tmp_path):
    monkeypatch.undo()  # `browser` itself
    for name in ("SSH_CONNECTION", "SSH_TTY", "WSL_DISTRO_NAME", "DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    chrome = executable(tmp_path / "bin/google-chrome")
    monkeypatch.setenv("PATH", f"{tmp_path}/bin:/usr/bin:/bin")
    assert window.browser() is None  # no desktop
    monkeypatch.setenv("DISPLAY", ":0")
    assert window.browser()[:2] == [str(chrome), f"--user-data-dir={tmp_path}/.cache/nopeday/window"]
    monkeypatch.setattr(window, "DRIVE", tmp_path / "c")
    monkeypatch.setenv("WSL_DISTRO_NAME", "x")
    assert window.browser()[0] == str(chrome)  # there is none of Windows
    edge = executable(tmp_path / "c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe")
    executable(tmp_path / "c/Windows/System32/cmd.exe")
    assert window.browser()[:2] == [str(edge), "--user-data-dir=C:\\Users\\u\\AppData\\Local\\nopeday\\window"]
    monkeypatch.setenv("SSH_CONNECTION", "1 2 3 4")
    assert window.browser() is None  # it would open where nobody sits
    monkeypatch.delenv("SSH_CONNECTION")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert window.browser() is None


def test_a_browser_that_does_not_start(monkeypatch, capsys):
    monkeypatch.setattr(window, "browser", lambda: ["/no/such/browser"])
    assert cli.run_window(None, lambda tell: None, ()) is None and "goes on here" in capsys.readouterr().out


@pytest.mark.parametrize("after, code, goes_on", [("never", None, True), ("taken", 1, False), ("closed", 130, False)])
def test_what_follows_the_window(monkeypatch, capsys, after, code, goes_on):
    monkeypatch.setattr(window, "browser", lambda: ["browser"])
    monkeypatch.setattr(window, "show", lambda command, address: True)
    monkeypatch.setattr(window.Window, "run", lambda self: after)
    assert cli.run_window(None, lambda tell: None, ()) == code
    assert ("goes on here" in capsys.readouterr().out) == goes_on


# --- a new nopeday, and what was updated


@pytest.mark.parametrize("tag, newer", [("v99.0.0", "99.0.0"), ("99.1.2", "99.1.2"), ("v0.0.1", ""), (f"v{nopeday.__version__}", ""), ("v1.0.0-rc1", None), ("x; rm", None), (None, None)])
def test_is_there_a_newer_one(fake, tag, newer):
    assert selfupdate.newer(fake({"releases/latest": {"tag_name": tag}})) == newer
    assert selfupdate.newer(fake({"releases/latest": [1]})) is None


@pytest.fixture
def fake():
    from conftest import Fake

    return Fake


def test_the_command_for_it_fits_how_it_was_installed(monkeypatch, tmp_path):
    monkeypatch.setattr(selfupdate.sys, "prefix", str(tmp_path))
    monkeypatch.setattr(fix, "can_run", lambda update, root: isinstance(update, updates.Update) and root == str(tmp_path))
    assert selfupdate.command() == ()
    (tmp_path / "pipx_metadata.json").touch()
    assert selfupdate.command() == ("pipx", "upgrade", "nopeday")
    (tmp_path / "uv-receipt.toml").touch()
    assert selfupdate.command() == ("uv", "tool", "upgrade", "nopeday")


def test_what_was_updated_is_kept(capsys):
    assert fix.remembered() == []
    fix.remember([("sudo", "apt", "update")], "System", True)
    fix.diary().open("a").write("nonsense\n{}\n")
    fix.remember([("uv", "tool", "upgrade", "x")], "x\x1b[2J", False)
    assert [(d["what"], d["good"], d["commands"]) for d in fix.remembered()] == [("x\x1b[2J", False, ["uv tool upgrade x"]), ("System", True, ["sudo apt update"])]
    assert fix.diary().stat().st_mode & 0o777 == 0o600
    cli.main(["history"])
    said = capsys.readouterr().out
    assert "System" in said and "\x1b" not in said


# --- one update, without anybody who shows it


def test_nobody_answers_for_somebody_who_has_left(monkeypatch):
    monkeypatch.setattr(fix, "prepare", lambda command: (python("x = input('Continue? [Y/n] '); print('got', x)"), dict(os.environ)))
    [[step]] = fix.offered(plan.steps(scan := steps(), scan.hits))[0]
    terminal = Terminal()
    one = job.Job(step, terminal)
    one.leave()
    one.start()
    one.wait()
    assert one.state == "nothing" and not one.log
    two = job.Job(step, terminal)
    two.start()
    while not two.question:
        time.sleep(0.02)
    two.leave()
    two.wait()
    assert "got y" not in two.log
    terminal.close()


def test_an_environment_that_fits_worse_is_told(monkeypatch, tmp_path):
    environment(tmp_path, ruff="1")
    monkeypatch.setattr(fix, "check", lambda step: ("python",))
    states = [fix.Health(), fix.Health({"a 1 requires b, which is not installed.": "a"}, {"a 1 requires b, which is not installed.": "b"})]
    monkeypatch.setattr(fix, "health", lambda step: states.pop(0))
    monkeypatch.setattr(fix, "prepare", lambda command: (python("print('ok')"), dict(os.environ)))
    [[step]] = fix.offered(plan.steps(scan := Scan("2030-01-01", [hit(root=UV + "tools/ruff", kind="pypi")]), scan.hits))[0]
    terminal = Terminal()
    one = job.Job(step, terminal)
    one.run()
    assert one.state == "bad" and "a" in one.said[-1] and [x for x, _ in one.outcome if x == "command"] and one.details
    terminal.close()
