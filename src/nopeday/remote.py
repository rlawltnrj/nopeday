"""
A server of the user, looked at over the ssh they already have. Only questions that read are asked there, those marked with
`asks`. Comparing needs a gigabyte of memory and the public lists, so it is done here; a small server would not survive it.

Nothing is installed or left on the server: this program goes there through the connection and stays in memory. It needs
Python 3.9 there. What comes back is data (`decode`), never code, because the server may be the one that was broken into.
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import json
import os
import queue
import re
import secrets
import select
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import zlib
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, BinaryIO, TypeVar

from . import lang
from .lang import t

LONGEST = 200_000_000  # bytes of one answer
F = TypeVar("F", bound=Callable[..., Any])
_marked: dict[str, Callable[..., Any]] = {}
_now: Server | None = None


class ServerError(Exception):
    """There is no answer from the server, and there will be none."""


class LoginNeeded(ServerError):
    """Somebody has to type a password, or say yes to a server that is new here."""


class Refused(ValueError):
    """The server answered, but one question went wrong there."""


def asks(function: F) -> F:
    """Marks a function that only reads. While a server is looked at, it runs there."""
    name = f"{function.__module__.rpartition('.')[2]}.{function.__qualname__}"

    @functools.wraps(function)
    def there(*args: Any, **more: Any) -> Any:
        return _now.ask(name, args, more) if _now else function(*args, **more)

    _marked[name] = function
    return there  # type: ignore[return-value]


def now() -> Server | None:
    """The server that is looked at. None: this computer."""
    return _now


def use(server: Server | None) -> None:
    global _now
    if _now and _now is not server:
        _now.close()
    _now = server


def option() -> str:
    """What a command of nopeday needs to be about the same computer."""
    return f" --server {shlex.quote(_now.target.typed())}" if _now else ""


# --- which server ---------------------------------------------------------------------------------------

_ADDRESS = re.compile(r"(?:\w[\w.+-]*@)?\w[\w.-]*|(?:\w[\w.+-]*@)?[0-9a-fA-F:]*:[0-9a-fA-F:.]+", re.ASCII)


@dataclass(frozen=True)
class Target:
    address: str  # root@203.0.113.7, or a name out of ~/.ssh/config
    port: int = 0
    key: str = ""

    def options(self) -> list[str]:
        return [*(["-p", str(self.port)] if self.port else []), *(["-i", self.key] if self.key else [])]

    def command(self) -> str:
        """How to log in there."""
        return shlex.join(["ssh", *self.options(), self.address])

    def typed(self) -> str:
        return self.command().removeprefix("ssh ") if self.port or self.key else self.address


def understand(text: str, new: bool = True) -> Target:
    """What somebody types after "ssh", or copies from the page of their hosting company. ValueError says what is wrong."""
    try:
        target = _understood(text)
    except ValueError:
        raise ValueError(
            t("This is no address of a server: {text}. It has to be what you type after ssh, for example: root@203.0.113.7", text=text)
        ) from None
    if new and target.key and not os.path.isfile(target.key):
        raise ValueError(t("There is no file {path}. After -i belongs the file with your ssh key.", path=target.key))
    return target


def _understood(text: str) -> Target:
    words, port, key, user, address = shlex.split(text), 0, "", "", ""
    if words[:1] == ["ssh"]:
        del words[0]
    while words:
        word = words.pop(0)
        if found := re.fullmatch(r"-([pil])(.*)", word):
            value = found[2] or (words.pop(0) if words else "")
            if found[1] == "p":
                port = int(value)
            elif found[1] == "i":
                key = os.path.abspath(os.path.expanduser(value)) if value else ""
            else:
                user = value
        elif address or word.startswith("-"):
            raise ValueError(word)
        else:
            address = word
    if found := re.fullmatch(r"(?:ssh://)?([^/:]+):(\d+)/?", address) or re.fullmatch(r"ssh://(.+?)(?::(\d+))?/?", address):
        address, port = found[1], int(found[2] or port)
    if user and "@" not in address:
        address = f"{user}@{address}"
    if not _ADDRESS.fullmatch(address) or not 0 <= port < 65536:
        raise ValueError(text)
    return Target(address, port, key)


def file() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "nopeday" / "servers.json"


def kept() -> list[Target]:
    """The servers the user has added. A line that is none is left out."""
    try:
        rows = json.loads(file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, str):  # shlex would read from the terminal instead of None
            continue
        try:
            out.append(understand(row, new=False))
        except (ValueError, AttributeError, TypeError):
            continue
    return list(dict.fromkeys(out))


def keep(targets: list[Target]) -> None:
    path = file()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    part = path.with_name(f"{path.name}.{os.getpid()}")
    part.write_text(json.dumps([x.typed() for x in dict.fromkeys(targets)], indent=2) + "\n", encoding="utf-8")
    part.chmod(0o600)
    part.replace(path)


def known_to_ssh() -> list[Target]:
    """The names in ~/.ssh/config."""
    try:
        text = (Path.home() / ".ssh/config").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    names = [n for m in re.finditer(r"^\s*Host[ \t=]+(.+)$", text, re.MULTILINE | re.IGNORECASE) for n in m[1].split()]
    return [Target(n) for n in dict.fromkeys(names) if _ADDRESS.fullmatch(n)]


# --- data on the way ------------------------------------------------------------------------------------


def _classes() -> dict[str, type]:
    from . import images, judge, machine, packages, updates

    return {c.__name__: c for c in (packages.Copy, machine.Process, machine.Inventory, machine.Installed, judge.Machine, updates.Update, images.Image)}


def encode(x: Any) -> Any:
    if x is None or isinstance(x, (bool, int, float, str)):  # noqa: UP038 (also for Python 3.9)
        return x
    if isinstance(x, dict):
        return {"many" if isinstance(x, defaultdict) else "dict": [[encode(k), encode(v)] for k, v in x.items()]}
    if isinstance(x, date):
        return {"date": x.isoformat()}
    for kind, name in ((list, "list"), (tuple, "tuple"), (set, "set"), (frozenset, "set")):
        if isinstance(x, kind):
            return {name: [encode(v) for v in x]}
    if type(x).__name__ in _classes():
        return {"is": type(x).__name__, "with": {f.name: encode(getattr(x, f.name)) for f in dataclasses.fields(x)}}
    raise TypeError(type(x).__name__)


def decode(x: Any) -> Any:
    """Only plain values and the few classes above, so an answer can be wrong but cannot do anything."""
    if not isinstance(x, dict):
        if isinstance(x, list):
            raise ValueError("list")
        return x
    if "is" in x:
        kind = _classes()[x["is"]]
        names = {f.name for f in dataclasses.fields(kind)}
        return kind(**{k: decode(v) for k, v in x["with"].items() if k in names})
    ((name, value),) = x.items()
    if name in ("dict", "many"):
        pairs = {decode(k): decode(v) for k, v in value}
        return defaultdict(list, pairs) if name == "many" else pairs
    if name == "date":
        return date.fromisoformat(value)
    return {"list": list, "tuple": tuple, "set": set}[name](decode(v) for v in value)


def _send(stream: BinaryIO | _Line, what: Any) -> None:
    data = zlib.compress(json.dumps(what).encode(), 3)
    stream.write(b"%d\n" % len(data) + data)
    stream.flush()


def _receive(stream: BinaryIO | _Line) -> Any:
    line = stream.readline(20)
    if not line:
        raise EOFError
    length = int(line)
    if not 0 <= length <= LONGEST:
        raise ValueError("length")
    data = stream.read(length)
    if len(data) < length:
        raise EOFError
    unpack = zlib.decompressobj()
    text = unpack.decompress(data, LONGEST)
    if unpack.unconsumed_tail:
        raise ValueError("length")
    return json.loads(text)


# --- on the server --------------------------------------------------------------------------------------

# Sent as an argument, so it has to be short, and right for every Python 3 and every shell.
_FIRST = "import sys,zlib;r=sys.stdin.buffer;exec(zlib.decompress(r.read(int(r.readline()))).decode())"
_START = """
import sys
MARK, SOURCES, CATALOG = %s
if sys.version_info < (3, 9):
    sys.stdout.write("\\n%%s old %%d.%%d\\n" %% ((MARK,) + tuple(sys.version_info[:2])))
    sys.exit(0)
import importlib.abc, importlib.util, os
class Sent(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, name, path=None, target=None):
        if name in SOURCES:
            return importlib.util.spec_from_loader(name, self, origin="sent", is_package=SOURCES[name][0])
    def exec_module(self, module):
        exec(compile(SOURCES[module.__name__][1], module.__name__, "exec", dont_inherit=True), module.__dict__)
sys.meta_path.insert(0, Sent())
out = os.fdopen(os.dup(1), "wb")
os.dup2(2, 1)  # nothing but answers goes back
os.nice(19)
from nopeday import remote
remote.serve(MARK, CATALOG, sys.stdin.buffer, out)
"""


def _sources() -> dict[str, tuple[bool, str]]:
    # Versions are compared here, not there, so nothing but the names of this library is needed.
    out = {"packaging": (True, ""), "packaging.version": (False, "class InvalidVersion(ValueError): pass\nclass Version: pass\n")}
    for path in sorted(Path(__file__).parent.glob("*.py")):
        if path.stem == "__init__":
            out["nopeday"] = (True, path.read_text(encoding="utf-8"))
        elif path.stem not in ("app", "terminal", "words", "page", "cli", "report", "schedule"):
            out[f"nopeday.{path.stem}"] = (False, path.read_text(encoding="utf-8"))
    return out


def serve(mark: str, catalog: dict[str, str], stream: BinaryIO, out: BinaryIO) -> None:
    lang.adopt(catalog)
    _classes()  # imports what is marked
    out.write(f"\n{mark} ready\n".encode())
    out.flush()
    questions: queue.Queue[Any] = queue.Queue()

    def listen() -> None:
        try:
            while True:
                questions.put(_receive(stream))
        except (EOFError, OSError, ValueError):
            os.kill(os.getpid(), signal.SIGTERM)  # nobody waits any more, so what is being read is given up too

    def end(*_: Any) -> None:
        raise SystemExit  # not an abrupt end, because temporary folders have to go

    for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGPIPE):
        signal.signal(number, end)
    threading.Thread(target=listen, daemon=True).start()
    while True:
        name, args, more = questions.get()
        try:
            answer = {"answer": encode(_marked[name](*decode(args), **decode(more)))}
        except Exception as exc:
            answer = {"failed": f"{type(exc).__name__}: {exc}"[:500]}
        _send(out, answer)


# --- from here ------------------------------------------------------------------------------------------


class _Line:
    """Both directions of a running program. Whoever waits here comes back when `end` is called or the time is up, also if the other
    side never says anything. Nothing more to read looks like the end of a file."""

    def __init__(self, program: subprocess.Popen[bytes]) -> None:
        assert program.stdin and program.stdout  # noqa: S101
        self._in, self._out = program.stdin, program.stdout
        self._got = bytearray()
        self._over = False
        self._busy = threading.Lock()  # nothing is closed while somebody waits for it
        self.until = float("inf")
        os.set_blocking(self._in.fileno(), False)

    def _wait(self, file: BinaryIO, what: int) -> bool:
        poll = select.poll()
        poll.register(file, what)
        while not self._over and time.monotonic() < self.until:
            if poll.poll(200):
                return True
        return False

    def _more(self) -> bool:
        data = os.read(self._out.fileno(), 1 << 20) if self._wait(self._out, select.POLLIN) else b""
        self._got += data
        return bool(data)

    def _take(self, length: int) -> bytes:
        data = bytes(self._got[:length])
        del self._got[:length]
        return data

    def readline(self, longest: int) -> bytes:
        with self._busy:
            while (at := self._got.find(b"\n")) < 0 and len(self._got) < longest and self._more():
                pass
            return self._take(min(longest, at + 1 or longest))

    def read(self, length: int) -> bytes:
        with self._busy:
            while len(self._got) < length and self._more():
                pass
            return self._take(length)

    def write(self, data: bytes) -> None:
        with self._busy:
            while data:
                if not self._wait(self._in, select.POLLOUT):
                    raise EOFError
                data = data[os.write(self._in.fileno(), data) :]

    def flush(self) -> None:
        pass

    def end(self) -> None:
        self._over = True
        with self._busy:
            self._in.close()
            self._out.close()


class Server:
    # Whatever ~/.ssh/config allows for a login: nothing of this computer is opened to the server, and nothing else runs.
    OPTIONS = [x for o in ("ClearAllForwardings=yes", "ForwardAgent=no", "ForwardX11=no", "PermitLocalCommand=no", "RemoteCommand=none", "Tunnel=no",
                           "ConnectTimeout=15", "ServerAliveInterval=15", "ServerAliveCountMax=4") for x in ("-o", o)]  # fmt: skip
    PATIENCE = 60  # seconds until the program there has to have started
    LONG = {"judge._read": 3600, "images.unpacked": 3600}  # seconds until there has to be an answer; 300 for everything else

    def __init__(self, target: Target) -> None:
        self.target = target
        self.real: dict[str, str] = {}  # folder there -> where it really is, when that is somewhere else
        self.lost = ""  # why there are no more answers
        self._folder = ""  # holds the socket of the connection
        self._program: subprocess.Popen[bytes] | None = None
        self._line: _Line | None = None
        self._errors: BinaryIO | None = None
        self._known: dict[str, Any] = {}
        self._lock = threading.Lock()  # one question after the other
        self._ending = threading.Lock()  # for the programs below, which one thread starts and another one ends
        self._closed = False
        self._joining: subprocess.Popen[bytes] | None = None

    def __str__(self) -> str:
        return self.target.address

    def _ssh(self, *options: str) -> list[str]:
        return ["ssh", *self.OPTIONS, *self.target.options(), "-o", f"ControlPath={self._folder}/s", *options, "--", self.target.address]

    def connect(self, at_terminal: bool, through: Callable[[list[str]], tuple[int | None, str]] | None = None) -> None:
        """One connection for everything, so that a password is asked for once. ssh asks for it itself, at the terminal of the user, or
        in the one that `through` runs it in; that gives back how ssh ended and what it said."""
        if not shutil.which("ssh"):
            raise ServerError(t("The program ssh is missing on this computer."))
        if self._folder and self._master("check"):
            return
        more = [] if at_terminal else ["-o", "BatchMode=yes"]
        if through:
            with self._ending:
                self._open()
                self._folder = self._folder or tempfile.mkdtemp(prefix="nopeday-")
            code, said = through(self._ssh("-o", "ControlMaster=yes", "-o", "ControlPersist=600", "-f", "-N"))
            if code != 0:
                raise self._reason(said, True)
            self._open()  # somebody may have closed it meanwhile
            return
        with tempfile.TemporaryFile() as errors:  # not a pipe: the connection stays, and would keep it open
            with self._ending:
                self._open()
                self._folder = self._folder or tempfile.mkdtemp(prefix="nopeday-")
                # If this program is killed, the connection does not stay for long.
                joining = self._joining = subprocess.Popen(
                    self._ssh("-o", "ControlMaster=yes", "-o", "ControlPersist=600", *more, "-f", "-N"), stdin=None if at_terminal else subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=None if at_terminal else errors)  # fmt: skip
            try:
                code = joining.wait()
            except BaseException:  # Ctrl-C
                joining.terminate()
                joining.wait()
                raise
            errors.seek(0)
            said = errors.read(20_000).decode(errors="replace")
        if code:
            raise self._reason(said, at_terminal)

    def _open(self) -> None:
        if self._closed:
            raise ServerError(t("The connection to {name} is closed.", name=self))

    def _master(self, what: str) -> bool:
        """Says something to the ssh that holds the connection."""
        try:
            return not subprocess.run(self._ssh("-O", what), capture_output=True, check=False, stdin=subprocess.DEVNULL, timeout=10).returncode
        except (OSError, subprocess.TimeoutExpired):
            return False

    def _reason(self, said: str, asked: bool) -> ServerError:
        if "IDENTIFICATION HAS CHANGED" in said:
            return ServerError(t("The server {name} is not the one that was there before. Either it was set up anew, or somebody has put another computer "
                                 "in between. Ask whoever runs it before you go on.", name=self))  # fmt: skip
        if not asked and re.search(r"Permission denied|Host key verification failed|Too many authentication failures", said):
            return LoginNeeded(t("The login on {name} did not work.", name=self))
        if asked and not said:
            return ServerError(t("The login on {name} did not work.", name=self))
        for pattern, text in ((r"resolve hostname", t("There is no server with the name {name}.", name=self)),
                              (r"timed out|No route to host|unreachable", t("The server {name} does not answer. Is it on, and is the address right?", name=self)),
                              (r"Connection refused", t("The server {name} does not take logins at this address and port.", name=self))):  # fmt: skip
            if re.search(pattern, said):
                return ServerError(text)
        return ServerError(t("No connection to {name}: {error}", name=self, error=(said.strip().splitlines() or ["?"])[-1][:300]))

    def start(self) -> None:
        """Sends the reading part of this program over. It ends with the connection."""
        self.stop()
        self.lost, self.real, self._known = "", {}, {}
        with self._ending:
            self._open()
            errors = self._errors = tempfile.TemporaryFile()  # noqa: SIM115
            program = self._program = subprocess.Popen([*self._ssh("-o", "ControlMaster=no", "-T"), f"exec python3 -I -c '{_FIRST}'"],
                                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)  # fmt: skip
            line = self._line = _Line(program)
        line.until = time.monotonic() + self.PATIENCE
        mark = "nopeday-" + secrets.token_hex(8)
        data = zlib.compress((_START % repr((mark, _sources(), lang.present()))).encode())
        with contextlib.suppress(OSError, EOFError, ValueError):  # what it says instead comes next
            line.write(b"%d\n" % len(data) + data)
        for _ in range(1000):  # some servers greet first
            said = line.readline(10_000)
            if said.startswith(f"{mark} ready".encode()):
                line.until = float("inf")
                return
            if said.startswith(f"{mark} old".encode()):
                found = said.split()[-1].decode(errors="replace")
                self.stop()
                raise ServerError(t("The server {name} has Python {version}. Looking at it needs 3.9 or newer there.", name=self, version=found))
            if not said:
                break
        if time.monotonic() > line.until:
            self.stop()
            raise ServerError(t("The server {name} does not answer. Is it on, and is the address right?", name=self))
        try:
            code = program.wait(1)
        except subprocess.TimeoutExpired:  # it says something without an end
            code = 0
        said = self._said()
        self.stop()
        if code == 127 or re.search(r"python3.*(not found|No such file)", said):
            raise ServerError(t("The server {name} has no Python, which looking at it needs. On Ubuntu and Debian: {command}", name=self,
                                command="sudo apt install python3"))  # fmt: skip
        raise ServerError(t("No connection to {name}: {error}", name=self, error=(said.strip().splitlines() or [f"ssh: {code}"])[-1][:300]))

    def _said(self) -> str:
        errors = self._errors
        if not errors:
            return ""
        errors.seek(0)
        return errors.read(20_000).decode(errors="replace")

    def ask(self, name: str, args: tuple[Any, ...], more: dict[str, Any]) -> Any:
        question = [name, encode(args), encode(more)]
        key = json.dumps(question)
        with self._lock:
            if key not in self._known:
                self._known[key] = self._answer(question)
            answer = self._known[key]
        if "failed" in answer:
            raise Refused(str(answer["failed"]))
        try:
            return decode(answer["answer"])
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            self.lost = self.lost or t("The server {name} gave an answer that makes no sense.", name=self)
            self.stop()
            raise ServerError(self.lost) from exc

    def _answer(self, question: list[Any]) -> dict[str, Any]:
        line = self._line
        if self.lost or not line:
            raise ServerError(self.lost or t("The connection to {name} is closed.", name=self))
        line.until = time.monotonic() + self.LONG.get(question[0], 300)
        try:
            _send(line, question)
            answer = _receive(line)
            if not isinstance(answer, dict):
                raise ValueError("answer")
            return answer
        except (OSError, EOFError) as exc:
            self.lost = (t("The server {name} does not answer. Is it on, and is the address right?", name=self) if time.monotonic() > line.until
                         else t("The connection to {name} was lost in the middle.", name=self))  # fmt: skip
            self.stop()  # it may still be at work there
            raise ServerError(self.lost) from exc
        except (ValueError, RecursionError, zlib.error) as exc:
            self.lost = t("The server {name} gave an answer that makes no sense.", name=self)
            self.stop()
            raise ServerError(self.lost) from exc

    def stop(self) -> None:
        """Nothing runs on the server any more. The connection stays for the next look, and so do the answers."""
        with self._ending:  # the search and the screen can both want it
            program, line, errors = self._program, self._line, self._errors
            self._program = self._line = self._errors = None
        if program:
            program.terminate()
            if line:
                line.end()
            try:
                program.wait(5)
            except subprocess.TimeoutExpired:
                program.kill()
                program.wait()
        if errors:
            errors.close()

    def close(self) -> None:
        """For good. Whatever another thread is waiting for ends too."""
        with self._ending:
            self._closed = True
            joining = self._joining
        if joining:
            joining.terminate()  # nothing happens if the connection is there already: then this one has ended
            joining.wait()
        self.stop()
        if self._folder:
            self._master("exit")
            shutil.rmtree(self._folder, ignore_errors=True)
            self._folder = ""
