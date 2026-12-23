"""A person who sees the screen of nopeday in the terminal and has only a keyboard: says yes to everything, types the password, reads the end.

Used by fix.sh in a container: uv run --with pyte python screen.py PASSWORD nopeday tui [argument ...]
Ends with 0 when the program was left in the regular way, after it had looked again by itself and had nothing new to offer."""

import fcntl
import os
import pty
import re
import select
import struct
import sys
import termios
import time

import pyte

password, command = sys.argv[1], sys.argv[2:]
pid, fd = pty.fork()
if not pid:
    os.environ.update(TERM="xterm-256color", COLORTERM="truecolor")
    os.execvp(command[0], command)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 130, 0, 0))
screen = pyte.Screen(130, 40)
stream = pyte.ByteStream(screen)
began, last, tried = time.monotonic(), "", []
raw = b""


def look(seconds):
    """What stands on the screen, after nothing has changed for a moment or at the latest after these seconds."""
    global raw
    limit = time.monotonic() + seconds
    while time.monotonic() < limit and select.select([fd], [], [], 0.4)[0]:
        try:
            data = os.read(fd, 65536)
        except OSError:
            return None
        if not data:
            return None
        raw = (raw + data)[-4000000:]
        stream.feed(re.sub(rb"\x1b\[[<>=?][\d;]*[a-zA-Z]|\x1bP.*?\x1b\\", lambda m: m[0] if m[0].endswith((b"h", b"l")) else b"", data))
    return "\n".join(screen.display)


def press(keys, why):
    print(f"[{time.monotonic() - began:5.0f}s] {why}", flush=True)
    os.write(fd, keys)
    time.sleep(0.5)


def lines(text, start="", end=""):
    out = [re.sub(r"[│┃▏▕▎█▌▐]", " ", x).strip() for x in text.splitlines()]
    return [x for x in out if x and not re.fullmatch(r"[─━═┌┐└┘▔▁╸╺ ]+", x)]


while time.monotonic() - began < 1500:
    text = look(1.5)
    if text is None:
        break
    if text != last and os.environ.get("SHOW"):
        print("\n".join(lines(text)), "\n" + "~" * 60, flush=True)
    last = text
    if "Nothing is changed" in text:  # it looks
        continue
    if "Go on with the rest" in text:
        print("\n".join("        " + x for x in lines(text)))
        press(b"\x1b[C", "one did not end well")
        press(b"\r", "go on with the rest")
    elif "Check the result" in text or "Back to the list" in text:
        print("\n".join("        " + x.split("   ")[0] for x in lines(text) if x.startswith(("✓", "!", "✗", "Updated"))))
        press(b"\r", "read the end")
    elif "Please type the password" in text:
        press(password.encode() + b"\r", "typed the password")
    elif "Yes, go on" in text:
        time.sleep(1)
        press(b"y", "yes, go on")
    elif "Keep mine" in text:
        time.sleep(1)
        press(b"\r", "keep mine")
    elif "Yes, update" in text:
        commands = [x for x in lines(text) if x.startswith("$") or " upgrade" in x or " install" in x]
        if text in tried or len(tried) == 3:
            press(b"n", "not a second time")
            press(b"q", "leave")
            continue
        tried.append(text)
        time.sleep(1)
        press(b"y", "yes to: " + " ; ".join(commands))
    elif "Update here (0)" in text:
        print("\n".join("        " + x for x in lines(text)))
        press(b"q", "leave")
    elif "Update here (" in text and "Show what it says" not in text and "Updating" not in text:
        press(b"\r", "Enter, for the big button")
else:
    print("FAILED: it took too long. The last screen:\n" + last)
    os.kill(pid, 15)
    sys.exit(1)
code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
if password.encode() in raw:
    print("FAILED: the password was shown")
    sys.exit(1)
if b"Traceback" in raw or code not in (0, 10, 12, 13):
    print(f"FAILED: it ended with {code}:\n" + raw[-3000:].decode(errors="replace"))
    sys.exit(1)
print(f"the screen was left with code {code} after {len(tried)} times yes")
