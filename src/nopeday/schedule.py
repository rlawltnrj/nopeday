"""A daily scan with a systemd user timer. No root, and nothing is installed unless asked."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from .scan import state_file

NAME = "nopeday-scan"


def report_file() -> Path:
    return state_file().with_name("latest.txt")


def units(at: str) -> dict[str, str]:
    if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", at):
        raise ValueError("give the time as HH:MM")
    program = str(Path(sys.executable)).replace("%", "%%")
    return {
        f"{NAME}.service": "[Unit]\nDescription=nopeday: recent vulnerabilities that concern this machine\n\n"
        f'[Service]\nType=oneshot\nNice=15\nExecStart="{program}" -m nopeday.cli scan --new --save\n'
        "SuccessExitStatus=10 12 13\n",
        f"{NAME}.timer": f"[Unit]\nDescription=Daily nopeday scan\n\n[Timer]\nOnCalendar=*-*-* {at}:00\n"
        "RandomizedDelaySec=10min\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
    }


def folder() -> Path:
    return Path.home() / ".config/systemd/user"


def _systemctl(*args: str) -> bool:
    try:
        return subprocess.run(["systemctl", "--user", *args], capture_output=True, check=False).returncode == 0
    except OSError:
        return False


def install(at: str) -> bool:
    folder().mkdir(parents=True, exist_ok=True)
    for name, text in units(at).items():
        (folder() / name).write_text(text)
    return _systemctl("daemon-reload") and _systemctl("enable", "--now", f"{NAME}.timer")


def installed() -> bool:
    return (folder() / f"{NAME}.timer").is_file()


def remove() -> None:
    _systemctl("disable", "--now", f"{NAME}.timer")
    for name in units("09:00"):
        (folder() / name).unlink(missing_ok=True)
    _systemctl("daemon-reload")
