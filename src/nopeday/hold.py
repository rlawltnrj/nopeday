"""
Nothing that the system tells this program may cut off an update.

The programs of an update run in a terminal that this program holds. If it ended at once, because of Ctrl-C, a SIGTERM or because the
terminal has closed in which it was started, theirs would go with it, and with it a half installed package.
"""

from __future__ import annotations

import os
import signal
import threading
import time
from collections.abc import Callable
from typing import Any

from .lang import t
from .report import say

PATIENCE, AGAIN = 0.6, 8.0  # seconds between which a second Ctrl-C is meant as an answer to the warning


class Hold:
    """stop: what Ctrl-C and SIGTERM do. alone: what happens when the terminal has closed; without it, this goes on without a terminal."""

    def __init__(self, stop: Callable[[], None] = lambda: None, alone: Callable[[], None] = lambda: None) -> None:
        self.stop, self.alone = stop, alone
        self.pressed = False
        self._before: dict[int, Any] = {}

    def __enter__(self) -> Hold:
        if threading.current_thread() is threading.main_thread():  # nobody else can
            for number, do in ((signal.SIGINT, self._press), (signal.SIGTERM, self._end), (signal.SIGHUP, self._gone)):
                self._before[number] = signal.signal(number, do) or signal.SIG_DFL
        return self

    def __exit__(self, *exc: object) -> None:
        for number, before in self._before.items():
            signal.signal(number, before)
        self._before = {}

    def _press(self, *_: object) -> None:
        self.pressed = True
        self.stop()

    def _end(self, *_: object) -> None:
        self.stop()

    def _gone(self, *_: object) -> None:
        null = os.open(os.devnull, os.O_RDWR)  # else the next word that is printed would be an error
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        if null > 2:
            os.close(null)
        self.alone()

    def wait(self, over: Callable[[], bool], interrupt: Callable[[], None]) -> None:
        """Until an update has ended that nobody sees any more. Whoever still wants to stop it can do that here, after a warning."""
        self.pressed, warned = False, float("-inf")
        while not over():
            time.sleep(0.05)
            if not self.pressed:
                continue
            self.pressed, now = False, time.monotonic()
            if now - warned >= AGAIN:
                say("! " + t("Stopping in the middle can leave programs half installed. Press Ctrl+C once more if you really want to."))
                warned = now
            elif now - warned >= PATIENCE:
                interrupt()
                warned = float("-inf")
