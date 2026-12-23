"""
The colours of the screen, light and dark. A colour never says anything alone: a word or a sign beside it says the same,
for whoever does not see it and for terminals without colours.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from textual.theme import Theme

WHITE, NIGHT = "#ffffff", "#0d0b1e"
# The box at the top, from left to right, with white text on it.
HERO = {"red": ("#d81b4a", "#8b2fd0"), "yellow": ("#4a35e0", "#1a6fd8"), "green": ("#087a50", "#0a6f95"), "dim": ("#4b4f73", "#4a35e0")}
CALL, CALL_ON, CALL_HOVER = "#ffd43b", "#1d1a3d", "#ffe680"  # the one button that matters most


@dataclass(frozen=True)
class Colours:
    name: str
    dark: bool
    background: str  # behind everything
    surface: str  # cards and windows
    panel: str  # buttons
    cursor: str  # the chosen line
    frame: str
    text: str
    soft: str  # what matters less
    main: str
    good: str
    warn: str
    high: str  # between warn and bad
    bad: str
    on: str  # text on main and good
    fills: dict[str, tuple[str, str]]  # badges: colour -> (text, ground)

    def ink(self, style: str) -> str:
        """The usual names of colours, as they are here."""
        return " ".join({"dim": self.soft, "cyan": self.main, "green": self.good, "yellow": self.warn, "orange": self.high, "red": self.bad}.get(x, x)
                        for x in style.split())  # fmt: skip

    def filled(self, colour: str) -> str:
        return "bold {} on {}".format(*self.fills[colour])

    def theme(self) -> Theme:
        return Theme(
            self.name, primary=self.main, secondary=self.main, accent=self.main, foreground=self.text, background=self.background, surface=self.surface,
            panel=self.panel, success=self.good, warning=self.warn, error=self.bad, dark=self.dark,
            variables={
                "soft": self.soft, "frame": self.frame, "on": self.on, "cursor": self.cursor, "border": self.main, "border-blurred": self.frame,
                "call": CALL, "call-on": CALL_ON, "call-hover": CALL_HOVER,
                "block-cursor-background": self.cursor, "block-cursor-foreground": self.text, "block-cursor-text-style": "none",
                "block-cursor-blurred-background": self.cursor, "block-cursor-blurred-foreground": self.text,
                "footer-background": self.background, "footer-foreground": self.soft, "footer-description-foreground": self.soft, "footer-key-foreground": self.main,
                "scrollbar": self.frame, "scrollbar-hover": self.main, "scrollbar-active": self.main, "scrollbar-background": self.surface,
                "input-cursor-background": self.text, "input-cursor-foreground": self.background,
            })  # fmt: skip


LIGHT = Colours("nopeday-light", False, "#e9edfd", WHITE, "#dfe4fc", "#b9c8ff", "#bcc5ea", "#12143a", "#4a5078", "#3f3ae0", "#00754a", "#96480a", "#b83c00", "#cf1546",
                WHITE, {"red": (WHITE, "#d81b4a"), "yellow": ("#33240a", "#ffc531"), "green": (WHITE, "#087a50"), "cyan": (WHITE, "#3f3ae0")})  # fmt: skip
DARK = Colours("nopeday-dark", True, NIGHT, "#1a1738", "#2f2a5e", "#3b3380", "#4a4387", "#f5f3ff", "#bcb6e6", "#a99bff", "#4be3a4", "#ffd166", "#ffa368", "#ff8fa8",
               NIGHT, {"red": (WHITE, "#d81b4a"), "yellow": ("#33240a", "#ffc531"), "green": (NIGHT, "#4be3a4"), "cyan": (NIGHT, "#a99bff")})  # fmt: skip


def usual() -> Colours:
    """Bright, unless the terminal says that it is dark itself."""
    ground = os.environ.get("COLORFGBG", "").rpartition(";")[2]
    return DARK if ground.isdigit() and ground not in ("7", "15") else LIGHT


# Large signs of half blocks, which even the oldest terminal font has.
SIGNS = dict(zip("0123456789nopedayOK!?", (
    "█▀█ █ █ ▀▀▀|▄█   █  ▀▀▀|▀▀█ █▀▀ ▀▀▀|▀▀█  ▀█ ▀▀▀|█ █ ▀▀█   ▀|█▀▀ ▀▀█ ▀▀▀|█▀▀ █▀█ ▀▀▀|▀▀█   █   ▀|█▀█ █▀█ ▀▀▀|█▀█ ▀▀█ ▀▀▀|"
    "█▀█ █ █ ▀ ▀|█▀█ █ █ ▀▀▀|█▀█ █▀▀ ▀  |█▀▀ █▀▀ ▀▀▀|█▀▄ █ █ ▀▀ |▄▀█ █▀█ ▀ ▀|█ █ ▀█▀  ▀ |█▀█ █ █ ▀▀▀|█ █ █▀▄ ▀ ▀| █   ▀   ▀ |▀▀█  ▀▀  ▀ ").split("|"), strict=True))  # fmt: skip


def large(text: str) -> list[str]:
    """Three lines that show this text, a few times larger."""
    return [" ".join(SIGNS[c][4 * n : 4 * n + 3] for c in text) for n in range(3)]


def between(left: str, right: str, share: float) -> str:
    a, b = ([int(x[n : n + 2], 16) for n in (1, 3, 5)] for x in (left, right))
    return "#" + "".join(f"{round(p + (q - p) * share):02x}" for p, q in zip(a, b, strict=True))
