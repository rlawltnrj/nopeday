"""The language of the output. English text is the key; `t` gives the reader's language."""

from __future__ import annotations

import json
import os
import re
import subprocess
import unicodedata
from importlib import resources

LANGUAGES = {"en": "English", "ko": "한국어", "ja": "日本語", "zh": "简体中文", "es": "Español", "fr": "Français",
             "de": "Deutsch", "pt": "Português"}  # fmt: skip
_catalog: dict[str, str] = {}
_CODE = "\0code"


_HIDDEN = "\u202a\u202b\u202d\u202e\u2066\u2067\u2068"  # they change the order in which text is shown


def visible(char: str) -> bool:
    """Not a control character. Folder names may well have the wide space of Japanese or a no-break space."""
    return (char.isprintable() or unicodedata.category(char) == "Zs") and char not in _HIDDEN


def N(text: str) -> str:  # noqa: N802
    """Marks a text that `t` translates later, when the language is known."""
    return text


def t(text: str, /, **values: object) -> str:
    shown = _catalog.get(text, text)
    return shown.format(**values) if values else shown  # text from outside may hold braces


def load(language: str) -> dict[str, str]:
    if language == "en":
        return {}
    return json.loads(resources.files("nopeday").joinpath(f"languages/{language}.json").read_text(encoding="utf-8"))


def use(code: str) -> None:
    _catalog.clear()
    _catalog.update(load(code) | {_CODE: code})


def present() -> dict[str, str]:
    """What is in use, for the part of this program that runs on a server."""
    return dict(_catalog)


def adopt(catalog: dict[str, str]) -> None:
    _catalog.clear()
    _catalog.update(catalog)


def language() -> str:
    return _catalog.get(_CODE, "en")


def _known(value: str | None) -> str | None:
    code = re.split(r"[_.@-]", (value or "").strip().lower())[0]
    return code if code in LANGUAGES else None


def _windows() -> str | None:
    """WSL often has no language of its own; the person's Windows does."""
    try:
        done = subprocess.run(["reg.exe", "query", r"HKCU\Control Panel\International", "/v", "LocaleName"],
                              capture_output=True, stdin=subprocess.DEVNULL, timeout=3, check=False, cwd="/mnt/c")  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(rb"LocaleName\s+REG_SZ\s+([\w-]+)", done.stdout)
    return m[1].decode() if m else None


def detect(release: str = "") -> str:
    env = os.environ
    if chosen := _known(env.get("NOPEDAY_LANG")):
        return chosen
    # The first of these that is set decides, as everywhere on Unix. "C" means nobody chose a language.
    setting = next((env[k] for k in ("LC_ALL", "LC_MESSAGES", "LANG") if env.get(k)), "")
    if setting.split(".")[0] not in ("", "C", "POSIX"):
        return _known(setting) or "en"
    for value in (env.get("LANGUAGE") or "").split(":"):
        if found := _known(value):
            return found
    return (_known(_windows()) if "microsoft" in release.lower() else None) or "en"
