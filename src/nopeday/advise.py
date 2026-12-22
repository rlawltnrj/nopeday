"""
Checks advice written by an AI before a person sees it.

The AI may read and propose; this code decides how the result is labelled. Its words and commands are always marked
as its own. Only a quote can carry the name of a public source, and only if it is in there word for word. A measure
without side effects, a way back and a way to confirm it is refused. Nothing in here is ever executed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .lang import N, t
from .record import Record

MIN_QUOTE = 20
NEEDED = ("side_effects", "undo", "confirm")
PARTS = {
    "commands": N("commands"),
    "side_effects": N("side effects"),
    "undo": N("undo"),
    "confirm": N("how to confirm it"),
}


class BadAdvice(ValueError):
    pass


@dataclass
class Item:
    text: str
    label: str
    details: list[tuple[str, str]]
    quoted: bool = False


def _flat(text: str) -> str:
    return " ".join(text.replace("`", "").replace("*", "").split()).lower()


def source_of(quote: Any, record: Record) -> str | None:
    """The source that contains the quote word for word."""
    flat = _flat(quote) if isinstance(quote, str) else ""
    if len(flat) < MIN_QUOTE:
        return None
    return next((x.source for x in [*record.stopgaps, *record.texts] if flat in _flat(x.text)), None)


def _text(entry: dict, key: str) -> str:
    value = entry.get(key)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        value = "\n".join(value)
    return value.strip() if isinstance(value, str) else ""


def review(brief: Any, record: Record) -> tuple[list[Item], list[Item]]:
    """(conditions, measures) with honest labels, or BadAdvice with every problem at once."""
    if not isinstance(brief, dict):
        raise BadAdvice("the file must hold one JSON object")
    problems: list[str] = []
    conditions, measures = [], []
    for kind, out in (("conditions", conditions), ("measures", measures)):
        entries = brief.get(kind, [])
        if not isinstance(entries, list):
            raise BadAdvice(f"{kind} must be a list")
        for n, entry in enumerate(entries, 1):
            if not isinstance(entry, dict) or not _text(entry, "text"):
                problems.append(f"{kind} {n}: no text")
                continue
            quote = _text(entry, "quote")
            source = source_of(quote, record)
            if quote and not source:
                problems.append(f"{kind} {n}: the quote is not in any source; copy it word for word or leave it out")
            if kind == "conditions":
                met = _text(entry, "met").lower()
                if met not in ("yes", "no", "unknown"):
                    problems.append(f'conditions {n}: "met" must be yes, no or unknown')
                if met != "unknown" and not _text(entry, "evidence"):
                    problems.append(f'conditions {n}: "{met}" needs evidence: the command you ran and what it printed')
                details = [
                    (t("met here, says the AI"), met),
                    (t("its evidence, not checked"), _text(entry, "evidence")),
                ]
                label = t("the AI's reading")
            else:
                if missing := [k for k in NEEDED if not _text(entry, k)]:
                    problems.append(f"measures {n}: missing {', '.join(missing)}")
                details = [(t(name), _text(entry, k)) for k, name in PARTS.items()]
                label = t("AI SUGGESTION, not tested")
            if source:
                details.append((t("quoted from {source}", source=source), quote))
            out.append(Item(_text(entry, "text"), label, [(k, v) for k, v in details if v], bool(source)))
    if problems:
        raise BadAdvice("\n".join(problems))
    measures.sort(key=lambda i: not i.quoted)
    return conditions, measures
