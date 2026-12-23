"""The scan as one HTML file: no scripts, nothing loaded from anywhere, readable on paper."""

from __future__ import annotations

import datetime as dt
import html
import os
import tempfile
from pathlib import Path

from . import __version__, judge, remote
from .lang import language, t
from .plan import Step, groups, ids, packages, place, steps, target
from .record import ON_DISK
from .report import SEVERITY, TITLES, about, clean, flags, label
from .scan import RANK, Hit, Scan

MARK = '<meta name="generator" content="nopeday">'
STYLE = """
:root { color-scheme: light dark; --ink: #1d2430; --soft: #5b6675; --line: #dde2e9; --page: #f6f7f9; --card: #fff;
  --bad: #b3261e; --badpage: #fdeceb; --warn: #8a5300; --ok: #1f6f43; --code: #f0f2f5; }
@media (prefers-color-scheme: dark) { :root { --ink: #e6e9ee; --soft: #9aa5b4; --line: #323945; --page: #14171c;
  --card: #1c2027; --bad: #ff9a92; --badpage: #3a1d1c; --warn: #f0b866; --ok: #7ed0a1; --code: #262b34; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 16px/1.6 var(--text); }
/* Chinese, Japanese and Korean share many signs that each writes in its own way, so each needs its own fonts. */
:root { --latin: system-ui, "Segoe UI", "Noto Sans"; --text: var(--latin), sans-serif; --mono: ui-monospace, "Cascadia Mono", Consolas, Menlo, "DejaVu Sans Mono"; }
:root:lang(ko) { --text: "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans KR", "Noto Sans CJK KR", NanumGothic, var(--latin), sans-serif; }
:root:lang(ja) { --text: "Segoe UI", "Hiragino Sans", "Yu Gothic UI", Meiryo, "Noto Sans JP", "Noto Sans CJK JP", var(--latin), sans-serif; }
:root:lang(zh) { --text: "Segoe UI", "PingFang SC", "Microsoft YaHei", "Noto Sans SC", "Noto Sans CJK SC", var(--latin), sans-serif; }
main { max-width: 56rem; margin: 0 auto; padding: 2.5rem 1.25rem 4rem; }
h1 { font-size: 1.7rem; line-height: 1.3; margin: 0 0 .25rem; } h2 { font-size: 1.2rem; margin: 2.75rem 0 .75rem; }
p { margin: .25rem 0; } .soft { color: var(--soft); font-size: .92rem; }
.counts { display: grid; grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr)); gap: .75rem; margin: 1.5rem 0 0; padding: 0; }
.counts div { background: var(--card); border: 1px solid var(--line); border-radius: .6rem; padding: .8rem 1rem; }
.counts dd { margin: 0; font-size: 1.8rem; font-weight: 650; line-height: 1.2; font-variant-numeric: tabular-nums; }
.counts dt { color: var(--soft); font-size: .88rem; } .counts .bad dd { color: var(--bad); }
ol { list-style: none; margin: 0; padding: 0; counter-reset: step; }
ol > li { background: var(--card); border: 1px solid var(--line); border-radius: .6rem; padding: 1rem 1.1rem; margin: 0 0 .75rem;
  counter-increment: step; break-inside: avoid; }
ol > li.bad { border-color: var(--bad); }
h3 { font-size: 1.02rem; margin: 0; overflow-wrap: anywhere; } ol h3::before { content: counter(step) ". "; color: var(--soft); }
.flags { color: var(--warn); font-size: .92rem; } .bad > .flags { color: var(--bad); }
pre { background: var(--code); border-radius: .4rem; padding: .6rem .75rem; margin: .6rem 0 .25rem; white-space: pre-wrap;
  overflow-wrap: anywhere; font: .88rem/1.5 var(--mono), var(--text), monospace; user-select: all; }
details { background: var(--card); border: 1px solid var(--line); border-radius: .6rem; margin: 0 0 .6rem; }
summary { cursor: pointer; padding: .7rem 1rem; overflow-wrap: anywhere; } details > div { padding: 0 1rem 1rem; overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: .9rem; } td, th { text-align: left; vertical-align: top;
  padding: .4rem .75rem .4rem 0; border-top: 1px solid var(--line); overflow-wrap: anywhere; } th { color: var(--soft); font-weight: 500; }
td:nth-child(2) { min-width: 7rem; } a { color: inherit; } b.bad { color: var(--bad); }
ul { margin: 0; padding-left: 1.2rem; } li { overflow-wrap: anywhere; }
@media print { body { background: none; font-size: 11pt; } main { max-width: none; padding: 0; } }
"""


def e(text: object) -> str:
    """Everything that comes from outside goes through here."""
    return html.escape(clean(str(text)).replace("\n", " "))


def _link(ident: str) -> str:
    base = {"CVE": "https://www.cve.org/CVERecord?id=", "GHSA": "https://github.com/advisories/", "PYSEC": "https://osv.dev/vulnerability/",
            "MAL": "https://osv.dev/vulnerability/"}.get(ident.split("-")[0])  # fmt: skip
    return f'<a href="{base}{e(ident)}" rel="noreferrer">{e(ident)}</a>' if base else e(ident)


def _step(step: Step) -> str:
    first, *notes = step.update.lines()
    shown = f"<pre>{e(first)}</pre>" if step.update.run else f"<p>{e(first)}</p>"
    needs = [step.update.needs] if step.update.needs else []
    return "".join([
        f'<li class="{"bad" if step.urgent else ""}"><h3>{e(label(step))}</h3>',
        f'<p class="flags">{e(flags(step.hits))}</p>' if step.hits else "",
        *(f"<p>{e(line)}</p>" for line in about(step)), shown, *(f'<p class="soft">{e(n)}</p>' for n in [*needs, *notes]), "</li>",
    ])  # fmt: skip


def _table(items: list[Hit]) -> str:
    rows = []
    for part in packages(items):
        f, wanted = part[0].finding, target(part)
        worst = min((h.severity for h in part), key=lambda s: RANK.get(s, 9))
        used = {i for h in part if h.exploited for i in h.ids[:1]}
        names = ", ".join(
            _link(i) + (f' <b class="bad">{e(t("exploited in the wild"))}</b>' if i in used else "") for i in ids(part)
        )
        rows.append(f"<tr><td>{e(f.what)}</td><td>{e(f.version)}</td><td>{e(judge.shown(wanted) if wanted else '-')}</td>"
                    f"<td>{e(t(SEVERITY.get(worst, worst)))}</td><td>{names}</td></tr>")  # fmt: skip
    head = "".join(
        f"<th>{e(x)}</th>" for x in (t("package"), t("installed"), t("fixed in"), t("severity"), t("vulnerabilities"))
    )
    return f"<table><tr>{head}</tr>{''.join(rows)}</table>"


def _block(items: list[Hit]) -> str:
    f = items[0].finding
    title = f"{f.image}: " if f.image else ""
    title += f"{f.root} ({f.kind})" if f.kind in ON_DISK else f"{f.what} {f.version}"
    why = f"<p>{e(f.why)}</p>" if f.state == "unknown" else ""
    return f"<details><summary><b>{e(title)}</b> {e(flags(items))}</summary><div>{why}{_table(items)}</div></details>"


def _list(title: str, lines: list[str]) -> str:
    return f"<h2>{e(title)}</h2><ul>{''.join(f'<li>{e(x)}</li>' for x in dict.fromkeys(lines))}</ul>" if lines else ""


def render(result: Scan, hits: list[Hit], now: dt.datetime | None = None) -> str:
    todo = steps(result, hits)
    now = now or dt.datetime.now()
    total = len({h.ids[0] for h in hits}.union(*(cves for _, cves in result.updates.values())))
    urgent = sum(s.urgent for s in todo)
    title = t("Security check of {computer}", computer=remote.now() or os.uname().nodename)
    counts = [(urgent, t("urgent"), "bad" if urgent else ""), (len(todo) - urgent, t("a fix is waiting"), ""),
              *((len(groups([h for h in hits if h.tier == tier], place)), text, "")
                for tier, text in (("watch", t("serious, no fix yet")), ("possible", t("could not be decided"))))]  # fmt: skip
    body = [
        f'<h1>{e(title)}</h1><p class="soft">{now:%Y-%m-%d %H:%M} · nopeday {__version__}</p>',
        f"<p>{e(t('{count} known vulnerabilities concern this computer. What follows is sorted by what matters most.', count=total))}</p>",
        '<dl class="counts">'
        + "".join(f'<div class="{c}"><dd>{n}</dd><dt>{e(x)}</dt></div>' for n, x, c in counts)
        + "</dl>",
    ]
    if todo:
        first = max(5, urgent)
        body.append(f"<h2>{e(t('What to do first'))}</h2><ol>{''.join(map(_step, todo[:first]))}</ol>")
        if rest := todo[first:]:
            text = t("{count} more updates", count=len(rest))
            body.append(f"<details><summary>{e(text)}</summary><div><ol style='counter-reset: step {first}'>"
                        f"{''.join(map(_step, rest))}</ol></div></details>")  # fmt: skip
    body.append(_list(t("Also good to know"), result.notes + result.remarks))
    gaps = _list(t("Not checked"), result.gaps + result.lasting)
    body.append(gaps)
    if hits or result.updates:
        body.append(f"<h2>{e(t('Every vulnerability'))}</h2>")
    for tier, text in {**TITLES, "minor": t("No fix yet, and minor or not in use")}.items():
        blocks = groups([h for h in hits if h.tier == tier], lambda h: (h.finding.image, place(h)))
        if blocks:
            body.append(
                f"<h3>{e(t(text) if tier in TITLES else text)} ({len(blocks)})</h3>" + "".join(map(_block, blocks))
            )
    if result.updates:
        rows = "".join(f"<tr><td>{e(key)}</td><td>{e(f.target)}</td><td>{', '.join(map(_link, cves))}</td></tr>"
                       for key, (f, cves) in result.updates.items())  # fmt: skip
        body.append(f"<details><summary><b>{e(t('Security updates of system packages'))} ({len(result.updates)})</b></summary><div><table><tr>"
                    f"<th>{e(t('package'))}</th><th>{e(t('fixed in'))}</th><th>{e(t('vulnerabilities'))}</th></tr>{rows}</table></div></details>")  # fmt: skip
    if result.left_out:
        body.append(f"<p>{e(t('Left out by choice: {count} vulnerabilities.', count=len(result.left_out)))}</p>")
    body.append(
        f"<p class='soft'>{e(t('This compares what is installed with public lists. That nothing is listed does not mean that it is safe.'))}</p>"
    )
    return (f'<!doctype html><html lang="{language()}"><head><meta charset="utf-8">{MARK}'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">'
            f"<title>{e(title)}</title><style>{STYLE}</style></head><body><main>{''.join(body)}</main></body></html>\n")  # fmt: skip


def refuses(path: Path) -> str:
    """Why this file cannot be written. Somebody else's file must not be lost to a typing mistake."""
    if not path.parent.is_dir() or path.is_dir() or not os.access(path.parent, os.W_OK):
        return t("{file} cannot be written: there is no such folder, or no right to write there", file=path)
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            return (
                ""
                if MARK in f.read(500)
                else t("{file} exists and is not a report of nopeday: choose another name", file=path)
            )
    except FileNotFoundError:
        return ""
    except OSError as exc:
        return str(exc)


def write(path: Path, result: Scan, hits: list[Hit]) -> None:
    text = render(result, hits)
    handle, part = tempfile.mkstemp(dir=path.parent, prefix=".nopeday-")  # only for the user, and never an old file
    try:
        with open(handle, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(part, path)
    except BaseException:
        os.unlink(part)
        raise
