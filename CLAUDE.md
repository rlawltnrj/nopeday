# Notes for coding agents

nopeday compares public vulnerability lists with what is installed on this computer. For small businesses without a
security team, so every sentence it prints must be understandable without one.

## Layout (`src/nopeday`)

- `net.py` the only network code · `archive.py` OSV lists of all ages · `fresh.py` new CVE records · `record.py` one CVE
- `ubuntu.py`, `debian.py`, `alpine.py` (chosen by `trackers.py`) security data of the distributions
- `machine.py`, `packages.py`, `images.py` what is here: disk, processes, system packages, containers
- `versions.py` order of versions · `judge.py` the verdict on one copy · `scan.py` everything together
- `updates.py` which command updates what · `plan.py` the steps, in order · `fix.py` runs them · `ignore.py` what is left out
- `window.py` + `web/` the window (a page for the browser of the user, no framework) · `app.py` the same in the terminal (Textual) · `theme.py` its colours
- `desk.py` what both of them know and decide · `job.py` one update or login while it runs · `terminal.py` the terminal in which that happens, and what its
  output means · `hold.py` why a signal does not cut off an update · `words.py` the short view · `selfupdate.py` a newer nopeday
- `remote.py` a server over ssh: which functions run there (`asks`), and what may come back (`decode`)
- `report.py` output for people · `page.py` the HTML report (no scripts, everything through `e`) · `lang.py` + `languages/*.json` translations · `advise.py` checks AI advice

## Rules

1. Everything but an update that somebody chose is read only, and nothing ever sends an exploit or a probe, not even to
   localhost. `fix.py` alone decides what may run, for the window, the terminal and text: after a yes from the person, at a terminal or in the
   window that this program has opened, to a question that has shown that very command, as a list of arguments without a shell, only in the shapes of `fix.KNOWN`, and only for places the user has
   set up (`fix._yours`). Never take the program to start from a folder that was found on the disk. No flag may skip the
   question, and what was typed or clicked before it could be read does not count (`Nopeday.on_event`, `window.PATIENCE`). The cursor
   stands on "no". One yes may be for several updates if all their commands were shown; the first that does not end well stops the rest and asks.
   A page never sends a command, only the number of a question (`Pending`). Do not loosen what `window.py` says at its top about who gets in. What changes a project, a website or a container stays a command that is shown. "done" needs a second
   look without new gaps. `pip check` in an environment of conda runs before and after it, so the question shows it too.
   Try changes with `eval/fix.sh` (`system`, `conda`, `hostile`, each `plain`, `screen` and `window`), in containers.
2. Every request goes through `net.Client` to a listed host. Never put a package name, version or path into one. The
   only other connection is the ssh of the user, to the server they named (`remote.py`). There: only functions that read
   are marked with `asks`, nothing is left behind, and its answers are plain data from a stranger: check them here
   again, never show an answer as a command, and never use one as a file name. A connection that breaks is an error,
   never a short answer. A new function that touches the disk of the computer that is looked at needs `asks`, and has to
   work with Python 3.9.
3. What could not be checked is `UNKNOWN` or a gap, never `FIXED` or `ABSENT`. A new source or ecosystem needs a test
   for that. A reader that fails raises or adds to `Inventory.unread`; it never returns an empty list instead.
4. Text from public sources, file names and image names are untrusted: print them with `report.say` (one line) or
   `say_text` with a mark, never execute them, and quote them when they go into a command that is shown. A command stands
   alone on its line (`say_fix`); notes follow after a line break.
5. AI output is never executed and always labelled by `advise.review`.
6. Every sentence for people goes through `lang.t` (or `N` when it is only stored) and into all catalogs. A test checks
   that they are complete and that fields and commands are unchanged. `--json` stays English.
7. Tests stay offline (`Fake` in `tests/conftest.py`). `eval/` measures on a real machine; `eval/local` holds private
   paths and is never committed. Numbers in the README come from `eval/` and are dated.
8. The version stands in `pyproject.toml`, `src/nopeday/__init__.py` and `.claude-plugin/plugin.json`; a test compares them.
9. The dates in `scan.ENDS` come from python.org, nodejs.org and php.net. Add new series there.

10. Two views, one program: what the short view leaves out is in "More details". What is new in the window goes into the terminal too, and what
    both need into `desk.py` or `job.py`. In the terminal only signs that every font has.
11. A colour never says anything alone. Colours come from `theme.py` in the terminal (`Page` translates "red", "dim", ...) and from the variables of
    `web/style.css` in the window. Tests measure that everything can be read, and that every language fits into 80 x 24. The parts of Textual have IDs
    of their own (`bar`, `percentage`). In `web/window.js`, text goes in with `textContent` only.
12. The databases of `archive.py` have to be what a new download would be. OSV's list of changes decides that; what could not be fetched, or is not
    the record that this list speaks of, is said and tried again next time, and until then what was known stays.
13. While a program of an update runs, this program must not end: the terminal in which it runs would go with it. Whatever starts updates runs inside
    `hold.Hold`. An answer names the number of the question it is for, and `job.py` compares it while it holds the lock.

`.venv/bin/ruff check . && .venv/bin/pytest -q`
